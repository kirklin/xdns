//! Getting a query to a server and its answer back, in each of the ways a server is spoken
//! to.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::Duration;

use crate::engine::{Target, Transport};
use crate::error::Error;
use crate::io::{Runtime, Stream};
use crate::sync::{BoxFuture, lock};

#[cfg(any(feature = "doh", feature = "doh3"))]
pub(crate) mod http;
#[cfg(feature = "doh")]
pub(crate) mod https;
#[cfg(feature = "doq")]
mod quic;
mod stream;
#[cfg(feature = "dot")]
pub(crate) mod tls;
mod udp;

use stream::Connection;

/// How long a connection may take to come about.
const CONNECT: Duration = Duration::from_secs(10);

/// Where the tasks go that carry connections: whatever drives the resolver takes them from
/// here and runs them.
#[derive(Clone, Default)]
pub(crate) struct Spawner(Arc<Mutex<Spawned>>);

#[derive(Default)]
struct Spawned {
    tasks: Vec<BoxFuture<()>>,
    waker: Option<Waker>,
}

impl Spawner {
    /// Hands over a task to be run.
    pub fn spawn(&self, task: BoxFuture<()>) {
        let waker = {
            let mut spawned = lock(&self.0);
            spawned.tasks.push(task);
            spawned.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The tasks that were handed over, and `waker` is woken when the next one is.
    pub fn take(&self, waker: &Waker) -> Vec<BoxFuture<()>> {
        let mut spawned = lock(&self.0);
        spawned.waker = Some(waker.clone());
        std::mem::take(&mut spawned.tasks)
    }

    /// Makes a connection in a task of its own, which goes on whether anyone still waits for
    /// it or not, and gives what everyone who asks on the connection waits for.
    #[cfg(any(feature = "doh", feature = "doq"))]
    pub fn connecting<T: Clone + Send + Sync + 'static>(&self, connect: BoxFuture<Result<T, io::ErrorKind>>) -> Connecting<T> {
        use futures_util::FutureExt;
        let (sender, receiver) = crate::sync::oneshot();
        self.spawn(Box::pin(async move { sender.send(connect.await) }));
        // Without the driver, nothing makes the connection.
        let waiting: BoxFuture<Result<T, io::ErrorKind>> = Box::pin(async move { receiver.await.unwrap_or(Err(io::ErrorKind::ConnectionAborted)) });
        waiting.shared()
    }
}

/// A connection that is coming about or there, for everyone who asks on it.
#[cfg(any(feature = "doh", feature = "doq"))]
type Connecting<T> = futures_util::future::Shared<BoxFuture<Result<T, io::ErrorKind>>>;

/// The limit of how many queries are under way to a server at a time, `places` for a server
/// that has none yet. The limits of servers that nobody asks at the moment are let go of on
/// the way, so that the servers of earlier configurations leave nothing behind.
#[cfg(any(feature = "doh", feature = "doq"))]
fn limit_of(limits: &Mutex<HashMap<Route, Arc<crate::sync::Limit>>>, route: &Route, places: usize) -> Arc<crate::sync::Limit> {
    let mut limits = lock(limits);
    if let Some(limit) = limits.get(route) {
        return limit.clone();
    }
    // A limit that the table alone holds has nobody under it and nobody waiting for it.
    limits.retain(|_, limit| Arc::strong_count(limit) > 1);
    limits.entry(route.clone()).or_insert_with(|| crate::sync::Limit::new(places)).clone()
}

/// What comes back for a message.
pub(crate) enum Reply {
    /// What the server sent.
    Message(Vec<u8>),
    /// The addresses the system found.
    Host(Vec<IpAddr>),
}

/// A server as connections are kept for it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Route {
    pub address: SocketAddr,
    pub transport: Transport,
    pub name: Option<Arc<str>>,
    pub link: Option<u32>,
}

impl Route {
    /// The name the certificate of the server is for.
    #[cfg(feature = "dot")]
    pub fn name(&self) -> io::Result<Arc<str>> {
        self.name.clone().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a server that is asked with encryption needs the name its certificate is for"))
    }
}

/// What the program gives of its own to set up encryption with.
#[derive(Clone, Default)]
pub(crate) struct Security {
    /// How the client's side of TLS is set up, in place of going by what the system trusts.
    #[cfg(feature = "dot")]
    pub tls: Option<Arc<rustls::ClientConfig>>,
}

impl std::fmt::Debug for Security {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Security").finish_non_exhaustive()
    }
}

/// The ways to the servers, with the connections that are kept.
pub(crate) struct Transports {
    runtime: Arc<dyn Runtime>,
    spawner: Spawner,
    connections: Mutex<HashMap<Route, Connection>>,
    #[cfg(feature = "dot")]
    tls: std::sync::OnceLock<Arc<rustls::ClientConfig>>,
    #[cfg(feature = "doh")]
    https: https::Pool,
    #[cfg(feature = "doq")]
    quic: quic::Pool,
}

/// An error of the network as the resolver says it.
fn failed(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::TimedOut => Error::Timeout,
        kind => Error::Network(kind),
    }
}

/// Waits for `future` no longer than `limit`.
pub(crate) async fn within<T>(runtime: &dyn Runtime, limit: Duration, future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    let (mut future, mut sleep) = (std::pin::pin!(future), runtime.sleep(limit));
    std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
        std::task::Poll::Pending => sleep.as_mut().poll(cx).map(|()| Err(io::ErrorKind::TimedOut.into())),
        ready => ready,
    })
    .await
}

impl Transports {
    pub fn new(runtime: Arc<dyn Runtime>, spawner: Spawner, security: Security) -> Arc<Transports> {
        #[cfg(not(feature = "dot"))]
        let _ = security;
        Arc::new(Transports {
            connections: Mutex::new(HashMap::new()),
            #[cfg(feature = "dot")]
            tls: security.tls.map(std::sync::OnceLock::from).unwrap_or_default(),
            #[cfg(feature = "doh")]
            https: https::Pool::default(),
            #[cfg(feature = "doq")]
            quic: quic::Pool::new(runtime.clone(), spawner.clone()),
            runtime,
            spawner,
        })
    }

    /// How the client's side of TLS is set up: as the program gave it, or by what the system
    /// trusts, which is read when it is first needed.
    #[cfg(feature = "dot")]
    fn tls(&self) -> io::Result<Arc<rustls::ClientConfig>> {
        if let Some(config) = self.tls.get() {
            return Ok(config.clone());
        }
        let config = tls::client_config()?;
        Ok(self.tls.get_or_init(|| config).clone())
    }

    /// Sends a message where the engine wants it, and gives what comes back. The engine
    /// decides how long that may take: it lets go of the future when it has waited enough.
    pub fn exchange(self: &Arc<Self>, target: Target, message: Vec<u8>) -> BoxFuture<Result<Reply, Error>> {
        let transports = self.clone();
        Box::pin(async move {
            let Target::Server { address, transport, name, path, link } = target else {
                let Target::Host { name } = target else { unreachable!("a target that is no server") };
                return transports.runtime.host(name.to_string()).await.map(Reply::Host).map_err(failed);
            };
            let route = Route { address, transport, name, link };
            let answered = match transport {
                Transport::Udp => udp::exchange(&*transports.runtime, address, link, &message).await,
                Transport::Tcp | Transport::Tls => transports.on_connection(route, message).await,
                #[cfg(feature = "doh")]
                Transport::Https => transports.over_https(route, &path, message).await,
                #[cfg(feature = "doq")]
                Transport::Quic => transports.over_quic(route, message).await,
                #[cfg(feature = "doh3")]
                Transport::Http3 => transports.over_http3(route, &path, message).await,
                #[allow(unreachable_patterns)]
                other => {
                    let _ = &path;
                    Err(io::Error::new(io::ErrorKind::Unsupported, format!("the library was built without {other:?}")))
                }
            };
            answered.map(Reply::Message).map_err(failed)
        })
    }

    /// Lets go of every connection, as after the host has moved to another network.
    pub fn reset(&self) {
        for (_, connection) in lock(&self.connections).drain() {
            connection.close();
        }
        #[cfg(feature = "doh")]
        self.https.reset();
        #[cfg(feature = "doq")]
        self.quic.reset();
    }

    /// Asks a query on the connection to a server, which is made if there is none.
    async fn on_connection(&self, route: Route, message: Vec<u8>) -> io::Result<Vec<u8>> {
        let (connection, kept) = self.connection(&route)?;
        match connection.ask(message.clone()) {
            Ok(asked) => match asked.answer().await {
                // A connection that has answered before and fails now was most likely ended by
                // the server for being idle: the query is asked once more on a new one.
                Err(_) if kept && connection.has_answered() => {}
                answered => return answered,
            },
            // The connection ended between being found and being asked on.
            Err(_) if kept => {}
            Err(error) => return Err(error),
        }
        let (connection, _) = self.connection(&route)?;
        connection.ask(message)?.answer().await
    }

    /// The connection to a server, and whether it was there already.
    fn connection(&self, route: &Route) -> io::Result<(Connection, bool)> {
        let mut connections = lock(&self.connections);
        if let Some(connection) = connections.get(route).filter(|connection| connection.is_open()) {
            return Ok((connection.clone(), true));
        }
        let connect = self.connect(route, b"dot")?;
        let (connection, task) = Connection::open(connect, self.runtime.clone());
        self.spawner.spawn(task);
        connections.insert(route.clone(), connection.clone());
        Ok((connection, false))
    }

    /// The stream to a server, which comes about within ten seconds or not at all: a TCP
    /// connection, under TLS for every transport but plain TCP, where the server is offered
    /// the protocol `alpn`.
    fn connect(&self, route: &Route, alpn: &'static [u8]) -> io::Result<BoxFuture<io::Result<Box<dyn Stream>>>> {
        let tcp = self.runtime.tcp(route.address, route.link);
        let runtime = self.runtime.clone();
        if route.transport == Transport::Tcp {
            return Ok(Box::pin(async move { within(&*runtime, CONNECT, tcp).await }));
        }
        #[cfg(feature = "dot")]
        {
            let (config, name) = (self.tls()?, route.name()?);
            let secured = async move {
                let mut stream = tls::TlsStream::client(tcp.await?, config, &name, alpn)?;
                std::future::poll_fn(|cx| stream.poll_handshake(cx)).await?;
                if stream.alpn().is_some_and(|agreed| agreed != alpn) {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "the server speaks another protocol on the connection"));
                }
                Ok(Box::new(stream) as Box<dyn Stream>)
            };
            Ok(Box::pin(async move { within(&*runtime, CONNECT, Box::pin(secured)).await }))
        }
        #[cfg(not(feature = "dot"))]
        {
            let _ = alpn;
            Err(io::Error::new(io::ErrorKind::Unsupported, format!("the library was built without {:?}", route.transport)))
        }
    }
}

#[cfg(all(test, any(feature = "doh", feature = "doq")))]
mod tests {
    use std::task::{Context, Poll};

    use super::*;
    use crate::sync::{block_on, oneshot};

    #[test]
    fn a_connection_comes_about_when_nobody_waits_for_it_any_more() {
        let spawner = Spawner::default();
        let (made, connected) = oneshot::<u32>();
        let finished = Arc::new(Mutex::new(false));
        let seen = finished.clone();
        let connecting = spawner.connecting(Box::pin(async move {
            let made = connected.await.ok_or(io::ErrorKind::ConnectionAborted);
            *lock(&seen) = true;
            made
        }));
        // Whoever asked gives up while the connection is coming about.
        let noop = Waker::noop();
        let mut waiting = Box::pin(connecting.clone());
        assert!(waiting.as_mut().poll(&mut Context::from_waker(noop)).is_pending());
        drop(waiting);
        // What drives the resolver runs the task to its end, and the connection is there for
        // whoever asks next.
        let mut tasks = spawner.take(noop);
        made.send(7);
        for task in &mut tasks {
            assert_eq!(task.as_mut().poll(&mut Context::from_waker(noop)), Poll::Ready(()));
        }
        assert!(*lock(&finished));
        assert_eq!(block_on(connecting), Ok(7));
    }

    #[test]
    fn the_limits_of_servers_nobody_asks_are_let_go_of() {
        let limits = Mutex::new(HashMap::new());
        let route = |port: u16| Route { address: SocketAddr::from(([192, 0, 2, 1], port)), transport: Transport::Https, name: None, link: None };
        let held = block_on(limit_of(&limits, &route(1), 2).take());
        drop(limit_of(&limits, &route(2), 2));
        assert!(Arc::ptr_eq(&limit_of(&limits, &route(1), 2), &limit_of(&limits, &route(1), 2)));
        // A third server: the second, which nobody asks, is let go of, the first is held.
        limit_of(&limits, &route(3), 2);
        let mut kept: Vec<u16> = lock(&limits).keys().map(|route: &Route| route.address.port()).collect();
        kept.sort();
        assert_eq!(kept, [1, 3]);
        drop(held);
    }
}
