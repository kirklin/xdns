//! Queries over QUIC (RFC 9250): each query on a stream of its own, behind two bytes that say
//! how long it is. And over HTTP/3 (RFC 8484 over RFC 9114), on the same kind of connection.
//!
//! quinn does the protocol. It asks a runtime for sockets, timers and tasks, and gets them
//! from the runtime the resolver was given: the socket is one of that runtime, and the tasks
//! go to whatever drives the resolver.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncTimer, AsyncUdpSocket, UdpPoller};

use super::{CONNECT, Connecting, Route, Spawner, Transports, limit_of, within};
use crate::io::{Datagram, Runtime};
use crate::sync::{BoxFuture, Limit, lock};
use crate::wire::MAX_MESSAGE;

/// How many queries are under way to a server over QUIC at a time. A server may hold fewer
/// streams open at once than it says when the connection is made, and takes it badly when it
/// gets more: eight is within what the servers in use hold.
const AT_A_TIME: usize = 8;

/// The runtime of the resolver as quinn asks for one.
struct Bridge {
    runtime: Arc<dyn Runtime>,
    spawner: Spawner,
}

impl fmt::Debug for Bridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bridge")
    }
}

impl quinn::Runtime for Bridge {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(Timer { runtime: self.runtime.clone(), sleep: self.runtime.sleep(at.saturating_duration_since(Instant::now())) })
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.spawner.spawn(future);
    }

    fn wrap_udp_socket(&self, _: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "the sockets of the resolver come from its runtime"))
    }
}

struct Timer {
    runtime: Arc<dyn Runtime>,
    sleep: BoxFuture<()>,
}

impl fmt::Debug for Timer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Timer")
    }
}

impl AsyncTimer for Timer {
    fn reset(mut self: Pin<&mut Self>, at: Instant) {
        self.sleep = self.runtime.sleep(at.saturating_duration_since(Instant::now()));
    }

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.sleep.as_mut().poll(cx)
    }
}

/// A socket of the resolver's runtime, connected to one server, as quinn asks for one.
struct Socket {
    socket: Box<dyn Datagram>,
    peer: SocketAddr,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socket").field("peer", &self.peer).finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(transmit.contents).map(|_| ())
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buffers: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let (Some(buffer), Some(meta)) = (buffers.first_mut(), meta.first_mut()) else { return Poll::Ready(Ok(0)) };
        self.socket.poll_recv(cx, buffer).map_ok(|len| {
            *meta = RecvMeta { addr: self.peer, len, stride: len, ecn: None, dst_ip: None };
            1
        })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// Waits until the socket takes a datagram.
#[derive(Debug)]
struct Writable(Arc<Socket>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.socket.poll_writable(cx)
    }
}

/// The sender of requests of an HTTP/3 connection.
#[cfg(feature = "doh3")]
type Http3 = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;

/// The connections to the servers that are asked over QUIC and over HTTP/3.
pub(crate) struct Pool {
    bridge: Arc<Bridge>,
    quic: Mutex<HashMap<Route, Connecting<quinn::Connection>>>,
    /// How many queries are under way to each server over QUIC, and over HTTP/3, each on its
    /// streams of a connection.
    limits: Mutex<HashMap<Route, Arc<Limit>>>,
    #[cfg(feature = "doh3")]
    http3: Mutex<HashMap<Route, Connecting<Http3>>>,
    #[cfg(feature = "doh3")]
    http3_limits: Mutex<HashMap<Route, Arc<Limit>>>,
}

impl Pool {
    pub fn new(runtime: Arc<dyn Runtime>, spawner: Spawner) -> Pool {
        Pool {
            bridge: Arc::new(Bridge { runtime, spawner }),
            quic: Mutex::new(HashMap::new()),
            limits: Mutex::new(HashMap::new()),
            #[cfg(feature = "doh3")]
            http3: Mutex::new(HashMap::new()),
            #[cfg(feature = "doh3")]
            http3_limits: Mutex::new(HashMap::new()),
        }
    }

    /// Lets go of every connection, and of the limits of the servers nobody asks.
    pub fn reset(&self) {
        for (_, connecting) in lock(&self.quic).drain() {
            if let Some(Ok(connection)) = connecting.peek() {
                connection.close(0u32.into(), b"");
            }
        }
        lock(&self.limits).retain(|_, limit| Arc::strong_count(limit) > 1);
        #[cfg(feature = "doh3")]
        {
            lock(&self.http3).clear();
            lock(&self.http3_limits).retain(|_, limit| Arc::strong_count(limit) > 1);
        }
    }
}

/// What quinn says went wrong, as an error of the network.
fn broken(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

impl Transports {
    /// A QUIC connection to a server that offers the protocol `alpn`, made within ten seconds
    /// or not at all, on a socket of its own.
    fn quic_connect(&self, route: &Route, alpn: &'static [u8]) -> io::Result<BoxFuture<io::Result<quinn::Connection>>> {
        let mut tls = (*self.tls()?).clone();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(broken)?;
        let (name, address, bridge) = (route.name()?, route.address, self.quic.bridge.clone());
        let socket = Socket { socket: bridge.runtime.udp(address, route.link)?, peer: address };
        let runtime = bridge.runtime.clone();
        let connect = async move {
            let endpoint = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), None, Arc::new(socket), bridge)?;
            let connecting = endpoint.connect_with(quinn::ClientConfig::new(Arc::new(crypto)), address, &name).map_err(broken)?;
            connecting.await.map_err(io::Error::from)
        };
        Ok(Box::pin(async move { within(&*runtime, CONNECT, Box::pin(connect)).await }))
    }

    /// Asks a query of a server over QUIC. The query travels with the identifier zero, as the
    /// protocol lays down (RFC 9250, section 4.2.1), and the answer comes back under the
    /// identifier the query came with.
    pub(super) async fn over_quic(&self, route: Route, mut message: Vec<u8>) -> io::Result<Vec<u8>> {
        if message.len() < 2 || message.len() > MAX_MESSAGE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let id = [message[0], message[1]];
        message[..2].fill(0);
        let mut framed = Vec::with_capacity(2 + message.len());
        framed.extend_from_slice(&(message.len() as u16).to_be_bytes());
        framed.extend_from_slice(&message);
        // So many queries are under way to a server at a time; the others wait their turn.
        let _place = limit_of(&self.quic.limits, &route, AT_A_TIME).take().await;
        // A connection that was there may have been ended for being idle: the query is asked
        // once more on a new one.
        let mut answered = self.ask_quic(&route, &framed).await;
        if let Err((_, true)) = answered {
            answered = self.ask_quic(&route, &framed).await;
        }
        let mut answer = answered.map_err(|(error, _)| error)?;
        // The two bytes in front say how long the message is, and it is all the stream had.
        if answer.len() < 4 || usize::from(u16::from_be_bytes([answer[0], answer[1]])) != answer.len() - 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the stream does not hold one message"));
        }
        answer.drain(..2);
        answer[..2].copy_from_slice(&id);
        Ok(answer)
    }

    /// Asks once. With a failure comes whether the connection had been there before.
    async fn ask_quic(&self, route: &Route, framed: &[u8]) -> Result<Vec<u8>, (io::Error, bool)> {
        let (connecting, kept) = {
            let mut connections = lock(&self.quic.quic);
            match connections.get(route) {
                Some(connecting) => (connecting.clone(), true),
                None => {
                    let connect = self.quic_connect(route, b"doq").map_err(|error| (error, false))?;
                    let connecting = self.spawner.connecting(Box::pin(async move { connect.await.map_err(|error| error.kind()) }));
                    connections.insert(route.clone(), connecting.clone());
                    (connecting, false)
                }
            }
        };
        let forget = |error: io::Error| {
            let mut connections = lock(&self.quic.quic);
            if connections.get(route).is_some_and(|other| other.ptr_eq(&connecting)) {
                connections.remove(route);
            }
            (error, kept)
        };
        let connection = connecting.clone().await.map_err(|kind| forget(kind.into()))?;
        let (mut send, mut receive) = connection.open_bi().await.map_err(|error| forget(error.into()))?;
        send.write_all(framed).await.map_err(|error| forget(error.into()))?;
        send.finish().map_err(|error| forget(broken(error)))?;
        receive.read_to_end(2 + MAX_MESSAGE).await.map_err(|error| forget(broken(error)))
    }

    /// Asks a query of a server over HTTP/3, as over HTTP/2: with the identifier zero, in the
    /// body of a POST.
    #[cfg(feature = "doh3")]
    pub(super) async fn over_http3(&self, route: Route, path: &str, mut message: Vec<u8>) -> io::Result<Vec<u8>> {
        if message.len() < 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let id = [message[0], message[1]];
        message[..2].fill(0);
        let uri = super::http::uri(&route, path)?;
        let message = bytes::Bytes::from(message);
        // Each request is a stream of the connection, as each query over QUIC is.
        let _place = limit_of(&self.quic.http3_limits, &route, AT_A_TIME).take().await;
        let mut answered = self.ask_http3(&route, &uri, message.clone()).await;
        if let Err((_, true)) = answered {
            answered = self.ask_http3(&route, &uri, message).await;
        }
        let mut answer = answered.map_err(|(error, _)| error)?;
        if answer.len() >= 2 {
            answer[..2].copy_from_slice(&id);
        }
        Ok(answer)
    }

    #[cfg(feature = "doh3")]
    async fn ask_http3(&self, route: &Route, uri: &http::Uri, message: bytes::Bytes) -> Result<Vec<u8>, (io::Error, bool)> {
        use bytes::Buf;

        use super::http::{MEDIA_TYPE, age, aged};

        let (connecting, kept) = {
            let mut connections = lock(&self.quic.http3);
            match connections.get(route) {
                Some(connecting) => (connecting.clone(), true),
                None => {
                    let connect = self.quic_connect(route, b"h3").map_err(|error| (error, false))?;
                    let spawner = self.spawner.clone();
                    let connecting = self.spawner.connecting(Box::pin(async move {
                        let connection = connect.await.map_err(|error| error.kind())?;
                        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(connection)).await.map_err(|_| io::ErrorKind::ConnectionAborted)?;
                        // The connection carries itself until it is closed.
                        spawner.spawn(Box::pin(async move {
                            std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                        }));
                        Ok(sender)
                    }));
                    connections.insert(route.clone(), connecting.clone());
                    (connecting, false)
                }
            }
        };
        let forget = |error: io::Error| {
            let mut connections = lock(&self.quic.http3);
            if connections.get(route).is_some_and(|other| other.ptr_eq(&connecting)) {
                connections.remove(route);
            }
            (error, kept)
        };
        let mut sender = connecting.clone().await.map_err(|kind| forget(kind.into()))?;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri.clone())
            .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
            .header(http::header::ACCEPT, MEDIA_TYPE)
            .header(http::header::CONTENT_LENGTH, message.len())
            .body(())
            .map_err(|error| (io::Error::new(io::ErrorKind::InvalidInput, error), false))?;
        let mut stream = sender.send_request(request).await.map_err(|error| forget(broken(error)))?;
        stream.send_data(message).await.map_err(|error| forget(broken(error)))?;
        stream.finish().await.map_err(|error| forget(broken(error)))?;
        let response = stream.recv_response().await.map_err(|error| forget(broken(error)))?;
        // From here on the server has answered: what fails now is not the connection.
        let answered = async {
            if response.status() != http::StatusCode::OK {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the server answered with the status {}", response.status())));
            }
            let mut answer = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.map_err(broken)? {
                if answer.len() + chunk.remaining() > MAX_MESSAGE {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "the response is longer than a message"));
                }
                while chunk.has_remaining() {
                    let part = chunk.chunk();
                    answer.extend_from_slice(part);
                    let len = part.len();
                    chunk.advance(len);
                }
            }
            Ok(aged(answer, age(response.headers())))
        };
        answered.await.map_err(|error| (error, false))
    }
}
