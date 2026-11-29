//! The sockets of a tcpip stack: the resolver and the server on a network that lives in the
//! program, such as the inside of a tunnel.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tcpip::{ListenOptions, Local, Stack, TcpListener, TcpOptions, TcpStream, UdpOptions, UdpSocket};

use super::{BoxFuture, Datagram, Listener, Runtime, Socket, Stream};
use crate::sync::lock;

/// Sockets of a tcpip stack, and the timers of another runtime, since a stack has none.
///
/// The interface a server is asked through means nothing here: the routes of the stack decide
/// where its packets go. The stack has no addresses to put in order by and no hosts of its
/// own, so the addresses of a name keep the order of the server, and the names of the link
/// do not exist.
pub struct Tcpip {
    stack: Stack,
    timers: Arc<dyn Runtime>,
}

impl std::fmt::Debug for Tcpip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tcpip").finish_non_exhaustive()
    }
}

impl Tcpip {
    /// The sockets of `stack`, with the timers of `timers`.
    pub fn new(stack: Stack, timers: impl Runtime) -> Tcpip {
        Tcpip { stack, timers: Arc::new(timers) }
    }
}

/// What a socket of the stack is bound to, for an address of the usual kind: every address
/// of the stack where the address names none.
fn local(address: SocketAddr) -> Local {
    if address.ip().is_unspecified() { Local::Port(address.port()) } else { Local::Addr(address) }
}

impl Runtime for Tcpip {
    fn udp(&self, peer: SocketAddr, _link: Option<u32>) -> io::Result<Box<dyn Datagram>> {
        let socket = self.stack.udp_bind(Local::Port(0), UdpOptions::default())?;
        socket.connect(peer);
        Ok(Box::new(Connected { socket, peer, timers: self.timers.clone(), waiting: Mutex::new(None) }))
    }

    fn tcp(&self, peer: SocketAddr, _link: Option<u32>) -> BoxFuture<io::Result<Box<dyn Stream>>> {
        let connect = self.stack.tcp_connect(None, peer, TcpOptions::default());
        Box::pin(async move { Ok(Box::new(Connection { stream: connect.await?, read: Bytes::new() }) as Box<dyn Stream>) })
    }

    fn bind_udp(&self, address: SocketAddr) -> io::Result<Box<dyn Socket>> {
        Ok(Box::new(Bound { socket: self.stack.udp_bind(local(address), UdpOptions::default())?, family: address.ip() }))
    }

    fn listen(&self, address: SocketAddr) -> io::Result<Box<dyn Listener>> {
        Ok(Box::new(Listening { listener: self.stack.tcp_listen(local(address), ListenOptions::default())?, taking: FuturesUnordered::new() }))
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        self.timers.sleep(duration)
    }

    fn source(&self, _: IpAddr) -> Option<IpAddr> {
        None
    }

    fn host(&self, _: String) -> BoxFuture<io::Result<Vec<IpAddr>>> {
        Box::pin(std::future::ready(Err(io::ErrorKind::NotFound.into())))
    }
}

/// The address a socket of the stack is known by: the address it is bound to, or the port on
/// the unspecified address of the family of `family`, where the stack sends from whatever
/// address of that family it has.
fn address_of(socket: &UdpSocket, family: IpAddr) -> io::Result<SocketAddr> {
    match socket.local() {
        Local::Addr(address) => Ok(address),
        Local::Port(port) => Ok(SocketAddr::new(if family.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }, port)),
        Local::Any => Err(io::ErrorKind::AddrNotAvailable.into()),
    }
}

/// How long a sender waits before it looks again whether a socket of the stack has room.
const ROOM_CHECK: Duration = Duration::from_millis(1);

/// A UDP socket of the stack that talks to one peer.
struct Connected {
    socket: UdpSocket,
    peer: SocketAddr,
    timers: Arc<dyn Runtime>,
    /// The timer of a sender that waits for room.
    waiting: Mutex<Option<BoxFuture<()>>>,
}

impl Datagram for Connected {
    fn try_send(&self, datagram: &[u8]) -> io::Result<usize> {
        self.socket.try_send(&[tcpip::Datagram::to(self.peer, Bytes::copy_from_slice(datagram))])?;
        Ok(datagram.len())
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        self.socket.poll_recv(cx).map(|received| {
            let payload = received?.payload;
            let len = payload.len().min(buffer.len());
            buffer[..len].copy_from_slice(&payload[..len]);
            Ok(len)
        })
    }

    /// The stack tells whoever sends when a socket has room again, and nobody who only waits
    /// for room: such a one looks again a millisecond later, by which time what drives the
    /// stack has had its turn.
    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut waiting = lock(&self.waiting);
        let timer = waiting.get_or_insert_with(|| self.timers.sleep(ROOM_CHECK));
        if timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        *waiting = None;
        Poll::Ready(Ok(()))
    }

    fn poll_send(&self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        let sent = self.socket.poll_send(cx, &[tcpip::Datagram::to(self.peer, Bytes::copy_from_slice(datagram))]);
        sent.map(|sent| Ok(sent.map(|_| datagram.len())?))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        address_of(&self.socket, self.peer.ip())
    }
}

/// A UDP socket of the stack that talks to anyone, and an address of the family it was bound
/// for.
struct Bound {
    socket: UdpSocket,
    family: IpAddr,
}

impl Socket for Bound {
    fn poll_recv_from(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        self.socket.poll_recv(cx).map(|received| {
            let received = received?;
            let len = received.payload.len().min(buffer.len());
            buffer[..len].copy_from_slice(&received.payload[..len]);
            Ok((len, received.src))
        })
    }

    fn poll_send_to(&self, cx: &mut Context<'_>, datagram: &[u8], peer: SocketAddr) -> Poll<io::Result<usize>> {
        let sent = self.socket.poll_send(cx, &[tcpip::Datagram::to(peer, Bytes::copy_from_slice(datagram))]);
        sent.map(|sent| Ok(sent.map(|_| datagram.len())?))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        address_of(&self.socket, self.family)
    }
}

/// A TCP connection of the stack.
struct Connection {
    stream: TcpStream,
    /// What the stack handed over and the reader has not taken yet.
    read: Bytes,
}

impl Stream for Connection {
    fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        while self.read.is_empty() {
            match self.stream.poll_recv(cx) {
                Poll::Ready(Ok(Some(data))) => self.read = data,
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let len = self.read.len().min(buffer.len());
        buffer[..len].copy_from_slice(&self.read[..len]);
        self.read.advance(len);
        Poll::Ready(Ok(len))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let mut rest = Bytes::copy_from_slice(bytes);
        // The stack takes what its buffer has room for, and wakes the task when it has more.
        match self.stream.poll_send(cx, &mut rest) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            _ if rest.len() < bytes.len() || bytes.is_empty() => Poll::Ready(Ok(bytes.len() - rest.len())),
            _ => Poll::Pending,
        }
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.stream.try_shutdown().map_err(io::Error::from))
    }
}

/// A connection that was taken, and who made it.
type Taken = io::Result<(Box<dyn Stream>, SocketAddr)>;

/// A listener of the stack, with the connections whose handshakes are under way.
struct Listening {
    listener: TcpListener,
    taking: FuturesUnordered<BoxFuture<Taken>>,
}

impl Listener for Listening {
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Box<dyn Stream>, SocketAddr)>> {
        loop {
            match self.listener.poll_accept(cx) {
                Poll::Ready(Ok(incoming)) => {
                    let peer = incoming.peer_addr();
                    self.taking.push(Box::pin(async move { Ok((Box::new(Connection { stream: incoming.accept().await?, read: Bytes::new() }) as Box<dyn Stream>, peer)) }));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => break,
            }
        }
        match self.taking.poll_next_unpin(cx) {
            // A connection whose handshake failed was gone before it was taken.
            Poll::Ready(Some(Err(_))) => Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into())),
            Poll::Ready(Some(taken)) => Poll::Ready(taken),
            _ => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.listener.local() {
            Local::Addr(address) => Ok(address),
            Local::Port(port) => Ok(SocketAddr::from(([0, 0, 0, 0], port))),
            Local::Any => Ok(SocketAddr::from(([0, 0, 0, 0], 0))),
        }
    }
}
