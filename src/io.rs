//! The network and the timers as the library asks for them, so that it runs on any runtime.
//!
//! Everything that reaches a server or waits goes through a [`Runtime`]: sockets, connections
//! and timers. The library comes with one for Tokio, one for async-io, the reactor of smol and
//! async-std, and one for the sockets of a tcpip stack; a program gives its own to send through
//! sockets of its own making.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::task::{Context, Poll};
use std::time::Duration;

pub use crate::sync::BoxFuture;
use crate::sync::oneshot;

#[cfg(feature = "async-io")]
mod async_io;
#[cfg(feature = "tcpip")]
mod tcpip;
#[cfg(feature = "tokio")]
mod tokio;

#[cfg(feature = "async-io")]
pub use self::async_io::AsyncIo;
#[cfg(feature = "tcpip")]
pub use self::tcpip::Tcpip;
#[cfg(feature = "tokio")]
pub use self::tokio::Tokio;

/// Where the library gets its sockets, connections and timers.
pub trait Runtime: Send + Sync + 'static {
    /// A UDP socket that sends to `peer` and takes what `peer` sends, from a port the system
    /// chooses. With a `link`, it sends through that interface.
    fn udp(&self, peer: SocketAddr, link: Option<u32>) -> io::Result<Box<dyn Datagram>>;

    /// A TCP connection to `peer`. With a `link`, it goes through that interface.
    fn tcp(&self, peer: SocketAddr, link: Option<u32>) -> BoxFuture<io::Result<Box<dyn Stream>>>;

    /// A UDP socket at `local` that takes datagrams from anyone.
    fn bind_udp(&self, local: SocketAddr) -> io::Result<Box<dyn Socket>>;

    /// A listener at `local` that takes TCP connections.
    fn listen(&self, local: SocketAddr) -> io::Result<Box<dyn Listener>>;

    /// A future that ends after `duration`.
    fn sleep(&self, duration: Duration) -> BoxFuture<()>;

    /// The address the host would send from to reach `destination`; nothing where no route
    /// leads there. The addresses of a name are put in order by it (RFC 6724).
    fn source(&self, destination: IpAddr) -> Option<IpAddr> {
        source(destination)
    }

    /// The addresses the system knows for a name, by whatever ways it has of its own: the
    /// hosts on the link are found this way.
    fn host(&self, name: String) -> BoxFuture<io::Result<Vec<IpAddr>>> {
        host(name)
    }
}

/// A UDP socket that is connected to one peer.
pub trait Datagram: Send + Sync {
    /// Sends a datagram to the peer if the socket takes one now, and fails with
    /// [`io::ErrorKind::WouldBlock`] if it does not.
    fn try_send(&self, datagram: &[u8]) -> io::Result<usize>;

    /// Takes the next datagram of the peer into `buffer`; what does not fit is lost.
    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>>;

    /// Waits until the socket takes a datagram to send.
    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Sends a datagram to the peer, waiting until the socket takes it.
    fn poll_send(&self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            match self.try_send(datagram) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => match self.poll_writable(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                sent => return Poll::Ready(sent),
            }
        }
    }

    /// The address the socket sends from.
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// A stream of bytes in both directions: a TCP connection, or whatever a program puts in its
/// place.
pub trait Stream: Send {
    /// Reads into `buffer`; zero bytes say that the peer has ended the stream.
    fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>>;

    /// Writes some of `bytes`.
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;

    /// Sends what was written and is still held back.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Ends the stream towards the peer.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// A UDP socket that takes datagrams from anyone and sends to anyone.
pub trait Socket: Send + Sync {
    /// Takes the next datagram into `buffer`, and says who sent it.
    fn poll_recv_from(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>>;

    /// Sends a datagram to `peer`.
    fn poll_send_to(&self, cx: &mut Context<'_>, datagram: &[u8], peer: SocketAddr) -> Poll<io::Result<usize>>;

    /// The address the socket is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// Takes connections.
pub trait Listener: Send {
    /// The next connection, and who made it.
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Box<dyn Stream>, SocketAddr)>>;

    /// The address the listener is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// The address the host would send from to reach `destination`, as the routes of the system
/// have it: a UDP socket is connected there, which sends nothing, and asked for its own
/// address.
pub fn source(destination: IpAddr) -> Option<IpAddr> {
    let local: SocketAddr = if destination.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = std::net::UdpSocket::bind(local).ok()?;
    socket.connect((destination, 53)).ok()?;
    socket.local_addr().ok().map(|address| address.ip())
}

/// The addresses the system knows for a name, asked for on a thread of its own, since the
/// system makes its caller wait.
pub fn host(name: String) -> BoxFuture<io::Result<Vec<IpAddr>>> {
    let (sender, receiver) = oneshot();
    let lookup = move || {
        let found = (name.trim_end_matches('.'), 0).to_socket_addrs().map(|addresses| addresses.map(|address| address.ip()).collect());
        sender.send(found);
    };
    let spawned = std::thread::Builder::new().name("xdns-host".to_owned()).spawn(lookup);
    Box::pin(async move {
        spawned?;
        receiver.await.unwrap_or_else(|| Err(io::Error::other("the lookup of the system ended without a result")))
    })
}

/// The address of a peer as the system takes it: an IPv6 address of a link says which link.
#[cfg(any(feature = "tokio", feature = "async-io"))]
fn scoped(mut peer: SocketAddr, link: Option<u32>) -> SocketAddr {
    if let (SocketAddr::V6(peer), Some(link)) = (&mut peer, link)
        && peer.ip().is_unicast_link_local()
        && peer.scope_id() == 0
    {
        peer.set_scope_id(link);
    }
    peer
}

/// A socket of the system for an address, which does not make its caller wait. With a
/// `link`, what it sends leaves through that interface, unless it goes to the host itself.
#[cfg(any(feature = "tokio", feature = "async-io"))]
fn socket(address: SocketAddr, kind: socket2::Type, link: Option<u32>) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(address), kind, None)?;
    socket.set_nonblocking(true)?;
    if let Some(link) = link.filter(|_| !address.ip().is_loopback()) {
        #[cfg(feature = "hostnet")]
        hostnet::socket::bind_link(&socket, link)?;
        #[cfg(not(feature = "hostnet"))]
        return Err(io::Error::new(io::ErrorKind::Unsupported, format!("sending through interface {link} takes the feature hostnet")));
    }
    Ok(socket)
}

/// A UDP socket at `local` for a server.
#[cfg(any(feature = "tokio", feature = "async-io"))]
fn bound(local: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = socket(local, socket2::Type::DGRAM, None)?;
    socket.bind(&local.into())?;
    Ok(socket.into())
}

/// A listener at `local` for a server, which takes its address again right after another
/// listener has let go of it.
#[cfg(any(feature = "tokio", feature = "async-io"))]
fn listening(local: SocketAddr) -> io::Result<std::net::TcpListener> {
    let socket = socket(local, socket2::Type::STREAM, None)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&local.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::block_on;

    #[test]
    fn the_host_sends_to_itself_from_itself() {
        assert_eq!(source("127.0.0.1".parse().unwrap()), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(source("::1".parse().unwrap()), Some("::1".parse().unwrap()));
    }

    #[test]
    fn the_system_knows_its_own_name() {
        let found = block_on(host("localhost.".to_owned())).unwrap();
        assert!(found.iter().any(IpAddr::is_loopback), "{found:?}");
        // A text that is no name of a host has no addresses on any system.
        assert!(block_on(host("no host..of this name".to_owned())).is_err());
    }
}
