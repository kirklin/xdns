//! The network and the timers of async-io, the reactor of smol and async-std.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::task::{Context, Poll};
use std::time::Duration;

use async_io::{Async, Timer};

use super::{BoxFuture, Datagram, Listener, Runtime, Socket, Stream, bound, listening, scoped, socket};

/// Sockets and timers of async-io. Its reactor runs on a thread of its own, so they work on
/// any executor, and on a thread that drives a future by itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct AsyncIo;

/// Whether an error of a connection attempt says that the attempt is under way.
fn under_way(error: &io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::EINPROGRESS);
    #[cfg(not(unix))]
    return error.kind() == io::ErrorKind::WouldBlock;
}

impl Runtime for AsyncIo {
    fn udp(&self, peer: SocketAddr, link: Option<u32>) -> io::Result<Box<dyn Datagram>> {
        let peer = scoped(peer, link);
        let socket = socket(peer, socket2::Type::DGRAM, link)?;
        socket.connect(&peer.into())?;
        Ok(Box::new(Async::new_nonblocking(UdpSocket::from(socket))?))
    }

    fn tcp(&self, peer: SocketAddr, link: Option<u32>) -> BoxFuture<io::Result<Box<dyn Stream>>> {
        Box::pin(async move {
            let peer = scoped(peer, link);
            let socket = socket(peer, socket2::Type::STREAM, link)?;
            match socket.connect(&peer.into()) {
                Ok(()) => {}
                Err(error) if under_way(&error) => {}
                Err(error) => return Err(error),
            }
            let stream = Async::new_nonblocking(TcpStream::from(socket))?;
            // The socket takes writes once the attempt has ended, well or not.
            stream.writable().await?;
            if let Some(error) = stream.get_ref().take_error()? {
                return Err(error);
            }
            stream.get_ref().set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    }

    fn bind_udp(&self, local: SocketAddr) -> io::Result<Box<dyn Socket>> {
        Ok(Box::new(Async::new_nonblocking(bound(local)?)?))
    }

    fn listen(&self, local: SocketAddr) -> io::Result<Box<dyn Listener>> {
        Ok(Box::new(Async::new_nonblocking(listening(local)?)?))
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        let timer = Timer::after(duration);
        Box::pin(async move {
            timer.await;
        })
    }
}

/// Tries `call` until it does not have to wait, waiting in between for the socket to be ready
/// in the way `ready` waits for.
fn poll<T, S>(socket: &Async<S>, cx: &mut Context<'_>, ready: fn(&Async<S>, &mut Context<'_>) -> Poll<io::Result<()>>, mut call: impl FnMut(&S) -> io::Result<T>) -> Poll<io::Result<T>> {
    loop {
        match call(socket.get_ref()) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => match ready(socket, cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            },
            done => return Poll::Ready(done),
        }
    }
}

impl Datagram for Async<UdpSocket> {
    fn try_send(&self, datagram: &[u8]) -> io::Result<usize> {
        self.get_ref().send(datagram)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        poll(self, cx, Async::poll_readable, |socket| socket.recv(buffer))
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Async::poll_writable(self, cx)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.get_ref().local_addr()
    }
}

impl Socket for Async<UdpSocket> {
    fn poll_recv_from(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        poll(self, cx, Async::poll_readable, |socket| socket.recv_from(buffer))
    }

    fn poll_send_to(&self, cx: &mut Context<'_>, datagram: &[u8], peer: SocketAddr) -> Poll<io::Result<usize>> {
        poll(self, cx, Async::poll_writable, |socket| socket.send_to(datagram, peer))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.get_ref().local_addr()
    }
}

impl Stream for Async<TcpStream> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        poll(self, cx, Async::poll_readable, |mut stream| stream.read(buffer))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        poll(self, cx, Async::poll_writable, |mut stream| stream.write(bytes))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_ref().shutdown(Shutdown::Write))
    }
}

impl Listener for Async<TcpListener> {
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Box<dyn Stream>, SocketAddr)>> {
        let accepted = poll(self, cx, Async::poll_readable, TcpListener::accept);
        accepted.map(|accepted| {
            let (stream, peer) = accepted?;
            // A stream that cannot be told to send small writes at once still works.
            let _ = stream.set_nodelay(true);
            Ok((Box::new(Async::new(stream)?) as Box<dyn Stream>, peer))
        })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.get_ref().local_addr()
    }
}
