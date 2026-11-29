//! The network and the timers of Tokio.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf, Ready};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

use super::{BoxFuture, Datagram, Listener, Runtime, Socket, Stream, bound, listening, scoped, socket};
use crate::sync::lock;

/// Sockets and timers of the Tokio runtime that whatever uses them runs on: the runtime has to
/// have its I/O and time drivers enabled.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tokio;

impl Runtime for Tokio {
    fn udp(&self, peer: SocketAddr, link: Option<u32>) -> io::Result<Box<dyn Datagram>> {
        let peer = scoped(peer, link);
        let socket = socket(peer, socket2::Type::DGRAM, link)?;
        socket.connect(&peer.into())?;
        Ok(Box::new(Connected { socket: Arc::new(UdpSocket::from_std(socket.into())?), ready: Mutex::new(None) }))
    }

    fn tcp(&self, peer: SocketAddr, link: Option<u32>) -> BoxFuture<io::Result<Box<dyn Stream>>> {
        Box::pin(async move {
            let peer = scoped(peer, link);
            let socket = TcpSocket::from_std_stream(socket(peer, socket2::Type::STREAM, link)?.into());
            let stream = socket.connect(peer).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    }

    fn bind_udp(&self, local: SocketAddr) -> io::Result<Box<dyn Socket>> {
        Ok(Box::new(UdpSocket::from_std(bound(local)?)?))
    }

    fn listen(&self, local: SocketAddr) -> io::Result<Box<dyn Listener>> {
        Ok(Box::new(TcpListener::from_std(listening(local)?)?))
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// A UDP socket that talks to one peer, and the wait for it to have a datagram or an error.
///
/// What a router or the peer itself says about a datagram that could not be delivered comes
/// to the socket as an error. Linux reports that in a way of its own, which a wait for a
/// datagram alone sleeps through: so the wait is for either. Tokio keeps the news of an error
/// until it is told that there is none: an error that a send has taken already leaves that
/// news behind, and it is cleared before the wait goes on.
struct Connected {
    socket: Arc<UdpSocket>,
    ready: Mutex<Option<BoxFuture<io::Result<Ready>>>>,
}

impl Datagram for Connected {
    fn try_send(&self, datagram: &[u8]) -> io::Result<usize> {
        self.socket.try_send(datagram)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut ready = lock(&self.ready);
        loop {
            match self.socket.try_recv(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                received => return Poll::Ready(received),
            }
            let waiting = ready.get_or_insert_with(|| {
                let socket = self.socket.clone();
                Box::pin(async move { socket.ready(Interest::READABLE | Interest::ERROR).await })
            });
            let Poll::Ready(woken) = waiting.as_mut().poll(cx) else { return Poll::Pending };
            *ready = None;
            if woken?.is_error() {
                // The error is taken under the news that told of it, and that news is cleared
                // with it, or the wait would end at once again and again. News of an error that
                // comes after is not cleared with it: it wakes the next wait.
                let (mut taken, mut looked) = (None, false);
                let cleared = self.socket.try_io(Interest::ERROR, || {
                    looked = true;
                    taken = self.socket.take_error()?;
                    Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock))
                });
                if !looked {
                    taken = self.socket.take_error()?;
                }
                if let Some(error) = taken {
                    return Poll::Ready(Err(error));
                }
                if let Err(error) = cleared
                    && error.kind() != io::ErrorKind::WouldBlock
                {
                    return Poll::Ready(Err(error));
                }
            }
        }
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

impl Socket for UdpSocket {
    fn poll_recv_from(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut buffer = ReadBuf::new(buffer);
        UdpSocket::poll_recv_from(self, cx, &mut buffer).map_ok(|peer| (buffer.filled().len(), peer))
    }

    fn poll_send_to(&self, cx: &mut Context<'_>, datagram: &[u8], peer: SocketAddr) -> Poll<io::Result<usize>> {
        UdpSocket::poll_send_to(self, cx, datagram, peer)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }
}

impl Stream for TcpStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buffer = ReadBuf::new(buffer);
        AsyncRead::poll_read(Pin::new(self), cx, &mut buffer).map_ok(|()| buffer.filled().len())
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(self), cx, bytes)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(self), cx)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(self), cx)
    }
}

impl Listener for TcpListener {
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Box<dyn Stream>, SocketAddr)>> {
        TcpListener::poll_accept(self, cx).map_ok(|(stream, peer)| {
            // A stream that cannot be told to send small writes at once still works.
            let _ = stream.set_nodelay(true);
            (Box::new(stream) as Box<dyn Stream>, peer)
        })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        TcpListener::local_addr(self)
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    #[test]
    fn an_error_that_a_send_took_leaves_the_wait_for_a_datagram_waiting() {
        let (done, polled) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                // A port nobody listens on.
                let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
                let socket = Tokio.udp(closed, None).unwrap();
                std::future::poll_fn(|cx| socket.poll_send(cx, b"anyone there")).await.unwrap();
                // The host says that nobody took the datagram, and Tokio hears of it.
                tokio::time::sleep(Duration::from_millis(100)).await;
                // The next send takes that error from the socket.
                let _ = std::future::poll_fn(|cx| socket.poll_send(cx, b"anyone there")).await;
                let mut buffer = [0u8; 64];
                let result = socket.poll_recv(&mut Context::from_waker(Waker::noop()), &mut buffer);
                done.send(result.map(|received| received.map_err(|error| error.kind()))).unwrap();
            });
        });
        let polled = polled.recv_timeout(Duration::from_secs(5)).expect("a wait that comes back");
        // Elsewhere the error may stay with the socket until it is read.
        if cfg!(target_os = "linux") {
            assert_eq!(polled, Poll::Pending);
        }
    }
}
