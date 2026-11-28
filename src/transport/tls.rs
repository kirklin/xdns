//! TLS on a stream of any kind: rustls does the protocol, and what it reads and writes goes
//! through the stream it is given.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection};

use crate::io::Stream;

/// What a client is set up with unless the program gives its own: the certificates the
/// system trusts, checked the way the system checks them, and the protocol versions and
/// cipher suites rustls holds to be safe.
pub(crate) fn client_config() -> io::Result<Arc<ClientConfig>> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().and_then(BuilderVerifierExt::with_platform_verifier).map_err(io::Error::other)?;
    Ok(Arc::new(config.with_no_client_auth()))
}

/// An error of TLS as an error of a stream.
fn broken(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// A stream as rustls reads and writes it: what would wait says so, and the task is woken
/// when it can go on.
struct Polled<'a, 'b> {
    io: &'a mut dyn Stream,
    cx: &'a mut Context<'b>,
}

impl Read for Polled<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.io.poll_read(self.cx, buffer) {
            Poll::Ready(read) => read,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl Write for Polled<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.io.poll_write(self.cx, bytes) {
            Poll::Ready(written) => written,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.io.poll_flush(self.cx) {
            Poll::Ready(flushed) => flushed,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// A stream under TLS. The handshake happens as the stream is read and written: what is
/// written before it is done is kept and sent when it is.
pub(crate) struct TlsStream {
    io: Box<dyn Stream>,
    tls: Connection,
    closing: bool,
}

impl TlsStream {
    /// The client's side of TLS on a stream, towards a server of a name, or of an address in
    /// place of a name, that offers the protocol `alpn`.
    pub fn client(io: Box<dyn Stream>, config: Arc<ClientConfig>, name: &str, alpn: &[u8]) -> io::Result<TlsStream> {
        let name = ServerName::try_from(name.to_owned()).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let tls = ClientConnection::new_with_alpn(config, name, vec![alpn.to_vec()]).map_err(broken)?;
        Ok(TlsStream { io, tls: Connection::Client(tls), closing: false })
    }

    /// The server's side of TLS on a stream.
    pub fn server(io: Box<dyn Stream>, config: Arc<ServerConfig>) -> io::Result<TlsStream> {
        let tls = ServerConnection::new(config).map_err(broken)?;
        Ok(TlsStream { io, tls: Connection::Server(tls), closing: false })
    }

    /// The protocol the two sides agreed on, once the handshake is done.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// Goes through the handshake. Ready when both sides are set up.
    pub fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.is_handshaking() {
            if let Poll::Ready(Err(error)) = self.poll_send(cx) {
                return Poll::Ready(Err(error));
            }
            if !self.tls.wants_read() {
                // Everything the peer had to send is read: what is left is to send.
                return self.poll_send(cx);
            }
            match self.poll_receive(cx) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.poll_send(cx)
    }

    /// Writes out what TLS has to send, as far as the stream takes it. Ready when nothing is
    /// left.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut Polled { io: &mut *self.io, cx }) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads what the peer sent into TLS. Ready with how many bytes came: none when the peer
    /// has ended the stream.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        match self.tls.read_tls(&mut Polled { io: &mut *self.io, cx }) {
            Ok(read) => Poll::Ready(self.tls.process_new_packets().map(|_| read).map_err(broken)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

impl Stream for TlsStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            match self.tls.reader().read(buffer) {
                // Zero bytes say that the peer has ended its side in the way of TLS.
                Ok(read) => return Poll::Ready(Ok(read)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            // What the handshake wants sent goes out, however far it gets, before more is
            // read.
            if let Poll::Ready(Err(error)) = self.poll_send(cx) {
                return Poll::Ready(Err(error));
            }
            match self.poll_receive(cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            if let Poll::Ready(Err(error)) = self.poll_send(cx) {
                return Poll::Ready(Err(error));
            }
            match self.tls.writer().write(bytes) {
                // TLS holds as much as it will before the handshake is done: more is taken once
                // that is through and what is held is sent.
                Ok(0) if !bytes.is_empty() => match self.poll_handshake(cx) {
                    Poll::Ready(Ok(())) => {}
                    other => return other.map_ok(|()| 0),
                },
                Ok(written) => {
                    if let Poll::Ready(Err(error)) = self.poll_send(cx) {
                        return Poll::Ready(Err(error));
                    }
                    return Poll::Ready(Ok(written));
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tls.writer().flush()?;
        match self.poll_send(cx) {
            Poll::Ready(Ok(())) => self.io.poll_flush(cx),
            other => other,
        }
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            self.tls.send_close_notify();
            self.closing = true;
        }
        match self.poll_send(cx) {
            Poll::Ready(Ok(())) => self.io.poll_close(cx),
            other => other,
        }
    }
}
