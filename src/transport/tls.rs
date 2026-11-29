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
            let sent = self.poll_send(cx);
            if let Poll::Ready(Err(error)) = sent {
                return Poll::Ready(Err(error));
            }
            if !self.tls.wants_read() {
                // rustls reads nothing more while it has something to send: the handshake goes
                // on once that is out. With nothing to send and nothing to read, the peer has
                // ended the connection in the middle of the handshake.
                return match sent {
                    Poll::Pending => Poll::Pending,
                    _ => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                };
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::task::Waker;

    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;
    use crate::sync::{block_on, lock};

    /// How many bytes one direction of the connection holds: far fewer than a handshake sends,
    /// so that writing waits again and again for the other side to read.
    const ROOM: usize = 37;

    /// One direction of a connection inside the program.
    #[derive(Default)]
    struct Pipe {
        bytes: VecDeque<u8>,
        reader: Option<Waker>,
        writer: Option<Waker>,
    }

    /// One end of a connection inside the program, used from a thread of its own. Each write
    /// waits once before it goes through, as on a connection whose buffer the other side
    /// empties the moment after it was full.
    struct End {
        incoming: Arc<Mutex<Pipe>>,
        outgoing: Arc<Mutex<Pipe>>,
        waited: bool,
    }

    impl Stream for End {
        fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
            let mut pipe = lock(&self.incoming);
            if pipe.bytes.is_empty() {
                pipe.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let len = pipe.bytes.len().min(buffer.len());
            for (slot, byte) in buffer.iter_mut().zip(pipe.bytes.drain(..len)) {
                *slot = byte;
            }
            if let Some(writer) = pipe.writer.take() {
                writer.wake();
            }
            Poll::Ready(Ok(len))
        }

        fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            self.waited = !self.waited;
            if self.waited {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut pipe = lock(&self.outgoing);
            let room = ROOM - pipe.bytes.len();
            if room == 0 {
                pipe.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let len = room.min(bytes.len());
            pipe.bytes.extend(&bytes[..len]);
            if let Some(reader) = pipe.reader.take() {
                reader.wake();
            }
            Poll::Ready(Ok(len))
        }

        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn the_handshake_is_through_when_it_says_it_is() {
        let made = rcgen::generate_simple_self_signed(vec!["dns.example".to_owned()]).unwrap();
        let (certificate, key) = (made.cert.der().clone(), PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![certificate.clone()], PrivateKeyDer::Pkcs8(key)).unwrap();
        server.alpn_protocols = vec![b"dot".to_vec()];
        // Past the handshake the server would send tickets, which nobody reads here.
        server.send_tls13_tickets = 0;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = Arc::new(ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth());
        let server = Arc::new(server);
        for _ in 0..200 {
            let (one, other) = (Arc::new(Mutex::new(Pipe::default())), Arc::new(Mutex::new(Pipe::default())));
            let mut serving = TlsStream::server(Box::new(End { incoming: one.clone(), outgoing: other.clone(), waited: false }), server.clone()).unwrap();
            let mut asking = TlsStream::client(Box::new(End { incoming: other, outgoing: one, waited: false }), client.clone(), "dns.example", b"dot").unwrap();
            let thread = std::thread::spawn(move || block_on(std::future::poll_fn(|cx| serving.poll_handshake(cx))).unwrap());
            block_on(std::future::poll_fn(|cx| asking.poll_handshake(cx))).unwrap();
            // Through, the two sides have agreed on the protocol.
            assert!(!asking.tls.is_handshaking());
            assert_eq!(asking.alpn(), Some(&b"dot"[..]));
            thread.join().unwrap();
        }
    }
}
