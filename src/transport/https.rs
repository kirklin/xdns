//! Queries over HTTP/2 (RFC 8484): each query the body of a POST, each answer the body of
//! its response, any number of them under way on one connection.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::Shared;
use h2::client::SendRequest;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::http::{MEDIA_TYPE, age, aged, uri};
use super::{Route, Transports};
use crate::io::Stream;
use crate::sync::{BoxFuture, Limit, lock};
use crate::wire::MAX_MESSAGE;

/// A stream of this library as h2 reads and writes it.
pub(crate) struct TokioIo(pub Box<dyn Stream>);

impl AsyncRead for TokioIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let read = self.0.poll_read(cx, buffer.initialize_unfilled());
        read.map_ok(|read| buffer.advance(read))
    }
}

impl AsyncWrite for TokioIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_close(cx)
    }
}

/// An error of HTTP/2 as an error of the network.
pub(crate) fn broken(error: h2::Error) -> io::Error {
    if error.is_io() {
        return error.into_io().expect("an error that says it is one of the network");
    }
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

/// A connection that is coming about or there, for everyone who asks on it.
type Connecting = Shared<BoxFuture<Result<SendRequest<Bytes>, io::ErrorKind>>>;

/// How many queries are under way to a server over HTTP/2 at a time. A server that guards
/// against floods ends a connection on which many streams are opened before any is answered:
/// thirty-two at a time is well within what the servers in use take.
const AT_A_TIME: usize = 32;

/// The connections to the servers that are asked over HTTP/2.
#[derive(Default)]
pub(crate) struct Pool {
    connections: Mutex<HashMap<Route, Connecting>>,
    /// How many queries are under way to each server.
    limits: Mutex<HashMap<Route, Arc<Limit>>>,
}

impl Pool {
    /// Lets go of every connection.
    pub fn reset(&self) {
        lock(&self.connections).clear();
    }
}

impl Transports {
    /// Asks a query of a server over HTTP/2. The query travels with the identifier zero, so
    /// that caches on the way take equal questions for equal (RFC 8484, section 4.1), and the
    /// answer comes back under the identifier the query came with.
    pub(super) async fn over_https(&self, route: Route, path: &str, mut message: Vec<u8>) -> io::Result<Vec<u8>> {
        if message.len() < 2 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let id = [message[0], message[1]];
        message[..2].fill(0);
        let uri = uri(&route, path)?;
        let message = Bytes::from(message);
        // So many queries are under way to a server at a time; the others wait their turn.
        let limit = lock(&self.https.limits).entry(route.clone()).or_insert_with(|| Limit::new(AT_A_TIME)).clone();
        let _place = limit.take().await;
        // A connection that was there may have been ended by the server: the query is asked
        // once more on a new one.
        let mut answered = self.ask_https(&route, &uri, message.clone()).await;
        if let Err((_, true)) = answered {
            answered = self.ask_https(&route, &uri, message).await;
        }
        let mut answer = answered.map_err(|(error, _)| error)?;
        if answer.len() >= 2 {
            answer[..2].copy_from_slice(&id);
        }
        Ok(answer)
    }

    /// Asks once. With a failure comes whether the connection had been there before, which
    /// makes asking again on a new one worth it.
    async fn ask_https(&self, route: &Route, uri: &http::Uri, message: Bytes) -> Result<Vec<u8>, (io::Error, bool)> {
        let (connecting, kept) = self.https_connection(route).map_err(|error| (error, false))?;
        let forget = |error: io::Error| {
            // Whoever comes next makes a new connection, unless someone has already.
            let mut connections = lock(&self.https.connections);
            if connections.get(route).is_some_and(|other| other.ptr_eq(&connecting)) {
                connections.remove(route);
            }
            (error, kept)
        };
        let sender = connecting.clone().await.map_err(|kind| forget(kind.into()))?;
        let mut sender = sender.ready().await.map_err(|error| forget(broken(error)))?;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri.clone())
            .version(http::Version::HTTP_2)
            .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
            .header(http::header::ACCEPT, MEDIA_TYPE)
            .header(http::header::CONTENT_LENGTH, message.len())
            .body(())
            .map_err(|error| (io::Error::new(io::ErrorKind::InvalidInput, error), false))?;
        let (response, mut body) = sender.send_request(request, false).map_err(|error| forget(broken(error)))?;
        body.send_data(message, true).map_err(|error| forget(broken(error)))?;
        let response = response.await.map_err(|error| forget(broken(error)))?;
        // From here on the server has answered: what fails now is not the connection.
        let answered = async {
            if response.status() != http::StatusCode::OK {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the server answered with the status {}", response.status())));
            }
            let age = age(response.headers());
            let mut body = response.into_body();
            let mut answer = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(broken)?;
                body.flow_control().release_capacity(chunk.len()).map_err(broken)?;
                if answer.len() + chunk.len() > MAX_MESSAGE {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "the response is longer than a message"));
                }
                answer.extend_from_slice(&chunk);
            }
            Ok(aged(answer, age))
        };
        answered.await.map_err(|error| (error, false))
    }

    /// The connection to a server, and whether it was there already.
    fn https_connection(&self, route: &Route) -> io::Result<(Connecting, bool)> {
        let mut connections = lock(&self.https.connections);
        if let Some(connecting) = connections.get(route) {
            return Ok((connecting.clone(), true));
        }
        let connect = self.connect(route, b"h2")?;
        let spawner = self.spawner.clone();
        let connecting: BoxFuture<Result<SendRequest<Bytes>, io::ErrorKind>> = Box::pin(async move {
            let stream = connect.await.map_err(|error| error.kind())?;
            let (sender, connection) = h2::client::handshake(TokioIo(stream)).await.map_err(|error| broken(error).kind())?;
            // The connection lives for as long as someone can ask on it, and carries itself.
            spawner.spawn(Box::pin(async move {
                let _ = connection.await;
            }));
            Ok(sender)
        });
        let connecting = connecting.shared();
        connections.insert(route.clone(), connecting.clone());
        Ok((connecting, false))
    }
}
