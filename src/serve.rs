//! A small server: queries in, responses out, with whatever the program wants in between.
//!
//! [`Server::answer`] is the whole of it and touches no network: it reads a query, has the
//! [`Handler`] of the program answer the question, and writes the response as the rules of
//! the wire want it. The rest of this module brings queries to it from sockets and
//! connections.
//!
//! A [`Resolver`] is a handler that passes every question on to its own servers, which makes
//! a caching forwarder of the two.
//!
//! ```no_run
//! # async fn example() -> std::io::Result<()> {
//! use xdns::io::Runtime;
//! let resolver = xdns::Resolver::builder().spawn()?;
//! let server = xdns::serve::Server::new(resolver);
//! let socket = xdns::io::Tokio.bind_udp("127.0.0.1:5353".parse().unwrap())?;
//! server.serve_udp(socket).await
//! # }
//! ```

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};

use crate::engine::Request;
use crate::error::Error;
use crate::io::{Listener, Runtime, Socket, Stream};
use crate::resolver::Resolver;
use crate::sync::BoxFuture;
use crate::wire::{Edns, EdnsOption, HEADER_LEN, MAX_MESSAGE, Message, Opcode, Question, Rcode, Type, ede, option};

/// The longest response that is sent in a datagram, whatever the client says it takes: what
/// passes every path of the Internet in one piece.
const UDP_MOST: usize = 1232;
/// The longest response in a datagram to a client that says nothing of what it takes (RFC
/// 1035, section 4.2.1).
const UDP_PLAIN: usize = 512;
/// How many questions are being answered at a time for one socket or one connection, together
/// with the responses that wait to be sent; what comes beyond that waits.
const AT_A_TIME: usize = 256;
/// For how long a connection that asks nothing is kept.
const IDLE: Duration = Duration::from_secs(10);
/// How many connections are served at a time unless the server is told otherwise.
const CONNECTIONS: usize = 1024;
/// For how long a listener is left alone after the host had nothing left for a connection.
const PAUSE: Duration = Duration::from_millis(100);

/// How a query reached the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Via {
    /// In a datagram: the response has to fit into one.
    Udp,
    /// On a TCP connection.
    Tcp,
    /// On a connection that is encrypted: responses are padded where the query is.
    Encrypted,
}

/// A query for a handler to answer.
#[derive(Clone, Debug)]
pub struct Query {
    /// The query: one question, and the flags and options the client sent with it.
    pub message: Message,
    /// Who asks.
    pub peer: SocketAddr,
    /// How the query came.
    pub via: Via,
}

impl Query {
    /// The question that is asked.
    pub fn question(&self) -> &Question {
        &self.message.questions[0]
    }

    /// An empty response to the query, for a handler to put its records into.
    pub fn response(&self) -> Message {
        let mut response = Message::response_to(&self.message);
        response.recursion_available = true;
        response
    }
}

/// What a handler does with a query.
#[derive(Clone, Debug)]
pub enum Reply {
    /// Answers with this message. Its identifier, question and OPT record are set by the
    /// server to go with the query; of the OPT record, the options of the message are kept.
    Message(Message),
    /// Answers with this code and no records.
    Code(Rcode),
    /// Does not answer.
    Drop,
}

/// What answers the questions that reach a server.
pub trait Handler: Send + Sync + 'static {
    /// Answers a query.
    fn handle(&self, query: Query) -> BoxFuture<Reply>;
}

impl<F, Fut> Handler for F
where
    F: Fn(Query) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Reply> + Send + 'static,
{
    fn handle(&self, query: Query) -> BoxFuture<Reply> {
        Box::pin(self(query))
    }
}

/// A resolver answers by asking its own servers: the question as it is, with no search domain
/// behind the name. A client that asks for no recursion gets what the resolver knows without
/// asking.
impl Handler for Resolver {
    fn handle(&self, query: Query) -> BoxFuture<Reply> {
        let question = query.question().clone();
        // What the client says of signatures is said to the servers.
        let wants_signatures = query.message.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
        let request = Request::new(question.name, question.kind).class(question.class).rooted().dnssec_ok(wants_signatures).checking_disabled(query.message.checking_disabled);
        let answers: BoxFuture<crate::Result<Vec<crate::Answer>>> = if query.message.recursion_desired {
            Box::pin(self.ask(request))
        } else {
            let known = self.try_ask(&request);
            Box::pin(async move { known })
        };
        Box::pin(async move {
            let mut response = query.response();
            let errors = match answers.await {
                // The client wants no server asked, and the answer is not at hand.
                Err(Error::WouldBlock) => return Reply::Code(Rcode::REFUSED),
                Ok(mut answers) => {
                    let answer = answers.remove(0);
                    response.rcode = answer.rcode;
                    // Whether signatures were checked is told to who wants to know (RFC 6840,
                    // section 5.8).
                    response.authentic_data = answer.authentic && (query.message.authentic_data || query.message.edns.as_ref().is_some_and(|edns| edns.dnssec_ok));
                    (response.answers, response.authorities, response.additionals) = (answer.answers, answer.authorities, answer.additionals);
                    answer.errors
                }
                Err(error) => {
                    response.rcode = Rcode::SERVFAIL;
                    let code = match error {
                        Error::Timeout | Error::NoServers => ede::NO_REACHABLE_AUTHORITY,
                        Error::Network(_) => ede::NETWORK_ERROR,
                        Error::Malformed | Error::Aliases => ede::INVALID_DATA,
                        _ => ede::OTHER,
                    };
                    vec![(code, error.to_string())]
                }
            };
            let options = errors.into_iter().map(|(code, text)| EdnsOption::ExtendedError { code, text }).collect();
            response.edns = Some(Edns { options, ..Edns::default() });
            Reply::Message(response)
        })
    }
}

/// A server: see the [module](self).
#[derive(Clone)]
pub struct Server {
    handler: Arc<dyn Handler>,
    idle: Duration,
    connections: usize,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    /// A server whose questions `handler` answers.
    pub fn new(handler: impl Handler) -> Server {
        Server { handler: Arc::new(handler), idle: IDLE, connections: CONNECTIONS }
    }

    /// The server with another time than ten seconds for which it keeps a connection that
    /// asks nothing. A client that asks is told this time (RFC 7828).
    ///
    /// The same time bounds whatever waits for a client: a connection that takes none of the
    /// responses it was sent for that long is ended, and so is one on which no handshake
    /// comes about in that time; over HTTP, a request whose body takes that long, or whose
    /// response is not taken in that time, is ended.
    pub fn idle(mut self, idle: Duration) -> Server {
        self.idle = idle;
        self
    }

    /// The server with another number than 1024 of connections it serves at a time, for each
    /// listener. Those that come beyond that wait with the system until one of the others
    /// ends.
    pub fn connections(mut self, connections: usize) -> Server {
        self.connections = connections.max(1);
        self
    }

    /// Answers a query: the bytes of the response, or nothing where none is sent.
    ///
    /// What is no query gets no response: bytes too short to be a message, and messages that
    /// are responses themselves. A query that cannot be read is answered that it cannot (RFC
    /// 1035), one for another operation that the server does not carry that out, one for
    /// another version of EDNS that the server knows version 0 (RFC 6891, section 6.1.3).
    /// Everything else goes to the handler, and what it answers is written to go with the
    /// query: under its identifier, with its question, with an OPT record if the query has
    /// one, and over UDP within what the client takes, saying so where records were left out.
    pub fn answer(&self, query: &[u8], peer: SocketAddr, via: Via) -> impl Future<Output = Option<Vec<u8>>> + Send + use<> {
        let (handler, idle) = (self.handler.clone(), self.idle);
        let parsed = receive(query);
        async move {
            let message = match parsed {
                Received::Nothing => return None,
                Received::Refused(response) => return response.encode().ok(),
                Received::Query(message) => message,
            };
            let query = Query { message, peer, via };
            let asked = query.message.clone();
            let response = match handler.handle(query).await {
                Reply::Drop => return None,
                Reply::Code(rcode) => Message { rcode, recursion_available: true, ..Message::response_to(&asked) },
                Reply::Message(response) => response,
            };
            Some(respond(&asked, response, via, idle))
        }
    }

    /// Answers the queries that come to a UDP socket, many at a time, until the socket fails.
    /// While the socket takes no responses, no more queries are read.
    pub fn serve_udp(&self, socket: Box<dyn Socket>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let server = self.clone();
        /// A response and who it goes to.
        type Addressed = (Vec<u8>, SocketAddr);
        let mut answering: FuturesUnordered<BoxFuture<Option<Addressed>>> = FuturesUnordered::new();
        let mut outbox: VecDeque<Addressed> = VecDeque::new();
        let mut buffer = vec![0u8; MAX_MESSAGE];
        poll_fn(move |cx| {
            loop {
                let mut progressed = false;
                while let Some((response, peer)) = outbox.front() {
                    match socket.poll_send_to(cx, response, *peer) {
                        // A response that cannot be sent is lost, as any datagram may be.
                        Poll::Ready(_) => outbox.pop_front(),
                        Poll::Pending => break,
                    };
                }
                while let Poll::Ready(Some(answered)) = answering.poll_next_unpin(cx) {
                    outbox.extend(answered);
                    progressed = true;
                }
                while answering.len() + outbox.len() < AT_A_TIME {
                    match socket.poll_recv_from(cx, &mut buffer) {
                        Poll::Ready(Ok((len, peer))) => {
                            let answer = server.answer(&buffer[..len], peer, Via::Udp);
                            answering.push(Box::pin(async move { answer.await.map(|response| (response, peer)) }));
                            progressed = true;
                        }
                        // What a datagram to a peer that is gone leaves behind says nothing
                        // about the socket.
                        Poll::Ready(Err(error)) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => progressed = true,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => break,
                    }
                }
                if !progressed {
                    return Poll::Pending;
                }
            }
        })
    }

    /// Takes the connections that come to a listener and answers the queries on them, until
    /// the listener fails. `runtime` gives the timers that end idle connections.
    pub fn serve_tcp(&self, listener: Box<dyn Listener>, runtime: Arc<dyn Runtime>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let server = self.clone();
        Server::accept(listener, runtime.clone(), self.connections, move |stream, peer| server.serve_stream(stream, peer, Via::Tcp, runtime.clone()))
    }

    /// Answers the queries on one connection: each behind two bytes that say how long it is,
    /// any number under way at once, each response sent when it is ready (RFC 7766). Ends
    /// when the peer ends the connection, or when for as long as the server keeps an idle
    /// connection nothing went over it while the server waited for nothing of its own: the
    /// peer asked nothing, or took nothing of what it was answered. Ending it, the peer is
    /// told so, and has as long again to take that.
    pub fn serve_stream(&self, mut stream: Box<dyn Stream>, peer: SocketAddr, via: Via, runtime: Arc<dyn Runtime>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let server = self.clone();
        let mut answering: FuturesUnordered<BoxFuture<Option<Vec<u8>>>> = FuturesUnordered::new();
        let mut outbox: VecDeque<Vec<u8>> = VecDeque::new();
        let (mut read, mut chunk, mut written, mut unflushed, mut ended) = (Vec::<u8>::new(), vec![0u8; 16 * 1024], 0usize, false, false);
        let (mut idle, mut closing): (Option<BoxFuture<()>>, bool) = (None, false);
        // Whether the bytes that were read hold a whole query.
        let whole = |read: &[u8]| read.len() >= 2 && read.len() >= 2 + usize::from(u16::from_be_bytes([read[0], read[1]]));
        poll_fn(move |cx: &mut Context<'_>| {
            loop {
                if closing {
                    if let Poll::Ready(closed) = stream.poll_close(cx) {
                        return Poll::Ready(closed);
                    }
                    // A peer that does not take what ends the connection has it ended all the
                    // same: the stream is let go of.
                    let timer = idle.get_or_insert_with(|| runtime.sleep(server.idle));
                    return if timer.as_mut().poll(cx).is_ready() { Poll::Ready(Ok(())) } else { Poll::Pending };
                }
                // What went over the connection.
                let mut moved = false;
                let mut progressed = false;
                while let Poll::Ready(Some(answered)) = answering.poll_next_unpin(cx) {
                    if let Some(response) = answered {
                        let mut framed = Vec::with_capacity(2 + response.len());
                        framed.extend_from_slice(&(response.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&response);
                        outbox.push_back(framed);
                    }
                    progressed = true;
                }
                while let Some(response) = outbox.front() {
                    match stream.poll_write(cx, &response[written..]) {
                        Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                        // Once what moves has stopped moving, the loop goes round once more to
                        // start the time the connection is kept.
                        Poll::Ready(Ok(more)) => {
                            (written, unflushed, moved, progressed) = (written + more, true, true, true);
                            if written == response.len() {
                                outbox.pop_front();
                                written = 0;
                            }
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => break,
                    }
                }
                if unflushed && outbox.is_empty() {
                    match stream.poll_flush(cx) {
                        Poll::Ready(Ok(())) => unflushed = false,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {}
                    }
                }
                // The queries that were read are answered as far as there is room, and more is
                // read only while there is room and no whole query waits.
                let mut at = 0;
                while answering.len() + outbox.len() < AT_A_TIME
                    && let Some(length) = read.get(at..at + 2)
                {
                    let end = at + 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
                    let Some(query) = read.get(at + 2..end) else { break };
                    answering.push(Box::pin(server.answer(query, peer, via)));
                    (at, progressed) = (end, true);
                }
                read.drain(..at);
                while !ended && answering.len() + outbox.len() < AT_A_TIME && !whole(&read) {
                    match stream.poll_read(cx, &mut chunk) {
                        Poll::Ready(Ok(0)) => ended = true,
                        Poll::Ready(Ok(len)) => {
                            read.extend_from_slice(&chunk[..len]);
                            (moved, progressed) = (true, true);
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => break,
                    }
                }
                if ended && answering.is_empty() && outbox.is_empty() && !unflushed {
                    // The peer asks nothing more, and everything it asked is answered.
                    (closing, idle) = (true, None);
                    continue;
                }
                if moved || !answering.is_empty() {
                    idle = None;
                } else if idle.get_or_insert_with(|| runtime.sleep(server.idle)).as_mut().poll(cx).is_ready() {
                    (closing, idle) = (true, None);
                    continue;
                }
                if !progressed {
                    return Poll::Pending;
                }
            }
        })
    }

    /// Takes whatever comes to a listener, and runs what `serve` makes of each connection,
    /// `connections` at a time at most, until the listener fails. A connection that fails
    /// takes nobody else with it. When the host has nothing left for another connection, the
    /// listener is left alone for a moment, and takes connections again after that.
    fn accept<F>(mut listener: Box<dyn Listener>, runtime: Arc<dyn Runtime>, connections: usize, serve: impl Fn(Box<dyn Stream>, SocketAddr) -> F + Send) -> impl Future<Output = io::Result<()>> + Send
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut serving: FuturesUnordered<BoxFuture<()>> = FuturesUnordered::new();
        let mut pause: Option<BoxFuture<()>> = None;
        poll_fn(move |cx| {
            loop {
                let mut progressed = false;
                while let Poll::Ready(Some(())) = serving.poll_next_unpin(cx) {
                    progressed = true;
                }
                if let Some(timer) = &mut pause {
                    if timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    pause = None;
                }
                while serving.len() < connections {
                    match listener.poll_accept(cx) {
                        Poll::Ready(Ok((stream, peer))) => {
                            let served = serve(stream, peer);
                            serving.push(Box::pin(async move {
                                let _ = served.await;
                            }));
                            progressed = true;
                        }
                        // A connection that was gone before it was taken says nothing about the
                        // listener.
                        Poll::Ready(Err(error)) if matches!(error.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) => {}
                        Poll::Ready(Err(error)) if exhausted(&error) => {
                            pause = Some(runtime.sleep(PAUSE));
                            progressed = true;
                            break;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => break,
                    }
                }
                if !progressed {
                    return Poll::Pending;
                }
            }
        })
    }

    /// Takes the connections that come to a listener, and answers the queries on them under
    /// TLS (RFC 7858), until the listener fails. `config` holds the certificate of the
    /// server; the protocol it offers is set here.
    #[cfg(feature = "dot")]
    pub fn serve_tls(&self, listener: Box<dyn Listener>, config: Arc<rustls::ServerConfig>, runtime: Arc<dyn Runtime>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let server = self.clone();
        let mut config = (*config).clone();
        config.alpn_protocols = vec![b"dot".to_vec()];
        let config = Arc::new(config);
        // The handshake happens as the stream is read and written: a peer that sends nothing
        // for it is a peer that asks nothing.
        Server::accept(listener, runtime.clone(), self.connections, move |stream, peer| {
            let (server, config, runtime) = (server.clone(), config.clone(), runtime.clone());
            async move {
                let stream = crate::transport::tls::TlsStream::server(stream, config)?;
                server.serve_stream(Box::new(stream), peer, Via::Encrypted, runtime).await
            }
        })
    }

    /// Takes the connections that come to a listener, and answers the queries that come over
    /// HTTP/2 on them (RFC 8484), until the listener fails: in the body of a POST, or in the
    /// `dns` parameter of a GET, to the path `path`, which servers have at `/dns-query`.
    #[cfg(feature = "doh")]
    pub fn serve_https(&self, listener: Box<dyn Listener>, config: Arc<rustls::ServerConfig>, path: &str, runtime: Arc<dyn Runtime>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let server = self.clone();
        let mut config = (*config).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let (config, path): (Arc<rustls::ServerConfig>, Arc<str>) = (Arc::new(config), Arc::from(path));
        Server::accept(listener, runtime.clone(), self.connections, move |stream, peer| {
            let (server, config, path, runtime) = (server.clone(), config.clone(), path.clone(), runtime.clone());
            async move {
                let stream = crate::transport::tls::TlsStream::server(stream, config)?;
                http::serve(server, Box::new(stream), peer, path, runtime).await
            }
        })
    }
}

/// Queries over HTTP/2, as a server takes them.
#[cfg(feature = "doh")]
mod http {
    use ::http::{HeaderValue, Method, Request, Response, StatusCode, header};
    use bytes::Bytes;
    use h2::RecvStream;
    use h2::server::SendResponse;

    use super::*;
    use crate::transport::http::MEDIA_TYPE;
    use crate::transport::https::{TokioIo, broken};
    use crate::transport::within;
    use crate::wire::Data;

    /// Answers the requests on one connection, as many at a time as the server answers on a
    /// connection, until the peer ends it or nothing was asked on it for as long as the server
    /// keeps a connection. The handshake has that long to come about too.
    pub(super) async fn serve(server: Server, stream: Box<dyn Stream>, peer: SocketAddr, path: Arc<str>, runtime: Arc<dyn Runtime>) -> io::Result<()> {
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(AT_A_TIME as u32);
        let handshake = async { builder.handshake::<_, Bytes>(TokioIo(stream)).await.map_err(broken) };
        let mut connection = within(&*runtime, server.idle, handshake).await?;
        let mut answering: FuturesUnordered<BoxFuture<()>> = FuturesUnordered::new();
        let mut timer: Option<BoxFuture<()>> = None;
        let mut closing = false;
        poll_fn(|cx| {
            loop {
                match connection.poll_accept(cx) {
                    Poll::Ready(Some(Ok((request, respond)))) => {
                        answering.push(Box::pin(answer(server.clone(), request, respond, peer, path.clone(), runtime.clone())));
                        if !closing {
                            timer = None;
                        }
                    }
                    Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(broken(error))),
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Pending => break,
                }
            }
            while let Poll::Ready(Some(())) = answering.poll_next_unpin(cx) {}
            if !answering.is_empty() && !closing {
                timer = None;
                return Poll::Pending;
            }
            if timer.get_or_insert_with(|| runtime.sleep(server.idle)).as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            // Once the peer was told to open no more streams, it has as long again to be through
            // with those that are open: then the connection ends whatever is open.
            if closing {
                return Poll::Ready(Ok(()));
            }
            connection.graceful_shutdown();
            (closing, timer) = (true, None);
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    /// The status alone, for a request that is no query.
    fn refuse(mut respond: SendResponse<Bytes>, status: StatusCode) {
        let response = Response::builder().status(status).body(()).expect("a response of a status alone");
        let _ = respond.send_response(response, true);
    }

    /// Whether a value of `Content-Type` names the media type of a message of the DNS: the type
    /// and its subtype without regard to case, with whatever parameters (RFC 9110, section
    /// 8.3.1).
    fn names_media_type(value: &HeaderValue) -> bool {
        let Ok(value) = value.to_str() else { return false };
        value.split(';').next().is_some_and(|kind| kind.trim().eq_ignore_ascii_case(MEDIA_TYPE))
    }

    /// Answers one request. The client has as long as the server keeps an idle connection to
    /// send the body of the request, and as long again to take the response.
    async fn answer(server: Server, request: Request<RecvStream>, mut respond: SendResponse<Bytes>, peer: SocketAddr, path: Arc<str>, runtime: Arc<dyn Runtime>) {
        if request.uri().path() != &*path {
            return refuse(respond, StatusCode::NOT_FOUND);
        }
        let query = match *request.method() {
            Method::POST => {
                if !request.headers().get(header::CONTENT_TYPE).is_some_and(names_media_type) {
                    return refuse(respond, StatusCode::UNSUPPORTED_MEDIA_TYPE);
                }
                let mut body = request.into_body();
                let read = async {
                    let mut query = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.map_err(broken)?;
                        let _ = body.flow_control().release_capacity(chunk.len());
                        if query.len() + chunk.len() > MAX_MESSAGE {
                            return Ok(None);
                        }
                        query.extend_from_slice(&chunk);
                    }
                    Ok(Some(query))
                };
                match within(&*runtime, server.idle, read).await {
                    Ok(Some(query)) => query,
                    Ok(None) => return refuse(respond, StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => return respond.send_reset(h2::Reason::CANCEL),
                }
            }
            Method::GET => {
                let encoded = request.uri().query().and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("dns=")));
                match encoded.and_then(decode) {
                    Some(query) => query,
                    None => return refuse(respond, StatusCode::BAD_REQUEST),
                }
            }
            _ => return refuse(respond, StatusCode::METHOD_NOT_ALLOWED),
        };
        let Some(response) = server.answer(&query, peer, Via::Encrypted).await else {
            // A query that gets no answer: the stream is ended without one.
            return respond.send_reset(h2::Reason::CANCEL);
        };
        let mut head = Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, MEDIA_TYPE).header(header::CONTENT_LENGTH, response.len());
        // Whoever keeps the response on the way keeps it no longer than its records hold
        // (RFC 8484, section 5.1).
        if let Some(seconds) = freshness(&response) {
            head = head.header(header::CACHE_CONTROL, HeaderValue::from_str(&format!("max-age={seconds}")).expect("a number in a header"));
        }
        let Ok(mut body) = respond.send_response(head.body(()).expect("a response with three headers"), false) else { return };
        // The response goes out as the client gives room for it: what it does not take is not
        // kept waiting beyond that.
        let mut rest = Bytes::from(response);
        let send = async {
            while !rest.is_empty() {
                body.reserve_capacity(rest.len());
                match poll_fn(|cx| body.poll_capacity(cx)).await {
                    Some(Ok(0)) => {}
                    Some(Ok(room)) => {
                        let part = rest.split_to(room.min(rest.len()));
                        body.send_data(part, rest.is_empty()).map_err(broken)?;
                    }
                    Some(Err(error)) => return Err(broken(error)),
                    None => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            }
            Ok(())
        };
        if within(&*runtime, server.idle, send).await.is_err() {
            body.send_reset(h2::Reason::CANCEL);
        }
    }

    /// For how many seconds a response holds: as long as the shortest-lived record of its
    /// answer, or without an answer as long as the start of the zone says the absence does.
    fn freshness(response: &[u8]) -> Option<u32> {
        let message = Message::parse(response).ok()?;
        message.answers.iter().map(|record| record.ttl).min().or_else(|| {
            message.authorities.iter().find_map(|record| match &record.data {
                Data::Soa(start) => Some(record.ttl.min(start.minimum)),
                _ => None,
            })
        })
    }

    /// The bytes that a text in base64 with the alphabet for URLs stands for, without padding
    /// (RFC 4648, section 5; RFC 8484, section 6).
    pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
        let value = |digit: u8| match digit {
            b'A'..=b'Z' => Some(digit - b'A'),
            b'a'..=b'z' => Some(digit - b'a' + 26),
            b'0'..=b'9' => Some(digit - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        };
        let digits = text.as_bytes();
        // One digit alone holds less than a byte.
        if digits.len() % 4 == 1 {
            return None;
        }
        let mut bytes = Vec::with_capacity(digits.len() * 3 / 4);
        for group in digits.chunks(4) {
            let mut bits = 0u32;
            for digit in group {
                bits = bits << 6 | u32::from(value(*digit)?);
            }
            bits <<= 6 * (4 - group.len());
            // The bits that no byte takes are zero in a text that was written by the rules.
            if bits.to_be_bytes()[group.len()..].iter().any(|rest| *rest != 0) {
                return None;
            }
            bytes.extend_from_slice(&bits.to_be_bytes()[1..group.len()]);
        }
        Some(bytes)
    }
}

/// Whether an error of a listener says that the host has nothing left for another connection
/// at the moment: no descriptor, no buffer or no memory. The listener itself is fine.
fn exhausted(error: &io::Error) -> bool {
    #[cfg(unix)]
    let codes = [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM];
    #[cfg(windows)]
    let codes = [windows_sys::Win32::Networking::WinSock::WSAEMFILE, windows_sys::Win32::Networking::WinSock::WSAENOBUFS];
    #[cfg(not(any(unix, windows)))]
    let codes: [i32; 0] = [];
    error.kind() == io::ErrorKind::OutOfMemory || error.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// What bytes that reached the server are.
enum Received {
    /// Nothing to answer.
    Nothing,
    /// A query that is refused without asking the handler, with the response that says so.
    Refused(Message),
    /// A query for the handler.
    Query(Message),
}

/// Reads what reached the server.
fn receive(bytes: &[u8]) -> Received {
    if bytes.len() < HEADER_LEN || bytes[2] & 0x80 != 0 {
        return Received::Nothing;
    }
    let refused = |query: &Message, rcode: Rcode| {
        let mut response = Message { rcode, ..Message::response_to(query) };
        // A query of several questions is refused without them: so the refusal fits into the
        // smallest datagram, whatever the query was.
        response.questions = query.question().cloned().into_iter().collect();
        // The code of a refusal that only an OPT record can carry needs one.
        response.edns = (query.edns.is_some() || rcode.0 > 15).then(Edns::default);
        Received::Refused(response)
    };
    let query = match Message::parse(bytes) {
        Ok(query) => query,
        Err(_) => {
            // What can be said of a message that cannot be read: its identifier, its
            // operation, and that it asked for recursion.
            let mut unread = Message::query(Question::new(crate::wire::Name::root(), Type::A));
            (unread.id, unread.opcode, unread.recursion_desired) = (u16::from_be_bytes([bytes[0], bytes[1]]), Opcode(bytes[2] >> 3 & 0xf), bytes[2] & 1 != 0);
            unread.questions.clear();
            return refused(&unread, Rcode::FORMERR);
        }
    };
    if query.opcode != Opcode::QUERY {
        return refused(&query, Rcode::NOTIMP);
    }
    if query.edns.as_ref().is_some_and(|edns| edns.version != 0) {
        return refused(&query, Rcode::BADVERS);
    }
    match query.question().map(|question| question.kind) {
        None | Some(Type::OPT) => refused(&query, Rcode::FORMERR),
        // Zone transfers are for the servers of a zone.
        Some(Type::AXFR | Type::IXFR) => refused(&query, Rcode::REFUSED),
        Some(_) => Received::Query(query),
    }
}

/// Writes the response of a handler so that it goes with the query. `idle` is for how long
/// the server keeps a connection that asks nothing.
fn respond(query: &Message, mut response: Message, via: Via, idle: Duration) -> Vec<u8> {
    (response.id, response.response, response.opcode, response.questions) = (query.id, true, query.opcode, query.questions.clone());
    (response.recursion_desired, response.checking_disabled) = (query.recursion_desired, query.checking_disabled);
    // A client that sent no OPT record gets none (RFC 6891, section 7), and with it no code
    // that needs one.
    let options = response.edns.take().map(|edns| edns.options).unwrap_or_default();
    response.edns = query.edns.as_ref().map(|asked| {
        let mut options = options;
        // How long the connection is kept is told to a client that asks (RFC 7828).
        if asked.option(option::KEEPALIVE).is_some() && via != Via::Udp && !options.iter().any(|option| option.code() == option::KEEPALIVE) {
            options.push(EdnsOption::KeepAlive(Some(u16::try_from(idle.as_millis() / 100).unwrap_or(u16::MAX))));
        }
        Edns { udp_size: UDP_MOST as u16, dnssec_ok: asked.dnssec_ok, options, ..Edns::default() }
    });
    if response.edns.is_none() && response.rcode.0 > 15 {
        response.rcode = Rcode::SERVFAIL;
    }
    let limit = match (via, &query.edns) {
        (Via::Udp, Some(asked)) => usize::from(asked.udp_size).clamp(UDP_PLAIN, UDP_MOST),
        (Via::Udp, None) => UDP_PLAIN,
        _ => MAX_MESSAGE,
    };
    // A response to a padded query on an encrypted connection is padded to a multiple of 468
    // bytes (RFC 8467, section 4.2).
    let padded = via == Via::Encrypted && query.edns.as_ref().is_some_and(|asked| asked.option(option::PADDING).is_some());
    let written = match response.encode_padded(if padded { 468 } else { 0 }) {
        Ok(bytes) if bytes.len() <= limit => Ok(bytes),
        _ => response.encode_within(limit),
    };
    // A response that cannot be written at all leaves the failure of the server to say.
    written.unwrap_or_else(|_| {
        let failure = Message { rcode: Rcode::SERVFAIL, recursion_available: response.recursion_available, ..Message::response_to(query) };
        failure.encode().expect("a response without records")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::block_on;
    use crate::wire::{Data, Name, Record};

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn peer() -> SocketAddr {
        "192.0.2.9:4242".parse().unwrap()
    }

    /// A server that answers every question with one address.
    fn addressing() -> Server {
        Server::new(|query: Query| async move {
            let mut response = query.response();
            response.answers.push(Record::new(query.question().name.clone(), 300, Data::A("192.0.2.1".parse().unwrap())));
            // What a handler sets of these is replaced by what goes with the query.
            response.id = response.id.wrapping_add(1);
            response.questions.clear();
            Reply::Message(response)
        })
    }

    fn query(edns: Option<Edns>) -> Message {
        let mut query = Message::query(Question::new(name("www.example"), Type::A));
        (query.id, query.edns) = (0x4321, edns);
        query
    }

    fn answered(server: &Server, query: &Message, via: Via) -> (Vec<u8>, Message) {
        let bytes = block_on(server.answer(&query.encode().unwrap(), peer(), via)).unwrap();
        let message = Message::parse(&bytes).unwrap();
        (bytes, message)
    }

    #[test]
    fn a_response_goes_with_its_query() {
        let server = addressing();
        let asked = query(None);
        let (_, response) = answered(&server, &asked, Via::Udp);
        assert_eq!((response.id, &response.questions, response.answers.len(), &response.edns), (0x4321, &asked.questions, 1, &None));
        assert!(response.response && response.recursion_desired && response.recursion_available && !response.checking_disabled);
        // What the client says of signatures is said back.
        let mut wants = query(Some(Edns { dnssec_ok: true, udp_size: 4096, ..Edns::default() }));
        wants.checking_disabled = true;
        let (_, response) = answered(&server, &wants, Via::Udp);
        assert_eq!(response.edns, Some(Edns { dnssec_ok: true, udp_size: 1232, ..Edns::default() }));
        assert!(response.checking_disabled);
    }

    #[test]
    fn a_response_to_a_padded_query_is_padded_on_an_encrypted_connection_alone() {
        let server = addressing();
        let padded = query(Some(Edns { options: vec![EdnsOption::Padding(7)], ..Edns::default() }));
        let (bytes, response) = answered(&server, &padded, Via::Encrypted);
        assert_eq!(bytes.len(), 468);
        assert!(matches!(response.edns.unwrap().options.as_slice(), [EdnsOption::Padding(_)]));
        for via in [Via::Udp, Via::Tcp] {
            let (bytes, response) = answered(&server, &padded, via);
            assert!(bytes.len() < 100 && response.edns.unwrap().options.is_empty(), "{via:?}");
        }
        let (bytes, _) = answered(&server, &query(Some(Edns::default())), Via::Encrypted);
        assert!(bytes.len() < 100);
    }

    #[test]
    fn a_client_that_asks_is_told_how_long_its_connection_is_kept() {
        let server = addressing().idle(Duration::from_secs(30));
        let asks = query(Some(Edns { options: vec![EdnsOption::KeepAlive(None)], ..Edns::default() }));
        for via in [Via::Tcp, Via::Encrypted] {
            assert_eq!(answered(&server, &asks, via).1.edns.unwrap().options, [EdnsOption::KeepAlive(Some(300))], "{via:?}");
        }
        // A datagram is no connection.
        assert!(answered(&server, &asks, Via::Udp).1.edns.unwrap().options.is_empty());
        assert!(answered(&server, &query(Some(Edns::default())), Via::Tcp).1.edns.unwrap().options.is_empty());
    }

    #[test]
    fn what_is_no_query_is_not_handed_to_the_handler() {
        let server = Server::new(|_: Query| async { unreachable!("a handler that is never asked") });
        let ask = |bytes: &[u8]| block_on(server.answer(bytes, peer(), Via::Udp)).map(|bytes| Message::parse(&bytes).unwrap());
        assert!(ask(b"").is_none() && ask(&[0; 11]).is_none());
        let mut response = query(None);
        response.response = true;
        assert!(ask(&response.encode().unwrap()).is_none());
        // Twelve bytes of a header that announces a question that is not there.
        let unread = ask(&[0xab, 0xcd, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!((unread.id, unread.rcode, unread.recursion_desired, unread.questions.len()), (0xabcd, Rcode::FORMERR, true, 0));
        let mut status = query(None);
        status.opcode = Opcode::STATUS;
        assert_eq!(ask(&status.encode().unwrap()).unwrap().rcode, Rcode::NOTIMP);
        let mut none = query(None);
        none.questions.clear();
        assert_eq!(ask(&none.encode().unwrap()).unwrap().rcode, Rcode::FORMERR);
        let mut opt = query(None);
        opt.questions[0].kind = Type::OPT;
        assert_eq!(ask(&opt.encode().unwrap()).unwrap().rcode, Rcode::FORMERR);
        let mut transfer = query(None);
        transfer.questions[0].kind = Type::IXFR;
        assert_eq!(ask(&transfer.encode().unwrap()).unwrap().rcode, Rcode::REFUSED);
        let newer = ask(&query(Some(Edns { version: 2, ..Edns::default() })).encode().unwrap()).unwrap();
        assert_eq!((newer.rcode, newer.edns.map(|edns| edns.version)), (Rcode::BADVERS, Some(0)));
    }

    #[test]
    fn a_response_that_cannot_be_written_becomes_a_failure_of_the_server() {
        let server = Server::new(|query: Query| async move {
            let mut response = query.response();
            // Text that no record carries.
            response.answers.push(Record::new(query.question().name.clone(), 300, Data::Txt(crate::wire::Txt(Vec::new()))));
            Reply::Message(response)
        });
        let (_, response) = answered(&server, &query(None), Via::Tcp);
        assert_eq!((response.rcode, response.answers.len()), (Rcode::SERVFAIL, 0));
    }

    #[test]
    fn a_refusal_fits_into_the_smallest_datagram_whatever_the_query() {
        let server = Server::new(|_: Query| async { unreachable!("a handler that is never asked") });
        let mut many = query(Some(Edns::default()));
        many.questions = (0..300).map(|index| Question::new(name(&format!("{index}.a-name-that-takes-room.example")), Type::A)).collect();
        assert!(many.encode().unwrap().len() > UDP_MOST);
        for (opcode, rcode) in [(Opcode::QUERY, Rcode::FORMERR), (Opcode::STATUS, Rcode::NOTIMP)] {
            many.opcode = opcode;
            let bytes = block_on(server.answer(&many.encode().unwrap(), peer(), Via::Udp)).unwrap();
            let response = Message::parse(&bytes).unwrap();
            assert!(bytes.len() <= UDP_PLAIN, "{}", bytes.len());
            assert_eq!((response.id, response.rcode, response.questions.len()), (0x4321, rcode, 0));
        }
        // The one question of a query is said back.
        let mut status = query(None);
        status.opcode = Opcode::STATUS;
        let response = Message::parse(&block_on(server.answer(&status.encode().unwrap(), peer(), Via::Udp)).unwrap()).unwrap();
        assert_eq!((response.rcode, &response.questions), (Rcode::NOTIMP, &status.questions));
    }

    /// A connection on which the peer asks nothing, and which takes `stubborn` tries before it
    /// is closed: none, for one whose peer never takes what ends it.
    #[cfg(feature = "async-io")]
    struct Slow {
        stubborn: Option<usize>,
    }

    #[cfg(feature = "async-io")]
    impl Stream for Slow {
        fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_write(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut self.stubborn {
                Some(0) => return Poll::Ready(Ok(())),
                Some(tries) => {
                    *tries -= 1;
                    cx.waker().wake_by_ref();
                }
                None => {}
            }
            Poll::Pending
        }
    }

    /// A connection on which the peer asks one question and then nothing, and which has no room
    /// for what is written until a moment after the first write.
    #[cfg(feature = "async-io")]
    struct Once {
        query: Option<Vec<u8>>,
        room: Arc<std::sync::atomic::AtomicBool>,
        asked: bool,
    }

    #[cfg(feature = "async-io")]
    impl Stream for Once {
        fn poll_read(&mut self, _: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
            let Some(query) = self.query.take() else { return Poll::Pending };
            buffer[..query.len()].copy_from_slice(&query);
            Poll::Ready(Ok(query.len()))
        }

        fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            use std::sync::atomic::Ordering;
            if self.room.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(bytes.len()));
            }
            if !std::mem::replace(&mut self.asked, true) {
                let (room, waker) = (self.room.clone(), cx.waker().clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(10));
                    room.store(true, Ordering::SeqCst);
                    waker.wake();
                });
            }
            Poll::Pending
        }

        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(feature = "async-io")]
    #[test]
    fn a_connection_is_ended_when_idle_after_its_last_response_went_out_late() {
        let message = query(None).encode().unwrap();
        let framed = [&(message.len() as u16).to_be_bytes()[..], &message].concat();
        let served = addressing().idle(Duration::from_millis(50)).serve_stream(Box::new(Once { query: Some(framed), room: Default::default(), asked: false }), peer(), Via::Tcp, Arc::new(crate::io::AsyncIo));
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(async_io::block_on(served).is_ok()).unwrap());
        assert_eq!(ended.recv_timeout(Duration::from_secs(2)), Ok(true));
    }

    #[cfg(feature = "async-io")]
    #[test]
    fn a_connection_that_takes_its_time_to_close_is_closed_once() {
        let runtime: Arc<dyn Runtime> = Arc::new(crate::io::AsyncIo);
        let server = addressing().idle(Duration::from_millis(50));
        let served = server.serve_stream(Box::new(Slow { stubborn: Some(3) }), peer(), Via::Tcp, runtime.clone());
        assert!(async_io::block_on(served).is_ok());
        // One whose peer never takes the end is let go of after as long again.
        let started = std::time::Instant::now();
        let served = server.serve_stream(Box::new(Slow { stubborn: None }), peer(), Via::Tcp, runtime);
        assert!(async_io::block_on(served).is_ok());
        assert!(started.elapsed() >= Duration::from_millis(100), "{:?}", started.elapsed());
    }
}

#[cfg(all(test, feature = "doh", feature = "tokio"))]
mod http_tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::task::Waker;

    use ::http::{Method, Request, StatusCode, header};
    use bytes::Bytes;

    use super::http::decode;
    use super::*;
    use crate::io::Tokio;
    use crate::sync::lock;
    use crate::transport::http::MEDIA_TYPE;
    use crate::transport::https::TokioIo;
    use crate::wire::{Data, Name, Record};

    /// One direction of a connection inside the program.
    #[derive(Default)]
    struct Pipe {
        bytes: VecDeque<u8>,
        closed: bool,
        reader: Option<Waker>,
    }

    /// One end of a connection inside the program: what is written here is read at the other
    /// end.
    struct End {
        incoming: Arc<Mutex<Pipe>>,
        outgoing: Arc<Mutex<Pipe>>,
    }

    fn connection() -> (End, End) {
        let (one, other) = (Arc::new(Mutex::new(Pipe::default())), Arc::new(Mutex::new(Pipe::default())));
        (End { incoming: one.clone(), outgoing: other.clone() }, End { incoming: other, outgoing: one })
    }

    impl Stream for End {
        fn poll_read(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
            let mut pipe = lock(&self.incoming);
            if pipe.bytes.is_empty() && !pipe.closed {
                pipe.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let len = pipe.bytes.len().min(buffer.len());
            for (slot, byte) in buffer.iter_mut().zip(pipe.bytes.drain(..len)) {
                *slot = byte;
            }
            Poll::Ready(Ok(len))
        }

        fn poll_write(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            let mut pipe = lock(&self.outgoing);
            pipe.bytes.extend(bytes);
            if let Some(reader) = pipe.reader.take() {
                reader.wake();
            }
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut pipe = lock(&self.outgoing);
            pipe.closed = true;
            if let Some(reader) = pipe.reader.take() {
                reader.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for End {
        fn drop(&mut self) {
            let mut pipe = lock(&self.outgoing);
            pipe.closed = true;
            if let Some(reader) = pipe.reader.take() {
                reader.wake();
            }
        }
    }

    /// A server that answers every question with one address, except for the name
    /// `silent.example`, which it does not answer.
    fn addressing(idle: Duration) -> Server {
        Server::new(|query: Query| async move {
            if query.question().name == "silent.example".parse::<Name>().unwrap() {
                return Reply::Drop;
            }
            assert_eq!(query.via, Via::Encrypted);
            let mut response = query.response();
            response.answers.push(Record::new(query.question().name.clone(), 120, Data::A("192.0.2.1".parse().unwrap())));
            Reply::Message(response)
        })
        .idle(idle)
    }

    /// The server over HTTP/2 on one end of a connection inside the program, running.
    fn served(idle: Duration, end: End) -> tokio::task::JoinHandle<io::Result<()>> {
        tokio::spawn(http::serve(addressing(idle), Box::new(end), "192.0.2.9:4242".parse().unwrap(), Arc::from("/dns-query"), Arc::new(Tokio)))
    }

    /// A server over HTTP/2 on a connection inside the program, and what a client sends
    /// requests with.
    async fn serving(idle: Duration) -> h2::client::SendRequest<Bytes> {
        let (client, end) = connection();
        served(idle, end);
        let (sender, carried) = h2::client::handshake(TokioIo(Box::new(client))).await.unwrap();
        tokio::spawn(async move {
            let _ = carried.await;
        });
        sender
    }

    fn question(text: &str) -> Vec<u8> {
        Message::query(Question::new(text.parse().unwrap(), Type::A)).encode().unwrap()
    }

    /// Sends a request, with a body if it has one, and gives the status, the headers and the
    /// body of the response.
    async fn send(sender: &h2::client::SendRequest<Bytes>, request: Request<()>, body: Option<Vec<u8>>) -> Result<(StatusCode, ::http::HeaderMap, Vec<u8>), h2::Error> {
        let mut sender = sender.clone().ready().await?;
        let (response, mut stream) = sender.send_request(request, body.is_none())?;
        if let Some(body) = body {
            stream.send_data(Bytes::from(body), true)?;
        }
        let response = response.await?;
        let (status, headers) = (response.status(), response.headers().clone());
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            body.flow_control().release_capacity(chunk.len())?;
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, headers, bytes))
    }

    fn post(path: &str, kind: &str) -> Request<()> {
        Request::builder().method(Method::POST).uri(format!("https://dns.example{path}")).header(header::CONTENT_TYPE, kind).body(()).unwrap()
    }

    fn get(path_and_query: &str) -> Request<()> {
        Request::builder().method(Method::GET).uri(format!("https://dns.example{path_and_query}")).body(()).unwrap()
    }

    /// Bytes in base64 with the alphabet for URLs, without padding.
    fn encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut text = String::new();
        for chunk in bytes.chunks(3) {
            let bits = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
            for index in 0..=chunk.len() {
                text.push(ALPHABET[(bits >> (18 - 6 * index) & 0x3f) as usize] as char);
            }
        }
        text
    }

    #[tokio::test]
    async fn a_query_comes_in_the_body_of_a_post_or_in_the_address_of_a_get() {
        let sender = serving(Duration::from_secs(10)).await;
        let (status, headers, body) = send(&sender, post("/dns-query", MEDIA_TYPE), Some(question("www.example"))).await.unwrap();
        assert_eq!((status, headers[header::CONTENT_TYPE].to_str().unwrap(), headers[header::CACHE_CONTROL].to_str().unwrap()), (StatusCode::OK, MEDIA_TYPE, "max-age=120"));
        assert_eq!(headers[header::CONTENT_LENGTH].to_str().unwrap(), body.len().to_string());
        assert_eq!(Message::parse(&body).unwrap().answers.len(), 1);

        let encoded = encode(&question("www.example"));
        for address in [format!("/dns-query?dns={encoded}"), format!("/dns-query?other=1&dns={encoded}&more")] {
            let (status, _, body) = send(&sender, get(&address), None).await.unwrap();
            assert_eq!((status, Message::parse(&body).unwrap().answers.len()), (StatusCode::OK, 1), "{address}");
        }
    }

    #[tokio::test]
    async fn a_request_that_is_no_query_gets_the_status_that_says_why() {
        let sender = serving(Duration::from_secs(10)).await;
        let status = |request: Request<()>, body: Option<Vec<u8>>| {
            let sender = sender.clone();
            async move { send(&sender, request, body).await.unwrap().0 }
        };
        assert_eq!(status(post("/elsewhere", MEDIA_TYPE), Some(question("www.example"))).await, StatusCode::NOT_FOUND);
        assert_eq!(status(post("/dns-query", "text/plain"), Some(question("www.example"))).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(status(post("/dns-query", MEDIA_TYPE), Some(vec![0; 70_000])).await, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(status(get("/dns-query"), None).await, StatusCode::BAD_REQUEST);
        assert_eq!(status(get("/dns-query?dns=not%base64"), None).await, StatusCode::BAD_REQUEST);
        let put = Request::builder().method(Method::PUT).uri("https://dns.example/dns-query").body(()).unwrap();
        assert_eq!(status(put, Some(question("www.example"))).await, StatusCode::METHOD_NOT_ALLOWED);
        // A message that is no query gets no response of the DNS, and the request none at all.
        assert!(send(&sender, post("/dns-query", MEDIA_TYPE), Some(question("silent.example"))).await.is_err());
        // A message that cannot be read gets a response that says so, as on any transport.
        let (unread, _, body) = send(&sender, post("/dns-query", MEDIA_TYPE), Some(vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])).await.unwrap();
        assert_eq!((unread, Message::parse(&body).unwrap().rcode), (StatusCode::OK, Rcode::FORMERR));
        // The connection has taken all of that and still answers.
        assert_eq!(status(post("/dns-query", MEDIA_TYPE), Some(question("www.example"))).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_connection_nothing_is_asked_on_is_ended() {
        let sender = serving(Duration::from_millis(100)).await;
        assert_eq!(send(&sender, post("/dns-query", MEDIA_TYPE), Some(question("www.example"))).await.unwrap().0, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(send(&sender, post("/dns-query", MEDIA_TYPE), Some(question("www.example"))).await.is_err());
    }

    #[tokio::test]
    async fn the_media_type_is_read_without_regard_to_case_and_parameters() {
        let sender = serving(Duration::from_secs(10)).await;
        let (status, _, body) = send(&sender, post("/dns-query", "Application/DNS-Message; charset=binary"), Some(question("www.example"))).await.unwrap();
        assert_eq!((status, Message::parse(&body).unwrap().answers.len()), (StatusCode::OK, 1));
        // So many requests at a time, and no more, are taken on a connection.
        assert_eq!(sender.current_max_send_streams(), AT_A_TIME);
    }

    #[tokio::test]
    async fn a_connection_that_never_shakes_hands_is_ended() {
        let (_client, end) = connection();
        let ended = tokio::time::timeout(Duration::from_secs(2), served(Duration::from_millis(100), end)).await.expect("a connection that the server ends").unwrap();
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_request_whose_body_does_not_come_is_ended() {
        let sender = serving(Duration::from_millis(100)).await;
        let mut sender = sender.ready().await.unwrap();
        let (response, _body) = sender.send_request(post("/dns-query", MEDIA_TYPE), false).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), response).await.expect("a request that the server ends");
        assert_eq!(response.unwrap_err().reason(), Some(h2::Reason::CANCEL));
    }

    #[tokio::test]
    async fn a_response_that_the_client_does_not_take_is_ended() {
        let (client, end) = connection();
        let _server = served(Duration::from_millis(100), end);
        // The client gives no room for what comes to it.
        let (sender, carried) = h2::client::Builder::new().initial_window_size(0).handshake::<_, Bytes>(TokioIo(Box::new(client))).await.unwrap();
        tokio::spawn(async move {
            let _ = carried.await;
        });
        let mut sender = sender.ready().await.unwrap();
        let (response, mut body) = sender.send_request(post("/dns-query", MEDIA_TYPE), false).unwrap();
        body.send_data(Bytes::from(question("www.example")), true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), response).await.unwrap().unwrap();
        let mut body = response.into_body();
        let ended = tokio::time::timeout(Duration::from_secs(2), body.data()).await.expect("a response that the server ends");
        assert_eq!(ended.unwrap().unwrap_err().reason(), Some(h2::Reason::CANCEL));
    }

    #[tokio::test]
    async fn a_peer_that_does_not_go_when_told_is_cut_off() {
        let (client, end) = connection();
        let server = served(Duration::from_millis(100), end);
        // The client shakes hands and then reads and writes nothing more: it never answers
        // what the server says when it ends the connection.
        let (_sender, _carried) = h2::client::handshake(TokioIo(Box::new(client))).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(2), server).await.expect("a connection that the server ends").unwrap();
        assert!(ended.is_ok(), "{ended:?}");
    }

    #[test]
    fn the_text_of_a_get_stands_for_bytes() {
        for (text, bytes) in [("", &b""[..]), ("Zg", b"f"), ("Zm8", b"fo"), ("Zm9v", b"foo"), ("Zm9vYg", b"foob"), ("Zm9vYmE", b"fooba"), ("Zm9vYmFy", b"foobar"), ("-_8", b"\xfb\xff")] {
            assert_eq!(decode(text).as_deref(), Some(bytes), "{text}");
            assert_eq!(encode(bytes), text);
        }
        // A digit alone, padding, a digit of the other alphabet, bits that no byte takes.
        for text in ["Z", "Zm9vY", "Zg==", "+/8", "Zh", "Zm9", "Zm 9v"] {
            assert_eq!(decode(text), None, "{text}");
        }
    }
}
