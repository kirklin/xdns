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
/// How many questions are being answered at a time for one socket or one connection; what
/// comes beyond that waits.
const AT_A_TIME: usize = 256;
/// For how long a connection that asks nothing is kept.
const IDLE: Duration = Duration::from_secs(10);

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
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    /// A server whose questions `handler` answers.
    pub fn new(handler: impl Handler) -> Server {
        Server { handler: Arc::new(handler), idle: IDLE }
    }

    /// The server with another time than ten seconds for which it keeps a connection that
    /// asks nothing. A client that asks is told this time (RFC 7828).
    pub fn idle(mut self, idle: Duration) -> Server {
        self.idle = idle;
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
                while answering.len() < AT_A_TIME {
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
        Server::accept(listener, move |stream, peer| server.serve_stream(stream, peer, Via::Tcp, runtime.clone()))
    }

    /// Answers the queries on one connection: each behind two bytes that say how long it is,
    /// any number under way at once, each response sent when it is ready (RFC 7766). Ends
    /// when the peer ends the connection, or when nothing was asked on it for ten seconds.
    pub fn serve_stream(&self, mut stream: Box<dyn Stream>, peer: SocketAddr, via: Via, runtime: Arc<dyn Runtime>) -> impl Future<Output = io::Result<()>> + Send + use<> {
        let server = self.clone();
        let mut answering: FuturesUnordered<BoxFuture<Option<Vec<u8>>>> = FuturesUnordered::new();
        let mut outbox: VecDeque<Vec<u8>> = VecDeque::new();
        let (mut read, mut chunk, mut written, mut unflushed, mut ended) = (Vec::<u8>::new(), vec![0u8; 16 * 1024], 0usize, false, false);
        let mut idle: Option<BoxFuture<()>> = None;
        poll_fn(move |cx: &mut Context<'_>| {
            loop {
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
                        Poll::Ready(Ok(more)) => {
                            (written, unflushed) = (written + more, true);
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
                while !ended && answering.len() < AT_A_TIME {
                    match stream.poll_read(cx, &mut chunk) {
                        Poll::Ready(Ok(0)) => ended = true,
                        Poll::Ready(Ok(len)) => {
                            read.extend_from_slice(&chunk[..len]);
                            let mut at = 0;
                            while let Some(length) = read.get(at..at + 2) {
                                let end = at + 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
                                let Some(query) = read.get(at + 2..end) else { break };
                                answering.push(Box::pin(server.answer(query, peer, via)));
                                at = end;
                            }
                            read.drain(..at);
                            progressed = true;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => break,
                    }
                }
                let busy = !answering.is_empty() || !outbox.is_empty() || unflushed;
                if ended && !busy {
                    // The peer asks nothing more, and everything it asked is answered.
                    return stream.poll_close(cx);
                }
                if busy {
                    idle = None;
                } else if idle.get_or_insert_with(|| runtime.sleep(server.idle)).as_mut().poll(cx).is_ready() {
                    return stream.poll_close(cx);
                }
                if !progressed {
                    return Poll::Pending;
                }
            }
        })
    }

    /// Takes whatever comes to a listener, and runs what `serve` makes of each connection,
    /// until the listener fails. A connection that fails takes nobody else with it.
    fn accept<F>(mut listener: Box<dyn Listener>, serve: impl Fn(Box<dyn Stream>, SocketAddr) -> F + Send) -> impl Future<Output = io::Result<()>> + Send
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut connections: FuturesUnordered<BoxFuture<()>> = FuturesUnordered::new();
        poll_fn(move |cx| {
            loop {
                match listener.poll_accept(cx) {
                    Poll::Ready(Ok((stream, peer))) => {
                        let serving = serve(stream, peer);
                        connections.push(Box::pin(async move {
                            let _ = serving.await;
                        }));
                    }
                    // A connection that was gone before it was taken says nothing about the
                    // listener.
                    Poll::Ready(Err(error)) if matches!(error.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => break,
                }
            }
            while let Poll::Ready(Some(())) = connections.poll_next_unpin(cx) {}
            Poll::Pending
        })
    }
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
}
