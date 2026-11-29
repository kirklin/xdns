//! The resolver and the server of this library, speaking to each other over the loopback
//! interface: real sockets, real connections, and a server that says what the test wants.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use xdns::io::{Runtime, Tokio};
use xdns::serve::{Query, Reply, Server as Serving, Via};
use xdns::wire::{Data, Edns, EdnsOption, Message, Name, Opcode, Question, Rcode, Record, Soa, Txt, Type, ede};
use xdns::{Config, Error, Options, Resolver, Scope, Server, Source};

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

/// The records a test server has, and what it was asked.
#[derive(Clone, Default)]
struct Zone {
    records: Arc<Mutex<Vec<Record>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Asked {
    name: String,
    kind: Type,
    via: Via,
    peer: SocketAddr,
    edns: bool,
}

impl Zone {
    fn with(records: Vec<Record>) -> Zone {
        Zone { records: Arc::new(Mutex::new(records)), ..Zone::default() }
    }

    fn set(&self, records: Vec<Record>) {
        *self.records.lock().unwrap() = records;
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// Answers as the server of a zone does: with the records of the name and type, through
    /// the aliases of the zone; with the start of the zone where there are none.
    fn answer(&self, query: Query) -> Reply {
        let question = query.question().clone();
        self.asked.lock().unwrap().push(Asked { name: question.name.to_string(), kind: question.kind, via: query.via, peer: query.peer, edns: query.message.edns.is_some() });
        let records = self.records.lock().unwrap();
        let mut response = query.response();
        let mut owner = question.name.clone();
        let mut exists = false;
        loop {
            let at: Vec<&Record> = records.iter().filter(|record| record.name == owner).collect();
            exists |= !at.is_empty();
            let wanted: Vec<Record> = at.iter().filter(|record| record.kind() == question.kind).map(|record| (*record).clone()).collect();
            if !wanted.is_empty() {
                response.answers.extend(wanted);
                break;
            }
            match at.iter().find_map(|record| match &record.data {
                Data::Cname(target) => Some((target.clone(), (*record).clone())),
                _ => None,
            }) {
                Some((target, alias)) => {
                    response.answers.push(alias);
                    owner = target;
                }
                None => break,
            }
        }
        if !response.answers.iter().any(|record| record.kind() == question.kind) {
            response.rcode = if exists { Rcode::NOERROR } else { Rcode::NXDOMAIN };
            let start = Soa { primary: name("ns.example"), mailbox: name("admin.example"), serial: 1, refresh: 2, retry: 3, expire: 4, minimum: 60 };
            response.authorities.push(Record::new(name("example"), 60, Data::Soa(start)));
        }
        Reply::Message(response)
    }
}

/// Runs a server on the loopback, on UDP and TCP at one port, and gives its address.
async fn serve(server: Serving) -> SocketAddr {
    loop {
        let socket = Tokio.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        // The port the system chose for UDP may be taken for TCP: then another is tried.
        let Ok(listener) = Tokio.listen(address) else { continue };
        tokio::spawn(server.serve_udp(socket));
        tokio::spawn(server.serve_tcp(listener, Arc::new(Tokio)));
        return address;
    }
}

async fn serve_zone(zone: &Zone) -> SocketAddr {
    let zone = zone.clone();
    serve(Serving::new(move |query| std::future::ready(zone.answer(query)))).await
}

fn a(owner: &str, address: &str) -> Record {
    Record::new(name(owner), 300, Data::A(address.parse().unwrap()))
}

fn aaaa(owner: &str, address: &str) -> Record {
    Record::new(name(owner), 300, Data::Aaaa(address.parse().unwrap()))
}

fn plain(address: SocketAddr) -> Server {
    Server::plain(address.ip()).port(address.port())
}

fn resolver(servers: Vec<Server>, options: Options) -> Resolver {
    let (resolver, driver) = Resolver::builder().system(false).scope(Scope::new(servers)).options(options).build(Tokio).unwrap();
    tokio::spawn(driver);
    resolver
}

fn quick() -> Options {
    Options { timeout: Duration::from_millis(300), ..Options::default() }
}

#[tokio::test]
async fn the_addresses_of_a_name_come_over_udp() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1"), aaaa("www.example", "2001:db8::1"), Record::new(name("alias.example"), 300, Data::Cname(name("www.example")))]);
    let address = serve_zone(&zone).await;
    let resolver = resolver(vec![plain(address)], quick());
    let mut found = resolver.lookup_ip("www.example").await.unwrap();
    found.sort();
    assert_eq!(found, ["192.0.2.1".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]);
    let asked = zone.asked();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|asked| asked.name == "www.example." && asked.via == Via::Udp && asked.edns));
    // The two questions left from two ports.
    assert_ne!(asked[0].peer.port(), asked[1].peer.port());

    let answer = resolver.query("alias.example", Type::A).await.unwrap();
    assert_eq!((answer.name().to_string().as_str(), answer.answers.len(), answer.source), ("www.example.", 2, Source::Server(address)));
    assert_eq!(resolver.lookup_ip("missing.example").await, Err(Error::NotFound));
    assert_eq!(resolver.lookup_txt("www.example").await, Err(Error::NoData));
    // What is known now is given without asking.
    let before = zone.asked().len();
    assert_eq!(resolver.try_lookup_ip("www.example").unwrap().len(), 2);
    assert_eq!(resolver.lookup_ip("missing.example").await, Err(Error::NotFound));
    assert_eq!(resolver.try_lookup_ip("other.example"), Err(Error::WouldBlock));
    assert_eq!(zone.asked().len(), before);
}

#[tokio::test]
async fn an_answer_too_long_for_a_datagram_comes_over_a_connection() {
    let many: Vec<Record> = (0..200u32).map(|index| a("big.example", &format!("192.0.{}.{}", index / 250, index % 250 + 1))).collect();
    let zone = Zone::with(many);
    let address = serve_zone(&zone).await;
    let resolver = resolver(vec![plain(address)], quick());
    let answer = resolver.query("big.example", Type::A).await.unwrap();
    assert_eq!(answer.data().count(), 200);
    let asked = zone.asked();
    assert_eq!(asked.iter().map(|asked| asked.via).collect::<Vec<_>>(), [Via::Udp, Via::Tcp]);
}

#[tokio::test]
async fn many_questions_travel_on_one_connection() {
    let records: Vec<Record> = (0..40).map(|index| a(&format!("host{index}.example"), &format!("192.0.2.{}", index + 1))).collect();
    let zone = Zone::with(records);
    let address = serve_zone(&zone).await;
    let resolver = resolver(vec![Server::tcp(address.ip()).port(address.port())], quick());
    let lookups: Vec<_> = (0..40).map(|index| resolver.query(&format!("host{index}.example"), Type::A)).collect();
    for (index, lookup) in lookups.into_iter().enumerate() {
        let answer = lookup.await.unwrap();
        assert_eq!(answer.data().next().unwrap().data, Data::A(format!("192.0.2.{}", index + 1).parse().unwrap()));
    }
    let asked = zone.asked();
    assert_eq!(asked.len(), 40);
    assert!(asked.iter().all(|other| other.via == Via::Tcp && other.peer == asked[0].peer));
}

#[tokio::test]
async fn a_connection_that_the_server_ended_is_made_again() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1"), a("ftp.example", "192.0.2.2")]);
    let handler = zone.clone();
    let server = Serving::new(move |query| std::future::ready(handler.answer(query))).idle(Duration::from_millis(100));
    let address = serve(server).await;
    let resolver = resolver(vec![Server::tcp(address.ip()).port(address.port())], quick());
    assert!(resolver.query("www.example", Type::A).await.unwrap().has_data());
    // The server keeps the connection for a tenth of a second.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(resolver.query("ftp.example", Type::A).await.unwrap().has_data());
    let asked = zone.asked();
    assert_eq!(asked.len(), 2);
    assert_ne!(asked[0].peer, asked[1].peer);
    assert_eq!(resolver.stats().failures, 0);
}

#[tokio::test]
async fn a_server_that_stays_silent_is_passed_by() {
    // A socket that takes datagrams and answers none.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let address = serve_zone(&zone).await;
    let resolver = resolver(vec![plain(silent.local_addr().unwrap()), plain(address)], quick());
    let started = Instant::now();
    assert!(resolver.query("www.example", Type::A).await.unwrap().has_data());
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300) && took < Duration::from_millis(2_000), "{took:?}");
    let stats = resolver.stats();
    assert_eq!((stats.timeouts, stats.failures), (1, 0));
    // The silent server is tried last now, and the answer comes at once.
    let started = Instant::now();
    assert_eq!(resolver.query("missing.example", Type::A).await.unwrap().rcode, Rcode::NXDOMAIN);
    assert!(started.elapsed() < Duration::from_millis(200));
}

#[tokio::test]
async fn a_port_that_nobody_listens_on_is_passed_by_at_once() {
    let closed = {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.local_addr().unwrap()
    };
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let address = serve_zone(&zone).await;
    let resolver = resolver(vec![plain(closed), plain(address)], Options { timeout: Duration::from_secs(5), ..Options::default() });
    let started = Instant::now();
    assert!(resolver.query("www.example", Type::A).await.unwrap().has_data());
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    assert_eq!(resolver.stats().failures, 1);

    // The same over TCP, where the connection is refused. Windows sends the SYN of a refused
    // connection again before it gives up, for about two seconds; that is still well before the
    // five seconds a server has.
    let resolver = resolver_tcp(closed, address);
    let started = Instant::now();
    assert!(resolver.query("www.example", Type::A).await.unwrap().has_data());
    let refused_within = if cfg!(windows) { Duration::from_secs(3) } else { Duration::from_secs(1) };
    assert!(started.elapsed() < refused_within, "{:?}", started.elapsed());
}

fn resolver_tcp(first: SocketAddr, second: SocketAddr) -> Resolver {
    let servers = vec![Server::tcp(first.ip()).port(first.port()), Server::tcp(second.ip()).port(second.port())];
    resolver(servers, Options { timeout: Duration::from_secs(5), ..Options::default() })
}

#[tokio::test]
async fn when_no_server_answers_the_question_ends_with_that() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = resolver(vec![plain(silent.local_addr().unwrap())], Options { timeout: Duration::from_millis(100), ..Options::default() });
    let started = Instant::now();
    assert_eq!(resolver.lookup_ip("www.example").await, Err(Error::Timeout));
    // Two attempts of a tenth of a second each.
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(200) && took < Duration::from_millis(1_500), "{took:?}");
}

#[tokio::test]
async fn a_resolver_behind_a_server_keeps_what_it_is_told() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let upstream = serve_zone(&zone).await;
    let forwarder = serve(Serving::new(resolver(vec![plain(upstream)], quick()))).await;
    let client = resolver(vec![plain(forwarder)], quick());
    let answer = client.query("www.example", Type::A).await.unwrap();
    assert_eq!((answer.data().count(), answer.source), (1, Source::Server(forwarder)));
    assert_eq!(client.lookup_ip("missing.example").await, Err(Error::NotFound));
    let asked = zone.asked().len();

    // Another client asks the same: the forwarder knows, and the zone is not asked again.
    let other = resolver(vec![plain(forwarder)], quick());
    let again = other.query("www.example", Type::A).await.unwrap();
    assert!(again.has_data() && again.answers[0].ttl <= 300);
    assert_eq!(other.query("missing.example", Type::A).await.unwrap().rcode, Rcode::NXDOMAIN);
    assert_eq!(zone.asked().len(), asked);
}

/// Sends a message to a server in a datagram and gives the response, if one comes.
async fn datagram(server: SocketAddr, message: &[u8]) -> Option<Message> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(message, server).await.unwrap();
    let mut buffer = vec![0u8; 65_535];
    let received = tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await.ok()?;
    let (len, from) = received.unwrap();
    assert_eq!(from, server);
    Some(Message::parse(&buffer[..len]).unwrap())
}

fn query(text: &str, kind: Type, id: u16) -> Message {
    let mut query = Message::query(Question::new(name(text), kind));
    query.id = id;
    query
}

#[tokio::test]
async fn a_server_answers_what_is_a_query_and_nothing_else() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let address = serve_zone(&zone).await;
    let plain = query("www.example", Type::A, 0x1234);
    let response = datagram(address, &plain.encode().unwrap()).await.unwrap();
    assert!(response.response && response.recursion_desired && response.recursion_available);
    assert_eq!((response.id, response.rcode, &response.questions, response.answers.len(), &response.edns), (0x1234, Rcode::NOERROR, &plain.questions, 1, &None));

    // Too short to be a message, and a response: no answer.
    assert!(datagram(address, &[0x12, 0x34, 0x01]).await.is_none());
    let mut reflected = plain.clone();
    reflected.response = true;
    assert!(datagram(address, &reflected.encode().unwrap()).await.is_none());

    // A message that cannot be read: the server says so under its identifier.
    let mut cut = plain.encode().unwrap();
    cut.truncate(20);
    let response = datagram(address, &cut).await.unwrap();
    assert_eq!((response.id, response.rcode, response.questions.len(), response.response), (0x1234, Rcode::FORMERR, 0, true));

    // Another operation, two questions, a transfer of the zone.
    let mut update = plain.clone();
    update.opcode = Opcode::UPDATE;
    assert_eq!(datagram(address, &update.encode().unwrap()).await.unwrap().rcode, Rcode::NOTIMP);
    let mut two = plain.clone();
    two.questions.push(Question::new(name("ftp.example"), Type::A));
    assert_eq!(datagram(address, &two.encode().unwrap()).await.unwrap().rcode, Rcode::FORMERR);
    assert_eq!(datagram(address, &query("example", Type::AXFR, 1).encode().unwrap()).await.unwrap().rcode, Rcode::REFUSED);

    // A version of EDNS the server does not know.
    let mut future = plain.clone();
    future.edns = Some(Edns { version: 1, ..Edns::default() });
    let response = datagram(address, &future.encode().unwrap()).await.unwrap();
    assert_eq!((response.rcode, response.edns.unwrap().version), (Rcode::BADVERS, 0));
    // None of that reached the handler.
    assert_eq!(zone.asked().len(), 1);
}

#[tokio::test]
async fn a_response_in_a_datagram_stays_within_what_the_client_takes() {
    let text: Vec<Record> = (0..12).map(|index| Record::new(name("big.example"), 300, Data::Txt(Txt::new(format!("{index:0>200}").as_bytes())))).collect();
    let zone = Zone::with(text);
    let address = serve_zone(&zone).await;
    // Twelve records of some 210 bytes: nothing fits into 512 bytes, all into 4096, which the
    // server does not send in a datagram.
    let plain = query("big.example", Type::TXT, 7);
    let response = datagram(address, &plain.encode().unwrap()).await.unwrap();
    assert!(response.truncated && response.answers.is_empty() && response.edns.is_none());
    for (size, fits) in [(512u16, false), (1232, false), (4096, false)] {
        let mut with = plain.clone();
        with.edns = Some(Edns { udp_size: size, ..Edns::default() });
        let response = datagram(address, &with.encode().unwrap()).await.unwrap();
        assert_eq!((response.truncated, response.answers.len() == 12), (!fits, fits), "{size}");
        assert_eq!(response.edns.unwrap().udp_size, 1232);
    }
    // Five of them fit into 1232 bytes.
    zone.set((0..5).map(|index| Record::new(name("big.example"), 300, Data::Txt(Txt::new(format!("{index:0>200}").as_bytes())))).collect());
    let mut with = plain.clone();
    with.edns = Some(Edns { udp_size: 1232, ..Edns::default() });
    let response = datagram(address, &with.encode().unwrap()).await.unwrap();
    assert_eq!((response.truncated, response.answers.len()), (false, 5));
    assert!(datagram(address, &plain.encode().unwrap()).await.unwrap().truncated);
}

/// Writes one message to a connection, behind its length.
async fn send_framed(stream: &mut TcpStream, message: &Message) {
    let bytes = message.encode().unwrap();
    stream.write_all(&[&(bytes.len() as u16).to_be_bytes()[..], &bytes].concat()).await.unwrap();
}

/// Reads one message from a connection.
async fn framed(stream: &mut TcpStream) -> Message {
    let length = stream.read_u16().await.unwrap();
    let mut bytes = vec![0u8; usize::from(length)];
    stream.read_exact(&mut bytes).await.unwrap();
    Message::parse(&bytes).unwrap()
}

#[tokio::test]
async fn a_connection_takes_queries_one_behind_another_and_ends_when_idle() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1"), a("ftp.example", "192.0.2.2")]);
    let handler = zone.clone();
    let server = Serving::new(move |query| std::future::ready(handler.answer(query))).idle(Duration::from_millis(200));
    let address = serve(server).await;
    let mut stream = TcpStream::connect(address).await.unwrap();
    // Two queries in one write, the second with a wish to know how long the connection is
    // kept.
    let mut second = query("ftp.example", Type::A, 2);
    second.edns = Some(Edns { options: vec![EdnsOption::KeepAlive(None)], ..Edns::default() });
    let mut bytes = Vec::new();
    for message in [query("www.example", Type::A, 1), second] {
        let message = message.encode().unwrap();
        bytes.extend_from_slice(&(message.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&message);
    }
    // The second arrives in two pieces.
    stream.write_all(&bytes[..bytes.len() - 5]).await.unwrap();
    let first = framed(&mut stream).await;
    assert_eq!((first.id, first.answers.len()), (1, 1));
    stream.write_all(&bytes[bytes.len() - 5..]).await.unwrap();
    let second = framed(&mut stream).await;
    assert_eq!((second.id, second.answers[0].data.to_string().as_str()), (2, "192.0.2.2"));
    assert_eq!(second.edns.unwrap().options, [EdnsOption::KeepAlive(Some(2))]);
    assert!(zone.asked().iter().all(|asked| asked.via == Via::Tcp));
    // After a fifth of a second without a query the server ends the connection.
    let started = Instant::now();
    assert_eq!(stream.read(&mut [0u8; 1]).await.unwrap(), 0);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(150) && took < Duration::from_millis(1_000), "{took:?}");
}

#[tokio::test]
async fn a_handler_may_answer_with_a_code_or_not_at_all() {
    let server = Serving::new(|query: Query| async move {
        match query.question().name.to_string().as_str() {
            "refused.example." => Reply::Code(Rcode::REFUSED),
            "silent.example." => Reply::Drop,
            "cookie.example." => Reply::Code(Rcode::BADCOOKIE),
            _ => {
                let mut response = query.response();
                response.edns = Some(Edns { options: vec![EdnsOption::ExtendedError { code: ede::BLOCKED, text: "not here".to_owned() }], ..Edns::default() });
                Reply::Message(response)
            }
        }
    });
    let address = serve(server).await;
    assert_eq!(datagram(address, &query("refused.example", Type::A, 1).encode().unwrap()).await.unwrap().rcode, Rcode::REFUSED);
    assert!(datagram(address, &query("silent.example", Type::A, 2).encode().unwrap()).await.is_none());
    // A code that needs an OPT record cannot be told to a client that sent none.
    assert_eq!(datagram(address, &query("cookie.example", Type::A, 3).encode().unwrap()).await.unwrap().rcode, Rcode::SERVFAIL);
    let mut with = query("cookie.example", Type::A, 4);
    with.edns = Some(Edns::default());
    assert_eq!(datagram(address, &with.encode().unwrap()).await.unwrap().rcode, Rcode::BADCOOKIE);
    // The options of the handler come with the response when the client knows EDNS.
    let mut other = query("other.example", Type::A, 5);
    assert_eq!(datagram(address, &other.encode().unwrap()).await.unwrap().edns, None);
    other.edns = Some(Edns::default());
    let response = datagram(address, &other.encode().unwrap()).await.unwrap();
    assert_eq!(response.edns.unwrap().extended_errors().collect::<Vec<_>>(), [(ede::BLOCKED, "not here")]);

    // The resolver gives the words of the server on to the program.
    let resolver = resolver(vec![plain(address)], quick());
    let answer = resolver.query("other.example", Type::A).await.unwrap();
    assert_eq!(answer.errors, [(ede::BLOCKED, "not here".to_owned())]);
    assert_eq!(resolver.query("refused.example", Type::A).await, Err(Error::Server(Rcode::REFUSED)));
    assert_eq!(resolver.query("silent.example", Type::A).await, Err(Error::Timeout));
}

#[tokio::test]
async fn a_forwarder_tells_why_it_has_no_answer_and_asks_nobody_when_told_not_to() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let upstream = serve_zone(&zone).await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let options = Options { timeout: Duration::from_millis(100), attempts: 1, ..Options::default() };
    let dark = Scope::new(vec![plain(silent.local_addr().unwrap())]).domains(&["dark.example"]);
    let (behind, driver) = Resolver::builder().system(false).scope(dark).scope(Scope::new(vec![plain(upstream)])).options(options).build(Tokio).unwrap();
    tokio::spawn(driver);
    let forwarder = serve(Serving::new(behind)).await;

    // A question that is not to be passed on, before and after the answer is known.
    let mut cached_only = query("www.example", Type::A, 1);
    cached_only.recursion_desired = false;
    assert_eq!(datagram(forwarder, &cached_only.encode().unwrap()).await.unwrap().rcode, Rcode::REFUSED);
    assert_eq!(zone.asked().len(), 0);
    assert_eq!(datagram(forwarder, &query("www.example", Type::A, 2).encode().unwrap()).await.unwrap().answers.len(), 1);
    let response = datagram(forwarder, &cached_only.encode().unwrap()).await.unwrap();
    assert_eq!((response.rcode, response.answers.len(), response.recursion_desired), (Rcode::NOERROR, 1, false));
    assert_eq!(zone.asked().len(), 1);

    // Nobody answers for this name: the forwarder fails, and says in words why.
    let mut dark = query("www.dark.example", Type::A, 3);
    dark.edns = Some(Edns::default());
    let response = datagram(forwarder, &dark.encode().unwrap()).await.unwrap();
    assert_eq!(response.rcode, Rcode::SERVFAIL);
    assert_eq!(response.edns.unwrap().extended_errors().collect::<Vec<_>>(), [(ede::NO_REACHABLE_AUTHORITY, "no server answered in time")]);
}

#[tokio::test]
async fn a_forwarder_says_to_its_servers_what_the_client_says_of_signatures() {
    // A server that answers with what the query said of signatures, as a text.
    let upstream = serve(Serving::new(|query: Query| async move {
        let mut response = query.response();
        let said = format!("do={} cd={}", query.message.edns.as_ref().is_some_and(|edns| edns.dnssec_ok), query.message.checking_disabled);
        response.answers.push(Record::new(query.question().name.clone(), 60, Data::Txt(Txt::new(said.as_bytes()))));
        response.authentic_data = true;
        Reply::Message(response)
    }))
    .await;
    let forwarder = serve(Serving::new(resolver(vec![plain(upstream)], quick()))).await;
    let ask = |wants: bool, unchecked: bool, told: bool| async move {
        let mut asked = query("said.example", Type::TXT, 9);
        asked.edns = Some(Edns { dnssec_ok: wants, ..Edns::default() });
        (asked.checking_disabled, asked.authentic_data) = (unchecked, told);
        let response = datagram(forwarder, &asked.encode().unwrap()).await.unwrap();
        (response.answers[0].data.to_string(), response.authentic_data, response.checking_disabled)
    };
    assert_eq!(ask(false, false, false).await, ("\"do=false cd=false\"".to_owned(), false, false));
    assert_eq!(ask(true, false, false).await, ("\"do=true cd=false\"".to_owned(), true, false));
    assert_eq!(ask(true, true, false).await, ("\"do=true cd=true\"".to_owned(), true, true));
    // Whether signatures were checked is told to a client that wants to know.
    assert_eq!(ask(false, false, true).await, ("\"do=false cd=false\"".to_owned(), true, false));
}

#[tokio::test]
async fn another_configuration_is_taken_while_the_resolver_runs() {
    let (first, second) = (Zone::with(vec![a("www.example", "192.0.2.1")]), Zone::with(vec![a("www.example", "192.0.2.2")]));
    let (first_address, second_address) = (serve_zone(&first).await, serve_zone(&second).await);
    let resolver = resolver(vec![plain(first_address)], quick());
    let address = |answer: xdns::Answer| answer.data().next().unwrap().data.to_string();
    assert_eq!(address(resolver.query("www.example", Type::A).await.unwrap()), "192.0.2.1");

    resolver.reconfigure(Config { scopes: vec![Scope::new(vec![plain(second_address)])], options: quick(), ..Config::default() });
    let answer = resolver.query("www.example", Type::A).await.unwrap();
    assert_eq!((answer.source, address(answer)), (Source::Server(second_address), "192.0.2.2".to_owned()));
    assert_eq!(resolver.config().scopes[0].servers[0].port, second_address.port());

    // Letting go of what is known asks the server again.
    second.set(vec![a("www.example", "192.0.2.3")]);
    assert_eq!(resolver.query("www.example", Type::A).await.unwrap().source, Source::Cache);
    resolver.reset();
    let answer = resolver.query("www.example", Type::A).await.unwrap();
    assert_eq!((answer.source, address(answer)), (Source::Server(second_address), "192.0.2.3".to_owned()));
}

#[tokio::test]
async fn the_driver_ends_when_the_last_resolver_is_gone() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let address = serve_zone(&zone).await;
    let (resolver, driver) = Resolver::builder().system(false).scope(Scope::new(vec![plain(address)])).build(Tokio).unwrap();
    let driver = tokio::spawn(driver);
    let copy = resolver.clone();
    assert!(resolver.query("www.example", Type::A).await.unwrap().has_data());
    drop(resolver);
    assert!(!driver.is_finished());
    assert!(copy.query("www.example", Type::A).await.unwrap().has_data());
    let mut events = copy.events();
    drop(copy);
    tokio::time::timeout(Duration::from_secs(1), driver).await.unwrap().unwrap();
    assert_eq!(events.next().await, None);
}

#[tokio::test]
async fn a_question_goes_on_when_the_resolver_it_was_asked_of_is_gone() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1"), Record::new(name("www.example"), 300, Data::Txt(Txt::new(b"text")))]);
    let address = serve_zone(&zone).await;
    for kind in [Type::A, Type::TXT] {
        let resolver = resolver(vec![plain(address)], quick());
        let (query, text) = (resolver.query("www.example", kind), resolver.lookup_txt("www.example"));
        drop(resolver);
        assert!(query.await.unwrap().has_data(), "{kind}");
        assert_eq!(text.await.unwrap(), [b"text".to_vec()]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_addresses_of_a_name_come_one_by_one_to_a_thread_outside_the_runtime() {
    // The IPv6 addresses come a tenth of a second after the IPv4 ones.
    let zone = Zone::with(vec![a("www.example", "192.0.2.1"), aaaa("www.example", "2001:db8::1")]);
    let handler = zone.clone();
    let address = serve(Serving::new(move |query: Query| {
        let handler = handler.clone();
        async move {
            if query.question().kind == Type::AAAA {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            handler.answer(query)
        }
    }))
    .await;
    let resolver = resolver(vec![plain(address)], quick());
    let mut addresses = resolver.addresses("www.example");
    // A thread of the program's own, which knows nothing of Tokio.
    let thread = std::thread::spawn(move || {
        let started = Instant::now();
        let first = addresses.blocking_next();
        let took = started.elapsed();
        ([first, addresses.blocking_next(), addresses.blocking_next()], took)
    });
    let (given, took) = tokio::task::spawn_blocking(move || thread.join()).await.unwrap().unwrap();
    assert_eq!(given, [Some(Ok("192.0.2.1".parse().unwrap())), Some(Ok("2001:db8::1".parse().unwrap())), None]);
    // The IPv4 address was held back for the IPv6 ones, and no longer than that.
    assert!(took >= Duration::from_millis(40) && took < Duration::from_millis(100), "{took:?}");
}

#[tokio::test]
async fn what_is_known_cannot_be_looked_at_without_a_type_or_without_a_driver() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let address = serve_zone(&zone).await;
    let (resolver, driver) = Resolver::builder().system(false).scope(Scope::new(vec![plain(address)])).build(Tokio).unwrap();
    let request = xdns::engine::Request::new(name("localhost"), Type::A);
    assert!(resolver.try_ask(&request).unwrap()[0].has_data());
    assert_eq!(resolver.try_ask(&request.clone().kinds(&[])), Err(Error::Invalid));
    drop(driver);
    assert_eq!(resolver.try_ask(&request), Err(Error::Closed));
}

#[tokio::test]
async fn bindings_that_lead_round_or_contradict_themselves_are_passed_over() {
    use xdns::wire::{Param, Svcb};
    let https = |owner: &str, priority: u16, target: &str, params: Vec<Param>| Record::new(name(owner), 300, Data::Https(Svcb { priority, target: name(target), params }));
    let zone = Zone::with(vec![
        https("loop.example", 0, "back.example", Vec::new()),
        https("back.example", 0, "loop.example", Vec::new()),
        https("odd.example", 1, ".", vec![Param::NoDefaultAlpn]),
        https("odd.example", 2, ".", vec![Param::Alpn(vec![b"h2".to_vec()]), Param::NoDefaultAlpn]),
        https("only.example", 1, ".", vec![Param::NoDefaultAlpn]),
    ]);
    let address = serve_zone(&zone).await;
    let resolver = resolver(vec![plain(address)], quick());
    assert_eq!(resolver.lookup_https("loop.example").await, Err(Error::Aliases));
    assert_eq!(zone.asked().len(), 2);
    let bindings = resolver.lookup_https("odd.example").await.unwrap();
    assert_eq!(bindings.iter().map(|binding| binding.binding.priority).collect::<Vec<_>>(), [2]);
    assert_eq!(resolver.lookup_https("only.example").await, Err(Error::NoData));
}

#[tokio::test]
async fn a_server_serves_so_many_connections_at_a_time() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let handler = zone.clone();
    let address = serve(Serving::new(move |query| std::future::ready(handler.answer(query))).connections(1)).await;
    let mut first = TcpStream::connect(address).await.unwrap();
    send_framed(&mut first, &query("www.example", Type::A, 1)).await;
    assert_eq!(framed(&mut first).await.id, 1);
    // The second connection waits while the first is served.
    let mut second = TcpStream::connect(address).await.unwrap();
    send_framed(&mut second, &query("www.example", Type::A, 2)).await;
    assert!(tokio::time::timeout(Duration::from_millis(300), framed(&mut second)).await.is_err());
    drop(first);
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), framed(&mut second)).await.unwrap().id, 2);
}

#[tokio::test]
async fn a_client_that_takes_no_responses_is_cut_off() {
    let zone = Zone::with(vec![a("www.example", "192.0.2.1")]);
    let handler = zone.clone();
    let address = serve(Serving::new(move |query| std::future::ready(handler.answer(query))).idle(Duration::from_millis(300))).await;
    let stream = TcpStream::connect(address).await.unwrap();
    let message = query("www.example", Type::A, 7).encode().unwrap();
    let mut chunk = Vec::new();
    for _ in 0..2_000 {
        chunk.extend_from_slice(&(message.len() as u16).to_be_bytes());
        chunk.extend_from_slice(&message);
    }
    // The client asks and asks and reads nothing: the server stops reading once it has as
    // many responses waiting as it answers at a time, and ends the connection when they are
    // not taken.
    let (_reading, mut writing) = stream.into_split();
    let flooding = async move {
        loop {
            if writing.write_all(&chunk).await.is_err() {
                return;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), flooding).await.expect("a connection that the server ends");
}

#[tokio::test]
async fn a_connection_whose_query_was_given_up_is_ended_when_idle() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // A server that answers the first query, says it keeps the connection a tenth of a second
    // when nothing is asked on it, and answers nothing more.
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let first = framed(&mut stream).await;
        let mut response = Message::response_to(&first);
        response.answers = vec![a("first.example", "192.0.2.1")];
        response.edns = Some(Edns { options: vec![EdnsOption::KeepAlive(Some(1))], ..Edns::default() });
        send_framed(&mut stream, &response).await;
        framed(&mut stream).await;
        let started = Instant::now();
        assert_eq!(stream.read(&mut [0u8; 1]).await.unwrap(), 0);
        started.elapsed()
    });
    let options = Options { timeout: Duration::from_millis(300), attempts: 1, ..Options::default() };
    let resolver = resolver(vec![Server::tcp(address.ip()).port(address.port())], options);
    assert!(resolver.query("first.example", Type::A).await.unwrap().has_data());
    assert_eq!(resolver.query("second.example", Type::A).await, Err(Error::Timeout));
    // Once the query is given up, nothing is asked on the connection, and it is ended.
    let idle = tokio::time::timeout(Duration::from_secs(2), server).await.expect("a connection that the resolver ends").unwrap();
    assert!(idle < Duration::from_millis(1_000), "{idle:?}");
}
