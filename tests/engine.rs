//! The engine, driven by hand: every message it wants sent is read here, every answer is
//! written here, and the time is whatever the test says.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use xdns::engine::{Engine, Event, Exchange, Outcome, QueryId, Request, Target, Transport, accepts};
use xdns::wire::{Class, Data, Edns, EdnsOption, Message, Name, Question, Rcode, Record, Soa, Type, ede};
use xdns::{Answer, Config, Error, Hosts, Instant, Options, Scope, Server, Source};

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn plain(address: &str) -> Server {
    Server::plain(ip(address))
}

fn at(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn a(owner: &str, ttl: u32, address: &str) -> Record {
    Record::new(name(owner), ttl, Data::A(address.parse().unwrap()))
}

fn aaaa(owner: &str, ttl: u32, address: &str) -> Record {
    Record::new(name(owner), ttl, Data::Aaaa(address.parse().unwrap()))
}

fn cname(owner: &str, ttl: u32, target: &str) -> Record {
    Record::new(name(owner), ttl, Data::Cname(name(target)))
}

/// The start of a zone, which says for how long the absence of a name holds.
fn soa(zone: &str, ttl: u32) -> Record {
    Record::new(name(zone), ttl, Data::Soa(Soa { primary: name("ns.example"), mailbox: name("admin.example"), serial: 1, refresh: 2, retry: 3, expire: 4, minimum: ttl }))
}

fn engine(scopes: Vec<Scope>) -> Engine {
    Engine::new(Config { scopes, ..Config::default() }, [7; 32])
}

/// An engine with one scope of servers at these addresses.
fn with_servers(addresses: &[&str]) -> Engine {
    engine(vec![Scope::new(addresses.iter().map(|address| plain(address)).collect())])
}

/// A message the engine wants sent, with what it asks.
struct Sent {
    exchange: Exchange,
    query: Message,
}

impl Sent {
    fn server(&self) -> SocketAddr {
        match &self.exchange.target {
            Target::Server { address, .. } => *address,
            Target::Host { .. } => panic!("a message to the system"),
        }
    }

    fn transport(&self) -> Transport {
        match &self.exchange.target {
            Target::Server { transport, .. } => *transport,
            Target::Host { .. } => panic!("a message to the system"),
        }
    }

    fn question(&self) -> (String, Type) {
        let question = self.query.question().unwrap();
        (question.name.to_string(), question.kind)
    }

    fn to(&self) -> (String, String, Type) {
        let (name, kind) = self.question();
        (self.server().to_string(), name, kind)
    }
}

/// The next message the engine wants sent.
fn sent(engine: &mut Engine) -> Sent {
    let exchange = engine.poll_exchange().expect("a message to send");
    let query = Message::parse(&exchange.message).unwrap();
    Sent { exchange, query }
}

/// Every message the engine wants sent.
fn all_sent(engine: &mut Engine) -> Vec<Sent> {
    std::iter::from_fn(|| engine.poll_exchange()).map(|exchange| Sent { query: Message::parse(&exchange.message).unwrap(), exchange }).collect()
}

/// Answers a message as its server would, after `change` has made the response what the test
/// wants.
fn reply(engine: &mut Engine, sent: &Sent, now: Instant, change: impl FnOnce(&mut Message)) {
    let mut response = Message::response_to(&sent.query);
    response.recursion_available = true;
    change(&mut response);
    let bytes = response.encode().unwrap();
    assert!(accepts(&sent.exchange.message, &bytes));
    engine.answered(sent.exchange.id, &bytes, now);
}

/// Answers with records.
fn reply_with(engine: &mut Engine, sent: &Sent, now: Instant, answers: Vec<Record>) {
    reply(engine, sent, now, |response| response.answers = answers);
}

/// Answers that the name does not exist, for `ttl` seconds.
fn reply_missing(engine: &mut Engine, sent: &Sent, now: Instant, ttl: u32) {
    reply(engine, sent, now, |response| {
        response.rcode = Rcode::NXDOMAIN;
        response.authorities = vec![soa("example", ttl)];
    });
}

fn outcomes(engine: &mut Engine) -> Vec<Outcome> {
    std::iter::from_fn(|| engine.poll_outcome()).collect()
}

/// The answers that came for a question, and how it ended.
fn finished(engine: &mut Engine, id: QueryId) -> (Vec<Answer>, Option<Result<(), Error>>) {
    let (mut answers, mut end) = (Vec::new(), None);
    for outcome in outcomes(engine) {
        match outcome {
            Outcome::Answer(of, answer) if of == id => answers.push(answer),
            Outcome::End(of, result) if of == id => end = Some(result),
            other => panic!("an outcome of another question: {other:?}"),
        }
    }
    (answers, end)
}

/// The one answer of a question that ended well.
fn answer(engine: &mut Engine, id: QueryId) -> Answer {
    let (mut answers, end) = finished(engine, id);
    assert_eq!((answers.len(), end), (1, Some(Ok(()))));
    answers.remove(0)
}

fn addresses(answer: &Answer) -> Vec<String> {
    answer
        .data()
        .map(|record| match &record.data {
            Data::A(address) => address.to_string(),
            Data::Aaaa(address) => address.to_string(),
            other => panic!("no address: {other:?}"),
        })
        .collect()
}

fn ask(engine: &mut Engine, text: &str, kind: Type, now: Instant) -> QueryId {
    engine.start(Request::new(name(text), kind), now)
}

#[test]
fn a_question_goes_to_the_server_and_its_answer_to_the_program() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let sent = sent(&mut engine);
    assert_eq!((sent.to(), sent.transport()), (("192.0.2.53:53".to_owned(), "example.com.".to_owned(), Type::A), Transport::Udp));
    assert_eq!(sent.exchange.deadline, at(5_000));
    // A query that asks for recursion and to be told of checked signatures, with room for
    // 1232 bytes of answer and a cookie the server has not answered yet.
    let query = &sent.query;
    assert!(!query.response && query.recursion_desired && query.authentic_data && !query.checking_disabled);
    let edns = query.edns.as_ref().unwrap();
    assert_eq!((edns.udp_size, edns.dnssec_ok, edns.options.len()), (1232, false, 1));
    assert!(matches!(&edns.options[0], EdnsOption::Cookie { server, .. } if server.is_empty()));
    assert!(engine.poll_exchange().is_none() && engine.poll_outcome().is_none());
    assert_eq!(engine.next_wake(), Some(at(5_000)));

    reply_with(&mut engine, &sent, at(20), vec![a("example.com", 300, "192.0.2.1"), a("example.com", 300, "192.0.2.2")]);
    let answer = answer(&mut engine, id);
    assert_eq!((addresses(&answer), answer.rcode, answer.source), (vec!["192.0.2.1".to_owned(), "192.0.2.2".to_owned()], Rcode::NOERROR, Source::Server("192.0.2.53:53".parse().unwrap())));
    assert_eq!(answer.question, Question::new(name("example.com"), Type::A));
    assert!(engine.poll_cancel().is_none());
}

#[test]
fn an_answer_is_kept_and_given_again_with_the_seconds_it_has_left() {
    let mut engine = with_servers(&["192.0.2.53"]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(0), vec![a("example.com", 300, "192.0.2.1")]);
    outcomes(&mut engine);

    let again = ask(&mut engine, "EXAMPLE.com", Type::A, at(100_000));
    assert!(engine.poll_exchange().is_none());
    let answer = answer(&mut engine, again);
    assert_eq!((answer.source, answer.answers[0].ttl, addresses(&answer)), (Source::Cache, 200, vec!["192.0.2.1".to_owned()]));
    // Another type of the same name is another question.
    ask(&mut engine, "example.com", Type::AAAA, at(100_000));
    assert_eq!(sent(&mut engine).question(), ("example.com.".to_owned(), Type::AAAA));
    let stats = engine.stats();
    assert_eq!((stats.queries, stats.cached, stats.exchanges, stats.cache_entries), (3, 1, 2, 1));
}

#[test]
fn the_same_question_asked_twice_at_once_is_sent_once() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let (first, second) = (ask(&mut engine, "example.com", Type::A, at(0)), ask(&mut engine, "example.com", Type::A, at(1)));
    let sent = all_sent(&mut engine);
    assert_eq!(sent.len(), 1);
    reply_with(&mut engine, &sent[0], at(10), vec![a("example.com", 300, "192.0.2.1")]);
    let outcomes = outcomes(&mut engine);
    assert_eq!(outcomes.len(), 4);
    for id in [first, second] {
        assert!(outcomes.iter().any(|outcome| matches!(outcome, Outcome::Answer(of, answer) if *of == id && answer.has_data())));
        assert!(outcomes.contains(&Outcome::End(id, Ok(()))));
    }
}

#[test]
fn a_short_name_is_tried_with_each_search_domain() {
    let scope = Scope::new(vec![plain("192.0.2.53")]).search(&["corp.example", "example.net"]).local(true);
    let mut engine = engine(vec![scope]);
    let id = ask(&mut engine, "host", Type::A, at(0));
    let first = sent(&mut engine);
    assert_eq!(first.question().0, "host.corp.example.");
    reply_missing(&mut engine, &first, at(10), 300);
    assert!(engine.poll_outcome().is_none());
    let second = sent(&mut engine);
    assert_eq!(second.question().0, "host.example.net.");
    reply_with(&mut engine, &second, at(20), vec![a("host.example.net", 300, "192.0.2.7")]);
    let answer = answer(&mut engine, id);
    assert_eq!((answer.question.name.to_string().as_str(), addresses(&answer)), ("host.example.net.", vec!["192.0.2.7".to_owned()]));
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn a_name_that_exists_nowhere_is_answered_as_the_name_that_was_asked_for() {
    let scope = Scope::new(vec![plain("192.0.2.53")]).search(&["corp.example"]).local(true);
    let mut engine = engine(vec![scope]);
    let id = ask(&mut engine, "host", Type::A, at(0));
    for expected in ["host.corp.example.", "host."] {
        let sent = sent(&mut engine);
        assert_eq!(sent.question().0, expected);
        reply_missing(&mut engine, &sent, at(10), 300);
    }
    let answer = answer(&mut engine, id);
    assert_eq!((answer.question.name.to_string().as_str(), answer.rcode, answer.has_data()), ("host.", Rcode::NXDOMAIN, false));

    // A name with a dot is asked for as it is first, and the answer is still about it when
    // nothing has records.
    let id = ask(&mut engine, "host.sub", Type::A, at(20));
    for expected in ["host.sub.", "host.sub.corp.example."] {
        let sent = sent(&mut engine);
        assert_eq!(sent.question().0, expected);
        reply_missing(&mut engine, &sent, at(30), 300);
    }
    assert_eq!(answer_name(&mut engine, id), "host.sub.");

    // A name with the dot of the root gets nothing behind it.
    let id = engine.start(Request::new(name("other"), Type::A).rooted(), at(40));
    let sent = sent(&mut engine);
    reply_missing(&mut engine, &sent, at(50), 300);
    assert_eq!(answer_name(&mut engine, id), "other.");
    assert!(engine.poll_exchange().is_none());
}

fn answer_name(engine: &mut Engine, id: QueryId) -> String {
    answer(engine, id).question.name.to_string()
}

#[test]
fn a_search_that_could_not_ask_for_a_name_ends_without_an_answer() {
    let scope = Scope::new(vec![plain("192.0.2.53")]).search(&["corp.example"]).local(true);
    let mut engine = Engine::new(Config { scopes: vec![scope], options: Options { attempts: 1, ..Options::default() }, ..Config::default() }, [7; 32]);
    let id = ask(&mut engine, "host", Type::A, at(0));
    // Nobody answers for the first name, and the second does not exist: whether the first
    // exists is not known.
    assert_eq!(sent(&mut engine).question().0, "host.corp.example.");
    engine.advance(at(5_000));
    let second = sent(&mut engine);
    reply_missing(&mut engine, &second, at(5_010), 300);
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Timeout))));
}

#[test]
fn a_server_that_stays_silent_is_passed_by_and_tried_last_for_a_while() {
    let mut engine = with_servers(&["192.0.2.1", "192.0.2.2"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    assert_eq!(first.server().to_string(), "192.0.2.1:53");
    engine.advance(at(4_999));
    assert!(engine.poll_exchange().is_none() && engine.poll_cancel().is_none());
    engine.advance(at(5_000));
    assert_eq!(engine.poll_cancel(), Some(first.exchange.id));
    let second = sent(&mut engine);
    assert_eq!((second.server().to_string().as_str(), second.exchange.deadline), ("192.0.2.2:53", at(10_000)));
    reply_with(&mut engine, &second, at(5_020), vec![a("example.com", 300, "192.0.2.9")]);
    assert_eq!(addresses(&answer(&mut engine, id)), ["192.0.2.9"]);
    // An answer that comes after all is not waited for any more.
    reply_with(&mut engine, &first, at(5_030), vec![a("example.com", 300, "192.0.2.8")]);
    assert!(engine.poll_outcome().is_none());

    // For five seconds the silent server comes after the other one.
    ask(&mut engine, "a.example", Type::A, at(9_999));
    assert_eq!(sent(&mut engine).server().to_string(), "192.0.2.2:53");
    ask(&mut engine, "b.example", Type::A, at(10_000));
    assert_eq!(sent(&mut engine).server().to_string(), "192.0.2.1:53");
    let stats = engine.stats();
    assert_eq!((stats.timeouts, stats.failures), (1, 0));
}

#[test]
fn the_servers_are_gone_through_as_many_times_as_there_are_attempts() {
    let mut engine = with_servers(&["192.0.2.1", "192.0.2.2"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let mut asked = Vec::new();
    for round in 0..4u64 {
        asked.push(sent(&mut engine).server().to_string());
        assert!(engine.poll_outcome().is_none());
        engine.advance(at(5_000 * (round + 1)));
    }
    assert_eq!(asked, ["192.0.2.1:53", "192.0.2.2:53", "192.0.2.1:53", "192.0.2.2:53"]);
    assert!(engine.poll_exchange().is_none());
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Timeout))));
    assert_eq!(engine.next_wake(), None);
}

#[test]
fn a_server_that_answers_with_an_error_is_passed_by_at_once() {
    let mut engine = with_servers(&["192.0.2.1", "192.0.2.2"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply(&mut engine, &first, at(10), |response| response.rcode = Rcode::SERVFAIL);
    let second = sent(&mut engine);
    assert_eq!(second.server().to_string(), "192.0.2.2:53");
    reply(&mut engine, &second, at(20), |response| response.rcode = Rcode::REFUSED);
    // Both once more, and then the question ends with what the last of them said.
    for (server, rcode) in [("192.0.2.1:53", Rcode::SERVFAIL), ("192.0.2.2:53", Rcode::REFUSED)] {
        let sent = sent(&mut engine);
        assert_eq!(sent.server().to_string(), server);
        reply(&mut engine, &sent, at(30), |response| response.rcode = rcode);
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::REFUSED)))));
    assert_eq!(engine.stats().failures, 4);
}

#[test]
fn what_a_server_sends_that_is_no_answer_counts_as_no_answer() {
    let mut engine = with_servers(&["192.0.2.1", "192.0.2.2"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    engine.answered(first.exchange.id, b"\x00\x01garbage", at(10));
    let second = sent(&mut engine);
    assert_eq!(second.server().to_string(), "192.0.2.2:53");
    // The answer to another question, under the right identifier.
    let mut other = Message::response_to(&second.query);
    other.questions = vec![Question::new(name("example.org"), Type::A)];
    let other = other.encode().unwrap();
    assert!(!accepts(&second.exchange.message, &other));
    engine.answered(second.exchange.id, &other, at(20));
    let third = sent(&mut engine);
    assert_eq!(third.server().to_string(), "192.0.2.1:53");
    // An answer under another identifier, and a query in place of a response.
    let mut wrong = Message::response_to(&third.query);
    wrong.id = wrong.id.wrapping_add(1);
    assert!(!accepts(&third.exchange.message, &wrong.encode().unwrap()));
    assert!(!accepts(&third.exchange.message, &third.exchange.message));
    assert!(!accepts(&third.exchange.message, b""));
    engine.failed(third.exchange.id, Error::Network(std::io::ErrorKind::ConnectionRefused), at(30));
    let fourth = sent(&mut engine);
    engine.failed(fourth.exchange.id, Error::Network(std::io::ErrorKind::ConnectionReset), at(40));
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Network(std::io::ErrorKind::ConnectionReset)))));
}

#[test]
fn servers_that_are_asked_at_once_answer_with_the_first_answer() {
    let mut engine = engine(vec![Scope::new(vec![plain("192.0.2.1"), plain("192.0.2.2"), plain("192.0.2.3")]).race()]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let sent = all_sent(&mut engine);
    assert_eq!(sent.iter().map(|sent| sent.server().to_string()).collect::<Vec<_>>(), ["192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"]);
    // One fails, which changes nothing while the others are asked.
    reply(&mut engine, &sent[0], at(5), |response| response.rcode = Rcode::SERVFAIL);
    assert!(engine.poll_exchange().is_none() && engine.poll_outcome().is_none());
    reply_with(&mut engine, &sent[2], at(10), vec![a("example.com", 300, "192.0.2.9")]);
    assert_eq!(addresses(&answer(&mut engine, id)), ["192.0.2.9"]);
    assert_eq!(engine.poll_cancel(), Some(sent[1].exchange.id));
    assert_eq!(engine.poll_cancel(), None);

    // When all of them fail, all of them are asked once more.
    let id = ask(&mut engine, "other.example", Type::A, at(20));
    for round in 0..2 {
        let sent = all_sent(&mut engine);
        assert_eq!(sent.len(), 3, "round {round}");
        for sent in &sent {
            reply(&mut engine, sent, at(30), |response| response.rcode = Rcode::SERVFAIL);
        }
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::SERVFAIL)))));
}

#[test]
fn an_answer_that_did_not_fit_is_asked_for_again_on_a_connection() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::TXT, at(0));
    let datagram = sent(&mut engine);
    reply(&mut engine, &datagram, at(10), |response| response.truncated = true);
    let connection = sent(&mut engine);
    assert_eq!((connection.to(), connection.transport()), (datagram.to(), Transport::Tcp));
    assert_eq!(connection.exchange.deadline, at(5_010));
    // On a connection the query asks how long the server keeps it.
    assert!(connection.query.edns.as_ref().unwrap().options.contains(&EdnsOption::KeepAlive(None)));
    reply_with(&mut engine, &connection, at(20), vec![Record::new(name("example.com"), 60, Data::Txt(xdns::wire::Txt::new(b"long")))]);
    assert!(answer(&mut engine, id).has_data());
}

#[test]
fn a_server_that_does_not_know_edns_is_asked_without() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let with = sent(&mut engine);
    assert!(with.query.edns.is_some());
    reply(&mut engine, &with, at(10), |response| response.rcode = Rcode::FORMERR);
    let without = sent(&mut engine);
    assert_eq!((without.to(), without.query.edns.is_none()), (with.to(), true));
    reply_with(&mut engine, &without, at(20), vec![a("example.com", 300, "192.0.2.1")]);
    assert!(answer(&mut engine, id).has_data());
    // The next question goes without from the start.
    ask(&mut engine, "example.org", Type::A, at(30));
    assert!(sent(&mut engine).query.edns.is_none());
}

#[test]
fn a_server_that_refuses_the_form_of_a_plain_query_has_failed() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let with = sent(&mut engine);
    // The response carries an OPT record: the server knows EDNS and refuses the query itself.
    for _ in 0..2 {
        let sent = if engine.stats().exchanges == 1 { Sent { exchange: with.exchange.clone(), query: with.query.clone() } } else { sent(&mut engine) };
        reply(&mut engine, &sent, at(10), |response| {
            response.rcode = Rcode::FORMERR;
            response.edns = Some(Edns::default());
        });
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::FORMERR)))));
}

#[test]
fn the_cookie_of_a_server_is_shown_to_it_from_then_on() {
    let mut engine = with_servers(&["192.0.2.53", "192.0.2.54"]);
    ask(&mut engine, "a.example", Type::A, at(0));
    let first = sent(&mut engine);
    let Some(EdnsOption::Cookie { client, server }) = first.query.edns.as_ref().unwrap().options.first().cloned() else { panic!("no cookie") };
    assert!(server.is_empty());
    reply(&mut engine, &first, at(10), |response| {
        response.answers = vec![a("a.example", 300, "192.0.2.1")];
        response.edns = Some(Edns { options: vec![EdnsOption::Cookie { client, server: b"given-by".to_vec() }], ..Edns::default() });
    });
    ask(&mut engine, "b.example", Type::A, at(20));
    let second = sent(&mut engine);
    assert_eq!(second.query.edns.as_ref().unwrap().options[0], EdnsOption::Cookie { client, server: b"given-by".to_vec() });

    // The server has a new cookie and wants it shown: the question is sent again with it, and
    // when that is not enough, on a connection.
    reply(&mut engine, &second, at(30), |response| {
        response.rcode = Rcode::BADCOOKIE;
        response.edns = Some(Edns { options: vec![EdnsOption::Cookie { client, server: b"another!".to_vec() }], ..Edns::default() });
    });
    let third = sent(&mut engine);
    assert_eq!((third.to(), third.transport()), (second.to(), Transport::Udp));
    assert_eq!(third.query.edns.as_ref().unwrap().options[0], EdnsOption::Cookie { client, server: b"another!".to_vec() });
    reply(&mut engine, &third, at(40), |response| {
        response.rcode = Rcode::BADCOOKIE;
        response.edns = Some(Edns::default());
    });
    let fourth = sent(&mut engine);
    assert_eq!((fourth.to(), fourth.transport()), (second.to(), Transport::Tcp));
    reply(&mut engine, &fourth, at(50), |response| {
        response.rcode = Rcode::BADCOOKIE;
        response.edns = Some(Edns::default());
    });
    // On a connection the cookie should not have mattered: the server has failed, and the
    // other one is shown a cookie of its own.
    let other = sent(&mut engine);
    assert_eq!(other.server().to_string(), "192.0.2.54:53");
    let Some(EdnsOption::Cookie { client: other_client, server }) = other.query.edns.as_ref().unwrap().options.first().cloned() else { panic!("no cookie") };
    assert!(server.is_empty() && other_client != client);
}

#[test]
fn aliases_lead_to_the_records() {
    let mut engine = with_servers(&["192.0.2.53"]);
    // The whole way in one answer, with a record that has nothing to do with it.
    let id = ask(&mut engine, "www.example.com", Type::A, at(0));
    let sent = sent(&mut engine);
    reply_with(&mut engine, &sent, at(10), vec![cname("www.example.com", 300, "cdn.example.net"), cname("cdn.example.net", 300, "edge.example.org"), a("edge.example.org", 60, "192.0.2.1"), a("stray.example", 60, "192.0.2.66")]);
    let answer = answer(&mut engine, id);
    assert_eq!((answer.name().to_string().as_str(), addresses(&answer), answer.answers.len()), ("edge.example.org.", vec!["192.0.2.1".to_owned()], 3));
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn an_alias_without_the_records_it_leads_to_is_followed() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "www.example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(10), vec![cname("www.example.com", 300, "cdn.example.net")]);
    let second = sent(&mut engine);
    assert_eq!(second.question(), ("cdn.example.net.".to_owned(), Type::A));
    reply_with(&mut engine, &second, at(20), vec![cname("cdn.example.net", 300, "edge.example.org")]);
    let third = sent(&mut engine);
    assert_eq!(third.question().0, "edge.example.org.");
    reply_with(&mut engine, &third, at(30), vec![a("edge.example.org", 60, "192.0.2.1")]);
    let answer = answer(&mut engine, id);
    assert_eq!(answer.question, Question::new(name("www.example.com"), Type::A));
    assert_eq!((answer.name().to_string().as_str(), addresses(&answer), answer.answers.len()), ("edge.example.org.", vec!["192.0.2.1".to_owned()], 3));

    // Asked for the alias itself, the alias is the answer.
    let id = ask(&mut engine, "alias.example.com", Type::CNAME, at(40));
    let sent = sent(&mut engine);
    reply_with(&mut engine, &sent, at(50), vec![cname("alias.example.com", 300, "target.example.com")]);
    assert_eq!(answer_of_kind(&mut engine, id), 1);
    assert!(engine.poll_exchange().is_none());
}

fn answer_of_kind(engine: &mut Engine, id: QueryId) -> usize {
    answer(engine, id).data().count()
}

#[test]
fn an_alias_that_leads_to_a_name_without_records_is_an_answer_without_records() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "www.example.com", Type::AAAA, at(0));
    let sent = sent(&mut engine);
    // The start of the zone says that the server looked and found none.
    reply(&mut engine, &sent, at(10), |response| {
        response.answers = vec![cname("www.example.com", 300, "cdn.example.net")];
        response.authorities = vec![soa("example.net", 60)];
    });
    let answer = answer(&mut engine, id);
    assert_eq!((answer.rcode, answer.has_data(), answer.name().to_string().as_str()), (Rcode::NOERROR, false, "cdn.example.net."));
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn aliases_that_lead_round_or_on_and_on_end_the_question() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "a.example", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(10), vec![cname("a.example", 300, "b.example")]);
    let second = sent(&mut engine);
    reply_with(&mut engine, &second, at(20), vec![cname("b.example", 300, "a.example")]);
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Aliases))));

    let id = ask(&mut engine, "0.chain.example", Type::A, at(30));
    for hop in 0..9 {
        let sent = sent(&mut engine);
        assert_eq!(sent.question().0, format!("{hop}.chain.example."));
        reply_with(&mut engine, &sent, at(40), vec![cname(&format!("{hop}.chain.example"), 300, &format!("{}.chain.example", hop + 1))]);
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Aliases))));
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn the_names_that_standards_set_apart_are_answered_without_asking() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "localhost", Type::A, at(0));
    let answer = answer(&mut engine, id);
    assert_eq!((addresses(&answer), answer.source), (vec!["127.0.0.1".to_owned()], Source::Special));
    let id = ask(&mut engine, "db.localhost", Type::AAAA, at(0));
    assert_eq!(addresses(&answer_for(&mut engine, id)), ["::1"]);
    let id = ask(&mut engine, "localhost", Type::MX, at(0));
    let answer = answer_for(&mut engine, id);
    assert_eq!((answer.rcode, answer.has_data()), (Rcode::NOERROR, false));
    for (text, kind) in [("example.invalid", Type::A), ("abcdefghijklmnop.onion", Type::AAAA), ("printer.local", Type::TXT)] {
        let id = ask(&mut engine, text, kind, at(0));
        let answer = answer_for(&mut engine, id);
        assert_eq!((answer.rcode, answer.source), (Rcode::NXDOMAIN, Source::Special), "{text}");
    }
    assert!(engine.poll_exchange().is_none());

    // Such a name is the name of a host as it stands: no search domain is put behind it.
    let scope = Scope::new(vec![plain("192.0.2.53")]).search(&["corp.example"]).local(true);
    let hosts = Hosts::parse("192.0.2.7 printer");
    let mut searching = Engine::new(Config { scopes: vec![scope], hosts, ..Config::default() }, [7; 32]);
    for (text, expected) in [("localhost", "127.0.0.1"), ("printer", "192.0.2.7")] {
        let id = ask(&mut searching, text, Type::A, at(0));
        assert_eq!(addresses(&answer_for(&mut searching, id)), [expected]);
    }
    assert!(searching.poll_exchange().is_none());
    ask(&mut searching, "other", Type::A, at(0));
    assert_eq!(sent(&mut searching).question().0, "other.corp.example.");

    // With that turned off, they are names like any other.
    let options = Options { special_names: false, ..Options::default() };
    let mut plain_engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    ask(&mut plain_engine, "example.invalid", Type::A, at(0));
    assert_eq!(sent(&mut plain_engine).question().0, "example.invalid.");
}

fn answer_for(engine: &mut Engine, id: QueryId) -> Answer {
    answer(engine, id)
}

#[test]
fn the_hosts_entries_answer_for_their_names_and_addresses() {
    let hosts = Hosts::parse("192.0.2.7 printer.example printer\n2001:db8::7 printer.example\n192.0.2.8 v4only.example");
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], hosts, ..Config::default() }, [7; 32]);
    let id = ask(&mut engine, "printer.example", Type::A, at(0));
    let answer = answer(&mut engine, id);
    assert_eq!((addresses(&answer), answer.source), (vec!["192.0.2.7".to_owned()], Source::Hosts));
    let id = ask(&mut engine, "PRINTER.example", Type::AAAA, at(0));
    assert_eq!(addresses(&answer_for(&mut engine, id)), ["2001:db8::7"]);
    let id = ask(&mut engine, "7.2.0.192.in-addr.arpa", Type::PTR, at(0));
    let answer = answer_for(&mut engine, id);
    assert_eq!(answer.data().map(|record| record.data.to_string()).collect::<Vec<_>>(), ["printer.example.", "printer."]);
    assert!(engine.poll_exchange().is_none());
    // The entries know addresses and names, and nothing else.
    ask(&mut engine, "printer.example", Type::MX, at(0));
    assert_eq!(sent(&mut engine).question(), ("printer.example.".to_owned(), Type::MX));
    ask(&mut engine, "1.1.0.198.in-addr.arpa", Type::PTR, at(0));
    assert_eq!(sent(&mut engine).question().0, "1.1.0.198.in-addr.arpa.");
}

#[test]
fn the_names_of_one_network_are_asked_of_its_servers_alone() {
    // A scope that is not of the network of the host.
    let mut public = with_servers(&["192.0.2.53"]);
    for (text, kind) in [("printer", Type::A), ("1.0.0.10.in-addr.arpa", Type::PTR), ("nas.home.arpa", Type::A)] {
        let id = ask(&mut public, text, kind, at(0));
        let answer = answer(&mut public, id);
        assert_eq!((answer.rcode, answer.source), (Rcode::NXDOMAIN, Source::Special), "{text}");
    }
    assert!(public.poll_exchange().is_none());
    // A name of one label that is written with the dot of the root is a domain of the
    // Internet, and anyone is asked for it.
    public.start(Request::new(name("com"), Type::NS).rooted(), at(0));
    assert_eq!(sent(&mut public).question(), ("com.".to_owned(), Type::NS));

    let scopes = vec![Scope::new(vec![plain("192.0.2.53")]), Scope::new(vec![plain("10.0.0.53")]).local(true)];
    let mut both = engine(scopes);
    for (text, kind) in [("printer", Type::A), ("1.0.0.10.in-addr.arpa", Type::PTR)] {
        ask(&mut both, text, kind, at(0));
        assert_eq!(sent(&mut both).server().to_string(), "10.0.0.53:53", "{text}");
    }
    ask(&mut both, "example.com", Type::A, at(0));
    assert_eq!(sent(&mut both).server().to_string(), "192.0.2.53:53");
    // A scope that has a domain for such a name is asked whether it is of the network or not.
    let mut named = engine(vec![Scope::new(vec![plain("192.0.2.53")]).domains(&["home.arpa"])]);
    ask(&mut named, "nas.home.arpa", Type::A, at(0));
    assert_eq!(sent(&mut named).server().to_string(), "192.0.2.53:53");
}

#[test]
fn a_name_goes_to_the_scope_with_the_longest_domain_it_lies_under() {
    let scopes = vec![
        Scope::new(vec![plain("192.0.2.53")]),
        Scope::new(vec![plain("10.0.0.53")]).domains(&["corp.example"]),
        Scope::new(vec![plain("10.1.0.53")]).domains(&["lab.corp.example", "test"]),
        Scope::new(vec![plain("10.2.0.53")]).domains(&["corp.example"]),
    ];
    let mut engine = engine(scopes);
    for (text, server) in [("example.com", "192.0.2.53:53"), ("www.corp.example", "10.0.0.53:53"), ("corp.example", "10.0.0.53:53"), ("x.lab.corp.example", "10.1.0.53:53"), ("a.test", "10.1.0.53:53"), ("notcorp.example", "192.0.2.53:53")] {
        ask(&mut engine, text, Type::A, at(0));
        assert_eq!(sent(&mut engine).server().to_string(), server, "{text}");
    }
    // The scopes of the same domain are gone through in their order, and no other scope is.
    let options = Options { attempts: 1, ..Options::default() };
    let scopes = engine.config().scopes.clone();
    let mut engine = Engine::new(Config { scopes, options, ..Config::default() }, [7; 32]);
    let id = ask(&mut engine, "www.corp.example", Type::A, at(0));
    for server in ["10.0.0.53:53", "10.2.0.53:53"] {
        let sent = sent(&mut engine);
        assert_eq!(sent.server().to_string(), server);
        reply(&mut engine, &sent, at(10), |response| response.rcode = Rcode::SERVFAIL);
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::SERVFAIL)))));
}

#[test]
fn a_scope_with_the_root_among_its_domains_takes_every_other_name_too() {
    let options = Options { attempts: 1, ..Options::default() };
    let scopes = vec![
        Scope::new(vec![plain("192.0.2.53")]),
        Scope::new(vec![plain("10.0.0.53")]).domains(&["corp.example", "."]),
        Scope::new(vec![plain("10.1.0.53")]).domains(&["lab.corp.example"]),
    ];
    let mut engine = Engine::new(Config { scopes, options, ..Config::default() }, [7; 32]);
    // Its own domain is its alone, and a longer one is another scope's.
    for (text, server) in [("www.corp.example", "10.0.0.53:53"), ("x.lab.corp.example", "10.1.0.53:53")] {
        ask(&mut engine, text, Type::A, at(0));
        assert_eq!(sent(&mut engine).server().to_string(), server, "{text}");
    }
    // A name under nobody's domains goes to it and to the scope for every name, in their order.
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    for server in ["192.0.2.53:53", "10.0.0.53:53"] {
        let sent = sent(&mut engine);
        assert_eq!(sent.server().to_string(), server);
        reply(&mut engine, &sent, at(10), |response| response.rcode = Rcode::SERVFAIL);
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::SERVFAIL)))));
    // The root alone is no domain a name of the network of the host lies under: such a name
    // stays with the scopes of that network.
    let id = ask(&mut engine, "printer", Type::A, at(20));
    assert_eq!(answer(&mut engine, id).rcode, Rcode::NXDOMAIN);
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn without_a_server_for_a_name_the_question_ends_at_once() {
    let mut engine = engine(vec![Scope::new(vec![plain("10.0.0.53")]).domains(&["corp.example"])]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::NoServers))));
    let mut empty = Engine::new(Config::default(), [7; 32]);
    let id = ask(&mut empty, "example.com", Type::A, at(0));
    assert_eq!(finished(&mut empty, id), (Vec::new(), Some(Err(Error::NoServers))));
    let id = empty.start(Request::new(name("example.com"), Type::A).kinds(&[]), at(0));
    assert_eq!(finished(&mut empty, id), (Vec::new(), Some(Err(Error::Invalid))));
}

#[test]
fn an_answer_that_ran_out_is_given_when_the_servers_stay_silent() {
    let mut engine = with_servers(&["192.0.2.53"]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(0), vec![a("example.com", 60, "192.0.2.1")]);
    outcomes(&mut engine);

    // A second after it ran out, the server is asked, and for 1.8 seconds the program waits.
    let id = ask(&mut engine, "example.com", Type::A, at(61_000));
    let renewal = sent(&mut engine);
    assert_eq!(engine.next_wake(), Some(at(62_800)));
    engine.advance(at(62_799));
    assert!(engine.poll_outcome().is_none());
    engine.advance(at(62_800));
    let stale = answer(&mut engine, id);
    assert_eq!((stale.source, stale.answers[0].ttl, addresses(&stale)), (Source::Stale, 30, vec!["192.0.2.1".to_owned()]));
    assert_eq!(stale.errors, [(ede::STALE_ANSWER, String::new())]);
    // Whoever asks while the server is still asked gets the same without waiting.
    let id = ask(&mut engine, "example.com", Type::A, at(63_000));
    assert_eq!(answer(&mut engine, id).source, Source::Stale);
    assert!(engine.poll_exchange().is_none());

    // The server stays silent through both attempts. For 30 seconds after that it is left
    // alone.
    engine.advance(at(66_000));
    let again = sent(&mut engine);
    engine.advance(at(71_000));
    assert!(engine.poll_exchange().is_none());
    let id = ask(&mut engine, "example.com", Type::A, at(100_999));
    assert_eq!(answer(&mut engine, id).source, Source::Stale);
    assert!(engine.poll_exchange().is_none());
    let _ = (renewal, again);

    // Then it is asked again, and when it answers, the answer is new.
    let id = ask(&mut engine, "example.com", Type::A, at(101_000));
    let renewed = sent(&mut engine);
    reply_with(&mut engine, &renewed, at(101_010), vec![a("example.com", 60, "192.0.2.2")]);
    let fresh = answer(&mut engine, id);
    assert_eq!((fresh.source, addresses(&fresh)), (Source::Server("192.0.2.53:53".parse().unwrap()), vec!["192.0.2.2".to_owned()]));
    assert_eq!(engine.stats().stale, 3);
}

#[test]
fn an_answer_that_ran_out_is_given_at_once_when_the_servers_fail() {
    let options = Options { attempts: 1, ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    ask(&mut engine, "gone.example", Type::A, at(0));
    let first = sent(&mut engine);
    reply_missing(&mut engine, &first, at(0), 60);
    outcomes(&mut engine);
    let id = ask(&mut engine, "gone.example", Type::A, at(70_000));
    let renewal = sent(&mut engine);
    reply(&mut engine, &renewal, at(70_010), |response| response.rcode = Rcode::SERVFAIL);
    let stale = answer(&mut engine, id);
    assert_eq!((stale.rcode, stale.source, &stale.errors[..]), (Rcode::NXDOMAIN, Source::Stale, &[(ede::STALE_NXDOMAIN_ANSWER, String::new())][..]));
    assert_eq!(stale.authorities[0].ttl, 30);
}

#[test]
fn without_keeping_answers_past_their_time_a_silent_server_means_no_answer() {
    let mut options = Options { attempts: 1, ..Options::default() };
    options.cache.stale = Duration::ZERO;
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(0), vec![a("example.com", 60, "192.0.2.1")]);
    outcomes(&mut engine);
    let id = ask(&mut engine, "example.com", Type::A, at(61_000));
    sent(&mut engine);
    assert_eq!(engine.next_wake(), Some(at(66_000)));
    engine.advance(at(66_000));
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Timeout))));
}

#[test]
fn an_answer_that_is_about_to_run_out_is_renewed_while_it_is_still_given() {
    let mut engine = with_servers(&["192.0.2.53"]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(0), vec![a("example.com", 100, "192.0.2.1")]);
    outcomes(&mut engine);

    let id = ask(&mut engine, "example.com", Type::A, at(89_000));
    assert_eq!(answer(&mut engine, id).source, Source::Cache);
    assert!(engine.poll_exchange().is_none());
    // With a tenth of its time left it is given, and asked for in the background.
    let id = ask(&mut engine, "example.com", Type::A, at(90_000));
    let given = answer(&mut engine, id);
    assert_eq!((given.source, given.answers[0].ttl), (Source::Cache, 10));
    let renewal = sent(&mut engine);
    // Asked for again in the meantime, it is not asked for twice.
    let id = ask(&mut engine, "example.com", Type::A, at(91_000));
    assert_eq!(answer(&mut engine, id).source, Source::Cache);
    assert!(engine.poll_exchange().is_none());
    reply_with(&mut engine, &renewal, at(92_000), vec![a("example.com", 100, "192.0.2.2")]);
    assert!(engine.poll_outcome().is_none());
    let id = ask(&mut engine, "example.com", Type::A, at(150_000));
    let renewed = answer(&mut engine, id);
    assert_eq!((renewed.source, renewed.answers[0].ttl, addresses(&renewed)), (Source::Cache, 42, vec!["192.0.2.2".to_owned()]));
}

#[test]
fn that_a_name_does_not_exist_is_kept_only_with_the_start_of_its_zone() {
    let mut engine = with_servers(&["192.0.2.53"]);
    ask(&mut engine, "gone.example", Type::A, at(0));
    let first = sent(&mut engine);
    reply_missing(&mut engine, &first, at(0), 60);
    outcomes(&mut engine);
    let id = ask(&mut engine, "gone.example", Type::A, at(30_000));
    let kept = answer(&mut engine, id);
    assert_eq!((kept.rcode, kept.source, kept.authorities[0].ttl), (Rcode::NXDOMAIN, Source::Cache, 30));

    ask(&mut engine, "bare.example", Type::A, at(0));
    let bare = sent(&mut engine);
    reply(&mut engine, &bare, at(0), |response| response.rcode = Rcode::NXDOMAIN);
    outcomes(&mut engine);
    ask(&mut engine, "bare.example", Type::A, at(1_000));
    assert_eq!(sent(&mut engine).question().0, "bare.example.");
}

#[test]
fn several_types_are_asked_side_by_side_under_each_name() {
    let scope = Scope::new(vec![plain("192.0.2.53")]).search(&["corp.example"]).local(true);
    let mut engine = engine(vec![scope]);
    let id = engine.start(Request::new(name("host"), Type::A).kinds(&[Type::A, Type::AAAA]), at(0));
    let first = all_sent(&mut engine);
    assert_eq!(first.iter().map(Sent::question).collect::<Vec<_>>(), [("host.corp.example.".to_owned(), Type::A), ("host.corp.example.".to_owned(), Type::AAAA)]);
    // One type without records says nothing yet: the other may still have some.
    reply_missing(&mut engine, &first[0], at(10), 300);
    assert!(engine.poll_exchange().is_none() && engine.poll_outcome().is_none());
    reply_missing(&mut engine, &first[1], at(20), 300);
    let second = all_sent(&mut engine);
    assert_eq!(second.iter().map(Sent::question).collect::<Vec<_>>(), [("host.".to_owned(), Type::A), ("host.".to_owned(), Type::AAAA)]);

    // The first type that has records settles the name, and its answer is given at once.
    reply_with(&mut engine, &second[1], at(30), vec![aaaa("host", 300, "2001:db8::1")]);
    let early = outcomes(&mut engine);
    assert!(matches!(&early[..], [Outcome::Answer(of, answer)] if *of == id && answer.question.kind == Type::AAAA && addresses(answer) == ["2001:db8::1"]));
    reply(&mut engine, &second[0], at(40), |response| response.authorities = vec![soa("example", 300)]);
    let rest = outcomes(&mut engine);
    assert!(matches!(&rest[..], [Outcome::Answer(_, answer), Outcome::End(_, Ok(()))] if answer.question.kind == Type::A && !answer.has_data()));
}

#[test]
fn a_type_that_got_no_answer_does_not_take_the_answers_of_the_others_away() {
    let options = Options { attempts: 1, ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    let id = engine.start(Request::new(name("example.com"), Type::A).kinds(&[Type::A, Type::AAAA]), at(0));
    let sent = all_sent(&mut engine);
    reply_with(&mut engine, &sent[0], at(10), vec![a("example.com", 300, "192.0.2.1")]);
    engine.advance(at(5_000));
    let (answers, end) = finished(&mut engine, id);
    assert_eq!((answers.len(), end), (1, Some(Ok(()))));
    assert_eq!(addresses(&answers[0]), ["192.0.2.1"]);
}

#[test]
fn a_server_that_is_known_by_name_has_its_addresses_found_first() {
    let scopes = vec![Scope::new(vec![Server::https("dns.example")]), Scope::new(vec![plain("192.0.2.53")])];
    let mut engine = engine(scopes);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    // The addresses of the server are asked of the servers that have addresses.
    let finding = all_sent(&mut engine);
    assert_eq!(finding.iter().map(Sent::to).collect::<Vec<_>>(), [("192.0.2.53:53".to_owned(), "dns.example.".to_owned(), Type::A), ("192.0.2.53:53".to_owned(), "dns.example.".to_owned(), Type::AAAA)]);
    reply_with(&mut engine, &finding[0], at(10), vec![a("dns.example", 300, "192.0.2.80")]);
    assert!(engine.poll_exchange().is_none());
    reply(&mut engine, &finding[1], at(20), |response| response.authorities = vec![soa("example", 300)]);

    let asked = sent(&mut engine);
    let Target::Server { address, transport, name: server_name, path, link } = &asked.exchange.target else { panic!("no server") };
    assert_eq!((address.to_string().as_str(), *transport, server_name.as_deref(), &**path, *link), ("192.0.2.80:443", Transport::Https, Some("dns.example"), "/dns-query", None));
    // Over an encrypted transport the query is padded and carries no cookie.
    assert_eq!(asked.exchange.message.len() % 128, 0);
    let options = &asked.query.edns.as_ref().unwrap().options;
    assert!(matches!(&options[..], [EdnsOption::Padding(_)]));
    reply_with(&mut engine, &asked, at(30), vec![a("example.com", 300, "192.0.2.1")]);
    assert_eq!(answer(&mut engine, id).source, Source::Server("192.0.2.80:443".parse().unwrap()));
    assert!(engine.poll_outcome().is_none());

    // The addresses are known now: the next question goes straight to the server.
    ask(&mut engine, "example.org", Type::A, at(40));
    assert_eq!(sent(&mut engine).server().to_string(), "192.0.2.80:443");
    // They are asked for again when the time of their records is over.
    ask(&mut engine, "example.net", Type::A, at(320_000));
    assert_eq!(sent(&mut engine).question().0, "dns.example.");
}

#[test]
fn a_server_whose_addresses_cannot_be_found_is_passed_by() {
    let options = Options { attempts: 1, ..Options::default() };
    let scopes = vec![Scope::new(vec![Server::tls("dns.example"), plain("192.0.2.1")]), Scope::new(vec![plain("192.0.2.53")])];
    let mut engine = Engine::new(Config { scopes, options, ..Config::default() }, [7; 32]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    for sent in all_sent(&mut engine) {
        assert_eq!(sent.question().0, "dns.example.");
        reply_missing(&mut engine, &sent, at(10), 300);
    }
    let next = sent(&mut engine);
    assert_eq!(next.to(), ("192.0.2.1:53".to_owned(), "example.com.".to_owned(), Type::A));
    reply_with(&mut engine, &next, at(20), vec![a("example.com", 300, "192.0.2.9")]);
    assert!(answer(&mut engine, id).has_data());

    // With no server that has an address, there is nobody to ask for the address.
    let mut alone = engine_with(vec![Scope::new(vec![Server::quic("dns.example")])]);
    let id = ask(&mut alone, "example.com", Type::A, at(0));
    assert_eq!(finished(&mut alone, id), (Vec::new(), Some(Err(Error::NoServers))));
}

fn engine_with(scopes: Vec<Scope>) -> Engine {
    engine(scopes)
}

#[test]
fn a_host_on_the_link_is_asked_of_the_system() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "printer.local", Type::A, at(0));
    let exchange = engine.poll_exchange().unwrap();
    assert_eq!((&exchange.target, exchange.message.len(), exchange.deadline), (&Target::Host { name: name("printer.local") }, 0, at(5_000)));
    engine.host_answered(exchange.id, &[ip("192.0.2.7"), ip("fe80::7")], at(10));
    let answer = answer(&mut engine, id);
    assert_eq!((addresses(&answer), answer.source), (vec!["192.0.2.7".to_owned()], Source::Link));

    let id = ask(&mut engine, "printer.local", Type::AAAA, at(20));
    let exchange = engine.poll_exchange().unwrap();
    engine.host_answered(exchange.id, &[ip("192.0.2.7"), ip("fe80::7")], at(30));
    assert_eq!(addresses(&answer_for(&mut engine, id)), ["fe80::7"]);

    let id = ask(&mut engine, "nobody.local", Type::A, at(40));
    let exchange = engine.poll_exchange().unwrap();
    engine.failed(exchange.id, Error::Network(std::io::ErrorKind::NotFound), at(50));
    let answer = answer_for(&mut engine, id);
    assert_eq!((answer.rcode, answer.source), (Rcode::NXDOMAIN, Source::Link));

    let id = ask(&mut engine, "slow.local", Type::A, at(60));
    let exchange = engine.poll_exchange().unwrap();
    engine.advance(at(5_060));
    assert_eq!(engine.poll_cancel(), Some(exchange.id));
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Timeout))));

    // A message where the addresses of the system belong is no answer, and the question ends.
    let id = ask(&mut engine, "odd.local", Type::A, at(6_000));
    let exchange = engine.poll_exchange().unwrap();
    engine.answered(exchange.id, b"no addresses", at(6_010));
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Malformed))));
    assert_eq!(engine.next_wake(), None);
}

#[test]
fn another_configuration_takes_over_the_questions_that_are_being_asked() {
    let mut engine = with_servers(&["192.0.2.1"]);
    let waiting = ask(&mut engine, "example.com", Type::A, at(0));
    let old = sent(&mut engine);
    let kept = ask(&mut engine, "kept.example", Type::A, at(0));
    let kept_sent = sent(&mut engine);
    reply_with(&mut engine, &kept_sent, at(5), vec![a("kept.example", 300, "192.0.2.5")]);
    answer(&mut engine, kept);

    let scope = Scope::new(vec![plain("192.0.2.2")]).search(&["new.example"]);
    engine.reconfigure(Config { scopes: vec![scope], ..Config::default() }, at(10));
    assert_eq!(engine.poll_cancel(), Some(old.exchange.id));
    let new = sent(&mut engine);
    assert_eq!((new.to(), new.exchange.deadline), (("192.0.2.2:53".to_owned(), "example.com.".to_owned(), Type::A), at(5_010)));
    // The answer of the old server is not waited for, and what was kept is gone.
    reply_with(&mut engine, &old, at(20), vec![a("example.com", 300, "192.0.2.66")]);
    assert!(engine.poll_outcome().is_none());
    ask(&mut engine, "kept.example", Type::A, at(20));
    assert_eq!(sent(&mut engine).server().to_string(), "192.0.2.2:53");
    reply_with(&mut engine, &new, at(30), vec![a("example.com", 300, "192.0.2.9")]);
    assert_eq!(addresses(&answer(&mut engine, waiting)), ["192.0.2.9"]);
    // The search domains of the new configuration count from now on.
    ask(&mut engine, "host", Type::A, at(40));
    assert_eq!(sent(&mut engine).question().0, "host.new.example.");
    assert_eq!(engine.config().scopes.len(), 1);
}

#[test]
fn letting_go_of_what_is_known_keeps_the_questions_that_are_being_asked() {
    let mut engine = with_servers(&["192.0.2.1", "192.0.2.2"]);
    ask(&mut engine, "kept.example", Type::A, at(0));
    let kept = sent(&mut engine);
    let Some(EdnsOption::Cookie { client: before, .. }) = kept.query.edns.as_ref().unwrap().options.first().cloned() else { panic!("no cookie") };
    reply_with(&mut engine, &kept, at(5), vec![a("kept.example", 300, "192.0.2.5")]);
    outcomes(&mut engine);
    // The first server fails and would be tried last.
    ask(&mut engine, "fails.example", Type::A, at(10));
    let failing = sent(&mut engine);
    reply(&mut engine, &failing, at(15), |response| response.rcode = Rcode::SERVFAIL);
    let pending = sent(&mut engine);
    assert_eq!(pending.server().to_string(), "192.0.2.2:53");

    engine.flush();
    assert_eq!(engine.stats().cache_entries, 0);
    assert!(engine.poll_cancel().is_none());
    ask(&mut engine, "kept.example", Type::A, at(20));
    let again = sent(&mut engine);
    assert_eq!(again.server().to_string(), "192.0.2.1:53");
    // On another network the resolver is another client to the server.
    let Some(EdnsOption::Cookie { client: after, .. }) = again.query.edns.as_ref().unwrap().options.first().cloned() else { panic!("no cookie") };
    assert_ne!(before, after);
    reply_with(&mut engine, &pending, at(30), vec![a("fails.example", 300, "192.0.2.6")]);
    assert_eq!(outcomes(&mut engine).len(), 2);
}

#[test]
fn a_question_that_was_let_go_of_gets_no_answer_and_its_answer_is_kept() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let sent = sent(&mut engine);
    engine.cancel(id);
    reply_with(&mut engine, &sent, at(10), vec![a("example.com", 300, "192.0.2.1")]);
    assert!(engine.poll_outcome().is_none());
    let again = ask(&mut engine, "example.com", Type::A, at(20));
    assert_eq!(answer(&mut engine, again).source, Source::Cache);
}

#[test]
fn what_is_known_without_asking_can_be_looked_at() {
    let scope = Scope::new(vec![plain("192.0.2.53")]).search(&["corp.example"]).local(true);
    let mut engine = engine(vec![scope]);
    let request = Request::new(name("host"), Type::A);
    assert_eq!(engine.peek(&request, at(0)), None);
    assert!(engine.poll_exchange().is_none());
    let id = engine.start(request.clone(), at(0));
    let first = sent(&mut engine);
    reply_missing(&mut engine, &first, at(10), 300);
    let second = sent(&mut engine);
    reply_with(&mut engine, &second, at(20), vec![cname("host", 300, "real.example")]);
    let third = sent(&mut engine);
    reply_with(&mut engine, &third, at(30), vec![a("real.example", 300, "192.0.2.7")]);
    let asked = answer(&mut engine, id);

    let seen = engine.peek(&request, at(1_000)).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].question.clone(), addresses(&seen[0]), seen[0].source, seen[0].answers.len()), (asked.question, vec!["192.0.2.7".to_owned()], Source::Cache, 2));
    assert_eq!(addresses(&engine.peek(&Request::new(name("localhost"), Type::A), at(0)).unwrap()[0]), ["127.0.0.1"]);
    assert_eq!(engine.peek(&Request::new(name("other.example"), Type::A), at(0)), None);
    // Looking does not ask: nothing was sent, and nothing was counted as a question.
    assert!(engine.poll_exchange().is_none());
    assert_eq!(engine.stats().queries, 1);
}

#[test]
fn the_servers_take_turns_where_they_are_told_to() {
    let options = Options { rotate: true, ..Options::default() };
    let scope = Scope::new(vec![plain("192.0.2.1"), plain("192.0.2.2"), plain("192.0.2.3")]);
    let mut engine = Engine::new(Config { scopes: vec![scope], options, ..Config::default() }, [7; 32]);
    let mut first = Vec::new();
    for index in 0..4 {
        ask(&mut engine, &format!("{index}.example"), Type::A, at(0));
        first.push(sent(&mut engine).server().to_string());
    }
    assert_eq!(first, ["192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53", "192.0.2.1:53"]);
}

#[test]
fn a_query_says_what_the_options_tell_it_to() {
    let options = Options { dnssec_ok: true, checking_disabled: true, cookies: false, udp_size: 4096, client_subnet: Some((ip("198.51.100.77"), 24)), ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let sent = sent(&mut engine);
    let edns = sent.query.edns.as_ref().unwrap();
    assert_eq!((edns.udp_size, edns.dnssec_ok, sent.query.checking_disabled), (4096, true, true));
    assert_eq!(edns.options, [EdnsOption::ClientSubnet { address: ip("198.51.100.0"), source: 24, scope: 0 }]);

    let without = Options { edns: false, ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options: without, ..Config::default() }, [7; 32]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let query = self::sent(&mut engine).query;
    assert_eq!(query.edns, None);
    // A subnet that no address has is told to nobody.
    let wrong = Options { cookies: false, client_subnet: Some((ip("198.51.100.77"), 33)), ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options: wrong, ..Config::default() }, [7; 32]);
    ask(&mut engine, "example.com", Type::A, at(0));
    assert!(self::sent(&mut engine).query.edns.unwrap().options.is_empty());
}

#[test]
fn what_a_request_says_of_signatures_is_said_to_the_servers_and_kept_apart() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let plain = Request::new(name("example.com"), Type::A);
    engine.start(plain.clone(), at(0));
    let first = sent(&mut engine);
    assert!(!first.query.checking_disabled && !first.query.edns.as_ref().unwrap().dnssec_ok);
    reply_with(&mut engine, &first, at(10), vec![a("example.com", 300, "192.0.2.1")]);

    // The same question with the signatures wanted is another question to the servers.
    engine.start(plain.clone().dnssec_ok(true), at(20));
    let signed = sent(&mut engine);
    assert!(!signed.query.checking_disabled && signed.query.edns.as_ref().unwrap().dnssec_ok);
    reply_with(&mut engine, &signed, at(30), vec![a("example.com", 300, "192.0.2.1")]);
    engine.start(plain.clone().dnssec_ok(true).checking_disabled(true), at(40));
    let unchecked = sent(&mut engine);
    assert!(unchecked.query.checking_disabled && unchecked.query.edns.as_ref().unwrap().dnssec_ok);
    reply_with(&mut engine, &unchecked, at(50), vec![a("example.com", 300, "192.0.2.1")]);
    outcomes(&mut engine);

    // Each of the three is kept, and given to who asks in the same way.
    for request in [plain.clone(), plain.clone().dnssec_ok(true), plain.clone().dnssec_ok(true).checking_disabled(true)] {
        assert_eq!(engine.peek(&request, at(60)).unwrap()[0].source, Source::Cache);
    }
    assert_eq!(engine.peek(&plain.checking_disabled(true), at(60)), None);
    assert!(engine.poll_exchange().is_none());
    assert_eq!(engine.stats().cache_entries, 3);
}

#[test]
fn the_same_seed_and_the_same_things_going_in_give_the_same_things_coming_out() {
    let run = |seed: [u8; 32]| {
        let scope = Scope::new(vec![plain("192.0.2.1"), plain("192.0.2.2")]).search(&["corp.example"]).local(true);
        let mut engine = Engine::new(Config { scopes: vec![scope], ..Config::default() }, seed);
        let mut log = Vec::new();
        for (index, text) in ["host", "www.example.com", "example.org"].iter().enumerate() {
            engine.start(Request::new(name(text), Type::A).kinds(&[Type::A, Type::AAAA]), at(index as u64));
        }
        for step in 0..12u64 {
            for sent in all_sent(&mut engine) {
                log.push(format!("{:?} {:?}", sent.exchange.target, sent.exchange.message));
                if step % 3 != 0 {
                    reply_missing(&mut engine, &sent, at(100 * step), 60);
                }
            }
            engine.advance(at(5_000 * (step + 1)));
            log.extend(outcomes(&mut engine).iter().map(|outcome| format!("{outcome:?}")));
            log.extend(std::iter::from_fn(|| engine.poll_cancel()).map(|id| format!("{id:?}")));
        }
        log
    };
    let first = run([1; 32]);
    assert!(first.len() > 20);
    assert_eq!(first, run([1; 32]));
    assert_ne!(first, run([2; 32]));
}

#[test]
fn what_happens_inside_can_be_watched() {
    let mut engine = with_servers(&["192.0.2.1", "192.0.2.2"]);
    let question = Question::new(name("example.com"), Type::A);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply(&mut engine, &first, at(30), |response| response.rcode = Rcode::SERVFAIL);
    let second = sent(&mut engine);
    reply_with(&mut engine, &second, at(70), vec![a("example.com", 300, "192.0.2.1")]);
    ask(&mut engine, "example.com", Type::A, at(100));
    engine.start(Request::new(name("example.invalid"), Type::A).kinds(&[]), at(200));
    let events: Vec<Event> = std::iter::from_fn(|| engine.poll_event()).collect();
    let udp = Transport::Udp;
    assert_eq!(
        events,
        [
            Event::Asked { question: question.clone(), server: "192.0.2.1:53".parse().unwrap(), transport: udp, took: Duration::from_millis(30), result: Err(Error::Server(Rcode::SERVFAIL)) },
            Event::Asked { question: question.clone(), server: "192.0.2.2:53".parse().unwrap(), transport: udp, took: Duration::from_millis(40), result: Ok(Rcode::NOERROR) },
            Event::Answered { question: question.clone(), source: Source::Server("192.0.2.2:53".parse().unwrap()), rcode: Rcode::NOERROR, took: Duration::from_millis(70) },
            Event::Answered { question, source: Source::Cache, rcode: Rcode::NOERROR, took: Duration::ZERO },
            Event::Failed { name: name("example.invalid"), error: Error::Invalid, took: Duration::ZERO },
        ]
    );
}

#[test]
fn servers_asked_at_once_pass_by_those_whose_addresses_are_found_to_be_none_at_once() {
    // The names of two of the servers do not exist, which is known without asking.
    let scope = Scope::new(vec![Server::https("a.invalid"), Server::tls("b.invalid"), plain("192.0.2.1")]).race();
    let mut engine = engine(vec![scope]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    for round in 0..2 {
        let sent = all_sent(&mut engine);
        assert_eq!(sent.iter().map(Sent::to).collect::<Vec<_>>(), [("192.0.2.1:53".to_owned(), "example.com.".to_owned(), Type::A)], "round {round}");
        reply(&mut engine, &sent[0], at(10), |response| response.rcode = Rcode::SERVFAIL);
    }
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::SERVFAIL)))));
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn servers_asked_at_once_wait_for_the_addresses_of_those_known_by_name() {
    let options = Options { attempts: 1, ..Options::default() };
    let scopes = vec![Scope::new(vec![Server::https("dns.example"), plain("192.0.2.1")]).race()];
    let mut engine = Engine::new(Config { scopes, options, ..Config::default() }, [7; 32]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    // The question goes to the server that has an address, and so do the questions for the
    // addresses of the other.
    let sent = all_sent(&mut engine);
    let to = |server: &str, name: &str, kind: Type| (server.to_owned(), name.to_owned(), kind);
    assert_eq!(sent.iter().map(Sent::to).collect::<Vec<_>>(), [to("192.0.2.1:53", "example.com.", Type::A), to("192.0.2.1:53", "dns.example.", Type::A), to("192.0.2.1:53", "dns.example.", Type::AAAA)]);
    // The one that was asked fails: the question waits for the other, and is not sent again.
    reply(&mut engine, &sent[0], at(10), |response| response.rcode = Rcode::SERVFAIL);
    assert!(engine.poll_exchange().is_none() && engine.poll_outcome().is_none());
    reply_with(&mut engine, &sent[1], at(20), vec![a("dns.example", 300, "192.0.2.80")]);
    reply(&mut engine, &sent[2], at(30), |response| response.authorities = vec![soa("example", 300)]);
    let asked = sent_one(&mut engine);
    assert_eq!((asked.to(), asked.transport()), (to("192.0.2.80:443", "example.com.", Type::A), Transport::Https));
    reply_with(&mut engine, &asked, at(40), vec![a("example.com", 300, "192.0.2.9")]);
    assert_eq!(addresses(&answer(&mut engine, id)), ["192.0.2.9"]);
}

/// The one message the engine wants sent.
fn sent_one(engine: &mut Engine) -> Sent {
    let mut sent = all_sent(engine);
    assert_eq!(sent.len(), 1, "{:?}", sent.iter().map(Sent::to).collect::<Vec<_>>());
    sent.remove(0)
}

fn rrsig(owner: &str) -> Record {
    Record::new(name(owner), 300, Data::Unknown { kind: Type::RRSIG, data: vec![0, 5, 13, 3, 0, 0, 1, 44] })
}

#[test]
fn the_signature_of_an_alias_in_front_of_it_does_not_end_the_way() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = engine.start(Request::new(name("www.example.com"), Type::A).dnssec_ok(true), at(0));
    let sent = sent(&mut engine);
    reply_with(&mut engine, &sent, at(10), vec![rrsig("www.example.com"), cname("www.example.com", 300, "cdn.example.net"), rrsig("cdn.example.net"), a("cdn.example.net", 300, "192.0.2.1")]);
    let answer = answer(&mut engine, id);
    assert_eq!((answer.name().to_string().as_str(), addresses(&answer), answer.answers.len()), ("cdn.example.net.", vec!["192.0.2.1".to_owned()], 4));
    assert!(engine.poll_exchange().is_none());
}

#[test]
fn an_answer_along_aliases_says_what_every_answer_on_the_way_says() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "www.example.com", Type::A, at(0));
    // The alias is not checked, and its server says something of it; the records at its
    // target are checked.
    let first = sent(&mut engine);
    reply(&mut engine, &first, at(10), |response| {
        response.answers = vec![cname("www.example.com", 300, "signed.example.net")];
        response.edns = Some(Edns { options: vec![EdnsOption::ExtendedError { code: ede::NOT_AUTHORITATIVE, text: "the alias".to_owned() }], ..Edns::default() });
    });
    let second = sent(&mut engine);
    reply(&mut engine, &second, at(20), |response| {
        response.answers = vec![a("signed.example.net", 300, "192.0.2.1")];
        response.authentic_data = true;
    });
    let answer = answer(&mut engine, id);
    assert_eq!((answer.authentic, addresses(&answer), &answer.errors[..]), (false, vec!["192.0.2.1".to_owned()], &[(ede::NOT_AUTHORITATIVE, "the alias".to_owned())][..]));

    // Where every answer on the way is checked, so is the answer.
    let id = ask(&mut engine, "all.example.com", Type::A, at(30));
    let first = sent(&mut engine);
    reply(&mut engine, &first, at(40), |response| {
        response.answers = vec![cname("all.example.com", 300, "signed.example.net")];
        response.authentic_data = true;
    });
    assert!(answer_for(&mut engine, id).authentic);
}

#[test]
fn aliases_that_lead_round_within_one_answer_end_the_question() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let rings: [&[(&str, &str)]; 3] = [&[("a.example", "a.example")], &[("a.example", "b.example"), ("b.example", "a.example")], &[("a.example", "b.example"), ("b.example", "c.example"), ("c.example", "b.example")]];
    for ring in rings {
        let id = ask(&mut engine, "a.example", Type::A, at(0));
        let sent = sent(&mut engine);
        reply_with(&mut engine, &sent, at(10), ring.iter().map(|(owner, target)| cname(owner, 0, target)).collect());
        assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Aliases))), "{ring:?}");
        assert!(engine.poll_exchange().is_none(), "{ring:?}");
    }
}

#[test]
fn aliases_that_lead_back_across_answers_end_the_question() {
    // The first answer leads on, and the second back through a name the first passed: with
    // the start of its zone, with records at its end, and through a name in its middle.
    type Ring = (&'static [(&'static str, &'static str)], &'static [(&'static str, &'static str)], bool);
    let rings: [Ring; 3] = [
        (&[("a.example", "b.example")], &[("b.example", "a.example")], false),
        (&[("a.example", "b.example")], &[("b.example", "a.example"), ("a.example", "c.example")], true),
        (&[("a.example", "b.example"), ("b.example", "c.example")], &[("c.example", "b.example"), ("b.example", "d.example")], true),
    ];
    for (first, second, records) in rings {
        let mut engine = with_servers(&["192.0.2.53"]);
        let id = ask(&mut engine, "a.example", Type::A, at(0));
        let asked = sent(&mut engine);
        reply_with(&mut engine, &asked, at(10), first.iter().map(|(owner, target)| cname(owner, 300, target)).collect());
        let again = sent(&mut engine);
        let end = second.last().unwrap().1;
        reply(&mut engine, &again, at(20), |response| {
            response.answers = second.iter().map(|(owner, target)| cname(owner, 300, target)).collect();
            if records {
                response.answers.push(a(end, 300, "192.0.2.1"));
            } else {
                response.authorities = vec![soa("example", 300)];
            }
        });
        assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Aliases))), "{second:?}");
        assert!(engine.poll_exchange().is_none(), "{second:?}");
    }
}

#[test]
fn records_of_another_class_are_no_part_of_the_answer() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "www.example.com", Type::A, at(0));
    let sent = sent(&mut engine);
    let mut chaos = cname("www.example.com", 300, "elsewhere.example");
    chaos.class = Class::CH;
    reply_with(&mut engine, &sent, at(10), vec![chaos, a("www.example.com", 300, "192.0.2.1")]);
    let answer = answer(&mut engine, id);
    assert_eq!((answer.name().to_string().as_str(), answer.answers.len(), addresses(&answer)), ("www.example.com.", 1, vec!["192.0.2.1".to_owned()]));
}

#[test]
fn a_name_of_one_label_that_an_alias_leads_to_is_a_name_of_the_internet() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "short.example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(10), vec![cname("short.example.com", 300, "ai")]);
    let second = sent(&mut engine);
    assert_eq!(second.to(), ("192.0.2.53:53".to_owned(), "ai.".to_owned(), Type::A));
    reply_with(&mut engine, &second, at(20), vec![a("ai", 300, "192.0.2.1")]);
    assert_eq!(addresses(&answer(&mut engine, id)), ["192.0.2.1"]);
}

#[test]
fn a_name_of_one_label_is_kept_apart_for_the_internet_and_for_the_network_of_the_host() {
    let scopes = vec![Scope::new(vec![plain("192.0.2.53")]), Scope::new(vec![plain("10.0.0.53")]).local(true)];
    let mut engine = engine(scopes);
    let public = engine.start(Request::new(name("ai"), Type::A).rooted(), at(0));
    let first = sent(&mut engine);
    assert_eq!(first.server().to_string(), "192.0.2.53:53");
    reply_with(&mut engine, &first, at(10), vec![a("ai", 100, "192.0.2.1")]);
    assert_eq!(addresses(&answer(&mut engine, public)), ["192.0.2.1"]);
    // The host of that name on the network is another, which its servers are asked for.
    let nearby = ask(&mut engine, "ai", Type::A, at(20));
    let second = sent(&mut engine);
    assert_eq!(second.server().to_string(), "10.0.0.53:53");
    reply_with(&mut engine, &second, at(30), vec![a("ai", 100, "10.0.0.7")]);
    assert_eq!(addresses(&answer(&mut engine, nearby)), ["10.0.0.7"]);
    // What is about to run out is renewed where it came from.
    let again = engine.start(Request::new(name("ai"), Type::A).rooted(), at(91_000));
    assert_eq!(addresses(&answer(&mut engine, again)), ["192.0.2.1"]);
    assert_eq!(sent(&mut engine).server().to_string(), "192.0.2.53:53");
}

#[test]
fn an_answer_that_may_not_be_kept_takes_the_place_of_the_one_that_was() {
    let options = Options { attempts: 1, ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(0), vec![a("example.com", 60, "192.0.2.1")]);
    outcomes(&mut engine);
    // Past its time the answer is asked for anew, and the server says the new one holds for
    // no time at all.
    let id = ask(&mut engine, "example.com", Type::A, at(61_000));
    let renewal = sent(&mut engine);
    reply_with(&mut engine, &renewal, at(61_010), vec![a("example.com", 0, "192.0.2.2")]);
    assert_eq!(addresses(&answer(&mut engine, id)), ["192.0.2.2"]);
    // When the server stays silent next, the old answer is not given in its place.
    let id = ask(&mut engine, "example.com", Type::A, at(62_000));
    sent(&mut engine);
    engine.advance(at(67_000));
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Timeout))));
}

#[test]
fn an_answer_that_runs_out_while_it_is_renewed_is_given_in_time() {
    let options = Options { timeout: Duration::from_secs(10), ..Options::default() };
    let mut engine = Engine::new(Config { scopes: vec![Scope::new(vec![plain("192.0.2.53")])], options, ..Config::default() }, [7; 32]);
    ask(&mut engine, "example.com", Type::A, at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(0), vec![a("example.com", 100, "192.0.2.1")]);
    outcomes(&mut engine);
    // With a tenth of its time left it is renewed, and the server takes its time.
    let id = ask(&mut engine, "example.com", Type::A, at(90_000));
    answer(&mut engine, id);
    sent(&mut engine);
    // It has run out by the time it is asked for again: the program waits no longer than
    // for any answer that has run out.
    let id = ask(&mut engine, "example.com", Type::A, at(100_500));
    assert!(engine.poll_outcome().is_none());
    assert_eq!(engine.next_wake(), Some(at(100_000)));
    engine.advance(at(100_000));
    sent(&mut engine);
    assert_eq!(engine.next_wake(), Some(at(102_300)));
    engine.advance(at(102_300));
    let stale = answer(&mut engine, id);
    assert_eq!((stale.source, addresses(&stale)), (Source::Stale, vec!["192.0.2.1".to_owned()]));
}

#[test]
fn an_answer_cut_short_on_a_connection_is_no_answer() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::TXT, at(0));
    let datagram = sent(&mut engine);
    reply(&mut engine, &datagram, at(10), |response| response.truncated = true);
    let connection = sent(&mut engine);
    assert_eq!(connection.transport(), Transport::Tcp);
    reply(&mut engine, &connection, at(20), |response| {
        response.truncated = true;
        response.answers = vec![Record::new(name("example.com"), 60, Data::Txt(xdns::wire::Txt::new(b"part")))];
    });
    // The server has failed, and is asked once more as the attempts say.
    assert!(engine.poll_outcome().is_none());
    let again = sent(&mut engine);
    assert_eq!((again.transport(), engine.stats().failures), (Transport::Udp, 1));
    reply(&mut engine, &again, at(30), |response| response.rcode = Rcode::SERVFAIL);
    assert_eq!(finished(&mut engine, id), (Vec::new(), Some(Err(Error::Server(Rcode::SERVFAIL)))));
    assert_eq!(engine.stats().cache_entries, 0);
}

#[test]
fn a_response_with_another_cookie_of_the_client_is_no_response() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = ask(&mut engine, "example.com", Type::A, at(0));
    let sent = sent(&mut engine);
    let Some(EdnsOption::Cookie { client, .. }) = sent.query.edns.as_ref().unwrap().options.first().cloned() else { panic!("no cookie") };
    let with_cookie = |client: [u8; 8]| {
        let mut response = Message::response_to(&sent.query);
        response.answers = vec![a("example.com", 300, "192.0.2.66")];
        response.edns = Some(Edns { options: vec![EdnsOption::Cookie { client, server: b"forged-!".to_vec() }], ..Edns::default() });
        response.encode().unwrap()
    };
    let mut other = client;
    other[0] ^= 1;
    // Someone who did not see the query answers it: what waits for datagrams passes over it.
    assert!(!accepts(&sent.exchange.message, &with_cookie(other)));
    assert!(accepts(&sent.exchange.message, &with_cookie(client)));
    engine.answered(sent.exchange.id, &with_cookie(other), at(10));
    assert!(engine.poll_outcome().is_none());
    let next = all_sent(&mut engine);
    assert_eq!((next.len(), engine.stats().failures), (1, 1));
    // A server that keeps no cookies answers without one.
    reply_with(&mut engine, &next[0], at(20), vec![a("example.com", 300, "192.0.2.1")]);
    assert_eq!(addresses(&answer(&mut engine, id)), ["192.0.2.1"]);
}

#[test]
fn the_names_that_standards_set_apart_are_so_in_every_class() {
    let mut engine = with_servers(&["192.0.2.53"]);
    for (text, kind, rcode) in [("example.invalid", Type::TXT, Rcode::NXDOMAIN), ("hidden.onion", Type::A, Rcode::NXDOMAIN), ("printer.local", Type::A, Rcode::NXDOMAIN), ("localhost", Type::A, Rcode::NOERROR)] {
        let id = engine.start(Request::new(name(text), kind).class(Class::CH), at(0));
        let answer = answer(&mut engine, id);
        assert_eq!((answer.rcode, answer.source, answer.has_data()), (rcode, Source::Special, false), "{text}");
    }
    assert!(engine.poll_exchange().is_none());
    // A name that is no such name is asked for in any class.
    engine.start(Request::new(name("version.bind"), Type::TXT).class(Class::CH), at(0));
    assert_eq!(sent(&mut engine).query.questions[0].class, Class::CH);
}

#[test]
fn looking_at_what_is_known_counts_nothing() {
    let mut engine = with_servers(&["192.0.2.53"]);
    let id = engine.start(Request::new(name("example.com"), Type::A), at(0));
    let first = sent(&mut engine);
    reply_with(&mut engine, &first, at(10), vec![a("example.com", 300, "192.0.2.1")]);
    answer(&mut engine, id);
    // The first type is known, the second is not: nothing comes of looking, and nothing is
    // counted.
    let both = Request::new(name("example.com"), Type::A).kinds(&[Type::A, Type::AAAA]);
    assert_eq!(engine.peek(&both, at(20)), None);
    assert!(engine.peek(&Request::new(name("example.com"), Type::A), at(20)).is_some());
    assert_eq!((engine.stats().queries, engine.stats().cached), (1, 0));
    let id = engine.start(Request::new(name("example.com"), Type::A), at(30));
    assert_eq!(answer(&mut engine, id).source, Source::Cache);
    assert_eq!((engine.stats().queries, engine.stats().cached), (2, 1));
}
