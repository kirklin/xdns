//! The engine on arbitrary input: questions of every kind, servers that answer with records,
//! aliases, errors, truncation, cookies and plain garbage, steps of time, configurations that
//! change under it, in any order. Nothing may panic, an answer comes only for a question that
//! is still asked, and when the servers have fallen silent and time has passed, every question
//! has ended and the engine wants nothing more.

#![no_main]

use std::collections::HashSet;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use xdns::engine::{Engine, Exchange, Outcome, QueryId, Request, Target};
use xdns::wire::{Data, Edns, EdnsOption, Message, Name, Rcode, Record, Soa, Type};
use xdns::{Config, Error, Hosts, Instant, Options, Scope, Server};

/// Reads the input as a script.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn bytes(&mut self, most: usize) -> &[u8] {
        let len = usize::from(self.byte().unwrap_or(0)).min(most).min(self.0.len());
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        taken
    }
}

const NAMES: [&str; 12] = ["host", "www.example.com", "example.org.", "a.corp.example", "localhost", "printer.local", "known.example", "x.invalid", "10.in-addr.arpa", "alias.example.com", "b.alias.example.com", "dns.example"];
const KINDS: [Type; 6] = [Type::A, Type::AAAA, Type::TXT, Type::CNAME, Type::PTR, Type::ANY];

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

/// One of two configurations: servers asked in turn and at once, one that is known by name
/// alone, a scope for a domain, search domains, and hosts entries.
fn config(other: bool) -> Config {
    let plain = |address: &str| Server::plain(address.parse().unwrap());
    let mut scopes = vec![
        Scope::new(vec![Server::https("dns.example"), plain("192.0.2.1"), plain("192.0.2.2")]).search(&["corp.example", "example.com"]).local(true),
        Scope::new(vec![plain("10.0.0.1"), plain("10.0.0.2"), Server::tls("192.0.2.9")]).domains(&["corp.example"]).race(),
        Scope::new(vec![plain("192.0.2.3")]),
    ];
    if other {
        scopes.remove(0);
    }
    let mut options = Options { attempts: if other { 1 } else { 2 }, rotate: other, ..Options::default() };
    options.cache.size = if other { 4096 } else { 1 << 20 };
    Config { scopes, hosts: Hosts::parse("192.0.2.7 known.example"), options }
}

/// Answers a message as a server might: with what `how` chooses.
fn response(exchange: &Exchange, how: u8, input: &mut Input<'_>) -> Vec<u8> {
    let Ok(query) = Message::parse(&exchange.message) else { return Vec::new() };
    let mut response = Message::response_to(&query);
    let question = query.questions[0].clone();
    let ttl = u32::from(input.byte().unwrap_or(60)) * 10;
    let start = || Record::new(name("example"), ttl, Data::Soa(Soa { primary: name("ns.example"), mailbox: name("a.example"), serial: 1, refresh: 1, retry: 1, expire: 1, minimum: ttl }));
    match how % 12 {
        0 | 1 => response.answers.push(Record::new(question.name.clone(), ttl, if question.kind == Type::AAAA { Data::Aaaa("2001:db8::1".parse().unwrap()) } else { Data::A("192.0.2.80".parse().unwrap()) })),
        2 => {
            response.rcode = Rcode::NXDOMAIN;
            response.authorities.push(start());
        }
        3 => response.authorities.push(start()),
        4 => response.rcode = Rcode::NXDOMAIN,
        // An alias to one of the names, which may lead round.
        5 => response.answers.push(Record::new(question.name.clone(), ttl, Data::Cname(name(NAMES[usize::from(input.byte().unwrap_or(0)) % NAMES.len()])))),
        6 => response.truncated = true,
        7 => response.rcode = [Rcode::SERVFAIL, Rcode::REFUSED, Rcode::FORMERR, Rcode::NOTIMP][(ttl / 10) as usize % 4],
        8 => {
            response.rcode = Rcode::BADCOOKIE;
            response.edns = Some(Edns { options: vec![EdnsOption::Cookie { client: [7; 8], server: vec![ttl as u8; 8] }], ..Edns::default() });
        }
        // The answer to another question, and under another identifier.
        9 => response.questions[0].name = name("other.example"),
        10 => response.id = response.id.wrapping_add(1),
        _ => {}
    }
    if how & 0x80 != 0 && response.edns.is_none() {
        response.edns = query.edns.is_some().then(Edns::default);
    }
    response.encode().unwrap_or_default()
}

fuzz_target!(|input: &[u8]| {
    let mut input = Input(input);
    let mut engine = Engine::new(config(false), [3; 32]);
    let mut now = Instant::ZERO;
    let mut flying: Vec<Exchange> = Vec::new();
    let mut open: HashSet<QueryId> = HashSet::new();
    let mut asked: Vec<QueryId> = Vec::new();

    // Takes what the engine has to give, and checks that it gives nothing it should not.
    let settle = |engine: &mut Engine, flying: &mut Vec<Exchange>, open: &mut HashSet<QueryId>| {
        while let Some(exchange) = engine.poll_exchange() {
            assert!(matches!(&exchange.target, Target::Host { .. }) || exchange.message.len() >= 12);
            flying.push(exchange);
        }
        while let Some(id) = engine.poll_cancel() {
            flying.retain(|exchange| exchange.id != id);
        }
        while let Some(outcome) = engine.poll_outcome() {
            match outcome {
                Outcome::Answer(id, answer) => {
                    assert!(open.contains(&id), "an answer to a question that has ended");
                    assert!(matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN));
                }
                Outcome::End(id, _) => assert!(open.remove(&id), "a question that ended twice"),
            }
        }
        while engine.poll_event().is_some() {}
    };

    while let Some(step) = input.byte() {
        match step % 10 {
            0 | 1 => {
                let choice = input.byte().unwrap_or(0);
                let mut request = Request::new(name(NAMES[usize::from(choice) % NAMES.len()]), KINDS[usize::from(choice >> 4) % KINDS.len()]);
                if choice & 0x80 != 0 {
                    request = request.kinds(&[Type::A, Type::AAAA]);
                }
                if step & 0x40 != 0 {
                    request = request.rooted();
                }
                if step & 0x80 != 0 {
                    engine.peek(&request, now);
                }
                let id = engine.start(request, now);
                open.insert(id);
                asked.push(id);
            }
            2 | 3 if !flying.is_empty() => {
                let exchange = flying.remove(usize::from(input.byte().unwrap_or(0)) % flying.len());
                match &exchange.target {
                    Target::Host { .. } => engine.host_answered(exchange.id, &["192.0.2.50".parse().unwrap(), "fe80::1".parse().unwrap()][..usize::from(step >> 4) % 3], now),
                    Target::Server { .. } => {
                        let how = input.byte().unwrap_or(0);
                        let bytes = response(&exchange, how, &mut input);
                        engine.answered(exchange.id, &bytes, now);
                    }
                }
            }
            4 if !flying.is_empty() => {
                let exchange = flying.remove(usize::from(input.byte().unwrap_or(0)) % flying.len());
                let garbage = input.bytes(64).to_vec();
                engine.answered(exchange.id, &garbage, now);
            }
            5 if !flying.is_empty() => {
                let exchange = flying.remove(usize::from(input.byte().unwrap_or(0)) % flying.len());
                engine.failed(exchange.id, [Error::Timeout, Error::Network(std::io::ErrorKind::ConnectionRefused), Error::Malformed][usize::from(step >> 4) % 3], now);
            }
            6 => {
                now += Duration::from_millis(u64::from(input.byte().unwrap_or(1)) * if step & 0x80 != 0 { 1_000 } else { 10 });
                engine.advance(now);
            }
            7 if !asked.is_empty() => {
                let id = asked[usize::from(input.byte().unwrap_or(0)) % asked.len()];
                engine.cancel(id);
                open.remove(&id);
            }
            8 => engine.reconfigure(config(step & 0x80 != 0), now),
            9 => engine.flush(),
            _ => {}
        }
        settle(&mut engine, &mut flying, &mut open);
    }

    // The servers fall silent and time passes: everything comes to an end.
    for _ in 0..10_000 {
        settle(&mut engine, &mut flying, &mut open);
        flying.clear();
        match engine.next_wake() {
            Some(wake) => {
                assert!(wake >= now, "a timer in the past");
                now = wake;
                engine.advance(now);
            }
            None => break,
        }
    }
    settle(&mut engine, &mut flying, &mut open);
    assert!(open.is_empty(), "{} questions never ended", open.len());
    assert!(flying.is_empty() && engine.next_wake().is_none());
});
