//! The resolver as a machine of states, without any network and without a clock.
//!
//! What goes in: the questions of the program, the answers and failures of the servers, and
//! the time. What comes out: the messages to send to servers, the moment to come back at, and
//! the answers. The same seed and the same things going in give the same things coming out.
//!
//! ```
//! use xdns::engine::{Engine, Outcome, Request, Target};
//! use xdns::wire::{Data, Message, Record, Type};
//! use xdns::{Config, Instant, Scope, Server};
//!
//! let config = Config { scopes: vec![Scope::new(vec![Server::plain("192.0.2.53".parse().unwrap())])], ..Config::default() };
//! let mut engine = Engine::new(config, [7; 32]);
//! let now = Instant::ZERO;
//! let id = engine.start(Request::new("example.com".parse().unwrap(), Type::A), now);
//!
//! // The engine wants a message sent, and whoever drives it sends it and brings the answer.
//! let exchange = engine.poll_exchange().unwrap();
//! assert!(matches!(exchange.target, Target::Server { address, .. } if address == "192.0.2.53:53".parse().unwrap()));
//! let mut response = Message::response_to(&Message::parse(&exchange.message).unwrap());
//! response.answers.push(Record::new("example.com".parse().unwrap(), 300, Data::A("192.0.2.1".parse().unwrap())));
//! engine.answered(exchange.id, &response.encode().unwrap(), now);
//!
//! assert!(matches!(engine.poll_outcome(), Some(Outcome::Answer(answered, answer)) if answered == id && answer.has_data()));
//! assert_eq!(engine.poll_outcome(), Some(Outcome::End(id, Ok(()))));
//! ```

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::answer::{Answer, Source};
use crate::cache::{self, Cache};
use crate::config::{Config, Protocol, Strategy};
use crate::error::{Error, Result};
use crate::names::{self, Special};
use crate::random::{Key as HashKey, Keys, Numbers};
use crate::time::Instant;
use crate::wire::{Class, Data, Edns, EdnsOption, Message, Name, Question, Rcode, Record, Type};

/// How many times the name at the end of the aliases is asked for anew.
const MAX_ALIASES: u8 = 8;
/// For how long a server that failed is tried last: this long after its first failure, twice
/// as long after each further one.
const HOLD_FIRST: Duration = Duration::from_secs(5);
/// The longest a server that keeps failing is tried last.
const HOLD_MOST: Duration = Duration::from_secs(300);
/// The shortest and the longest the addresses that were found for a server are used before
/// they are asked for again.
const FOUND_LEAST: Duration = Duration::from_secs(60);
const FOUND_MOST: Duration = Duration::from_secs(86_400);
/// How many events wait for whoever reads them; beyond that the oldest go.
const EVENTS_KEPT: usize = 1024;

/// Names a question the program asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QueryId(u64);

/// Names a message that is on its way to a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExchangeId(u64);

/// What the program asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The name.
    pub name: Name,
    /// The name is asked for as it is, with no search domain behind it.
    pub rooted: bool,
    /// The types of records. With several, they are asked for side by side under each name
    /// that is tried, and the first name that has records of any of them is the one all the
    /// answers are for.
    pub kinds: Vec<Type>,
    /// The class.
    pub class: Class,
    /// The signatures of the records are asked for with them, whether the resolver is set up
    /// to ask for them or not.
    pub dnssec_ok: bool,
    /// The servers are asked to answer whether the signatures hold or not.
    pub checking_disabled: bool,
}

impl Request {
    /// A request for the records of one type, in the Internet class, with the search domains
    /// tried.
    pub fn new(name: Name, kind: Type) -> Request {
        Request { name, rooted: false, kinds: vec![kind], class: Class::IN, dnssec_ok: false, checking_disabled: false }
    }

    /// The request with the signatures of the records asked for.
    pub fn dnssec_ok(mut self, dnssec_ok: bool) -> Request {
        self.dnssec_ok = dnssec_ok;
        self
    }

    /// The request with the servers asked to answer whether the signatures hold or not.
    pub fn checking_disabled(mut self, checking_disabled: bool) -> Request {
        self.checking_disabled = checking_disabled;
        self
    }

    /// The request for several types side by side.
    pub fn kinds(mut self, kinds: &[Type]) -> Request {
        self.kinds = kinds.to_vec();
        self
    }

    /// The request for the name as it is, with no search domain behind it.
    pub fn rooted(mut self) -> Request {
        self.rooted = true;
        self
    }

    /// The request in another class.
    pub fn class(mut self, class: Class) -> Request {
        self.class = class;
        self
    }
}

/// How a message travels to a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// In one datagram.
    Udp,
    /// On a TCP connection.
    Tcp,
    /// On a TLS connection.
    Tls,
    /// In a request over HTTP/2.
    Https,
    /// In a request over HTTP/3.
    Http3,
    /// On a stream of a QUIC connection.
    Quic,
}

impl Transport {
    /// Whether nobody on the path reads or changes the message.
    pub fn encrypted(self) -> bool {
        !matches!(self, Transport::Udp | Transport::Tcp)
    }
}

/// Where a message goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// To a server.
    Server {
        /// The address and port of the server.
        address: SocketAddr,
        /// How the message travels.
        transport: Transport,
        /// The name the certificate of the server is for.
        name: Option<Arc<str>>,
        /// Where the server takes queries over HTTP.
        path: Arc<str>,
        /// The interface the message leaves through.
        link: Option<u32>,
    },
    /// To the lookup of the system, which finds the hosts on the link: no message is sent,
    /// the addresses of the name are asked for.
    Host {
        /// The name whose addresses are asked for.
        name: Name,
    },
}

/// A message that the engine wants sent, and answered before a moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    /// What the answer is brought back under.
    pub id: ExchangeId,
    /// Where the message goes.
    pub target: Target,
    /// The message. Whoever sends it may change its identifier on the way, and brings the
    /// answer back under the identifier that is here.
    pub message: Vec<u8>,
    /// When the engine stops waiting. It says so itself, with [`Engine::poll_cancel`].
    pub deadline: Instant,
}

/// What comes of a question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The answer for one of the types that were asked for.
    Answer(QueryId, Answer),
    /// Nothing more comes: every answer was given, or there is none and this is why.
    End(QueryId, Result<()>),
}

/// What happened inside, for whoever watches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A server was asked.
    Asked {
        /// What it was asked.
        question: Question,
        /// The server.
        server: SocketAddr,
        /// How the message travelled.
        transport: Transport,
        /// How long the server took.
        took: Duration,
        /// How it answered, or why no answer came.
        result: Result<Rcode>,
    },
    /// A question of the program was answered.
    Answered {
        /// The question, under the name that was asked of the servers.
        question: Question,
        /// Where the answer comes from.
        source: Source,
        /// How the question was answered.
        rcode: Rcode,
        /// How long the program waited.
        took: Duration,
    },
    /// A question of the program got no answer.
    Failed {
        /// The name as the program asked for it.
        name: Name,
        /// Why.
        error: Error,
        /// How long the program waited.
        took: Duration,
    },
}

/// What the engine has counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The questions the program asked.
    pub queries: u64,
    /// The answers that came out of the cache within their time.
    pub cached: u64,
    /// The answers that were given past their time.
    pub stale: u64,
    /// The messages sent to servers.
    pub exchanges: u64,
    /// The messages no answer came to in time.
    pub timeouts: u64,
    /// The messages that failed in another way, or were answered with an error.
    pub failures: u64,
    /// The answers the cache keeps.
    pub cache_entries: usize,
    /// Roughly how many bytes the answers in the cache take.
    pub cache_bytes: usize,
}

/// Whether a message is the response to a query: a response under the same identifier, for
/// the same operation and the same question (RFC 5452, section 9.1). A response that reports
/// an error may come without the question.
///
/// A transport that takes datagrams from anyone passes over what this refuses and goes on
/// waiting.
pub fn accepts(query: &[u8], response: &[u8]) -> bool {
    matches!((Message::parse(query), Message::parse(response)), (Ok(query), Ok(response)) if responds(&query, &response))
}

/// Whether a response goes with a query: as [`accepts`] says, and with the cookie of the
/// client that the query showed, where the response shows one (RFC 7873, section 5.3).
fn responds(query: &Message, response: &Message) -> bool {
    let matches = response.response && response.id == query.id && response.opcode == query.opcode && (response.questions == query.questions || (response.questions.is_empty() && response.rcode != Rcode::NOERROR));
    let cookie = |message: &Message| match message.edns.as_ref()?.option(crate::wire::option::COOKIE) {
        Some(EdnsOption::Cookie { client, .. }) => Some(*client),
        _ => None,
    };
    matches && (cookie(response).is_none() || cookie(response) == cookie(query))
}

/// What the answers on the way from the name that was tried to the name a part is asked
/// under now say together.
#[derive(Clone, Debug)]
struct Way {
    /// The aliases that led there.
    aliases: Vec<Record>,
    /// How many times an alias led to a name that was asked for anew.
    hops: u8,
    /// Every answer on the way had its signatures checked by its server.
    authentic: bool,
    /// One of the answers on the way had run out.
    stale: bool,
    /// What the servers of the answers on the way said about why they are what they are.
    errors: Vec<(u16, String)>,
}

impl Way {
    /// The way of a part that is asked under the name that is tried.
    fn new() -> Way {
        Way { aliases: Vec::new(), hops: 0, authentic: true, stale: false, errors: Vec::new() }
    }

    /// Takes in what an answer on the way says beyond its records.
    fn pass(&mut self, answer: &Answer) {
        self.authentic &= answer.authentic;
        self.stale |= answer.source == Source::Stale;
        for error in &answer.errors {
            if !self.errors.contains(error) {
                self.errors.push(error.clone());
            }
        }
    }
}

/// One of the types of a question, on its way to an answer under the name that is tried now.
enum Part {
    /// Asked of the cache or the servers: under `target`, which is the name that is tried or
    /// the name its aliases led to so far.
    Asking { target: Name, way: Way },
    /// Answered.
    Got { answer: Answer, given: bool },
    /// Without an answer.
    Failed(Error),
}

struct Query {
    request: Request,
    /// The names to try, and which one is tried now.
    candidates: Vec<Name>,
    at: usize,
    parts: Vec<Part>,
    /// Counts the times the parts were asked anew, so that an answer to an earlier asking is
    /// passed over.
    epoch: u32,
    /// The name that is tried has records: answers are given as they come.
    chosen: bool,
    /// Why a name that was tried got no answer.
    failure: Option<Error>,
    /// The answers without records of the name as the program asked for it, and of the name
    /// that was tried last.
    own: Option<Vec<Answer>>,
    last: Option<Vec<Answer>>,
    /// The server whose addresses the query finds, where the engine asks for itself.
    finds: Option<(usize, usize)>,
    started: Instant,
}

/// What a lookup is kept under: the question as its answer is kept, and whether it finds the
/// addresses of a server, in which case only the servers that have addresses are asked.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LookupKey {
    key: cache::Key,
    finding: bool,
}

/// Whether a name is asked of the servers of the network of the host alone: a name that means
/// something on that network alone, and a name of one label that was not written with the dot
/// of the root, which is the name of a host nearby and no domain of the Internet.
fn confined(name: &Name, rooted: bool) -> bool {
    names::stays_local(name) || (!rooted && name.label_count() == 1)
}

/// A question on its way through the servers, for everyone who asks it at the time.
struct Lookup {
    waiters: Vec<(QueryId, usize, u32)>,
    /// The scopes to go through, and where in them the lookup is.
    plan: Vec<usize>,
    scope_at: usize,
    /// The servers of the scope in the order they are tried, once that is worked out.
    order: Option<Vec<usize>>,
    server_at: usize,
    round: u8,
    flying: Vec<ExchangeId>,
    /// The servers whose addresses the lookup waits for.
    blocked: Vec<(usize, usize)>,
    failure: Error,
    /// The lookup asks the system for a host on the link.
    host: bool,
    /// The answer that had run out was given to those who waited.
    stale_given: bool,
    /// The timer that gives the answer that has run out, where there is such an answer.
    stale_timer: Option<(Instant, u64)>,
}

struct Flying {
    lookup: LookupKey,
    server: Option<(usize, usize)>,
    address: SocketAddr,
    transport: Transport,
    query: Message,
    sent: Instant,
    cookie_retried: bool,
    /// The timer that ends the wait for an answer.
    timer: (Instant, u64),
}

#[derive(Default)]
struct ServerState {
    /// How long the server takes, smoothed.
    took: Option<Duration>,
    failures: u32,
    held_until: Instant,
    /// The server does not read queries with an OPT record.
    plain: bool,
    /// The cookie each address of the server gave.
    cookies: Vec<(IpAddr, Vec<u8>)>,
    /// Which address is tried next.
    address_at: usize,
    /// The addresses that were found for a server that has none of its own, until when they
    /// are used, and the lookups that wait for them.
    found: Vec<IpAddr>,
    found_until: Instant,
    finding: Option<(Vec<IpAddr>, u32)>,
    waiting: Vec<LookupKey>,
}

enum Timer {
    Exchange(ExchangeId),
    Stale(LookupKey),
}

enum Known {
    Answer(Answer),
    Host,
    Ask,
}

enum Launch {
    Sent,
    /// The lookup waits for the addresses of the server, which are to be looked for under the
    /// name that is given, where nobody looks for them yet.
    Waiting(Option<Name>),
    Useless,
}

/// The resolver without a network: see the [module](self).
pub struct Engine {
    config: Config,
    keys: Keys,
    numbers: Numbers,
    /// Counts the configurations, so that the cookies of one are not shown under the next.
    generation: u64,
    cache: Cache,
    servers: Vec<Vec<ServerState>>,
    rotation: Vec<usize>,
    queries: BTreeMap<QueryId, Query>,
    lookups: HashMap<LookupKey, Lookup, HashKey>,
    flying: BTreeMap<ExchangeId, Flying>,
    timers: BTreeMap<(Instant, u64), Timer>,
    next: u64,
    exchanges: VecDeque<Exchange>,
    cancels: VecDeque<ExchangeId>,
    outcomes: VecDeque<Outcome>,
    events: VecDeque<Event>,
    stats: Stats,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").field("queries", &self.queries.len()).field("lookups", &self.lookups.len()).field("flying", &self.flying.len()).finish_non_exhaustive()
    }
}

/// A configuration the engine can work with: a subnet whose prefix is longer than its address
/// is not told to anyone.
fn checked(mut config: Config) -> Config {
    config.options.client_subnet = config.options.client_subnet.filter(|(address, bits)| *bits <= if address.is_ipv4() { 32 } else { 128 });
    config
}

impl Engine {
    /// An engine with a configuration, which draws everything it chooses at random from
    /// `seed`.
    pub fn new(config: Config, seed: [u8; 32]) -> Engine {
        let keys = Keys::new(seed);
        let config = checked(config);
        let mut engine = Engine {
            cache: Cache::new(config.options.cache.clone(), keys.tables),
            config,
            numbers: Numbers::new(seed),
            generation: 0,
            servers: Vec::new(),
            rotation: Vec::new(),
            queries: BTreeMap::new(),
            lookups: HashMap::with_hasher(keys.tables),
            flying: BTreeMap::new(),
            timers: BTreeMap::new(),
            next: 0,
            exchanges: VecDeque::new(),
            cancels: VecDeque::new(),
            outcomes: VecDeque::new(),
            events: VecDeque::new(),
            stats: Stats::default(),
            keys,
        };
        engine.reset_servers();
        engine
    }

    /// The configuration the engine works with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// What the engine has counted.
    pub fn stats(&self) -> Stats {
        Stats { cache_entries: self.cache.len(), cache_bytes: self.cache.bytes(), ..self.stats }
    }

    fn reset_servers(&mut self) {
        self.servers = self.config.scopes.iter().map(|scope| scope.servers.iter().map(|_| ServerState::default()).collect()).collect();
        self.rotation = vec![0; self.config.scopes.len()];
    }

    fn id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// Sets a timer, and returns what it is taken back under.
    fn timer(&mut self, at: Instant, timer: Timer) -> (Instant, u64) {
        let order = self.id();
        self.timers.insert((at, order), timer);
        (at, order)
    }

    fn event(&mut self, event: Event) {
        if self.events.len() == EVENTS_KEPT {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// The search domains of every scope, in the order of the scopes, each once.
    fn search(&self) -> Vec<Name> {
        let mut search: Vec<Name> = Vec::new();
        for domain in self.config.scopes.iter().flat_map(|scope| &scope.search) {
            if !search.contains(domain) {
                search.push(domain.clone());
            }
        }
        search
    }

    /// The names to try for a request. A name that standards set apart, and a name the hosts
    /// entries know, is the name of a host as it stands and gets no search domain behind it
    /// (RFC 6761, section 6.3).
    fn candidates(&self, request: &Request) -> Vec<Name> {
        let special = self.config.options.special_names && names::special(&request.name).is_some();
        let rooted = request.rooted || special || !self.config.hosts.addresses(&request.name).is_empty();
        let search = if rooted { Vec::new() } else { self.search() };
        names::candidates(&request.name, rooted, &search, self.config.options.ndots)
    }

    /// What the answer to a question of a request is kept under: the question, what the
    /// request or the configuration says of signatures, and whether the name stays on the
    /// network of the host. A name that aliases led to is written in full in the record of
    /// the alias, and is no name of one label that the program left without the dot of the
    /// root: `hops` says how many aliases led to it.
    fn key(&self, question: Question, request: &Request, hops: u8) -> cache::Key {
        let options = &self.config.options;
        let confined = confined(&question.name, request.rooted || hops > 0);
        cache::Key { name: question.name, kind: question.kind, class: question.class, dnssec_ok: request.dnssec_ok || options.dnssec_ok, checking_disabled: request.checking_disabled || options.checking_disabled, confined }
    }

    /// Takes a question of the program. What comes of it is read with
    /// [`poll_outcome`](Engine::poll_outcome).
    pub fn start(&mut self, request: Request, now: Instant) -> QueryId {
        self.stats.queries += 1;
        self.open(request, None, now)
    }

    fn open(&mut self, request: Request, finds: Option<(usize, usize)>, now: Instant) -> QueryId {
        let id = QueryId(self.id());
        let candidates = self.candidates(&request);
        self.queries.insert(id, Query { request, candidates, at: 0, parts: Vec::new(), epoch: 0, chosen: false, failure: None, own: None, last: None, finds, started: now });
        self.begin(id, now);
        id
    }

    /// Lets go of a question: nothing more comes of it.
    pub fn cancel(&mut self, id: QueryId) {
        self.queries.remove(&id);
    }

    /// The answers to a question as far as they are known without asking a server: from the
    /// names that standards set apart, the hosts entries and the cache. Nothing, where a
    /// server would have to be asked. Looking is no question: nothing is counted.
    pub fn peek(&mut self, request: &Request, now: Instant) -> Option<Vec<Answer>> {
        let candidates = self.candidates(request);
        let (mut own, mut last) = (None, None);
        for candidate in candidates {
            let mut answers = Vec::with_capacity(request.kinds.len());
            for kind in &request.kinds {
                let (mut target, mut way) = (candidate.clone(), Way::new());
                answers.push(loop {
                    let key = self.key(Question { name: target.clone(), kind: *kind, class: request.class }, request, way.hops);
                    let Known::Answer(answer) = self.known(&key, false, now) else { return None };
                    match follow(&candidate, *kind, &target, &way, answer) {
                        Step::Done(answer) => break answer,
                        Step::On(end, on) if on.hops <= MAX_ALIASES => (target, way) = (end, on),
                        _ => return None,
                    }
                });
            }
            if answers.iter().any(Answer::has_data) {
                return Some(answers);
            }
            if candidate == request.name {
                own = Some(answers);
            } else {
                last = Some(answers);
            }
        }
        own.or(last)
    }

    /// Starts on the name that is to be tried now.
    fn begin(&mut self, id: QueryId, now: Instant) {
        let Some(query) = self.queries.get_mut(&id) else { return };
        let target = query.candidates[query.at].clone();
        query.parts = query.request.kinds.iter().map(|_| Part::Asking { target: target.clone(), way: Way::new() }).collect();
        query.chosen = false;
        query.epoch += 1;
        let (epoch, parts) = (query.epoch, query.parts.len());
        if parts == 0 {
            return self.end(id, Err(Error::Invalid), now);
        }
        for part in 0..parts {
            // An answer to one part may have moved the query on to its next name, or ended it.
            if self.queries.get(&id).is_none_or(|query| query.epoch != epoch) {
                return;
            }
            self.ask(id, part, now);
        }
    }

    /// Asks for one part of a question: the answer comes from what is known, or a lookup is
    /// joined.
    fn ask(&mut self, id: QueryId, part: usize, now: Instant) {
        let Some(query) = self.queries.get(&id) else { return };
        let Part::Asking { target, way } = &query.parts[part] else { return };
        let question = Question { name: target.clone(), kind: query.request.kinds[part], class: query.request.class };
        let (epoch, finding) = (query.epoch, query.finds.is_some());
        let key = self.key(question, &query.request, way.hops);
        let host = match self.known(&key, true, now) {
            Known::Answer(answer) => {
                match answer.source {
                    Source::Cache => self.stats.cached += 1,
                    Source::Stale => self.stats.stale += 1,
                    _ => {}
                }
                return self.answer_part(id, part, epoch, Ok(answer), now);
            }
            Known::Host => true,
            Known::Ask => false,
        };
        let key = LookupKey { key, finding };
        let waiter = (id, part, epoch);
        match self.lookups.get_mut(&key) {
            // Those who waited were given the answer that had run out: so is who comes now.
            Some(lookup) if lookup.stale_given => match self.cache.get(&key.key, now) {
                Some(hit) => {
                    self.stats.stale += 1;
                    self.answer_part(id, part, epoch, Ok(hit.answer), now);
                }
                None => self.lookups.get_mut(&key).expect("the lookup that was just found").waiters.push(waiter),
            },
            Some(lookup) => {
                lookup.waiters.push(waiter);
                // A lookup that renews an answer while it still holds has no timer for the
                // answer that has run out since: who waits now gets it in time all the same.
                if lookup.stale_timer.is_none() {
                    let timer = self.stale_timer(&key, now);
                    self.lookups.get_mut(&key).expect("the lookup that was just found").stale_timer = timer;
                }
            }
            None => self.open_lookup(key, vec![waiter], host, now),
        }
    }

    /// The timer that gives the answer that has run out to those who wait for a lookup, where
    /// the cache has such an answer and gives it.
    fn stale_timer(&mut self, key: &LookupKey, now: Instant) -> Option<(Instant, u64)> {
        let stale = self.config.options.cache.stale > Duration::ZERO && self.cache.get(&key.key, now).is_some_and(|hit| hit.stale);
        stale.then(|| self.timer(now + self.config.options.cache.stale_wait, Timer::Stale(key.clone())))
    }

    /// What is known about a question without asking a server. A name that standards set
    /// apart is so in every class: it has addresses in the Internet class alone.
    fn known(&mut self, key: &cache::Key, renew: bool, now: Instant) -> Known {
        let question = &Question { name: key.name.clone(), kind: key.kind, class: key.class };
        let answer = |rcode: Rcode, source: Source, data: Vec<Data>| {
            let mut answer = Answer::empty(question.clone(), rcode, source);
            answer.answers = data.into_iter().map(|data| Record { name: question.name.clone(), class: question.class, ttl: 0, data }).collect();
            Known::Answer(answer)
        };
        let internet = question.class == Class::IN;
        let special = if self.config.options.special_names { names::special(&question.name) } else { None };
        match (special, question.kind) {
            (Some(Special::Loopback), Type::A) if internet => return answer(Rcode::NOERROR, Source::Special, vec![Data::A(Ipv4Addr::LOCALHOST)]),
            (Some(Special::Loopback), Type::AAAA) if internet => return answer(Rcode::NOERROR, Source::Special, vec![Data::Aaaa(Ipv6Addr::LOCALHOST)]),
            (Some(Special::Loopback), _) => return answer(Rcode::NOERROR, Source::Special, Vec::new()),
            (Some(Special::Missing), _) => return answer(Rcode::NXDOMAIN, Source::Special, Vec::new()),
            (Some(Special::Link), Type::A | Type::AAAA) if internet => return Known::Host,
            (Some(Special::Link), _) => return answer(Rcode::NXDOMAIN, Source::Special, Vec::new()),
            (None, _) => {}
        }
        if internet {
            let hosts = &self.config.hosts;
            match question.kind {
                Type::A | Type::AAAA if !hosts.addresses(&question.name).is_empty() => {
                    let data = hosts.addresses(&question.name).iter().filter_map(|address| match (address, question.kind) {
                        (IpAddr::V4(address), Type::A) => Some(Data::A(*address)),
                        (IpAddr::V6(address), Type::AAAA) => Some(Data::Aaaa(*address)),
                        _ => None,
                    });
                    return answer(Rcode::NOERROR, Source::Hosts, data.collect());
                }
                Type::PTR => {
                    let names = question.name.reversed().map(|address| hosts.names(address)).unwrap_or_default();
                    if !names.is_empty() {
                        return answer(Rcode::NOERROR, Source::Hosts, names.iter().cloned().map(Data::Ptr).collect());
                    }
                }
                _ => {}
            }
        }
        match self.cache.get(key, now) {
            Some(hit) if !hit.stale => {
                if hit.low && renew {
                    self.renew(key.clone(), now);
                }
                Known::Answer(hit.answer)
            }
            // The servers failed to renew it a moment ago, and are left alone for now.
            Some(hit) if hit.held => Known::Answer(hit.answer),
            _ => Known::Ask,
        }
    }

    /// Asks the servers for an answer the cache has and nobody waits for, so that it is new
    /// when it is asked for next.
    fn renew(&mut self, key: cache::Key, now: Instant) {
        let key = LookupKey { key, finding: false };
        if !self.lookups.contains_key(&key) {
            self.open_lookup(key, Vec::new(), false, now);
        }
    }

    /// The scopes that are asked for a name, in the order they are gone through: those with
    /// the longest domain the name lies under, or without such, those that are for every
    /// name. A name that stays on the network of the host is asked of the scopes of that
    /// network alone, unless a scope has a domain for it.
    fn plan(&self, key: &LookupKey) -> Vec<usize> {
        let (scopes, name) = (&self.config.scopes, &key.key.name);
        let usable = |scope: usize| scopes[scope].servers.iter().any(|server| !key.finding || !server.addresses.is_empty());
        // The root is no domain a name lies under: it says that the scope is for every name.
        let depth = |scope: usize| scopes[scope].domains.iter().filter(|domain| !domain.is_root() && name.ends_with(domain)).map(Name::label_count).max();
        let every = |scope: usize| scopes[scope].domains.is_empty() || scopes[scope].domains.iter().any(Name::is_root);
        let all = || (0..scopes.len()).filter(|scope| usable(*scope));
        match all().filter_map(depth).max() {
            Some(deepest) => all().filter(|scope| depth(*scope) == Some(deepest)).collect(),
            None => all().filter(|scope| every(*scope) && (!key.key.confined || scopes[*scope].local)).collect(),
        }
    }

    fn open_lookup(&mut self, key: LookupKey, waiters: Vec<(QueryId, usize, u32)>, host: bool, now: Instant) {
        let plan = if host { Vec::new() } else { self.plan(&key) };
        if !host && plan.is_empty() {
            // Nobody to ask: a name of the network of the host does not exist where no server
            // of that network is known, and any other name cannot be asked for.
            let question = Question { name: key.key.name.clone(), kind: key.key.kind, class: key.key.class };
            let result = if key.key.confined { Ok(Answer::empty(question, Rcode::NXDOMAIN, Source::Special)) } else { Err(Error::NoServers) };
            for (id, part, epoch) in waiters {
                self.answer_part(id, part, epoch, result.clone(), now);
            }
            return;
        }
        let stale_timer = self.stale_timer(&key, now);
        self.lookups.insert(key.clone(), Lookup { waiters, plan, scope_at: 0, order: None, server_at: 0, round: 0, flying: Vec::new(), blocked: Vec::new(), failure: Error::NoServers, host, stale_given: false, stale_timer });
        self.advance_lookup(&key, now);
    }

    /// The servers of a scope in the order they are tried: as they are set up, from the one
    /// whose turn it is where they take turns, and those that failed of late behind the
    /// others.
    fn order(&mut self, scope: usize, finding: bool, now: Instant) -> Vec<usize> {
        let servers = &self.config.scopes[scope].servers;
        let mut order: Vec<usize> = (0..servers.len()).filter(|server| !finding || !servers[*server].addresses.is_empty()).collect();
        if self.config.options.rotate && !order.is_empty() {
            let turn = self.rotation[scope] % order.len();
            order.rotate_left(turn);
            self.rotation[scope] += 1;
        }
        let (ready, held): (Vec<usize>, Vec<usize>) = order.into_iter().partition(|server| self.servers[scope][*server].held_until <= now);
        [ready, held].concat()
    }

    /// Moves a lookup on until a message is on its way, the lookup waits for the addresses of
    /// a server, or nothing is left to try.
    fn advance_lookup(&mut self, key: &LookupKey, now: Instant) {
        let attempts = self.config.options.attempts.max(1);
        loop {
            let Some(lookup) = self.lookups.get_mut(key) else { return };
            if !lookup.flying.is_empty() || !lookup.blocked.is_empty() {
                return;
            }
            if lookup.host {
                if lookup.round > 0 {
                    let failure = lookup.failure;
                    return self.finish(key, Err(failure), now);
                }
                lookup.round = 1;
                return self.send_host(key, now);
            }
            let Some(&scope) = lookup.plan.get(lookup.scope_at) else {
                let failure = lookup.failure;
                return self.finish(key, Err(failure), now);
            };
            if lookup.order.is_none() {
                let order = self.order(scope, key.finding, now);
                let lookup = self.lookups.get_mut(key).expect("the lookup that is moved on");
                (lookup.order, lookup.server_at, lookup.round) = (Some(order), 0, 0);
            }
            let lookup = self.lookups.get_mut(key).expect("the lookup that is moved on");
            let order = lookup.order.as_ref().expect("an order that was just worked out");
            if order.is_empty() || lookup.round >= attempts {
                (lookup.scope_at, lookup.order) = (lookup.scope_at + 1, None);
                continue;
            }
            match self.config.scopes[scope].strategy {
                Strategy::Ordered => {
                    let Some(&server) = order.get(lookup.server_at) else {
                        (lookup.round, lookup.server_at) = (lookup.round + 1, 0);
                        continue;
                    };
                    lookup.server_at += 1;
                    match self.launch(key, scope, server, now) {
                        Launch::Useless => {}
                        Launch::Sent => return,
                        Launch::Waiting(find) => return self.find(scope, server, find, now),
                    }
                }
                Strategy::Race => {
                    let order = order.clone();
                    lookup.round += 1;
                    let (mut launched, mut finds) = (false, Vec::new());
                    for server in order {
                        match self.launch(key, scope, server, now) {
                            Launch::Useless => {}
                            Launch::Sent => launched = true,
                            Launch::Waiting(find) => {
                                launched = true;
                                finds.push((server, find));
                            }
                        }
                    }
                    // The addresses are looked for once the lookup waits for all of them: a
                    // search that ends at once moves the lookup on from where it stands.
                    for (server, find) in finds {
                        self.find(scope, server, find, now);
                    }
                    if launched {
                        return;
                    }
                }
            }
        }
    }

    /// Sends the question of a lookup to a server, or has the lookup wait for the addresses
    /// of the server, which the caller then has looked for with [`find`](Engine::find).
    fn launch(&mut self, key: &LookupKey, scope: usize, server: usize, now: Instant) -> Launch {
        let config = &self.config.scopes[scope].servers[server];
        let state = &mut self.servers[scope][server];
        let addresses = if !config.addresses.is_empty() {
            &config.addresses
        } else if !state.found.is_empty() && now < state.found_until {
            &state.found
        } else {
            // A lookup that finds the addresses of a server does not wait for those of
            // another.
            let Some(name) = config.name.as_deref().and_then(|name| name.parse::<Name>().ok()).filter(|_| !key.finding) else { return Launch::Useless };
            if !state.waiting.contains(key) {
                state.waiting.push(key.clone());
            }
            let begin = state.finding.is_none();
            if begin {
                state.finding = Some((Vec::new(), u32::MAX));
            }
            let blocked = &mut self.lookups.get_mut(key).expect("the lookup that is launched").blocked;
            if !blocked.contains(&(scope, server)) {
                blocked.push((scope, server));
            }
            return Launch::Waiting(begin.then_some(name));
        };
        let address = SocketAddr::new(addresses[state.address_at % addresses.len()], config.port);
        let transport = match config.protocol {
            Protocol::Plain => Transport::Udp,
            Protocol::Tcp => Transport::Tcp,
            Protocol::Tls => Transport::Tls,
            Protocol::Https => Transport::Https,
            Protocol::Http3 => Transport::Http3,
            Protocol::Quic => Transport::Quic,
        };
        self.send(key, (scope, server), address, transport, false, now);
        Launch::Sent
    }

    /// Looks for the addresses of a server under its name, where `name` says that nobody
    /// looks for them yet.
    fn find(&mut self, scope: usize, server: usize, name: Option<Name>, now: Instant) {
        if let Some(name) = name {
            self.open(Request::new(name, Type::A).kinds(&[Type::A, Type::AAAA]).rooted(), Some((scope, server)), now);
        }
    }

    /// The cookie the resolver shows to a server: one for each address, another under each
    /// configuration (RFC 7873, section 4.1).
    fn cookie(&self, address: IpAddr) -> [u8; 8] {
        let octets = match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        self.keys.cookies.hash_parts(&[&self.generation.to_be_bytes(), &octets]).to_be_bytes()
    }

    fn send(&mut self, key: &LookupKey, server: (usize, usize), address: SocketAddr, transport: Transport, cookie_retried: bool, now: Instant) {
        let (scope, index) = server;
        let config = &self.config.scopes[scope].servers[index];
        let options = &self.config.options;
        let state = &self.servers[scope][index];
        let mut query = Message::query(Question { name: key.key.name.clone(), kind: key.key.kind, class: key.key.class });
        query.id = self.numbers.next_u16();
        // Asks to be told whether the server checked signatures (RFC 6840, section 5.7).
        query.authentic_data = true;
        query.checking_disabled = key.key.checking_disabled;
        if options.edns && !state.plain {
            let mut edns = Edns { udp_size: options.udp_size, dnssec_ok: key.key.dnssec_ok, ..Edns::default() };
            if options.cookies && !transport.encrypted() {
                let server = state.cookies.iter().find(|(of, _)| *of == address.ip()).map(|(_, cookie)| cookie.clone()).unwrap_or_default();
                edns.options.push(EdnsOption::Cookie { client: self.cookie(address.ip()), server });
            }
            if let Some((address, source)) = options.client_subnet {
                edns.options.push(EdnsOption::ClientSubnet { address, source, scope: 0 });
            }
            if matches!(transport, Transport::Tcp | Transport::Tls) {
                edns.options.push(EdnsOption::KeepAlive(None));
            }
            query.edns = Some(edns);
        }
        let block = if transport.encrypted() && options.padding { 128 } else { 0 };
        let message = query.encode_padded(block).expect("a query that goes on the wire");
        let target = Target::Server { address, transport, name: config.name.as_deref().map(Arc::from), path: Arc::from(config.path.as_str()), link: self.config.scopes[scope].link };
        let deadline = now + options.timeout;
        let id = ExchangeId(self.id());
        let timer = self.timer(deadline, Timer::Exchange(id));
        self.flying.insert(id, Flying { lookup: key.clone(), server: Some(server), address, transport, query, sent: now, cookie_retried, timer });
        self.lookups.get_mut(key).expect("the lookup a message is sent for").flying.push(id);
        self.exchanges.push_back(Exchange { id, target, message, deadline });
        self.stats.exchanges += 1;
    }

    fn send_host(&mut self, key: &LookupKey, now: Instant) {
        let (id, deadline) = (ExchangeId(self.id()), now + self.config.options.timeout);
        let query = Message::query(Question { name: key.key.name.clone(), kind: key.key.kind, class: key.key.class });
        let timer = self.timer(deadline, Timer::Exchange(id));
        self.flying.insert(id, Flying { lookup: key.clone(), server: None, address: SocketAddr::from(([0, 0, 0, 0], 0)), transport: Transport::Udp, query, sent: now, cookie_retried: false, timer });
        self.lookups.get_mut(key).expect("the lookup the system is asked for").flying.push(id);
        self.exchanges.push_back(Exchange { id, target: Target::Host { name: key.key.name.clone() }, message: Vec::new(), deadline });
    }

    /// Takes a message off the ones that are on their way, with the timer that waits for its
    /// answer.
    fn land(&mut self, id: ExchangeId) -> Option<Flying> {
        let flying = self.flying.remove(&id)?;
        self.timers.remove(&flying.timer);
        if let Some(lookup) = self.lookups.get_mut(&flying.lookup) {
            lookup.flying.retain(|other| *other != id);
        }
        Some(flying)
    }

    /// Takes what a server sent in answer to a message. An answer to a message the engine no
    /// longer waits for is passed over.
    pub fn answered(&mut self, id: ExchangeId, response: &[u8], now: Instant) {
        let Some(flying) = self.land(id) else { return };
        // The system answers with addresses: a message in their place is no answer.
        let Some(server) = flying.server else { return self.server_failed(flying, Error::Malformed, now) };
        let response = match Message::parse(response) {
            Ok(response) if responds(&flying.query, &response) => response,
            _ => return self.server_failed(flying, Error::Malformed, now),
        };
        let state = &mut self.servers[server.0][server.1];
        if let Some(cookie) = response.edns.as_ref().and_then(Edns::server_cookie) {
            state.cookies.retain(|(of, _)| *of != flying.address.ip());
            state.cookies.push((flying.address.ip(), cookie.to_vec()));
        }
        let asked_with_edns = flying.query.edns.is_some();
        if response.truncated {
            // What did not fit into a datagram is asked for again on a connection. On a
            // connection everything fits, and an answer that says it is cut short is no
            // answer (RFC 2181, section 9).
            if flying.transport != Transport::Udp {
                return self.server_failed(flying, Error::Malformed, now);
            }
            return self.send(&flying.lookup, server, flying.address, Transport::Tcp, flying.cookie_retried, now);
        }
        match response.rcode {
            // A server that does not know EDNS says so by refusing the form of the query (RFC
            // 6891, section 7): it is asked without from now on.
            Rcode::FORMERR | Rcode::NOTIMP if asked_with_edns && response.edns.is_none() => {
                state.plain = true;
                self.send(&flying.lookup, server, flying.address, flying.transport, flying.cookie_retried, now);
            }
            // The server wants the cookie it has just given shown (RFC 7873, section 5.2.3):
            // once more in the same way, then on a connection, where the cookie is not needed.
            Rcode::BADCOOKIE if !flying.cookie_retried => self.send(&flying.lookup, server, flying.address, flying.transport, true, now),
            Rcode::BADCOOKIE if flying.transport == Transport::Udp => self.send(&flying.lookup, server, flying.address, Transport::Tcp, true, now),
            Rcode::NOERROR | Rcode::NXDOMAIN => {
                let took = now.since(flying.sent);
                state.took = Some(state.took.map_or(took, |smoothed| (smoothed * 7 + took) / 8));
                (state.failures, state.held_until) = (0, Instant::ZERO);
                let question = flying.query.questions[0].clone();
                self.event(Event::Asked { question: question.clone(), server: flying.address, transport: flying.transport, took, result: Ok(response.rcode) });
                let errors = response.edns.iter().flat_map(Edns::extended_errors).map(|(code, text)| (code, text.to_owned())).collect();
                let answer = Answer { question, rcode: response.rcode, answers: response.answers, authorities: response.authorities, additionals: response.additionals, authentic: response.authentic_data, errors, source: Source::Server(flying.address) };
                self.finish(&flying.lookup, Ok(answer), now);
            }
            rcode => self.server_failed(flying, Error::Server(rcode), now),
        }
    }

    /// Takes the addresses the system found for a host on the link.
    pub fn host_answered(&mut self, id: ExchangeId, addresses: &[IpAddr], now: Instant) {
        let Some(flying) = self.land(id) else { return };
        let question = flying.query.questions[0].clone();
        let mut answer = Answer::empty(question.clone(), Rcode::NOERROR, Source::Link);
        let data = addresses.iter().filter_map(|address| match (address, question.kind) {
            (IpAddr::V4(address), Type::A) => Some(Data::A(*address)),
            (IpAddr::V6(address), Type::AAAA) => Some(Data::Aaaa(*address)),
            _ => None,
        });
        answer.answers = data.map(|data| Record { name: question.name.clone(), class: question.class, ttl: 0, data }).collect();
        self.finish(&flying.lookup, Ok(answer), now);
    }

    /// Takes the news that a message got no answer, and why: the server could not be reached,
    /// or what it sent could not be read. For a host on the link, that the system knows none
    /// of the name.
    pub fn failed(&mut self, id: ExchangeId, error: Error, now: Instant) {
        let Some(flying) = self.land(id) else { return };
        if flying.server.is_none() {
            let answer = Answer::empty(flying.query.questions[0].clone(), Rcode::NXDOMAIN, Source::Link);
            return self.finish(&flying.lookup, Ok(answer), now);
        }
        self.server_failed(flying, error, now);
    }

    /// Notes that a server did not answer a message, and moves the lookup on.
    fn server_failed(&mut self, flying: Flying, error: Error, now: Instant) {
        if let Some((scope, server)) = flying.server {
            let state = &mut self.servers[scope][server];
            state.failures += 1;
            let hold = HOLD_FIRST.saturating_mul(1u32.checked_shl(state.failures - 1).unwrap_or(u32::MAX)).min(HOLD_MOST);
            (state.held_until, state.address_at) = (now + hold, state.address_at + 1);
            self.event(Event::Asked { question: flying.query.questions[0].clone(), server: flying.address, transport: flying.transport, took: now.since(flying.sent), result: Err(error) });
        }
        match error {
            Error::Timeout => self.stats.timeouts += 1,
            _ => self.stats.failures += 1,
        }
        if let Some(lookup) = self.lookups.get_mut(&flying.lookup) {
            lookup.failure = error;
        }
        self.advance_lookup(&flying.lookup, now);
    }

    /// Ends a lookup: with the answer of a server, which is kept, or without one, in which
    /// case an answer that has run out is given if the cache has one.
    fn finish(&mut self, key: &LookupKey, result: Result<Answer>, now: Instant) {
        let Some(lookup) = self.lookups.remove(key) else { return };
        for id in lookup.flying {
            if let Some(flying) = self.flying.remove(&id) {
                self.timers.remove(&flying.timer);
                self.cancels.push_back(id);
            }
        }
        if let Some(timer) = lookup.stale_timer {
            self.timers.remove(&timer);
        }
        let result = match result {
            Ok(answer) => {
                if !lookup.host {
                    self.cache.insert(key.key.clone(), &answer, now);
                }
                Ok(answer)
            }
            Err(error) => match self.cache.get(&key.key, now).filter(|hit| hit.stale && self.config.options.cache.stale > Duration::ZERO) {
                Some(hit) => {
                    self.cache.failed(&key.key, now);
                    self.stats.stale += lookup.waiters.len() as u64;
                    Ok(hit.answer)
                }
                None => Err(error),
            },
        };
        for (id, part, epoch) in lookup.waiters {
            self.answer_part(id, part, epoch, result.clone(), now);
        }
    }

    /// Takes the answer to one part of a question, follows its aliases on where they do not
    /// end in records, and sees what the question as a whole has come to.
    fn answer_part(&mut self, id: QueryId, part: usize, epoch: u32, result: Result<Answer>, now: Instant) {
        let Some(query) = self.queries.get_mut(&id) else { return };
        if query.epoch != epoch {
            return;
        }
        let (candidate, kind) = (&query.candidates[query.at], query.request.kinds[part]);
        let Part::Asking { target, way } = &mut query.parts[part] else { return };
        let next = match result {
            Err(error) => Part::Failed(error),
            Ok(answer) => match follow(candidate, kind, target, way, answer) {
                Step::Done(answer) => Part::Got { answer, given: false },
                Step::On(end, on) if on.hops <= MAX_ALIASES => {
                    (*target, *way) = (end, on);
                    return self.ask(id, part, now);
                }
                _ => Part::Failed(Error::Aliases),
            },
        };
        query.parts[part] = next;
        self.settle(id, now);
    }

    /// Sees what a question has come to under the name that is tried: answers are given, the
    /// next name is tried, or the question ends.
    fn settle(&mut self, id: QueryId, now: Instant) {
        let Some(query) = self.queries.get_mut(&id) else { return };
        query.chosen |= query.parts.iter().any(|part| matches!(part, Part::Got { answer, .. } if answer.has_data()));
        let done = !query.parts.iter().any(|part| matches!(part, Part::Asking { .. }));
        if query.chosen {
            let mut ready = Vec::new();
            for part in &mut query.parts {
                if let Part::Got { answer, given } = part
                    && !*given
                {
                    *given = true;
                    ready.push(answer.clone());
                }
            }
            for answer in ready {
                self.give(id, answer, now);
            }
            if done {
                self.end(id, Ok(()), now);
            }
            return;
        }
        if !done {
            return;
        }
        // The name has no records of any of the types: the next one is tried.
        let failure = query.parts.iter().find_map(|part| match part {
            Part::Failed(error) => Some(*error),
            _ => None,
        });
        match failure {
            Some(error) => {
                query.failure.get_or_insert(error);
            }
            None => {
                let answers = query.parts.drain(..).filter_map(|part| match part {
                    Part::Got { answer, .. } => Some(answer),
                    _ => None,
                });
                let answers = Some(answers.collect());
                if query.candidates[query.at] == query.request.name { query.own = answers } else { query.last = answers }
            }
        }
        if query.at + 1 < query.candidates.len() {
            query.at += 1;
            return self.begin(id, now);
        }
        // No name has records. Where one of them could not be asked for, nothing is known for
        // sure; otherwise the answer is that of the name as the program gave it.
        match (query.failure, query.own.take().or(query.last.take())) {
            (None, Some(answers)) => {
                for answer in answers {
                    self.give(id, answer, now);
                }
                self.end(id, Ok(()), now);
            }
            (failure, _) => self.end(id, Err(failure.unwrap_or(Error::NoServers)), now),
        }
    }

    fn give(&mut self, id: QueryId, answer: Answer, now: Instant) {
        let Some(query) = self.queries.get(&id) else { return };
        let (finds, took) = (query.finds, now.since(query.started));
        match finds {
            Some((scope, server)) => {
                if let Some((found, seconds)) = &mut self.servers[scope][server].finding {
                    for record in answer.data() {
                        *seconds = (*seconds).min(record.ttl);
                        match &record.data {
                            Data::A(address) => found.push(IpAddr::V4(*address)),
                            Data::Aaaa(address) => found.push(IpAddr::V6(*address)),
                            _ => {}
                        }
                    }
                }
            }
            None => {
                self.event(Event::Answered { question: answer.question.clone(), source: answer.source, rcode: answer.rcode, took });
                self.outcomes.push_back(Outcome::Answer(id, answer));
            }
        }
    }

    fn end(&mut self, id: QueryId, result: Result<()>, now: Instant) {
        let Some(query) = self.queries.remove(&id) else { return };
        match query.finds {
            Some(server) => self.found(server, now),
            None => {
                if let Err(error) = result {
                    self.event(Event::Failed { name: query.request.name, error, took: now.since(query.started) });
                }
                self.outcomes.push_back(Outcome::End(id, result));
            }
        }
    }

    /// The search for the addresses of a server has ended: the lookups that waited for them
    /// go on, with the server if it has addresses now and past it if not.
    fn found(&mut self, server: (usize, usize), now: Instant) {
        let state = &mut self.servers[server.0][server.1];
        let (found, seconds) = state.finding.take().unwrap_or_default();
        let kept = Duration::from_secs(u64::from(seconds)).clamp(FOUND_LEAST, FOUND_MOST);
        (state.found, state.found_until, state.address_at) = (found, now + kept, 0);
        let (has, waiting) = (!state.found.is_empty(), std::mem::take(&mut state.waiting));
        for key in waiting {
            let Some(lookup) = self.lookups.get_mut(&key) else { continue };
            lookup.blocked.retain(|other| *other != server);
            // A lookup that has moved on to another scope no longer wants the server.
            if has && lookup.plan.get(lookup.scope_at) == Some(&server.0) {
                self.launch(&key, server.0, server.1, now);
            }
            self.advance_lookup(&key, now);
        }
    }

    /// Tells the engine what time it is: what was to happen by now happens.
    pub fn advance(&mut self, now: Instant) {
        while let Some(entry) = self.timers.first_entry() {
            if entry.key().0 > now {
                break;
            }
            match entry.remove() {
                Timer::Exchange(id) => {
                    if let Some(flying) = self.land(id) {
                        self.cancels.push_back(id);
                        self.server_failed(flying, Error::Timeout, now);
                    }
                }
                Timer::Stale(key) => {
                    let Some(lookup) = self.lookups.get_mut(&key).filter(|lookup| !lookup.stale_given) else { continue };
                    let Some(hit) = self.cache.get(&key.key, now).filter(|hit| hit.stale) else { continue };
                    lookup.stale_given = true;
                    let waiters = std::mem::take(&mut lookup.waiters);
                    self.stats.stale += waiters.len() as u64;
                    for (id, part, epoch) in waiters {
                        self.answer_part(id, part, epoch, Ok(hit.answer.clone()), now);
                    }
                }
            }
        }
    }

    /// When the engine wants to be told the time next, if anything is to happen by itself.
    pub fn next_wake(&self) -> Option<Instant> {
        self.timers.keys().next().map(|(at, _)| *at)
    }

    /// The next message the engine wants sent.
    pub fn poll_exchange(&mut self) -> Option<Exchange> {
        self.exchanges.pop_front()
    }

    /// The next message the engine no longer waits for an answer to.
    pub fn poll_cancel(&mut self) -> Option<ExchangeId> {
        self.cancels.pop_front()
    }

    /// The next thing that came of a question.
    pub fn poll_outcome(&mut self) -> Option<Outcome> {
        self.outcomes.pop_front()
    }

    /// The next thing that happened inside.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Lets go of every answer that is kept and of everything that is known about the
    /// servers, as after the host has moved to another network. The questions that are being
    /// asked go on.
    pub fn flush(&mut self) {
        self.cache.clear();
        self.generation += 1;
        for state in self.servers.iter_mut().flatten() {
            let (finding, waiting) = (state.finding.take(), std::mem::take(&mut state.waiting));
            *state = ServerState { finding, waiting, ..ServerState::default() };
        }
    }

    /// Gives the engine another configuration. Nothing that was learned under the old one is
    /// kept, and the questions that are being asked are asked anew under the new one.
    pub fn reconfigure(&mut self, config: Config, now: Instant) {
        self.config = checked(config);
        self.generation += 1;
        self.cache = Cache::new(self.config.options.cache.clone(), self.keys.tables);
        self.cancels.extend(self.flying.keys());
        self.exchanges.clear();
        self.flying.clear();
        self.lookups.clear();
        self.timers.clear();
        self.reset_servers();
        self.queries.retain(|_, query| query.finds.is_none());
        let ids: Vec<QueryId> = self.queries.keys().copied().collect();
        for id in ids {
            let Some(query) = self.queries.get(&id) else { continue };
            if !query.chosen {
                // No name was settled on: the names to try are worked out anew.
                let candidates = self.candidates(&query.request);
                let query = self.queries.get_mut(&id).expect("the question that was just found");
                (query.candidates, query.at, query.failure, query.own, query.last) = (candidates, 0, None, None, None);
                self.begin(id, now);
                continue;
            }
            let query = self.queries.get_mut(&id).expect("the question that was just found");
            // The answers that were given stand; the others are asked for anew.
            let candidate = query.candidates[query.at].clone();
            query.epoch += 1;
            let epoch = query.epoch;
            let mut again = Vec::new();
            for (index, part) in query.parts.iter_mut().enumerate() {
                if matches!(part, Part::Asking { .. }) {
                    *part = Part::Asking { target: candidate.clone(), way: Way::new() };
                    again.push(index);
                }
            }
            for part in again {
                if self.queries.get(&id).is_none_or(|query| query.epoch != epoch) {
                    break;
                }
                self.ask(id, part, now);
            }
        }
    }
}

/// What an answer to one type under one name comes to.
enum Step {
    /// The answer to give: the aliases that led here in front of its records.
    Done(Answer),
    /// The aliases end at a name the answer has no records for: that name is asked for next,
    /// along the way that leads to it.
    On(Name, Way),
    /// The aliases lead back to a name that was passed already.
    Round,
}

/// Works out what the answer to `kind` under `target` comes to, for a question that was asked
/// under `candidate` and has come to `target` along `way`.
///
/// The answer that is given says what every answer on the way says: that the signatures were
/// checked only where they were checked for all of them, that it ran out where one of them
/// did, and the errors of each.
fn follow(candidate: &Name, kind: Type, target: &Name, way: &Way, answer: Answer) -> Step {
    let (names, round) = answer.way();
    // The aliases of this answer lead round, or back to a name the way had passed already:
    // the name that was tried, or one that an alias on the way is of.
    let passed = |name: &&Name| **name == *candidate || way.aliases.iter().any(|record| record.name == **name);
    if round || names[1..].iter().any(passed) {
        return Step::Round;
    }
    let end = names[names.len() - 1].clone();
    // The records that lie on the way from the name that was asked for to the end of its
    // aliases; what else a server put into its answer is left out.
    let on_way: HashSet<&Name> = names.into_iter().collect();
    let records: Vec<Record> = answer.answers.iter().filter(|record| record.class == answer.question.class && on_way.contains(&record.name)).cloned().collect();
    let proven = answer.authorities.iter().any(|record| matches!(record.data, Data::Soa(_)));
    let mut way = way.clone();
    way.pass(&answer);
    if answer.rcode == Rcode::NOERROR && !answer.has_data() && end != *target && !proven {
        way.aliases.extend(records);
        way.hops += 1;
        return Step::On(end, way);
    }
    way.aliases.extend(records);
    let source = if way.stale { Source::Stale } else { answer.source };
    Step::Done(Answer { question: Question { name: candidate.clone(), kind, class: answer.question.class }, answers: way.aliases, authentic: way.authentic, errors: way.errors, source, ..answer })
}
