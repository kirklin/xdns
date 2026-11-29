//! The resolver as a program uses it.

use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::answer::Answer;
use crate::config::{Config, Options, Scope};
use crate::driver::{Driver, Follow, Shared, Slot, State, Watched};
use crate::engine::{Engine, Event, QueryId, Request, Stats};
use crate::error::{Error, Result};
use crate::hosts::Hosts;
use crate::io::Runtime;
use crate::random::{self, Numbers};
use crate::sync::{block_on, lock};
use crate::time::{Clock, Instant};
use crate::transport::Security;
use crate::wire::{Data, Mx, Name, Srv, Svcb, Type, param};
use crate::{names, sort};

/// How many times a service binding that says the service is found under another name is
/// followed there (RFC 9460, section 3).
const MAX_SERVICE_ALIASES: usize = 8;

/// What a resolver is built from.
///
/// ```no_run
/// # async fn example() -> std::io::Result<()> {
/// let resolver = xdns::Resolver::builder().spawn()?;
/// let addresses = resolver.lookup_ip("example.com").await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Builder {
    config: Config,
    /// Whether the resolvers, the search domains and the hosts entries of the host are used,
    /// and followed as they change.
    system: bool,
    seed: Option<[u8; 32]>,
    clock: Option<Clock>,
    security: Security,
}

impl Builder {
    fn new() -> Builder {
        Builder { config: Config::default(), system: cfg!(feature = "hostnet"), seed: None, clock: None, security: Security::default() }
    }

    /// How the client's side of TLS is set up for the servers that are asked with encryption:
    /// which certificates are trusted, above all. Unless set, the certificates the system
    /// trusts are, checked the way the system checks them.
    #[cfg(feature = "dot")]
    pub fn tls(mut self, config: Arc<rustls::ClientConfig>) -> Builder {
        self.security.tls = Some(config);
        self
    }

    /// Whether the resolver goes by the settings of the host: its resolvers, each for the
    /// interface the host has it for, its search domains and its hosts entries, and follows
    /// them as they change. It does unless told otherwise, where the library is built with
    /// the feature `hostnet`; without that feature, asking for it makes building fail.
    pub fn system(mut self, system: bool) -> Builder {
        self.system = system;
        self
    }

    /// Adds servers and the names they are asked for. The scopes that are added come before
    /// those of the host.
    pub fn scope(mut self, scope: Scope) -> Builder {
        self.config.scopes.push(scope);
        self
    }

    /// The names and addresses that are known without asking, in front of those of the host.
    pub fn hosts(mut self, hosts: Hosts) -> Builder {
        self.config.hosts = hosts;
        self
    }

    /// How queries are made. Where the resolver goes by the settings of the host, what the
    /// host sets of these options takes the place of what is given here.
    pub fn options(mut self, options: Options) -> Builder {
        self.config.options = options;
        self
    }

    /// The seed of everything the resolver chooses at random. One from the system unless set.
    pub fn seed(mut self, seed: [u8; 32]) -> Builder {
        self.seed = Some(seed);
        self
    }

    /// Where the resolver reads the time. The clock of the machine unless set.
    pub fn clock(mut self, clock: Clock) -> Builder {
        self.clock = Some(clock);
        self
    }

    /// The resolver, and the future that makes it go, on a runtime.
    pub fn build(self, runtime: impl Runtime) -> std::io::Result<(Resolver, Driver)> {
        let runtime: Arc<dyn Runtime> = Arc::new(runtime);
        let (config, follow) = self.followed()?;
        let seed = self.seed.unwrap_or_else(random::seed);
        let state = State {
            engine: Engine::new(config, seed),
            slots: Default::default(),
            driver: None,
            handles: 1,
            gone: false,
            reset: false,
            watchers: Vec::new(),
            numbers: Numbers::order(seed),
            wakers: Vec::new(),
        };
        let shared = Arc::new(Shared { state: Mutex::new(state), clock: self.clock.unwrap_or_else(Clock::real), runtime });
        Ok((Resolver { shared: shared.clone() }, Driver::new(shared, follow, self.security)))
    }

    /// The configuration to start with, and what gives the ones that follow.
    fn followed(&self) -> std::io::Result<(Config, Option<Box<dyn Follow>>)> {
        if !self.system {
            return Ok((self.config.clone(), None));
        }
        #[cfg(feature = "hostnet")]
        {
            let system = crate::system::System::new(self.config.clone())?;
            Ok((system.config(), Some(Box::new(system))))
        }
        #[cfg(not(feature = "hostnet"))]
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "going by the settings of the host takes the feature hostnet"))
    }

    /// The resolver, with its driver running as a task of the Tokio runtime the call is made
    /// on.
    #[cfg(feature = "tokio")]
    pub fn spawn(self) -> std::io::Result<Resolver> {
        let (resolver, driver) = self.build(crate::io::Tokio)?;
        tokio::spawn(driver);
        Ok(resolver)
    }

    /// The resolver, with its driver running on a thread of its own, for a program without a
    /// runtime: the `blocking_` methods work from any thread, and the others on any runtime.
    #[cfg(feature = "async-io")]
    pub fn spawn_thread(self) -> std::io::Result<Resolver> {
        let (resolver, driver) = self.build(crate::io::AsyncIo)?;
        std::thread::Builder::new().name("xdns".to_owned()).spawn(move || async_io::block_on(driver))?;
        Ok(resolver)
    }
}

/// A resolver. Its copies ask the same servers and share one cache.
pub struct Resolver {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

impl Clone for Resolver {
    fn clone(&self) -> Resolver {
        self.shared.lock().handles += 1;
        Resolver { shared: self.shared.clone() }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.shared.lock().let_go();
    }
}

impl State {
    /// One of the resolvers or of the questions that keep the driver going is gone.
    fn let_go(&mut self) {
        self.handles -= 1;
        if self.handles == 0 {
            self.wake_driver();
        }
    }
}

/// A question that is being asked, which keeps the driver going until it ends. Letting go of
/// it lets go of the question.
struct Asking {
    shared: Arc<Shared>,
    id: QueryId,
}

impl Asking {
    /// Has the task that waits for the next answer woken at `at`, whether an answer has come
    /// by then or not. The driver keeps the time: a task on any thread can wait.
    fn alarm(&self, at: Instant) {
        let mut state = self.shared.lock();
        if let Some(slot) = state.slots.get_mut(&self.id) {
            slot.alarm = Some(at);
            state.wake_driver();
        }
    }

    /// The next answer; nothing when all were given.
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Answer>>> {
        let mut state = self.shared.lock();
        let slot = state.slots.get_mut(&self.id).expect("the slot of a question that is being asked");
        if let Some(answer) = slot.answers.pop_front() {
            return Poll::Ready(Some(Ok(answer)));
        }
        match slot.end {
            Some(Ok(())) => Poll::Ready(None),
            Some(Err(error)) => {
                // Asked again, the question has nothing more to give.
                slot.end = Some(Ok(()));
                Poll::Ready(Some(Err(error)))
            }
            None => {
                slot.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Every answer, once the question has ended.
    async fn all(mut self) -> Result<Vec<Answer>> {
        let mut answers = Vec::new();
        while let Some(answer) = poll_fn(|cx| self.poll_next(cx)).await {
            answers.push(answer?);
        }
        Ok(answers)
    }
}

impl Drop for Asking {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.slots.remove(&self.id);
        state.engine.cancel(self.id);
        state.let_go();
    }
}

/// The request for some types of a name that is given as text.
fn request(text: &str, kinds: &[Type]) -> Result<Request> {
    let (name, rooted) = names::named(text).ok_or(Error::Invalid)?;
    // What is asked of a server alone, and not of a resolver, is not asked.
    if kinds.iter().any(|kind| matches!(*kind, Type::OPT | Type::AXFR | Type::IXFR)) {
        return Err(Error::Invalid);
    }
    let request = Request::new(name, Type::A).kinds(kinds);
    Ok(if rooted { request.rooted() } else { request })
}

/// The error that says what answers without the records that were asked for mean.
fn absent(answers: &[Answer]) -> Error {
    if answers.iter().any(Answer::exists) { Error::NoData } else { Error::NotFound }
}

/// The addresses in answers, in the order of the answers.
fn addresses_of(answers: &[Answer]) -> Vec<IpAddr> {
    let records = answers.iter().flat_map(Answer::data);
    records
        .filter_map(|record| match &record.data {
            Data::A(address) => Some(IpAddr::V4(*address)),
            Data::Aaaa(address) => Some(IpAddr::V6(*address)),
            _ => None,
        })
        .collect()
}

impl Resolver {
    /// What a resolver is built from.
    pub fn builder() -> Builder {
        Builder::new()
    }

    /// Asks a question. Every answer is in the slot of the question by the time this returns,
    /// where the engine had it at hand.
    fn start(&self, request: Request) -> Result<Asking> {
        let mut state = self.shared.lock();
        if state.gone {
            return Err(Error::Closed);
        }
        let id = state.engine.start(request, self.shared.clock.now());
        state.slots.insert(id, Slot::default());
        state.handles += 1;
        state.pump();
        state.wake_driver();
        Ok(Asking { shared: self.shared.clone(), id })
    }

    /// The answers to a request: one for each of its types, in the order they came.
    ///
    /// That the name does not exist, or has no records of a type, is an answer:
    /// [`Answer::exists`] and [`Answer::has_data`] tell.
    pub fn ask(&self, request: Request) -> impl Future<Output = Result<Vec<Answer>>> + Send + use<> {
        let asking = self.start(request);
        async move { asking?.all().await }
    }

    /// The answers to a request as far as they are known without asking a server, or
    /// [`Error::WouldBlock`]. A request without types is [`Error::Invalid`], as when it is
    /// asked, and after whatever drove the resolver has ended every request is
    /// [`Error::Closed`].
    pub fn try_ask(&self, request: &Request) -> Result<Vec<Answer>> {
        let mut state = self.shared.lock();
        if state.gone {
            return Err(Error::Closed);
        }
        if request.kinds.is_empty() {
            return Err(Error::Invalid);
        }
        let now = self.shared.clock.now();
        state.engine.peek(request, now).ok_or(Error::WouldBlock)
    }

    /// The answers to a request, waited for on the thread that calls. Not to be called from a
    /// task of the runtime that drives the resolver, which would stand still.
    pub fn blocking_ask(&self, request: Request) -> Result<Vec<Answer>> {
        block_on(self.ask(request))
    }

    /// The answer to a question for one type of record of a name: the records, or the news
    /// that there are none.
    ///
    /// ```no_run
    /// # async fn example(resolver: xdns::Resolver) -> xdns::Result<()> {
    /// let answer = resolver.query("example.com", xdns::wire::Type::TXT).await?;
    /// for record in answer.data() {
    ///     println!("{record}");
    /// }
    /// # Ok(()) }
    /// ```
    pub fn query(&self, name: &str, kind: Type) -> impl Future<Output = Result<Answer>> + Send + use<> {
        let asking = request(name, &[kind]).and_then(|request| self.start(request));
        async move { Ok(asking?.all().await?.remove(0)) }
    }

    /// As [`query`](Resolver::query), from what is known without asking a server.
    pub fn try_query(&self, name: &str, kind: Type) -> Result<Answer> {
        Ok(self.try_ask(&request(name, &[kind])?)?.remove(0))
    }

    /// As [`query`](Resolver::query), waited for on the thread that calls.
    pub fn blocking_query(&self, name: &str, kind: Type) -> Result<Answer> {
        block_on(self.query(name, kind))
    }

    /// Puts addresses into the order they are to be tried in.
    fn sorted(&self, mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        sort::addresses(&mut addresses, |destination| self.shared.runtime.source(destination));
        addresses
    }

    /// The addresses of a name, IPv4 and IPv6, in the order a program tries them in (RFC
    /// 6724): first those the host can reach, and of those, the ones its own addresses match
    /// best.
    ///
    /// ```no_run
    /// # async fn example(resolver: xdns::Resolver) -> xdns::Result<()> {
    /// for address in resolver.lookup_ip("example.com").await? {
    ///     println!("{address}");
    /// }
    /// # Ok(()) }
    /// ```
    pub fn lookup_ip(&self, name: &str) -> impl Future<Output = Result<Vec<IpAddr>>> + Send + use<> {
        let (resolver, asking) = (self.clone(), request(name, &[Type::A, Type::AAAA]).and_then(|request| self.start(request)));
        async move {
            let answers = asking?.all().await?;
            match addresses_of(&answers) {
                addresses if addresses.is_empty() => Err(absent(&answers)),
                addresses => Ok(resolver.sorted(addresses)),
            }
        }
    }

    /// As [`lookup_ip`](Resolver::lookup_ip), from what is known without asking a server.
    pub fn try_lookup_ip(&self, name: &str) -> Result<Vec<IpAddr>> {
        let answers = self.try_ask(&request(name, &[Type::A, Type::AAAA])?)?;
        match addresses_of(&answers) {
            addresses if addresses.is_empty() => Err(absent(&answers)),
            addresses => Ok(self.sorted(addresses)),
        }
    }

    /// As [`lookup_ip`](Resolver::lookup_ip), waited for on the thread that calls.
    pub fn blocking_lookup_ip(&self, name: &str) -> Result<Vec<IpAddr>> {
        block_on(self.lookup_ip(name))
    }

    /// The addresses of a name as they become known, for a program that connects to the first
    /// while the others are still asked for (RFC 8305): see [`Addresses`].
    pub fn addresses(&self, name: &str) -> Addresses {
        let asking = request(name, &[Type::A, Type::AAAA]).and_then(|request| self.start(request));
        Addresses { resolver: self.clone(), asking: Some(asking), ready: Default::default(), answers: Vec::new(), delay: None, given: false }
    }

    /// The records of one type of a name, taken out of the answer with `take`; an error where
    /// there are none.
    fn records<T: Send + 'static>(&self, name: &str, kind: Type, take: fn(&Data) -> Option<T>) -> impl Future<Output = Result<Vec<T>>> + Send + use<T> {
        let query = self.query(name, kind);
        async move {
            let answer = query.await?;
            match answer.data().filter_map(|record| take(&record.data)).collect::<Vec<T>>() {
                records if records.is_empty() => Err(absent(std::slice::from_ref(&answer))),
                records => Ok(records),
            }
        }
    }

    /// The texts of a name: each text record with its strings put together.
    pub fn lookup_txt(&self, name: &str) -> impl Future<Output = Result<Vec<Vec<u8>>>> + Send + use<> {
        self.records(name, Type::TXT, |data| match data {
            Data::Txt(txt) => Some(txt.joined()),
            _ => None,
        })
    }

    /// As [`lookup_txt`](Resolver::lookup_txt), waited for on the thread that calls.
    pub fn blocking_lookup_txt(&self, name: &str) -> Result<Vec<Vec<u8>>> {
        block_on(self.lookup_txt(name))
    }

    /// The hosts that take the mail of a name, the ones to try first in front.
    pub fn lookup_mx(&self, name: &str) -> impl Future<Output = Result<Vec<Mx>>> + Send + use<> {
        let records = self.records(name, Type::MX, |data| match data {
            Data::Mx(mx) => Some(mx.clone()),
            _ => None,
        });
        async move {
            let mut hosts = records.await?;
            hosts.sort_by_key(|host| host.preference);
            Ok(hosts)
        }
    }

    /// As [`lookup_mx`](Resolver::lookup_mx), waited for on the thread that calls.
    pub fn blocking_lookup_mx(&self, name: &str) -> Result<Vec<Mx>> {
        block_on(self.lookup_mx(name))
    }

    /// The hosts of a service, such as `_imaps._tcp.example.com`, in the order a client tries
    /// them in (RFC 2782): by priority, and among those of one priority drawn at random by
    /// their weights. A service that its name says is not offered has none.
    pub fn lookup_srv(&self, name: &str) -> impl Future<Output = Result<Vec<Srv>>> + Send + use<> {
        let records = self.records(name, Type::SRV, |data| match data {
            Data::Srv(srv) => Some(srv.clone()),
            _ => None,
        });
        let shared = self.shared.clone();
        async move {
            let mut hosts = records.await?;
            // One record whose target is the root says that the service is not there.
            if matches!(hosts.as_slice(), [only] if only.target.is_root()) {
                return Err(Error::NoData);
            }
            sort::services(&mut hosts, &mut shared.lock().numbers);
            Ok(hosts)
        }
    }

    /// As [`lookup_srv`](Resolver::lookup_srv), waited for on the thread that calls.
    pub fn blocking_lookup_srv(&self, name: &str) -> Result<Vec<Srv>> {
        block_on(self.lookup_srv(name))
    }

    /// The names an address has.
    pub fn reverse(&self, address: IpAddr) -> impl Future<Output = Result<Vec<Name>>> + Send + use<> {
        let asking = self.start(Request::new(Name::reverse(address), Type::PTR).rooted());
        async move {
            let answer = asking?.all().await?.remove(0);
            let names: Vec<Name> = answer
                .data()
                .filter_map(|record| match &record.data {
                    Data::Ptr(name) => Some(name.clone()),
                    _ => None,
                })
                .collect();
            if names.is_empty() { Err(absent(std::slice::from_ref(&answer))) } else { Ok(names) }
        }
    }

    /// As [`reverse`](Resolver::reverse), waited for on the thread that calls.
    pub fn blocking_reverse(&self, address: IpAddr) -> Result<Vec<Name>> {
        block_on(self.reverse(address))
    }

    /// The ways to reach the HTTPS origin of a name (RFC 9460): see
    /// [`lookup_svcb`](Resolver::lookup_svcb).
    pub fn lookup_https(&self, name: &str) -> impl Future<Output = Result<Vec<Binding>>> + Send + use<> {
        self.bindings(name, Type::HTTPS)
    }

    /// As [`lookup_https`](Resolver::lookup_https), waited for on the thread that calls.
    pub fn blocking_lookup_https(&self, name: &str) -> Result<Vec<Binding>> {
        block_on(self.lookup_https(name))
    }

    /// The ways to reach a service, under the name its bindings are kept at, such as
    /// `_8443._foo.api.example.com` (RFC 9460, section 3).
    ///
    /// A binding that says the service is found under another name is followed there. What
    /// comes back are the bindings that say how to reach the service, the ones to try first
    /// in front, each with the name its service is at. A client that does not understand a
    /// key a binding names as mandatory passes that binding over.
    pub fn lookup_svcb(&self, name: &str) -> impl Future<Output = Result<Vec<Binding>>> + Send + use<> {
        self.bindings(name, Type::SVCB)
    }

    /// As [`lookup_svcb`](Resolver::lookup_svcb), waited for on the thread that calls.
    pub fn blocking_lookup_svcb(&self, name: &str) -> Result<Vec<Binding>> {
        block_on(self.lookup_svcb(name))
    }

    fn bindings(&self, name: &str, kind: Type) -> impl Future<Output = Result<Vec<Binding>>> + Send + use<> {
        let resolver = self.clone();
        let first = request(name, &[kind]);
        async move {
            let mut request = first?;
            let mut passed: Vec<Name> = Vec::new();
            for _ in 0..=MAX_SERVICE_ALIASES {
                let answer = resolver.start(request.clone())?.all().await?.remove(0);
                let owner = answer.name().clone();
                let found: Vec<&Svcb> = answer
                    .data()
                    .filter_map(|record| match &record.data {
                        Data::Svcb(svcb) | Data::Https(svcb) => Some(svcb),
                        _ => None,
                    })
                    .collect();
                if found.is_empty() {
                    return Err(absent(std::slice::from_ref(&answer)));
                }
                // With a binding that names another place, the others are passed over (RFC
                // 9460, section 2.4.2); several of them are one way each to the same service.
                if let Some(alias) = found.iter().find(|binding| binding.is_alias()) {
                    // The root as the other place says that the service is not there.
                    if alias.target.is_root() {
                        return Err(Error::NoData);
                    }
                    // A place that was passed already leads round.
                    passed.push(owner);
                    if passed.contains(&alias.target) {
                        return Err(Error::Aliases);
                    }
                    request = Request::new(alias.target.clone(), kind).rooted();
                    continue;
                }
                // A binding whose parameters contradict one another is not used (RFC 9460,
                // section 2.4.3): one that says the service does not speak the protocol of its
                // scheme names the protocols it speaks (section 7.1.1).
                let mut bindings: Vec<&Svcb> = found.into_iter().filter(|binding| binding.param(param::NO_DEFAULT_ALPN).is_none() || !binding.alpn().is_empty()).collect();
                if bindings.is_empty() {
                    return Err(Error::NoData);
                }
                bindings.sort_by_key(|binding| binding.priority);
                // The root as the target stands for the name the binding is kept at.
                return Ok(bindings.into_iter().map(|binding| Binding { target: if binding.target.is_root() { owner.clone() } else { binding.target.clone() }, binding: binding.clone() }).collect());
            }
            Err(Error::Aliases)
        }
    }

    /// Lets go of every answer that is kept and of every connection to a server, as a program
    /// does that knows the host has moved to another network.
    pub fn reset(&self) {
        let mut state = self.shared.lock();
        state.engine.flush();
        state.reset = true;
        state.wake_driver();
    }

    /// Gives the resolver another configuration: the questions that are being asked are asked
    /// anew under it, and nothing that was learned under the old one is kept. A resolver that
    /// goes by the settings of the host takes those again when they change.
    pub fn reconfigure(&self, config: Config) {
        let mut state = self.shared.lock();
        state.engine.reconfigure(config, self.shared.clock.now());
        state.reset = true;
        state.pump();
        state.wake_driver();
    }

    /// The configuration the resolver works with now.
    pub fn config(&self) -> Config {
        self.shared.lock().engine.config().clone()
    }

    /// What the resolver has counted.
    pub fn stats(&self) -> Stats {
        self.shared.lock().engine.stats()
    }

    /// What happens inside from now on: every server that is asked, and every question that
    /// is answered.
    pub fn events(&self) -> Events {
        let watched = Arc::new(Mutex::new(Watched::default()));
        let mut state = self.shared.lock();
        lock(&watched).ended = state.gone;
        state.watchers.push(Arc::downgrade(&watched));
        Events(watched)
    }
}

/// A way to reach a service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The name the service is at: its addresses are those of this name.
    pub target: Name,
    /// What the binding says: its priority and its parameters.
    pub binding: Svcb,
}

/// What happens inside a resolver, in the order it happens. A watcher that falls behind by
/// more than 1024 events loses the oldest ones.
pub struct Events(Arc<Mutex<Watched>>);

impl std::fmt::Debug for Events {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Events").finish_non_exhaustive()
    }
}

impl Events {
    /// The next event; nothing once whatever drove the resolver has ended.
    pub async fn next(&mut self) -> Option<Event> {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    /// The next event; nothing once whatever drove the resolver has ended.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Event>> {
        let mut watched = lock(&self.0);
        match watched.events.pop_front() {
            Some(event) => Poll::Ready(Some(event)),
            None if watched.ended => Poll::Ready(None),
            None => {
                watched.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// The next event, if one has happened.
    pub fn try_next(&mut self) -> Option<Event> {
        lock(&self.0).events.pop_front()
    }

    /// The next event, waited for on the thread that calls.
    pub fn blocking_next(&mut self) -> Option<Event> {
        block_on(self.next())
    }
}

/// How long the IPv6 addresses of a name are waited for once its IPv4 addresses are known
/// (RFC 8305, section 3).
const RESOLUTION_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// The addresses of a name as they become known, in the order a program tries them in (RFC
/// 8305).
///
/// The IPv6 addresses are given as soon as they are known. The IPv4 addresses are held back
/// for 50 milliseconds when they come first, so that the IPv6 addresses can still go in
/// front. Among the addresses that are known at a time, the order is that of RFC 6724, with
/// the two kinds taking turns from the first one on.
///
/// ```no_run
/// # async fn example(resolver: xdns::Resolver) -> xdns::Result<()> {
/// let mut addresses = resolver.addresses("example.com");
/// while let Some(address) = addresses.next().await {
///     println!("{}", address?);
/// }
/// # Ok(()) }
/// ```
pub struct Addresses {
    resolver: Resolver,
    asking: Option<Result<Asking>>,
    /// The addresses that are to be given next.
    ready: std::collections::VecDeque<IpAddr>,
    /// The answers that came, for the error that is given when none of them has an address.
    answers: Vec<Answer>,
    /// The IPv4 addresses that are held back, and when they go.
    delay: Option<(Vec<IpAddr>, Instant)>,
    /// An address was given.
    given: bool,
}

impl std::fmt::Debug for Addresses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Addresses").field("ready", &self.ready).finish_non_exhaustive()
    }
}

impl Addresses {
    /// The next address; nothing when all were given. When the name has no address at all,
    /// the first thing given is the error that says why.
    pub async fn next(&mut self) -> Option<Result<IpAddr>> {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    /// As [`next`](Addresses::next), waited for on the thread that calls.
    pub fn blocking_next(&mut self) -> Option<Result<IpAddr>> {
        block_on(self.next())
    }

    /// Puts addresses behind those that are to be given: in the order of RFC 6724, and with
    /// the two kinds taking turns (RFC 8305, section 4).
    fn queue(&mut self, addresses: Vec<IpAddr>) {
        let sorted = self.resolver.sorted(addresses);
        let first_is_v6 = sorted.first().is_some_and(IpAddr::is_ipv6);
        let (mut firsts, mut others): (std::collections::VecDeque<IpAddr>, std::collections::VecDeque<IpAddr>) = sorted.into_iter().partition(|address| address.is_ipv6() == first_is_v6);
        while !firsts.is_empty() || !others.is_empty() {
            self.ready.extend(firsts.pop_front());
            self.ready.extend(others.pop_front());
        }
    }

    /// As [`next`](Addresses::next).
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<IpAddr>>> {
        loop {
            if let Some(address) = self.ready.pop_front() {
                self.given = true;
                return Poll::Ready(Some(Ok(address)));
            }
            let asking = match &mut self.asking {
                Some(Ok(asking)) => asking,
                Some(Err(_)) => {
                    let Some(Err(error)) = self.asking.take() else { unreachable!("an error that was just seen") };
                    return Poll::Ready(Some(Err(error)));
                }
                None => return Poll::Ready(None),
            };
            match asking.poll_next(cx) {
                Poll::Ready(Some(Ok(answer))) => {
                    let found = addresses_of(std::slice::from_ref(&answer));
                    let v6 = answer.question.kind == Type::AAAA;
                    self.answers.push(answer);
                    if v6 {
                        // The IPv4 addresses that waited for these go right behind them.
                        let held = self.delay.take().map(|(held, _)| held).unwrap_or_default();
                        self.queue(found.into_iter().chain(held).collect());
                    } else if self.answers.len() == 1 && !found.is_empty() {
                        self.delay = Some((found, self.resolver.shared.clock.now() + RESOLUTION_DELAY));
                    } else {
                        self.queue(found);
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    self.asking = None;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    self.asking = None;
                    if let Some((held, _)) = self.delay.take() {
                        self.queue(held);
                    } else if !self.given {
                        return Poll::Ready(Some(Err(absent(&self.answers))));
                    }
                }
                Poll::Pending => {
                    // Nothing came: the addresses that are held back go when their time is up,
                    // and the driver wakes whoever waits for them then.
                    let Some((_, at)) = self.delay else { return Poll::Pending };
                    if self.resolver.shared.clock.now() < at {
                        asking.alarm(at);
                        return Poll::Pending;
                    }
                    let (held, _) = self.delay.take().expect("addresses that are held back");
                    self.queue(held);
                }
            }
        }
    }
}
