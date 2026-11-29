//! What makes the resolver go: one future that sends what the engine wants sent, brings back
//! what the servers answer, and tells the engine the time.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};

use futures_util::future::{AbortHandle, Abortable};
use futures_util::stream::{FuturesUnordered, StreamExt};

use crate::answer::Answer;
use crate::config::Config;
use crate::engine::{Engine, Event, ExchangeId, Outcome, QueryId};
use crate::error::{Error, Result};
use crate::io::Runtime;
use crate::random::Numbers;
use crate::sync::{BoxFuture, lock};
use crate::time::{Clock, Instant};
use crate::transport::{Reply, Security, Spawner, Transports};

/// How many events wait for one watcher; beyond that the oldest go.
const EVENTS_KEPT: usize = 1024;

/// What the resolver and its driver share.
pub(crate) struct Shared {
    pub state: Mutex<State>,
    pub clock: Clock,
    pub runtime: Arc<dyn Runtime>,
}

impl Shared {
    /// The state, for as long as what is returned is held. The tasks that are to be woken
    /// meanwhile are woken once it is let go of: a task that runs where it is woken finds the
    /// state free.
    pub fn lock(&self) -> Locked<'_> {
        Locked(Some(lock(&self.state)))
    }
}

/// The state of a resolver, locked: see [`Shared::lock`].
pub(crate) struct Locked<'a>(Option<MutexGuard<'a, State>>);

impl Deref for Locked<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        self.0.as_ref().expect("a state that is held")
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.0.as_mut().expect("a state that is held")
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        let mut state = self.0.take().expect("a state that is held");
        let wakers = std::mem::take(&mut state.wakers);
        drop(state);
        wakers.into_iter().for_each(Waker::wake);
    }
}

pub(crate) struct State {
    pub engine: Engine,
    /// What has come of each question that someone waits on.
    pub slots: HashMap<QueryId, Slot>,
    /// The driver, when it waits.
    pub driver: Option<Waker>,
    /// How many resolvers and questions that are being asked there are; with none left the
    /// driver ends.
    pub handles: usize,
    /// The driver has ended, and nothing is answered any more.
    pub gone: bool,
    /// The connections to the servers are to be let go of.
    pub reset: bool,
    /// Those who watch what happens inside.
    pub watchers: Vec<Weak<Mutex<Watched>>>,
    /// The random numbers of the resolver itself, for the order it gives records in.
    pub numbers: Numbers,
    /// The tasks to wake once the state is let go of.
    pub wakers: Vec<Waker>,
}

/// What has come of a question so far.
#[derive(Default)]
pub(crate) struct Slot {
    pub answers: VecDeque<Answer>,
    pub end: Option<Result<()>>,
    pub waker: Option<Waker>,
    /// When the one who waits wants to be woken whatever comes of the question by then.
    pub alarm: Option<Instant>,
}

/// The events one watcher has not read yet.
#[derive(Default)]
pub(crate) struct Watched {
    pub events: VecDeque<Event>,
    pub waker: Option<Waker>,
    /// No more events come: the driver has ended.
    pub ended: bool,
}

impl State {
    /// Hands what the engine has to give to those who wait for it.
    pub fn pump(&mut self) {
        while let Some(outcome) = self.engine.poll_outcome() {
            let (id, slot) = match &outcome {
                Outcome::Answer(id, _) | Outcome::End(id, _) => (*id, self.slots.get_mut(id)),
            };
            // A question nobody waits on any more was let go of.
            let Some(slot) = slot else {
                self.engine.cancel(id);
                continue;
            };
            match outcome {
                Outcome::Answer(_, answer) => slot.answers.push_back(answer),
                Outcome::End(_, result) => slot.end = Some(result),
            }
            self.wakers.extend(slot.waker.take());
        }
        while let Some(event) = self.engine.poll_event() {
            let wakers = &mut self.wakers;
            self.watchers.retain(|watcher| {
                let Some(watcher) = watcher.upgrade() else { return false };
                let mut watched = lock(&watcher);
                if watched.events.len() == EVENTS_KEPT {
                    watched.events.pop_front();
                }
                watched.events.push_back(event.clone());
                wakers.extend(watched.waker.take());
                true
            });
        }
    }

    /// Has the driver look at the engine again.
    pub fn wake_driver(&mut self) {
        self.wakers.extend(self.driver.take());
    }

    /// Wakes those whose alarms are due by `now`.
    fn ring(&mut self, now: Instant) {
        for slot in self.slots.values_mut() {
            if slot.alarm.is_some_and(|at| at <= now) {
                slot.alarm = None;
                self.wakers.extend(slot.waker.take());
            }
        }
    }

    /// The earliest alarm that is set.
    fn next_alarm(&self) -> Option<Instant> {
        self.slots.values().filter_map(|slot| slot.alarm).min()
    }

    /// Ends everything that waits: the driver is gone.
    fn close(&mut self) {
        self.gone = true;
        for slot in self.slots.values_mut() {
            slot.end.get_or_insert(Err(Error::Closed));
            self.wakers.extend(slot.waker.take());
        }
        for watcher in self.watchers.drain(..).filter_map(|watcher| watcher.upgrade()) {
            let mut watched = lock(&watcher);
            watched.ended = true;
            self.wakers.extend(watched.waker.take());
        }
    }
}

/// What a task of the driver ends with.
enum Done {
    /// A message got its answer, or failed.
    Exchange(ExchangeId, Result<Reply>),
    /// A message the engine stopped waiting for.
    Dropped,
    /// A task that carried a connection has ended.
    Carried,
}

/// What the driver follows besides the engine: the settings of the host, where the resolver
/// goes by them.
pub(crate) trait Follow: Send {
    /// The configuration to work with from now on, when what is followed has changed.
    /// `runtime` gives the timers for what has to be looked at again from time to time.
    fn poll_change(&mut self, cx: &mut Context<'_>, runtime: &dyn Runtime) -> Poll<Config>;
}

/// The future that makes a resolver go. Nothing is asked of any server unless it is run: on
/// a runtime, where it is spawned as a task, or on a thread of its own.
///
/// It ends when the last [`Resolver`](crate::Resolver) that belongs to it is gone, and with
/// it every question that was asked through one. When it is dropped before that, every
/// question that waits ends with [`Error::Closed`].
#[must_use = "a resolver asks nothing unless its driver is run"]
pub struct Driver {
    shared: Arc<Shared>,
    transports: Arc<Transports>,
    spawner: Spawner,
    tasks: FuturesUnordered<BoxFuture<Done>>,
    /// The messages that are on their way, each with what stops the wait for its answer.
    flying: HashMap<ExchangeId, AbortHandle>,
    /// The timer that runs until the engine wants to be told the time, and that time.
    sleep: Option<(Instant, BoxFuture<()>)>,
    follow: Option<Box<dyn Follow>>,
}

impl std::fmt::Debug for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Driver").field("flying", &self.flying.len()).finish_non_exhaustive()
    }
}

impl Driver {
    pub(crate) fn new(shared: Arc<Shared>, follow: Option<Box<dyn Follow>>, security: Security) -> Driver {
        let spawner = Spawner::default();
        let transports = Transports::new(shared.runtime.clone(), spawner.clone(), security);
        Driver { shared, transports, spawner, tasks: FuturesUnordered::new(), flying: HashMap::new(), sleep: None, follow }
    }
}

impl Future for Driver {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        loop {
            let mut progressed = false;
            // What is followed besides the engine may give another configuration.
            let change = match this.follow.as_mut().map(|follow| follow.poll_change(cx, &*this.shared.runtime)) {
                Some(Poll::Ready(config)) => Some(config),
                _ => None,
            };
            let (now, wake, reset, exchanges, cancels) = {
                let mut state = this.shared.lock();
                if state.handles == 0 {
                    state.close();
                    return Poll::Ready(());
                }
                state.driver = Some(cx.waker().clone());
                let now = this.shared.clock.now();
                let mut reset = std::mem::take(&mut state.reset);
                if let Some(config) = change {
                    state.engine.reconfigure(config, now);
                    reset = true;
                }
                state.engine.advance(now);
                let exchanges: Vec<_> = std::iter::from_fn(|| state.engine.poll_exchange()).collect();
                let cancels: Vec<_> = std::iter::from_fn(|| state.engine.poll_cancel()).collect();
                state.pump();
                state.ring(now);
                // The timer runs until the engine wants to be told the time, or someone who
                // waits wants to be woken.
                let wake = [state.engine.next_wake(), state.next_alarm()].into_iter().flatten().min();
                (now, wake, reset, exchanges, cancels)
            };
            if reset {
                this.transports.reset();
                progressed = true;
            }
            for id in cancels {
                if let Some(abort) = this.flying.remove(&id) {
                    abort.abort();
                }
            }
            for exchange in exchanges {
                let (abort, registration) = AbortHandle::new_pair();
                let reply = Abortable::new(this.transports.exchange(exchange.target, exchange.message), registration);
                this.flying.insert(exchange.id, abort);
                this.tasks.push(Box::pin(async move { reply.await.map_or(Done::Dropped, |reply| Done::Exchange(exchange.id, reply)) }));
                progressed = true;
            }
            for task in this.spawner.take(cx.waker()) {
                this.tasks.push(Box::pin(async move {
                    task.await;
                    Done::Carried
                }));
                progressed = true;
            }
            while let Poll::Ready(Some(done)) = this.tasks.poll_next_unpin(cx) {
                let Done::Exchange(id, reply) = done else { continue };
                this.flying.remove(&id);
                let mut state = this.shared.lock();
                let now = this.shared.clock.now();
                match reply {
                    Ok(Reply::Message(message)) => state.engine.answered(id, &message, now),
                    Ok(Reply::Host(addresses)) => state.engine.host_answered(id, &addresses, now),
                    Err(error) => state.engine.failed(id, error, now),
                }
                progressed = true;
            }
            match wake {
                None => this.sleep = None,
                Some(at) if this.sleep.as_ref().is_none_or(|(of, _)| *of != at) => this.sleep = Some((at, this.shared.runtime.sleep(at.since(now)))),
                Some(_) => {}
            }
            if let Some((_, sleep)) = &mut this.sleep
                && sleep.as_mut().poll(cx).is_ready()
            {
                this.sleep = None;
                progressed = true;
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.shared.lock().close();
    }
}
