//! What the parts that wait hand to one another, on any runtime and on none.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

/// A future that is boxed to be kept and sent between threads.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Locks a mutex whether a thread that held it panicked or not: what the library keeps under
/// its locks is changed in whole steps.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Slot<T> {
    value: Option<T>,
    /// The sender is gone without having sent.
    dropped: bool,
    waker: Option<Waker>,
}

/// The end of a one-time channel that sends.
pub(crate) struct Sender<T>(Arc<Mutex<Slot<T>>>);

/// The end of a one-time channel that waits: it gives what was sent, or nothing when the
/// sender went away without sending.
pub(crate) struct Receiver<T>(Arc<Mutex<Slot<T>>>);

/// A channel that carries one value once.
pub(crate) fn oneshot<T>() -> (Sender<T>, Receiver<T>) {
    let slot = Arc::new(Mutex::new(Slot { value: None, dropped: false, waker: None }));
    (Sender(slot.clone()), Receiver(slot))
}

impl<T> Sender<T> {
    pub fn send(self, value: T) {
        let waker = {
            let mut slot = lock(&self.0);
            slot.value = Some(value);
            slot.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let waker = {
            let mut slot = lock(&self.0);
            slot.dropped = true;
            slot.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> Receiver<T> {
    /// Whether `sender` is the other end of this channel.
    pub fn pairs(&self, sender: &Sender<T>) -> bool {
        Arc::ptr_eq(&self.0, &sender.0)
    }
}

impl<T> Future for Receiver<T> {
    type Output = Option<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let mut slot = lock(&self.0);
        match slot.value.take() {
            Some(value) => Poll::Ready(Some(value)),
            None if slot.dropped => Poll::Ready(None),
            None => {
                slot.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// Lets a number of holders through at a time; whoever comes beyond that waits in line for one
/// of them to be done.
#[cfg(any(feature = "doh", feature = "doq"))]
pub(crate) struct Limit {
    state: Mutex<Line>,
}

/// The places of a [`Limit`] that are free, and who waits for one, in the order they came.
#[cfg(any(feature = "doh", feature = "doq"))]
struct Line {
    free: usize,
    /// What the next one who comes waits under.
    next: u64,
    waiting: std::collections::VecDeque<(u64, Waker)>,
    /// Those who waited and were given a place they have not taken yet.
    given: Vec<u64>,
}

/// One of the places a [`Limit`] has. Dropping it gives the place to whoever waits first.
#[cfg(any(feature = "doh", feature = "doq"))]
pub(crate) struct Place(Arc<Limit>);

/// The wait for a place of a [`Limit`]. Letting go of it leaves the line, and gives on a
/// place that was given to it meanwhile.
#[cfg(any(feature = "doh", feature = "doq"))]
pub(crate) struct Taking {
    limit: Arc<Limit>,
    /// Where it waits in the line, once it does.
    waits: Option<u64>,
}

#[cfg(any(feature = "doh", feature = "doq"))]
impl Limit {
    /// A limit of `places` holders at a time.
    pub fn new(places: usize) -> Arc<Limit> {
        Arc::new(Limit { state: Mutex::new(Line { free: places, next: 0, waiting: std::collections::VecDeque::new(), given: Vec::new() }) })
    }

    /// Waits for a place.
    pub fn take(self: &Arc<Self>) -> Taking {
        Taking { limit: self.clone(), waits: None }
    }

    /// Gives a place that was let go of to whoever waits first, or frees it.
    fn release(&self) {
        let waker = {
            let mut line = lock(&self.state);
            match line.waiting.pop_front() {
                Some((waits, waker)) => {
                    line.given.push(waits);
                    Some(waker)
                }
                None => {
                    line.free += 1;
                    None
                }
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(any(feature = "doh", feature = "doq"))]
impl Future for Taking {
    type Output = Place;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Place> {
        let mut line = lock(&self.limit.state);
        match self.waits {
            None if line.free > 0 && line.waiting.is_empty() => {
                line.free -= 1;
                drop(line);
                return Poll::Ready(Place(self.limit.clone()));
            }
            None => {
                let waits = line.next;
                line.next += 1;
                line.waiting.push_back((waits, cx.waker().clone()));
                drop(line);
                self.waits = Some(waits);
            }
            Some(waits) => {
                if let Some(at) = line.given.iter().position(|given| *given == waits) {
                    line.given.swap_remove(at);
                    drop(line);
                    self.waits = None;
                    return Poll::Ready(Place(self.limit.clone()));
                }
                if let Some((_, waker)) = line.waiting.iter_mut().find(|(other, _)| *other == waits) {
                    waker.clone_from(cx.waker());
                }
            }
        }
        Poll::Pending
    }
}

#[cfg(any(feature = "doh", feature = "doq"))]
impl Drop for Taking {
    fn drop(&mut self) {
        let Some(waits) = self.waits else { return };
        let given = {
            let mut line = lock(&self.limit.state);
            line.waiting.retain(|(other, _)| *other != waits);
            match line.given.iter().position(|given| *given == waits) {
                Some(at) => {
                    line.given.swap_remove(at);
                    true
                }
                None => false,
            }
        };
        if given {
            self.limit.release();
        }
    }
}

#[cfg(any(feature = "doh", feature = "doq"))]
impl Drop for Place {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Wakes a thread that sleeps until a future can go on.
struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs a future on the thread that calls, which sleeps while the future waits. Whatever the
/// future waits for has to happen on another thread.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        thread::park();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_value_sent_from_another_thread_wakes_the_one_that_waits() {
        let (sender, receiver) = oneshot();
        let thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            sender.send(7);
        });
        assert_eq!(block_on(receiver), Some(7));
        thread.join().unwrap();
        let (sender, receiver) = oneshot();
        sender.send("early");
        assert_eq!(block_on(receiver), Some("early"));
    }

    #[test]
    fn a_sender_that_goes_away_leaves_nothing() {
        let (sender, receiver) = oneshot::<u8>();
        let thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            drop(sender);
        });
        assert_eq!(block_on(receiver), None);
        thread.join().unwrap();
    }

    #[cfg(any(feature = "doh", feature = "doq"))]
    #[test]
    fn a_limit_lets_so_many_through_at_a_time() {
        let limit = Limit::new(2);
        let (first, second) = (block_on(limit.take()), block_on(limit.take()));
        let (waiting, done) = (limit.clone(), Arc::new(Mutex::new(false)));
        let seen = done.clone();
        let thread = thread::spawn(move || {
            let _third = block_on(waiting.take());
            *lock(&seen) = true;
        });
        thread::sleep(Duration::from_millis(50));
        assert!(!*lock(&done));
        drop(first);
        thread.join().unwrap();
        assert!(*lock(&done));
        // The place of the third is free again, and the second is still held.
        let _fourth = block_on(limit.take());
        drop(second);
    }

    #[cfg(any(feature = "doh", feature = "doq"))]
    #[test]
    fn those_who_wait_for_a_place_get_one_in_the_order_they_came() {
        let limit = Limit::new(1);
        let held = block_on(limit.take());
        let noop = Waker::noop();
        let mut cx = Context::from_waker(noop);
        let mut first = Box::pin(limit.take());
        let mut second = Box::pin(limit.take());
        let mut third = Box::pin(limit.take());
        for _ in 0..3 {
            assert!(first.as_mut().poll(&mut cx).is_pending() && second.as_mut().poll(&mut cx).is_pending() && third.as_mut().poll(&mut cx).is_pending());
        }
        // However often they look, each waits once in the line.
        assert_eq!(lock(&limit.state).waiting.len(), 3);
        drop(held);
        assert!(third.as_mut().poll(&mut cx).is_pending() && second.as_mut().poll(&mut cx).is_pending());
        let Poll::Ready(place) = first.as_mut().poll(&mut cx) else { panic!("the first who waited without a place") };
        // One who gives up the wait after the place was given to it gives the place on.
        drop(place);
        drop(second);
        assert!(matches!(third.as_mut().poll(&mut cx), Poll::Ready(_)));
        let line = lock(&limit.state);
        assert_eq!((line.free, line.waiting.len(), line.given.len()), (1, 0, 0));
    }

    #[test]
    fn a_lock_outlives_a_thread_that_panicked_under_it() {
        let shared = Arc::new(Mutex::new(1));
        let other = shared.clone();
        let _ = thread::spawn(move || {
            let _guard = other.lock().unwrap();
            panic!("under the lock");
        })
        .join();
        assert_eq!(*lock(&shared), 1);
    }
}
