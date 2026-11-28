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

/// Lets a number of holders through at a time; whoever comes beyond that waits for one of them
/// to be done.
#[cfg(any(feature = "doh", feature = "doq"))]
pub(crate) struct Limit {
    state: Mutex<(usize, Vec<Waker>)>,
}

/// One of the places a [`Limit`] has. Dropping it gives the place to whoever waits.
#[cfg(any(feature = "doh", feature = "doq"))]
pub(crate) struct Place(Arc<Limit>);

#[cfg(any(feature = "doh", feature = "doq"))]
impl Limit {
    /// A limit of `places` holders at a time.
    pub fn new(places: usize) -> Arc<Limit> {
        Arc::new(Limit { state: Mutex::new((places, Vec::new())) })
    }

    /// Waits for a place.
    pub async fn take(self: &Arc<Self>) -> Place {
        std::future::poll_fn(|cx| {
            let mut state = lock(&self.state);
            if state.0 == 0 {
                state.1.push(cx.waker().clone());
                return Poll::Pending;
            }
            state.0 -= 1;
            Poll::Ready(Place(self.clone()))
        })
        .await
    }
}

#[cfg(any(feature = "doh", feature = "doq"))]
impl Drop for Place {
    fn drop(&mut self) {
        let waiting = {
            let mut state = lock(&self.0.state);
            state.0 += 1;
            std::mem::take(&mut state.1)
        };
        // Everyone who waits looks again: one of them gets the place, the others wait on.
        waiting.into_iter().for_each(Waker::wake);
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
