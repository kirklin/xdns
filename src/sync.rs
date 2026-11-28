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
