//! The time the resolver works with: handed in by whoever drives it, never read from a clock
//! inside.

use std::ops::{Add, AddAssign, Sub};
use std::sync::Arc;
use std::time::Duration;

/// A point in time: the nanoseconds that have passed since the resolver was built. Whoever
/// drives the resolver decides what time it is, so a test moves time as it likes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(u64);

impl Instant {
    /// The moment the resolver was built.
    pub const ZERO: Instant = Instant(0);
    /// Later than any moment a resolver lives to see.
    pub const FAR: Instant = Instant(u64::MAX);

    /// The moment `nanos` nanoseconds after the resolver was built.
    pub const fn from_nanos(nanos: u64) -> Instant {
        Instant(nanos)
    }

    /// The moment `millis` milliseconds after the resolver was built.
    pub const fn from_millis(millis: u64) -> Instant {
        Instant(millis.saturating_mul(1_000_000))
    }

    /// The moment `secs` seconds after the resolver was built.
    pub const fn from_secs(secs: u64) -> Instant {
        Instant(secs.saturating_mul(1_000_000_000))
    }

    /// Nanoseconds since the resolver was built.
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// How long after `earlier` this is; zero when it is not after it.
    pub const fn since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

/// A duration as nanoseconds, the longest one for anything longer than `u64` holds.
fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, duration: Duration) -> Instant {
        Instant(self.0.saturating_add(nanos(duration)))
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, duration: Duration) {
        *self = *self + duration;
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;

    fn sub(self, earlier: Instant) -> Duration {
        self.since(earlier)
    }
}

/// Where the parts of the library that do wait read the time.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> Instant + Send + Sync>);

impl Clock {
    /// A clock that reads the time with `read`. The time it reads never goes back.
    pub fn new(read: impl Fn() -> Instant + Send + Sync + 'static) -> Clock {
        Clock(Arc::new(read))
    }

    /// The clock of the machine: it starts at zero now and counts on steadily.
    pub fn real() -> Clock {
        let start = std::time::Instant::now();
        Clock::new(move || Instant::from_nanos(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)))
    }

    /// What time it is.
    pub fn now(&self) -> Instant {
        (self.0)()
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clock")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_adds_up_and_never_wraps() {
        let start = Instant::from_millis(5);
        assert_eq!(start.as_nanos(), 5_000_000);
        assert_eq!(start + Duration::from_micros(3), Instant::from_nanos(5_003_000));
        assert_eq!(Instant::from_secs(2) - start, Duration::from_millis(1_995));
        assert_eq!(start - Instant::from_secs(2), Duration::ZERO);
        assert_eq!(Instant::FAR + Duration::from_secs(1), Instant::FAR);
        assert_eq!(Instant::ZERO + Duration::MAX, Instant::FAR);
        let mut later = start;
        later += Duration::from_millis(1);
        assert!(start < later);
    }

    #[test]
    fn a_clock_reads_what_it_is_given_to_read() {
        let clock = Clock::new(|| Instant::from_secs(7));
        assert_eq!(clock.now(), Instant::from_secs(7));
        let real = Clock::real();
        let (first, second) = (real.now(), real.now());
        assert!(first <= second && second < Instant::from_secs(60));
    }
}
