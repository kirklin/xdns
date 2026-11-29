//! The answers the resolver keeps (RFC 1035, section 7.4; RFC 2308; RFC 8767).

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use crate::answer::{Answer, Source};
use crate::config::CacheOptions;
use crate::random::Key as HashKey;
use crate::time::Instant;
use crate::wire::{Class, Data, Name, Record, Type};

/// What an answer is kept under: the question, whether signatures were asked for with it,
/// whether the servers were asked to answer whether the signatures hold or not, and whether
/// the name was asked of the servers of the network of the host alone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub name: Name,
    pub kind: Type,
    pub class: Class,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
    pub confined: bool,
}

/// An answer the cache has.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Hit {
    /// The answer, with the seconds its records have left.
    pub answer: Answer,
    /// Whether the answer has run out and is kept for when no server answers.
    pub stale: bool,
    /// The answer has a tenth of its time left or less, and is worth renewing now.
    pub low: bool,
    /// The servers failed to renew the answer a moment ago and are not asked again yet.
    pub held: bool,
}

struct Slot {
    key: Key,
    answer: Answer,
    stored: Instant,
    lifetime: Duration,
    recheck: Instant,
    used: u64,
    size: usize,
}

/// Answers by their questions, within a number of bytes: beyond it, the answers that were
/// asked for longest ago go first.
pub(crate) struct Cache {
    options: CacheOptions,
    index: HashMap<Key, usize, HashKey>,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    /// The slots in the order they were last asked for.
    order: BTreeMap<u64, usize>,
    uses: u64,
    bytes: usize,
}

/// For how long an answer may be kept, going by its records; nothing for an answer that may
/// not be kept at all.
///
/// An answer with data lives as long as the shortest-lived of its answer records, and so do
/// aliases that came without the records of the name they lead to. An answer without data
/// lives as long as the start of the zone in its authority section says: the smaller of that
/// record's own seconds and its minimum field (RFC 2308, section 5). Without such a record
/// nothing says how long the absence holds, and it is not kept.
pub(crate) fn lifetime(answer: &Answer, options: &CacheOptions) -> Option<Duration> {
    let start = answer.authorities.iter().find_map(|record| match &record.data {
        Data::Soa(soa) => Some(record.ttl.min(soa.minimum)),
        _ => None,
    });
    let aliased = answer.exists() && answer.name() != &answer.question.name;
    let (seconds, most) = match start {
        _ if answer.has_data() => (answer.answers.iter().map(|record| record.ttl).min()?, options.max_ttl),
        // The aliases that led to the name without data hold no longer than they say.
        Some(start) => (answer.answers.iter().map(|record| record.ttl).fold(start, u32::min), options.max_negative_ttl),
        None if aliased => (answer.answers.iter().map(|record| record.ttl).min()?, options.max_ttl),
        None => return None,
    };
    let lifetime = Duration::from_secs(u64::from(seconds)).max(options.min_ttl).min(most);
    (!lifetime.is_zero()).then_some(lifetime)
}

/// Roughly how many bytes an answer takes in the cache.
fn size(key: &Key, answer: &Answer) -> usize {
    let data = |record: &Record| match &record.data {
        Data::A(_) => 4,
        Data::Aaaa(_) => 16,
        Data::Ns(name) | Data::Cname(name) | Data::Ptr(name) => name.wire_len(),
        Data::Soa(soa) => soa.primary.wire_len() + soa.mailbox.wire_len() + 20,
        Data::Mx(mx) => mx.exchange.wire_len() + 2,
        Data::Txt(txt) => txt.0.iter().map(|string| string.len() + 24).sum(),
        Data::Srv(srv) => srv.target.wire_len() + 6,
        Data::Svcb(svcb) | Data::Https(svcb) => svcb.target.wire_len() + 2 + 48 * svcb.params.len(),
        Data::Unknown { data, .. } => data.len(),
        _ => 64,
    };
    let records = |records: &[Record]| records.iter().map(|record| 48 + record.name.wire_len() + data(record)).sum::<usize>();
    160 + 2 * key.name.wire_len() + records(&answer.answers) + records(&answer.authorities) + records(&answer.additionals) + answer.errors.iter().map(|(_, text)| 32 + text.len()).sum::<usize>()
}

impl Cache {
    pub fn new(options: CacheOptions, hash: HashKey) -> Cache {
        Cache { options, index: HashMap::with_hasher(hash), slots: Vec::new(), free: Vec::new(), order: BTreeMap::new(), uses: 0, bytes: 0 }
    }

    /// How many answers are kept.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Roughly how many bytes the answers take.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Keeps an answer for as long as its records say, in the place of the answer that was
    /// kept for the question before. Returns whether it is kept: an answer that may not be
    /// kept, or is too large to, still takes the place of the one before.
    pub fn insert(&mut self, key: Key, answer: &Answer, now: Instant) -> bool {
        self.remove(&key);
        let Some(lifetime) = lifetime(answer, &self.options) else { return false };
        let size = size(&key, answer);
        if size > self.options.size {
            return false;
        }
        self.uses += 1;
        let slot = Slot { key: key.clone(), answer: answer.clone(), stored: now, lifetime, recheck: Instant::ZERO, used: self.uses, size };
        let at = match self.free.pop() {
            Some(at) => {
                self.slots[at] = Some(slot);
                at
            }
            None => {
                self.slots.push(Some(slot));
                self.slots.len() - 1
            }
        };
        self.index.insert(key, at);
        self.order.insert(self.uses, at);
        self.bytes += size;
        while self.bytes > self.options.size {
            let (_, oldest) = self.order.pop_first().expect("an answer where bytes are counted");
            self.drop_slot(oldest);
        }
        true
    }

    /// The answer to a question, if the cache has one that may still be given: one that has
    /// not run out, or one that ran out no longer ago than answers are kept past their time.
    pub fn get(&mut self, key: &Key, now: Instant) -> Option<Hit> {
        let at = *self.index.get(key)?;
        let slot = self.slots[at].as_mut().expect("a slot that the index names");
        let age = now.since(slot.stored);
        if age >= slot.lifetime.saturating_add(self.options.stale) {
            self.remove(key);
            return None;
        }
        self.uses += 1;
        self.order.remove(&slot.used);
        slot.used = self.uses;
        self.order.insert(self.uses, at);
        let stale = age >= slot.lifetime;
        let answer = if stale {
            let seconds = u32::try_from(self.options.stale_ttl.as_secs()).unwrap_or(u32::MAX);
            slot.answer.kept(Source::Stale, |_| seconds)
        } else {
            // A record is given with no less than a second: one that is given at all still
            // holds.
            let passed = u32::try_from(age.as_secs()).unwrap_or(u32::MAX);
            slot.answer.kept(Source::Cache, |ttl| ttl.saturating_sub(passed).max(1))
        };
        let low = !stale && self.options.prefetch && (slot.lifetime - age).saturating_mul(10) <= slot.lifetime;
        Some(Hit { answer, stale, low, held: stale && now < slot.recheck })
    }

    /// Notes that the servers failed to renew an answer: they are not asked for it again for
    /// a while.
    pub fn failed(&mut self, key: &Key, now: Instant) {
        if let Some(slot) = self.index.get(key).and_then(|at| self.slots[*at].as_mut()) {
            slot.recheck = now + self.options.recheck;
        }
    }

    /// Lets go of the answer to a question.
    pub fn remove(&mut self, key: &Key) {
        if let Some(at) = self.index.get(key).copied() {
            let used = self.slots[at].as_ref().expect("a slot that the index names").used;
            self.order.remove(&used);
            self.drop_slot(at);
        }
    }

    /// Empties a slot that the order no longer names.
    fn drop_slot(&mut self, at: usize) {
        let slot = self.slots[at].take().expect("a slot that holds an answer");
        self.index.remove(&slot.key);
        self.bytes -= slot.size;
        self.free.push(at);
    }

    /// Lets go of every answer.
    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.free.clear();
        self.order.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::Keys;
    use crate::wire::{Question, Rcode, Soa, ede};

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn key(text: &str) -> Key {
        Key { name: name(text), kind: Type::A, class: Class::IN, dnssec_ok: false, checking_disabled: false, confined: false }
    }

    fn positive(text: &str, ttl: u32) -> Answer {
        let mut answer = Answer::empty(Question::new(name(text), Type::A), Rcode::NOERROR, Source::Server("192.0.2.53:53".parse().unwrap()));
        answer.answers = vec![Record::new(name(text), ttl, Data::A("192.0.2.1".parse().unwrap())), Record::new(name(text), ttl + 100, Data::A("192.0.2.2".parse().unwrap()))];
        answer
    }

    fn negative(text: &str, rcode: Rcode, ttl: u32, minimum: u32) -> Answer {
        let mut answer = Answer::empty(Question::new(name(text), Type::A), rcode, Source::Server("192.0.2.53:53".parse().unwrap()));
        let soa = Soa { primary: name("ns.example"), mailbox: name("admin.example"), serial: 1, refresh: 2, retry: 3, expire: 4, minimum };
        answer.authorities = vec![Record::new(name("example"), ttl, Data::Soa(soa))];
        answer
    }

    fn cache(options: CacheOptions) -> Cache {
        Cache::new(options, Keys::new([1; 32]).tables)
    }

    fn secs(secs: u64) -> Instant {
        Instant::from_secs(secs)
    }

    #[test]
    fn an_answer_is_given_with_the_seconds_it_has_left() {
        let mut cache = cache(CacheOptions::default());
        assert!(cache.insert(key("a.example"), &positive("a.example", 300), secs(10)));
        let hit = cache.get(&key("a.example"), secs(110)).unwrap();
        assert_eq!((hit.stale, hit.low, hit.held, hit.answer.source), (false, false, false, Source::Cache));
        assert_eq!(hit.answer.answers.iter().map(|record| record.ttl).collect::<Vec<_>>(), [200, 300]);
        assert_eq!(cache.get(&key("A.Example"), secs(110)).unwrap().answer.answers.len(), 2);
        assert_eq!(cache.get(&key("b.example"), secs(110)), None);
        assert_eq!(cache.get(&Key { kind: Type::AAAA, ..key("a.example") }, secs(110)), None);
        assert_eq!(cache.get(&Key { dnssec_ok: true, ..key("a.example") }, secs(110)), None);
        assert_eq!(cache.get(&Key { checking_disabled: true, ..key("a.example") }, secs(110)), None);
        // In its last second a record still has one.
        assert_eq!(cache.get(&key("a.example"), Instant::from_millis(309_999)).unwrap().answer.answers[0].ttl, 1);
    }

    #[test]
    fn an_answer_that_ran_out_is_kept_for_when_no_server_answers() {
        let mut cache = cache(CacheOptions::default());
        cache.insert(key("a.example"), &positive("a.example", 300), secs(0));
        let stale = cache.get(&key("a.example"), secs(300)).unwrap();
        assert_eq!((stale.stale, stale.low, stale.held, stale.answer.source), (true, false, false, Source::Stale));
        assert_eq!(stale.answer.answers.iter().map(|record| record.ttl).collect::<Vec<_>>(), [30, 30]);
        assert_eq!(stale.answer.errors, [(ede::STALE_ANSWER, String::new())]);
        // The servers failed to renew it: for 30 seconds they are not asked again.
        cache.failed(&key("a.example"), secs(400));
        assert!(cache.get(&key("a.example"), secs(429)).unwrap().held);
        assert!(!cache.get(&key("a.example"), secs(430)).unwrap().held);
        // A day past its time it is gone.
        assert!(cache.get(&key("a.example"), secs(300 + 86_399)).is_some());
        assert_eq!(cache.get(&key("a.example"), secs(300 + 86_400)), None);
        assert_eq!((cache.len(), cache.bytes()), (0, 0));
        cache.failed(&key("a.example"), secs(0));
    }

    #[test]
    fn without_keeping_past_their_time_answers_go_when_they_run_out() {
        let mut cache = cache(CacheOptions { stale: Duration::ZERO, ..CacheOptions::default() });
        cache.insert(key("a.example"), &positive("a.example", 300), secs(0));
        assert!(cache.get(&key("a.example"), Instant::from_millis(299_999)).is_some());
        assert_eq!(cache.get(&key("a.example"), secs(300)), None);
    }

    #[test]
    fn an_answer_with_a_tenth_of_its_time_left_is_worth_renewing() {
        let mut cache = cache(CacheOptions::default());
        cache.insert(key("a.example"), &positive("a.example", 300), secs(0));
        assert!(!cache.get(&key("a.example"), secs(269)).unwrap().low);
        assert!(cache.get(&key("a.example"), secs(270)).unwrap().low);
        let mut never = super::Cache::new(CacheOptions { prefetch: false, ..CacheOptions::default() }, Keys::new([1; 32]).tables);
        never.insert(key("a.example"), &positive("a.example", 300), secs(0));
        assert!(!never.get(&key("a.example"), secs(299)).unwrap().low);
    }

    #[test]
    fn an_answer_lives_as_long_as_its_records_say() {
        let options = CacheOptions::default();
        assert_eq!(lifetime(&positive("a", 300), &options), Some(Duration::from_secs(300)));
        assert_eq!(lifetime(&positive("a", 0), &options), None);
        assert_eq!(lifetime(&positive("a", 1_000_000), &options), Some(Duration::from_secs(86_400)));
        let floor = CacheOptions { min_ttl: Duration::from_secs(60), ..CacheOptions::default() };
        assert_eq!((lifetime(&positive("a", 0), &floor), lifetime(&positive("a", 5), &floor)), (Some(Duration::from_secs(60)), Some(Duration::from_secs(60))));
        // The absence of a name holds for the smaller of the two numbers of the zone's start.
        assert_eq!(lifetime(&negative("a", Rcode::NXDOMAIN, 900, 300), &options), Some(Duration::from_secs(300)));
        assert_eq!(lifetime(&negative("a", Rcode::NOERROR, 120, 300), &options), Some(Duration::from_secs(120)));
        assert_eq!(lifetime(&negative("a", Rcode::NXDOMAIN, 90_000, 90_000), &options), Some(Duration::from_secs(3_600)));
        assert_eq!(lifetime(&Answer::empty(Question::new(name("a"), Type::A), Rcode::NXDOMAIN, Source::Cache), &options), None);
        // An alias that leads to a name without data holds no longer than the alias.
        let mut aliased = negative("a", Rcode::NOERROR, 900, 900);
        aliased.answers = vec![Record::new(name("a"), 60, Data::Cname(name("b")))];
        assert_eq!(lifetime(&aliased, &options), Some(Duration::from_secs(60)));
        // An alias that came alone holds as long as it says, whatever comes of its target.
        aliased.authorities.clear();
        assert_eq!(lifetime(&aliased, &options), Some(Duration::from_secs(60)));
        aliased.answers[0].ttl = 90_000;
        assert_eq!(lifetime(&aliased, &options), Some(Duration::from_secs(86_400)));
        // A record of another name says nothing about the name that was asked for.
        aliased.answers = vec![Record::new(name("other"), 60, Data::Cname(name("b")))];
        assert_eq!(lifetime(&aliased, &options), None);
    }

    #[test]
    fn beyond_its_bytes_the_cache_lets_go_of_what_was_asked_for_longest_ago() {
        let one = size(&key("0.example"), &positive("0.example", 300));
        let mut cache = cache(CacheOptions { size: one * 3, ..CacheOptions::default() });
        for index in 0..3 {
            assert!(cache.insert(key(&format!("{index}.example")), &positive(&format!("{index}.example"), 300), secs(index)));
        }
        assert_eq!((cache.len(), cache.bytes()), (3, one * 3));
        // The first is asked for again, so the second is the one that goes.
        assert!(cache.get(&key("0.example"), secs(5)).is_some());
        assert!(cache.insert(key("3.example"), &positive("3.example", 300), secs(6)));
        assert_eq!(cache.len(), 3);
        assert!(cache.get(&key("1.example"), secs(7)).is_none());
        assert!(cache.get(&key("0.example"), secs(7)).is_some() && cache.get(&key("2.example"), secs(7)).is_some() && cache.get(&key("3.example"), secs(7)).is_some());
        // A new answer to the same question takes the place of the old one.
        assert!(cache.insert(key("3.example"), &positive("3.example", 600), secs(8)));
        assert_eq!((cache.len(), cache.bytes()), (3, one * 3));
        assert_eq!(cache.get(&key("3.example"), secs(8)).unwrap().answer.answers[0].ttl, 600);
        cache.remove(&key("3.example"));
        cache.remove(&key("3.example"));
        assert_eq!((cache.len(), cache.bytes()), (2, one * 2));
        cache.clear();
        assert_eq!((cache.len(), cache.bytes()), (0, 0));
    }

    #[test]
    fn an_answer_too_large_for_the_cache_is_not_kept() {
        let mut cache = cache(CacheOptions { size: 100, ..CacheOptions::default() });
        assert!(!cache.insert(key("a.example"), &positive("a.example", 300), secs(0)));
        let mut none = super::Cache::new(CacheOptions { size: 0, ..CacheOptions::default() }, Keys::new([1; 32]).tables);
        assert!(!none.insert(key("a.example"), &positive("a.example", 300), secs(0)));
        assert_eq!(none.len(), 0);
    }
}
