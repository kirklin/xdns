//! Everything the resolver chooses at random comes from the seed it was built with: the
//! identifiers of its queries, its cookies, and the order it gives records of equal standing.
//! The same seed gives the same choices, and nobody without the seed can predict them.

use std::hash::{BuildHasher, Hasher};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use siphasher::sip::{SipHasher13, SipHasher24};

/// A key for hashes that nobody outside can predict.
#[derive(Clone, Copy)]
pub struct Key([u8; 16]);

impl Key {
    /// SipHash-2-4 of the parts one after another under the key.
    pub fn hash_parts(&self, parts: &[&[u8]]) -> u64 {
        let mut hasher = SipHasher24::new_with_key(&self.0);
        for part in parts {
            hasher.write(part);
        }
        hasher.finish()
    }
}

/// Hash tables under a key: SipHash-1-3, as the standard library uses it.
impl BuildHasher for Key {
    type Hasher = SipHasher13;

    fn build_hasher(&self) -> SipHasher13 {
        SipHasher13::new_with_key(&self.0)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key")
    }
}

/// The streams of the generator, one for every use of the seed.
#[derive(Clone, Copy)]
enum Stream {
    Numbers = 0,
    Tables = 1,
    Cookies = 2,
    Order = 3,
}

fn generator(seed: [u8; 32], stream: Stream) -> ChaCha20Rng {
    let mut generator = ChaCha20Rng::from_seed(seed);
    generator.set_stream(stream as u64);
    generator
}

fn key(seed: [u8; 32], stream: Stream) -> Key {
    let mut key = [0u8; 16];
    generator(seed, stream).fill_bytes(&mut key);
    Key(key)
}

/// The keys of a resolver.
#[derive(Clone, Debug)]
pub struct Keys {
    /// Hash tables.
    pub tables: Key,
    /// The cookies the resolver shows to servers; the key of each configuration derives from
    /// it.
    pub cookies: Key,
}

impl Keys {
    /// The keys that follow from a seed.
    pub fn new(seed: [u8; 32]) -> Keys {
        Keys { tables: key(seed, Stream::Tables), cookies: key(seed, Stream::Cookies) }
    }
}

/// The random numbers of a resolver, in the order they are asked for.
pub struct Numbers(ChaCha20Rng);

impl Numbers {
    /// The numbers that follow from a seed: those of the engine, which the identifiers of its
    /// queries come from.
    pub fn new(seed: [u8; 32]) -> Numbers {
        Numbers(generator(seed, Stream::Numbers))
    }

    /// The numbers of the order a resolver gives records in, which follow from its seed apart
    /// from those of the engine: the order a program sees tells nothing of the identifiers of
    /// the queries.
    pub fn order(seed: [u8; 32]) -> Numbers {
        Numbers(generator(seed, Stream::Order))
    }

    /// The next 16 bits.
    pub fn next_u16(&mut self) -> u16 {
        self.0.next_u32() as u16
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    /// A number below `bound`, every one as likely as any other. `bound` is not zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "a bound of zero leaves no number");
        // Numbers at or above the largest multiple of the bound would favour the small ones.
        let limit = u64::MAX - u64::MAX % bound;
        loop {
            let number = self.next_u64();
            if number < limit {
                return number % bound;
            }
        }
    }
}

impl std::fmt::Debug for Numbers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Numbers")
    }
}

/// A seed from the randomness of the system, for a resolver that nobody replays.
pub fn seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("the system gives random bytes");
    seed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_gives_the_same_keys_and_numbers_every_time() {
        let (first, again) = (Keys::new([7; 32]), Keys::new([7; 32]));
        assert_eq!(first.cookies.hash_parts(&[b"server"]), again.cookies.hash_parts(&[b"server"]));
        assert_ne!(first.cookies.hash_parts(&[b"server"]), first.tables.hash_parts(&[b"server"]));
        assert_eq!(first.tables.hash_one("name"), again.tables.hash_one("name"));
        let (mut numbers, mut same, mut other) = (Numbers::new([7; 32]), Numbers::new([7; 32]), Numbers::new([8; 32]));
        let drawn: Vec<u64> = (0..16).map(|_| numbers.next_u64()).collect();
        assert_eq!(drawn, (0..16).map(|_| same.next_u64()).collect::<Vec<_>>());
        assert_ne!(drawn, (0..16).map(|_| other.next_u64()).collect::<Vec<_>>());
        assert_eq!(numbers.next_u16(), same.next_u16());
        // The order of records is drawn apart from the numbers of the engine.
        let mut order = Numbers::order([7; 32]);
        assert_ne!(drawn, (0..16).map(|_| order.next_u64()).collect::<Vec<_>>());
    }

    #[test]
    fn hashing_in_parts_is_hashing_the_whole() {
        let key = Keys::new([3; 32]).cookies;
        assert_eq!(key.hash_parts(&[b"ab", b"", b"cde"]), key.hash_parts(&[b"abcde"]));
    }

    #[test]
    fn bounded_numbers_stay_in_their_bounds() {
        let mut numbers = Numbers::new([9; 32]);
        let mut seen = [false; 5];
        for _ in 0..200 {
            seen[numbers.below(5) as usize] = true;
        }
        assert_eq!(seen, [true; 5]);
        assert_eq!(numbers.below(1), 0);
    }

    #[test]
    fn the_system_gives_a_seed_of_its_own_each_time() {
        assert_ne!(seed(), seed());
    }
}
