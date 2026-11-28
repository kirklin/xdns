//! The reader of messages on arbitrary bytes. Nothing may panic. What is read is written again
//! and read the same; written within a size, it stays within it, reads as a start of the whole
//! and says so where records of the answer were left out.

#![no_main]

use libfuzzer_sys::fuzz_target;
use xdns::wire::Message;

fuzz_target!(|input: &[u8]| {
    let Some((limit, bytes)) = input.split_first_chunk::<2>() else { return };
    let Ok(message) = Message::parse(bytes) else { return };
    let written = message.encode().expect("a message that was read is written");
    let again = Message::parse(&written).expect("what was written is read");
    assert_eq!(again, message);
    assert_eq!(again.encode().unwrap(), written);

    let limit = usize::from(u16::from_be_bytes(*limit));
    if let Ok(cut) = message.encode_within(limit) {
        assert!(cut.len() <= limit);
        let part = Message::parse(&cut).expect("what was written within a size is read");
        assert_eq!((part.id, &part.questions, &part.edns, part.rcode), (message.id, &message.questions, &message.edns, message.rcode));
        assert_eq!(part.answers, message.answers[..part.answers.len()]);
        assert_eq!(part.authorities, message.authorities[..part.authorities.len()]);
        assert_eq!(part.additionals, message.additionals[..part.additionals.len()]);
        let left_out = part.answers.len() < message.answers.len() || part.authorities.len() < message.authorities.len();
        assert!(part.truncated || !left_out);
    }
    // A message with padding is as long as a whole number of blocks.
    if message.edns.is_some()
        && let Ok(padded) = message.encode_padded(128)
    {
        assert!(padded.len().is_multiple_of(128) || padded == written);
        Message::parse(&padded).expect("a padded message is read");
    }
});
