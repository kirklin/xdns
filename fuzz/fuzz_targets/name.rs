//! Names from arbitrary text and arbitrary bytes. Nothing may panic. A name that a text gives
//! is written as a text that gives the same name; a name that bytes give is those bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use xdns::wire::Name;

fuzz_target!(|input: &[u8]| {
    if let Ok(name) = Name::from_wire(input) {
        assert_eq!(name.as_wire(), input);
        assert!(name.wire_len() <= 255 && name.labels().all(|label| (1..=63).contains(&label.len())));
        let (back, rooted) = Name::from_text(&name.to_string()).expect("the text of a name is a name");
        assert!(rooted && back.same_case(&name));
        assert!(name.ends_with(&name) && name.ends_with(&Name::root()));
        if let Some(parent) = name.parent() {
            assert!(name.ends_with(&parent) && !parent.ends_with(&name));
            assert_eq!(parent.label_count() + 1, name.label_count());
        }
        if let Some(address) = name.reversed() {
            assert_eq!(Name::reverse(address), name);
        }
    }
    if let Ok(text) = std::str::from_utf8(input)
        && let Ok((name, rooted)) = Name::from_text(text)
    {
        let written = name.to_string();
        assert_eq!(Name::from_text(&written).map(|(back, _)| back.same_case(&name)), Ok(true));
        assert!(written.ends_with('.'));
        // The dot of the root is the last character of the text, unless a backslash holds it.
        assert!(!rooted || text.ends_with('.'));
        assert_eq!(Name::from_wire(name.as_wire()).as_ref(), Ok(&name));
    }
});
