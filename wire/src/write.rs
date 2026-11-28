//! Writing the bytes of a message.

use std::collections::HashMap;

use crate::Name;

/// The bytes of a message as they are written, with the places of the names in it, so that a
/// later name can point at what it shares with an earlier one.
pub(crate) struct Writer {
    out: Vec<u8>,
    /// Where each name that was written starts, and each name under which it lies. Only a
    /// place below 0x4000 can be pointed at.
    names: HashMap<Box<[u8]>, u16>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { out: Vec::with_capacity(512), names: HashMap::new() }
    }

    /// How many bytes were written.
    pub fn len(&self) -> usize {
        self.out.len()
    }

    pub fn u8(&mut self, value: u8) {
        self.out.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.out.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u32(&mut self, value: u32) {
        self.out.extend_from_slice(&value.to_be_bytes());
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    /// Writes 16 bits over what was written at `at`.
    pub fn set_u16(&mut self, at: usize, value: u16) {
        self.out[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }

    /// Writes a name that may point at an earlier one: the names of questions and records,
    /// and the names in the data of the record types that RFC 1035 lays down.
    ///
    /// A name points at an earlier one only where the two are the same byte for byte, so that
    /// the case of every name survives.
    pub fn name(&mut self, name: &Name) {
        let mut rest = name.as_wire();
        while rest[0] != 0 {
            if let Some(&at) = self.names.get(rest) {
                self.u16(0xc000 | at);
                return;
            }
            if let Ok(at) = u16::try_from(self.out.len())
                && at < 0x4000
            {
                self.names.insert(rest.into(), at);
            }
            let (label, behind) = rest.split_at(1 + usize::from(rest[0]));
            self.out.extend_from_slice(label);
            rest = behind;
        }
        self.out.push(0);
    }

    /// Writes a name in full: the names in the data of every other record type, which a
    /// reader that does not know the type could not follow (RFC 3597, section 4).
    pub fn plain_name(&mut self, name: &Name) {
        self.out.extend_from_slice(name.as_wire());
    }

    /// Takes back everything written from `len` on.
    pub fn cut(&mut self, len: usize) {
        self.out.truncate(len);
        self.names.retain(|_, at| usize::from(*at) < len);
    }

    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn a_name_points_at_what_it_shares_with_an_earlier_one() {
        let mut writer = Writer::new();
        writer.bytes(&[0; 12]);
        writer.name(&name("f.isi.arpa"));
        writer.name(&name("foo.f.isi.arpa"));
        writer.name(&name("arpa"));
        writer.name(&Name::root());
        writer.name(&name("f.isi.arpa"));
        assert_eq!(&writer.finish()[12..], b"\x01f\x03isi\x04arpa\x00\x03foo\xc0\x0c\xc0\x12\x00\xc0\x0c");
    }

    #[test]
    fn a_name_of_another_case_is_written_in_full() {
        let mut writer = Writer::new();
        writer.name(&name("example.com"));
        writer.name(&name("Example.com"));
        writer.name(&name("www.example.COM"));
        assert_eq!(writer.finish(), b"\x07example\x03com\x00\x07Example\xc0\x08\x03www\x07example\x03COM\x00");
    }

    #[test]
    fn what_was_taken_back_is_not_pointed_at() {
        let mut writer = Writer::new();
        writer.name(&name("example.com"));
        let kept = writer.len();
        writer.name(&name("www.example.org"));
        writer.plain_name(&name("example.com"));
        writer.cut(kept);
        writer.name(&name("www.example.org"));
        assert_eq!(writer.finish(), b"\x07example\x03com\x00\x03www\x07example\x03org\x00");
    }

    #[test]
    fn numbers_are_written_big_end_first() {
        let mut writer = Writer::new();
        writer.u8(1);
        writer.u16(0x0203);
        writer.u32(0x0405_0607);
        writer.set_u16(1, 0xa0b0);
        assert_eq!((writer.len(), writer.finish()), (7, vec![1, 0xa0, 0xb0, 4, 5, 6, 7]));
    }

    #[test]
    fn a_place_too_far_in_is_never_pointed_at() {
        let mut writer = Writer::new();
        writer.bytes(&vec![0; 0x4000]);
        writer.name(&name("example.com"));
        writer.name(&name("example.com"));
        assert_eq!(&writer.finish()[0x4000..], b"\x07example\x03com\x00\x07example\x03com\x00");
    }
}
