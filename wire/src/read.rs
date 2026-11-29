//! Reading the bytes of a message.

use crate::name::{MAX_LABEL, MAX_NAME};
use crate::{Error, HEADER_LEN, Name, Result};

/// The most compression pointers a name is read through: a name of 255 bytes has at most 127
/// labels, and a writer puts no more than one pointer behind each.
const MAX_POINTERS: usize = 127;

/// A place in a message, and where what is read there ends. The whole message stays in reach,
/// for the names that point back into it.
#[derive(Clone)]
pub(crate) struct Reader<'a> {
    message: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of a message.
    pub fn new(message: &'a [u8]) -> Reader<'a> {
        Reader { message, at: 0, end: message.len() }
    }

    /// How many bytes are left to read.
    pub fn left(&self) -> usize {
        self.end - self.at
    }

    /// Whether everything was read.
    pub fn is_empty(&self) -> bool {
        self.at == self.end
    }

    /// The next `len` bytes.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.left() < len {
            return Err(Error::Short);
        }
        let bytes = &self.message[self.at..self.at + len];
        self.at += len;
        Ok(bytes)
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        let bytes = &self.message[self.at..self.end];
        self.at = self.end;
        bytes
    }

    /// The next `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("as many bytes as were taken"))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// A reader of the next `len` bytes, which this reader moves past.
    pub fn part(&mut self, len: usize) -> Result<Reader<'a>> {
        if self.left() < len {
            return Err(Error::Short);
        }
        let part = Reader { message: self.message, at: self.at, end: self.at + len };
        self.at += len;
        Ok(part)
    }

    /// The name that starts here, which may go on at an earlier place of the message.
    ///
    /// A pointer leads only to a place before itself and behind the header, and a name is
    /// read through no more pointers than a name has labels: so a name is read in a few
    /// steps, however the pointers of a message are laid out.
    pub fn name(&mut self) -> Result<Name> {
        let mut wire = Vec::with_capacity(64);
        // Until the first pointer the name lies in what this reader may read; behind a
        // pointer it lies anywhere before that pointer.
        let (mut at, mut end, mut followed, mut pointers) = (self.at, self.end, false, 0);
        loop {
            let len = *self.message[..end].get(at).ok_or(Error::Short)?;
            match len & 0xc0 {
                0x00 => {
                    let len = usize::from(len);
                    debug_assert!(len <= MAX_LABEL);
                    let label = self.message[..end].get(at..at + 1 + len).ok_or(Error::Short)?;
                    if wire.len() + label.len() > MAX_NAME {
                        return Err(Error::NameTooLong);
                    }
                    wire.extend_from_slice(label);
                    at += 1 + len;
                    if len == 0 {
                        break;
                    }
                }
                0xc0 => {
                    let low = *self.message[..end].get(at + 1).ok_or(Error::Short)?;
                    let target = usize::from(len & 0x3f) << 8 | usize::from(low);
                    pointers += 1;
                    if target >= at || target < HEADER_LEN || pointers > MAX_POINTERS {
                        return Err(Error::Pointer);
                    }
                    if !followed {
                        self.at = at + 2;
                        followed = true;
                    }
                    (at, end) = (target, at);
                }
                _ => return Err(Error::Label),
            }
        }
        if !followed {
            self.at = at;
        }
        Name::from_wire(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn numbers_and_parts_are_read_in_order() {
        let mut reader = Reader::new(&[1, 0, 2, 0, 0, 0, 3, 9, 8, 7]);
        assert_eq!((reader.u8(), reader.u16(), reader.u32()), (Ok(1), Ok(2), Ok(3)));
        let mut part = reader.part(2).unwrap();
        assert_eq!((part.left(), part.u8(), part.u8(), part.u8()), (2, Ok(9), Ok(8), Err(Error::Short)));
        assert_eq!((reader.left(), reader.rest(), reader.is_empty()), (1, &[7][..], true));
        assert_eq!((reader.u8(), reader.take(1), reader.part(1).map(|_| ())), (Err(Error::Short), Err(Error::Short), Err(Error::Short)));
    }

    #[test]
    fn a_name_goes_on_where_a_pointer_leads() {
        // The message of RFC 1035, section 4.1.4: F.ISI.ARPA at 20, FOO.F.ISI.ARPA at 40, ARPA
        // at 64, the root at 92.
        let mut message = vec![0u8; 93];
        message[20..32].copy_from_slice(b"\x01F\x03ISI\x04ARPA\x00");
        message[40..46].copy_from_slice(b"\x03FOO\xc0\x14");
        message[64..66].copy_from_slice(b"\xc0\x1a");
        let read = |at: usize| {
            let mut reader = Reader::new(&message);
            reader.take(at).unwrap();
            let name = reader.name().unwrap();
            (name, message.len() - reader.left())
        };
        assert_eq!(read(20), (name("F.ISI.ARPA"), 32));
        assert_eq!(read(40), (name("FOO.F.ISI.ARPA"), 46));
        assert_eq!(read(64), (name("ARPA"), 66));
        assert_eq!(read(92), (Name::root(), 93));
    }

    /// The bytes behind a header of twelve zeros.
    fn behind_header(bytes: &[u8]) -> Vec<u8> {
        [&[0u8; HEADER_LEN][..], bytes].concat()
    }

    /// The name at a place of a message.
    fn name_at(message: &[u8], at: usize) -> Result<Name> {
        let mut reader = Reader::new(message);
        reader.take(at).unwrap();
        reader.name()
    }

    #[test]
    fn a_pointer_leads_back_only() {
        let at = |bytes: &[u8], at: usize| name_at(&behind_header(bytes), HEADER_LEN + at);
        // At itself and forwards.
        assert_eq!(at(b"\xc0\x0c", 0), Err(Error::Pointer));
        assert_eq!(at(b"\xc0\x0e\x00", 0), Err(Error::Pointer));
        // Into the header, which holds no name.
        assert_eq!(at(b"\xc0\x0b", 0), Err(Error::Pointer));
        assert_eq!(at(b"\x01a\xc0\x00", 0), Err(Error::Pointer));
        // Round in a ring through a label: what a pointer leads to ends before the pointer.
        assert_eq!(at(b"\x01a\xc0\x0c", 0), Err(Error::Short));
        assert_eq!(at(b"\x01a\xc0\x0c", 2), Err(Error::Short));
        // Half a pointer, a label cut short, a label of a kind that is not in use.
        assert_eq!(at(b"\xc0", 0), Err(Error::Short));
        assert_eq!(at(b"\x05ab", 0), Err(Error::Short));
        assert_eq!(at(b"\x40a\x00", 0), Err(Error::Label));
        assert_eq!(at(b"\x80a\x00", 0), Err(Error::Label));
        assert_eq!(at(b"", 0), Err(Error::Short));
    }

    #[test]
    fn a_name_is_read_through_no_more_pointers_than_a_name_has_labels() {
        // The root, and behind it a chain of pointers, each to the one before.
        let mut message = behind_header(b"\x00");
        for _ in 0..200 {
            let before = message.len() - if message.len() == HEADER_LEN + 1 { 1 } else { 2 };
            message.extend_from_slice(&(0xc000 | before as u16).to_be_bytes());
        }
        let chain = |pointers: usize| name_at(&message, HEADER_LEN + 1 + 2 * (pointers - 1));
        assert_eq!(chain(MAX_POINTERS), Ok(Name::root()));
        assert_eq!(chain(MAX_POINTERS + 1), Err(Error::Pointer));
        assert_eq!(chain(200), Err(Error::Pointer));
    }

    #[test]
    fn a_name_stays_within_its_part_until_it_points_back() {
        let message = behind_header(b"\x03com\x00\x03www\xc0\x0c\x03xyz");
        let mut reader = Reader::new(&message);
        reader.take(HEADER_LEN + 5).unwrap();
        // Five bytes hold the label and half of the pointer.
        let mut short = reader.clone().part(5).unwrap();
        assert_eq!(short.name(), Err(Error::Short));
        let mut part = reader.part(6).unwrap();
        assert_eq!((part.name(), part.is_empty()), (Ok(name("www.com")), true));
        assert_eq!(reader.left(), 4);
    }

    #[test]
    fn pointers_do_not_make_a_name_longer_than_names_are() {
        // 62 bytes of label at each of five places, each pointing to the one before.
        let starts = [12u16, 75, 139, 203, 267];
        let mut message = vec![0u8; HEADER_LEN];
        for (index, start) in starts.iter().enumerate() {
            assert_eq!(message.len(), usize::from(*start));
            message.push(61);
            message.extend_from_slice(&[b'a'; 61]);
            match index.checked_sub(1) {
                None => message.push(0),
                Some(before) => message.extend_from_slice(&(0xc000 | starts[before]).to_be_bytes()),
            }
        }
        let starts = starts.map(usize::from);
        let read = |at: usize| {
            let mut reader = Reader::new(&message);
            reader.take(at).unwrap();
            reader.name().map(|name| name.wire_len())
        };
        assert_eq!(read(starts[3]), Ok(4 * 62 + 1));
        assert_eq!(read(starts[4]), Err(Error::NameTooLong));
    }
}
