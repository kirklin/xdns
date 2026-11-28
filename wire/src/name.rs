//! Domain names (RFC 1035, section 3.1; RFC 4343 on case).

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::{Error, Result};

/// The longest a name is on the wire, the byte that ends it included.
pub const MAX_NAME: usize = 255;
/// The longest a label is.
pub const MAX_LABEL: usize = 63;

/// A domain name: its labels as they go on the wire, each behind its length, with the empty
/// label of the root at the end.
///
/// Two names are equal when they differ in the case of ASCII letters alone, and a name keeps
/// the case it was given.
///
/// ```
/// use xdns_wire::Name;
/// let name: Name = "www.Example.com".parse().unwrap();
/// assert_eq!(name.to_string(), "www.Example.com.");
/// assert_eq!(name, "WWW.example.COM.".parse().unwrap());
/// assert!(name.ends_with(&"example.com".parse().unwrap()));
/// ```
#[derive(Clone)]
pub struct Name(Box<[u8]>);

impl Name {
    /// The name of the root, which has no labels.
    pub fn root() -> Name {
        Name(Box::new([0]))
    }

    /// The name made of these labels, the first one the deepest.
    pub fn from_labels<'a>(labels: impl IntoIterator<Item = &'a [u8]>) -> Result<Name> {
        let mut wire = Vec::with_capacity(32);
        for label in labels {
            push_label(&mut wire, label)?;
        }
        finish(wire)
    }

    /// The name that these bytes are on the wire, without compression: nothing may follow
    /// the root label.
    pub fn from_wire(wire: &[u8]) -> Result<Name> {
        let mut at = 0;
        loop {
            let len = usize::from(*wire.get(at).ok_or(Error::Short)?);
            if len > MAX_LABEL {
                return Err(Error::Label);
            }
            at += 1 + len;
            if len == 0 {
                break;
            }
        }
        match at.cmp(&wire.len()) {
            Ordering::Greater => Err(Error::Short),
            Ordering::Less => Err(Error::Trailing),
            Ordering::Equal if at > MAX_NAME => Err(Error::NameTooLong),
            Ordering::Equal => Ok(Name(wire.into())),
        }
    }

    /// The name a text stands for, and whether the text ended with the dot of the root, which
    /// says that nothing is to be put behind the name.
    ///
    /// A backslash takes the character behind it as it is, a dot included, and with three
    /// digits behind it gives the byte of that value. Bytes outside ASCII go into the labels
    /// as they are: a name with letters of other scripts is turned into its ASCII form before
    /// it gets here.
    pub fn from_text(text: &str) -> Result<(Name, bool)> {
        if text == "." {
            return Ok((Name::root(), true));
        }
        let mut wire = Vec::with_capacity(text.len() + 2);
        let mut label = Vec::with_capacity(MAX_LABEL);
        let mut bytes = text.bytes();
        let mut rooted = false;
        while let Some(byte) = bytes.next() {
            rooted = false;
            match byte {
                b'.' => {
                    push_label(&mut wire, &label).map_err(|error| if label.is_empty() { Error::Text } else { error })?;
                    label.clear();
                    rooted = true;
                }
                b'\\' => {
                    let first = bytes.next().ok_or(Error::Text)?;
                    if first.is_ascii_digit() {
                        let (second, third) = (bytes.next().ok_or(Error::Text)?, bytes.next().ok_or(Error::Text)?);
                        if !second.is_ascii_digit() || !third.is_ascii_digit() {
                            return Err(Error::Text);
                        }
                        let value = u32::from(first - b'0') * 100 + u32::from(second - b'0') * 10 + u32::from(third - b'0');
                        label.push(u8::try_from(value).map_err(|_| Error::Text)?);
                    } else {
                        label.push(first);
                    }
                }
                other => label.push(other),
            }
        }
        if label.is_empty() && !rooted {
            return Err(Error::Text);
        }
        if !label.is_empty() {
            push_label(&mut wire, &label)?;
        }
        Ok((finish(wire)?, rooted))
    }

    /// The name under which the names of an address are kept: `4.3.2.1.in-addr.arpa.` for
    /// `1.2.3.4`, and the 32 nibbles of an IPv6 address under `ip6.arpa.`.
    pub fn reverse(address: IpAddr) -> Name {
        let mut wire = Vec::with_capacity(74);
        match address {
            IpAddr::V4(address) => {
                for octet in address.octets().iter().rev() {
                    let text = octet.to_string();
                    wire.push(text.len() as u8);
                    wire.extend_from_slice(text.as_bytes());
                }
                wire.extend_from_slice(b"\x07in-addr\x04arpa\x00");
            }
            IpAddr::V6(address) => {
                for octet in address.octets().iter().rev() {
                    for nibble in [octet & 0xf, octet >> 4] {
                        wire.extend_from_slice(&[1, b"0123456789abcdef"[usize::from(nibble)]]);
                    }
                }
                wire.extend_from_slice(b"\x03ip6\x04arpa\x00");
            }
        }
        Name(wire.into())
    }

    /// The address whose names are kept under this name, if it is such a name.
    pub fn reversed(&self) -> Option<IpAddr> {
        let labels: Vec<&[u8]> = self.labels().collect();
        let text = |label: &[u8]| std::str::from_utf8(label).ok().map(str::to_ascii_lowercase);
        let (tail, head) = (labels.len().checked_sub(2)?, labels.get(labels.len().checked_sub(2)?..)?);
        match (text(head[0])?.as_str(), text(head[1])?.as_str()) {
            ("in-addr", "arpa") if tail == 4 => {
                let mut octets = [0u8; 4];
                for (octet, label) in octets.iter_mut().rev().zip(&labels[..4]) {
                    let digits = std::str::from_utf8(label).ok()?;
                    // Plain decimal: no sign, no zeros in front.
                    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|byte| byte.is_ascii_digit()) || (digits.len() > 1 && digits.starts_with('0')) {
                        return None;
                    }
                    *octet = digits.parse().ok()?;
                }
                Some(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            ("ip6", "arpa") if tail == 32 => {
                let mut octets = [0u8; 16];
                for (index, label) in labels[..32].iter().enumerate() {
                    let [digit] = label else { return None };
                    let nibble = (*digit as char).to_digit(16)? as u8;
                    // The first label is the lowest nibble of the last byte.
                    octets[15 - index / 2] |= nibble << (4 * (index % 2));
                }
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        }
    }

    /// The name as it goes on the wire without compression.
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// How many bytes the name is on the wire without compression.
    pub fn wire_len(&self) -> usize {
        self.0.len()
    }

    /// Whether this is the name of the root.
    pub fn is_root(&self) -> bool {
        self.0.len() == 1
    }

    /// The labels, the deepest first, without the empty one of the root.
    pub fn labels(&self) -> Labels<'_> {
        Labels(&self.0)
    }

    /// How many labels the name has; none for the root.
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// The name without its first label; nothing for the root.
    pub fn parent(&self) -> Option<Name> {
        let first = usize::from(self.0[0]);
        (first != 0).then(|| Name(self.0[1 + first..].into()))
    }

    /// Whether the name is `suffix` or lies under it.
    pub fn ends_with(&self, suffix: &Name) -> bool {
        let Some(start) = self.0.len().checked_sub(suffix.0.len()) else { return false };
        if !self.0[start..].eq_ignore_ascii_case(&suffix.0) {
            return false;
        }
        // The bytes match; they are the same labels only if a label starts where they start.
        let mut at = 0;
        while at < start {
            at += 1 + usize::from(self.0[at]);
        }
        at == start
    }

    /// The name with the labels of `suffix` behind its own.
    pub fn join(&self, suffix: &Name) -> Result<Name> {
        let mut wire = Vec::with_capacity(self.0.len() + suffix.0.len());
        wire.extend_from_slice(&self.0[..self.0.len() - 1]);
        wire.extend_from_slice(&suffix.0);
        if wire.len() > MAX_NAME {
            return Err(Error::NameTooLong);
        }
        Ok(Name(wire.into()))
    }

    /// The name with one more label in front.
    pub fn prepend(&self, label: &[u8]) -> Result<Name> {
        let mut wire = Vec::with_capacity(self.0.len() + label.len() + 1);
        push_label(&mut wire, label)?;
        wire.extend_from_slice(&self.0);
        if wire.len() > MAX_NAME {
            return Err(Error::NameTooLong);
        }
        Ok(Name(wire.into()))
    }

    /// The name with its ASCII letters in lower case.
    pub fn to_lowercase(&self) -> Name {
        Name(self.0.to_ascii_lowercase().into())
    }

    /// Whether the two names are the same byte for byte, the case of letters included.
    pub fn same_case(&self, other: &Name) -> bool {
        self.0 == other.0
    }
}

/// Puts a label behind the labels in `wire`.
fn push_label(wire: &mut Vec<u8>, label: &[u8]) -> Result<()> {
    if label.is_empty() || label.len() > MAX_LABEL {
        return Err(Error::Label);
    }
    wire.push(label.len() as u8);
    wire.extend_from_slice(label);
    Ok(())
}

/// Ends the labels in `wire` with the label of the root.
fn finish(mut wire: Vec<u8>) -> Result<Name> {
    wire.push(0);
    if wire.len() > MAX_NAME {
        return Err(Error::NameTooLong);
    }
    Ok(Name(wire.into()))
}

/// The labels of a name, the deepest first.
#[derive(Clone, Debug)]
pub struct Labels<'a>(&'a [u8]);

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(*self.0.first()?);
        if len == 0 {
            return None;
        }
        let (label, rest) = self.0[1..].split_at(len);
        self.0 = rest;
        Some(label)
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        // A length is below 64 and so never a letter: comparing the bytes without regard to
        // case compares the labels without regard to case.
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut lower = [0u8; MAX_NAME];
        let lower = &mut lower[..self.0.len()];
        lower.copy_from_slice(&self.0);
        lower.make_ascii_lowercase();
        state.write(lower);
    }
}

/// The canonical order of names (RFC 4034, section 6.1): by their labels from the root down,
/// each label by its bytes in lower case, a name before the names under it.
impl Ord for Name {
    fn cmp(&self, other: &Name) -> Ordering {
        let (mine, theirs): (Vec<&[u8]>, Vec<&[u8]>) = (self.labels().collect(), other.labels().collect());
        for (mine, theirs) in mine.iter().rev().zip(theirs.iter().rev()) {
            let ordering = mine.iter().map(u8::to_ascii_lowercase).cmp(theirs.iter().map(u8::to_ascii_lowercase));
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        mine.len().cmp(&theirs.len())
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Name) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl FromStr for Name {
    type Err = Error;

    fn from_str(text: &str) -> Result<Name> {
        Name::from_text(text).map(|(name, _)| name)
    }
}

/// The name as zone files write it, with the dot of the root at the end: the characters that
/// mean something there behind a backslash, and every byte that is not printable ASCII as a
/// backslash and its value in three digits.
impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            for &byte in label {
                match byte {
                    b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => write!(f, "\\{}", byte as char)?,
                    0x21..=0x7e => write!(f, "{}", byte as char)?,
                    _ => write!(f, "\\{byte:03}")?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use proptest::prelude::*;

    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn a_text_becomes_labels_and_back() {
        let www = name("www.example.com");
        assert_eq!(www.as_wire(), b"\x03www\x07example\x03com\x00");
        assert_eq!(www.to_string(), "www.example.com.");
        assert_eq!(www.labels().collect::<Vec<_>>(), [&b"www"[..], b"example", b"com"]);
        assert_eq!((www.label_count(), www.wire_len(), www.is_root()), (3, 17, false));
        assert_eq!(Name::from_text("www.example.com.").unwrap(), (www.clone(), true));
        assert_eq!(Name::from_text("www.example.com").unwrap(), (www, false));
        assert_eq!(Name::from_text(".").unwrap(), (Name::root(), true));
        assert_eq!((Name::root().to_string().as_str(), Name::root().label_count()), (".", 0));
    }

    #[test]
    fn escapes_put_any_byte_into_a_label() {
        let dotted = name(r"a\.b.c");
        assert_eq!(dotted.as_wire(), b"\x03a.b\x01c\x00");
        assert_eq!(dotted.to_string(), r"a\.b.c.");
        let bytes = name(r"\000\255\\x");
        assert_eq!(bytes.as_wire(), b"\x04\x00\xff\\x\x00");
        assert_eq!(bytes.to_string(), r"\000\255\\x.");
        assert_eq!(name("a b").to_string(), r"a\032b.");
        // A dot behind a backslash at the end is part of the label, not the root.
        assert_eq!(Name::from_text(r"a\.").unwrap(), (Name::from_labels([&b"a."[..]]).unwrap(), false));
    }

    #[test]
    fn what_is_no_name_is_refused() {
        for text in ["", "..", ".com", "a..b", r"a\", r"a\1", r"a\12", r"a\256", r"a\1x2"] {
            assert_eq!(Name::from_text(text), Err(Error::Text), "{text:?}");
        }
        let long = "a".repeat(64);
        assert_eq!(Name::from_text(&long), Err(Error::Label));
        assert!(Name::from_text(&"a".repeat(63)).is_ok());
        // 255 bytes on the wire are four labels of 62 and one of 1 with their lengths and the root.
        let fits = format!("{0}.{0}.{0}.{0}.b", "a".repeat(62));
        assert_eq!(name(&fits).wire_len(), 255);
        let over = format!("{0}.{0}.{0}.{0}.bc", "a".repeat(62));
        assert_eq!(Name::from_text(&over), Err(Error::NameTooLong));
        assert_eq!(Name::from_labels([&b""[..]]), Err(Error::Label));
    }

    #[test]
    fn bytes_of_the_wire_are_a_name_only_as_a_whole() {
        assert_eq!(Name::from_wire(b"\x03com\x00").unwrap(), name("com"));
        assert_eq!(Name::from_wire(b"\x03com"), Err(Error::Short));
        assert_eq!(Name::from_wire(b"\x03co"), Err(Error::Short));
        assert_eq!(Name::from_wire(b"\x03com\x00\x00"), Err(Error::Trailing));
        assert_eq!(Name::from_wire(b"\xc0\x00"), Err(Error::Label));
        assert_eq!(Name::from_wire(b""), Err(Error::Short));
    }

    #[test]
    fn case_is_kept_and_not_compared() {
        let (upper, lower) = (name("WWW.Example.COM"), name("www.example.com"));
        assert_eq!(upper, lower);
        assert!(!upper.same_case(&lower));
        assert!(upper.to_lowercase().same_case(&lower));
        let set: HashSet<Name> = [upper.clone(), lower].into_iter().collect();
        assert_eq!(set.len(), 1);
        assert_eq!(upper.to_string(), "WWW.Example.COM.");
        // A byte outside the letters is compared as it is.
        assert_ne!(name(r"\091"), name(r"\123"));
    }

    #[test]
    fn a_name_ends_with_its_parents_alone() {
        let www = name("www.example.com");
        for suffix in ["www.example.com", "example.com", "COM", "."] {
            assert!(www.ends_with(&name(suffix)), "{suffix}");
        }
        for other in ["ample.com", "w.example.com", "a.www.example.com", "example.org"] {
            assert!(!www.ends_with(&name(other)), "{other}");
        }
        // The length byte of a label matches a character of a longer label.
        assert!(!name(r"x\003com").ends_with(&name("com")));
        assert_eq!(www.parent().unwrap(), name("example.com"));
        assert_eq!(name("com").parent().unwrap(), Name::root());
        assert_eq!(Name::root().parent(), None);
    }

    #[test]
    fn names_are_put_together() {
        assert_eq!(name("www").join(&name("example.com")).unwrap(), name("www.example.com"));
        assert_eq!(name("www").join(&Name::root()).unwrap(), name("www"));
        assert_eq!(Name::root().join(&name("com")).unwrap(), name("com"));
        assert_eq!(name("example.com").prepend(b"www").unwrap(), name("www.example.com"));
        let long = name(&format!("{0}.{0}.{0}.{0}", "a".repeat(62)));
        assert_eq!(long.join(&name("bc")), Err(Error::NameTooLong));
        assert_eq!(long.prepend(b"bc"), Err(Error::NameTooLong));
        assert_eq!(long.prepend(b""), Err(Error::Label));
    }

    #[test]
    fn names_sort_from_the_root_down() {
        // The order of RFC 4034, section 6.1.
        let sorted = ["example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example", r"\001.z.example", "*.z.example", r"\200.z.example"];
        let mut names: Vec<Name> = sorted.iter().rev().map(|text| name(text)).collect();
        names.sort();
        assert_eq!(names, sorted.iter().map(|text| name(text)).collect::<Vec<_>>());
    }

    #[test]
    fn an_address_has_a_name_to_ask_for_its_names() {
        let v4 = Name::reverse("192.0.2.5".parse().unwrap());
        assert_eq!(v4.to_string(), "5.2.0.192.in-addr.arpa.");
        assert_eq!(v4.reversed(), Some("192.0.2.5".parse().unwrap()));
        let v6 = Name::reverse("2001:db8::567:89ab".parse().unwrap());
        assert_eq!(v6.to_string(), "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.");
        assert_eq!(v6.reversed(), Some("2001:db8::567:89ab".parse().unwrap()));
        assert_eq!(name("5.2.0.192.IN-ADDR.ARPA").reversed(), Some("192.0.2.5".parse().unwrap()));
        for other in ["2.0.192.in-addr.arpa", "256.2.0.192.in-addr.arpa", "05.2.0.192.in-addr.arpa", "+5.2.0.192.in-addr.arpa", "g.ip6.arpa", "example.com", "arpa", "."] {
            assert_eq!(name(other).reversed(), None, "{other}");
        }
    }

    fn labels() -> impl Strategy<Value = Vec<Vec<u8>>> {
        prop::collection::vec(prop::collection::vec(any::<u8>(), 1..20), 0..8)
    }

    proptest! {
        #[test]
        fn any_name_survives_its_text(labels in labels()) {
            let name = Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap();
            let (back, rooted) = Name::from_text(&name.to_string()).unwrap();
            prop_assert!(back.same_case(&name));
            prop_assert!(rooted);
            prop_assert!(Name::from_wire(name.as_wire()).unwrap().same_case(&name));
        }

        #[test]
        fn any_address_survives_its_name(octets in any::<[u8; 16]>(), v4 in any::<bool>()) {
            let address = if v4 { IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])) } else { IpAddr::V6(Ipv6Addr::from(octets)) };
            prop_assert_eq!(Name::reverse(address).reversed(), Some(address));
        }
    }
}
