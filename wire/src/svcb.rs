//! Service bindings: the data of SVCB and HTTPS records (RFC 9460; RFC 9461 for `dohpath`).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::read::Reader;
use crate::record::quoted;
use crate::write::Writer;
use crate::{Error, Name, Result};

/// The keys of the parameters of a service binding.
pub mod param {
    /// The keys a client has to understand to use the binding.
    pub const MANDATORY: u16 = 0;
    /// The protocols the service speaks.
    pub const ALPN: u16 = 1;
    /// The service does not speak the protocol its scheme stands for.
    pub const NO_DEFAULT_ALPN: u16 = 2;
    /// The port of the service.
    pub const PORT: u16 = 3;
    /// IPv4 addresses to try before those of the target are known.
    pub const IPV4HINT: u16 = 4;
    /// The keys for Encrypted ClientHello.
    pub const ECH: u16 = 5;
    /// IPv6 addresses to try before those of the target are known.
    pub const IPV6HINT: u16 = 6;
    /// The path a resolver takes queries on over HTTP.
    pub const DOHPATH: u16 = 7;
}

/// How to reach a service: where it is and what a client needs to know to speak to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Svcb {
    /// Zero says that the service is found under the target instead; otherwise the lower, the
    /// sooner this way of reaching the service is tried.
    pub priority: u16,
    /// Where the service is; the root stands for the name of the record itself, or in a
    /// record of priority zero says that the service is not offered.
    pub target: Name,
    /// The parameters, each key once. They are written in the order of their keys.
    pub params: Vec<Param>,
}

/// One parameter of a service binding.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Param {
    /// The keys a client has to understand to use the binding, in rising order, this key
    /// itself not among them.
    Mandatory(Vec<u16>),
    /// The protocols the service speaks, as TLS names them.
    Alpn(Vec<Vec<u8>>),
    /// The service does not speak the protocol its scheme stands for.
    NoDefaultAlpn,
    /// The port of the service.
    Port(u16),
    /// IPv4 addresses to try before those of the target are known.
    Ipv4Hint(Vec<Ipv4Addr>),
    /// The list of keys for Encrypted ClientHello, as TLS reads it.
    Ech(Vec<u8>),
    /// IPv6 addresses to try before those of the target are known.
    Ipv6Hint(Vec<Ipv6Addr>),
    /// The template of the path a resolver takes queries on over HTTP.
    DohPath(String),
    /// A parameter of any other key.
    Unknown {
        /// The key.
        key: u16,
        /// The value as it is on the wire.
        value: Vec<u8>,
    },
}

impl Param {
    /// The key of the parameter.
    pub fn key(&self) -> u16 {
        match self {
            Param::Mandatory(_) => param::MANDATORY,
            Param::Alpn(_) => param::ALPN,
            Param::NoDefaultAlpn => param::NO_DEFAULT_ALPN,
            Param::Port(_) => param::PORT,
            Param::Ipv4Hint(_) => param::IPV4HINT,
            Param::Ech(_) => param::ECH,
            Param::Ipv6Hint(_) => param::IPV6HINT,
            Param::DohPath(_) => param::DOHPATH,
            Param::Unknown { key, .. } => *key,
        }
    }

    /// Reads the value of a parameter, which is all of `value`.
    fn read(key: u16, mut value: Reader<'_>) -> Result<Param> {
        let read = match key {
            param::MANDATORY => {
                let mut keys = Vec::with_capacity(value.left() / 2);
                while !value.is_empty() {
                    let key = value.u16().map_err(|_| Error::Data)?;
                    if key == param::MANDATORY || keys.last().is_some_and(|last| *last >= key) {
                        return Err(Error::Data);
                    }
                    keys.push(key);
                }
                if keys.is_empty() {
                    return Err(Error::Data);
                }
                Param::Mandatory(keys)
            }
            param::ALPN => {
                let mut ids = Vec::new();
                while !value.is_empty() {
                    let len = usize::from(value.u8()?);
                    if len == 0 {
                        return Err(Error::Data);
                    }
                    ids.push(value.take(len).map_err(|_| Error::Data)?.to_vec());
                }
                if ids.is_empty() {
                    return Err(Error::Data);
                }
                Param::Alpn(ids)
            }
            param::NO_DEFAULT_ALPN => Param::NoDefaultAlpn,
            param::PORT => Param::Port(value.u16().map_err(|_| Error::Data)?),
            param::IPV4HINT => {
                let mut hints = Vec::with_capacity(value.left() / 4);
                while !value.is_empty() {
                    hints.push(Ipv4Addr::from(value.array::<4>().map_err(|_| Error::Data)?));
                }
                if hints.is_empty() {
                    return Err(Error::Data);
                }
                Param::Ipv4Hint(hints)
            }
            param::ECH => Param::Ech(value.rest().to_vec()),
            param::IPV6HINT => {
                let mut hints = Vec::with_capacity(value.left() / 16);
                while !value.is_empty() {
                    hints.push(Ipv6Addr::from(value.array::<16>().map_err(|_| Error::Data)?));
                }
                if hints.is_empty() {
                    return Err(Error::Data);
                }
                Param::Ipv6Hint(hints)
            }
            param::DOHPATH => Param::DohPath(String::from_utf8(value.rest().to_vec()).map_err(|_| Error::Data)?),
            _ => Param::Unknown { key, value: value.rest().to_vec() },
        };
        if !value.is_empty() {
            return Err(Error::Data);
        }
        Ok(read)
    }

    /// Writes the value of the parameter.
    fn write(&self, writer: &mut Writer) -> Result<()> {
        match self {
            Param::Mandatory(keys) => {
                let rising = keys.windows(2).all(|pair| pair[0] < pair[1]);
                if keys.is_empty() || !rising || keys[0] == param::MANDATORY {
                    return Err(Error::Data);
                }
                keys.iter().for_each(|key| writer.u16(*key));
            }
            Param::Alpn(ids) => {
                if ids.is_empty() {
                    return Err(Error::Data);
                }
                for id in ids {
                    writer.u8(u8::try_from(id.len()).ok().filter(|len| *len > 0).ok_or(Error::Data)?);
                    writer.bytes(id);
                }
            }
            Param::NoDefaultAlpn => {}
            Param::Port(port) => writer.u16(*port),
            Param::Ipv4Hint(hints) => {
                if hints.is_empty() {
                    return Err(Error::Data);
                }
                hints.iter().for_each(|hint| writer.bytes(&hint.octets()));
            }
            Param::Ech(list) => writer.bytes(list),
            Param::Ipv6Hint(hints) => {
                if hints.is_empty() {
                    return Err(Error::Data);
                }
                hints.iter().for_each(|hint| writer.bytes(&hint.octets()));
            }
            Param::DohPath(path) => writer.bytes(path.as_bytes()),
            Param::Unknown { key, value } => {
                // A key that has a variant of its own is written through that variant, which
                // checks its value.
                if *key <= param::DOHPATH {
                    return Err(Error::Data);
                }
                writer.bytes(value);
            }
        }
        Ok(())
    }
}

impl Svcb {
    /// Whether the record says that the service is found under its target instead.
    pub fn is_alias(&self) -> bool {
        self.priority == 0
    }

    /// The parameter of a key.
    pub fn param(&self, key: u16) -> Option<&Param> {
        self.params.iter().find(|param| param.key() == key)
    }

    /// The protocols the service speaks, beyond the one its scheme stands for.
    pub fn alpn(&self) -> &[Vec<u8>] {
        match self.param(param::ALPN) {
            Some(Param::Alpn(ids)) => ids,
            _ => &[],
        }
    }

    /// The port of the service, where the record names one.
    pub fn port(&self) -> Option<u16> {
        match self.param(param::PORT) {
            Some(Param::Port(port)) => Some(*port),
            _ => None,
        }
    }

    /// The IPv4 addresses to try before those of the target are known.
    pub fn ipv4_hints(&self) -> &[Ipv4Addr] {
        match self.param(param::IPV4HINT) {
            Some(Param::Ipv4Hint(hints)) => hints,
            _ => &[],
        }
    }

    /// The IPv6 addresses to try before those of the target are known.
    pub fn ipv6_hints(&self) -> &[Ipv6Addr] {
        match self.param(param::IPV6HINT) {
            Some(Param::Ipv6Hint(hints)) => hints,
            _ => &[],
        }
    }

    /// The list of keys for Encrypted ClientHello.
    pub fn ech(&self) -> Option<&[u8]> {
        match self.param(param::ECH) {
            Some(Param::Ech(list)) => Some(list),
            _ => None,
        }
    }

    /// The keys a client has to understand to use the binding, beyond the ones every client
    /// has to.
    pub fn mandatory(&self) -> &[u16] {
        match self.param(param::MANDATORY) {
            Some(Param::Mandatory(keys)) => keys,
            _ => &[],
        }
    }

    /// Reads a binding, which is all that `data` has left. The keys come in strictly rising
    /// order, each value in the form its key lays down, and a key that is named as mandatory
    /// is there (RFC 9460, sections 2.2 and 8).
    pub(crate) fn read(data: &mut Reader<'_>) -> Result<Svcb> {
        let priority = data.u16()?;
        // The target is never compressed; a pointer here is read all the same, as the names
        // of every type are.
        let target = data.name()?;
        let mut params: Vec<Param> = Vec::new();
        while !data.is_empty() {
            let key = data.u16().map_err(|_| Error::Data)?;
            let len = usize::from(data.u16().map_err(|_| Error::Data)?);
            if params.last().is_some_and(|last| last.key() >= key) {
                return Err(Error::Data);
            }
            params.push(Param::read(key, data.part(len).map_err(|_| Error::Data)?)?);
        }
        let svcb = Svcb { priority, target, params };
        if !svcb.mandatory().iter().all(|key| svcb.param(*key).is_some()) {
            return Err(Error::Data);
        }
        Ok(svcb)
    }

    pub(crate) fn write(&self, writer: &mut Writer) -> Result<()> {
        writer.u16(self.priority);
        writer.plain_name(&self.target);
        let mut params: Vec<&Param> = self.params.iter().collect();
        params.sort_by_key(|param| param.key());
        if params.windows(2).any(|pair| pair[0].key() == pair[1].key()) || !self.mandatory().iter().all(|key| self.param(*key).is_some()) {
            return Err(Error::Data);
        }
        for param in params {
            writer.u16(param.key());
            let length_at = writer.len();
            writer.u16(0);
            param.write(writer)?;
            let length = u16::try_from(writer.len() - length_at - 2).map_err(|_| Error::TooLong)?;
            writer.set_u16(length_at, length);
        }
        Ok(())
    }
}

/// The binding as a zone file writes it: priority, target, and each parameter as `key=value`
/// in the order of the keys.
impl fmt::Display for Svcb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.priority, self.target)?;
        let mut params: Vec<&Param> = self.params.iter().collect();
        params.sort_by_key(|param| param.key());
        for param in params {
            f.write_str(" ")?;
            match param {
                Param::Mandatory(keys) => {
                    f.write_str("mandatory=")?;
                    for (index, key) in keys.iter().enumerate() {
                        if index > 0 {
                            f.write_str(",")?;
                        }
                        match key_name(*key) {
                            Some(name) => f.write_str(name)?,
                            None => write!(f, "key{key}")?,
                        }
                    }
                }
                Param::Alpn(ids) => {
                    f.write_str("alpn=\"")?;
                    for (index, id) in ids.iter().enumerate() {
                        if index > 0 {
                            f.write_str(",")?;
                        }
                        // A comma or a backslash inside an identifier is escaped for the list,
                        // and what that gives once more for the quotes around it.
                        for &byte in id {
                            match byte {
                                b',' => f.write_str("\\\\,")?,
                                b'\\' => f.write_str("\\\\\\\\")?,
                                _ => quoted(f, &[byte])?,
                            }
                        }
                    }
                    f.write_str("\"")?;
                }
                Param::NoDefaultAlpn => f.write_str("no-default-alpn")?,
                Param::Port(port) => write!(f, "port={port}")?,
                Param::Ipv4Hint(hints) => {
                    f.write_str("ipv4hint=")?;
                    list(f, hints)?;
                }
                Param::Ech(config) => write!(f, "ech={}", Base64(config))?,
                Param::Ipv6Hint(hints) => {
                    f.write_str("ipv6hint=")?;
                    list(f, hints)?;
                }
                Param::DohPath(path) => {
                    f.write_str("dohpath=\"")?;
                    quoted(f, path.as_bytes())?;
                    f.write_str("\"")?;
                }
                Param::Unknown { key, value } => {
                    write!(f, "key{key}")?;
                    if !value.is_empty() {
                        f.write_str("=\"")?;
                        quoted(f, value)?;
                        f.write_str("\"")?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// The name of a key in a zone file, where it has one.
fn key_name(key: u16) -> Option<&'static str> {
    Some(match key {
        param::MANDATORY => "mandatory",
        param::ALPN => "alpn",
        param::NO_DEFAULT_ALPN => "no-default-alpn",
        param::PORT => "port",
        param::IPV4HINT => "ipv4hint",
        param::ECH => "ech",
        param::IPV6HINT => "ipv6hint",
        param::DOHPATH => "dohpath",
        _ => return None,
    })
}

/// Writes values with commas between them.
fn list<T: fmt::Display>(f: &mut fmt::Formatter<'_>, values: &[T]) -> fmt::Result {
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            f.write_str(",")?;
        }
        write!(f, "{value}")?;
    }
    Ok(())
}

/// Bytes in base64 with padding (RFC 4648, section 4).
struct Base64<'a>(&'a [u8]);

impl fmt::Display for Base64<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for chunk in self.0.chunks(3) {
            let bits = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
            for index in 0..4 {
                if index <= chunk.len() {
                    write!(f, "{}", ALPHABET[(bits >> (18 - 6 * index) & 0x3f) as usize] as char)?;
                } else {
                    f.write_str("=")?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn read(data: &[u8]) -> Result<Svcb> {
        let mut reader = Reader::new(data);
        Svcb::read(&mut reader)
    }

    fn written(svcb: &Svcb) -> Result<Vec<u8>> {
        let mut writer = Writer::new();
        svcb.write(&mut writer)?;
        Ok(writer.finish())
    }

    /// The test vectors of RFC 9460, appendix D.
    #[test]
    fn the_bindings_of_the_standard_are_read_and_written() {
        let cases: Vec<(Svcb, &[u8], &str)> = vec![
            (Svcb { priority: 0, target: name("foo.example.com"), params: vec![] }, b"\x00\x00\x03foo\x07example\x03com\x00", "0 foo.example.com."),
            (Svcb { priority: 1, target: Name::root(), params: vec![] }, b"\x00\x01\x00", "1 ."),
            (Svcb { priority: 16, target: name("foo.example.com"), params: vec![Param::Port(53)] }, b"\x00\x10\x03foo\x07example\x03com\x00\x00\x03\x00\x02\x00\x35", "16 foo.example.com. port=53"),
            (
                Svcb { priority: 1, target: name("foo.example.com"), params: vec![Param::Unknown { key: 667, value: b"hello".to_vec() }] },
                b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x05hello",
                "1 foo.example.com. key667=\"hello\"",
            ),
            (
                Svcb { priority: 1, target: name("foo.example.com"), params: vec![Param::Unknown { key: 667, value: b"hello\xd2qoo".to_vec() }] },
                b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b\x00\x09hello\xd2qoo",
                "1 foo.example.com. key667=\"hello\\210qoo\"",
            ),
            (
                Svcb { priority: 1, target: name("foo.example.com"), params: vec![Param::Ipv6Hint(vec!["2001:db8::1".parse().unwrap(), "2001:db8::53:1".parse().unwrap()])] },
                b"\x00\x01\x03foo\x07example\x03com\x00\x00\x06\x00\x20\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x53\x00\x01",
                "1 foo.example.com. ipv6hint=2001:db8::1,2001:db8::53:1",
            ),
            (
                Svcb { priority: 1, target: name("example.com"), params: vec![Param::Ipv6Hint(vec!["2001:db8:122:344::192.0.2.33".parse().unwrap()])] },
                b"\x00\x01\x07example\x03com\x00\x00\x06\x00\x10\x20\x01\x0d\xb8\x01\x22\x03\x44\x00\x00\x00\x00\xc0\x00\x02\x21",
                "1 example.com. ipv6hint=2001:db8:122:344::c000:221",
            ),
            (
                Svcb {
                    priority: 16,
                    target: name("foo.example.org"),
                    params: vec![Param::Mandatory(vec![param::ALPN, param::IPV4HINT]), Param::Alpn(vec![b"h2".to_vec(), b"h3-19".to_vec()]), Param::Ipv4Hint(vec!["192.0.2.1".parse().unwrap()])],
                },
                b"\x00\x10\x03foo\x07example\x03org\x00\x00\x00\x00\x04\x00\x01\x00\x04\x00\x01\x00\x09\x02h2\x05h3-19\x00\x04\x00\x04\xc0\x00\x02\x01",
                "16 foo.example.org. mandatory=alpn,ipv4hint alpn=\"h2,h3-19\" ipv4hint=192.0.2.1",
            ),
            (
                Svcb { priority: 16, target: name("foo.example.org"), params: vec![Param::Alpn(vec![b"f\\oo,bar".to_vec(), b"h2".to_vec()])] },
                b"\x00\x10\x03foo\x07example\x03org\x00\x00\x01\x00\x0c\x08f\\oo,bar\x02h2",
                "16 foo.example.org. alpn=\"f\\\\\\\\oo\\\\,bar,h2\"",
            ),
        ];
        for (svcb, bytes, text) in cases {
            assert_eq!(written(&svcb).unwrap(), bytes, "{text}");
            assert_eq!(read(bytes), Ok(svcb.clone()), "{text}");
            assert_eq!(svcb.to_string(), text);
        }
    }

    #[test]
    fn parameters_are_written_in_the_order_of_their_keys() {
        let svcb = Svcb {
            priority: 1,
            target: Name::root(),
            params: vec![Param::Ech(vec![1, 2, 3, 4]), Param::Port(8443), Param::NoDefaultAlpn, Param::Alpn(vec![b"h3".to_vec()]), Param::DohPath("/dns-query{?dns}".to_owned())],
        };
        let bytes = written(&svcb).unwrap();
        assert_eq!(bytes, b"\x00\x01\x00\x00\x01\x00\x03\x02h3\x00\x02\x00\x00\x00\x03\x00\x02\x20\xfb\x00\x05\x00\x04\x01\x02\x03\x04\x00\x07\x00\x10/dns-query{?dns}");
        let back = read(&bytes).unwrap();
        assert_eq!(back.params.iter().map(Param::key).collect::<Vec<_>>(), [1, 2, 3, 5, 7]);
        assert_eq!((back.alpn(), back.port(), back.ech(), back.is_alias()), (&[b"h3".to_vec()][..], Some(8443), Some(&[1, 2, 3, 4][..]), false));
        assert_eq!((back.ipv4_hints().len(), back.ipv6_hints().len(), back.mandatory().len()), (0, 0, 0));
        assert_eq!(svcb.to_string(), "1 . alpn=\"h3\" no-default-alpn port=8443 ech=AQIDBA== dohpath=\"/dns-query{?dns}\"");
    }

    /// The failure cases of RFC 9460, appendix D.3, and what else section 2.2 lays down.
    #[test]
    fn a_binding_that_breaks_the_rules_is_refused() {
        let with = |params: &[u8]| [b"\x00\x01\x00", params].concat();
        // A key twice, keys out of order.
        assert_eq!(read(&with(b"\x00\x03\x00\x02\x00\x35\x00\x03\x00\x02\x00\x36")), Err(Error::Data));
        assert_eq!(read(&with(b"\x00\x03\x00\x02\x00\x35\x00\x01\x00\x03\x02h2")), Err(Error::Data));
        // A mandatory key that is not there, the mandatory key in its own list, the list out of order.
        assert_eq!(read(&with(b"\x00\x00\x00\x02\x00\x01")), Err(Error::Data));
        assert_eq!(read(&with(b"\x00\x00\x00\x02\x00\x00")), Err(Error::Data));
        assert_eq!(read(&with(b"\x00\x00\x00\x04\x00\x03\x00\x01\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x00\x35")), Err(Error::Data));
        // Values that are not what their keys lay down.
        for params in [
            &b"\x00\x00\x00\x00"[..],
            b"\x00\x00\x00\x01\x00",
            b"\x00\x01\x00\x00",
            b"\x00\x01\x00\x01\x00",
            b"\x00\x01\x00\x03\x05h2",
            b"\x00\x02\x00\x01\x00",
            b"\x00\x03\x00\x01\x00",
            b"\x00\x03\x00\x03\x00\x00\x00",
            b"\x00\x04\x00\x00",
            b"\x00\x04\x00\x05\x01\x02\x03\x04\x05",
            b"\x00\x06\x00\x00",
            b"\x00\x06\x00\x04\x01\x02\x03\x04",
            b"\x00\x07\x00\x01\xff",
        ] {
            assert_eq!(read(&with(params)), Err(Error::Data), "{params:02x?}");
        }
        // A parameter cut short, in its head and in its value.
        assert_eq!(read(&with(b"\x00\x03\x00")), Err(Error::Data));
        assert_eq!(read(&with(b"\x00\x03\x00\x02\x00")), Err(Error::Data));
        assert_eq!(read(b"\x00"), Err(Error::Short));
        assert_eq!(read(b"\x00\x01\x03foo"), Err(Error::Short));
    }

    #[test]
    fn a_binding_that_cannot_go_on_the_wire_is_not_written() {
        let svcb = |params: Vec<Param>| Svcb { priority: 1, target: Name::root(), params };
        for params in [
            vec![Param::Port(1), Param::Port(2)],
            vec![Param::Mandatory(vec![param::PORT])],
            vec![Param::Mandatory(vec![]), Param::Port(1)],
            vec![Param::Mandatory(vec![param::PORT, param::ALPN]), Param::Port(1), Param::Alpn(vec![b"h2".to_vec()])],
            vec![Param::Mandatory(vec![param::MANDATORY])],
            vec![Param::Alpn(vec![])],
            vec![Param::Alpn(vec![vec![]])],
            vec![Param::Alpn(vec![vec![b'a'; 256]])],
            vec![Param::Ipv4Hint(vec![])],
            vec![Param::Ipv6Hint(vec![])],
            vec![Param::Unknown { key: param::PORT, value: vec![0, 53] }],
        ] {
            assert_eq!(written(&svcb(params.clone())), Err(Error::Data), "{params:?}");
        }
        assert_eq!(written(&svcb(vec![Param::Unknown { key: 8, value: vec![0; 65_536] }])), Err(Error::TooLong));
    }

    #[test]
    fn bytes_are_written_in_base64() {
        for (bytes, text) in [(&b""[..], ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"foob", "Zm9vYg=="), (b"fooba", "Zm9vYmE="), (b"foobar", "Zm9vYmFy"), (b"\xfb\xff", "+/8=")] {
            assert_eq!(Base64(bytes).to_string(), text);
        }
    }
}
