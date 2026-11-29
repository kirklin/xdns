//! Records and their data (RFC 1035, sections 3.2 to 3.4; RFC 3596; RFC 2782).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::read::Reader;
use crate::write::Writer;
use crate::{Class, Error, Name, Result, Svcb, Type};

/// A record: what a name has of one type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The name the record belongs to.
    pub name: Name,
    /// The class of the record.
    pub class: Class,
    /// For how many seconds the record may be kept.
    pub ttl: u32,
    /// What the record says.
    pub data: Data,
}

impl Record {
    /// A record of the Internet class.
    ///
    /// ```
    /// use xdns_wire::{Data, Record, Type};
    /// let record = Record::new("example.com".parse().unwrap(), 300, Data::A("192.0.2.1".parse().unwrap()));
    /// assert_eq!(record.kind(), Type::A);
    /// assert_eq!(record.to_string(), "example.com. 300 IN A 192.0.2.1");
    /// ```
    pub fn new(name: Name, ttl: u32, data: Data) -> Record {
        Record { name, class: Class::IN, ttl, data }
    }

    /// The type of the record.
    pub fn kind(&self) -> Type {
        self.data.kind()
    }

    /// Whether the record belongs to the same set as `other`: the records of one name, type
    /// and class, which are kept or left out together.
    pub fn same_set(&self, other: &Record) -> bool {
        self.kind() == other.kind() && self.class == other.class && self.name == other.name
    }

    pub(crate) fn write(&self, writer: &mut Writer) -> Result<()> {
        writer.name(&self.name);
        writer.u16(self.kind().0);
        writer.u16(self.class.0);
        writer.u32(self.ttl);
        let length_at = writer.len();
        writer.u16(0);
        self.data.write(writer)?;
        let length = u16::try_from(writer.len() - length_at - 2).map_err(|_| Error::TooLong)?;
        writer.set_u16(length_at, length);
        Ok(())
    }
}

/// The record as a line of a zone file: name, seconds, class, type, data.
impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {} {} {}", self.name, self.ttl, self.class, self.kind(), self.data)
    }
}

/// What a record says.
///
/// The types a resolver works with are values. Every other type keeps the bytes of its data:
/// no name in such data is compressed (RFC 3597, section 4), so the bytes mean the same in
/// any message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Data {
    /// An IPv4 address.
    A(Ipv4Addr),
    /// An IPv6 address.
    Aaaa(Ipv6Addr),
    /// A name server of the zone.
    Ns(Name),
    /// The name this name is another name for.
    Cname(Name),
    /// A name that the address or name points to.
    Ptr(Name),
    /// The start of a zone.
    Soa(Soa),
    /// A host that takes the mail of the name.
    Mx(Mx),
    /// Text.
    Txt(Txt),
    /// The host and port of a service.
    Srv(Srv),
    /// How to reach a service.
    Svcb(Svcb),
    /// How to reach the HTTPS origin of the name.
    Https(Svcb),
    /// A record of any other type, or of one of the types above in a class that lays its data
    /// out differently, or without data, as the records of an update are.
    Unknown {
        /// The type of the record.
        kind: Type,
        /// The data as it is on the wire.
        data: Vec<u8>,
    },
}

impl Data {
    /// The type of a record with this data.
    pub fn kind(&self) -> Type {
        match self {
            Data::A(_) => Type::A,
            Data::Aaaa(_) => Type::AAAA,
            Data::Ns(_) => Type::NS,
            Data::Cname(_) => Type::CNAME,
            Data::Ptr(_) => Type::PTR,
            Data::Soa(_) => Type::SOA,
            Data::Mx(_) => Type::MX,
            Data::Txt(_) => Type::TXT,
            Data::Srv(_) => Type::SRV,
            Data::Svcb(_) => Type::SVCB,
            Data::Https(_) => Type::HTTPS,
            Data::Unknown { kind, .. } => *kind,
        }
    }

    /// Reads the data of a record. `data` reads the data alone and reaches the whole message
    /// for the names that point back into it.
    ///
    /// No data at all is what an update puts in a record of the class NONE or ANY to say that
    /// a set exists or not, or is to be deleted (RFC 2136, section 2.4 and 2.5): it is kept as
    /// it is there. In any other record, data of a type this library reads has to be what the
    /// type lays down.
    pub(crate) fn read(kind: Type, class: Class, mut data: Reader<'_>) -> Result<Data> {
        // The types of RFC 1035 mean the same in every class; the others are laid down for
        // the Internet class.
        let known = match kind {
            Type::NS | Type::CNAME | Type::PTR | Type::SOA | Type::MX | Type::TXT => true,
            Type::A | Type::AAAA | Type::SRV | Type::SVCB | Type::HTTPS => class == Class::IN,
            _ => false,
        };
        if !known || (data.is_empty() && matches!(class, Class::NONE | Class::ANY)) {
            return Ok(Data::Unknown { kind, data: data.rest().to_vec() });
        }
        let read = match kind {
            Type::A => Data::A(Ipv4Addr::from(data.array::<4>()?)),
            Type::AAAA => Data::Aaaa(Ipv6Addr::from(data.array::<16>()?)),
            Type::NS => Data::Ns(data.name()?),
            Type::CNAME => Data::Cname(data.name()?),
            Type::PTR => Data::Ptr(data.name()?),
            Type::SOA => Data::Soa(Soa { primary: data.name()?, mailbox: data.name()?, serial: data.u32()?, refresh: data.u32()?, retry: data.u32()?, expire: data.u32()?, minimum: data.u32()? }),
            Type::MX => Data::Mx(Mx { preference: data.u16()?, exchange: data.name()? }),
            // One string at least (RFC 1035, section 3.3.14).
            Type::TXT => {
                let mut strings = Vec::new();
                while !data.is_empty() {
                    let len = usize::from(data.u8()?);
                    strings.push(data.take(len)?.to_vec());
                }
                if strings.is_empty() {
                    return Err(Error::Data);
                }
                Data::Txt(Txt(strings))
            }
            Type::SRV => Data::Srv(Srv { priority: data.u16()?, weight: data.u16()?, port: data.u16()?, target: data.name()? }),
            Type::SVCB => Data::Svcb(Svcb::read(&mut data)?),
            Type::HTTPS => Data::Https(Svcb::read(&mut data)?),
            _ => unreachable!("a type that is read as a value"),
        };
        // The data of a record is as long as the record says, to the byte.
        if !data.is_empty() {
            return Err(Error::Data);
        }
        Ok(read)
    }

    pub(crate) fn write(&self, writer: &mut Writer) -> Result<()> {
        match self {
            Data::A(address) => writer.bytes(&address.octets()),
            Data::Aaaa(address) => writer.bytes(&address.octets()),
            Data::Ns(name) | Data::Cname(name) | Data::Ptr(name) => writer.name(name),
            Data::Soa(soa) => {
                writer.name(&soa.primary);
                writer.name(&soa.mailbox);
                for number in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
                    writer.u32(number);
                }
            }
            Data::Mx(mx) => {
                writer.u16(mx.preference);
                writer.name(&mx.exchange);
            }
            Data::Txt(txt) => {
                if txt.0.is_empty() {
                    return Err(Error::Data);
                }
                for string in &txt.0 {
                    writer.u8(u8::try_from(string.len()).map_err(|_| Error::Data)?);
                    writer.bytes(string);
                }
            }
            Data::Srv(srv) => {
                for number in [srv.priority, srv.weight, srv.port] {
                    writer.u16(number);
                }
                // RFC 2782 keeps the target out of compression.
                writer.plain_name(&srv.target);
            }
            Data::Svcb(svcb) | Data::Https(svcb) => svcb.write(writer)?,
            Data::Unknown { data, .. } => writer.bytes(data),
        }
        Ok(())
    }
}

/// The data as a zone file writes it. Data that is kept as bytes is written in the form for
/// unknown types: `\#`, the length, and the bytes in hexadecimal (RFC 3597, section 5).
impl fmt::Display for Data {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Data::A(address) => write!(f, "{address}"),
            Data::Aaaa(address) => write!(f, "{address}"),
            Data::Ns(name) | Data::Cname(name) | Data::Ptr(name) => write!(f, "{name}"),
            Data::Soa(soa) => write!(f, "{} {} {} {} {} {} {}", soa.primary, soa.mailbox, soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
            Data::Mx(mx) => write!(f, "{} {}", mx.preference, mx.exchange),
            Data::Txt(txt) => write!(f, "{txt}"),
            Data::Srv(srv) => write!(f, "{} {} {} {}", srv.priority, srv.weight, srv.port, srv.target),
            Data::Svcb(svcb) | Data::Https(svcb) => write!(f, "{svcb}"),
            Data::Unknown { data, .. } => {
                write!(f, "\\# {}", data.len())?;
                if !data.is_empty() {
                    f.write_str(" ")?;
                }
                data.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }
    }
}

/// The start of a zone: who keeps it and how long what it says holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    /// The name server the zone is first kept on.
    pub primary: Name,
    /// The mailbox of whoever keeps the zone, its first label the part before the at sign.
    pub mailbox: Name,
    /// The version of the zone.
    pub serial: u32,
    /// After how many seconds a copy of the zone asks whether it has changed.
    pub refresh: u32,
    /// After how many seconds a copy asks again when it got no answer.
    pub retry: u32,
    /// After how many seconds without an answer a copy stops answering.
    pub expire: u32,
    /// For how many seconds at most the answer that a name or a type does not exist may be
    /// kept (RFC 2308).
    pub minimum: u32,
}

/// A host that takes the mail of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mx {
    /// The lower, the sooner the host is tried.
    pub preference: u16,
    /// The name of the host.
    pub exchange: Name,
}

/// The host and port of a service (RFC 2782).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srv {
    /// The lower, the sooner the host is tried.
    pub priority: u16,
    /// The share of the clients that a host gets among those of its priority.
    pub weight: u16,
    /// The port of the service.
    pub port: u16,
    /// The name of the host; the root says that the service is not offered.
    pub target: Name,
}

/// The strings of a text record, each of at most 255 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Txt(pub Vec<Vec<u8>>);

impl Txt {
    /// Text as a record carries it: cut into strings of at most 255 bytes.
    ///
    /// ```
    /// use xdns_wire::Txt;
    /// let txt = Txt::new(&[b'a'; 300]);
    /// assert_eq!(txt.0.iter().map(Vec::len).collect::<Vec<_>>(), [255, 45]);
    /// assert_eq!(txt.joined(), [b'a'; 300]);
    /// ```
    pub fn new(text: &[u8]) -> Txt {
        if text.is_empty() {
            return Txt(vec![Vec::new()]);
        }
        Txt(text.chunks(255).map(<[u8]>::to_vec).collect())
    }

    /// The strings one behind another, as most uses of a text record read them.
    pub fn joined(&self) -> Vec<u8> {
        self.0.concat()
    }
}

/// The strings in quotes with a space between them: a quote and a backslash behind a
/// backslash, and every byte that is not printable ASCII as a backslash and its value in three
/// digits.
impl fmt::Display for Txt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, string) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            f.write_str("\"")?;
            quoted(f, string)?;
            f.write_str("\"")?;
        }
        Ok(())
    }
}

/// Writes bytes as they stand between quotes in a zone file.
pub(crate) fn quoted(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for &byte in bytes {
        match byte {
            b'"' | b'\\' => write!(f, "\\{}", byte as char)?,
            0x20..=0x7e => write!(f, "{}", byte as char)?,
            _ => write!(f, "\\{byte:03}")?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    /// The data, read as a record of a message has it: behind the header, which the names of
    /// the message do not point into.
    fn read(kind: Type, class: Class, data: &[u8]) -> Result<Data> {
        let message = [&[0u8; crate::HEADER_LEN][..], data].concat();
        let mut reader = Reader::new(&message);
        reader.take(crate::HEADER_LEN).unwrap();
        Data::read(kind, class, reader.part(data.len()).unwrap())
    }

    /// The data, written as a record of a message has it: behind the header.
    fn written(data: &Data) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.bytes(&[0; crate::HEADER_LEN]);
        data.write(&mut writer).unwrap();
        writer.finish().split_off(crate::HEADER_LEN)
    }

    #[test]
    fn each_type_is_read_and_written() {
        let cases: Vec<(Data, &[u8], &str)> = vec![
            (Data::A("192.0.2.1".parse().unwrap()), b"\xc0\x00\x02\x01", "192.0.2.1"),
            (Data::Aaaa("2001:db8::1".parse().unwrap()), b"\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01", "2001:db8::1"),
            (Data::Ns(name("ns.example")), b"\x02ns\x07example\x00", "ns.example."),
            (Data::Cname(name("b.example")), b"\x01b\x07example\x00", "b.example."),
            (Data::Ptr(name("host.example")), b"\x04host\x07example\x00", "host.example."),
            (
                Data::Soa(Soa { primary: name("ns.example"), mailbox: name("admin.example"), serial: 2026112801, refresh: 7200, retry: 3600, expire: 1209600, minimum: 300 }),
                b"\x02ns\x07example\x00\x05admin\xc0\x0f\x78\xc4\x07\x21\x00\x00\x1c\x20\x00\x00\x0e\x10\x00\x12\x75\x00\x00\x00\x01\x2c",
                "ns.example. admin.example. 2026112801 7200 3600 1209600 300",
            ),
            (Data::Mx(Mx { preference: 10, exchange: name("mail.example") }), b"\x00\x0a\x04mail\x07example\x00", "10 mail.example."),
            (Data::Txt(Txt(vec![b"v=spf1 -all".to_vec(), b"a\"b\\\x07".to_vec()])), b"\x0bv=spf1 -all\x05a\"b\\\x07", r#""v=spf1 -all" "a\"b\\\007""#),
            (Data::Srv(Srv { priority: 1, weight: 2, port: 443, target: name("host.example") }), b"\x00\x01\x00\x02\x01\xbb\x04host\x07example\x00", "1 2 443 host.example."),
            (Data::Unknown { kind: Type(65280), data: vec![0xde, 0xad] }, b"\xde\xad", r"\# 2 dead"),
            (Data::Unknown { kind: Type(65280), data: Vec::new() }, b"", r"\# 0"),
        ];
        for (data, bytes, text) in cases {
            assert_eq!(written(&data), bytes, "{data:?}");
            assert_eq!(read(data.kind(), Class::IN, bytes), Ok(data.clone()), "{data:?}");
            assert_eq!(data.to_string(), text);
        }
    }

    #[test]
    fn data_is_as_long_as_its_type_lays_down() {
        assert_eq!(read(Type::A, Class::IN, b"\x01\x02\x03"), Err(Error::Short));
        assert_eq!(read(Type::A, Class::IN, b"\x01\x02\x03\x04\x05"), Err(Error::Data));
        assert_eq!(read(Type::AAAA, Class::IN, &[0; 15]), Err(Error::Short));
        assert_eq!(read(Type::MX, Class::IN, b"\x00\x0a\x04mail\x00\x00"), Err(Error::Data));
        assert_eq!(read(Type::TXT, Class::IN, b"\x05abc"), Err(Error::Short));
        assert_eq!(read(Type::SRV, Class::IN, b"\x00\x01\x00\x02"), Err(Error::Short));
        assert_eq!(read(Type::SOA, Class::IN, b"\x00\x00\x00\x00\x00\x01"), Err(Error::Short));
    }

    #[test]
    fn no_data_is_what_an_update_says_and_nothing_else() {
        // That a set exists or is to be deleted, and that it does not exist.
        for class in [Class::ANY, Class::NONE] {
            assert_eq!(read(Type::A, class, b""), Ok(Data::Unknown { kind: Type::A, data: Vec::new() }), "{class}");
            assert_eq!(read(Type::TXT, class, b""), Ok(Data::Unknown { kind: Type::TXT, data: Vec::new() }), "{class}");
        }
        // In a record of the Internet, a type that has data has some.
        assert_eq!(read(Type::A, Class::IN, b""), Err(Error::Short));
        assert_eq!(read(Type::CNAME, Class::IN, b""), Err(Error::Short));
        assert_eq!(read(Type::TXT, Class::IN, b""), Err(Error::Data));
        assert_eq!(read(Type(65280), Class::IN, b""), Ok(Data::Unknown { kind: Type(65280), data: Vec::new() }));
    }

    #[test]
    fn a_class_that_lays_data_out_differently_keeps_bytes() {
        // An address record of Chaosnet is a name and a number.
        let chaos = b"\x02mi\x00\x01\x02";
        assert_eq!(read(Type::A, Class::CH, chaos), Ok(Data::Unknown { kind: Type::A, data: chaos.to_vec() }));
        // The version a server gives of itself is text in any class.
        assert_eq!(read(Type::TXT, Class::CH, b"\x059.9.9"), Ok(Data::Txt(Txt(vec![b"9.9.9".to_vec()]))));
    }

    #[test]
    fn text_that_cannot_go_on_the_wire_is_refused() {
        let mut writer = Writer::new();
        assert_eq!(Data::Txt(Txt(Vec::new())).write(&mut writer), Err(Error::Data));
        assert_eq!(Data::Txt(Txt(vec![vec![0; 256]])).write(&mut writer), Err(Error::Data));
        assert_eq!(Txt::new(b"").0, vec![Vec::<u8>::new()]);
        assert_eq!(written(&Data::Txt(Txt::new(b""))), b"\x00");
    }

    #[test]
    fn a_record_carries_the_length_of_its_data() {
        let record = Record::new(name("example.com"), 300, Data::Mx(Mx { preference: 10, exchange: name("mail.example.com") }));
        let mut writer = Writer::new();
        record.write(&mut writer).unwrap();
        assert_eq!(writer.finish(), b"\x07example\x03com\x00\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x09\x00\x0a\x04mail\xc0\x00");
        assert_eq!(record.to_string(), "example.com. 300 IN MX 10 mail.example.com.");
        let other = Record::new(name("EXAMPLE.com"), 60, Data::Mx(Mx { preference: 20, exchange: name("b") }));
        assert!(record.same_set(&other));
        assert!(!record.same_set(&Record { class: Class::CH, ..other.clone() }));
        assert!(!record.same_set(&Record::new(name("example.com"), 60, Data::Ns(name("b")))));
        let long = Record::new(name("a"), 0, Data::Unknown { kind: Type(65280), data: vec![0; 65_536] });
        assert_eq!(long.write(&mut Writer::new()), Err(Error::TooLong));
    }
}
