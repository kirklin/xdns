//! EDNS: what the OPT record of a message carries (RFC 6891), and the options this crate reads
//! as values: cookies (RFC 7873), the client's subnet (RFC 7871), keeping a connection (RFC
//! 7828), padding (RFC 7830) and extended errors (RFC 8914).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::read::Reader;
use crate::write::Writer;
use crate::{Error, Result, Type};

/// The codes of the options.
pub mod option {
    /// The subnet of the client a resolver asks for.
    pub const CLIENT_SUBNET: u16 = 8;
    /// The cookies of client and server.
    pub const COOKIE: u16 = 10;
    /// How long the server keeps an idle connection.
    pub const KEEPALIVE: u16 = 11;
    /// Bytes that make the message longer.
    pub const PADDING: u16 = 12;
    /// More about why a response is what it is.
    pub const EXTENDED_ERROR: u16 = 15;
}

/// The codes of extended errors.
pub mod ede {
    /// An error that has no code of its own.
    pub const OTHER: u16 = 0;
    /// The answer is one that had run out and was kept.
    pub const STALE_ANSWER: u16 = 3;
    /// The answer is not the one of the zone: the resolver put its own in its place.
    pub const FORGED_ANSWER: u16 = 4;
    /// The signatures of the answer do not hold.
    pub const DNSSEC_BOGUS: u16 = 6;
    /// The failure is one the resolver had kept.
    pub const CACHED_ERROR: u16 = 13;
    /// The server is not yet ready to answer.
    pub const NOT_READY: u16 = 14;
    /// The operator of the server does not answer for this name.
    pub const BLOCKED: u16 = 15;
    /// Someone outside made the operator of the server not answer for this name.
    pub const CENSORED: u16 = 16;
    /// The client asked the server not to answer for names like this.
    pub const FILTERED: u16 = 17;
    /// The client may not ask this server.
    pub const PROHIBITED: u16 = 18;
    /// The answer that the name does not exist is one that had run out and was kept.
    pub const STALE_NXDOMAIN_ANSWER: u16 = 19;
    /// The server is not authoritative and does not look further.
    pub const NOT_AUTHORITATIVE: u16 = 20;
    /// The server does not carry out what was asked.
    pub const NOT_SUPPORTED: u16 = 21;
    /// No server of the zone could be reached.
    pub const NO_REACHABLE_AUTHORITY: u16 = 22;
    /// The network between the resolver and a server of the zone failed.
    pub const NETWORK_ERROR: u16 = 23;
    /// The data of the zone is not valid.
    pub const INVALID_DATA: u16 = 24;
}

/// What the OPT record of a message says about its sender and carries in options. The upper
/// bits of the response code, which the record carries too, are part of
/// [`Message::rcode`](crate::Message::rcode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    /// The longest UDP message the sender takes.
    pub udp_size: u16,
    /// The version of EDNS; zero is the only one there is.
    pub version: u8,
    /// The sender wants the signatures of what it asks for.
    pub dnssec_ok: bool,
    /// The options, in the order of the wire.
    pub options: Vec<EdnsOption>,
}

/// A sender that takes UDP messages of up to 1232 bytes, which pass every path of the
/// Internet in one piece.
impl Default for Edns {
    fn default() -> Edns {
        Edns { udp_size: 1232, version: 0, dnssec_ok: false, options: Vec::new() }
    }
}

/// One option of an OPT record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EdnsOption {
    /// The cookie of the client, and the one the server gave it, of 8 to 32 bytes, or none
    /// where the client has none yet.
    Cookie {
        /// What the client chose for this server.
        client: [u8; 8],
        /// What the server gave the client.
        server: Vec<u8>,
    },
    /// The network of the client that a resolver asks for.
    ClientSubnet {
        /// The address of the network; the bits beyond `source` are zero.
        address: IpAddr,
        /// How many bits of the address the sender of the query gives.
        source: u8,
        /// How many bits of the address the answer holds for; zero in a query.
        scope: u8,
    },
    /// For how many tenths of a second the server keeps an idle connection; nothing in a
    /// query, which asks.
    KeepAlive(Option<u16>),
    /// So many bytes of zero.
    Padding(u16),
    /// More about why a response is what it is.
    ExtendedError {
        /// What kind of error; [`ede`] names the kinds.
        code: u16,
        /// Words for a person to read.
        text: String,
    },
    /// An option of any other code.
    Unknown {
        /// The code.
        code: u16,
        /// The data as it is on the wire.
        data: Vec<u8>,
    },
}

impl EdnsOption {
    /// The code of the option.
    pub fn code(&self) -> u16 {
        match self {
            EdnsOption::Cookie { .. } => option::COOKIE,
            EdnsOption::ClientSubnet { .. } => option::CLIENT_SUBNET,
            EdnsOption::KeepAlive(_) => option::KEEPALIVE,
            EdnsOption::Padding(_) => option::PADDING,
            EdnsOption::ExtendedError { .. } => option::EXTENDED_ERROR,
            EdnsOption::Unknown { code, .. } => *code,
        }
    }

    /// Reads the data of an option, which is all of `data`.
    fn read(code: u16, mut data: Reader<'_>) -> Result<EdnsOption> {
        let edns = |_| Error::Edns;
        Ok(match code {
            option::COOKIE => {
                let client = data.array::<8>().map_err(edns)?;
                let server = data.rest().to_vec();
                if !(server.is_empty() || (8..=32).contains(&server.len())) {
                    return Err(Error::Edns);
                }
                EdnsOption::Cookie { client, server }
            }
            option::CLIENT_SUBNET => {
                let (family, source, scope) = (data.u16().map_err(edns)?, data.u8().map_err(edns)?, data.u8().map_err(edns)?);
                let bits: u8 = match family {
                    1 => 32,
                    2 => 128,
                    _ => return Err(Error::Edns),
                };
                let given = data.rest();
                // As many bytes as hold the bits the sender gives, and no more.
                if source > bits || scope > bits || given.len() != usize::from(source).div_ceil(8) {
                    return Err(Error::Edns);
                }
                let mut octets = [0u8; 16];
                octets[..given.len()].copy_from_slice(given);
                mask(&mut octets, source);
                let address = if family == 1 { IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])) } else { IpAddr::V6(Ipv6Addr::from(octets)) };
                EdnsOption::ClientSubnet { address, source, scope }
            }
            option::KEEPALIVE => match data.left() {
                0 => EdnsOption::KeepAlive(None),
                2 => EdnsOption::KeepAlive(Some(data.u16()?)),
                _ => return Err(Error::Edns),
            },
            option::PADDING => EdnsOption::Padding(data.rest().len() as u16),
            option::EXTENDED_ERROR => {
                let code = data.u16().map_err(edns)?;
                // The words are for a person: bytes that are no UTF-8 are replaced, and the
                // zero some senders end the words with is left out.
                let text = String::from_utf8_lossy(data.rest()).trim_end_matches('\0').to_owned();
                EdnsOption::ExtendedError { code, text }
            }
            _ => EdnsOption::Unknown { code, data: data.rest().to_vec() },
        })
    }

    /// Writes the data of the option.
    fn write(&self, writer: &mut Writer) -> Result<()> {
        match self {
            EdnsOption::Cookie { client, server } => {
                if !(server.is_empty() || (8..=32).contains(&server.len())) {
                    return Err(Error::Edns);
                }
                writer.bytes(client);
                writer.bytes(server);
            }
            EdnsOption::ClientSubnet { address, source, scope } => {
                let (family, bits, mut octets) = match address {
                    IpAddr::V4(address) => {
                        let mut octets = [0u8; 16];
                        octets[..4].copy_from_slice(&address.octets());
                        (1u16, 32u8, octets)
                    }
                    IpAddr::V6(address) => (2, 128, address.octets()),
                };
                if *source > bits || *scope > bits {
                    return Err(Error::Edns);
                }
                mask(&mut octets, *source);
                writer.u16(family);
                writer.u8(*source);
                writer.u8(*scope);
                writer.bytes(&octets[..usize::from(*source).div_ceil(8)]);
            }
            EdnsOption::KeepAlive(timeout) => {
                if let Some(timeout) = timeout {
                    writer.u16(*timeout);
                }
            }
            EdnsOption::Padding(len) => (0..*len).for_each(|_| writer.u8(0)),
            EdnsOption::ExtendedError { code, text } => {
                writer.u16(*code);
                writer.bytes(text.as_bytes());
            }
            EdnsOption::Unknown { code, data } => {
                // A code that has a variant of its own is written through that variant, which
                // checks its data.
                if matches!(*code, option::COOKIE | option::CLIENT_SUBNET | option::KEEPALIVE | option::PADDING | option::EXTENDED_ERROR) {
                    return Err(Error::Edns);
                }
                writer.bytes(data);
            }
        }
        Ok(())
    }
}

/// Sets the bits of an address beyond its first `bits` to zero.
fn mask(octets: &mut [u8; 16], bits: u8) {
    let bits = usize::from(bits);
    for (index, octet) in octets.iter_mut().enumerate() {
        let keep = bits.saturating_sub(index * 8).min(8);
        *octet &= !(0xffu16 >> keep) as u8;
    }
}

impl Edns {
    /// The first option of a code.
    pub fn option(&self, code: u16) -> Option<&EdnsOption> {
        self.options.iter().find(|option| option.code() == code)
    }

    /// The cookie of the server, where the record carries one.
    pub fn server_cookie(&self) -> Option<&[u8]> {
        match self.option(option::COOKIE) {
            Some(EdnsOption::Cookie { server, .. }) if !server.is_empty() => Some(server),
            _ => None,
        }
    }

    /// The extended errors of the record: code and words.
    pub fn extended_errors(&self) -> impl Iterator<Item = (u16, &str)> {
        self.options.iter().filter_map(|option| match option {
            EdnsOption::ExtendedError { code, text } => Some((*code, text.as_str())),
            _ => None,
        })
    }

    /// Reads what follows the name and type of an OPT record: the class that is a size, the
    /// seconds that are flags, and the options. Returns the upper eight bits of the response
    /// code with it.
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<(Edns, u8)> {
        let udp_size = reader.u16()?;
        let [upper, version, flags, _] = reader.array::<4>()?;
        let length = usize::from(reader.u16()?);
        let mut data = reader.part(length)?;
        let mut options = Vec::new();
        while !data.is_empty() {
            let (code, length) = (data.u16().map_err(|_| Error::Edns)?, usize::from(data.u16().map_err(|_| Error::Edns)?));
            options.push(EdnsOption::read(code, data.part(length).map_err(|_| Error::Edns)?)?);
        }
        Ok((Edns { udp_size, version, dnssec_ok: flags & 0x80 != 0, options }, upper))
    }

    /// Writes the OPT record, with the upper eight bits of the response code.
    pub(crate) fn write(&self, writer: &mut Writer, upper: u8) -> Result<()> {
        writer.u8(0);
        writer.u16(Type::OPT.0);
        writer.u16(self.udp_size);
        writer.bytes(&[upper, self.version, if self.dnssec_ok { 0x80 } else { 0 }, 0]);
        let length_at = writer.len();
        writer.u16(0);
        for option in &self.options {
            writer.u16(option.code());
            let option_at = writer.len();
            writer.u16(0);
            option.write(writer)?;
            let length = u16::try_from(writer.len() - option_at - 2).map_err(|_| Error::TooLong)?;
            writer.set_u16(option_at, length);
        }
        let length = u16::try_from(writer.len() - length_at - 2).map_err(|_| Error::TooLong)?;
        writer.set_u16(length_at, length);
        Ok(())
    }

    /// How many bytes the OPT record is on the wire.
    pub(crate) fn wire_len(&self) -> Result<usize> {
        let mut writer = Writer::new();
        self.write(&mut writer, 0)?;
        Ok(writer.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8]) -> Result<(Edns, u8)> {
        let mut reader = Reader::new(bytes);
        let read = Edns::read(&mut reader)?;
        assert!(reader.is_empty());
        Ok(read)
    }

    fn written(edns: &Edns, upper: u8) -> Result<Vec<u8>> {
        let mut writer = Writer::new();
        edns.write(&mut writer, upper)?;
        let bytes = writer.finish();
        // The root name and the type come first.
        assert_eq!(&bytes[..3], [0, 0, 41]);
        Ok(bytes[3..].to_vec())
    }

    fn with(options: Vec<EdnsOption>) -> Edns {
        Edns { options, ..Edns::default() }
    }

    #[test]
    fn the_record_carries_size_version_flags_and_the_upper_bits_of_the_code() {
        let edns = Edns { udp_size: 4096, version: 0, dnssec_ok: true, options: Vec::new() };
        let bytes = written(&edns, 1).unwrap();
        assert_eq!(bytes, b"\x10\x00\x01\x00\x80\x00\x00\x00");
        assert_eq!(read(&bytes), Ok((edns.clone(), 1)));
        assert_eq!(edns.wire_len(), Ok(11));
        assert_eq!(written(&Edns::default(), 0).unwrap(), b"\x04\xd0\x00\x00\x00\x00\x00\x00");
        // The record cut short, an option cut short, an option longer than the record.
        assert_eq!(read(b"\x04\xd0\x00\x00\x00\x00\x00\x04\x00\x0c"), Err(Error::Short));
        assert_eq!(read(b"\x04\xd0\x00\x00\x00\x00\x00"), Err(Error::Short));
        assert_eq!(read(b"\x04\xd0\x00\x00\x00\x00\x00\x03\x00\x0c\x00"), Err(Error::Edns));
        assert_eq!(read(b"\x04\xd0\x00\x00\x00\x00\x00\x04\x00\x0c\x00\x05"), Err(Error::Edns));
    }

    #[test]
    fn each_option_is_read_and_written() {
        let cases: Vec<(EdnsOption, &[u8])> = vec![
            (EdnsOption::Cookie { client: *b"12345678", server: Vec::new() }, b"\x00\x0a\x00\x0812345678"),
            (EdnsOption::Cookie { client: *b"12345678", server: b"abcdefgh".to_vec() }, b"\x00\x0a\x00\x1012345678abcdefgh"),
            (EdnsOption::ClientSubnet { address: "192.0.2.0".parse().unwrap(), source: 24, scope: 0 }, b"\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02"),
            (EdnsOption::ClientSubnet { address: "2001:db8::".parse().unwrap(), source: 33, scope: 40 }, b"\x00\x08\x00\x09\x00\x02\x21\x28\x20\x01\x0d\xb8\x00"),
            (EdnsOption::ClientSubnet { address: "0.0.0.0".parse().unwrap(), source: 0, scope: 0 }, b"\x00\x08\x00\x04\x00\x01\x00\x00"),
            (EdnsOption::KeepAlive(None), b"\x00\x0b\x00\x00"),
            (EdnsOption::KeepAlive(Some(300)), b"\x00\x0b\x00\x02\x01\x2c"),
            (EdnsOption::Padding(3), b"\x00\x0c\x00\x03\x00\x00\x00"),
            (EdnsOption::ExtendedError { code: ede::STALE_ANSWER, text: "kept".to_owned() }, b"\x00\x0f\x00\x06\x00\x03kept"),
            (EdnsOption::ExtendedError { code: ede::BLOCKED, text: String::new() }, b"\x00\x0f\x00\x02\x00\x0f"),
            (EdnsOption::Unknown { code: 3, data: b"ns1".to_vec() }, b"\x00\x03\x00\x03ns1"),
        ];
        for (option, bytes) in cases {
            let edns = with(vec![option.clone()]);
            let all = [&b"\x04\xd0\x00\x00\x00\x00"[..], &(bytes.len() as u16).to_be_bytes(), bytes].concat();
            assert_eq!(written(&edns, 0).unwrap(), all, "{option:?}");
            assert_eq!(read(&all), Ok((edns, 0)), "{option:?}");
        }
    }

    #[test]
    fn bits_beyond_the_prefix_of_a_subnet_are_zero() {
        let edns = with(vec![EdnsOption::ClientSubnet { address: "192.0.2.255".parse().unwrap(), source: 25, scope: 0 }]);
        assert_eq!(&written(&edns, 0).unwrap()[8..], b"\x00\x08\x00\x08\x00\x01\x19\x00\xc0\x00\x02\x80");
        let (read, _) = read(b"\x04\xd0\x00\x00\x00\x00\x00\x0c\x00\x08\x00\x08\x00\x01\x19\x00\xc0\x00\x02\xff").unwrap();
        assert_eq!(read.options, [EdnsOption::ClientSubnet { address: "192.0.2.128".parse().unwrap(), source: 25, scope: 0 }]);
    }

    #[test]
    fn an_option_that_is_not_what_its_code_lays_down_is_refused() {
        let option = |bytes: &[u8]| read(&[&b"\x04\xd0\x00\x00\x00\x00"[..], &(bytes.len() as u16).to_be_bytes(), bytes].concat());
        for bytes in [
            &b"\x00\x0a\x00\x071234567"[..],
            b"\x00\x0a\x00\x0f12345678abcdefg",
            &[&b"\x00\x0a\x00\x29"[..], &[0; 41]].concat(),
            b"\x00\x08\x00\x03\x00\x01\x18",
            b"\x00\x08\x00\x07\x00\x03\x18\x00\xc0\x00\x02",
            b"\x00\x08\x00\x08\x00\x01\x18\x00\xc0\x00\x02\x00",
            b"\x00\x08\x00\x06\x00\x01\x18\x00\xc0\x00",
            b"\x00\x08\x00\x09\x00\x01\x21\x00\xc0\x00\x02\x00\x00",
            b"\x00\x08\x00\x07\x00\x01\x18\x21\xc0\x00\x02",
            b"\x00\x0b\x00\x01\x00",
            b"\x00\x0b\x00\x03\x00\x00\x00",
            b"\x00\x0f\x00\x01\x00",
        ] {
            assert_eq!(option(bytes), Err(Error::Edns), "{bytes:02x?}");
        }
        for unwritable in [
            EdnsOption::Cookie { client: [0; 8], server: vec![0; 7] },
            EdnsOption::Cookie { client: [0; 8], server: vec![0; 33] },
            EdnsOption::ClientSubnet { address: "192.0.2.0".parse().unwrap(), source: 33, scope: 0 },
            EdnsOption::ClientSubnet { address: "2001:db8::".parse().unwrap(), source: 0, scope: 129 },
            EdnsOption::Unknown { code: option::COOKIE, data: vec![0; 8] },
        ] {
            assert_eq!(written(&with(vec![unwritable.clone()]), 0), Err(Error::Edns), "{unwritable:?}");
        }
        assert_eq!(written(&with(vec![EdnsOption::Unknown { code: 3, data: vec![0; 65_536] }]), 0), Err(Error::TooLong));
        assert_eq!(written(&with(vec![EdnsOption::Padding(65_535)]), 0), Err(Error::TooLong));
    }

    #[test]
    fn words_of_an_error_are_read_whatever_bytes_they_are() {
        let (read, _) = read(b"\x04\xd0\x00\x00\x00\x00\x00\x0b\x00\x0f\x00\x07\x00\x17no\xff!\x00").unwrap();
        assert_eq!(read.extended_errors().collect::<Vec<_>>(), [(ede::NETWORK_ERROR, "no\u{fffd}!")]);
        assert_eq!(read.server_cookie(), None);
        let cookies = with(vec![EdnsOption::Padding(1), EdnsOption::Cookie { client: [1; 8], server: vec![2; 8] }]);
        assert_eq!((cookies.server_cookie(), cookies.option(option::PADDING)), (Some(&[2u8; 8][..]), Some(&EdnsOption::Padding(1))));
        assert_eq!(with(vec![EdnsOption::Cookie { client: [1; 8], server: Vec::new() }]).server_cookie(), None);
    }
}
