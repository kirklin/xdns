//! The numbers of record types, classes, response codes and operations, with their names.

use std::fmt;
use std::str::FromStr;

use crate::Error;

/// Declares a number with names for some of its values. It is written as its name where it
/// has one and as `prefix` and the number otherwise, and read back from either.
macro_rules! numbers {
    ($(#[$meta:meta])* $name:ident($inner:ty), $prefix:literal { $($(#[$doc:meta])* $constant:ident = $value:literal => $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub $inner);

        impl $name {
            $($(#[$doc])* pub const $constant: $name = $name($value);)*

            /// The name of the value, where it has one.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some($text),)*
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.name() {
                    Some(name) => f.write_str(name),
                    None => write!(f, concat!($prefix, "{}"), self.0),
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(text: &str) -> Result<$name, Error> {
                $(if text.eq_ignore_ascii_case($text) {
                    return Ok($name($value));
                })*
                let digits = text.get(..$prefix.len()).filter(|prefix| prefix.eq_ignore_ascii_case($prefix)).map(|_| &text[$prefix.len()..]).ok_or(Error::Text)?;
                if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(Error::Text);
                }
                digits.parse().map($name).map_err(|_| Error::Text)
            }
        }

        impl From<$inner> for $name {
            fn from(value: $inner) -> $name {
                $name(value)
            }
        }

        impl From<$name> for $inner {
            fn from(value: $name) -> $inner {
                value.0
            }
        }
    };
}

numbers! {
    /// The type of a record, or what a question asks for. One without a name is written
    /// `TYPE` and its number (RFC 3597).
    ///
    /// ```
    /// use xdns_wire::Type;
    /// assert_eq!(Type::AAAA.to_string(), "AAAA");
    /// assert_eq!("https".parse(), Ok(Type::HTTPS));
    /// assert_eq!("TYPE65280".parse(), Ok(Type(65280)));
    /// ```
    Type(u16), "TYPE" {
        /// An IPv4 address.
        A = 1 => "A",
        /// A name server of a zone.
        NS = 2 => "NS",
        /// The name that a name is another name for.
        CNAME = 5 => "CNAME",
        /// The start of a zone.
        SOA = 6 => "SOA",
        /// A name that an address or another name points to.
        PTR = 12 => "PTR",
        /// What kind of machine a host is.
        HINFO = 13 => "HINFO",
        /// A host that takes the mail of a name.
        MX = 15 => "MX",
        /// Text.
        TXT = 16 => "TXT",
        /// An IPv6 address.
        AAAA = 28 => "AAAA",
        /// The host and port of a service.
        SRV = 33 => "SRV",
        /// A rule that rewrites a name into the next thing to ask for.
        NAPTR = 35 => "NAPTR",
        /// The name that a whole tree of names is another name for.
        DNAME = 39 => "DNAME",
        /// The record that carries EDNS; no data of a zone.
        OPT = 41 => "OPT",
        /// The digest of a key that signs a child zone.
        DS = 43 => "DS",
        /// The fingerprint of an SSH host key.
        SSHFP = 44 => "SSHFP",
        /// The signature over a set of records.
        RRSIG = 46 => "RRSIG",
        /// The next name of a signed zone, and the types the name has.
        NSEC = 47 => "NSEC",
        /// A key that signs a zone.
        DNSKEY = 48 => "DNSKEY",
        /// The hashed next name of a signed zone.
        NSEC3 = 50 => "NSEC3",
        /// The parameters of the hashes of a signed zone.
        NSEC3PARAM = 51 => "NSEC3PARAM",
        /// The certificate or key a TLS server of a name presents.
        TLSA = 52 => "TLSA",
        /// How to reach a service: where, by which protocols, with which keys.
        SVCB = 64 => "SVCB",
        /// How to reach the HTTPS origin of a name.
        HTTPS = 65 => "HTTPS",
        /// A zone transfer of what changed; only asked for.
        IXFR = 251 => "IXFR",
        /// A zone transfer; only asked for.
        AXFR = 252 => "AXFR",
        /// Every type; only asked for.
        ANY = 255 => "ANY",
        /// Who may issue certificates for a name.
        CAA = 257 => "CAA",
    }
}

numbers! {
    /// The class of a record. One without a name is written `CLASS` and its number.
    Class(u16), "CLASS" {
        /// The Internet.
        IN = 1 => "IN",
        /// Chaosnet, which servers answer about themselves in.
        CH = 3 => "CH",
        /// Hesiod.
        HS = 4 => "HS",
        /// No class; only in updates.
        NONE = 254 => "NONE",
        /// Every class; only asked for.
        ANY = 255 => "ANY",
    }
}

numbers! {
    /// How a server answered: the four bits of the header together with the eight bits that
    /// the OPT record carries above them. One without a name is written `RCODE` and its
    /// number.
    Rcode(u16), "RCODE" {
        /// The query was answered.
        NOERROR = 0 => "NOERROR",
        /// The server could not read the query.
        FORMERR = 1 => "FORMERR",
        /// The server failed to answer.
        SERVFAIL = 2 => "SERVFAIL",
        /// The name does not exist.
        NXDOMAIN = 3 => "NXDOMAIN",
        /// The server does not carry out this kind of query.
        NOTIMP = 4 => "NOTIMP",
        /// The server refuses to answer.
        REFUSED = 5 => "REFUSED",
        /// A name exists that should not.
        YXDOMAIN = 6 => "YXDOMAIN",
        /// A set of records exists that should not.
        YXRRSET = 7 => "YXRRSET",
        /// A set of records that should exist does not.
        NXRRSET = 8 => "NXRRSET",
        /// The server is not authoritative for the zone, or the request is not authorized.
        NOTAUTH = 9 => "NOTAUTH",
        /// A name is not in the zone.
        NOTZONE = 10 => "NOTZONE",
        /// The server does not know the version of EDNS.
        BADVERS = 16 => "BADVERS",
        /// The cookie of the server is missing or not the one it gave.
        BADCOOKIE = 23 => "BADCOOKIE",
    }
}

numbers! {
    /// What a message asks a server to do. One without a name is written `OPCODE` and its
    /// number.
    Opcode(u8), "OPCODE" {
        /// A query.
        QUERY = 0 => "QUERY",
        /// An inverse query, which is no longer in use.
        IQUERY = 1 => "IQUERY",
        /// A question about the state of the server.
        STATUS = 2 => "STATUS",
        /// A notice that a zone has changed.
        NOTIFY = 4 => "NOTIFY",
        /// A change to a zone.
        UPDATE = 5 => "UPDATE",
        /// An operation on a session.
        DSO = 6 => "DSO",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_have_names_and_names_numbers() {
        assert_eq!((Type::A.0, Type::HTTPS.0, Type::CAA.0, Type::OPT.0), (1, 65, 257, 41));
        assert_eq!((Type::MX.to_string(), Type(4242).to_string()), ("MX".to_owned(), "TYPE4242".to_owned()));
        assert_eq!(("mx".parse(), "type4242".parse(), "TYPE15".parse()), (Ok(Type::MX), Ok(Type(4242)), Ok(Type::MX)));
        assert_eq!((Class::IN.to_string(), Class(7).to_string(), "class7".parse()), ("IN".to_owned(), "CLASS7".to_owned(), Ok(Class(7))));
        assert_eq!((Rcode::NXDOMAIN.to_string(), Rcode(99).to_string()), ("NXDOMAIN".to_owned(), "RCODE99".to_owned()));
        assert_eq!((Opcode::QUERY.to_string(), Opcode(9).to_string()), ("QUERY".to_owned(), "OPCODE9".to_owned()));
        assert_eq!(format!("{:?}", Type::SVCB), "SVCB");
        for text in ["", "TYPE", "TYPE-1", "TYPE65536", "TYPE1x", "MAIL", "TYP"] {
            assert_eq!(text.parse::<Type>(), Err(Error::Text), "{text:?}");
        }
        assert_eq!((u16::from(Type::TXT), Type::from(16)), (16, Type::TXT));
    }
}
