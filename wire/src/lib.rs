//! DNS messages as bytes and as values, without any network.
//!
//! A [`Message`] is read from the bytes of a query or a response and written back to bytes.
//! Reading checks every length and count and follows compression only backwards, so no input
//! makes it run long or reach outside the message. Writing compresses names, and can keep a
//! message within a size by leaving out whole sets of records and saying so in the header.
//!
//! The records a resolver works with are values of their own: addresses, names, mail
//! exchangers, text, services and service bindings. Every other record keeps its bytes.

#![forbid(unsafe_code)]

use std::fmt;

mod edns;
mod message;
mod name;
mod read;
mod record;
mod svcb;
mod types;
mod write;

pub use edns::{Edns, EdnsOption, ede, option};
pub use message::{Message, Question};
pub use name::{Labels, MAX_LABEL, MAX_NAME, Name};
pub use record::{Data, Mx, Record, Soa, Srv, Txt};
pub use svcb::{Param, Svcb, param};
pub use types::{Class, Opcode, Rcode, Type};

/// The longest a message is: what the two bytes in front of a message on a stream can say.
pub const MAX_MESSAGE: usize = 65_535;
/// How long the header of a message is.
pub const HEADER_LEN: usize = 12;

/// Why bytes are no message, or a value cannot be written as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The bytes end before what they announce does.
    Short,
    /// Bytes follow the last record of the message.
    Trailing,
    /// A label is empty, longer than 63 bytes, or of a kind that is not in use.
    Label,
    /// A name is longer than 255 bytes.
    NameTooLong,
    /// A compression pointer points at itself, forwards or into the header, or a name is read
    /// through more pointers than a name has labels.
    Pointer,
    /// The data of a record is not what its type lays down.
    Data,
    /// The OPT record is misplaced, doubled, or has an option that is not what its code lays
    /// down.
    Edns,
    /// A text is no name: a dot with nothing before it, or an escape cut short.
    Text,
    /// A message is longer than 65,535 bytes, or than the size it was to stay within with
    /// nothing left to leave out.
    TooLong,
    /// A response code above 15 in a message without an OPT record, which carries its upper
    /// bits.
    Rcode,
    /// An operation code above 15, which the four bits of the header cannot carry.
    Opcode,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Short => "the bytes end before the message does",
            Error::Trailing => "bytes follow the last record of the message",
            Error::Label => "a label is empty, too long or of an unknown kind",
            Error::NameTooLong => "a name is longer than 255 bytes",
            Error::Pointer => "a compression pointer points where no name is",
            Error::Data => "the data of a record is malformed",
            Error::Edns => "the OPT record is malformed",
            Error::Text => "the text is no name",
            Error::TooLong => "the message is too long",
            Error::Rcode => "the response code needs an OPT record",
            Error::Opcode => "the operation code does not fit into the header",
        })
    }
}

impl std::error::Error for Error {}

/// What reading and writing give.
pub type Result<T> = std::result::Result<T, Error>;
