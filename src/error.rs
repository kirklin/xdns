//! Why a question got no answer.

use std::fmt;
use std::io;

use crate::wire::Rcode;

/// Why a question got no answer.
///
/// That a name does not exist is an answer of the servers, and only the lookups that promise
/// records say it as an error: [`Error::NotFound`] and [`Error::NoData`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The name does not exist.
    NotFound,
    /// The name exists and has no records of the type that was asked for.
    NoData,
    /// No server answered in time.
    Timeout,
    /// There is no server to ask for the name.
    NoServers,
    /// The servers answered that they cannot or will not answer: with this code, the last of
    /// them.
    Server(Rcode),
    /// The servers could not be reached.
    Network(io::ErrorKind),
    /// What a server sent is no answer to the question.
    Malformed,
    /// The aliases of the name lead round in a ring, or on for more than eight names.
    Aliases,
    /// The text is no name, or the question is one that is not asked of a resolver.
    Invalid,
    /// The resolver is gone: whatever drove it has ended.
    Closed,
    /// The call would have to wait: what a `try_` method says in place of waiting.
    WouldBlock,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => f.write_str("the name does not exist"),
            Error::NoData => f.write_str("the name has no records of the type"),
            Error::Timeout => f.write_str("no server answered in time"),
            Error::NoServers => f.write_str("there is no server to ask for the name"),
            Error::Server(rcode) => write!(f, "the servers answered {rcode}"),
            Error::Network(kind) => write!(f, "the servers could not be reached: {kind}"),
            Error::Malformed => f.write_str("what a server sent is no answer to the question"),
            Error::Aliases => f.write_str("the aliases of the name lead nowhere"),
            Error::Invalid => f.write_str("the question cannot be asked"),
            Error::Closed => f.write_str("the resolver is gone"),
            Error::WouldBlock => f.write_str("the call would have to wait"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(error: Error) -> io::Error {
        let kind = match error {
            Error::NotFound | Error::NoData => io::ErrorKind::NotFound,
            Error::Timeout => io::ErrorKind::TimedOut,
            Error::NoServers => io::ErrorKind::NotConnected,
            Error::Server(_) => io::ErrorKind::Other,
            Error::Network(kind) => kind,
            Error::Malformed | Error::Aliases => io::ErrorKind::InvalidData,
            Error::Invalid => io::ErrorKind::InvalidInput,
            Error::Closed => io::ErrorKind::BrokenPipe,
            Error::WouldBlock => io::ErrorKind::WouldBlock,
        };
        io::Error::new(kind, error)
    }
}

/// What the calls of the resolver give.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_is_an_error_of_the_system_too() {
        let cases = [
            (Error::NotFound, io::ErrorKind::NotFound, "the name does not exist"),
            (Error::Timeout, io::ErrorKind::TimedOut, "no server answered in time"),
            (Error::Server(Rcode::SERVFAIL), io::ErrorKind::Other, "the servers answered SERVFAIL"),
            (Error::Network(io::ErrorKind::ConnectionRefused), io::ErrorKind::ConnectionRefused, "the servers could not be reached: connection refused"),
            (Error::WouldBlock, io::ErrorKind::WouldBlock, "the call would have to wait"),
        ];
        for (error, kind, text) in cases {
            let system = io::Error::from(error);
            assert_eq!((system.kind(), system.to_string().as_str(), error.to_string().as_str()), (kind, text, text));
        }
    }
}
