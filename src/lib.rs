//! A DNS resolver that follows the resolvers of the host as they change.
//!
//! The parts, from the bottom:
//!
//! - [`wire`]: messages as bytes and as values, a crate of its own.

#![forbid(unsafe_code)]

pub use xdns_wire as wire;
