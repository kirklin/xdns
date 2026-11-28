//! A DNS resolver that follows the resolvers of the host as they change.
//!
//! The parts, from the bottom:
//!
//! - [`wire`]: messages as bytes and as values, a crate of its own.
//! - [`engine`]: the resolver as a machine of states, without a network and without a clock.
//!   Whatever drives it brings it questions, answers and the time, and takes from it the
//!   messages to send. The same seed and the same things going in give the same things coming
//!   out.

#![forbid(unsafe_code)]

mod answer;
mod cache;
mod config;
pub mod engine;
mod error;
mod hosts;
mod names;
pub mod random;
mod time;

pub use xdns_wire as wire;

pub use answer::{Answer, Source};
pub use config::{CacheOptions, Config, Options, Protocol, Scope, Server, Strategy};
pub use engine::{Event, Stats};
pub use error::{Error, Result};
pub use hosts::Hosts;
pub use time::{Clock, Instant};
