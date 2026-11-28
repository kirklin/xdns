//! A DNS resolver that follows the resolvers of the host as they change.
//!
//! ```no_run
//! # async fn example() -> std::io::Result<()> {
//! let resolver = xdns::Resolver::builder().spawn()?;
//! for address in resolver.lookup_ip("example.com").await? {
//!     println!("{address}");
//! }
//! # Ok(()) }
//! ```
//!
//! A [`Resolver`] asks the servers the host is set up with, each through the interface the
//! host has it for, with the search domains and the hosts entries of the host, and goes on
//! doing so when the host moves to another network. It asks servers of the program's choosing
//! as well or in their place: over UDP and TCP, and with the features `dot`, `doh`, `doq` and
//! `doh3` over TLS, HTTP/2, QUIC and HTTP/3. Names of every kind are looked up, not addresses
//! alone, and what was answered is kept for as long as it holds, and past that for when no
//! server answers.
//!
//! The parts, from the bottom:
//!
//! - [`wire`]: messages as bytes and as values, a crate of its own.
//! - [`engine`]: the resolver as a machine of states, without a network and without a clock.
//!   Whatever drives it brings it questions, answers and the time, and takes from it the
//!   messages to send. The same seed and the same things going in give the same things coming
//!   out.
//! - [`io`]: where the sockets and the timers come from. The library runs on Tokio, on
//!   async-io, on a tcpip stack, and on whatever a program implements [`io::Runtime`] for.
//! - [`Driver`]: the one future that sends what the engine wants sent. Nothing else in the
//!   library does any work by itself, and the library starts no task of its own.
//! - [`Resolver`]: what a program asks. Every question is a future, and has a `try_` form
//!   that only looks at what is known and a `blocking_` form that needs no runtime.
//! - [`serve`]: a small server, for a program that answers questions itself or puts a
//!   resolver in front of other clients.

#![forbid(unsafe_code)]

mod answer;
mod cache;
mod config;
mod driver;
pub mod engine;
mod error;
mod hosts;
pub mod io;
mod names;
pub mod random;
mod resolver;
pub mod serve;
pub mod sort;
mod sync;
#[cfg(feature = "hostnet")]
mod system;
mod time;
mod transport;

pub use xdns_wire as wire;

pub use answer::{Answer, Source};
pub use config::{CacheOptions, Config, Options, Protocol, Scope, Server, Strategy};
pub use driver::Driver;
pub use engine::{Event, Stats};
pub use error::{Error, Result};
pub use hosts::Hosts;
pub use resolver::{Addresses, Binding, Builder, Events, Resolver};
pub use time::{Clock, Instant};
