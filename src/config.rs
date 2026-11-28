//! What a resolver is set up with: the servers it asks, for which names, and how.

use std::net::IpAddr;
use std::time::Duration;

use crate::hosts::Hosts;
use crate::wire::Name;

/// How a server is spoken to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// UDP, and TCP for an answer that did not fit into a datagram (RFC 1035; RFC 7766).
    Plain,
    /// TCP alone.
    Tcp,
    /// TLS (RFC 7858).
    Tls,
    /// HTTP/2 over TLS (RFC 8484).
    Https,
    /// HTTP/3 (RFC 8484 over RFC 9114).
    Http3,
    /// QUIC (RFC 9250).
    Quic,
}

impl Protocol {
    /// The port a server of the protocol listens on unless it says otherwise.
    pub fn port(self) -> u16 {
        match self {
            Protocol::Plain | Protocol::Tcp => 53,
            Protocol::Tls | Protocol::Quic => 853,
            Protocol::Https | Protocol::Http3 => 443,
        }
    }

    /// Whether nobody on the path reads or changes what is asked and answered.
    pub fn encrypted(self) -> bool {
        !matches!(self, Protocol::Plain | Protocol::Tcp)
    }
}

/// A server the resolver asks.
///
/// ```
/// use xdns::{Protocol, Server};
/// let plain = Server::plain("192.0.2.53".parse().unwrap());
/// assert_eq!((plain.protocol, plain.port), (Protocol::Plain, 53));
/// let https = Server::https("dns.example").at(&["192.0.2.1".parse().unwrap()]).path("/query");
/// assert_eq!((https.name.as_deref(), https.port, https.path.as_str()), (Some("dns.example"), 443, "/query"));
/// // An address in place of a name is the address to ask and the name the certificate is for.
/// assert_eq!(Server::tls("192.0.2.1").addresses, ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    /// How the server is spoken to.
    pub protocol: Protocol,
    /// The addresses of the server, in the order they are tried. With none, the resolver
    /// first asks for the addresses of `name`, of the servers that have addresses.
    pub addresses: Vec<IpAddr>,
    /// The port of the server.
    pub port: u16,
    /// The name the certificate of the server is for, and the name of the server in what is
    /// sent over HTTP. A server that is spoken to without encryption needs none.
    pub name: Option<String>,
    /// Where the server takes queries over HTTP.
    pub path: String,
}

impl Server {
    fn new(protocol: Protocol, addresses: Vec<IpAddr>, name: Option<&str>) -> Server {
        Server { protocol, addresses, port: protocol.port(), name: name.map(str::to_owned), path: "/dns-query".to_owned() }
    }

    /// A server that is asked over UDP, and over TCP for what does not fit.
    pub fn plain(address: IpAddr) -> Server {
        Server::new(Protocol::Plain, vec![address], None)
    }

    /// A server that is asked over TCP alone.
    pub fn tcp(address: IpAddr) -> Server {
        Server::new(Protocol::Tcp, vec![address], None)
    }

    /// A server that is asked over TLS, by the name its certificate is for or by its address.
    pub fn tls(name: &str) -> Server {
        Server::named(Protocol::Tls, name)
    }

    /// A server that is asked over HTTP/2.
    pub fn https(name: &str) -> Server {
        Server::named(Protocol::Https, name)
    }

    /// A server that is asked over HTTP/3.
    pub fn http3(name: &str) -> Server {
        Server::named(Protocol::Http3, name)
    }

    /// A server that is asked over QUIC.
    pub fn quic(name: &str) -> Server {
        Server::named(Protocol::Quic, name)
    }

    fn named(protocol: Protocol, name: &str) -> Server {
        Server::new(protocol, name.parse().into_iter().collect(), Some(name))
    }

    /// The server at these addresses, which are tried in this order.
    pub fn at(mut self, addresses: &[IpAddr]) -> Server {
        self.addresses = addresses.to_vec();
        self
    }

    /// The server on another port than the one of its protocol.
    pub fn port(mut self, port: u16) -> Server {
        self.port = port;
        self
    }

    /// The server with another path for queries over HTTP than `/dns-query`.
    pub fn path(mut self, path: &str) -> Server {
        self.path = path.to_owned();
        self
    }
}

/// How the servers of a scope are asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    /// One after another in their order, the next when one fails or stays silent; a server
    /// that keeps failing is tried last for a while.
    #[default]
    Ordered,
    /// All at once, and the first answer counts.
    Race,
}

/// Servers, and the names they are asked for.
///
/// ```
/// use xdns::{Scope, Server};
/// let office = Scope::new(vec![Server::plain("10.0.0.53".parse().unwrap())]).domains(&["corp.example"]).search(&["corp.example"]).local(true);
/// assert_eq!((office.domains.len(), office.search.len(), office.local), (1, 1, true));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// The servers.
    pub servers: Vec<Server>,
    /// How the servers are asked.
    pub strategy: Strategy,
    /// The domains to put behind a name that has too few dots of its own, in the order they
    /// are tried.
    pub search: Vec<Name>,
    /// The servers are asked for the names under these domains alone; with none, for every
    /// name that no other scope has a domain for. The root among them has the servers asked
    /// for those names as well as for the names under the other domains.
    pub domains: Vec<Name>,
    /// The interface the queries leave through; none leaves that to the routes of the host.
    pub link: Option<u32>,
    /// The servers are those of the network the host is on, which are asked for the names
    /// that mean something on that network alone: names of one label, `local`, `home.arpa`,
    /// and the names of private addresses.
    pub local: bool,
}

impl Scope {
    /// A scope of servers that are asked one after another for every name.
    pub fn new(servers: Vec<Server>) -> Scope {
        Scope { servers, ..Scope::default() }
    }

    /// The scope with its servers asked all at once.
    pub fn race(mut self) -> Scope {
        self.strategy = Strategy::Race;
        self
    }

    /// The scope with these domains to put behind a short name. A text that is no name is
    /// left out.
    pub fn search(mut self, domains: &[&str]) -> Scope {
        self.search = domains.iter().filter_map(|domain| domain.parse().ok()).collect();
        self
    }

    /// The scope for the names under these domains alone, and with `.` among them for every
    /// name that no other scope has a domain for as well. A text that is no name is left out.
    pub fn domains(mut self, domains: &[&str]) -> Scope {
        self.domains = domains.iter().filter_map(|domain| domain.parse().ok()).collect();
        self
    }

    /// The scope with its queries leaving through an interface.
    pub fn link(mut self, link: u32) -> Scope {
        self.link = Some(link);
        self
    }

    /// Says whether the servers are those of the network the host is on.
    pub fn local(mut self, local: bool) -> Scope {
        self.local = local;
        self
    }
}

/// How the cache keeps answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheOptions {
    /// How many bytes of answers the cache keeps; with zero it keeps none. 16 MiB unless set.
    pub size: usize,
    /// The shortest an answer is kept, whatever its records say; zero unless set.
    pub min_ttl: Duration,
    /// The longest an answer is kept; a day unless set.
    pub max_ttl: Duration,
    /// The longest the answer that a name or a type does not exist is kept; an hour unless
    /// set.
    pub max_negative_ttl: Duration,
    /// For how long an answer that has run out is kept to be given when no server answers
    /// (RFC 8767); a day unless set, and with zero no such answer is given.
    pub stale: Duration,
    /// How long the servers have to answer before an answer that has run out is given in
    /// their place; 1.8 seconds unless set.
    pub stale_wait: Duration,
    /// The seconds the records of an answer that has run out are given with; 30 unless set.
    pub stale_ttl: Duration,
    /// For how long after the servers failed to renew an answer they are not asked for it
    /// again; 30 seconds unless set.
    pub recheck: Duration,
    /// Whether an answer that is asked for when a tenth of its time is left is renewed before
    /// it runs out; it is unless set.
    pub prefetch: bool,
}

impl Default for CacheOptions {
    fn default() -> CacheOptions {
        CacheOptions {
            size: 16 << 20,
            min_ttl: Duration::ZERO,
            max_ttl: Duration::from_secs(86_400),
            max_negative_ttl: Duration::from_secs(3_600),
            stale: Duration::from_secs(86_400),
            stale_wait: Duration::from_millis(1_800),
            stale_ttl: Duration::from_secs(30),
            recheck: Duration::from_secs(30),
            prefetch: true,
        }
    }
}

/// How queries are made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// A name with fewer dots than this gets the search domains behind it before it is asked
    /// for as it is; 1 unless set.
    pub ndots: u8,
    /// How long a server has to answer; 5 seconds unless set.
    pub timeout: Duration,
    /// How many times the servers of a scope are gone through; 2 unless set.
    pub attempts: u8,
    /// Whether each query starts with the server after the one the query before started with.
    pub rotate: bool,
    /// Whether queries carry an OPT record; they do unless set.
    pub edns: bool,
    /// The longest answer the resolver takes over UDP; 1232 bytes unless set.
    pub udp_size: u16,
    /// Whether queries ask for the signatures of what they ask for.
    pub dnssec_ok: bool,
    /// Whether queries ask the servers to answer whether the signatures hold or not, which is
    /// for a program that checks them itself.
    pub checking_disabled: bool,
    /// Whether queries over UDP and TCP carry a cookie (RFC 7873); they do unless set.
    pub cookies: bool,
    /// Whether queries over an encrypted transport are padded to a multiple of 128 bytes (RFC
    /// 8467); they are unless set.
    pub padding: bool,
    /// The network to tell the servers the query is asked for (RFC 7871): an address and how
    /// many of its bits to give. None is told unless set.
    pub client_subnet: Option<(IpAddr, u8)>,
    /// Whether the names that standards set apart are answered without asking a server:
    /// `localhost`, `invalid`, `onion`; they are unless set.
    pub special_names: bool,
    /// How the cache keeps answers.
    pub cache: CacheOptions,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            ndots: 1,
            timeout: Duration::from_secs(5),
            attempts: 2,
            rotate: false,
            edns: true,
            udp_size: 1232,
            dnssec_ok: false,
            checking_disabled: false,
            cookies: true,
            padding: true,
            client_subnet: None,
            special_names: true,
            cache: CacheOptions::default(),
        }
    }
}

/// Everything a resolver is set up with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The servers and what they are asked for.
    pub scopes: Vec<Scope>,
    /// The names and addresses that are known without asking.
    pub hosts: Hosts,
    /// How queries are made.
    pub options: Options,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_has_the_port_of_its_protocol() {
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!((Server::plain(address).port, Server::tcp(address).port), (53, 53));
        assert_eq!((Server::tls("a").port, Server::quic("a").port, Server::https("a").port, Server::http3("a").port), (853, 853, 443, 443));
        assert_eq!(Server::tls("a").port(8853).port, 8853);
        assert!(!Protocol::Plain.encrypted() && !Protocol::Tcp.encrypted());
        assert!(Protocol::Tls.encrypted() && Protocol::Https.encrypted() && Protocol::Http3.encrypted() && Protocol::Quic.encrypted());
    }

    #[test]
    fn a_server_by_name_has_no_address_until_it_is_given_one() {
        let named = Server::https("dns.example");
        assert_eq!((named.addresses.len(), named.name.as_deref(), named.path.as_str()), (0, Some("dns.example"), "/dns-query"));
        let placed = named.at(&["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()]);
        assert_eq!(placed.addresses.len(), 2);
        let literal = Server::quic("2001:db8::53");
        assert_eq!((literal.addresses, literal.name.as_deref()), (vec!["2001:db8::53".parse().unwrap()], Some("2001:db8::53")));
    }

    #[test]
    fn a_scope_takes_the_domains_that_are_names() {
        let scope = Scope::new(Vec::new()).search(&["example.com", "a..b", "example.net."]).domains(&["corp.example", ""]).link(7).race();
        assert_eq!(scope.search, ["example.com".parse().unwrap(), "example.net".parse::<Name>().unwrap()]);
        assert_eq!(scope.domains, ["corp.example".parse::<Name>().unwrap()]);
        assert_eq!((scope.link, scope.strategy, scope.local), (Some(7), Strategy::Race, false));
    }

    #[test]
    fn the_defaults_are_those_of_the_standards() {
        let options = Options::default();
        assert_eq!((options.ndots, options.timeout, options.attempts, options.udp_size), (1, Duration::from_secs(5), 2, 1232));
        assert_eq!((options.cache.stale_wait, options.cache.stale_ttl, options.cache.recheck), (Duration::from_millis(1800), Duration::from_secs(30), Duration::from_secs(30)));
        assert!(Config::default().scopes.is_empty());
    }
}
