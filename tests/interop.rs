//! The resolver against servers that other people wrote: Knot DNS and BIND, each keeping the
//! zone of `scripts/linux/example.test.zone` on the loopback, over every transport it has.
//! `scripts/linux.ts` starts them in a container and runs these tests there.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use xdns::wire::{Data, Rcode, Type};
use xdns::{Error, Event, Options, Resolver, Scope, Server};

/// The ports of `scripts/linux/knot.conf` and `scripts/linux/named.conf`.
const KNOT_PLAIN: u16 = 5301;
const KNOT_QUIC: u16 = 5853;
const KNOT_TLS: u16 = 5854;
const BIND_PLAIN: u16 = 5302;
const BIND_TLS: u16 = 5855;
const BIND_HTTPS: u16 = 5443;

/// The certificate of the authority that signed the one the servers show; the script makes
/// both.
const CERTIFICATE: &str = "/peers/ca.pem";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A client that trusts the authority of the servers and no other.
fn trust() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(CERTIFICATE).unwrap()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth())
}

fn resolver(server: Server) -> Resolver {
    let options = Options { timeout: Duration::from_secs(3), attempts: 1, ..Options::default() };
    Resolver::builder().system(false).scope(Scope::new(vec![server])).options(options).tls(trust()).spawn().unwrap()
}

fn plain(port: u16) -> Server {
    Server::plain(ip("127.0.0.1")).port(port)
}

fn named(server: Server, port: u16) -> Server {
    server.at(&[ip("127.0.0.1")]).port(port)
}

/// Looks up one of everything the zone has.
async fn looks_up_the_zone(resolver: Resolver) {
    let mut events = resolver.events();
    let mut addresses = resolver.lookup_ip("www.example.test").await.unwrap();
    addresses.sort();
    assert_eq!(addresses, [ip("192.0.2.1"), ip("2001:db8::1")]);
    assert_eq!(resolver.lookup_ip("v4only.example.test").await.unwrap(), [ip("192.0.2.4")]);

    // Two aliases in a row lead to the records.
    let far = resolver.query("far.example.test", Type::A).await.unwrap();
    assert_eq!((far.name().to_string().as_str(), far.data().count(), far.answers.len()), ("www.example.test.", 1, 3));
    assert_eq!(resolver.query("far.example.test", Type::CNAME).await.unwrap().data().next().unwrap().data.to_string(), "alias.example.test.");

    assert_eq!(resolver.lookup_txt("text.example.test").await.unwrap(), [b"v=testsecond string".to_vec()]);
    let mail = resolver.lookup_mx("mail.example.test").await.unwrap();
    assert_eq!(mail.iter().map(|host| (host.preference, host.exchange.to_string())).collect::<Vec<_>>(), [(10, "mx1.example.test.".to_owned()), (20, "mx2.example.test.".to_owned())]);
    let hosts = resolver.lookup_srv("_imaps._tcp.example.test").await.unwrap();
    assert_eq!(hosts.iter().map(|host| host.priority).collect::<Vec<_>>(), [10, 10, 20]);
    assert_eq!((hosts[2].target.to_string().as_str(), hosts[2].port), ("backup.example.test.", 993));

    // The bindings of a service: the one that leads elsewhere is followed, and the one whose
    // target is the root is at the name it is kept at.
    for name in ["svc.example.test", "elsewhere.example.test"] {
        let bindings = resolver.lookup_https(name).await.unwrap();
        assert_eq!(bindings.iter().map(|binding| (binding.binding.priority, binding.target.to_string())).collect::<Vec<_>>(), [(1, "svc.example.test.".to_owned()), (2, "other.example.test.".to_owned())], "{name}");
        assert_eq!((bindings[0].binding.alpn(), bindings[0].binding.ipv4_hints(), bindings[1].binding.port()), (&[b"h2".to_vec(), b"h3".to_vec()][..], &["192.0.2.1".parse().unwrap()][..], Some(8443)));
    }

    // Eight texts of two hundred bytes, however they had to travel.
    let big = resolver.lookup_txt("big.example.test").await.unwrap();
    assert_eq!(big.len(), 8);
    assert!(big.iter().all(|text| text.len() >= 200));

    // The start of the zone says that a name or a type is not there, and for how long.
    assert_eq!(resolver.lookup_ip("missing.example.test").await, Err(Error::NotFound));
    assert_eq!(resolver.lookup_mx("www.example.test").await, Err(Error::NoData));
    let missing = resolver.query("missing.example.test", Type::A).await.unwrap();
    assert_eq!((missing.rcode, missing.source), (Rcode::NXDOMAIN, xdns::Source::Cache));
    assert!(missing.authorities.iter().any(|record| matches!(record.data, Data::Soa(_))));
    let answer = resolver.query("example.test", Type::SOA).await.unwrap();
    assert!(matches!(&answer.data().next().unwrap().data, Data::Soa(start) if start.minimum == 60));

    let stats = resolver.stats();
    assert_eq!((stats.failures, stats.timeouts), (0, 0), "{stats:?}");
    let asked = events.try_next().unwrap();
    assert!(matches!(&asked, Event::Asked { result: Ok(Rcode::NOERROR), .. }), "{asked:?}");
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn knot_answers_over_udp_and_tcp() {
    let resolver = resolver(plain(KNOT_PLAIN));
    let mut events = resolver.events();
    // What does not fit into a datagram is asked for again on a connection.
    assert_eq!(resolver.lookup_txt("big.example.test").await.unwrap().len(), 8);
    let transports: Vec<_> = std::iter::from_fn(|| events.try_next()).filter_map(|event| matches!(event, Event::Asked { .. }).then_some(event)).collect();
    assert_eq!(transports.len(), 1, "{transports:?}");
    assert!(matches!(&transports[0], Event::Asked { transport: xdns::engine::Transport::Tcp, .. }), "{transports:?}");
    looks_up_the_zone(resolver).await;
    looks_up_the_zone(self::resolver(Server::tcp(ip("127.0.0.1")).port(KNOT_PLAIN))).await;
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn knot_answers_over_tls() {
    looks_up_the_zone(resolver(named(Server::tls("localhost"), KNOT_TLS))).await;
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn knot_answers_over_quic() {
    looks_up_the_zone(resolver(named(Server::quic("localhost"), KNOT_QUIC))).await;
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn bind_answers_over_udp_and_tcp() {
    looks_up_the_zone(resolver(plain(BIND_PLAIN))).await;
    looks_up_the_zone(resolver(Server::tcp(ip("127.0.0.1")).port(BIND_PLAIN))).await;
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn bind_answers_over_tls() {
    looks_up_the_zone(resolver(named(Server::tls("localhost"), BIND_TLS))).await;
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn bind_answers_over_http2() {
    looks_up_the_zone(resolver(named(Server::https("localhost"), BIND_HTTPS))).await;
}

#[tokio::test]
#[ignore = "needs the servers that scripts/linux.ts starts"]
async fn the_servers_keep_their_connections_through_many_questions() {
    for server in [named(Server::tls("localhost"), KNOT_TLS), named(Server::quic("localhost"), KNOT_QUIC), named(Server::tls("localhost"), BIND_TLS), named(Server::https("localhost"), BIND_HTTPS)] {
        let resolver = resolver(server.clone());
        let lookups: Vec<_> = (0..200).map(|index| resolver.query(&format!("name{index}.example.test"), Type::A)).collect();
        for lookup in lookups {
            let answered = lookup.await;
            assert!(matches!(&answered, Ok(answer) if answer.rcode == Rcode::NXDOMAIN), "{server:?}: {answered:?}, {:?}", resolver.stats());
        }
        let stats = resolver.stats();
        assert_eq!((stats.exchanges, stats.failures, stats.timeouts), (200, 0, 0), "{server:?}");
    }
}
