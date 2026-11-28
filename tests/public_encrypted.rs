//! The resolver against a resolver of the Internet over each of the encrypted transports,
//! with the certificates this system trusts. These tests need a network that reaches it.

use std::net::IpAddr;
use std::time::Duration;

use xdns::wire::{Rcode, Type};
use xdns::{Event, Options, Resolver, Scope, Server, Source};

/// A resolver that anyone may ask, over every transport.
const NAME: &str = "dns.alidns.com";
const ADDRESS: &str = "223.5.5.5";

fn resolver(scopes: Vec<Scope>) -> Resolver {
    let options = Options { timeout: Duration::from_secs(8), attempts: 1, ..Options::default() };
    let mut builder = Resolver::builder().system(false).options(options);
    for scope in scopes {
        builder = builder.scope(scope);
    }
    builder.spawn().unwrap()
}

fn placed(server: Server) -> Server {
    server.at(&[ADDRESS.parse().unwrap()])
}

/// Asks a server for names that exist and for one that does not, several at once.
async fn asks(server: Server) {
    let port = server.port;
    let resolver = resolver(vec![Scope::new(vec![placed(server)])]);
    let mut events = resolver.events();
    let lookups: Vec<_> = ["example.com", "example.org", "iana.org", "ietf.org"].iter().map(|name| resolver.lookup_ip(name)).collect();
    for lookup in lookups {
        let addresses = lookup.await.unwrap();
        assert!(!addresses.is_empty() && addresses.iter().all(|address| !address.is_loopback()), "{addresses:?}");
    }
    let answer = resolver.query("example.com", Type::NS).await.unwrap();
    assert!(answer.data().count() >= 2 && answer.source == Source::Server((ADDRESS.parse::<IpAddr>().unwrap(), port).into()));
    // No name of this kind is ever given out: the server says that it does not exist.
    let missing = resolver.query("nothing-of-this-name.invalid.", Type::A).await;
    assert!(matches!(&missing, Ok(answer) if answer.rcode == Rcode::NXDOMAIN) || missing.is_err(), "{missing:?}");
    let stats = resolver.stats();
    assert_eq!((stats.failures, stats.timeouts), (0, 0), "{stats:?}");
    let asked = events.try_next().unwrap();
    assert!(matches!(&asked, Event::Asked { result: Ok(_), .. }), "{asked:?}");
}

#[tokio::test]
async fn a_public_resolver_answers_over_tls() {
    asks(Server::tls(NAME)).await;
}

#[tokio::test]
async fn a_public_resolver_answers_over_http2() {
    asks(Server::https(NAME)).await;
}

#[tokio::test]
async fn a_public_resolver_answers_over_quic() {
    asks(Server::quic(NAME)).await;
}

#[tokio::test]
async fn a_public_resolver_answers_over_http3() {
    asks(Server::http3(NAME)).await;
}

#[tokio::test]
async fn a_server_that_is_known_by_name_alone_is_found_and_asked() {
    // The addresses of the server over TLS are asked of the plain one first.
    let scopes = vec![Scope::new(vec![Server::tls(NAME)]), Scope::new(vec![Server::plain(ADDRESS.parse().unwrap())])];
    let resolver = resolver(scopes);
    let answer = resolver.query("example.com", Type::A).await.unwrap();
    assert!(answer.has_data());
    assert!(matches!(answer.source, Source::Server(server) if server.port() == 853), "{:?}", answer.source);
}
