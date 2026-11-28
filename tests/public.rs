//! The resolver against resolvers of the Internet, and against the ones this host is set up
//! with. These tests need a network that reaches them.

use std::net::IpAddr;

use xdns::wire::Type;
use xdns::{Error, Event, Resolver, Scope, Server, Source};

/// A resolver that anyone may ask.
const PUBLIC: &str = "223.5.5.5";

fn public(server: Server) -> Resolver {
    Resolver::builder().system(false).scope(Scope::new(vec![server])).spawn().unwrap()
}

#[tokio::test]
async fn a_public_resolver_answers_over_udp() {
    let resolver = public(Server::plain(PUBLIC.parse().unwrap()));
    let mut events = resolver.events();
    let addresses = resolver.lookup_ip("example.com").await.unwrap();
    assert!(!addresses.is_empty());
    let asked = events.next().await.unwrap();
    assert!(matches!(&asked, Event::Asked { server, result: Ok(_), .. } if server.ip() == PUBLIC.parse::<IpAddr>().unwrap()), "{asked:?}");

    // The second time the answer comes out of the cache.
    let answer = resolver.query("example.com", Type::A).await.unwrap();
    assert_eq!(answer.source, Source::Cache);
    assert!(answer.has_data() && answer.answers.iter().all(|record| record.ttl > 0));
    assert!(resolver.try_query("example.com", Type::A).unwrap().has_data());
    assert_eq!(resolver.try_lookup_ip("uncached.example.org"), Err(Error::WouldBlock));
    let stats = resolver.stats();
    assert!(stats.queries >= 2 && stats.cached >= 1 && stats.cache_entries >= 1, "{stats:?}");
}

#[tokio::test]
async fn a_public_resolver_answers_over_tcp() {
    let resolver = public(Server::tcp(PUBLIC.parse().unwrap()));
    // Several questions at once travel on one connection.
    let names = ["example.com", "example.org", "example.net", "iana.org"];
    let lookups: Vec<_> = names.iter().map(|name| resolver.lookup_ip(name)).collect();
    for (name, lookup) in names.iter().zip(lookups) {
        assert!(!lookup.await.unwrap().is_empty(), "{name}");
    }
    let stats = resolver.stats();
    assert!(stats.exchanges >= 8 && stats.failures == 0 && stats.timeouts == 0, "{stats:?}");
}

#[tokio::test]
async fn records_of_every_kind_are_looked_up() {
    let resolver = public(Server::plain(PUBLIC.parse().unwrap()));
    let mail = resolver.lookup_mx("gmail.com").await.unwrap();
    assert!(mail.len() > 1 && mail.windows(2).all(|pair| pair[0].preference <= pair[1].preference), "{mail:?}");
    let texts = resolver.lookup_txt("gmail.com").await.unwrap();
    assert!(texts.iter().any(|text| text.starts_with(b"v=spf1")), "{texts:?}");
    let names = resolver.reverse(PUBLIC.parse().unwrap()).await.unwrap();
    assert!(!names.is_empty(), "{names:?}");
    let answer = resolver.query("example.com", Type::NS).await.unwrap();
    assert!(answer.data().count() >= 2);
    assert_eq!(resolver.lookup_ip("not a name..").await, Err(Error::Invalid));
}

#[tokio::test]
async fn a_name_in_another_script_is_asked_for_in_its_ascii_form() {
    let resolver = public(Server::plain(PUBLIC.parse().unwrap()));
    let answer = resolver.query("中国.cn", Type::SOA).await.unwrap();
    assert_eq!(answer.question.name.to_string(), "xn--fiqs8s.cn.");
}

#[test]
fn a_program_without_a_runtime_waits_on_its_own_thread() {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let resolver = {
        let _entered = runtime.enter();
        public(Server::plain(PUBLIC.parse().unwrap()))
    };
    assert!(!resolver.blocking_lookup_ip("example.com").unwrap().is_empty());
    assert!(resolver.blocking_query("example.com", Type::A).unwrap().has_data());
    // When whatever drove the resolver is gone, questions end at once.
    drop(runtime);
    assert_eq!(resolver.blocking_lookup_ip("example.org"), Err(Error::Closed));
}

#[cfg(feature = "hostnet")]
#[tokio::test]
async fn the_resolvers_of_this_host_are_asked() {
    let resolver = Resolver::builder().spawn().unwrap();
    let config = resolver.config();
    assert!(config.scopes.iter().any(|scope| scope.local && !scope.servers.is_empty()), "{config:?}");
    assert!(!resolver.lookup_ip("example.com").await.unwrap().is_empty());
    assert!(resolver.lookup_ip("localhost").await.unwrap().iter().all(IpAddr::is_loopback));
}

#[tokio::test]
async fn the_addresses_of_a_name_come_one_by_one() {
    let resolver = public(Server::plain(PUBLIC.parse().unwrap()));
    let mut addresses = resolver.addresses("example.com");
    let mut found = Vec::new();
    while let Some(address) = addresses.next().await {
        found.push(address.unwrap());
    }
    let mut all = resolver.lookup_ip("example.com").await.unwrap();
    all.sort();
    found.sort();
    assert_eq!(found, all);
}
