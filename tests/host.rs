//! The resolver on a host whose settings change under it: the file of its resolvers and the
//! file of its hosts are written anew, and the resolver follows. The test writes both files
//! of the machine it runs on and takes port 53 of the loopback, so it runs where
//! `scripts/linux.ts` puts it: as root, in a container of its own.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use xdns::io::{Runtime, Tokio};
use xdns::serve::{Query, Reply, Server as Serving};
use xdns::wire::{Data, Rcode, Record, Type};
use xdns::{Resolver, Server};

const RESOLVERS: &str = "/etc/resolv.conf";
const HOSTS: &str = "/etc/hosts";

/// Puts a file back as it was when the test ends, however it ends.
struct Kept {
    path: &'static str,
    content: Vec<u8>,
}

impl Kept {
    fn of(path: &'static str) -> Kept {
        Kept { path, content: std::fs::read(path).unwrap() }
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        std::fs::write(self.path, &self.content).unwrap();
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A server on port 53 of a loopback address that answers one name with one address, and
/// says of every other name that it does not exist.
fn serve(at: &str, name: &'static str, address: &'static str) {
    let serving = Serving::new(move |query: Query| async move {
        let mut response = query.response();
        let question = query.question().clone();
        match (question.name == name.parse().unwrap(), question.kind) {
            (true, Type::A) => response.answers.push(Record::new(question.name, 60, Data::A(address.parse().unwrap()))),
            (true, _) => {}
            (false, _) => response.rcode = Rcode::NXDOMAIN,
        }
        Reply::Message(response)
    });
    let address = (ip(at), 53).into();
    tokio::spawn(serving.serve_udp(Tokio.bind_udp(address).unwrap()));
    tokio::spawn(serving.serve_tcp(Tokio.listen(address).unwrap(), Arc::new(Tokio)));
}

/// Waits until the resolver has the settings that `met` is true for.
async fn until(resolver: &Resolver, met: impl Fn(&xdns::Config) -> bool) -> xdns::Config {
    for _ in 0..100 {
        let config = resolver.config();
        if met(&config) {
            return config;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the resolver did not follow: {:?}", resolver.config());
}

#[tokio::test]
#[ignore = "writes the settings of the machine: scripts/linux.ts runs it in a container"]
async fn the_resolver_follows_the_settings_of_the_host() {
    let _kept = (Kept::of(RESOLVERS), Kept::of(HOSTS));
    serve("127.0.0.1", "www.corp.test", "192.0.2.1");
    serve("127.0.0.2", "www.lan.test", "192.0.2.2");

    std::fs::write(RESOLVERS, "nameserver 127.0.0.1\nsearch corp.test\noptions ndots:2 timeout:1 attempts:3 rotate\n").unwrap();
    let resolver = Resolver::builder().spawn().unwrap();
    let config = resolver.config();
    let scope = &config.scopes[0];
    assert_eq!((scope.servers.as_slice(), scope.search.as_slice(), scope.local), (&[Server::plain(ip("127.0.0.1"))][..], &["corp.test".parse().unwrap()][..], true));
    let options = &config.options;
    assert_eq!((options.ndots, options.timeout, options.attempts, options.rotate), (2, Duration::from_secs(1), 3, true));
    // The name gets the search domain of the host behind it.
    assert_eq!(resolver.lookup_ip("www").await.unwrap(), [ip("192.0.2.1")]);
    assert_eq!(resolver.query("www", Type::A).await.unwrap().question.name.to_string(), "www.corp.test.");

    // The host gets another resolver and another search domain.
    std::fs::write(RESOLVERS, "nameserver 127.0.0.2\nsearch lan.test\n").unwrap();
    let config = until(&resolver, |config| config.scopes.first().is_some_and(|scope| scope.servers == [Server::plain(ip("127.0.0.2"))])).await;
    assert_eq!((config.scopes[0].search.as_slice(), config.options.ndots, config.options.attempts), (&["lan.test".parse().unwrap()][..], 1, 2));
    assert_eq!(resolver.lookup_ip("www").await.unwrap(), [ip("192.0.2.2")]);
    // What was learned from the old resolver is gone with it.
    assert_eq!(resolver.query("www.corp.test.", Type::A).await.unwrap().rcode, Rcode::NXDOMAIN);

    // A name is added to the hosts of the machine: within seconds the resolver knows it.
    let mut hosts = std::fs::read_to_string(HOSTS).unwrap();
    hosts.push_str("\n192.0.2.77 fresh.test\n");
    std::fs::write(HOSTS, hosts).unwrap();
    for _ in 0..100 {
        // Each question has the resolver look at the file, no more often than every few
        // seconds.
        if resolver.lookup_ip("fresh.test").await == Ok(vec![ip("192.0.2.77")]) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the resolver did not see the new name: {:?}", resolver.lookup_ip("fresh.test").await);
}
