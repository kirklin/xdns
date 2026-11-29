//! The resolver on a host whose settings change under it: the file of its resolvers and the
//! file of its hosts are written anew, systemd-resolved is given resolvers for an interface,
//! and the resolver follows. The tests write the files of the machine they run on, make an
//! interface and take port 53 of the loopback, so they run where `scripts/linux.ts` puts them:
//! as root, in a container of its own.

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
    for _ in 0..300 {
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

    // Only how queries are made changes, which the system tells nobody of: within seconds the
    // resolver goes by it.
    std::fs::write(RESOLVERS, "nameserver 127.0.0.2\nsearch lan.test\noptions ndots:4 timeout:2\n").unwrap();
    let config = until(&resolver, |config| config.options.ndots == 4).await;
    assert_eq!((config.options.timeout, config.scopes[0].servers.as_slice()), (Duration::from_secs(2), &[Server::plain(ip("127.0.0.2"))][..]));

    // A name is added to the hosts of the machine: within seconds the resolver knows it,
    // without being asked anything in the meantime.
    let mut hosts = std::fs::read_to_string(HOSTS).unwrap();
    hosts.push_str("\n192.0.2.77 fresh.test\n");
    std::fs::write(HOSTS, hosts).unwrap();
    until(&resolver, |config| !config.hosts.addresses(&"fresh.test".parse().unwrap()).is_empty()).await;
    assert_eq!(resolver.lookup_ip("fresh.test").await.unwrap(), [ip("192.0.2.77")]);
}

/// Runs a command of the system, which has to succeed.
#[cfg(all(target_os = "linux", feature = "resolved"))]
fn run(program: &str, args: &[&str]) {
    let status = std::process::Command::new(program).args(args).status().unwrap();
    assert!(status.success(), "{program} {args:?}: {status}");
}

/// An interface that is gone again when the test ends, however it ends.
#[cfg(all(target_os = "linux", feature = "resolved"))]
struct Dummy(&'static str);

#[cfg(all(target_os = "linux", feature = "resolved"))]
impl Drop for Dummy {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip").args(["link", "del", self.0]).status();
    }
}

#[cfg(all(target_os = "linux", feature = "resolved"))]
#[tokio::test]
#[ignore = "makes an interface and changes the resolvers of the machine: scripts/linux.ts runs it in a container"]
async fn the_servers_systemd_resolved_keeps_for_an_interface_are_asked_for_its_domains_alone() {
    use xdns::Source;
    use xdns::wire::Name;

    let _kept = Kept::of(RESOLVERS);
    // An interface that is up and has addresses, which systemd-resolved asks servers through.
    // The servers are on addresses of the interface: systemd-resolved puts a server on the
    // loopback under the loopback interface, whatever interface it was given for.
    let dummy = Dummy("xdns-test");
    run("ip", &["link", "add", dummy.0, "type", "dummy"]);
    for address in ["10.97.53.1/24", "10.97.53.3/24", "10.97.53.4/24"] {
        run("ip", &["address", "add", address, "dev", dummy.0]);
    }
    run("ip", &["link", "set", dummy.0, "up"]);
    let link: u32 = std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", dummy.0)).unwrap().trim().parse().unwrap();
    serve("10.97.53.3", "www.corp.test", "192.0.2.3");
    serve("10.97.53.4", "www.other.test", "192.0.2.4");
    run("resolvectl", &["dns", dummy.0, "10.97.53.3"]);
    run("resolvectl", &["domain", dummy.0, "~corp.test"]);
    // The host asks systemd-resolved.
    std::fs::write(RESOLVERS, "nameserver 127.0.0.53\n").unwrap();

    let resolver = Resolver::builder().spawn().unwrap();
    let names = |config: &xdns::Config| config.scopes.iter().filter(|scope| scope.link == Some(link)).map(|scope| (scope.servers.clone(), scope.domains.iter().map(Name::to_string).collect::<Vec<_>>())).collect::<Vec<_>>();
    let config = until(&resolver, |config| !names(config).is_empty()).await;
    assert_eq!(names(&config), [(vec![Server::plain(ip("10.97.53.3"))], vec!["corp.test.".to_owned()])]);
    let answer = resolver.query("www.corp.test", Type::A).await.unwrap();
    assert_eq!((answer.data().next().unwrap().data.to_string().as_str(), answer.source), ("192.0.2.3", Source::Server("10.97.53.3:53".parse().unwrap())));
    // A name under no domain of the interface is not asked of its server.
    assert!(!matches!(resolver.query("www.other.test", Type::A).await, Ok(answer) if answer.source == Source::Server("10.97.53.3:53".parse().unwrap())));

    // The interface is given another server and another domain: the resolver follows.
    run("resolvectl", &["dns", dummy.0, "10.97.53.4"]);
    run("resolvectl", &["domain", dummy.0, "~other.test"]);
    let config = until(&resolver, |config| names(config) == [(vec![Server::plain(ip("10.97.53.4"))], vec!["other.test.".to_owned()])]).await;
    assert_eq!(names(&config).len(), 1);
    let answer = resolver.query("www.other.test", Type::A).await.unwrap();
    assert_eq!((answer.data().next().unwrap().data.to_string().as_str(), answer.source), ("192.0.2.4", Source::Server("10.97.53.4:53".parse().unwrap())));
}
