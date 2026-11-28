//! The resolver and the server without a runtime: on async-io, whose reactor runs on a thread
//! of its own, with the driver of the resolver on another.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use xdns::io::{AsyncIo, Runtime};
use xdns::serve::{Query, Reply, Server as Serving, Via};
use xdns::wire::{Data, Record, Type};
use xdns::{Error, Options, Resolver, Scope, Server};

/// A server on the loopback, on UDP and TCP at one port, that answers every name with the
/// address 192.0.2.1 and `big.example` with more addresses than a datagram holds. Each of its
/// two halves runs on a thread of its own.
fn serve() -> std::net::SocketAddr {
    let serving = Serving::new(|query: Query| async move {
        let mut response = query.response();
        let question = query.question().clone();
        let count = if question.name.to_string() == "big.example." { 150 } else { 1 };
        if question.kind == Type::A {
            response.answers = (0..count).map(|index| Record::new(question.name.clone(), 300, Data::A(format!("192.0.2.{}", index + 1).parse().unwrap()))).collect();
        }
        assert!(matches!(query.via, Via::Udp | Via::Tcp));
        Reply::Message(response)
    });
    loop {
        let socket = AsyncIo.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        let Ok(listener) = AsyncIo.listen(address) else { continue };
        let (udp, tcp) = (serving.serve_udp(socket), serving.serve_tcp(listener, Arc::new(AsyncIo)));
        std::thread::spawn(move || async_io::block_on(udp));
        std::thread::spawn(move || async_io::block_on(tcp));
        return address;
    }
}

fn resolver(servers: Vec<Server>) -> Resolver {
    let options = Options { timeout: Duration::from_millis(500), ..Options::default() };
    Resolver::builder().system(false).scope(Scope::new(servers)).options(options).spawn_thread().unwrap()
}

#[test]
fn a_program_without_a_runtime_asks_and_waits() {
    let address = serve();
    let resolver = resolver(vec![Server::plain(address.ip()).port(address.port())]);
    assert_eq!(resolver.blocking_lookup_ip("www.example").unwrap(), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(resolver.blocking_query("big.example", Type::A).unwrap().data().count(), 150);
    assert_eq!(resolver.blocking_lookup_txt("www.example"), Err(Error::NoData));
    assert!(resolver.try_query("www.example", Type::A).unwrap().has_data());
    assert_eq!(resolver.try_query("unasked.example", Type::A), Err(Error::WouldBlock));
    // Many threads ask at once.
    let threads: Vec<_> = (0..8)
        .map(|index| {
            let resolver = resolver.clone();
            std::thread::spawn(move || resolver.blocking_query(&format!("host{index}.example"), Type::A).unwrap().has_data())
        })
        .collect();
    assert!(threads.into_iter().all(|thread| thread.join().unwrap()));
    let mut addresses = resolver.addresses("later.example");
    assert_eq!(addresses.blocking_next(), Some(Ok("192.0.2.1".parse().unwrap())));
    assert_eq!(addresses.blocking_next(), None);
    let stats = resolver.stats();
    assert_eq!((stats.failures, stats.timeouts), (0, 0), "{stats:?}");
}

#[test]
fn the_futures_of_the_resolver_run_on_any_executor() {
    let address = serve();
    let resolver = resolver(vec![Server::tcp(address.ip()).port(address.port())]);
    // The executor of async-io itself, which knows nothing of the thread that drives the
    // resolver.
    let found = async_io::block_on(async {
        let lookups: Vec<_> = (0..10).map(|index| resolver.query(&format!("host{index}.example"), Type::A)).collect();
        let mut found = 0;
        for lookup in lookups {
            found += lookup.await.unwrap().data().count();
        }
        found
    });
    assert_eq!(found, 10);
}

#[test]
fn a_server_that_is_not_there_is_passed_by_without_a_runtime_too() {
    let address = serve();
    let closed = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
    };
    let resolver = resolver(vec![Server::tcp(closed.ip()).port(closed.port()), Server::plain(closed.ip()).port(closed.port()), Server::plain(address.ip()).port(address.port())]);
    assert!(resolver.blocking_query("www.example", Type::A).unwrap().has_data());
    // Windows sends the SYN of a refused connection again before it gives up, for about two
    // seconds: longer than the half second a server has here, so the connection runs out of
    // time where elsewhere it is refused.
    let stats = resolver.stats();
    let (failed, timed_out) = if cfg!(windows) { (1, 1) } else { (2, 0) };
    assert_eq!((stats.failures, stats.timeouts), (failed, timed_out), "{stats:?}");
}
