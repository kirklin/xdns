//! The resolver on one tcpip stack and the server on another, with channels for the link
//! between them: no socket of the system is involved.

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tcpip::drive::{Read, Write};
use tcpip::{Clock, Interface, Port, Received, Route, Stack, Transmit};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use xdns::io::{Runtime, Tcpip, Tokio};
use xdns::serve::{Query, Reply, Server as Serving, Via};
use xdns::wire::{Data, Record, Type};
use xdns::{Error, Options, Resolver, Scope, Server};

/// The receiving end of a link: packets from a channel.
struct FromChannel(UnboundedReceiver<Vec<u8>>);

/// The sending end of a link: packets into a channel.
struct ToChannel(UnboundedSender<Vec<u8>>);

impl Read for FromChannel {
    fn poll_read(&mut self, cx: &mut Context<'_>, port: &Port, clock: &Clock) -> Poll<io::Result<usize>> {
        let mut packets = Vec::new();
        match self.0.poll_recv_many(cx, &mut packets, 64) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(0) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(count) => {
                port.input(clock.now(), packets.iter().map(|packet| Received::borrowed(packet)));
                Poll::Ready(Ok(count))
            }
        }
    }
}

impl Write for ToChannel {
    fn poll_writable(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        for packet in packets {
            let mut bytes = packet.head.to_vec();
            packet.body.iter().for_each(|piece| bytes.extend_from_slice(piece));
            self.0.send(bytes).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }
}

/// A stack on the machine's clock with the address `10.9.0.<host>/24`.
fn host(host: u8) -> (Stack, Interface) {
    let clock = Clock::real();
    let stack = Stack::builder([host; 32]).clock(clock.clone()).build(clock.now());
    let interface = stack.add_interface(Interface::ip()).unwrap();
    interface.add_address(format!("10.9.0.{host}/24").parse().unwrap()).unwrap();
    stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
    (stack, interface)
}

/// Two stacks joined by channels, each driven by a task.
fn pair() -> (Stack, Stack) {
    let (client, client_interface) = host(1);
    let (server, server_interface) = host(2);
    let (up, up_out) = unbounded_channel();
    let (down, down_out) = unbounded_channel();
    tokio::spawn(tcpip::drive(client_interface.port(0), FromChannel(down_out), ToChannel(up)));
    tokio::spawn(tcpip::drive(server_interface.port(0), FromChannel(up_out), ToChannel(down)));
    (client, server)
}

#[tokio::test]
async fn a_socket_of_a_stack_is_of_the_family_of_where_it_sends() {
    let (stack, _) = host(3);
    let runtime = Tcpip::new(stack, Tokio);
    // QUIC sends to a server of IPv6 from a socket that says it is of IPv6.
    for (peer, family) in [("10.9.0.2:853", "0.0.0.0"), ("[2001:db8::53]:853", "::")] {
        let address = runtime.udp(peer.parse().unwrap(), None).unwrap().local_addr().unwrap();
        assert_eq!((address.ip().to_string().as_str(), address.port() != 0), (family, true), "{peer}");
    }
    for (local, family) in [("0.0.0.0:5300", "0.0.0.0:5300"), ("[::]:5301", "[::]:5301"), ("10.9.0.3:5302", "10.9.0.3:5302")] {
        assert_eq!(runtime.bind_udp(local.parse().unwrap()).unwrap().local_addr().unwrap().to_string(), family, "{local}");
        assert_eq!(runtime.listen(local.parse().unwrap()).unwrap().local_addr().unwrap().to_string(), family, "{local}");
    }
}

#[tokio::test]
async fn the_resolver_and_the_server_speak_over_stacks_of_their_own() {
    let (client, server) = pair();
    // A server that answers `big.example` with more addresses than a datagram holds.
    let serving = Serving::new(|query: Query| async move {
        let mut response = query.response();
        let question = query.question().clone();
        let count = if question.name.to_string() == "big.example." { 150 } else { 1 };
        if question.kind == Type::A {
            response.answers = (0..count).map(|index| Record::new(question.name.clone(), 300, Data::A(format!("192.0.2.{}", index + 1).parse().unwrap()))).collect();
        }
        // Where the query came from says which stack it crossed.
        assert_eq!(query.peer.ip().to_string(), "10.9.0.1");
        assert!(matches!(query.via, Via::Udp | Via::Tcp));
        Reply::Message(response)
    });
    let of_server = Arc::new(Tcpip::new(server, Tokio));
    tokio::spawn(serving.serve_udp(of_server.bind_udp("0.0.0.0:53".parse().unwrap()).unwrap()));
    tokio::spawn(serving.serve_tcp(of_server.listen("10.9.0.2:53".parse().unwrap()).unwrap(), of_server.clone()));

    let options = Options { timeout: Duration::from_secs(2), ..Options::default() };
    let scope = Scope::new(vec![Server::plain("10.9.0.2".parse().unwrap())]);
    let (resolver, driver) = Resolver::builder().system(false).scope(scope).options(options).build(Tcpip::new(client, Tokio)).unwrap();
    tokio::spawn(driver);

    assert_eq!(resolver.lookup_ip("www.example").await.unwrap(), ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]);
    // What does not fit into a datagram comes over a connection of the stack.
    let big = resolver.query("big.example", Type::A).await.unwrap();
    assert_eq!(big.data().count(), 150);
    let lookups: Vec<_> = (0..20).map(|index| resolver.query(&format!("host{index}.example"), Type::A)).collect();
    for lookup in lookups {
        assert!(lookup.await.unwrap().has_data());
    }
    assert_eq!(resolver.lookup_txt("www.example").await, Err(Error::NoData));
    let stats = resolver.stats();
    assert_eq!((stats.failures, stats.timeouts), (0, 0), "{stats:?}");

    // A server that is not there: the stack has nobody to hand the packets to, and the
    // question ends when the time is up.
    let nobody = Scope::new(vec![Server::plain("10.9.0.77".parse().unwrap())]);
    resolver.reconfigure(xdns::Config { scopes: vec![nobody], options: Options { timeout: Duration::from_millis(200), attempts: 1, ..Options::default() }, ..xdns::Config::default() });
    assert_eq!(resolver.lookup_ip("www.example").await, Err(Error::Timeout));
}
