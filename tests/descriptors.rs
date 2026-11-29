//! A server on a host that has no descriptor left for another connection for a moment: it
//! waits, and takes the connections once there are descriptors again. The limit of the
//! descriptors is that of the whole program, so the test has a program of its own.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use xdns::io::{Runtime, Tokio};
use xdns::serve::{Query, Reply, Server as Serving};
use xdns::wire::{Data, Message, Question, Record, Type};

/// The limit of the descriptors of the program: what it may have, and what it may raise that
/// to.
fn limit() -> libc::rlimit {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
    limit
}

fn set_limit(limit: libc::rlimit) {
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
}

/// The highest descriptor the program has open.
fn highest() -> u64 {
    let open = std::fs::read_dir("/dev/fd").unwrap().filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok());
    open.max().unwrap()
}

/// A query for the address of a name, behind its length, and the answer that comes back;
/// nothing where the connection was ended.
fn ask(stream: &mut std::net::TcpStream, id: u16) -> Option<Message> {
    let mut query = Message::query(Question::new("www.example".parse().unwrap(), Type::A));
    query.id = id;
    let bytes = query.encode().unwrap();
    stream.write_all(&[&(bytes.len() as u16).to_be_bytes()[..], &bytes].concat()).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer).ok()?;
    Some(Message::parse(&answer).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_goes_on_once_the_host_has_descriptors_again() {
    let serving = Serving::new(|query: Query| async move {
        let mut response = query.response();
        response.answers.push(Record::new(query.question().name.clone(), 300, Data::A("192.0.2.1".parse().unwrap())));
        Reply::Message(response)
    });
    let listener = Tokio.listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(serving.serve_tcp(listener, Arc::new(Tokio)));
    // The sockets of the clients are made while there are descriptors.
    let clients: Vec<socket2::Socket> = (0..3).map(|_| socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap()).collect();

    // From here on the program may have no more descriptors than it has.
    let before = limit();
    set_limit(libc::rlimit { rlim_cur: highest() + 1, ..before });
    let mut fillers = Vec::new();
    while let Ok(file) = std::fs::File::open("/dev/null") {
        fillers.push(file);
    }
    for client in &clients {
        client.connect(&address.into()).unwrap();
    }
    // The server cannot take the connections, and waits.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!server.is_finished(), "{:?}", server.await);

    drop(fillers);
    set_limit(before);
    let answered = tokio::task::spawn_blocking(move || {
        // Linux keeps the connections it could not hand over waiting; other systems may have
        // ended them.
        let waited: Vec<Option<Message>> = clients
            .into_iter()
            .enumerate()
            .map(|(index, client)| {
                let mut stream = std::net::TcpStream::from(client);
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                ask(&mut stream, index as u16)
            })
            .collect();
        let mut fresh = std::net::TcpStream::connect(address).unwrap();
        fresh.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (waited, ask(&mut fresh, 9))
    })
    .await
    .unwrap();
    let (waited, fresh) = answered;
    let fresh = fresh.expect("an answer on a connection made after");
    assert_eq!((fresh.id, fresh.answers.len()), (9, 1));
    if cfg!(target_os = "linux") {
        assert!(waited.iter().all(|answer| answer.as_ref().is_some_and(|answer| answer.answers.len() == 1)), "{waited:?}");
    }
    assert!(!server.is_finished());
}
