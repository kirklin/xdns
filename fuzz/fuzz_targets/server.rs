//! The server on arbitrary bytes, with a handler that answers every question with records.
//! Nothing may panic. What the server sends is a message that goes with what it was sent: a
//! response under the same identifier, and in a datagram no longer than a datagram may be.

#![no_main]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use libfuzzer_sys::fuzz_target;
use xdns::serve::{Query, Reply, Server, Via};
use xdns::wire::{Data, Message, Rcode, Record, Txt};

/// Runs a future that never has to wait.
fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a server without a network waits for nothing"),
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&choice, bytes)) = input.split_first() else { return };
    let via = [Via::Udp, Via::Tcp, Via::Encrypted][usize::from(choice % 3)];
    // How much the handler answers with: nothing, a little, or more than a datagram holds.
    let records = usize::from(choice >> 2 & 0x1f);
    let server = Server::new(move |query: Query| async move {
        match records {
            30 => return Reply::Drop,
            31 => return Reply::Code(Rcode::BADCOOKIE),
            _ => {}
        }
        let mut response = query.response();
        let name = query.question().name.clone();
        response.answers = (0..records).map(|index| Record::new(name.clone(), 60, Data::Txt(Txt::new(&[index as u8; 150])))).collect();
        Reply::Message(response)
    });
    let Some(response) = now(server.answer(bytes, "192.0.2.9:4242".parse().unwrap(), via)) else { return };
    let message = Message::parse(&response).expect("what the server sends is a message");
    assert!(message.response);
    assert_eq!(response[..2], bytes[..2]);
    if via == Via::Udp {
        assert!(response.len() <= 1232);
    }
    if let Ok(query) = Message::parse(bytes) {
        assert_eq!((message.opcode, message.recursion_desired), (query.opcode, query.recursion_desired));
        // A client that sent no OPT record gets none, and a code that fits without one.
        assert!(query.edns.is_some() || (message.edns.is_none() && message.rcode.0 < 16));
        if message.rcode == Rcode::NOERROR {
            assert_eq!(message.questions, query.questions);
        }
    }
});
