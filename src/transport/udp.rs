//! A query in a datagram, and its answer in another (RFC 1035, section 4.2.1).

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;

use crate::engine::accepts;
use crate::io::Runtime;
use crate::wire::MAX_MESSAGE;

/// Sends a query to a server and waits for its answer.
///
/// Every query leaves from a socket of its own, and so from a port of its own that the system
/// chooses: together with the identifier of the query, that is what someone off the path
/// would have to guess to answer in the server's place (RFC 5452, section 9.2). The socket
/// takes what the server sends alone, and of that, what answers the query: anything else is
/// passed over, and the wait goes on.
pub(crate) async fn exchange(runtime: &dyn Runtime, peer: SocketAddr, link: Option<u32>, query: &[u8]) -> io::Result<Vec<u8>> {
    let socket = runtime.udp(peer, link)?;
    poll_fn(|cx| socket.poll_send(cx, query)).await?;
    let mut buffer = vec![0u8; MAX_MESSAGE];
    loop {
        let len = poll_fn(|cx| socket.poll_recv(cx, &mut buffer)).await?;
        if accepts(query, &buffer[..len]) {
            buffer.truncate(len);
            return Ok(buffer);
        }
    }
}
