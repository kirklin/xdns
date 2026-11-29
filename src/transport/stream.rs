//! Queries on a connection: each message behind two bytes that say how long it is, many
//! queries under way at once, and their answers in whatever order the server gives them (RFC
//! 7766). The same over TLS (RFC 7858).

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::io::{Runtime, Stream};
use crate::sync::{BoxFuture, Receiver, Sender, lock, oneshot};
use crate::wire::{EdnsOption, MAX_MESSAGE, Message, option};

/// How long a connection that nothing is asked on is kept, where the server has not said how
/// long it keeps it.
const IDLE: Duration = Duration::from_secs(10);
/// The longest a connection is kept idle, whatever the server says.
const IDLE_MOST: Duration = Duration::from_secs(300);

/// Where the answer to a query goes, or the news that none comes.
type Answering = Sender<io::Result<Vec<u8>>>;

struct Shared {
    /// The queries that wait for their answers, by the identifier they travel under, with the
    /// identifier they came with.
    waiting: HashMap<u16, (u16, Answering)>,
    /// The messages that are to be written, each behind its length.
    outbox: VecDeque<Vec<u8>>,
    /// Why the connection has ended, once it has.
    ended: Option<io::ErrorKind>,
    /// How many answers came over the connection.
    answered: u64,
    /// For how long the connection is kept when nothing is asked on it.
    idle: Duration,
    /// The task that reads and writes, when it waits.
    waker: Option<Waker>,
}

/// A connection to a server that takes any number of queries at a time.
#[derive(Clone)]
pub(crate) struct Connection(Arc<Mutex<Shared>>);

/// A query that waits for its answer on a connection. Letting go of it lets go of the wait.
pub(crate) struct Asked {
    connection: Connection,
    id: u16,
    answer: Receiver<io::Result<Vec<u8>>>,
}

impl Connection {
    /// A connection over the stream that `connect` gives, and the task that carries it, which
    /// has to be run for anything to be sent. Queries can be asked at once: they are sent
    /// when the stream is there.
    pub fn open(connect: BoxFuture<io::Result<Box<dyn Stream>>>, runtime: Arc<dyn Runtime>) -> (Connection, BoxFuture<()>) {
        let connection = Connection(Arc::new(Mutex::new(Shared { waiting: HashMap::new(), outbox: VecDeque::new(), ended: None, answered: 0, idle: IDLE, waker: None })));
        let task = connection.clone().run(connect, runtime);
        (connection, Box::pin(task))
    }

    /// Whether the connection can still be asked on.
    pub fn is_open(&self) -> bool {
        lock(&self.0).ended.is_none()
    }

    /// Whether an answer has come over the connection: one that has is known to have been
    /// good, and when it fails later it has more likely been closed for being idle than
    /// broken.
    pub fn has_answered(&self) -> bool {
        lock(&self.0).answered > 0
    }

    /// Ends the connection: whatever waits on it fails.
    pub fn close(&self) {
        self.end(io::ErrorKind::ConnectionAborted);
    }

    /// Asks a query. On the connection it travels under an identifier that no other query
    /// under way has, and its answer comes back under the one it came with.
    pub fn ask(&self, mut query: Vec<u8>) -> io::Result<Asked> {
        if query.len() < 2 || query.len() > MAX_MESSAGE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (sender, answer) = oneshot();
        let mut shared = lock(&self.0);
        if let Some(kind) = shared.ended {
            return Err(kind.into());
        }
        if shared.waiting.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(io::ErrorKind::QuotaExceeded, "every identifier is in use on the connection"));
        }
        let own = u16::from_be_bytes([query[0], query[1]]);
        let mut id = own;
        while shared.waiting.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        query[..2].copy_from_slice(&id.to_be_bytes());
        shared.waiting.insert(id, (own, sender));
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        shared.outbox.push_back(framed);
        let waker = shared.waker.take();
        drop(shared);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(Asked { connection: self.clone(), id, answer })
    }

    /// Marks the connection as ended and fails every query that waits on it.
    fn end(&self, kind: io::ErrorKind) {
        let (waiting, waker) = {
            let mut shared = lock(&self.0);
            if shared.ended.is_some() {
                return;
            }
            shared.ended = Some(kind);
            shared.outbox.clear();
            (std::mem::take(&mut shared.waiting), shared.waker.take())
        };
        for (_, (_, sender)) in waiting {
            sender.send(Err(kind.into()));
        }
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Hands a message of the server to the query it answers.
    fn deliver(&self, mut message: Vec<u8>) {
        if message.len() < 2 {
            return;
        }
        let id = u16::from_be_bytes([message[0], message[1]]);
        // How long the server keeps the connection when nothing is asked on it (RFC 7828).
        let keeps = Message::parse(&message).ok().and_then(|message| match message.edns?.option(option::KEEPALIVE) {
            Some(EdnsOption::KeepAlive(Some(tenths))) => Some(Duration::from_millis(u64::from(*tenths) * 100)),
            _ => None,
        });
        let sender = {
            let mut shared = lock(&self.0);
            shared.answered += 1;
            if let Some(keeps) = keeps {
                shared.idle = keeps.min(IDLE_MOST);
            }
            shared.waiting.remove(&id)
        };
        // An answer nobody waits for is one whose query was given up.
        if let Some((own, sender)) = sender {
            message[..2].copy_from_slice(&own.to_be_bytes());
            sender.send(Ok(message));
        }
    }

    /// Carries the connection: makes the stream, writes what is asked, reads what is
    /// answered, and ends the connection when the stream fails, when the server ends it, or
    /// when nothing was asked on it for a while.
    async fn run(self, connect: BoxFuture<io::Result<Box<dyn Stream>>>, runtime: Arc<dyn Runtime>) {
        let mut stream = match self.until_ended(connect).await {
            Some(Ok(stream)) => stream,
            Some(Err(error)) => return self.end(error.kind()),
            None => return,
        };
        let mut carrier = Carrier { connection: self.clone(), read: Vec::new(), chunk: vec![0u8; 16 * 1024], writing: None, unflushed: false, idle: None };
        let ended = poll_fn(|cx| carrier.poll(&mut *stream, &*runtime, cx)).await;
        self.end(ended);
        // The peer is told that nothing more comes, as far as that goes without waiting.
        poll_fn(|cx| Poll::Ready(stream.poll_close(cx).is_ready())).await;
    }

    /// Waits for a future, unless the connection is ended first.
    async fn until_ended<T>(&self, mut future: BoxFuture<T>) -> Option<T> {
        poll_fn(|cx| {
            let mut shared = lock(&self.0);
            if shared.ended.is_some() {
                return Poll::Ready(None);
            }
            shared.waker = Some(cx.waker().clone());
            drop(shared);
            future.as_mut().poll(cx).map(Some)
        })
        .await
    }
}

/// What the task of a connection keeps between its turns.
struct Carrier {
    connection: Connection,
    /// The bytes that were read and are not a whole message yet.
    read: Vec<u8>,
    chunk: Vec<u8>,
    /// The message that is being written, and how much of it is.
    writing: Option<(Vec<u8>, usize)>,
    unflushed: bool,
    /// The timer that ends the connection, while nothing is asked on it.
    idle: Option<BoxFuture<()>>,
}

impl Carrier {
    /// Writes and reads as far as the stream goes. Ready with why the connection has ended.
    fn poll(&mut self, stream: &mut dyn Stream, runtime: &dyn Runtime, cx: &mut Context<'_>) -> Poll<io::ErrorKind> {
        let failed = |error: io::Error| Poll::Ready(error.kind());
        {
            let mut shared = lock(&self.connection.0);
            if let Some(kind) = shared.ended {
                return Poll::Ready(kind);
            }
            shared.waker = Some(cx.waker().clone());
        }
        // What is asked goes out.
        loop {
            if self.writing.is_none() {
                self.writing = lock(&self.connection.0).outbox.pop_front().map(|message| (message, 0));
            }
            let Some((message, written)) = &mut self.writing else { break };
            match stream.poll_write(cx, &message[*written..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(io::ErrorKind::WriteZero),
                Poll::Ready(Ok(more)) => {
                    *written += more;
                    self.unflushed = true;
                    if *written == message.len() {
                        self.writing = None;
                    }
                }
                Poll::Ready(Err(error)) => return failed(error),
                Poll::Pending => break,
            }
        }
        if self.unflushed && self.writing.is_none() {
            match stream.poll_flush(cx) {
                Poll::Ready(Ok(())) => self.unflushed = false,
                Poll::Ready(Err(error)) => return failed(error),
                Poll::Pending => {}
            }
        }
        // What is answered comes in.
        loop {
            match stream.poll_read(cx, &mut self.chunk) {
                Poll::Ready(Ok(0)) => return Poll::Ready(io::ErrorKind::UnexpectedEof),
                Poll::Ready(Ok(len)) => {
                    self.read.extend_from_slice(&self.chunk[..len]);
                    let mut at = 0;
                    while let Some(length) = self.read.get(at..at + 2) {
                        let end = at + 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
                        let Some(message) = self.read.get(at + 2..end) else { break };
                        self.connection.deliver(message.to_vec());
                        at = end;
                    }
                    self.read.drain(..at);
                }
                Poll::Ready(Err(error)) => return failed(error),
                Poll::Pending => break,
            }
        }
        // A connection nothing is asked on is kept for a while and then ended.
        let (busy, idle) = {
            let shared = lock(&self.connection.0);
            (!shared.waiting.is_empty() || !shared.outbox.is_empty() || self.writing.is_some(), shared.idle)
        };
        if busy {
            self.idle = None;
        } else if self.idle.get_or_insert_with(|| runtime.sleep(idle)).as_mut().poll(cx).is_ready() {
            return Poll::Ready(io::ErrorKind::TimedOut);
        }
        Poll::Pending
    }
}

impl Asked {
    /// Waits for the answer.
    pub async fn answer(mut self) -> io::Result<Vec<u8>> {
        let answer = (&mut self.answer).await;
        answer.unwrap_or_else(|| Err(io::ErrorKind::ConnectionAborted.into()))
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        // Once the answer has come, the identifier may belong to another query already.
        let waker = {
            let mut shared = lock(&self.connection.0);
            if !shared.waiting.get(&self.id).is_some_and(|(_, sender)| self.answer.pairs(sender)) {
                return;
            }
            shared.waiting.remove(&self.id);
            // The task of the connection sees whether anything is asked on it any more, and
            // keeps it for as long as an idle connection is kept where nothing is.
            shared.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
