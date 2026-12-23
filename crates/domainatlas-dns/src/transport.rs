//! UDP sockets shared by all questions.
//!
//! Opening a socket per question creates a new connection entry in the user's
//! router each time. Home routers run out of entries at a few hundred per
//! second and start dropping traffic. A small set of long-lived sockets avoids
//! that. Forged replies are still hard to land: the sender must guess the
//! socket's random port, the random ID, the resolver and the question.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::{Name, RecordType};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, OnceCell};
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::client::{matches, LookupError};

const SOCKETS: usize = 16;

type Key = (SocketAddr, u16);

#[derive(Debug)]
struct Waiting {
    name: Name,
    kind: RecordType,
    reply: oneshot::Sender<Message>,
}

type Table = Mutex<HashMap<Key, Waiting>>;

fn lock(table: &Table) -> MutexGuard<'_, HashMap<Key, Waiting>> {
    table.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug)]
struct Channel {
    socket: Arc<UdpSocket>,
    waiting: Arc<Table>,
    reader: JoinHandle<()>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl Channel {
    async fn open(v4: bool) -> io::Result<Self> {
        let local: SocketAddr = if v4 {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = Arc::new(UdpSocket::bind(local).await?);
        let waiting = Arc::new(Table::default());
        let reader = tokio::spawn(read(socket.clone(), waiting.clone()));
        Ok(Self {
            socket,
            waiting,
            reader,
        })
    }
}

/// Hands each reply to the question it answers and ignores everything else.
async fn read(socket: Arc<UdpSocket>, waiting: Arc<Table>) {
    let mut buffer = [0u8; 4096];
    loop {
        let (size, from) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(_) => {
                sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let Ok(message) = Message::from_vec(&buffer[..size]) else {
            continue;
        };
        let key = (from, message.metadata.id);
        let mut waiting = lock(&waiting);
        let expected = waiting
            .get(&key)
            .is_some_and(|w| matches(&message, key.1, &w.name, w.kind));
        if expected {
            if let Some(entry) = waiting.remove(&key) {
                let _ = entry.reply.send(message);
            }
        }
    }
}

/// Removes the entry when a question times out or is dropped.
struct Entry<'a> {
    table: &'a Table,
    key: Key,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        lock(self.table).remove(&self.key);
    }
}

#[derive(Debug, Default)]
pub(crate) struct Transport {
    v4: [OnceCell<Channel>; SOCKETS],
    v6: [OnceCell<Channel>; SOCKETS],
}

impl Transport {
    /// Sends the question and waits for its reply. The caller sets the timeout.
    /// The message gets a new random ID.
    pub(crate) async fn ask(
        &self,
        server: SocketAddr,
        message: &mut Message,
        name: &Name,
        kind: RecordType,
    ) -> Result<Message, LookupError> {
        let network = |e: io::Error| LookupError::Network(e.to_string());
        let set = if server.is_ipv4() { &self.v4 } else { &self.v6 };
        let cell = &set[rand::random_range(0..SOCKETS)];
        let channel = cell
            .get_or_try_init(|| Channel::open(server.is_ipv4()))
            .await
            .map_err(network)?;

        let (sender, receiver) = oneshot::channel();
        let key = {
            let mut waiting = lock(&channel.waiting);
            let mut key = (server, rand::random());
            while waiting.contains_key(&key) {
                key.1 = rand::random();
            }
            waiting.insert(
                key,
                Waiting {
                    name: name.clone(),
                    kind,
                    reply: sender,
                },
            );
            key
        };
        let _entry = Entry {
            table: &channel.waiting,
            key,
        };
        message.metadata.id = key.1;
        let bytes = message
            .to_vec()
            .map_err(|e| LookupError::BadName(e.to_string()))?;
        channel
            .socket
            .send_to(&bytes, server)
            .await
            .map_err(network)?;
        receiver
            .await
            .map_err(|_| LookupError::Network("the socket closed".into()))
    }
}
