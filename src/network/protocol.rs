//! Wire protocol for inter-node communication.
//!
//! All messages are length-prefixed JSON over TCP:
//! ```text
//! [4-byte big-endian length][JSON payload]
//! ```
//!
//! Message types cover the full blockchain + onion routing lifecycle:
//! - Node discovery and handshaking
//! - Transaction and block propagation
//! - Chain synchronization
//! - Onion message forwarding

use std::{io, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::timeout;

use super::auth::{PolicyUpdate, Query, SeedReply};
use crate::blockchain::block::Block;
use crate::blockchain::transaction::Transaction;
use crate::error::NetworkError;
use crate::onion::node::NodeId;

/// Maximum message size: 16 MiB (blocks can be large with many transactions).
const MAX_MESSAGE_SIZE: u32 = 16 * 1024 * 1024;

/// Network message types exchanged between nodes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NetMessage {
    /// Initial handshake: announce node identity and listen address.
    Hello {
        node_id: NodeId,
        listen_addr: String,
    },

    /// Broadcast a new transaction to peers.
    NewTransaction(Transaction),

    /// Broadcast a newly produced block.
    NewBlock(Block),

    SeedQuery {
        nonce: [u8; 32],
        query: Query,
    },
    SeedReply(Box<SeedReply>),

    /// Forward an onion-encrypted payload to the next hop.
    OnionForward {
        /// The encrypted onion data to forward.
        data: Vec<u8>,
        /// Address of the next hop (or empty if this is the exit node).
        next_hop: String,
    },

    /// Confirmation that a message reached the exit node and was decrypted.
    OnionDelivered {
        /// SHA-256 hash of the delivered plaintext.
        message_hash: [u8; 32],
    },

    SetThreatLevel(PolicyUpdate),
}

pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const IO_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_INBOUND: usize = 64;
static OUTBOUND: Semaphore = Semaphore::const_new(32);

// A sender must be able to reply while it still holds the incoming frame.
// Use independent budgets so full read buffers can't starve all writes.
static READ_BYTES: Semaphore = Semaphore::const_new(64 * 1024 * 1024);
static WRITERS: Semaphore = Semaphore::const_new(4);

pub(crate) struct Connection {
    pub stream: TcpStream,
    _slot: SemaphorePermit<'static>,
}

pub(crate) async fn connect(addr: &str) -> Result<Connection, NetworkError> {
    let slot = OUTBOUND
        .try_acquire()
        .map_err(|_| NetworkError::Capacity("outgoing connections"))?;
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| NetworkError::Timeout("TCP connect"))??;
    Ok(Connection {
        stream,
        _slot: slot,
    })
}

#[derive(Default)]
struct FrameBuffer(Vec<u8>);

impl io::Write for FrameBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > MAX_MESSAGE_SIZE as usize - self.0.len() {
            return Err(io::Error::other("Message exceeds 16 MiB"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Stop serialization at the frame limit, before allocating an oversized buffer.
pub(super) fn encode_json(value: &impl Serialize) -> Result<Vec<u8>, NetworkError> {
    let mut buf = FrameBuffer::default();
    serde_json::to_writer(&mut buf, value)
        .map_err(|e| NetworkError::SerializationError(e.to_string()))?;
    Ok(buf.0)
}

/// A single deadline covers waiting for a writer, the prefix and the payload.
/// Discard the connection after an error, as a partial frame may be on the wire.
pub async fn write_message(
    stream: &mut (impl AsyncWrite + Unpin),
    msg: &NetMessage,
) -> Result<(), NetworkError> {
    timeout(IO_TIMEOUT, async {
        let _slot = WRITERS.acquire().await.expect("writer pool stays open");
        let payload = encode_json(msg)?;
        stream.write_u32(payload.len() as u32).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_| NetworkError::Timeout("Frame write"))?
}

pub(super) struct Frame<'a> {
    pub message: NetMessage,
    // Charge the wire size until the handler finishes, even after decoding.
    _bytes: SemaphorePermit<'a>,
}

async fn read_exact(
    stream: &mut (impl AsyncRead + Unpin),
    bytes: &mut [u8],
    part: &str,
) -> Result<(), NetworkError> {
    match stream.read_exact(bytes).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(NetworkError::ProtocolError(
            format!("Truncated frame {part}"),
        )),
        Err(e) => Err(e.into()),
    }
}

async fn read_with_budget<'a>(
    stream: &mut (impl AsyncRead + Unpin),
    budget: &'a Semaphore,
) -> Result<Option<Frame<'a>>, NetworkError> {
    timeout(IO_TIMEOUT, async {
        // Only EOF before the first byte is a clean disconnect.
        let mut prefix = [0; 4];
        let n = stream.read(&mut prefix).await?;
        if n == 0 {
            return Ok(None);
        }
        read_exact(stream, &mut prefix[n..], "header").await?;
        let len = u32::from_be_bytes(prefix);
        if !(1..=MAX_MESSAGE_SIZE).contains(&len) {
            return Err(NetworkError::ProtocolError(format!(
                "Invalid frame length: {len}"
            )));
        }
        let bytes = budget
            .try_acquire_many(len)
            .map_err(|_| NetworkError::Capacity("incoming frame bytes"))?;
        let mut payload = vec![0; len as usize];
        read_exact(stream, &mut payload, "payload").await?;
        let message = serde_json::from_slice(&payload)
            .map_err(|e| NetworkError::SerializationError(e.to_string()))?;
        Ok(Some(Frame {
            message,
            _bytes: bytes,
        }))
    })
    .await
    .map_err(|_| NetworkError::Timeout("Frame read"))?
}

pub(super) async fn read_frame(
    stream: &mut TcpStream,
) -> Result<Option<Frame<'static>>, NetworkError> {
    read_with_budget(stream, &READ_BYTES).await
}

/// Returns None only between complete frames. Drop the stream on any error.
pub async fn read_message(stream: &mut TcpStream) -> Result<Option<NetMessage>, NetworkError> {
    Ok(read_frame(stream).await?.map(|frame| frame.message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn eof_is_clean_only_before_the_first_header_byte() {
        let budget = Semaphore::new(8);
        for n in 1..4 {
            let header = 8u32.to_be_bytes();
            let mut partial = &header[..n];
            assert!(matches!(read_with_budget(&mut partial,&budget).await,
                Err(NetworkError::ProtocolError(err)) if err.contains("header")));
        }
        let mut partial = &[0, 0, 0, 8, 1, 2][..];
        assert!(matches!(read_with_budget(&mut partial,&budget).await,
            Err(NetworkError::ProtocolError(err)) if err.contains("payload")));
        assert_eq!(budget.available_permits(), 8);
    }

    #[tokio::test]
    async fn reject_invalid_lengths_before_reserving_payload_bytes() {
        let budget = Semaphore::new(1);
        for n in [0, MAX_MESSAGE_SIZE + 1, u32::MAX] {
            let header = n.to_be_bytes();
            assert!(matches!(
                read_with_budget(&mut &header[..], &budget).await,
                Err(NetworkError::ProtocolError(_))
            ));
            assert_eq!(budget.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn frame_budget_is_shared_and_released_on_drop_and_decode_error() {
        let payload = encode_json(&NetMessage::Hello {
            node_id: 1,
            listen_addr: "local".into(),
        })
        .unwrap();
        let size = payload.len();
        let budget = Semaphore::new(size);
        let mut bytes = (size as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(&payload);

        let held = read_with_budget(&mut &bytes[..], &budget)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(budget.available_permits(), 0);
        assert!(matches!(
            read_with_budget(&mut &bytes[..4], &budget).await,
            Err(NetworkError::Capacity(_))
        ));
        drop(held);
        assert!(read_with_budget(&mut &bytes[..], &budget)
            .await
            .unwrap()
            .is_some());
        assert!(matches!(
            read_with_budget(&mut &[0, 0, 0, 1, b'?'][..], &budget).await,
            Err(NetworkError::SerializationError(_))
        ));
        assert_eq!(budget.available_permits(), size);
    }

    #[tokio::test(start_paused = true)]
    async fn one_deadline_covers_header_and_body_and_releases_bytes() {
        let budget = Semaphore::new(8);
        let (mut client, mut server) = tokio::io::duplex(16);
        let start = tokio::time::Instant::now();
        let trickle = async {
            client.write_u8(0).await.unwrap();
            tokio::time::sleep(IO_TIMEOUT - Duration::from_secs(1)).await;
            client.write_all(&[0, 0, 8, 1]).await.unwrap();
        };
        let (result, ()) = tokio::join!(read_with_budget(&mut server, &budget), trickle);
        assert!(matches!(result, Err(NetworkError::Timeout("Frame read"))));
        assert!(start.elapsed() < IO_TIMEOUT + Duration::from_millis(100));
        assert_eq!(budget.available_permits(), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_writer_times_out() {
        let (mut writer, _reader) = tokio::io::duplex(4);
        let msg = NetMessage::Hello {
            node_id: 1,
            listen_addr: "local".into(),
        };
        assert!(matches!(
            write_message(&mut writer, &msg).await,
            Err(NetworkError::Timeout("Frame write"))
        ));
    }

    #[test]
    fn encoding_stops_at_the_wire_limit() {
        let mut buffer = FrameBuffer(vec![0; MAX_MESSAGE_SIZE as usize - 1]);
        assert!(io::Write::write_all(&mut buffer, &[1, 2]).is_err());
        assert_eq!(buffer.0.len(), MAX_MESSAGE_SIZE as usize - 1);
    }

    #[tokio::test]
    async fn test_hello_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap().unwrap()
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let msg = NetMessage::Hello {
            node_id: 42,
            listen_addr: "127.0.0.1:8042".into(),
        };
        write_message(&mut client, &msg).await.unwrap();
        drop(client);

        let received = server.await.unwrap();
        match received {
            NetMessage::Hello {
                node_id,
                listen_addr,
            } => {
                assert_eq!(node_id, 42);
                assert_eq!(listen_addr, "127.0.0.1:8042");
            }
            other => panic!("Expected Hello, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_transaction_roundtrip() {
        use crate::blockchain::transaction::SendMessageTx;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let tx = Transaction::SendMessage(SendMessageTx {
            message_hash: [0xAB; 32],
            circuit_id: [0xCD; 32],
            sender_node_id: 7,
            timestamp: 12345,
        });

        let tx_clone = tx.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap().unwrap()
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        write_message(&mut client, &NetMessage::NewTransaction(tx_clone))
            .await
            .unwrap();
        drop(client);

        let received = server.await.unwrap();
        match received {
            NetMessage::NewTransaction(received_tx) => {
                assert_eq!(received_tx.tx_hash(), tx.tx_hash());
            }
            other => panic!("Expected NewTransaction, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_connection_closed_returns_none() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap()
        });

        let client = TcpStream::connect(addr).await.unwrap();
        drop(client); // close immediately

        let result = server.await.unwrap();
        assert!(result.is_none(), "Closed connection should return None");
    }

    #[tokio::test]
    async fn test_multiple_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut msgs = Vec::new();
            while let Some(msg) = read_message(&mut stream).await.unwrap() {
                msgs.push(msg);
            }
            msgs
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        for i in 0..5 {
            let msg = NetMessage::Hello {
                node_id: i,
                listen_addr: format!("127.0.0.1:{}", 8000 + i),
            };
            write_message(&mut client, &msg).await.unwrap();
        }
        drop(client);

        let msgs = server.await.unwrap();
        assert_eq!(msgs.len(), 5);
    }
}
