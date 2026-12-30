//! Local operator interface for the seed. No signing key or bearer token crosses the socket.
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::node_process::NodeState;
use super::protocol::{CONNECT_TIMEOUT, IO_TIMEOUT};
use super::PeerManager;
use crate::blockchain::{PolicyUpdate, ThreatLevel, Transaction};
use crate::crypto::hybrid_sig::HybridSigningKey;

fn local_uid() -> io::Result<u32> {
    // The kernel supplies the identity on both ends of a local socket pair.
    Ok(UnixStream::pair()?.0.peer_cred()?.uid())
}

fn check_peer(stream: &UnixStream, uid: u32) -> io::Result<()> {
    if stream.peer_cred()?.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Different operator UID",
        ));
    }
    Ok(())
}

const GRANT_VALIDATOR: u8 = 5;

async fn request(path: &Path, bytes: &[u8]) -> io::Result<u64> {
    let mut stream = timeout(CONNECT_TIMEOUT, UnixStream::connect(path)).await??;
    check_peer(&stream, local_uid()?)?;
    timeout(IO_TIMEOUT, stream.write_all(bytes)).await??;
    timeout(IO_TIMEOUT, stream.read_u64()).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "No acknowledgement. Check node state before retrying.",
        )
    })?
}

pub async fn grant_validator(path: &Path, node_id: u64, key_hash: [u8; 32]) -> io::Result<u64> {
    let mut command = vec![GRANT_VALIDATOR];
    command.extend_from_slice(&node_id.to_be_bytes());
    command.extend_from_slice(&key_hash);
    match request(path, &command).await? {
        0 => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Grant rejected. Check the registered signing key and validator list.",
        )),
        sequence => Ok(sequence),
    }
}

pub async fn submit(path: &Path, level: ThreatLevel) -> io::Result<u64> {
    let code = match level {
        ThreatLevel::Low => 1,
        ThreatLevel::Medium => 2,
        ThreatLevel::High => 3,
        ThreatLevel::Critical => 4,
    };
    request(path, &[code]).await
}

enum Command {
    Grant(u64, [u8; 32]),
    Policy(ThreatLevel),
}

async fn read_command(stream: &mut UnixStream) -> io::Result<Command> {
    match stream.read_u8().await? {
        GRANT_VALIDATOR => {
            let id = stream.read_u64().await?;
            let mut hash = [0; 32];
            stream.read_exact(&mut hash).await?;
            Ok(Command::Grant(id, hash))
        }
        1 => Ok(Command::Policy(ThreatLevel::Low)),
        2 => Ok(Command::Policy(ThreatLevel::Medium)),
        3 => Ok(Command::Policy(ThreatLevel::High)),
        4 => Ok(Command::Policy(ThreatLevel::Critical)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unknown admin command",
        )),
    }
}

async fn acknowledge(stream: &mut UnixStream, sequence: u64) {
    if !matches!(
        timeout(IO_TIMEOUT, stream.write_u64(sequence)).await,
        Ok(Ok(()))
    ) {
        log::warn!("Could not acknowledge admin command at sequence {sequence}");
    }
}

pub(super) fn serve(
    path: &Path,
    state: Arc<Mutex<NodeState>>,
    peers: Arc<PeerManager>,
    ready: Arc<std::sync::atomic::AtomicBool>,
    key: Arc<HybridSigningKey>,
) -> io::Result<()> {
    let uid = local_uid()?;
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let meta = std::fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Use a private admin socket directory owned by this user (mode 0700)",
        ));
    }
    let listener = UnixListener::bind(path)?;
    tokio::spawn(async move {
        // Serialize requests so queued commands also advance the next sequence.
        while let Ok((mut stream, _)) = listener.accept().await {
            if !ready.load(std::sync::atomic::Ordering::Acquire)
                || check_peer(&stream, uid).is_err()
            {
                continue;
            }
            // Bound socket I/O only. Never cancel an accepted policy halfway through.
            let level = match timeout(IO_TIMEOUT, read_command(&mut stream)).await {
                Ok(Ok(Command::Grant(node_id, hash))) => {
                    let result = state
                        .lock()
                        .await
                        .blockchain
                        .grant_validator(&key, node_id, hash);
                    // Zero is reserved for rejection. A positive reply means queued.
                    let sequence = result.unwrap_or_else(|e| {
                        log::warn!("Rejected validator grant: {e}");
                        0
                    });
                    acknowledge(&mut stream, sequence).await;
                    continue;
                }
                Ok(Ok(Command::Policy(level))) => level,
                Ok(Err(err)) => {
                    log::warn!("Invalid admin command: {err}");
                    continue;
                }
                Err(_) => {
                    log::warn!("Admin command read timed out");
                    continue;
                }
            };
            let queued = {
                let mut s = state.lock().await;
                let chain = &mut s.blockchain;
                PolicyUpdate::issue(&chain.blocks[0], chain.last_policy_sequence(), level, &key)
                    .and_then(|update| {
                        let sequence = update.sequence;
                        let tx = Transaction::PolicyUpdate(update);
                        chain.add_transaction(tx.clone())?;
                        Ok((sequence, tx))
                    })
            };
            match queued {
                Ok((sequence, tx)) => {
                    acknowledge(&mut stream, sequence).await;
                    peers
                        .broadcast(&super::NetMessage::NewTransaction(tx))
                        .await;
                }
                Err(err) => log::error!("Policy rejected: {err}"),
            }
        }
    });
    Ok(())
}
