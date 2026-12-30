//! Local operator interface for the seed. No signing key or bearer token crosses the socket.
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock};

use super::auth::PolicyUpdate;
use super::node_process::{apply_policy, NodeState};
use super::PeerManager;
use crate::blockchain::ThreatLevel;
use crate::crypto::hybrid_sig::HybridSigningKey;
use crate::onion::node::OnionNode;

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

pub async fn grant_validator(path: &Path, node_id: u64, key_hash: [u8; 32]) -> io::Result<u64> {
    let mut stream = UnixStream::connect(path).await?;
    check_peer(&stream, local_uid()?)?;
    stream.write_u8(GRANT_VALIDATOR).await?;
    stream.write_u64(node_id).await?;
    stream.write_all(&key_hash).await?;
    match stream.read_u64().await? {
        0 => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Grant rejected. Check the registered signing key and validator list.",
        )),
        sequence => Ok(sequence),
    }
}

pub async fn submit(path: &Path, level: ThreatLevel) -> io::Result<u64> {
    let mut stream = UnixStream::connect(path).await?;
    check_peer(&stream, local_uid()?)?;
    let code = match level {
        ThreatLevel::Low => 1,
        ThreatLevel::Medium => 2,
        ThreatLevel::High => 3,
        ThreatLevel::Critical => 4,
    };
    stream.write_u8(code).await?;
    stream.read_u64().await
}

pub(super) fn serve(
    path: &Path,
    state: Arc<Mutex<NodeState>>,
    peers: Arc<PeerManager>,
    onion: Arc<RwLock<OnionNode>>,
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
        // Serialize local requests so the next sequence is allocated after the last commit.
        while let Ok((mut stream, _)) = listener.accept().await {
            if check_peer(&stream, uid).is_err() {
                continue;
            }
            let level = match stream.read_u8().await {
                Ok(GRANT_VALIDATOR) => {
                    let Ok(node_id) = stream.read_u64().await else {
                        continue;
                    };
                    let mut hash = [0; 32];
                    if stream.read_exact(&mut hash).await.is_err() {
                        continue;
                    }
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
                    let _ = stream.write_u64(sequence).await;
                    continue;
                }
                Ok(1) => ThreatLevel::Low,
                Ok(2) => ThreatLevel::Medium,
                Ok(3) => ThreatLevel::High,
                Ok(4) => ThreatLevel::Critical,
                _ => continue,
            };
            let issued = {
                let s = state.lock().await;
                PolicyUpdate::issue(&s.blockchain.blocks[0], s.policy_sequence(), level, &key)
            };
            match issued {
                Ok(update) => {
                    let sequence = update.sequence;
                    match apply_policy(update, &state, &peers, &onion, &key).await {
                        Ok(()) => {
                            let _ = stream.write_u64(sequence).await;
                        }
                        Err(e) => log::error!("Policy update failed: {e}"),
                    }
                }
                Err(e) => log::error!("Policy signing failed: {e}"),
            }
        }
    });
    Ok(())
}
