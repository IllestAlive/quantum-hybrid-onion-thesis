//! Optional per-node storage. The database contains only confirmed blocks.
//! The independent encrypted identity carries the local signing reservation.
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use age::secrecy::{ExposeSecret, SecretString};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::blockchain::block::BlockHash;
use crate::blockchain::{Block, Blockchain};
use crate::crypto::hybrid_sig::{hybrid_verify, HybridSigningKey};
use crate::crypto::signatures::{EcdsaSigningKey, PqcSigningKey};
use crate::error::{BlockchainError, BlockchainResult};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    version: u8,
    node_id: u64,
    genesis: BlockHash,
    last_signed: Option<(u64, BlockHash)>,
    public: Vec<u8>,
    pq_secret: Vec<u8>,
    ec_secret: Vec<u8>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pq_secret.zeroize();
        self.ec_secret.zeroize();
    }
}

impl Identity {
    fn restore(&self) -> Result<HybridSigningKey> {
        let key = HybridSigningKey {
            pqc_key: PqcSigningKey::restore(&self.public, &self.pq_secret)?,
            ecdsa_key: EcdsaSigningKey::restore(&self.ec_secret)?,
        };
        let check = b"qho/local-identity-check/v1";
        hybrid_verify(check, &key.sign(check)?, &key.verifying_key())?;
        Ok(key)
    }
}

pub(crate) struct Store {
    db: Connection,
    dir: PathBuf,
    _lock: File,
    recipient: age::pq::Recipient,
    identity: Identity,
}

fn lock(dir: &Path, init: bool) -> Result<File> {
    if init && !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err("Expected a private data directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err("Data directory must be private (0700)".into());
        }
    }
    let file = File::open(dir)?;
    file.try_lock()
        .map_err(|_| "Data directory already locked")?;
    if init && fs::read_dir(dir)?.next().is_some() {
        return Err("--init needs an empty data directory".into());
    }
    Ok(file)
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(name))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn save_identity(dir: &Path, recipient: &age::pq::Recipient, identity: &Identity) -> Result<()> {
    let plaintext = Zeroizing::new(serde_json::to_vec(identity)?);
    atomic_write(dir, "identity.age", &age::encrypt(recipient, &plaintext)?)
}

fn database(dir: &Path, init: bool) -> Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if init {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let db = Connection::open_with_flags(dir.join("chain.sqlite3"), flags)?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
    if init {
        db.execute_batch("CREATE TABLE blocks(height INTEGER PRIMARY KEY, body BLOB NOT NULL) STRICT; PRAGMA user_version=1;")?;
    }
    if db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 1 {
        return Err("Unknown ledger format".into());
    }
    Ok(db)
}

impl Store {
    pub(crate) fn create(
        dir: &Path,
        id: u64,
        key: &HybridSigningKey,
        chain: &Blockchain,
        password: SecretString,
    ) -> Result<Self> {
        let guard = lock(dir, true)?;
        // Run the passphrase KDF once per open. Rewriting the signing height
        // uses a fresh age ciphertext for the same private, per-node recipient.
        let wrapping = age::pq::Identity::generate();
        let recipient = wrapping.to_public();
        let unlock = age::encrypt(
            &age::scrypt::Recipient::new(password),
            wrapping.to_string().expose_secret().as_bytes(),
        )?;
        let genesis = chain.blocks[0].hash();
        let identity = Identity {
            version: 1,
            node_id: id,
            genesis,
            last_signed: (id == 0).then_some((0, genesis)),
            public: key.pqc_key.verifying_key().bytes,
            pq_secret: key.pqc_key.secret_bytes().to_vec(),
            ec_secret: key.ecdsa_key.secret_bytes().to_vec(),
        };
        let db = database(dir, true)?;
        atomic_write(dir, "unlock.age", &unlock)?;
        save_identity(dir, &recipient, &identity)?;
        let mut store = Self {
            db,
            dir: dir.to_owned(),
            _lock: guard,
            recipient,
            identity,
        };
        store.append(&chain.blocks)?;
        Ok(store)
    }

    pub(crate) fn open(
        dir: &Path,
        id: u64,
        pin: Option<BlockHash>,
        password: SecretString,
    ) -> Result<(Blockchain, HybridSigningKey)> {
        let guard = lock(dir, false)?;
        for name in ["identity.age", "unlock.age", "chain.sqlite3"] {
            if !fs::symlink_metadata(dir.join(name))?.is_file() {
                return Err("Expected regular storage files".into());
            }
        }
        let unlock = Zeroizing::new(
            age::decrypt(
                &age::scrypt::Identity::new(password),
                &fs::read(dir.join("unlock.age"))?,
            )
            .map_err(|_| "Cannot unlock node identity")?,
        );
        let wrapping: age::pq::Identity = std::str::from_utf8(&unlock)?
            .parse()
            .map_err(|_| "Invalid unlock key")?;
        let bytes = Zeroizing::new(age::decrypt(
            &wrapping,
            &fs::read(dir.join("identity.age"))?,
        )?);
        let identity: Identity =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid identity file")?;
        if identity.version != 1
            || identity.node_id != id
            || pin.is_some_and(|p| p != identity.genesis)
        {
            return Err("Wrong node, genesis pin or identity version".into());
        }
        let key = identity.restore()?;
        let db = database(dir, false)?;
        let mut blocks = Vec::new();
        {
            let mut statement = db.prepare("SELECT height,body FROM blocks ORDER BY height")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let block: Block = serde_json::from_slice(row.get_ref(1)?.as_blob()?)?;
                if row.get::<_, u64>(0)? != block.header.block_number {
                    return Err("Corrupt block index".into());
                }
                blocks.push(block);
            }
        }
        let genesis = blocks.first().ok_or("Missing genesis")?;
        if genesis.hash() != identity.genesis
            || genesis.header.validator_id != 0
            || (id == 0 && genesis.header.validator_vk != key.verifying_key().to_bytes())
        {
            return Err("Stored genesis does not match encrypted identity".into());
        }
        let mut chain = Blockchain::from_trusted_genesis(genesis.clone())?;
        chain.sync_chain(blocks)?;
        if chain
            .state
            .get_verifying_key(id)
            .is_some_and(|vk| vk.to_bytes() != key.verifying_key().to_bytes())
        {
            return Err("Signing identity differs from registry".into());
        }
        let mut store = Self {
            db,
            dir: dir.to_owned(),
            _lock: guard,
            recipient: wrapping.to_public(),
            identity,
        };
        store.observe(&chain.blocks)?;
        chain.store = Some(store);
        Ok((chain, key))
    }

    pub(crate) fn caught_up(&self, height: u64) -> bool {
        self.identity
            .last_signed
            .is_none_or(|(last, _)| height > last)
    }

    // Persist the reservation before signing. Failure after this point must
    // not cause a second signature, even if the database was restored.
    pub(crate) fn reserve(&mut self, block: &Block) -> BlockchainResult<()> {
        if block.header.validator_id != self.identity.node_id
            || !self.caught_up(block.header.block_number)
        {
            return Err(BlockchainError::Storage(
                "Refusing duplicate or foreign signing height".into(),
            ));
        }
        self.record(block)
    }

    fn record(&mut self, block: &Block) -> BlockchainResult<()> {
        self.identity.last_signed = Some((block.header.block_number, block.hash()));
        save_identity(&self.dir, &self.recipient, &self.identity)
            .map_err(|e| BlockchainError::Storage(e.to_string()))
    }

    fn observe(&mut self, blocks: &[Block]) -> BlockchainResult<()> {
        if let Some((h, hash)) = self.identity.last_signed {
            if blocks
                .iter()
                .any(|b| b.header.block_number == h && b.hash() != hash)
            {
                return Err(BlockchainError::Storage(
                    "History conflicts with signing reservation".into(),
                ));
            }
        }
        if let Some(last) = blocks
            .iter()
            .rev()
            .find(|b| b.header.validator_id == self.identity.node_id)
        {
            if self.caught_up(last.header.block_number) {
                self.record(last)?;
            }
        }
        Ok(())
    }

    pub(crate) fn append(&mut self, blocks: &[Block]) -> BlockchainResult<()> {
        self.observe(blocks)?;
        let store_error = |e: rusqlite::Error| BlockchainError::Storage(e.to_string());
        let tx = self.db.transaction().map_err(store_error)?;
        for block in blocks {
            let bytes =
                serde_json::to_vec(block).map_err(|e| BlockchainError::Storage(e.to_string()))?;
            tx.execute(
                "INSERT INTO blocks(height,body) VALUES (?1,?2)",
                rusqlite::params![block.header.block_number, bytes],
            )
            .map_err(store_error)?;
        }
        tx.commit().map_err(store_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{PolicyUpdate, ThreatLevel, Transaction};

    #[test]
    fn restart_replays_only_confirmed_history_and_preserves_signing_floor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("seed");
        let password = || SecretString::from("test-only password".to_owned());
        let key = HybridSigningKey::generate()?;
        let mut chain = Blockchain::new(&key, 0)?;
        let genesis = chain.blocks[0].clone();
        let pin = genesis.hash();
        assert!(Store::open(&dir, 0, None, password()).is_err());
        chain.store = Some(Store::create(&dir, 0, &key, &chain, password())?);
        assert!(lock(&dir, false).is_err());

        let policy = |prev, level| {
            Transaction::PolicyUpdate(PolicyUpdate::issue(&genesis, prev, level, &key).unwrap())
        };
        let first = policy(0, ThreatLevel::Critical);
        chain.add_transaction(first.clone())?;
        assert_eq!(chain.state.policy_sequence, 0);
        let signed = chain.produce_block(&key, 0)?;
        chain.add_transaction(policy(1, ThreatLevel::Low))?;
        drop(chain);

        assert!(lock(&dir, true).is_err());
        assert!(Store::open(&dir, 0, None, "wrong".to_owned().into()).is_err());
        assert!(Store::open(&dir, 0, Some([1; 32]), password()).is_err());
        let (mut restored, signer) = Store::open(&dir, 0, Some(pin), password())?;
        assert_eq!(
            signer.verifying_key().to_bytes(),
            key.verifying_key().to_bytes()
        );
        assert_eq!(restored.tip_hash(), signed.hash());
        assert_eq!(restored.state.threat_level, ThreatLevel::Critical);
        assert_eq!(restored.last_policy_sequence(), 1);
        assert!(restored.pending_txs.is_empty());
        assert!(restored.add_transaction(first).is_err());
        let store = restored.store.as_mut().unwrap();
        assert!(store.reserve(&signed).is_err());
        assert!(store.reserve(&genesis).is_err());
        drop(restored);

        // Only the database was rolled back. We must recover #1 before signing #2.
        database(&dir, false)?.execute("DELETE FROM blocks WHERE height=1", [])?;
        let (mut behind, signer) = Store::open(&dir, 0, None, password())?;
        assert!(behind.produce_block(&signer, 0).is_err());
        assert_eq!(behind.height(), 1);
        let mut conflicting = signed.clone();
        conflicting.header.timestamp += 1;
        conflicting.sign(&signer)?;
        assert!(behind.receive_block(conflicting).is_err());
        assert_eq!(behind.height(), 1);
        behind.receive_block(signed)?;
        assert_eq!(behind.produce_block(&signer, 0)?.header.block_number, 2);
        drop(behind);

        // Even a valid genesis signed by the *same* identity must match the pin.
        let mut other = genesis.clone();
        other.header.timestamp += 1;
        other.sign(&key)?;
        let db = database(&dir, false)?;
        db.execute("DELETE FROM blocks", [])?;
        db.execute(
            "INSERT INTO blocks VALUES(0, ?1)",
            [serde_json::to_vec(&other)?],
        )?;
        drop(db);
        assert!(Store::open(&dir, 0, None, password()).is_err());
        Ok(())
    }
}
