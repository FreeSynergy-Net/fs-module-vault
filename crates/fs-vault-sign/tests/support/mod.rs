//! Pattern: Test support – a test vault: a fixed clock the rows move by hand, a store of rows in memory, an audit recorder, and the
//! answer of the verify operator of the same family.
#![allow(dead_code)] // each test file uses only a part of the shared helpers

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_core_value::ObjectId;
use fs_operator_signature_openpgp::{Fingerprint, KeyExpiry, OpenPgpSignature, SignatureClaim};
use fs_vault_envelope::{Clock, Passphrase, VaultIdentity};
use fs_vault_sign::{
    AuditRefused, DetachedSignature, EntryRef, KeyLabel, SealedKeySource, SealedRow, ShelfRefused,
    ShelfRow, SignAudit, SignRecord, SigningKeyShelf, SigningPurposes, StoredKey, VaultSigner,
};

/// The time of the rows: ten minutes after the start of the test process (rPGP stamps the self-signatures of a generated key with
/// the system clock, so the vault's clock must be after them).
pub static NOW: LazyLock<u64> = LazyLock::new(|| {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600
});
pub const DAY: u64 = 86_400;
pub const DATA: &[u8] = b"CANARY-data-of-a-package-41c2";
pub const PASSPHRASE: &str = "CANARY-passphrase-9d1e";

/// The vault's clock of a test: fixed, moved only by the row.
#[derive(Debug)]
pub struct FixedClock(AtomicU64);

impl FixedClock {
    pub fn at(now: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now)))
    }

    pub fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// The rows of the signing-key entries, in memory.
#[derive(Debug, Default)]
pub struct MemoryShelf {
    rows: Mutex<HashMap<EntryRef, ShelfRow>>,
    next: AtomicU64,
}

impl MemoryShelf {
    pub fn rows(&self) -> Vec<ShelfRow> {
        self.rows.lock().unwrap().values().cloned().collect()
    }

    /// Puts `row` (as it is) under `entry`: a swapped or planted row.
    pub fn plant(&self, entry: EntryRef, row: ShelfRow) {
        self.rows.lock().unwrap().insert(entry, row);
    }

    pub fn replace_sealed(&self, entry: &EntryRef, row: SealedRow) {
        self.rows.lock().unwrap().get_mut(entry).unwrap().row = row;
    }
}

impl SigningKeyShelf for MemoryShelf {
    fn new_id(&self) -> Result<ObjectId, ShelfRefused> {
        let n = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let mut bytes = [0_u8; 16];
        bytes[8..].copy_from_slice(&n.to_be_bytes());
        bytes[6] = 0x70;
        ObjectId::from_bytes(bytes).map_err(|_| ShelfRefused)
    }

    fn put(&self, row: ShelfRow) -> Result<(), ShelfRefused> {
        self.rows.lock().unwrap().insert(row.entry, row);
        Ok(())
    }

    fn get(&self, entry: &EntryRef) -> Option<SealedRow> {
        self.rows
            .lock()
            .unwrap()
            .get(entry)
            .map(|row| row.row.clone())
    }
}

/// The audit of a test: keeps every record; refuses when told to.
#[derive(Debug, Default)]
pub struct Recorder {
    records: Mutex<Vec<SignRecord>>,
    refuse: AtomicBool,
}

impl Recorder {
    pub fn records(&self) -> Vec<SignRecord> {
        self.records.lock().unwrap().clone()
    }

    pub fn refuse(&self) {
        self.refuse.store(true, Ordering::SeqCst);
    }
}

impl SignAudit for Recorder {
    fn record(&self, record: &SignRecord) -> Result<(), AuditRefused> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(AuditRefused);
        }
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }
}

pub type TestSigner = VaultSigner<SealedKeySource<MemoryShelf>>;

/// A test vault: the signer over an open vault, its clock and its audit.
pub struct TestVault {
    pub signer: TestSigner,
    pub clock: Arc<FixedClock>,
    pub audit: Arc<Recorder>,
}

/// An open test vault with the shipped purposes, its clock at [`NOW`].
pub fn vault() -> TestVault {
    vault_with(SigningPurposes::shipped().unwrap())
}

/// An open test vault with `purposes`.
pub fn vault_with(purposes: SigningPurposes) -> TestVault {
    let clock = FixedClock::at(*NOW);
    let audit = Arc::new(Recorder::default());
    let source = SealedKeySource::open(MemoryShelf::default(), VaultIdentity::generate());
    let signer = VaultSigner::new(source, clock.clone(), audit.clone(), purposes);
    TestVault {
        signer,
        clock,
        audit,
    }
}

pub fn label() -> KeyLabel {
    KeyLabel::new("release test key").unwrap()
}

pub fn passphrase() -> Option<Passphrase> {
    Passphrase::new(PASSPHRASE.to_owned())
}

/// A generated key in `vault`, locked with the test passphrase; the stored key and the armored public key.
pub fn generated(vault: &TestVault) -> (StoredKey, String) {
    vault
        .signer
        .generate_signing_key(&label(), passphrase(), "<release@test>")
        .expect("a generated key")
}

/// The answer of the verify operator for `data` and `signature` with the armored public key `public`, for `purpose`, at `at`.
pub fn verified(
    public: &str,
    data: &[u8],
    signature: &DetachedSignature,
    purpose: &str,
    at: u64,
) -> Outcome<Fingerprint> {
    OpenPgpSignature.decide(&SignatureClaim {
        data: data.to_vec(),
        signature: Some(signature.armored().as_bytes().to_vec()),
        keys: vec![public.to_owned()],
        at,
        purpose: Some(purpose.to_owned()),
        // a signature made now by a key valid now: the proof reads it the way a published file is read
        key_expiry: KeyExpiry::AtSigning,
    })
}
