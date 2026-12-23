//! `OpenError`: why a vault file did not open, with the one list of stable codes.
//!
//! Pattern: Closed error enum with codes – whoever carries a code across a border reads [`OpenError::CODES`]; no detail of a key or a path.

use fs_vault_envelope::UnsealRefusal;

use crate::root_key::SourceError;

/// Why the vault file did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The file exists but the key is not in the source: refused, never a new key over an existing file.
    KeyMissing,
    /// The engine reported a failed decryption: the key is wrong OR the encrypted pages are damaged (AES-GCM cannot
    /// tell them apart). Never offer a new key and never delete the file for this code either.
    KeyWrong,
    /// The file is a plain (unencrypted) database: refused, never worked on silently.
    Plaintext,
    /// The file still holds plain (hex) values from the first table shape: refused, never sealed on the way and never
    /// dropped. There are no such files in use; a person who has one exports the entries and starts a new file.
    PlainValues,
    /// The file still holds the vault's identity in the clear (the interim shape of V3): refused, never sealed on the
    /// way. V3 had no release, so there is no such file in use; a person who has one exports the entries and starts a
    /// new file.
    PlainIdentity,
    /// The identity in the file was sealed by another way than the one handed in (`way-differs`): switch with
    /// [`Opened::change_way`] after opening with the way that sealed it; never a silent new identity.
    WayDiffers,
    /// The way refused to seal or to open the identity: no person, wrong passphrase (one answer for both a wrong
    /// passphrase and damaged bytes), the key store not reachable.
    Unseal(UnsealRefusal),
    /// Another start or a running core holds the vault file's lock and did not let go within the wait.
    Busy,
    /// The key source failed.
    Source(SourceError),
    /// The file is not there and the caller did not allow a new vault ([`Create::Never`]): nothing is made, no key either.
    Missing,
    /// The file's existence could not be told (I/O error): never taken as "file missing", never a new key.
    Io(String),
    /// The engine or the file said no for another reason than the key (damaged, locked, short, schema).
    Store(String),
    /// The db has a binding row but `vault.key` is not there (O2): refused, never opened by another way, never given a new key.
    KeyFileMissing,
    /// `vault.key` is there but the db is not (a moved db, a missing mount, a restore pending): refused, the key file is NEVER deleted (O1).
    KeyFileOrphan,
    /// An old file (no binding row): it is migrated by the migration, never opened by `open_record`.
    NeedsMigration,
    /// `vault.key` is not trusted, not the four lines, or does not name this db and generation (one word, no detail).
    KeyFile(crate::key_file::KeyFileError),
    /// A password change was cut and the typed password is the OLD one while the db is already the new one: use the new password. Nothing is changed.
    PasswordChanged,
    /// A password change was cut before it reached the db and the typed password is the NEW one: open with the old password. Nothing is changed.
    ChangeNotDone,
    /// `change_way` on a vault opened by `open_record`: refused, its password change is the rotation (the identity lives in `vault.key`, not in the db).
    RotateInstead,
}

impl OpenError {
    /// Every stable code, in one place: whoever carries a code across a border (the service's exit reason) reads this list instead of
    /// copying it. A test makes every variant's code appear here.
    pub const CODES: [&'static str; 19] = [
        "key-missing",
        "vault-missing",
        "key-wrong",
        "busy",
        "values-not-sealed",
        "identity-not-sealed",
        "way-differs",
        "unseal",
        "file-not-encrypted",
        "key-source",
        "io",
        "store",
        "key-file-missing",
        "key-file-orphan",
        "needs-migration",
        "key-file",
        "password-changed",
        "change-not-done",
        "rotate-instead",
    ];

    /// The stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::KeyMissing => "key-missing",
            Self::Missing => "vault-missing",
            Self::KeyWrong => "key-wrong",
            Self::Busy => "busy",
            Self::PlainValues => "values-not-sealed",
            Self::PlainIdentity => "identity-not-sealed",
            Self::WayDiffers => "way-differs",
            Self::Unseal(_) => "unseal",
            Self::Plaintext => "file-not-encrypted",
            Self::Source(_) => "key-source",
            Self::Io(_) => "io",
            Self::Store(_) => "store",
            Self::KeyFileMissing => "key-file-missing",
            Self::KeyFileOrphan => "key-file-orphan",
            Self::NeedsMigration => "needs-migration",
            Self::KeyFile(_) => "key-file",
            Self::PasswordChanged => "password-changed",
            Self::ChangeNotDone => "change-not-done",
            Self::RotateInstead => "rotate-instead",
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(e) => write!(f, "{}: {e}", self.code()),
            Self::Unseal(r) => write!(f, "{}: {r}", self.code()),
            Self::KeyFile(e) => write!(f, "{}: {e}", self.code()),
            Self::Io(m) | Self::Store(m) => write!(f, "{}: {m}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for OpenError {}
