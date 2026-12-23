//! `vault.key` on disk: the file that holds the sealed record next to `vault.db` (W2 of the vault wave (a)+(b)).
//!
//! Pattern: Atomic file replace – the new text is written to a temp file of the SAME folder (create-new, mode 0600), flushed, renamed over the
//! target, and the folder is flushed too; a stop leaves the old file or the new one, never half. The reader refuses what it cannot trust before it
//! reads a byte: not a plain file (a link, a folder), too big, readable or writable by group or others, or owned by another user.
//!
//! What this does NOT do: it does not decide which of `vault.key` and `vault.key.next` is the right one (that is the swap logic of W4/W6, which
//! compares the db binding), and a file system that keeps old blocks (flash, copy-on-write) can keep the bytes of a replaced file (named best effort,
//! DESIGN D8). On Windows the owner and mode checks are a card (the ACL check) and the reader says so by returning the file unchecked there.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fs_vault_envelope::{FILE_MAX, KeyFileText};

/// The name of the record file.
pub const KEY_FILE: &str = "vault.key";
/// The name a NEW record has until its db exists (create, O1).
pub const NEW_FILE: &str = "vault.key.new";
/// The name of the pending record of a rotation (two-phase swap).
pub const NEXT_FILE: &str = "vault.key.next";
const TEMP_PREFIX: &str = "vault.key.tmp-";

/// Why a key file was not read or written. Fixed words; no path, no byte of the content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFileError {
    /// Not a plain file, too big, or readable/writable by others or owned by another user.
    Untrusted,
    /// The text is not the four lines.
    Shape,
    /// The file system said no.
    Io,
    /// The db has no binding row, or the record does not name this db and generation.
    Binding,
    /// A write-ahead log or shared-memory file of the db is still next to it: the swap would apply it to the wrong file.
    Sidecar,
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Untrusted => "untrusted",
            Self::Shape => "shape",
            Self::Io => "io",
            Self::Binding => "binding",
            Self::Sidecar => "sidecar",
        })
    }
}

impl std::error::Error for KeyFileError {}

/// The folder of `vault.db`, where the record files live.
#[derive(Clone, Debug)]
pub struct KeyFolder(PathBuf);

impl KeyFolder {
    /// The folder that holds the vault file.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self(dir.to_path_buf())
    }

    /// Read `name` (`KEY_FILE` or `NEXT_FILE`); `None` when it is not there.
    ///
    /// # Errors
    /// [`KeyFileError::Untrusted`] before any byte is read; [`KeyFileError::Shape`]; [`KeyFileError::Io`].
    pub fn read(&self, name: &str) -> Result<Option<KeyFileText>, KeyFileError> {
        let path = self.0.join(name);
        // The checks are made on the OPEN handle (fstat), never on the path: a link or a FIFO swapped in between cannot be followed (W2-M1).
        let file = match open_no_follow(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if is_link_refusal(&e) => return Err(KeyFileError::Untrusted),
            Err(_) => return Err(KeyFileError::Io),
        };
        let meta = file.metadata().map_err(|_| KeyFileError::Io)?;
        if !meta.is_file() || meta.len() > FILE_MAX as u64 || !trusted(&meta) {
            return Err(KeyFileError::Untrusted);
        }
        // Bounded again at the read itself: a file that grew after the look is cut at the limit and then refused by the parser (Advisor 4 card).
        let mut text = String::new();
        file.take(FILE_MAX as u64 + 1)
            .read_to_string(&mut text)
            .map_err(|_| KeyFileError::Io)?;
        KeyFileText::parse(&text)
            .map(Some)
            .map_err(|_| KeyFileError::Shape)
    }

    /// Write `text` as `name`, atomically (see the module head).
    ///
    /// # Errors
    /// [`KeyFileError::Io`].
    pub fn write(&self, name: &str, text: &KeyFileText) -> Result<(), KeyFileError> {
        let temp = self.0.join(format!("{TEMP_PREFIX}{}", random_suffix()?));
        let done = (|| {
            let mut file = create_private(&temp)?;
            file.write_all(text.render().as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, self.0.join(name))?;
            self.sync_folder()
        })();
        if done.is_err() {
            let _ = fs::remove_file(&temp);
        }
        done.map_err(|_| KeyFileError::Io)
    }

    /// Make `vault.key.next` the record: rename it over `vault.key` and flush the folder (the last step of the two-phase swap).
    ///
    /// # Errors
    /// [`KeyFileError::Io`].
    pub fn promote_next(&self) -> Result<(), KeyFileError> {
        self.rename(NEXT_FILE, KEY_FILE)
    }

    /// Rename `from` to `to` in the folder and flush the folder (the last step of create and of the swap).
    ///
    /// # Errors
    /// [`KeyFileError::Io`].
    pub fn rename(&self, from: &str, to: &str) -> Result<(), KeyFileError> {
        fs::rename(self.0.join(from), self.0.join(to)).map_err(|_| KeyFileError::Io)?;
        self.sync_folder().map_err(|_| KeyFileError::Io)
    }

    /// Remove `name` (a record file); a file that is not there is not an error.
    ///
    /// # Errors
    /// [`KeyFileError::Io`].
    pub fn remove(&self, name: &str) -> Result<(), KeyFileError> {
        match fs::remove_file(self.0.join(name)) {
            Ok(()) => self.sync_folder().map_err(|_| KeyFileError::Io),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(KeyFileError::Io),
        }
    }

    /// Remove the temp files a stopped write left behind (only names with the temp prefix; never a record file).
    ///
    /// # Errors
    /// [`KeyFileError::Io`] when the folder cannot be listed.
    pub fn clean_temps(&self) -> Result<usize, KeyFileError> {
        let mut removed = 0;
        for entry in fs::read_dir(&self.0)
            .map_err(|_| KeyFileError::Io)?
            .flatten()
        {
            let is_temp = entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(TEMP_PREFIX));
            if is_temp
                && entry.file_type().is_ok_and(|t| t.is_file())
                && fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    // On a system without a folder flush the answer is always Ok and `self` is unused: the same signature as the unix branch.
    #[cfg_attr(not(unix), allow(clippy::unused_self, clippy::unnecessary_wraps))]
    fn sync_folder(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            fs::File::open(&self.0)?.sync_all()
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }
}

fn random_suffix() -> Result<String, KeyFileError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| KeyFileError::Io)?;
    Ok(b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    }))
}

#[cfg(unix)]
pub(crate) fn create_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn create_private(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Open for reading without following a link and without blocking on a FIFO (the type is judged after the open, on the handle).
#[cfg(unix)]
fn open_no_follow(path: &Path) -> std::io::Result<fs::File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(path)
}

/// A link in the place of the file is refused by the open itself (`ELOOP`).
#[cfg(unix)]
fn is_link_refusal(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
}

/// Mode 0600-like (no group or other bits) and owned by the user this process runs as (`geteuid`; no `/proc`, so it works on every Unix).
#[cfg(unix)]
fn trusted(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    meta.permissions().mode().trailing_zeros() >= 6
        && meta.uid() == rustix::process::geteuid().as_raw()
}

#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> std::io::Result<fs::File> {
    fs::File::open(path)
}

#[cfg(not(unix))]
fn is_link_refusal(_e: &std::io::Error) -> bool {
    false
}

#[cfg(not(unix))]
fn trusted(_meta: &fs::Metadata) -> bool {
    true
}
