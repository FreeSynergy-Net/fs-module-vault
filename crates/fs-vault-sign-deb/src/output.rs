//! Pattern: Unit of Work – the two outputs `InRelease` and `Release.gpg` in one folder: refused when either exists, else each
//! written to a temporary file beside it and renamed into place (`Release.gpg` first, `InRelease` last).
//!
//! # Guarantees
//! 1. An output that exists before the call is refused; nothing is overwritten.
//! 2. A failed write leaves neither output and removes the temporary files; a reader never sees a half-written file.
//! 3. Plain `std` only: the same on Linux and Windows.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use crate::{SignDebRefused, SignedRelease};

/// The file name of the clear-signed Release.
pub const IN_RELEASE_FILE: &str = "InRelease";
/// The file name of the detached signature of the Release.
pub const RELEASE_GPG_FILE: &str = "Release.gpg";

/// Refuses a folder that holds `InRelease` or `Release.gpg`.
pub(crate) fn free(out: &Path) -> Result<(), SignDebRefused> {
    let taken = [IN_RELEASE_FILE, RELEASE_GPG_FILE]
        .iter()
        .any(|name| out.join(name).symlink_metadata().is_ok());
    if taken {
        Err(SignDebRefused::OutputExists)
    } else {
        Ok(())
    }
}

fn temporary(out: &Path, name: &str) -> PathBuf {
    out.join(format!(".{name}.{}.partial", std::process::id()))
}

fn written(temp: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(temp)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn placed(out: &Path, signed: &SignedRelease, temps: &[PathBuf; 2]) -> io::Result<()> {
    written(&temps[0], &signed.release_gpg)?;
    written(&temps[1], &signed.in_release)?;
    free(out).map_err(|_| io::Error::from(io::ErrorKind::AlreadyExists))?;
    std::fs::rename(&temps[0], out.join(RELEASE_GPG_FILE))?;
    std::fs::rename(&temps[1], out.join(IN_RELEASE_FILE)).inspect_err(|_| {
        let _ = std::fs::remove_file(out.join(RELEASE_GPG_FILE));
    })
}

/// Writes both files of `signed` into `out`.
pub(crate) fn write_both(out: &Path, signed: &SignedRelease) -> Result<(), SignDebRefused> {
    let temps = [
        temporary(out, RELEASE_GPG_FILE),
        temporary(out, IN_RELEASE_FILE),
    ];
    placed(out, signed, &temps).map_err(|_| {
        for temp in &temps {
            let _ = std::fs::remove_file(temp);
        }
        SignDebRefused::Write
    })
}
