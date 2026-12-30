//! Pattern: Unit of Work – the output of a signed package: refused when it exists or is the input, else written to a temporary file
//! in the output folder and renamed into place.
//!
//! # Guarantees
//! 1. An output that exists before the call is refused (the input itself as `output-is-input`); nothing is overwritten.
//! 2. A failed write leaves no output and removes its temporary file; a reader never sees a half-written package at the output.
//! 3. Plain `std` only: the same on Linux and Windows.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use rpm::Package;

use crate::SignRpmRefused;

/// Refuses an output that exists (the input as [`SignRpmRefused::SameFile`]).
pub(crate) fn free(input: &Path, output: &Path) -> Result<(), SignRpmRefused> {
    if !output.exists() {
        return Ok(());
    }
    let same = match (input.canonicalize(), output.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    Err(if same {
        SignRpmRefused::SameFile
    } else {
        SignRpmRefused::OutputExists
    })
}

fn temporary(output: &Path) -> Option<PathBuf> {
    let name = output.file_name()?;
    let folder = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = OsString::from(".");
    temp.push(name);
    temp.push(format!(".{}.partial", std::process::id()));
    Some(folder.join(temp))
}

fn written(package: &Package, temp: &Path, output: &Path) -> io::Result<()> {
    let file = OpenOptions::new().write(true).create_new(true).open(temp)?;
    let mut out = BufWriter::new(file);
    package.write(&mut out).map_err(io::Error::other)?;
    out.flush()?;
    let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(temp, output)
}

/// Writes `package` to `output` through a temporary file beside it.
pub(crate) fn write_atomically(package: &Package, output: &Path) -> Result<(), SignRpmRefused> {
    let temp = temporary(output).ok_or(SignRpmRefused::Write)?;
    written(package, &temp, output).map_err(|_| {
        let _ = std::fs::remove_file(&temp);
        SignRpmRefused::Write
    })
}
