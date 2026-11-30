//! The start lock: one holder per vault file, for as long as the holder lives.
//!
//! Pattern: Guard (RAII, scoped locking) – the lock is a file lock (`flock` on Unix, `LockFileEx` on Windows, both
//! through `std::fs::File::try_lock`) that is released when the guard drops; the waiting is a poll on a plain
//! thread, so it needs no timer of the async runtime (a runtime without a time driver would panic) and is capped.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::open::OpenError;

/// How long a start waits for the lock before it answers `busy`.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(30);

const POLL: Duration = Duration::from_millis(20);

/// The held lock of one vault file. Dropping it frees the file for the next start.
#[derive(Debug)]
pub struct StartLock {
    _file: File,
}

/// The path of the lock file next to the vault file (`<path>.lock`). Never delete it while a start holds it.
///
/// Public on purpose: a program that scans the files next to the vault (the byte scan of the tests) must skip it, because
/// on Windows the held lock file is unreadable for others.
#[must_use]
pub fn lock_path(path: &Path) -> PathBuf {
    let mut n = path.as_os_str().to_owned();
    n.push(".lock");
    PathBuf::from(n)
}

/// Poll until the lock is taken or `wait` is over.
fn take(path: &Path, wait: Duration) -> Result<StartLock, OpenError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path(path))
        .map_err(|e| OpenError::Io(e.to_string()))?;
    // `None` = the sum overflows (e.g. `Duration::MAX`): wait without an end instead of panicking.
    let end = Instant::now().checked_add(wait);
    let waiting = || end.is_none_or(|e| Instant::now() < e);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(StartLock { _file: file }),
            Err(TryLockError::WouldBlock) if waiting() => std::thread::sleep(POLL),
            Err(TryLockError::WouldBlock) => return Err(OpenError::Busy),
            Err(TryLockError::Error(e)) => return Err(OpenError::Io(e.to_string())),
        }
    }
}

impl StartLock {
    /// Take the lock of `path`, waiting at most `wait`; the wait runs on its own thread and needs no runtime timer.
    ///
    /// If the caller is cancelled (the future is dropped), the hand-over `send` fails and the lock is dropped at once,
    /// so a cancelled caller never keeps the lock; the thread lives at most `wait` plus one poll (unbounded for a `wait` that overflows, e.g. `Duration::MAX`: a cancelled caller then leaves a polling thread behind until the file is free; it takes the lock for a moment and lets it go again, which is harmless).
    ///
    /// # Errors
    /// `Busy` after `wait`; `Io` when the lock file cannot be made or locked, or the waiting thread died.
    pub async fn acquire(path: &Path, wait: Duration) -> Result<Self, OpenError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let path = path.to_owned();
        std::thread::Builder::new()
            .name("vault-start-lock".into())
            .spawn(move || {
                // If the caller is gone, the send fails and the lock drops with the result.
                let _ = tx.send(take(&path, wait));
            })
            .map_err(|e| OpenError::Io(e.to_string()))?;
        rx.await
            .unwrap_or_else(|_| Err(OpenError::Io("start lock thread ended".into())))
    }
}
