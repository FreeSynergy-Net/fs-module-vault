//! The serve loop: bind the socket, hand every connection its own root, until told to stop.
//!
//! Pattern: Template method (fs-rpc owns the loop: bind, accept, `SO_PEERCRED`, one capability per connection, stop) - this file
//! only names the vault's two entry points. The socket is bound by fs-rpc's `bind_socket`: the folder must be this user's and
//! closed to others, a live server holds a lock on it, and only this user may connect (D4c). The listener is local (`LocalSet`),
//! as every object of the service is `Rc`.

use std::future::Future;
use std::io;
use std::path::Path;

use fs_rpc::{ServerIdentity, bind_socket, run_until_signal_callers, serve_callers};

use crate::harden::{HardenError, harden_process};

use super::connection::Connections;

/// Serve on `socket` until `shutdown` resolves. Must run on a `LocalSet`. The socket is removed on return.
///
/// # Errors
/// The socket cannot be bound (a live server owns it, others can write in its folder) or the listener failed.
pub async fn serve_until(
    socket: &Path,
    connections: Connections,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let bound = bind_socket(socket).await?;
    serve_callers(bound, connections, shutdown).await
}

/// The program's main loop: serve on `socket` until a stop signal (SIGINT, SIGTERM) or a stop request; `open` builds the
/// connection factory (it may open the vault file, which can take time; a stop meanwhile ends the run without an error).
///
/// The process is hardened FIRST (before the socket is bound and before any key is fetched by `open`); when the system refuses, nothing
/// is served (B7, S4: a same-user `ptrace` into the service would defeat every proof).
///
/// # Errors
/// As [`serve_until`], or `open` failed, or the process could not be hardened.
pub fn run_service<F, Fut>(socket: &Path, identity: ServerIdentity, open: F) -> io::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<Connections>>,
{
    harden_first(harden_process)?;
    run_until_signal_callers(socket, identity, open)
}

/// Run the hardening step and turn a refusal into an error that stops the service; `Ok(false)` (nothing to do on this system) goes on.
fn harden_first(harden: impl FnOnce() -> Result<bool, HardenError>) -> io::Result<()> {
    let done = harden().map_err(io::Error::other)?;
    // Said out loud, never silent: on a system without hardening the proofs of B1 do not stop a same-user memory read.
    eprintln!(
        "fs-vault-service: {}",
        if done {
            "process hardened (not dumpable)"
        } else {
            "nothing to harden on this system (no protection against a same-user memory read)"
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_hardening_stops_the_service() {
        let refused = harden_first(|| Err(HardenError::refused("prctl")));
        assert!(refused.is_err());
    }

    #[test]
    fn a_done_or_not_needed_hardening_goes_on() {
        assert!(harden_first(|| Ok(true)).is_ok());
        assert!(harden_first(|| Ok(false)).is_ok());
    }
}
