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
/// # Errors
/// As [`serve_until`], or `open` failed.
pub fn run_service<F, Fut>(socket: &Path, identity: ServerIdentity, open: F) -> io::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<Connections>>,
{
    run_until_signal_callers(socket, identity, open)
}
