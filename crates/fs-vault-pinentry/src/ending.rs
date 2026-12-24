//! Ending a pinentry: the polite signal first, the kill after, and the watchdog that does it at the deadline.
//!
//! Pattern: Template Method (the ending is always TERM, courtesy, KILL) – shared by the drop of a session and by its watchdog.

use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::session::locked;

/// The longest courtesy anyone may ask for: the watchdog holds the child lock while it waits, so a big value would push the end
/// past the deadline (a floor in code, advisors 1 + 2).
pub(crate) const COURTESY_CEILING: Duration = Duration::from_secs(2);

/// Ends the child and everything in its process group (a pinentry that started a helper of its own): first the polite signal, so a
/// terminal prompt can put the person's terminal right again, then, after `courtesy` or when the leader has gone (it is not reaped
/// here: its pid stays ours), the kill of the whole group.
pub(crate) fn end(child: &mut Child, courtesy: Duration) {
    // No process groups off unix: the leader alone is ended, at once.
    #[cfg(not(unix))]
    let _ = courtesy;
    #[cfg(unix)]
    if let Some(group) = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
        // A program that is no group leader (it draws on the service's terminal): the polite signal goes to the program itself.
        let _ = rustix::process::kill_process(group, rustix::process::Signal::TERM);
        let until = std::time::Instant::now() + courtesy.min(COURTESY_CEILING);
        while std::time::Instant::now() < until && !has_left(group) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
}

/// The leader has exited (and is still waitable: nothing is reaped here).
#[cfg(unix)]
fn has_left(leader: rustix::process::Pid) -> bool {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    waitid(
        WaitId::Pid(leader),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
    )
    .is_ok_and(|status| status.is_some())
}

/// Ends the child when `deadline` passes before the returned sender is dropped.
pub(crate) fn watchdog(
    child: &Arc<Mutex<Child>>,
    reaped: &Arc<AtomicBool>,
    deadline: Duration,
    courtesy: Duration,
) -> Sender<()> {
    let (release, wait) = mpsc::channel::<()>();
    let child = Arc::clone(child);
    let reaped = Arc::clone(reaped);
    std::thread::spawn(move || {
        if let Err(RecvTimeoutError::Timeout) = wait.recv_timeout(deadline) {
            let mut child = locked(&child);
            if !reaped.load(Ordering::SeqCst) {
                end(&mut child, courtesy);
            }
        }
    });
    release
}
