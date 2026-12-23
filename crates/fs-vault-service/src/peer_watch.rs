//! Is the process on the other end of a connection still the one that connected, running the same program image?
//!
//! Pattern: Memento (what was true of the peer at the accept: pid, start time, the identity of the program file) + Strategy (`PeerWatch`: the system in
//! production, a script in tests) + Tell, don't ask (the connection's [`PeerGuard`] says yes or no; nobody compares by hand).
//!
//! Why: on Unix an `exec` keeps the open file descriptors. A program the vault allowed can connect, introduce, and `exec` into ANY other program that then holds the
//! connected socket with the allowed door. Hygiene looks at the program file ONCE (K2, at the accept); this is the re-look before every call that releases or changes
//! material (`served.rs`, one place). A change, a vanished process or an unreadable `/proc` refuses, with the answer of a stranger, and the connection stays refused
//! (sticky: it is never silently introduced again). Unix with `/proc` (Linux) only: Windows cannot replace the image of a running process, so it needs none (said
//! here); other Unix systems are not built and fail closed.
//!
//! The look is made twice around a wait: before the call (`looked`) and again after the last await (`after_the_wait`), because a consent can take minutes.
//!
//! Honest limits: an answer already on its way when the exec happens, and a child that inherited the descriptor while the original process lives on unchanged,
//! are not covered. An allowed program that is itself an interpreter and runs another script keeps the same device and inode: the program identity names ANY
//! file of the program folder (`ProgramLayout`), so what keeps an interpreter out is the catalog (a door exists only for a program a package declares), not this
//! look. No catalog declares an interpreter, and a FreeSynergy program must never offer to run arbitrary code.

#[cfg(target_os = "linux")]
use std::cell::Cell;
use std::rc::Rc;

use fs_rpc::Caller;

/// Pattern: Tell, don't ask - the look at the peer of ONE connection: does it still run what it ran at the accept?
pub trait PeerGuard {
    /// `true` only when the peer is provably the same process with the same program image. Anything else (changed, gone, unreadable) is `false`, and stays `false`.
    fn unchanged(&self) -> bool;
}

/// Pattern: Strategy - how the guard of a connection is made (the system in production, a script in tests).
pub trait PeerWatch {
    /// The guard of the connection of `caller`, taken at the accept.
    fn guard_for(&self, caller: &Caller) -> Rc<dyn PeerGuard>;
}

#[cfg(target_os = "linux")]
/// Pattern: Memento - what the system said of a peer process at one moment: its pid, the start time of that process (against the reuse of a pid) and the identity
/// (device + inode) of the file it runs (never the path text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSnapshot {
    pid: u32,
    start: u64,
    exe: (u64, u64),
}

#[cfg(target_os = "linux")]
impl PeerSnapshot {
    /// The snapshot of process `pid` as `/proc` says it now; `None` when it cannot be read (gone, not dumpable for us, no `/proc`): fail closed.
    #[must_use]
    pub fn of_pid(pid: u32) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let exe = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
        Some(Self {
            pid,
            start: start_time(&stat)?,
            exe: (exe.dev(), exe.ino()),
        })
    }

    /// The same snapshot with another start time: a pid that was reused by another process (tests only).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_start(mut self, start: u64) -> Self {
        self.start = start;
        self
    }
}

/// Field 22 of `/proc/<pid>/stat`: the start time in clock ticks since boot. The name (field 2) sits in parentheses and may hold spaces and parentheses, so the
/// fields are counted after the LAST `)`.
#[cfg(target_os = "linux")]
fn start_time(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // After the name come state (field 3), ppid (4) ... the start time is field 22: index 19 after the state.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Pattern: Memento holder - the guard of a connection that took a snapshot at the accept; once it said no, it says no for good.
#[cfg(target_os = "linux")]
struct Held {
    snapshot: Option<PeerSnapshot>,
    broken: Cell<bool>,
    now: fn(u32) -> Option<PeerSnapshot>,
}

#[cfg(target_os = "linux")]
impl PeerGuard for Held {
    fn unchanged(&self) -> bool {
        if self.broken.get() {
            return false;
        }
        let same = self
            .snapshot
            .is_some_and(|before| (self.now)(before.pid) == Some(before));
        if !same {
            self.broken.set(true);
        }
        same
    }
}

/// Pattern: Null Object (fail closed) - a guard that never lets a releasing call through: the default of a root nobody gave a guard, and a system without a way to look at its peers.
pub struct Refusing;

impl PeerGuard for Refusing {
    fn unchanged(&self) -> bool {
        false
    }
}

/// Pattern: Strategy (production) - `/proc` on Linux; Windows needs no look (an image cannot be replaced under a running process); every other system refuses.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcPeers;

#[cfg(target_os = "linux")]
impl ProcPeers {
    /// The guard of the peer process `pid` (`None` = the system measured none: the guard refuses, fail closed). The snapshot is taken NOW.
    #[must_use]
    pub fn guard_of_pid(pid: Option<u32>) -> Rc<dyn PeerGuard> {
        Self::guard_of(pid.and_then(PeerSnapshot::of_pid))
    }

    /// The guard of a snapshot taken earlier (the tests change the start time to play a reused pid).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn guard_of_snapshot(snapshot: PeerSnapshot) -> Rc<dyn PeerGuard> {
        Self::guard_of(Some(snapshot))
    }

    fn guard_of(snapshot: Option<PeerSnapshot>) -> Rc<dyn PeerGuard> {
        Rc::new(Held {
            snapshot,
            broken: Cell::new(false),
            now: PeerSnapshot::of_pid,
        })
    }
}

impl PeerWatch for ProcPeers {
    #[cfg(target_os = "linux")]
    fn guard_for(&self, caller: &Caller) -> Rc<dyn PeerGuard> {
        Self::guard_of_pid(caller.pid())
    }

    #[cfg(windows)]
    fn guard_for(&self, _: &Caller) -> Rc<dyn PeerGuard> {
        Rc::new(Always)
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn guard_for(&self, _: &Caller) -> Rc<dyn PeerGuard> {
        Rc::new(Refusing)
    }
}

/// A guard that always says yes: Windows (no exec-replace of an image), and the tests that are not about this.
#[cfg(any(windows, test, feature = "testing"))]
pub struct Always;

#[cfg(any(windows, test, feature = "testing"))]
impl PeerGuard for Always {
    fn unchanged(&self) -> bool {
        true
    }
}

/// Pattern: Null Object (tests) - every connection is unwatched.
#[cfg(any(test, feature = "testing"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct Unwatched;

#[cfg(any(test, feature = "testing"))]
impl PeerWatch for Unwatched {
    fn guard_for(&self, _: &Caller) -> Rc<dyn PeerGuard> {
        Rc::new(Always)
    }
}

/// Pattern: Facade - the two looks at the peer of a new connection, in the ONE order that keeps them on ONE image: the snapshot FIRST, then hygiene judges the program file, then
/// the guard is asked once more. A peer that execs between the snapshot and the judgement is caught by that last question (the guard breaks for good and the program
/// counts as a stranger), so hygiene never judges one image while the guard remembers another.
#[must_use]
pub fn watched_peer(
    hygiene: &dyn crate::hygiene::HygieneSource,
    peers: &dyn PeerWatch,
    caller: &Caller,
) -> (Option<crate::program_file::ProgramFile>, Rc<dyn PeerGuard>) {
    let guard = peers.guard_for(caller);
    let seen = hygiene.look(caller);
    let seen = if guard.unchanged() { seen } else { None };
    (seen, guard)
}

/// The look AFTER the last await: a call that waits for the person (consent can take minutes) looks again right before the core releases or changes anything,
/// so an `exec` during the wait gets nothing. The answer is the stranger's, and the proof that was given is dropped unused.
///
/// # Errors
/// `no-access`: the peer is no longer the process and the program that connected.
pub(crate) fn after_the_wait(
    guard: &dyn PeerGuard,
) -> Result<(), fs_kernel_interfaces::vault::VaultDenied> {
    if guard.unchanged() {
        Ok(())
    } else {
        Err(fs_kernel_interfaces::vault::VaultDenied::no_access())
    }
}

/// The actions that release or change nothing and so skip the look: the ONE place of that list. Every other action (and every new one) is looked at first.
#[must_use]
pub fn releases_nothing(action: fs_kernel_interfaces::vault::VaultAction) -> bool {
    use fs_kernel_interfaces::vault::VaultAction;
    matches!(action, VaultAction::Meta | VaultAction::List)
}
