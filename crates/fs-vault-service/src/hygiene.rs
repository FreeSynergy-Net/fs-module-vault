//! Hygiene: is the program file on the other end of a connection a stranger? It can only refuse earlier.
//!
//! Pattern: Strategy ([`HygieneSource`]) – the system (production) or a script (tests); the service asks it once per connection
//! with the [`Caller`] fs-rpc measured, and keeps the answer for that connection. Deviation from the former peer check: it names
//! no door and grants nothing. A door is GIVEN by the host at `introduce` (CUT-vault-door-V0 D1); hygiene is only [`screen`], which
//! takes the door's decision and returns it unchanged or an earlier refusal, so it cannot turn a no into a yes.
//!
//! `None` means "not a program file of the trusted path": a stranger.

use std::path::Path;

use crate::program_file::{ProgramFile, ProgramLayout, exe_of_pid, runs_from};
use fs_kernel_os::link::Caller;
use fs_kernel_trusted_path::{ImagePath, SystemPlaces};

/// Pattern: Strategy – how the program file behind a connection is looked at (the system in production, a script in tests).
pub trait HygieneSource {
    /// The shape of the program file on the other end of `caller`'s connection, or `None` when it is no program of the trusted path.
    fn look(&self, caller: &Caller) -> Option<ProgramFile>;
}

/// The system's answer: pid (measured by the system, never said by the peer) to the program file to its identity.
///
/// Pattern: Strategy (production variant) + Specification – the identity is the shape of the path ([`program_of_exe`]) AND the
/// check of the places (owner root, nobody else can write it, no link on the way). A build in `target/`, a deleted file or an
/// unreadable `exe` has none.
///
/// The order is: read the `exe` link, the shape of the path, the check of the places, then `dev`+`ino` of `/proc/<pid>/exe`
/// against the file at the path ([`runs_from`]); a process in another mount namespace shows a path that is not its file and
/// has none.
///
/// Honest, what this does NOT stop (a peer with our own uid is outside the threat model, there is no border against it):
/// - A peer that is a real program of the trusted path and uses its own rights wrongly (same uid, no border).
/// - `exec` after `connect`, only partly closed: `peer_watch.rs` takes a snapshot at the accept (pid, start time, device + inode of the program file) and every
///   call that releases or changes material looks again; a replaced image is refused on its NEXT call, as a stranger, for good (Linux; Windows has no
///   exec-replace of a running image). It cannot stop (a) an answer that is already in the socket buffer when the exec happens, and (b) a child that inherited
///   the descriptor while the original process lives on unchanged (the snapshot is of the original process).
/// - `LD_PRELOAD`, `ptrace` or another injection into a real program of the trusted path (same uid).
/// - A time gap between the checks (the file could be replaced between `readlink` and `stat`); small, not zero.
///
/// A peer that is not dumpable for us is `None` (its `exe` link cannot be read).
///
/// An identity NEVER grants (V5/D8): it only keeps a program from being a stranger; the door decides what it may do and
/// [`screen`] can only narrow that. Where the program of a peer cannot be found or proven (no `/proc`, a process that is not
/// proven to be the peer), there is no identity, and that is never more permissive than having one.
#[derive(Clone, Debug)]
pub struct SystemHygiene {
    places: SystemPlaces,
    layout: ProgramLayout,
}

impl SystemHygiene {
    /// The real places of the system.
    #[must_use]
    pub fn standard() -> Self {
        Self::with(SystemPlaces::standard())
    }

    /// Other places for the check (the tests make their own); the layout of the program files stays the system's.
    #[must_use]
    pub fn with(places: SystemPlaces) -> Self {
        Self {
            places,
            layout: ProgramLayout::standard(),
        }
    }

    /// The same, with another layout of the program files (the tests run the Windows form under Linux, too).
    #[must_use]
    pub fn with_layout(mut self, layout: ProgramLayout) -> Self {
        self.layout = layout;
        self
    }

    /// The identity of the program file `exe`: the shape of the path, then the check of the places.
    #[must_use]
    pub fn identify(&self, exe: &Path) -> Option<ProgramFile> {
        self.identify_image(&ImagePath::from_path(exe).ok()?)
    }

    /// The identity of a program file the system named (the image of a process): the shape, then the check of the places.
    #[must_use]
    pub fn identify_image(&self, image: &ImagePath) -> Option<ProgramFile> {
        let id = self.layout.identify(image)?;
        self.places.check(image.as_path()).ok()?;
        Some(id)
    }

    /// The identity of a peer from what the transport measured: the image it PROVED at the accept when there is one (Windows), else
    /// the pid (Unix). A proven image is judged alone, never mixed with the pid; neither one, or an unproven peer, is no identity.
    #[must_use]
    pub fn identify_peer(
        &self,
        image: Option<&ImagePath>,
        pid: Option<u32>,
    ) -> Option<ProgramFile> {
        match image {
            Some(image) => self.identify_image(image),
            None => self.identify_pid(pid?),
        }
    }

    /// The identity of process `pid`.
    #[must_use]
    pub fn identify_pid(&self, pid: u32) -> Option<ProgramFile> {
        let exe = exe_of_pid(pid)?;
        let id = self.identify(&exe)?;
        runs_from(pid, &exe).then_some(id)
    }
}

impl HygieneSource for SystemHygiene {
    /// Where the transport PROVED the peer's image at the accept (Windows: `Caller::peer_image`) that image is judged; otherwise the
    /// pid the system measured is (Unix). An image the transport did not prove is never replaced by a guess: no identity.
    fn look(&self, caller: &Caller) -> Option<ProgramFile> {
        self.identify_peer(caller.peer_image(), caller.pid())
    }
}

/// A script: the identities are given in order, one per connection (the tests of two peers in one process).
///
/// Pattern: Strategy (test variant) – never compiled into the service binary.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
pub struct ScriptedHygiene {
    next: std::cell::RefCell<std::collections::VecDeque<Option<ProgramFile>>>,
}

#[cfg(any(test, feature = "testing"))]
impl ScriptedHygiene {
    /// The answers, in the order of the connections; after the last one every connection is `None`.
    #[must_use]
    pub fn new(answers: impl IntoIterator<Item = Option<ProgramFile>>) -> Self {
        Self {
            next: std::cell::RefCell::new(answers.into_iter().collect()),
        }
    }
}

#[cfg(any(test, feature = "testing"))]
impl HygieneSource for ScriptedHygiene {
    fn look(&self, _caller: &Caller) -> Option<ProgramFile> {
        self.next.borrow_mut().pop_front().flatten()
    }
}

/// Pattern: Decorator over a decision – hygiene screens the door's decision: a stranger is refused early; a clean file changes
/// NOTHING (the door's yes stays its yes, the door's no or not-yet stays as it was). There is no path from a no to a yes here.
///
/// # Errors
/// `NotAllowed` for a stranger (hidden and absent are one answer); otherwise whatever `decision` was.
pub fn screen(
    source: &dyn HygieneSource,
    caller: &Caller,
    decision: Result<(), fs_vault::Refusal>,
) -> Result<(), fs_vault::Refusal> {
    screen_seen(&source.look(caller), decision)
}

/// The same screen over the look that was taken ONCE when the connection came (K2): the root of a connection keeps the look and
/// screens every door decision of that connection with it. Still only narrows: a stranger is refused, a clean file changes nothing.
///
/// # Errors
/// `NotAllowed` for a stranger (no identity); otherwise whatever `decision` was.
pub fn screen_seen(
    seen: &Option<ProgramFile>,
    decision: Result<(), fs_vault::Refusal>,
) -> Result<(), fs_vault::Refusal> {
    match seen {
        Some(_clean) => decision,
        None => Err(fs_vault::Refusal::NotAllowed),
    }
}

/// The same answer for every connection (the wire tests: one test process is "the program").
///
/// Pattern: Strategy (test variant) – never compiled into the service binary.
#[cfg(any(test, feature = "testing"))]
#[derive(Clone, Debug)]
pub struct FixedHygiene(pub Option<ProgramFile>);

#[cfg(any(test, feature = "testing"))]
impl HygieneSource for FixedHygiene {
    fn look(&self, _caller: &Caller) -> Option<ProgramFile> {
        self.0.clone()
    }
}
