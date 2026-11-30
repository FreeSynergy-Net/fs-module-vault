//! Which program is on the other end of a connection.
//!
//! Pattern: Strategy ([`PeerSource`]) – the system (production) or a script (tests); the service asks it once per connection
//! with the [`Caller`] fs-rpc measured, and keeps the answer for that connection.
//!
//! `None` means "not a program of the trusted path" and is fail closed: no lease, no manage, no read, only `lock`.

use std::path::Path;

use fs_rpc::Caller;
use fs_trusted_path::SystemPlaces;
use fs_vault::ProgramId;

use crate::exe_identity::{exe_of_pid, program_of_exe};

/// How the program behind a connection is found.
pub trait PeerSource {
    /// The identity of the program on the other end of `caller`'s connection, or `None` when it is no program of the trusted path.
    fn program_of(&self, caller: &Caller) -> Option<ProgramId>;
}

/// The system's answer: pid (measured by the system, never said by the peer) to the program file to its identity.
///
/// Pattern: Strategy (production variant) + Specification – the identity is the shape of the path ([`program_of_exe`]) AND the
/// check of the places (owner root, nobody else can write it, no link on the way). A build in `target/`, a deleted file or an
/// unreadable `exe` has none.
///
/// Honest: the pid is true at `connect`; between `connect` and the `readlink` it could be reused (pidfd closes it, a card for
/// TS-7). A peer that is not dumpable for us is `None`. Against an attacker with the same rights this is no border at all.
#[derive(Clone, Debug)]
pub struct SystemPeers {
    places: SystemPlaces,
}

impl SystemPeers {
    /// The real places of the system.
    #[must_use]
    pub fn standard() -> Self {
        Self::with(SystemPlaces::standard())
    }

    /// Other places (the tests make their own).
    #[must_use]
    pub fn with(places: SystemPlaces) -> Self {
        Self { places }
    }

    /// The identity of the program file `exe`: the shape of the path, then the check of the places.
    #[must_use]
    pub fn identify(&self, exe: &Path) -> Option<ProgramId> {
        let id = program_of_exe(exe)?;
        self.places.check(exe).ok()?;
        Some(id)
    }

    /// The identity of process `pid`.
    #[must_use]
    pub fn identify_pid(&self, pid: u32) -> Option<ProgramId> {
        self.identify(&exe_of_pid(pid)?)
    }
}

impl PeerSource for SystemPeers {
    fn program_of(&self, caller: &Caller) -> Option<ProgramId> {
        self.identify_pid(caller.pid()?)
    }
}

/// A script: the identities are given in order, one per connection (the tests of two peers in one process).
///
/// Pattern: Strategy (test variant) – never compiled into the service binary.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
pub struct ScriptedPeers {
    next: std::cell::RefCell<std::collections::VecDeque<Option<ProgramId>>>,
}

#[cfg(any(test, feature = "testing"))]
impl ScriptedPeers {
    /// The answers, in the order of the connections; after the last one every connection is `None`.
    #[must_use]
    pub fn new(answers: impl IntoIterator<Item = Option<ProgramId>>) -> Self {
        Self {
            next: std::cell::RefCell::new(answers.into_iter().collect()),
        }
    }
}

#[cfg(any(test, feature = "testing"))]
impl PeerSource for ScriptedPeers {
    fn program_of(&self, _caller: &Caller) -> Option<ProgramId> {
        self.next.borrow_mut().pop_front().flatten()
    }
}
