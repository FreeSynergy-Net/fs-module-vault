//! Process hardening: nobody of the same user may read the memory of the vault process.
//!
//! Pattern: Template step (one call at the start of `serve`, before any key is fetched) with a per-system variant: Linux sets
//! `PR_SET_DUMPABLE = 0` (`ptrace` and `/proc/<pid>/mem` of a process of the same uid are refused) AND the core file size limit 0 (soft and
//! hard, review V-M4: with `suid_dumpable = 2` and a core handler such as systemd-coredump a crash would otherwise write the opened
//! identity and the engine's key text to disk); other systems
//! do nothing and say so (`Ok(false)`): Windows has no equivalent here yet (WIN-HOST), macOS is not in stage 1.
//!
//! Honest limit: this protects the vault process only, not the keyring, and not against root.

use std::fmt;

/// The system refused to harden the process. Never holds a value.
#[derive(Debug)]
pub struct HardenError(String);

impl HardenError {
    /// A refusal with the system's word (tests and the platform variants).
    #[must_use]
    pub fn refused(why: &str) -> Self {
        Self(why.to_string())
    }
}

impl fmt::Display for HardenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "harden: {}", self.0)
    }
}

impl std::error::Error for HardenError {}

/// Make the process not dumpable. `Ok(true)` when it was done, `Ok(false)` where this system has nothing to do (a no-op, not
/// a failure: the caller logs which one it was).
///
/// # Errors
/// The system refused (`prctl` failed): the service must not go on without it.
#[cfg(target_os = "linux")]
pub fn harden_process() -> Result<bool, HardenError> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    // Soft and hard: the process cannot take the limit back. First, so that nothing is dumpable at any moment without it.
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(|e| HardenError(format!("core limit: {e}")))?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|e| HardenError(e.to_string()))?;
    Ok(true)
}

/// Make the process not dumpable: nothing to do on this system (see the module doc).
///
/// # Errors
/// Never on this system.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)] // one signature on every system
pub fn harden_process() -> Result<bool, HardenError> {
    Ok(false)
}

/// Is the process not dumpable right now? Linux asks the kernel (`PR_GET_DUMPABLE`); elsewhere it is always `false`.
#[must_use]
pub fn is_hardened() -> bool {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, dumpable_behavior};
        matches!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable)) && core_limit_is_zero()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Is the core file size limit 0 (soft and hard) right now? Linux reads it from the kernel; elsewhere it is always `false`.
#[must_use]
pub fn core_limit_is_zero() -> bool {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Resource, getrlimit};
        let limit = getrlimit(Resource::Core);
        limit.current == Some(0) && limit.maximum == Some(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Proof that the process is hardened: only [`Hardened::observe`] makes one (it asks the system itself), so a caller cannot say "hardened".
///
/// Pattern: Capability (parse, don't validate) - management is built from this value, never from a bare `bool`.
#[derive(Clone, Copy, Debug)]
pub struct Hardened(());

impl Hardened {
    /// `Some` only when the system says this process is not dumpable right now.
    #[must_use]
    pub fn observe() -> Option<Self> {
        is_hardened().then_some(Self(()))
    }

    /// For tests of management on a system where the test process is dumpable (never in a service build).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_tests() -> Self {
        Self(())
    }
}
