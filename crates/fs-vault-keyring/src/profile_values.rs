//! The checked values of an unseal profile: key, work factor, session life.
//!
//! Pattern: Value Object (parse, don't validate) – each is made once from a plain value at the edge; the work factor
//! keeps its security floor and ceiling here, in code, where no profile can lower them.

use std::fmt;
use std::time::Duration;

/// Floor of the scrypt work factor, `N = 2^log_n` (64 MiB at r = 8): a profile may raise it, never lower it.
const WORK_FLOOR_LOG_N: u8 = 16;
/// Ceiling: age itself warns that more than 22 allows hours of work on a crafted file.
const WORK_CEILING_LOG_N: u8 = 22;

/// Why a profile was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileRefusal {
    /// No name of an unsealer.
    EmptyKey,
    /// Work factor under the floor.
    WorkBelowFloor,
    /// Work factor over the ceiling.
    WorkAboveCeiling,
    /// A lock that lives zero seconds is no lock.
    NoSessionLife,
}

impl fmt::Display for ProfileRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyKey => "profile-empty-key",
            Self::WorkBelowFloor => "profile-work-below-floor",
            Self::WorkAboveCeiling => "profile-work-above-ceiling",
            Self::NoSessionLife => "profile-no-session-life",
        })
    }
}

impl std::error::Error for ProfileRefusal {}

/// The key of an unsealer object in the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsealerKey(String);

impl UnsealerKey {
    /// # Errors
    /// [`ProfileRefusal::EmptyKey`].
    pub fn new(text: &str) -> Result<Self, ProfileRefusal> {
        if text.is_empty() {
            Err(ProfileRefusal::EmptyKey)
        } else {
            Ok(Self(text.to_owned()))
        }
    }

    /// The key text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The scrypt work factor, always between floor and ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkFactor(u8);

impl WorkFactor {
    /// # Errors
    /// [`ProfileRefusal::WorkBelowFloor`] or [`ProfileRefusal::WorkAboveCeiling`].
    pub fn new(log_n: u8) -> Result<Self, ProfileRefusal> {
        if log_n < WORK_FLOOR_LOG_N {
            Err(ProfileRefusal::WorkBelowFloor)
        } else if log_n > WORK_CEILING_LOG_N {
            Err(ProfileRefusal::WorkAboveCeiling)
        } else {
            Ok(Self(log_n))
        }
    }

    /// The floor itself (what tests use to stay fast).
    #[must_use]
    pub fn floor() -> Self {
        Self(WORK_FLOOR_LOG_N)
    }

    /// `log_n` for age.
    #[must_use]
    pub(crate) fn log_n(self) -> u8 {
        self.0
    }

    /// The highest factor accepted when opening: the ceiling, so lowering the profile later never locks anyone out
    /// of an older sealed identity.
    #[must_use]
    pub(crate) fn ceiling() -> u8 {
        WORK_CEILING_LOG_N
    }
}

/// How long an unlocked session lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLife(Duration);

impl SessionLife {
    /// # Errors
    /// [`ProfileRefusal::NoSessionLife`] for zero seconds.
    pub fn from_secs(secs: u64) -> Result<Self, ProfileRefusal> {
        if secs == 0 {
            Err(ProfileRefusal::NoSessionLife)
        } else {
            Ok(Self(Duration::from_secs(secs)))
        }
    }

    /// The life.
    #[must_use]
    pub fn duration(self) -> Duration {
        self.0
    }
}
