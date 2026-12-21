//! Where the pinentry program is.
//!
//! Pattern: Value Object (parse, don't validate) – a checked absolute path, never a bare name looked up in `PATH`.

use std::path::PathBuf;

/// The default place of the pinentry program on the supported systems; a profile may replace it (data, not code).
///
/// Windows: pinentry ships with `Gpg4win`, not with Windows; which proof kind comes first there is platform data still to be
/// decided (`UserConsentVerifier` first, or the pinentry binary in the MSI), so there is no Windows default here yet.
pub const DEFAULT_PINENTRY: &str = "/usr/bin/pinentry";

/// Where the pinentry program is: a checked, absolute path (parse, don't validate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinentryPath(PathBuf);

impl PinentryPath {
    /// The path, or `None` when it is not absolute: a bare name would be looked up in `PATH`, where another program of the user
    /// could have put its own prompt.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Option<Self> {
        let path = path.into();
        path.is_absolute().then_some(Self(path))
    }

    /// The shipped default.
    #[must_use]
    pub fn standard() -> Self {
        Self(PathBuf::from(DEFAULT_PINENTRY))
    }

    /// The path.
    #[must_use]
    pub fn as_path(&self) -> &std::path::Path {
        &self.0
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_bare_name_is_not_a_pinentry_path() {
        assert!(PinentryPath::new("pinentry").is_none());
        assert!(PinentryPath::new("./pinentry").is_none());
        assert!(PinentryPath::new("/usr/bin/pinentry").is_some());
    }
}
