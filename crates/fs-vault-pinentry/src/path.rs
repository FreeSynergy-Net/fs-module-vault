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

    /// The same path only when nobody but the system can replace the program: the real file and every directory above it belong to
    /// root and are writable by neither group nor others (a program of the same user, or of the group, could otherwise put its own
    /// prompt there and see the passphrase). Where the system gives no such facts (not unix) there is no trusted path: `None`.
    #[must_use]
    pub fn trusted(self) -> Option<Self> {
        #[cfg(unix)]
        {
            is_system_owned(&self.0).then_some(self)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

/// The real file and each directory above it: owned by root, no write bit for group or others.
#[cfg(unix)]
fn is_system_owned(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(real) = std::fs::canonicalize(path) else {
        return false;
    };
    real.ancestors()
        .all(|part| std::fs::metadata(part).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_program_of_the_user_is_not_a_trusted_prompt() {
        // A file in a directory the test user made is owned by that user: never trusted.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pinentry");
        std::fs::write(&file, "#!/bin/sh\n").unwrap();
        assert!(PinentryPath::new(&file).unwrap().trusted().is_none());
        assert!(
            PinentryPath::new(dir.path().join("missing"))
                .unwrap()
                .trusted()
                .is_none()
        );
    }

    #[test]
    fn a_system_program_is_trusted_where_the_system_owns_every_step() {
        // /usr/bin/env exists on every unix the tests run on; if the machine has it owned by someone else, the row is not applicable.
        let env = std::path::Path::new("/usr/bin/env");
        if env.exists() && super::is_system_owned(env) {
            assert!(PinentryPath::new(env).unwrap().trusted().is_some());
        }
    }

    #[test]
    fn a_bare_name_is_not_a_pinentry_path() {
        assert!(PinentryPath::new("pinentry").is_none());
        assert!(PinentryPath::new("./pinentry").is_none());
        assert!(PinentryPath::new("/usr/bin/pinentry").is_some());
    }
}
