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

    /// The program as it really is, only when the system's check says nobody but the system can replace it: below a system place, no
    /// link on the way, owned by the system, writable by nobody else (`fs_kernel_trusted_path::SystemPlaces::check`: owner and mode or ACL, one
    /// check for every program of ours). A link at the given path (an alternatives link) is followed ONCE here and the REAL path is what
    /// is checked AND what is started, so nothing can be swapped between the check and the start.
    #[must_use]
    pub fn trusted_in(self, places: &fs_kernel_trusted_path::SystemPlaces) -> Option<Self> {
        let real = std::fs::canonicalize(&self.0).ok()?;
        places.check(&real).ok()?;
        Some(Self(real))
    }

    /// [`Self::trusted_in`] over the real system places.
    #[must_use]
    pub fn trusted(self) -> Option<Self> {
        self.trusted_in(&fs_kernel_trusted_path::SystemPlaces::standard())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use fs_kernel_trusted_path::SystemPlaces;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A folder of the test user as "the system": the places are that folder, the system owner is the test user.
    fn places_in(dir: &std::path::Path) -> SystemPlaces {
        let uid = std::fs::metadata(dir).unwrap().uid();
        SystemPlaces::for_test_uid(vec![dir.to_path_buf()], uid)
    }

    #[test]
    fn a_program_the_system_owns_and_nobody_else_writes_is_trusted_as_its_real_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        let file = real.join("pinentry");
        std::fs::write(&file, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        let got = PinentryPath::new(&file)
            .unwrap()
            .trusted_in(&places_in(&real));
        assert_eq!(got.unwrap().as_path(), file);
    }

    #[test]
    fn a_program_others_can_write_a_link_and_a_stranger_place_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        let places = places_in(&real);
        let file = real.join("pinentry");
        std::fs::write(&file, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(
            PinentryPath::new(&file)
                .unwrap()
                .trusted_in(&places)
                .is_none(),
            "writable by others"
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            PinentryPath::new(&file)
                .unwrap()
                .trusted_in(&places)
                .is_none(),
            "writable by the group"
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        // outside the system places
        let other = tempfile::tempdir().unwrap();
        assert!(
            PinentryPath::new(other.path().join("x"))
                .unwrap()
                .trusted_in(&places)
                .is_none()
        );
        // a missing file
        assert!(
            PinentryPath::new(real.join("missing"))
                .unwrap()
                .trusted_in(&places)
                .is_none()
        );
    }

    #[test]
    fn a_link_given_is_checked_and_started_as_its_real_target() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        let target = real.join("pinentry-gtk");
        std::fs::write(&target, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = real.join("pinentry");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let got = PinentryPath::new(&link)
            .unwrap()
            .trusted_in(&places_in(&real))
            .unwrap();
        assert_eq!(
            got.as_path(),
            target,
            "the REAL path is the one that is returned and started"
        );
    }

    #[test]
    fn a_bare_name_is_not_a_pinentry_path() {
        assert!(PinentryPath::new("pinentry").is_none());
        assert!(PinentryPath::new("./pinentry").is_none());
        assert!(PinentryPath::new("/usr/bin/pinentry").is_some());
    }
}
