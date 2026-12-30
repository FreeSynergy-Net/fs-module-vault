//! Pattern: Value Object – [`RepoRef`], the one repository a ticket is good for: `<owner>/<name>` in the shapes GitHub allows.
//!
//! # Guarantees
//! 1. The owner is 1 to 39 ASCII letters, digits and inner `-`; the name is 1 to 100 ASCII letters, digits, `.`, `_`, `-`, not `.`
//!    or `..`, and does not end in `.git` (in any case). Anything else is no repository (parse, don't validate).
//! 2. A git path matches only in the exact form `<owner>/<name>.git` (case and all): no prefix, no second slash, no query.

use std::fmt;

/// One repository on the host of the tickets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepoRef {
    owner: String,
    name: String,
}

fn is_owner(text: &str) -> bool {
    (1..=39).contains(&text.len())
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_name(text: &str) -> bool {
    (1..=100).contains(&text.len())
        && text != "."
        && text != ".."
        && !text.to_ascii_lowercase().ends_with(".git")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl RepoRef {
    /// The repository `name` of `owner`; `None` for a shape GitHub does not allow.
    #[must_use]
    pub fn new(owner: &str, name: &str) -> Option<Self> {
        (is_owner(owner) && is_name(name)).then(|| Self {
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }

    /// The owner (the organization).
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// The name of the repository.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `true` when `path` is exactly `<owner>/<name>.git` of this repository.
    #[must_use]
    pub fn is_path(&self, path: &str) -> bool {
        path.strip_suffix(".git")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(owner, name)| owner == self.owner && name == self.name)
    }
}

/// `<owner>/<name>`.
impl fmt::Display for RepoRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_shapes_of_the_host_are_repositories() {
        assert!(RepoRef::new("FreeSynergy-Net", "fs-module-vault").is_some());
        assert!(RepoRef::new("a", "b.c_d-e").is_some());
        for (owner, name) in [
            ("", "x"),
            ("-a", "x"),
            ("a/b", "x"),
            ("a", ""),
            ("a", ".."),
            ("a", "x.git"),
            ("a", "x/y"),
            ("a", "x y"),
        ] {
            assert!(RepoRef::new(owner, name).is_none(), "{owner}/{name}");
        }
    }

    #[test]
    fn a_path_matches_only_in_its_exact_form() {
        let repo = RepoRef::new("FreeSynergy-Net", "fs-module-vault").unwrap();
        assert!(repo.is_path("FreeSynergy-Net/fs-module-vault.git"));
        for path in [
            "FreeSynergy-Net/fs-module-vault",
            "freesynergy-net/fs-module-vault.git",
            "/FreeSynergy-Net/fs-module-vault.git",
            "FreeSynergy-Net/fs-module-vault.git/",
            "FreeSynergy-Net/fs-module-vault/x.git",
            "Other/fs-module-vault.git",
            "",
        ] {
            assert!(!repo.is_path(path), "{path}");
        }
    }
}
