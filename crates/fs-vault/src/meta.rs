//! The metadata of an entry: what is known without the value.
//!
//! Pattern: Value object – the AS2 side of an entry; never the value, never a hash or prefix of it.

use fs_kernel_types::{PersonRef, SecretId, Utc};

use crate::door::AccessName;
use crate::kind_rules::KindProps;
use crate::refusal::Refusal;
use crate::state::EntryState;

fn word(s: &str, max: usize, ok: impl Fn(char) -> bool) -> Result<String, Refusal> {
    if s.is_empty() || s.chars().count() > max || !s.chars().all(ok) {
        return Err(Refusal::BadInput);
    }
    Ok(s.to_owned())
}

/// Pattern: Value object – the open kind of an entry: a lower-case letter first, then `[a-z0-9-]`, at most 32 chars (`password`,
/// `api-key` …); the shape the interface contract names (a door's `runs_with` is a list of these).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kind(String);

impl Kind {
    /// # Errors
    /// `BadInput` for an empty, long or other text.
    pub fn new(s: &str) -> Result<Self, Refusal> {
        if !s.starts_with(|c: char| c.is_ascii_lowercase()) {
            return Err(Refusal::BadInput);
        }
        word(s, 32, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
        })
        .map(Self)
    }
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pattern: Value object – a human label, at most 256 chars, no control chars; stored, never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct Label(String);

impl Label {
    /// # Errors
    /// `BadInput` for an empty, long or control text.
    pub fn new(s: &str) -> Result<Self, Refusal> {
        word(s, 256, |c| !c.is_control()).map(Self)
    }
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Label(..)")
    }
}

/// Pattern: Value object – why a lease is asked: 1 to 3 dotted words (`deploy.broadcast-start`), each `[a-z][a-z0-9-]*`
/// with at most 24 chars, at most 64 in all, and never a run of 16 or more hex digits.
///
/// This is a naming contract for the caller, not a proof: the shape keeps out what the vault itself makes (hex text of
/// a generated value, base64, bytes) and long or mixed passwords, but a short dotted lower-case word would pass. So a
/// caller must never put a value here; the vault has no way to tell a very short secret from a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purpose(String);

fn longest_hex_run(s: &str) -> usize {
    let (mut best, mut run) = (0, 0);
    for c in s.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        best = best.max(run);
    }
    best
}

impl Purpose {
    /// # Errors
    /// `BadInput` for anything outside the shape above or too long.
    pub fn new(s: &str) -> Result<Self, Refusal> {
        word(s, 64, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'
        })?;
        let words = s.split('.').collect::<Vec<_>>();
        let ok = words.len() <= 3
            && words
                .iter()
                .all(|w| w.len() <= 24 && w.starts_with(|c: char| c.is_ascii_lowercase()));
        if !ok || longest_hex_run(s) >= 16 {
            return Err(Refusal::BadInput);
        }
        Ok(Self(s.to_owned()))
    }
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pattern: Value object – the metadata of one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryMeta {
    /// The id.
    pub id: SecretId,
    /// The open kind.
    pub kind: Kind,
    /// The label.
    pub label: Label,
    /// The owner (always "me" in this stage).
    pub owner: PersonRef,
    /// The doors the person agreed to (`runner:<module>`, `field:<package>/<field>`); never a program file.
    pub allowed: Vec<AccessName>,
    /// The state.
    pub state: EntryState,
    /// Made at.
    pub created: Utc,
    /// Last confirmed rotation.
    pub rotated: Option<Utc>,
    /// Whether the value was shown once (set by `show_once`, never cleared).
    pub shown: bool,
    /// The properties of its kind, stamped when it was made (plain for an entry that has none).
    pub props: KindProps,
}
