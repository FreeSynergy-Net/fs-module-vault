//! The metadata of an entry: what is known without the value.
//!
//! Pattern: Value object – the AS2 side of an entry; never the value, never a hash or prefix of it.

use fs_types::{PersonRef, SecretId, Utc};

use crate::refusal::Refusal;
use crate::state::EntryState;

fn word(s: &str, max: usize, ok: impl Fn(char) -> bool) -> Result<String, Refusal> {
    if s.is_empty() || s.chars().count() > max || !s.chars().all(ok) {
        return Err(Refusal::BadInput);
    }
    Ok(s.to_owned())
}

/// Pattern: Value object – the open kind of an entry: `[a-z0-9-]`, at most 32 chars (`password`, `api-key` …).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kind(String);

impl Kind {
    /// # Errors
    /// `BadInput` for an empty, long or other text.
    pub fn new(s: &str) -> Result<Self, Refusal> {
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

/// Pattern: Value object – a program identity of the trusted path: `module:<name>` or `program:<stem>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProgramId(String);

impl ProgramId {
    /// # Errors
    /// `BadInput` when the text is not `module:<name>` or `program:<stem>` with `[a-z0-9-]` names.
    pub fn new(s: &str) -> Result<Self, Refusal> {
        let name = s
            .strip_prefix("module:")
            .or_else(|| s.strip_prefix("program:"))
            .ok_or(Refusal::BadInput)?;
        word(name, 64, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
        })?;
        Ok(Self(s.to_owned()))
    }
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pattern: Value object – why a lease is asked: at most 64 chars of `[a-z0-9.-]`; anything else is refused, so a
/// value passed here by mistake never reaches the audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purpose(String);

impl Purpose {
    /// # Errors
    /// `BadInput` for anything outside the alphabet or too long.
    pub fn new(s: &str) -> Result<Self, Refusal> {
        word(s, 64, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'
        })
        .map(Self)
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
    /// The programs that may lease it.
    pub allowed: Vec<ProgramId>,
    /// The state.
    pub state: EntryState,
    /// Made at.
    pub created: Utc,
    /// Last confirmed rotation.
    pub rotated: Option<Utc>,
    /// Whether the value was shown once (always false in stage 1).
    pub shown: bool,
}
