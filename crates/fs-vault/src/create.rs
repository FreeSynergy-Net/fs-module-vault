//! The policy of making a new vault file.
//!
//! Pattern: Policy - see [`Create`].

/// May a vault file be made when there is none?
///
/// Pattern: Policy (a value the caller hands in; decided under the start lock inside the open, so no program can slip a new vault in
/// between a check and the open). The default place may make one; a place a person chose must already hold one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    /// A missing file is made new (with a new key when there is none).
    May,
    /// A missing file is `OpenError::Missing`: no file, no key, no identity is made.
    Never,
}
