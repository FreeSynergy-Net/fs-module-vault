//! Pattern: Value Object (read from data) – [`SigningPurposes`], what the vault signs for: the allowed purposes with their hourly
//! bound, the notation name that carries the purpose, and the largest data. The shipped copy is `data/signing-purposes.toml`.
//!
//! # Guarantees
//! 1. A new purpose is a new entry in the data, never code; a missing purpose is never filled with a default.
//! 2. The data is checked once at load: at least one purpose and at most the operator's bound, every `per_hour` at least 1, a
//!    `max_data_bytes` of at least 1; unknown keys are refused (a typo never turns a bound off).
//! 3. A purpose takes a text signature only when its data says `text = true`; the default is false (never filled in by code).
//! 4. Purpose words and the notation name are checked again by the operator at every signature (`purpose-unknown`, `bad-notation`).

use std::collections::BTreeMap;
use std::fmt;

use fs_operator_signature_sign::MAX_PURPOSES;
use serde::Deserialize;

/// The shipped purposes, the data file of the vault package.
const SHIPPED: &str = include_str!("../../../data/signing-purposes.toml");

/// What one purpose allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurposeRule {
    /// At most this many signatures for the purpose in any hour of the vault's clock.
    pub per_hour: u32,
    /// Whether the purpose may take a canonical-text signature (the word `sign_text`).
    pub text: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[allow(dead_code)] // the text for people who read the data; the vault does not use it
    meaning: String,
    per_hour: u32,
    #[serde(default)]
    text: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    notation: String,
    max_data_bytes: u64,
    purpose: BTreeMap<String, Entry>,
}

/// Why the purposes data was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurposesProblem {
    /// Not TOML of the expected shape (an unknown key included).
    Shape,
    /// No purpose, or more than the operator allows.
    PurposeCount,
    /// A `per_hour` of 0, or a `max_data_bytes` of 0.
    ZeroBound,
}

impl fmt::Display for PurposesProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "purposes-shape",
            Self::PurposeCount => "purposes-count",
            Self::ZeroBound => "purposes-zero-bound",
        })
    }
}

impl std::error::Error for PurposesProblem {}

/// The purposes the vault signs for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningPurposes {
    notation: String,
    max_data: u64,
    rules: BTreeMap<String, PurposeRule>,
}

impl SigningPurposes {
    /// The purposes of the TOML `text` (the shape of `data/signing-purposes.toml`).
    ///
    /// # Errors
    /// [`PurposesProblem`] for a text of another shape, no purpose or too many, or a bound of 0.
    pub fn from_toml(text: &str) -> Result<Self, PurposesProblem> {
        let file: File = toml::from_str(text).map_err(|_| PurposesProblem::Shape)?;
        if file.purpose.is_empty() || file.purpose.len() > MAX_PURPOSES {
            return Err(PurposesProblem::PurposeCount);
        }
        if file.max_data_bytes == 0 || file.purpose.values().any(|entry| entry.per_hour == 0) {
            return Err(PurposesProblem::ZeroBound);
        }
        let rules = file
            .purpose
            .into_iter()
            .map(|(name, entry)| {
                (
                    name,
                    PurposeRule {
                        per_hour: entry.per_hour,
                        text: entry.text,
                    },
                )
            })
            .collect();
        Ok(Self {
            notation: file.notation,
            max_data: file.max_data_bytes,
            rules,
        })
    }

    /// The purposes the vault package ships.
    ///
    /// # Errors
    /// [`PurposesProblem`] when the shipped file is broken (a row of this crate holds that it is not).
    pub fn shipped() -> Result<Self, PurposesProblem> {
        Self::from_toml(SHIPPED)
    }

    /// The rule of `purpose`, `None` for a purpose that is not listed.
    #[must_use]
    pub fn rule(&self, purpose: &str) -> Option<PurposeRule> {
        self.rules.get(purpose).copied()
    }

    /// Every allowed purpose, in order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.rules.keys().cloned().collect()
    }

    /// The notation name that carries the purpose (`name@domain`).
    #[must_use]
    pub fn notation(&self) -> &str {
        &self.notation
    }

    /// The largest data the vault signs, in bytes.
    #[must_use]
    pub const fn max_data(&self) -> u64 {
        self.max_data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_purposes_are_the_four_of_the_release_tools() {
        let purposes = SigningPurposes::shipped().expect("the shipped data");
        assert_eq!(
            purposes.names(),
            ["catalog", "package", "release-index", "repo-metadata"]
        );
        assert_eq!(purposes.notation(), "purpose@freesynergy.net");
        assert!(
            purposes
                .rule("package")
                .is_some_and(|rule| rule.per_hour > 0)
        );
    }

    #[test]
    fn broken_data_is_refused() {
        let base = "notation = \"purpose@freesynergy.net\"\nmax_data_bytes = 10\n";
        let one = |entry: &str| format!("{base}[purpose.package]\nmeaning = \"m\"\n{entry}\n");
        assert_eq!(
            SigningPurposes::from_toml(&one("per_hour = 0")),
            Err(PurposesProblem::ZeroBound)
        );
        assert_eq!(
            SigningPurposes::from_toml(&one("per_hour = 1\nper_hours = 9")),
            Err(PurposesProblem::Shape),
            "a typo is refused, it never turns the bound off"
        );
        assert_eq!(
            SigningPurposes::from_toml(&one("")),
            Err(PurposesProblem::Shape),
            "a purpose without a bound"
        );
        assert_eq!(
            SigningPurposes::from_toml(base),
            Err(PurposesProblem::Shape),
            "no purpose table"
        );
        assert!(SigningPurposes::from_toml(&one("per_hour = 1")).is_ok());
    }
}
