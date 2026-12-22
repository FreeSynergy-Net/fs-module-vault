//! [`StoreName`]: which store a key is for.
//!
//! Pattern: Value Object (parse, don't validate) - the name `Store::open_encrypted` passes to `key_for`.

/// The name of one store, never empty.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StoreName(String);

impl StoreName {
    /// The name, or `None` when it is empty.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        (!text.is_empty()).then(|| Self(text.to_owned()))
    }

    /// Whether `text` names this store.
    #[must_use]
    pub fn is(&self, text: &str) -> bool {
        self.0 == text.trim()
    }
}
