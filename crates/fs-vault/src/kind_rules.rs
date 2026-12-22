//! What a KIND of entry means for the rules: properties that travel with the entry from its birth.
//!
//! Pattern: Value Object ([`KindProps`]) + Registry ([`EntryKindRules`], the data of the kinds, held to floors in code). The
//! rules read the properties that were stamped ON THE ENTRY when it was made (advisors 1 + 2, 22.12.2026); this table only says
//! what to stamp on a NEW entry. A later change of the data can therefore never lift a property from an existing entry. A kind
//! that is not listed has no property at all. The floor: the kind `store-key` is always generated-only and bound to one door,
//! whatever the data says (stricter yes, weaker never).

use std::collections::HashMap;

use crate::meta::{Kind, Purpose};

/// The kind whose entries are the keys of a module's own encrypted store.
pub const STORE_KEY_KIND: &str = "store-key";
/// The purpose its lease is asked for (and the only one it accepts).
pub const STORE_KEY_PURPOSE: &str = "store-key";

/// What one kind means. Made once, stamped on an entry, read by the rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KindProps {
    generated_only: bool,
    bound_door: bool,
    purpose: Option<Purpose>,
}

impl KindProps {
    /// The properties named.
    #[must_use]
    pub fn new(generated_only: bool, bound_door: bool, purpose: Option<Purpose>) -> Self {
        Self {
            generated_only,
            bound_door,
            purpose,
        }
    }

    /// Only the vault makes the value (no input, no show-once, no rotate-by-input).
    #[must_use]
    pub fn generated_only(&self) -> bool {
        self.generated_only
    }

    /// Exactly one door may use it: the one bound when it was made.
    #[must_use]
    pub fn bound_door(&self) -> bool {
        self.bound_door
    }

    /// The only purpose a lease of it is asked for; `None` = any.
    #[must_use]
    pub fn purpose(&self) -> Option<&Purpose> {
        self.purpose.as_ref()
    }

    /// Whether any property is set.
    #[must_use]
    pub fn is_plain(&self) -> bool {
        !self.generated_only && !self.bound_door && self.purpose.is_none()
    }
}

/// The properties of the kinds, as data, held to the floors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryKindRules {
    kinds: HashMap<Kind, KindProps>,
}

impl EntryKindRules {
    /// The table of `kinds`, with the floors forced on.
    ///
    /// # Panics
    /// Never: the floor words are fixed and well formed.
    #[must_use]
    pub fn new(mut kinds: HashMap<Kind, KindProps>) -> Self {
        let floor = Kind::new(STORE_KEY_KIND).expect("a kind word");
        let purpose = Purpose::new(STORE_KEY_PURPOSE).expect("a purpose word");
        kinds.insert(floor, KindProps::new(true, true, Some(purpose)));
        Self { kinds }
    }

    /// What to stamp on a NEW entry of `kind`; a kind that is not listed is plain.
    #[must_use]
    pub fn props_of(&self, kind: &Kind) -> KindProps {
        self.kinds.get(kind).cloned().unwrap_or_default()
    }
}

impl Default for EntryKindRules {
    /// Only the floors.
    fn default() -> Self {
        Self::new(HashMap::new())
    }
}
