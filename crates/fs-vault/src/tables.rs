//! The tables `vault_*` of the vault file.
//!
//! Pattern: Value object (const table specifications). `vault_value` is the only table with values; since step 2 it holds SEALED text (age v1
//! ciphertext as hex TEXT, no blobs) and the write counter of the entry, never a plain value, and is never written
//! through the change log: no history, no change feed, no undo.

use fs_objects::v5::spec::{
    Col,
    Logical::{Bool, Enum, FreeText, Int, Iri, Ref, Text, Utc},
    Table,
};
use fs_objects::v5::tables::ART;
use fs_objects::v5::{Domain, Step};

pub use crate::db_binding::BINDING;

/// The stored states.
pub const STATES: &[&str] = &["active", "disabled", "rotating", "forgotten"];

/// One entry: the metadata.
pub const ENTRY: Table = Table {
    name: "vault_entry",
    cols: &[
        Col::req("id", Ref),
        Col::req("kind", Text),
        Col::req("label", FreeText),
        Col::req("owner_id", Iri),
        Col::req("owner_art", Enum(ART)),
        Col::opt("owner_abzug", Ref),
        Col::req("state", Enum(STATES)),
        Col::req("created", Utc),
        Col::opt("rotated", Utc),
        Col::req("shown", Bool),
    ],
    constraints: &["PRIMARY KEY (id)"],
    indexes: &[],
};

/// The properties of an entry's kind, stamped when the entry was made (advisors 1 + 2, 22.12.2026). One row per entry that has any
/// property; NO row means a plain entry, so the entries that exist before this table need no migration. Never rewritten: a later
/// change of the kinds data cannot lift a property from an entry that exists.
pub const ENTRY_PROPS: Table = Table {
    name: "vault_entry_props",
    cols: &[
        Col::req("entry", Ref),
        Col::req("generated_only", Bool),
        Col::req("bound_door", Bool),
        Col::opt("purpose", Text),
    ],
    constraints: &[
        "PRIMARY KEY (entry)",
        "FOREIGN KEY (entry) REFERENCES vault_entry(id) ON DELETE CASCADE",
    ],
    indexes: &[],
};

/// The doors the person agreed to for an entry (`runner:<module>`, `field:<package>/<field>`).
pub const ALLOWED: Table = Table {
    name: "vault_allowed",
    cols: &[Col::req("entry", Ref), Col::req("door", Text)],
    constraints: &[
        "PRIMARY KEY (entry, door)",
        "FOREIGN KEY (entry) REFERENCES vault_entry(id) ON DELETE CASCADE",
    ],
    indexes: &[],
};

/// The sealed value, the sealed pending value of a rotation, the write counter of the entry and the wrapped keys of both values (never logged).
pub const VALUE: Table = Table {
    name: "vault_value",
    cols: &[
        Col::req("entry", Ref),
        Col::opt("sealed", Text),
        Col::opt("pending", Text),
        Col::req("version", Int),
        // The entry's own key, wrapped to the vault identity (K-09).
        Col::opt("wrapped", Text),
        Col::opt("pending_wrapped", Text),
    ],
    constraints: &[
        "PRIMARY KEY (entry)",
        "FOREIGN KEY (entry) REFERENCES vault_entry(id) ON DELETE CASCADE",
    ],
    indexes: &[],
};

/// The vault's own age identity in its SEALED form only: the way that sealed it (`way`, the key of an `Unsealer`) and
/// the sealed bytes as hex text. No plain identity is ever stored; the way to open it is not in this file.
pub const IDENTITY: Table = Table {
    name: "vault_identity",
    cols: &[
        Col::req("slot", Text),
        Col::req("way", Text),
        Col::req("sealed", Text),
    ],
    constraints: &["PRIMARY KEY (slot)"],
    indexes: &[],
};

/// The audit lines (data kind `activity`). No value, no label.
pub const AUDIT: Table = Table {
    name: "vault_audit",
    cols: &[
        Col::req("id", Ref),
        Col::req("at", Utc),
        Col::req("action", Text),
        Col::opt("entry", Ref),
        Col::opt("door", Text),
        Col::opt("purpose", Text),
        Col::opt("outcome", Text),
    ],
    constraints: &["PRIMARY KEY (id)"],
    indexes: &[],
};

static TABLES: [Table; 7] = [ENTRY, ALLOWED, VALUE, AUDIT, IDENTITY, ENTRY_PROPS, BINDING];

/// ONE step: the tables as they are. A file made by an earlier shape of the vault is not migrated (user rule 24.12.2026: no migration now); it is set
/// aside and the person starts a new vault.
static STEPS: [Step; 1] = [Step::Create(&TABLES)];

/// The domain the vault registers in its file.
pub const DOMAIN: Domain = Domain::new(
    "vault",
    "FreeSynergy vault: entries, allowed doors, sealed values with version (unlogged), sealed identity, audit",
    &TABLES,
    &STEPS,
);
