//! The tables `vault_*` of the vault file.
//!
//! Pattern: Value object (const table specifications). `vault_value` is the only table with secret values (hex TEXT, no blobs) and is never written
//! through the change log: no history, no change feed, no undo.

use fs_objects::v5::spec::{
    Col,
    Logical::{Bool, Enum, FreeText, Iri, Ref, Text, Utc},
    Table,
};
use fs_objects::v5::tables::ART;
use fs_objects::v5::{Domain, Step};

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

/// The programs an entry is allowed for.
pub const ALLOWED: Table = Table {
    name: "vault_allowed",
    cols: &[Col::req("entry", Ref), Col::req("program", Text)],
    constraints: &[
        "PRIMARY KEY (entry, program)",
        "FOREIGN KEY (entry) REFERENCES vault_entry(id) ON DELETE CASCADE",
    ],
    indexes: &[],
};

/// The value and the pending value of a rotation (never logged).
pub const VALUE: Table = Table {
    name: "vault_value",
    cols: &[
        Col::req("entry", Ref),
        Col::opt("value", Text),
        Col::opt("pending", Text),
    ],
    constraints: &[
        "PRIMARY KEY (entry)",
        "FOREIGN KEY (entry) REFERENCES vault_entry(id) ON DELETE CASCADE",
    ],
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
        Col::opt("peer", Text),
        Col::opt("purpose", Text),
        Col::opt("outcome", Text),
    ],
    constraints: &["PRIMARY KEY (id)"],
    indexes: &[],
};

static TABLES: [Table; 4] = [ENTRY, ALLOWED, VALUE, AUDIT];
static STEPS: [Step; 1] = [Step::Create(&TABLES)];

/// The domain the vault registers in its file.
pub const DOMAIN: Domain = Domain::new(
    "vault",
    "FreeSynergy vault: entries, allowed programs, values (unlogged), audit",
    &TABLES,
    &STEPS,
);
