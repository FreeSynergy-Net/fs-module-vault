//! The tables `vault_*` of the vault file.
//!
//! Pattern: Value object (const table specifications). `vault_value` is the only table with values; since step 2 it holds SEALED text (age v1
//! ciphertext as hex TEXT, no blobs) and the write counter of the entry, never a plain value, and is never written
//! through the change log: no history, no change feed, no undo.

use fs_objects::v5::migrate::StepFuture;
use fs_objects::v5::spec::{
    Col,
    Logical::{Bool, Enum, FreeText, Int, Iri, Ref, Text, Utc},
    Table,
};
use fs_objects::v5::tables::ART;
use fs_objects::v5::{Conn, Domain, Step};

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

/// Step 1 shape of the value table (a plain hex value). Frozen: the fingerprint of step 1 is made from it.
pub const VALUE_V1: Table = Table {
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

/// The sealed value, the sealed pending value of a rotation and the write counter of the entry (never logged).
pub const VALUE: Table = Table {
    name: "vault_value",
    cols: &[
        Col::req("entry", Ref),
        Col::opt("sealed", Text),
        Col::opt("pending", Text),
        Col::req("version", Int),
    ],
    constraints: &[
        "PRIMARY KEY (entry)",
        "FOREIGN KEY (entry) REFERENCES vault_entry(id) ON DELETE CASCADE",
    ],
    indexes: &[],
};

/// The vault's own age identity, which opens the sealed values (interim home, see DESIGN: the key source of V4 takes it over).
pub const IDENTITY: Table = Table {
    name: "vault_identity",
    cols: &[Col::req("slot", Text), Col::req("secret", Text)],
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
        Col::opt("peer", Text),
        Col::opt("purpose", Text),
        Col::opt("outcome", Text),
    ],
    constraints: &["PRIMARY KEY (id)"],
    indexes: &[],
};

static TABLES_V1: [Table; 4] = [ENTRY, ALLOWED, VALUE_V1, AUDIT];
static TABLES: [Table; 5] = [ENTRY, ALLOWED, VALUE, AUDIT, IDENTITY];

/// Step 2: the value table is made again with `sealed` and `version`, and the identity table is made. The plain `value`
/// column goes with the old table. `open_or_init` refuses a file that still holds plain values BEFORE this step runs
/// (`OpenError::PlainValues`), so the table is empty here and nothing is lost.
fn seal_values<'a>(c: &'a Conn<'_>) -> StepFuture<'a> {
    Box::pin(async move {
        c.run("DROP TABLE vault_value").await?;
        c.run(&VALUE.ddl()).await?;
        c.run(&IDENTITY.ddl()).await
    })
}

static STEPS: [Step; 2] = [
    Step::Create(&TABLES_V1),
    Step::Code("vault-value-sealed", seal_values),
];

/// The domain the vault registers in its file.
pub const DOMAIN: Domain = Domain::new(
    "vault",
    "FreeSynergy vault: entries, allowed programs, sealed values with version (unlogged), identity, audit",
    &TABLES,
    &STEPS,
);
