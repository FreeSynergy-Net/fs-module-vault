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

/// Step 1 shape of the allowed table (program names). Frozen: the fingerprint of step 1 is made from it. A program name is
/// no door, so step 4 drops these rows: every consent is asked again.
pub const ALLOWED_V1: Table = Table {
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

/// The shape of `vault_value` before the entry keys (steps 2 to 5): the sealed value, the sealed pending value of a rotation and the write counter.
pub const VALUE_V5: Table = Table {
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

/// The sealed value, the sealed pending value of a rotation, the write counter of the entry and the wrapped keys of both values (never logged).
pub const VALUE: Table = Table {
    name: "vault_value",
    cols: &[
        Col::req("entry", Ref),
        Col::opt("sealed", Text),
        Col::opt("pending", Text),
        Col::req("version", Int),
        // The entry's own key, wrapped to the vault identity (K-09): NULL only on a row made before the entry keys, until the migration after the first unseal.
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

/// The interim shape of step 2 (V3): the identity in the clear. Frozen so step 2 keeps making what it made.
pub const IDENTITY_V3: Table = Table {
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
        Col::opt("door", Text),
        Col::opt("purpose", Text),
        Col::opt("outcome", Text),
    ],
    constraints: &["PRIMARY KEY (id)"],
    indexes: &[],
};

/// Step 1 shape of the audit table (the column was `peer`). Frozen like [`ALLOWED_V1`]; step 4 renames the column.
pub const AUDIT_V1: Table = Table {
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

static TABLES_V1: [Table; 4] = [ENTRY, ALLOWED_V1, VALUE_V1, AUDIT_V1];
static TABLES: [Table; 7] = [ENTRY, ALLOWED, VALUE, AUDIT, IDENTITY, ENTRY_PROPS, BINDING];
static TABLES_V7: [Table; 1] = [BINDING];
static TABLES_V5: [Table; 1] = [ENTRY_PROPS];

/// Step 2: the value table is made again with `sealed` and `version`, and the identity table is made. The plain `value`
/// column goes with the old table. `open_or_init` refuses a file that still holds plain values BEFORE this step runs
/// (`OpenError::PlainValues`), so the table is empty here and nothing is lost.
fn seal_values<'a>(c: &'a Conn<'_>) -> StepFuture<'a> {
    Box::pin(async move {
        c.run("DROP TABLE vault_value").await?;
        c.run(&VALUE_V5.ddl()).await?;
        c.run(&IDENTITY_V3.ddl()).await
    })
}

/// Step 3: the identity table is made again with `way` and `sealed`. `open_or_init` refuses a file whose identity table
/// still holds a plain identity BEFORE this step runs (`OpenError::PlainIdentity`), so the table is empty here.
fn seal_identity<'a>(c: &'a Conn<'_>) -> StepFuture<'a> {
    Box::pin(async move {
        c.run("DROP TABLE vault_identity").await?;
        c.run(&IDENTITY.ddl()).await
    })
}

/// Step 4 (V5): doors instead of programs. The consent rows made for program names are dropped (a program name is no door;
/// the person agrees again), and the audit column `peer` becomes `door` (the lines stay).
fn doors_not_programs<'a>(c: &'a Conn<'_>) -> StepFuture<'a> {
    Box::pin(async move {
        c.run("DROP TABLE vault_allowed").await?;
        c.run(&ALLOWED.ddl()).await?;
        c.run("ALTER TABLE vault_audit RENAME COLUMN peer TO door")
            .await
    })
}

/// Step 6 (K-09): every value gets its own key. The two columns hold the wrapped key of the value and of the pending value; a row made before this
/// step has NULL there and is sealed again after the first unseal (`V5Entries::reseal_legacy`).
fn entry_keys<'a>(c: &'a Conn<'_>) -> StepFuture<'a> {
    Box::pin(async move {
        c.run("ALTER TABLE vault_value ADD COLUMN wrapped TEXT")
            .await?;
        c.run("ALTER TABLE vault_value ADD COLUMN pending_wrapped TEXT")
            .await
    })
}

static STEPS: [Step; 7] = [
    Step::Create(&TABLES_V1),
    Step::Code("vault-value-sealed", seal_values),
    Step::Code("vault-identity-sealed", seal_identity),
    Step::Code("vault-doors", doors_not_programs),
    Step::Create(&TABLES_V5),
    Step::Code("vault-entry-keys", entry_keys),
    // Step 7 (the wave (a)+(b)): the binding row of the db to its `vault.key`. The table is made here and stays EMPTY until a new vault is created or an
    // old one is migrated; a file with a binding row is a record file (O2), one without is an old file.
    Step::Create(&TABLES_V7),
];

/// The domain the vault registers in its file.
pub const DOMAIN: Domain = Domain::new(
    "vault",
    "FreeSynergy vault: entries, allowed doors, sealed values with version (unlogged), sealed identity, audit",
    &TABLES,
    &STEPS,
);
