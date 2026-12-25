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
        Col::req("mac", Text),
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
        Col::req("mac", Text),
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
    cols: &[
        Col::req("entry", Ref),
        Col::req("door", Text),
        Col::req("mac", Text),
    ],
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
        Col::req("mac", Text),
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
        Col::opt("door", Text),
        Col::opt("purpose", Text),
        Col::opt("outcome", Text),
        // The place in the chain: 1, 2, 3 ... without a gap (the MAC binds it).
        Col::req("seq", Int),
        // The MAC of the line before (the word `genesis` for the first): every line commits to the whole history before it.
        Col::req("prev", Text),
        Col::req("mac", Text),
    ],
    constraints: &["PRIMARY KEY (id)", "UNIQUE (seq)"],
    indexes: &[],
};

/// The ONE row of the counter of security-relevant writes: every committed write transaction that changes a MAC'd row counts, and the row says what the whole
/// file looked like at that count (a digest of the entry MACs, the last audit line). `vault.key` carries the same count beside its sealed payload.
pub const COUNTER: Table = Table {
    name: "vault_counter",
    cols: &[
        Col::req("slot", Text),
        Col::req("writes", Int),
        Col::req("audit_seq", Int),
        Col::req("audit_mac", Text),
        Col::req("digest", Text),
        Col::req("mac", Text),
    ],
    constraints: &["PRIMARY KEY (slot)"],
    indexes: &[],
};

/// The lines of a broken audit log that the person moved aside (evidence): same columns as [`AUDIT`], no key, no MAC check, never read by the vault itself.
pub const AUDIT_EVIDENCE: Table = Table {
    name: "vault_audit_evidence",
    cols: &[
        Col::opt("id", Text),
        Col::opt("at", Int),
        Col::opt("action", Text),
        Col::opt("entry", Text),
        Col::opt("door", Text),
        Col::opt("purpose", Text),
        Col::opt("outcome", Text),
        Col::opt("seq", Int),
        Col::opt("prev", Text),
        Col::opt("mac", Text),
    ],
    constraints: &[],
    indexes: &[],
};

static TABLES: [Table; 8] = [
    ENTRY,
    ALLOWED,
    VALUE,
    AUDIT,
    ENTRY_PROPS,
    BINDING,
    AUDIT_EVIDENCE,
    COUNTER,
];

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
