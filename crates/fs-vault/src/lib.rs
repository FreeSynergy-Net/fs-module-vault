//! FreeSynergy vault core: the part of the vault without OS and without capnp.
//!
//! Pattern: Facade – [`VaultCore`] in front of the state table, the policy, the repository and the audit log; the
//! service (a later crate) only adds the wire and the peer identity.

pub mod audit;
pub mod audit_chain;
pub mod audit_repair;
pub mod audit_store;
pub mod compaction;
pub mod core;
mod core_held;
mod core_input;
mod core_kinds;
mod core_manage;
mod core_proof;
mod core_read;
mod core_shut;
mod counter;
pub mod create;
pub mod db_binding;
pub mod door;
mod hex;
pub mod key_file;
pub mod key_swap;
pub mod kind_rules;
pub mod meta;
pub mod open;
mod open_error;
mod open_parts;
pub mod open_record;
mod open_settle;
pub mod policy;
pub mod proof;
pub mod record_mirror;
pub mod refusal;
pub mod repository;
pub mod root_key;
pub mod rotation;
mod rotation_build;
mod rotation_source;
pub mod rotation_way;
mod row_guard;
mod row_shape;
mod ruled_ask;
#[cfg(any(test, feature = "testing"))]
pub mod rules_kit;
pub mod seal;
pub mod start_lock;
pub mod state;
mod store_erase;
mod store_insert;
mod way_check;
pub use store_erase::TOMBSTONE_WORD;
mod store_read;
mod store_reseal;
mod store_tx;
pub mod store_v5;
pub mod tables;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod types;
pub mod way_change;

pub use crate::core::{GENERATED_CEILING, GENERATED_DEFAULT, GENERATED_FLOOR, VaultCore};
pub use crate::core_input::{PENDING_CAP_CEILING, PENDING_LIFE_CEILING_MILLIS, PendingTarget};
pub use crate::types::{Lease, NewEntry, VaultError};
pub use audit::{Action, AuditEvent, AuditLog};
pub use create::Create;
pub use door::{AccessKind, AccessName, consent_name, entry_kind, no_door};
pub use meta::{EntryMeta, Kind, Label, Purpose};
pub use open::{OpenError, Opened};
pub use policy::DoorRules;
pub use proof::{
    At, Challenge, ChallengeId, ChallengeWords, ConnectionId, Ledger, LedgerFlaw, NoPasswordProof,
    PassphraseProof, PresenceProof, ProofKind, ProofRefusal, Proved, Spent, TemplateWords, Verb,
    ask,
};
pub use refusal::Refusal;
pub use repository::EntryRepository;
pub use root_key::{KeyAccount, RootKey, SourceError, VaultFileKey};
pub use rotation_way::CoreSwitch;
pub use ruled_ask::RuledAsk;
pub use seal::ValueSeal;
pub use start_lock::StartLock;
pub use state::{EntryState, Step};
pub use way_change::{AskedWay, ChangeRefusal, MIN_CHARS_FLOOR, NewPasswordRule, WayChanger};
