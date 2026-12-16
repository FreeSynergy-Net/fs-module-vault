//! Ids and metadata between the wire and the contract. Every conversion checks its input once, here, at the edge.
//!
//! Pattern: Adapter - text is parsed into the checked names of the contract (a bad one is `bad-input`, never a panic), an id is
//! the 128 bits of `Uuid { hi, lo }`. The metadata never carries a value; `owner` and the two times are not in the contract's
//! `EntryMeta`, so they are not stated (empty, zero) rather than made up.

use fs_contract_types::{CheckedName, ObjectId, SecretId};
use fs_kernel_interfaces::vault::{
    EntryKind, EntryLabel, EntryMeta, NewEntry, VaultDenied, VaultReason,
};
use fs_kernel_interfaces::vault_capnp::{entry_meta, secret_id};

fn bad() -> VaultDenied {
    VaultDenied::because(VaultReason::BadInput)
}

/// The id a wire message names.
///
/// # Errors
/// The message is malformed.
pub fn id_in(reader: secret_id::Reader<'_>) -> Result<SecretId, capnp::Error> {
    let uuid = reader.get_id()?;
    let bits = (u128::from(uuid.get_hi()) << 64) | u128::from(uuid.get_lo());
    Ok(SecretId::new(ObjectId(bits.to_be_bytes())))
}

/// Write an id.
pub fn id_out(id: &SecretId, out: secret_id::Builder<'_>) {
    let bits = u128::from_be_bytes(id.object_id().0);
    let mut uuid = out.init_id();
    uuid.set_hi(u64::try_from(bits >> 64).unwrap_or(0));
    uuid.set_lo(u64::try_from(bits & u128::from(u64::MAX)).unwrap_or(0));
}

/// A new entry from the two texts of the wire.
///
/// # Errors
/// `bad-input`: a kind or a label that is not of its form.
pub fn new_entry_in(kind: &str, label: &str) -> Result<NewEntry, VaultDenied> {
    let kind = EntryKind::parse(kind).map_err(|_| bad())?;
    let label = EntryLabel::parse(label).map_err(|_| bad())?;
    Ok(NewEntry::new(kind, label))
}

/// Write the metadata of an entry (never a value).
pub fn meta_out(meta: &EntryMeta, mut out: entry_meta::Builder<'_>) {
    id_out(&meta.id, out.reborrow().init_id());
    out.set_kind(meta.kind.as_str());
    out.set_label(meta.label.as_str());
    out.set_state(meta.state);
    out.set_shown(meta.shown);
    let count = u32::try_from(meta.allowed.len()).unwrap_or(0);
    let mut list = out.init_allowed(count);
    for (i, name) in (0..).zip(&meta.allowed) {
        list.set(i, name.as_str());
    }
}
