//! The one place where the types of the core and the types of the contract are turned into each other.
//!
//! Pattern: Adapter (the core and the contract now share ONE copy of `fs-kernel-types` from the registry; the conversions stay as thin identity-shaped edges until the follow-up card removes them;
//! CHECKLIST). Every conversion checks its input once, at this edge; a refusal never carries a label, a kind or an id.

use fs_kernel_interfaces::vault::{
    EntryKind, EntryLabel, EntryMeta as WireMeta, NewEntry as WireNew, Purpose as WirePurpose,
    VaultDenied, VaultReason,
};
use fs_kernel_interfaces::vault_capnp::EntryState as WireState;
use fs_kernel_types::{
    CheckedName, ObjectId as WireObjectId, Secret as WireSecret, SecretId as WireId,
};
use fs_kernel_types::{ObjectId, Secret, SecretId};
use fs_vault::repository::RepoError;
use fs_vault::{EntryMeta, EntryState, Kind, Label, NewEntry, Purpose, Refusal, VaultError};

/// The id of the contract as the core knows it.
#[must_use]
pub fn id_in(id: &WireId) -> SecretId {
    SecretId::new(ObjectId(id.object_id().0))
}

/// The id of the core as the contract knows it.
#[must_use]
pub fn id_out(id: SecretId) -> WireId {
    WireId::new(WireObjectId(id.object_id().0))
}

/// A value of the core as the contract carries it (moved, the old copy is wiped when it drops).
#[must_use]
pub fn secret_out(value: &Secret<Vec<u8>>) -> WireSecret<Vec<u8>> {
    WireSecret::new(value.expose_secret().clone())
}

/// A value of the contract as the core takes it.
#[must_use]
pub fn secret_in(value: &WireSecret<Vec<u8>>) -> Secret<Vec<u8>> {
    Secret::new(value.expose_secret().clone())
}

/// A new entry as the core takes it; a kind or label the core cannot hold is `bad-input`.
///
/// # Errors
/// `bad-input`.
pub fn new_entry_in(new: &WireNew) -> Result<NewEntry, VaultDenied> {
    let bad = |_: Refusal| VaultDenied::because(VaultReason::BadInput);
    Ok(NewEntry {
        kind: Kind::new(new.kind.as_str()).map_err(bad)?,
        label: Label::new(new.label.as_str()).map_err(bad)?,
    })
}

/// The target of a typed secret as the core takes it (`None` when the dialog names none).
#[must_use]
pub fn target_in(new: &WireNew) -> Option<fs_vault::PendingTarget> {
    new.target.as_ref().map(|t| fs_vault::PendingTarget {
        door: t.door.clone(),
        command: t.command.as_str().to_owned(),
    })
}

/// A purpose as the core takes it.
///
/// # Errors
/// `bad-input`.
pub fn purpose_in(purpose: &WirePurpose) -> Result<Purpose, VaultDenied> {
    Purpose::new(purpose.as_str()).map_err(|_| VaultDenied::because(VaultReason::BadInput))
}

fn state_out(state: EntryState) -> WireState {
    match state {
        EntryState::Active => WireState::Active,
        EntryState::Disabled => WireState::Disabled,
        EntryState::Rotating => WireState::Rotating,
        EntryState::Forgotten => WireState::Forgotten,
    }
}

/// The metadata of an entry as the contract carries it; one the contract cannot name is hidden (`None`).
#[must_use]
pub fn meta_out(meta: &EntryMeta) -> Option<WireMeta> {
    Some(WireMeta::new(
        id_out(meta.id),
        EntryKind::parse(meta.kind.as_str()).ok()?,
        EntryLabel::parse(meta.label.as_str()).ok()?,
        state_out(meta.state),
        meta.allowed.clone(),
        meta.shown,
    ))
}

/// What the wire may say about a failure of the core: a closed word, never the text of an engine. Hidden, absent, disabled and
/// forgotten are ONE answer (`no-access`); the audit that is down stops the action, which is also `no-access`.
#[must_use]
pub fn denied(error: &VaultError) -> VaultDenied {
    VaultDenied::because(match error {
        VaultError::Refused(Refusal::NotYet) => VaultReason::NotYet,
        VaultError::Refused(Refusal::Locked) => VaultReason::Locked,
        VaultError::Refused(Refusal::BadInput) => VaultReason::BadInput,
        VaultError::Refused(Refusal::TooManyInputs) => VaultReason::TooManyInputs,
        VaultError::Repo(RepoError::Mismatch) => VaultReason::Mismatch,
        _ => VaultReason::NoAccess,
    })
}
