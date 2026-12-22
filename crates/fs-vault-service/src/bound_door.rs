//! A key bound to one door is good only while that door is still installed with the key's kind in the catalog.
//!
//! Pattern: Specification over the vault's own look into the catalog. The bound name is a runner (`runner:<module>`), read back into an
//! access and asked again: a package that is gone, replaced or without the kind answers no, so a lease is refused (fail closed). The
//! name is what the host's admit resolved from the catalog; a richer install identity (package id and version) is a card until the
//! catalog's `Declared` carries it.

use fs_kernel_interfaces::vault::EntryKind;
use fs_vault::AccessName;

use crate::catalog::CatalogLook;
use crate::root::{SpecEdge, WireSpec};

/// Whether `name` is a runner that the catalog still declares with `kind` in its `runs_with`.
#[must_use]
pub fn still_granted(
    catalog: &dyn CatalogLook,
    edge: &SpecEdge,
    name: &AccessName,
    kind: &EntryKind,
) -> bool {
    let text = name.to_string();
    let Some(package) = text.strip_prefix("runner:") else {
        return false;
    };
    let access = edge.parse(&WireSpec {
        kind: "runner",
        package,
        part: "",
    });
    catalog
        .declared(&access)
        .is_some_and(|declared| declared.into_kinds().contains(kind))
}
