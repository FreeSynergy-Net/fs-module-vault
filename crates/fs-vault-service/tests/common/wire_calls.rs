#![allow(dead_code)]
//! The calls of a wire test client: ids, the word of a refusal, `introduce`.
//!
//! Pattern: Test helpers (the client side of `wire.rs`).

use fs_kernel_interfaces::vault_capnp::{secret_id, vault, vault_access};
use fs_vault_service::wire::problem::word_of;

/// The id of entry `n` of the standard world.
pub fn set_id(mut out: secret_id::Builder<'_>, n: u8) {
    let bits = u128::from_be_bytes([n; 16]);
    let mut uuid = out.reborrow().init_id();
    uuid.set_hi(u64::try_from(bits >> 64).unwrap());
    uuid.set_lo(u64::try_from(bits & u128::from(u64::MAX)).unwrap());
}

/// The word of the refusal in an RPC error.
pub fn word_in(error: &capnp::Error) -> String {
    fs_rpc::Problem::from_error(error)
        .map(|p| word_of(&p.problem_type).to_owned())
        .unwrap_or_default()
}

/// The word of a `problem` in an answer; `None` when it is not set.
pub fn word_of_problem(
    p: fs_kernel_interfaces::common_capnp::problem::Reader<'_>,
) -> Option<String> {
    let t = p.get_type().ok()?.to_str().ok()?;
    (!t.is_empty()).then(|| word_of(t).to_owned())
}

/// `introduce`: the access, or the word of the refusal.
pub async fn introduce(
    root: &vault::Client,
    kind: &str,
    package: &str,
    part: &str,
) -> Result<vault_access::Client, String> {
    let mut req = root.introduce_request();
    {
        let mut spec = req.get().init_spec();
        spec.set_kind(kind);
        spec.set_package(package);
        spec.set_part(part);
    }
    let reply = req.send().promise.await.map_err(|e| word_in(&e))?;
    let r = reply.get().map_err(|e| word_in(&e))?;
    if r.has_problem() {
        return Err(word_of_problem(r.get_problem().unwrap()).unwrap_or_default());
    }
    r.get_access().map_err(|e| word_in(&e))
}
