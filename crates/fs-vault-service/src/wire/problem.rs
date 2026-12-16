//! How a refusal of the vault looks on the wire: a code from the closed set of `VaultReason`, never a label, kind, id or text of an engine.
//!
//! Pattern: Adapter - `VaultDenied` into the `problem` field of an answer (methods that have one) or into an RPC error
//! (methods that have none, and the old root methods). Both carry the same word.

use fs_kernel_interfaces::common_capnp::problem;
use fs_kernel_interfaces::vault::VaultDenied;
use fs_rpc::Problem;

/// The base of the problem types of the vault.
pub const PROBLEM_BASE: &str = "https://freesynergy.net/problems/vault/";

/// The status of every refusal of the vault (forbidden; the word says which one).
const FORBIDDEN: u16 = 403;

fn problem_of(why: VaultDenied) -> Problem {
    let word = why.reason().word();
    Problem::new(format!("{PROBLEM_BASE}{word}"), word, "", FORBIDDEN)
}

/// Fill the `problem` of an answer with `why`.
pub fn problem_out(why: VaultDenied, out: problem::Builder<'_>) {
    let mut out = out;
    let p = problem_of(why);
    out.set_type(p.problem_type.as_str());
    out.set_title(p.title.as_str());
    out.set_detail("");
    out.set_status(FORBIDDEN);
}

/// An RPC error for a method that has no `problem` field.
#[must_use]
pub fn refused(why: VaultDenied) -> capnp::Error {
    problem_of(why).into_error()
}

/// The word of a refusal found in a `problem` (what a client reads).
#[must_use]
pub fn word_of(problem_type: &str) -> &str {
    problem_type.strip_prefix(PROBLEM_BASE).unwrap_or("")
}
