//! The wire codes and the scripted peers.
//!
//! Pattern: Value object test – the words are fixed and unique, and the text of an error never leaks.
use std::collections::HashSet;

use fs_rpc::Caller;
use fs_vault::audit::AuditError;
use fs_vault::repository::RepoError;
use fs_vault::{Refusal, VaultError};
use fs_vault_service::{PeerSource, RpcCode, ScriptedPeers};

#[test]
fn the_words_are_fixed() {
    let all = [
        (RpcCode::Busy, "busy"),
        (RpcCode::OwnerUnreachable, "owner-unreachable"),
        (RpcCode::LeaseUsed, "lease-used"),
        (RpcCode::LeaseExpired, "lease-expired"),
        (RpcCode::UNSUPPORTED, "unsupported"),
        (RpcCode::NOT_OWNER, "not-owner"),
        (RpcCode::Unavailable, "unavailable"),
        (RpcCode::Refused(Refusal::Disabled), "disabled"),
    ];
    for (c, w) in all {
        assert_eq!(c.code(), w);
        assert_eq!(c.to_string(), w);
    }
    let set: HashSet<_> = all.iter().map(|(c, _)| c.code()).collect();
    assert_eq!(set.len(), all.len(), "no two codes alike");
}

#[test]
fn a_core_error_becomes_a_word_and_never_its_text() {
    let secret = "CANARY-text-of-an-engine-error";
    let repo = VaultError::Repo(RepoError::Store(secret.into()));
    let audit = VaultError::Audit(AuditError(secret.into()));
    for e in [&repo, &audit] {
        let c = RpcCode::from(e);
        assert_eq!(c, RpcCode::Unavailable);
        assert!(!format!("{c} {c:?}").contains(secret));
    }
    assert_eq!(
        RpcCode::from(&VaultError::Refused(Refusal::NotAllowed)).code(),
        "not-allowed"
    );
}

#[test]
fn scripted_peers_answer_in_order_and_then_none() {
    let a = fs_vault::ProgramId::new("module:broadcast").unwrap();
    let b = fs_vault::ProgramId::new("module:stranger").unwrap();
    let peers = ScriptedPeers::new([Some(a.clone()), None, Some(b.clone())]);
    let c = Caller::new("1000", None);
    assert_eq!(peers.program_of(&c), Some(a));
    assert_eq!(peers.program_of(&c), None);
    assert_eq!(peers.program_of(&c), Some(b));
    assert_eq!(peers.program_of(&c), None);
}
