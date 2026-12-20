//! K2 on the wire: hygiene screens `introduce`; it can only refuse earlier and never grants (CUT-vault-door-V0 D1, T8).
//!
//! Pattern: Mutation test – the rows run against the real service and against one with the screen removed (`HygieneSkipped`).

mod common;

use common::wire::{WireServer, introduce, run};
use fs_vault_service::{ProgramFile, ServeFlaw};

const NO_ACCESS: &str = "no-access";

async fn unknown_specs_are_refused(server: &WireServer) -> bool {
    let mut all = true;
    for (kind, package, part) in [
        ("hacker", "fs-module-broadcast", ""),
        ("runner", "fs-module-unknown", ""),
        ("person-field", "fs-broadcast", "no-such-field"),
    ] {
        let connection = server.connect().await;
        let got = introduce(&connection.client, kind, package, part).await;
        all &= got.err().as_deref() == Some(NO_ACCESS);
    }
    all
}

/// K2: a valid introduction (a registered runner of the installed catalog) from a peer hygiene calls a stranger.
async fn valid_introduce_is_refused(server: &WireServer) -> bool {
    let connection = server.connect().await;
    let got = introduce(&connection.client, "runner", "fs-module-broadcast", "").await;
    got.err().as_deref() == Some(NO_ACCESS)
}

#[test]
fn k2_a_stranger_program_is_refused_at_introduce_even_for_a_valid_spec() {
    let server = WireServer::start_seeing(ServeFlaw::None, None);
    assert!(run(valid_introduce_is_refused(&server)));
}

#[test]
fn k2_a_clean_program_without_the_right_is_still_refused() {
    // identified, but the catalog does not declare the spec: the door says no, hygiene changes nothing.
    let server = WireServer::start_seeing(ServeFlaw::None, ProgramFile::new("module:test"));
    assert!(run(unknown_specs_are_refused(&server)));
}

#[test]
fn k2_a_clean_program_with_a_declared_spec_is_let_in() {
    let server = WireServer::start_seeing(ServeFlaw::None, ProgramFile::new("module:test"));
    assert!(!run(valid_introduce_is_refused(&server)));
}

#[test]
fn mutant_k2_hygiene_skipped_at_introduce_is_caught() {
    let server = WireServer::start_seeing(ServeFlaw::HygieneSkipped, None);
    assert!(!run(valid_introduce_is_refused(&server)));
}
