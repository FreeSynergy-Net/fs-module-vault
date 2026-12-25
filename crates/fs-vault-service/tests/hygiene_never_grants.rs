//! Hygiene screens a door's decision: it may refuse earlier, and it can never turn a no into a yes (CUT-vault-door-V0 D1, T8).
//!
//! Pattern: Mutation test – the rows run against the real `screen` and against a flawed copy that grants on a clean file alone.
use fs_kernel_os::link::Caller;
use fs_vault::Refusal;
use fs_vault_service::{HygieneSource, ProgramFile, ScriptedHygiene, screen};

type Screen = fn(&dyn HygieneSource, &Caller, Result<(), Refusal>) -> Result<(), Refusal>;

fn caller() -> Caller {
    Caller::made_up("1000", None)
}

fn clean() -> ScriptedHygiene {
    ScriptedHygiene::new([Some(ProgramFile::new("module:broadcast").unwrap())])
}

fn stranger() -> ScriptedHygiene {
    ScriptedHygiene::new([None])
}

/// The flaw: "the file is known, so yes".
fn grants_on_a_clean_file(
    source: &dyn HygieneSource,
    c: &Caller,
    decision: Result<(), Refusal>,
) -> Result<(), Refusal> {
    source.look(c).map_or(Err(Refusal::NotAllowed), |_| {
        let _ = decision;
        Ok(())
    })
}

fn rows(screen: Screen) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if screen(&clean(), &caller(), Ok(())) != Ok(()) {
        bad.push("a clean file leaves the door's yes alone");
    }
    for no in [
        Refusal::NotAllowed,
        Refusal::NotYet,
        Refusal::NotOwner,
        Refusal::Locked,
    ] {
        if screen(&clean(), &caller(), Err(no)) != Err(no) {
            bad.push("a clean file never turns a no or not-yet into a yes");
        }
    }
    if screen(&stranger(), &caller(), Ok(())) != Err(Refusal::NotAllowed) {
        bad.push("a stranger is refused early, even when the door says yes");
    }
    if screen(&stranger(), &caller(), Err(Refusal::NotYet)) == Ok(()) {
        bad.push("a stranger never gets through");
    }
    bad
}

#[test]
fn the_real_screen_passes_every_row() {
    assert_eq!(rows(screen), Vec::<&str>::new());
}

#[test]
fn a_screen_that_grants_on_a_clean_file_is_caught() {
    assert_ne!(rows(grants_on_a_clean_file), Vec::<&str>::new());
}

/// What an answer is worth: 0 refused, 1 not yet, 2 yes.
fn rank(r: Result<(), Refusal>) -> u8 {
    match r {
        Ok(()) => 2,
        Err(Refusal::NotYet) => 1,
        Err(_) => 0,
    }
}

fn identified_by_shape() -> ScriptedHygiene {
    let layout =
        fs_vault_service::ProgramLayout::with(Some("/m".into()), Some("/b".into()), ".exe");
    let image =
        fs_kernel_trusted_path::ImagePath::from_path(std::path::Path::new("/m/echo/service.exe"))
            .unwrap();
    ScriptedHygiene::new([layout.identify(&image)])
}

/// V5/D8: a program that IS identified (here by the Windows form of the shape) but whose door says no is still refused, and having
/// no identity is never more permissive than having one, for every answer the door can give.
#[test]
fn an_identity_never_grants_and_no_identity_is_never_more_permissive() {
    let decisions = [
        Ok(()),
        Err(Refusal::NotYet),
        Err(Refusal::NotAllowed),
        Err(Refusal::NotOwner),
        Err(Refusal::Locked),
    ];
    for d in decisions {
        let with = screen(&identified_by_shape(), &caller(), d);
        let without = screen(&stranger(), &caller(), d);
        assert!(rank(without) <= rank(with), "{d:?}");
        assert_eq!(with, d, "an identity changes nothing: {d:?}");
        if d != Ok(()) {
            assert_ne!(
                with,
                Ok(()),
                "an identified program without the right is refused: {d:?}"
            );
        }
    }
}
