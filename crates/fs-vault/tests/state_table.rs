use fs_vault::Refusal::{
    Disabled as RDis, Forgotten as RFor, NotRotating as RNot, Rotating as RRot,
};
use fs_vault::{EntryState, EntryState::*, Refusal, Step, Step::*};

macro_rules! cell {
    ($name:ident, $from:expr, $step:expr, $want:expr) => {
        #[test]
        fn $name() {
            let want: Result<EntryState, Refusal> = $want;
            assert_eq!($from.after($step), want);
        }
    };
}

cell!(active_disable, Active, Disable, Ok(Disabled));
cell!(active_enable, Active, Enable, Ok(Active));
cell!(active_rotate, Active, Rotate, Ok(Rotating));
cell!(active_confirm, Active, Confirm, Err(RNot));
cell!(active_cancel, Active, CancelRotate, Err(RNot));
cell!(active_forget, Active, Forget, Ok(Forgotten));
cell!(disabled_disable, Disabled, Disable, Ok(Disabled));
cell!(disabled_enable, Disabled, Enable, Ok(Active));
cell!(disabled_rotate, Disabled, Rotate, Err(RDis));
cell!(disabled_confirm, Disabled, Confirm, Err(RNot));
cell!(disabled_cancel, Disabled, CancelRotate, Err(RNot));
cell!(disabled_forget, Disabled, Forget, Ok(Forgotten));
cell!(rotating_disable, Rotating, Disable, Err(RRot));
cell!(rotating_enable, Rotating, Enable, Err(RRot));
cell!(rotating_rotate, Rotating, Rotate, Err(RRot));
cell!(rotating_confirm, Rotating, Confirm, Ok(Active));
cell!(rotating_cancel, Rotating, CancelRotate, Ok(Active));
cell!(rotating_forget, Rotating, Forget, Ok(Forgotten));
cell!(forgotten_disable, Forgotten, Disable, Err(RFor));
cell!(forgotten_enable, Forgotten, Enable, Err(RFor));
cell!(forgotten_rotate, Forgotten, Rotate, Err(RFor));
cell!(forgotten_confirm, Forgotten, Confirm, Err(RFor));
cell!(forgotten_cancel, Forgotten, CancelRotate, Err(RFor));
cell!(forgotten_forget, Forgotten, Forget, Ok(Forgotten));
cell!(active_submit, Active, Submit, Err(RNot));
cell!(disabled_submit, Disabled, Submit, Err(RNot));
cell!(rotating_submit, Rotating, Submit, Ok(Rotating));
cell!(forgotten_submit, Forgotten, Submit, Err(RFor));

#[test]
fn confirm_needs_a_submitted_value() {
    assert_eq!(Rotating.confirm_with(false), Err(Refusal::NothingSubmitted));
    assert_eq!(Rotating.confirm_with(true), Ok(Active));
    assert_eq!(Active.confirm_with(true), Err(RNot));
    assert_eq!(Forgotten.confirm_with(true), Err(RFor));
}

#[test]
fn only_active_may_lease() {
    for (s, ok) in [
        (Active, true),
        (Disabled, false),
        (Rotating, false),
        (Forgotten, false),
    ] {
        assert_eq!(s.may_lease(), ok, "{s:?}");
        assert_eq!(s.not_active().is_none(), ok, "{s:?}");
    }
}

#[test]
fn words_round_trip() {
    for s in [Active, Disabled, Rotating, Forgotten] {
        assert_eq!(EntryState::from_word(s.word()), Some(s));
    }
    assert_eq!(EntryState::from_word("nope"), None);
    let _: Step = Forget;
}

#[test]
fn the_tables_file_lists_exactly_the_states_of_the_code() {
    let all = [Active, Disabled, Rotating, Forgotten];
    let words: Vec<&str> = all.iter().map(|s| s.word()).collect();
    assert_eq!(fs_vault::tables::STATES, words.as_slice());
    for s in all {
        assert_eq!(EntryState::from_word(s.word()), Some(s));
    }
}
