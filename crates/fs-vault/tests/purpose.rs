//! S2: a value in the shape of what the vault makes (lower-case hex) or a long lower-case password is no `Purpose`.
use fs_vault::{Purpose, Refusal};

#[test]
fn hex_text_of_a_generated_value_is_no_purpose() {
    let hex64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    assert_eq!(Purpose::new(hex64).err(), Some(Refusal::BadInput));
    // split by dots or dashes it still carries a 16-digit run
    assert_eq!(
        Purpose::new("deploy.abcdef0123456789ab").err(),
        Some(Refusal::BadInput)
    );
    // a hex run below 16 digits is an ordinary word
    assert!(Purpose::new("deploy.cafe-babe-12").is_ok());
}

#[test]
fn lower_case_passwords_and_long_words_are_no_purpose() {
    for bad in [
        "correcthorsebatterystaple",
        "hunter2hunter2hunter2hunter2",
        "a.b.c.d",
        "9starts-with-digit",
        "deploy..x",
        "deploy.",
    ] {
        assert_eq!(Purpose::new(bad).err(), Some(Refusal::BadInput), "{bad}");
    }
}

#[test]
fn ordinary_purposes_pass() {
    for ok in ["x", "deploy.x", "deploy.broadcast-start", "mail.send.v2"] {
        assert!(Purpose::new(ok).is_ok(), "{ok}");
    }
}
