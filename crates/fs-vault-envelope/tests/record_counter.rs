//! K-25: the counter line of `vault.key`: a MAC over db, generation and value under the identity; another identity, db, generation or value does not verify;
//! the text of the line has one shape.
//!
//! Pattern: Specification test over `RecordCounter`.

use fs_vault_envelope::{
    KeyFileText, RecordCounter, Refusal, Sealed, SealedIdentity, VaultIdentity,
};

const DB: &[u8] = b"db-hash-one";

#[test]
fn a_counter_verifies_only_for_its_identity_db_generation_and_value() {
    let identity = VaultIdentity::generate();
    let line = RecordCounter::make(&identity, DB, 3, 17).unwrap();
    assert_eq!(line.verified(&identity, DB, 3), Ok(17));
    assert_eq!(
        line.verified(&VaultIdentity::generate(), DB, 3),
        Err(Refusal::Refused)
    );
    assert_eq!(
        line.verified(&identity, b"db-hash-two", 3),
        Err(Refusal::Refused)
    );
    assert_eq!(line.verified(&identity, DB, 2), Err(Refusal::Refused));
    assert_eq!(line.verified(&identity, DB, 4), Err(Refusal::Refused));
}

#[test]
fn two_counts_make_two_lines_and_the_value_is_part_of_the_mac() {
    let identity = VaultIdentity::generate();
    let line = RecordCounter::make(&identity, DB, 0, 5).unwrap();
    let other = RecordCounter::make(&identity, DB, 0, 6).unwrap();
    assert_ne!(line, other);
    // The MAC of the 5 does not verify as a 6: a changed value is a changed line.
    let swapped = KeyFileText::parse(&text(line).render().replace("5 ", "6 "))
        .unwrap()
        .counter;
    assert_eq!(swapped.verified(&identity, DB, 0), Err(Refusal::Refused));
}

fn text(counter: RecordCounter) -> KeyFileText {
    KeyFileText {
        way: "passphrase".to_owned(),
        identity: SealedIdentity::from_bytes(vec![1, 2, 3, 4]),
        payload: Sealed::from_bytes(vec![5, 6, 7, 8]),
        counter,
    }
}

#[test]
fn the_counter_line_round_trips_and_the_payload_can_stay_byte_equal() {
    let identity = VaultIdentity::generate();
    let a = text(RecordCounter::make(&identity, DB, 0, 1).unwrap());
    let b = text(RecordCounter::make(&identity, DB, 0, 2).unwrap());
    assert_eq!(KeyFileText::parse(&a.render()).unwrap(), a);
    let (la, lb): (Vec<_>, Vec<_>) = (
        a.render().lines().map(str::to_owned).collect(),
        b.render().lines().map(str::to_owned).collect(),
    );
    // Only the counter line differs: no sealed byte is made again for a bump.
    assert_eq!(la[..4], lb[..4]);
    assert_ne!(la[4], lb[4]);
}

#[test]
fn a_counter_line_of_another_shape_is_refused() {
    let identity = VaultIdentity::generate();
    let good = text(RecordCounter::make(&identity, DB, 0, 1).unwrap()).render();
    let mac = good
        .lines()
        .nth(4)
        .unwrap()
        .split_once(' ')
        .unwrap()
        .1
        .to_owned();
    for bad in [
        format!("01 {mac}"),
        format!("-1 {mac}"),
        format!("+1 {mac}"),
        format!("99999999999999999999999 {mac}"),
        "1".to_owned(),
        format!("1 {}", &mac[2..]),
        format!("1 {}", mac.to_uppercase()),
        format!("1  {mac}"),
    ] {
        let text = good.replace(good.lines().nth(4).unwrap(), &bad);
        assert!(KeyFileText::parse(&text).is_err(), "{bad}");
    }
}
