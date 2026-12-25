//! W1 of the vault wave (a)+(b): the record of `vault.key` and its five-line text (musts M3 ii and iii, X2, X3).

use fs_kernel_types::{ObjectId, Secret};
use fs_vault_envelope::{
    AgeEnvelope, DbBinding, KeyFileText, KeyRecord, Refusal, SealedIdentity, VaultIdentity,
};

fn binding(id: u8, generation: u64) -> DbBinding {
    DbBinding {
        id: ObjectId([id; 16]),
        generation,
    }
}

fn record(id: u8) -> KeyRecord {
    KeyRecord::new(binding(id, 3), "passphrase", Secret::new(vec![7; 32])).expect("record")
}

fn text_of(rec: &KeyRecord, identity: &VaultIdentity) -> KeyFileText {
    KeyFileText {
        way: rec.way().to_owned(),
        identity: SealedIdentity::from_bytes(vec![1, 2, 3, 4]),
        payload: rec.seal(&AgeEnvelope, identity).expect("seal"),
        counter: fs_vault_envelope::RecordCounter::make(
            &fs_vault_envelope::VaultIdentity::generate(),
            b"db",
            0,
            0,
        )
        .unwrap(),
    }
}

#[test]
fn a_record_survives_the_round_trip_with_its_db_binding() {
    let identity = VaultIdentity::generate();
    let sealed = record(1).seal(&AgeEnvelope, &identity).unwrap();
    let opened = KeyRecord::open(&AgeEnvelope, &identity, &sealed).unwrap();
    assert_eq!(opened.binding(), binding(1, 3));
    assert_eq!(opened.way(), "passphrase");
    assert_eq!(opened.file_key().expose_secret(), &vec![7u8; 32]);
}

#[test]
fn another_identity_opens_nothing() {
    let sealed = record(1)
        .seal(&AgeEnvelope, &VaultIdentity::generate())
        .unwrap();
    let r = KeyRecord::open(&AgeEnvelope, &VaultIdentity::generate(), &sealed);
    assert!(matches!(r, Err(Refusal::Refused)));
}

#[test]
fn a_changed_byte_is_refused_at_every_position() {
    let identity = VaultIdentity::generate();
    let sealed = record(1).seal(&AgeEnvelope, &identity).unwrap();
    for at in 0..sealed.as_bytes().len() {
        let mut bytes = sealed.as_bytes().to_vec();
        bytes[at] ^= 0x01;
        let r = KeyRecord::open(
            &AgeEnvelope,
            &identity,
            &fs_vault_envelope::Sealed::from_bytes(bytes),
        );
        assert!(r.is_err(), "byte {at} changed and the record still opened");
    }
}

#[test]
fn a_record_of_another_vault_keeps_its_own_db_id() {
    // The caller compares the opened binding with the db's; the record never lets one db id pass for another.
    let identity = VaultIdentity::generate();
    let a = record(1).seal(&AgeEnvelope, &identity).unwrap();
    let b = record(2).seal(&AgeEnvelope, &identity).unwrap();
    let (oa, ob) = (
        KeyRecord::open(&AgeEnvelope, &identity, &a).unwrap(),
        KeyRecord::open(&AgeEnvelope, &identity, &b).unwrap(),
    );
    assert_ne!(oa.binding(), ob.binding());
}

#[test]
fn a_file_key_of_the_wrong_length_or_a_bad_way_word_is_not_a_record() {
    let key = |n| Secret::new(vec![7; n]);
    assert!(KeyRecord::new(binding(1, 0), "passphrase", key(31)).is_err());
    assert!(KeyRecord::new(binding(1, 0), "passphrase", key(33)).is_err());
    assert!(KeyRecord::new(binding(1, 0), "", key(32)).is_err());
    assert!(KeyRecord::new(binding(1, 0), "Pass phrase", key(32)).is_err());
}

#[test]
fn the_text_round_trips_and_shows_no_secret() {
    let identity = VaultIdentity::generate();
    let rec = record(1);
    let text = text_of(&rec, &identity);
    let written = text.render();
    assert_eq!(KeyFileText::parse(&written).unwrap(), text);
    assert_eq!(written.lines().count(), 5);
    assert!(!written.contains("AGE-SECRET-KEY"));
    assert!(format!("{rec:?}").contains("hidden"));
}

#[test]
fn the_text_reader_refuses_every_other_shape_with_one_answer() {
    let identity = VaultIdentity::generate();
    let good = text_of(&record(1), &identity).render();
    let lines: Vec<&str> = good.trim_end().split('\n').collect();
    let cases = [
        String::new(),
        good.trim_end().to_owned(),
        format!("{good}extra\n"),
        good.replace("fs-vault-key 2", "fs-vault-key 1"),
        format!("{}\n{}\n{}\n", lines[0], lines[1], lines[2]),
        format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], "zz"),
        format!("{}\n{}\n{}\n{}\n", lines[0], "Bad Way", lines[2], lines[3]),
        format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], "ABCD"),
        "x".repeat(fs_vault_envelope::FILE_MAX + 1),
        format!(
            "{}\n{}\n{}\n{}\n",
            lines[0],
            lines[1],
            lines[2],
            "ab".repeat(fs_vault_envelope::LINE_MAX)
        ),
    ];
    for (n, case) in cases.iter().enumerate() {
        assert!(
            matches!(KeyFileText::parse(case), Err(Refusal::Refused)),
            "case {n} was accepted"
        );
    }
}

#[test]
fn a_flipped_plain_way_word_is_refused_after_opening() {
    let identity = VaultIdentity::generate();
    let mut text = text_of(&record(1), &identity);
    assert!(KeyRecord::open_file(&AgeEnvelope, &identity, &text).is_ok());
    text.way = "keyring".to_owned();
    assert!(matches!(
        KeyRecord::open_file(&AgeEnvelope, &identity, &text),
        Err(Refusal::Refused)
    ));
}

#[test]
fn a_fresh_db_binding_is_random_and_the_generation_only_grows() {
    let (a, b) = (DbBinding::fresh().unwrap(), DbBinding::fresh().unwrap());
    assert_ne!(a.id, b.id);
    assert_eq!(a.generation, 0);
    let next = a.rotated().unwrap();
    assert_eq!((next.id, next.generation), (a.id, 1));
    let end = DbBinding {
        id: a.id,
        generation: u64::MAX,
    };
    assert!(end.rotated().is_err());
}
