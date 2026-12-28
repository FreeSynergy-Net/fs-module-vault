//! Conformance kit of `ValueEnvelope`: every implementation runs [`run_envelope_conformance`].
//!
//! Pattern: Template Method – one fixed list of checks and mutants, run against any envelope object.

use fs_core_value::ObjectId;

use crate::secret::Secret;

use crate::{Binding, EntryVersion, Refusal, ValueEnvelope, VaultIdentity};

const CANARY: &[u8] = b"CANARY-value-7f3a-never-in-the-file";

fn entry(n: u8) -> ObjectId {
    ObjectId::from_bytes([n, 1, 1, 1, 1, 1, 0x70, 1, 0x80, 1, 1, 1, 1, 1, 1, 1]).expect("an id")
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Run every check and mutant against `envelope`; panics with the name of the first one that fails.
///
/// Rows: round trip; two recipients both open; the value of entry A opened as entry B is `Mismatch`; an old version
/// under a newer binding and a newer under an older are `Mismatch`; a wrong identity and a damaged byte are the SAME
/// `Refused` (no detail); no recipient is refused; the plaintext (value and entry id) is not in the sealed bytes;
/// `Debug` of the identity and of the sealed value never shows a value.
///
/// # Panics
/// On the first row that does not hold.
pub fn run_envelope_conformance(envelope: &dyn ValueEnvelope) {
    let me = VaultIdentity::generate();
    let other = VaultIdentity::generate();
    let third = VaultIdentity::generate();
    let a1 = Binding::new(entry(1), EntryVersion::new(1));
    let value = Secret::new(CANARY.to_vec());

    let sealed = envelope
        .seal(a1, &value, &[me.to_recipient()])
        .expect("seal");
    let opened = envelope.open(a1, &sealed, &me).expect("round trip");
    assert_eq!(opened.expose_secret(), CANARY, "round trip");

    let two = envelope
        .seal(a1, &value, &[me.to_recipient(), third.to_recipient()])
        .expect("seal two");
    assert!(
        envelope.open(a1, &two, &me).is_ok(),
        "first of two recipients opens"
    );
    assert!(
        envelope.open(a1, &two, &third).is_ok(),
        "second of two recipients opens"
    );

    // Mutant: the value of entry A opened as entry B.
    let b1 = Binding::new(entry(2), EntryVersion::new(1));
    assert_eq!(
        envelope.open(b1, &sealed, &me).err(),
        Some(Refusal::Mismatch),
        "entry A opened as entry B"
    );

    // Mutants: an old value under a newer row, and the other way round.
    let a2 = Binding::new(entry(1), EntryVersion::new(2));
    assert_eq!(
        envelope.open(a2, &sealed, &me).err(),
        Some(Refusal::Mismatch),
        "old version under a newer row"
    );
    let newer = envelope
        .seal(a2, &value, &[me.to_recipient()])
        .expect("seal v2");
    assert_eq!(
        envelope.open(a1, &newer, &me).err(),
        Some(Refusal::Mismatch),
        "newer version under an older row"
    );

    // Mutant: wrong identity, and a damaged byte: one answer, no detail.
    let wrong = envelope.open(a1, &sealed, &other).err();
    assert_eq!(wrong, Some(Refusal::Refused), "wrong identity");
    let mut damaged = sealed.as_bytes().to_vec();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    let damaged = crate::Sealed::from_bytes(damaged);
    assert_eq!(
        envelope.open(a1, &damaged, &me).err(),
        wrong,
        "damaged byte gives the same refusal as a wrong identity"
    );
    assert_eq!(
        envelope
            .open(a1, &crate::Sealed::from_bytes(Vec::new()), &me)
            .err(),
        wrong,
        "empty bytes give the same refusal"
    );

    // No recipient is refused, never sealed to nobody.
    assert_eq!(
        envelope.seal(a1, &value, &[]).err(),
        Some(Refusal::NoRecipient),
        "no recipient"
    );

    // Plaintext check: neither the value nor the entry id is readable in the sealed bytes.
    assert!(
        !find(sealed.as_bytes(), CANARY),
        "the value is in the sealed bytes"
    );
    assert!(
        !find(sealed.as_bytes(), &[1; 16]),
        "the entry id is in the sealed bytes"
    );

    // Debug never prints a value or a key.
    let identity_debug = format!("{me:?}");
    assert!(
        !identity_debug.contains("AGE-SECRET-KEY"),
        "Debug of the identity shows the key"
    );
    assert!(
        !format!("{opened:?}").contains("CANARY"),
        "Debug of a Secret shows the value"
    );
    assert!(
        !format!("{sealed:?}").contains("CANARY"),
        "Debug of Sealed shows the value"
    );
}
