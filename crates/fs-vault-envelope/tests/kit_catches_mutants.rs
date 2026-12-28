//! The kit must fail for an envelope that skips a check (the mutants are real).

use fs_vault_envelope::Secret;
use fs_vault_envelope::kit::run_envelope_conformance;
use fs_vault_envelope::{
    AgeEnvelope, Binding, Recipient, Refusal, Sealed, ValueEnvelope, VaultIdentity,
};

/// Opens whatever the identity opens and never compares the binding (the bug the kit exists for).
struct IgnoresBinding;

impl ValueEnvelope for IgnoresBinding {
    fn seal(
        &self,
        bind: Binding,
        value: &Secret<Vec<u8>>,
        to: &[Recipient],
    ) -> Result<Sealed, Refusal> {
        AgeEnvelope.seal(bind, value, to)
    }

    fn open(
        &self,
        bind: Binding,
        sealed: &Sealed,
        with: &VaultIdentity,
    ) -> Result<Secret<Vec<u8>>, Refusal> {
        // Opens with the binding it was sealed under: a real adapter would pass its own header here.
        let _ = bind;
        for n in 0..=255u8 {
            for v in 0..=3u64 {
                let b = Binding::new(
                    fs_core_value::ObjectId::from_bytes([
                        n, 1, 1, 1, 1, 1, 0x70, 1, 0x80, 1, 1, 1, 1, 1, 1, 1,
                    ])
                    .expect("an id"),
                    fs_vault_envelope::EntryVersion::new(v),
                );
                if let Ok(value) = AgeEnvelope.open(b, sealed, with) {
                    return Ok(value);
                }
            }
        }
        Err(Refusal::Refused)
    }
}

#[test]
#[should_panic(expected = "entry A opened as entry B")]
fn an_envelope_that_ignores_the_binding_fails_the_kit() {
    run_envelope_conformance(&IgnoresBinding);
}
