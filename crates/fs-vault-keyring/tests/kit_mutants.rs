//! Mutants of the unsealer kit: one flawed object per rule, each must be caught by `run_unsealer_conformance`.
//!
//! Pattern: Mutation check of a kit – a rule nobody can see fail is not a rule.

use fs_kernel_registry::Keyed;
use fs_vault_envelope::VaultIdentity;
use fs_vault_keyring::kit::{ScriptedAsk, run_unsealer_conformance};
use fs_vault_keyring::{
    Ask, NoPerson, PassphraseUnsealer, Proof, SealedIdentity, UnsealRefusal, Unsealer, WorkFactor,
};

#[derive(Clone, Copy)]
enum Flaw {
    /// Proves knowledge, but never asks for the person on seal.
    SealIgnoresPerson,
    /// Asks on seal, opens without the person.
    OpenIgnoresPerson,
    /// Accepts any passphrase that is there.
    AnyPassphrase,
    /// Seals the secret text as it is.
    Plaintext,
    /// Tells a damaged header from a wrong passphrase.
    RefusalDetail,
    /// Claims to prove knowledge while using the keyring way.
    FalseProof,
}

struct Mutant {
    inner: PassphraseUnsealer,
    flaw: Flaw,
}

impl Keyed for Mutant {
    #[allow(clippy::unnecessary_literal_bound)] // the trait fixes the signature
    fn key(&self) -> &str {
        "mutant"
    }
}

impl Unsealer for Mutant {
    fn proves(&self) -> Proof {
        Proof::Knowledge
    }

    fn seal(&self, id: &VaultIdentity, ask: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        match self.flaw {
            Flaw::SealIgnoresPerson => self
                .inner
                .seal(id, &ScriptedAsk::new("correct horse battery staple")),
            Flaw::Plaintext => {
                ask.passphrase(fs_vault_keyring::Purpose::Seal)
                    .ok_or(UnsealRefusal::NoPerson)?;
                Ok(SealedIdentity::from_bytes(
                    id.to_secret_text().expose_secret().as_bytes().to_vec(),
                ))
            }
            Flaw::FalseProof => Ok(SealedIdentity::from_bytes(b"x".to_vec())),
            _ => self.inner.seal(id, ask),
        }
    }

    fn unseal(&self, s: &SealedIdentity, ask: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        match self.flaw {
            Flaw::OpenIgnoresPerson => self
                .inner
                .unseal(s, &ScriptedAsk::new("correct horse battery staple")),
            Flaw::AnyPassphrase => {
                ask.passphrase(fs_vault_keyring::Purpose::Unseal)
                    .ok_or(UnsealRefusal::NoPerson)?;
                self.inner
                    .unseal(s, &ScriptedAsk::new("correct horse battery staple"))
            }
            Flaw::Plaintext => {
                ask.passphrase(fs_vault_keyring::Purpose::Unseal)
                    .ok_or(UnsealRefusal::NoPerson)?;
                let text =
                    String::from_utf8(s.as_bytes().to_vec()).map_err(|_| UnsealRefusal::Refused)?;
                VaultIdentity::parse(&fs_kernel_types::Secret::new(text))
                    .ok_or(UnsealRefusal::Refused)
            }
            Flaw::RefusalDetail => {
                if s.as_bytes().len() < 20 {
                    return Err(UnsealRefusal::Unavailable);
                }
                self.inner.unseal(s, ask)
            }
            _ => self.inner.unseal(s, ask),
        }
    }
}

fn mutant(flaw: Flaw) -> Mutant {
    Mutant {
        inner: PassphraseUnsealer::new(WorkFactor::floor()),
        flaw,
    }
}

#[test]
fn the_unflawed_object_passes() {
    run_unsealer_conformance(&PassphraseUnsealer::new(WorkFactor::floor()));
}

#[test]
#[should_panic(expected = "seal without the person")]
fn seal_without_the_person_is_caught() {
    run_unsealer_conformance(&mutant(Flaw::SealIgnoresPerson));
}

#[test]
#[should_panic(expected = "open without the person")]
fn open_without_the_person_is_caught() {
    run_unsealer_conformance(&mutant(Flaw::OpenIgnoresPerson));
}

#[test]
#[should_panic(expected = "wrong passphrase")]
fn any_passphrase_is_caught() {
    run_unsealer_conformance(&mutant(Flaw::AnyPassphrase));
}

#[test]
#[should_panic(expected = "readable in the sealed bytes")]
fn plaintext_is_caught() {
    run_unsealer_conformance(&mutant(Flaw::Plaintext));
}

#[test]
#[should_panic(expected = "empty bytes give the same refusal")]
fn refusal_detail_is_caught() {
    run_unsealer_conformance(&mutant(Flaw::RefusalDetail));
}

#[test]
#[should_panic(expected = "seal without the person")]
fn a_false_proof_is_caught() {
    // Claims knowledge but seals without asking anybody.
    run_unsealer_conformance(&mutant(Flaw::FalseProof));
}

#[test]
fn no_person_is_the_null_object() {
    use fs_vault_keyring::Purpose;
    assert!(NoPerson.passphrase(Purpose::Unseal).is_none());
}
