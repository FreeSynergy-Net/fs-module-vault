//! `PassphraseUnsealer`: the vault identity wrapped by a passphrase with age's scrypt recipient.
//!
//! Pattern: Adapter – `Unsealer` over `age::scrypt`; no own cipher or KDF. The work factor is data of the profile
//! (with a floor in `WorkFactor`); a wrong passphrase and damaged bytes give the same refusal.

use std::io::{Read, Write};

use age::scrypt::{Identity, Recipient};
use age::secrecy::SecretString;
use age::{Decryptor, Encryptor};
use fs_kernel_registry::Keyed;
use fs_kernel_types::Secret;
use fs_vault_envelope::VaultIdentity;
use zeroize::Zeroizing;

use crate::profile_values::WorkFactor;
use fs_vault_envelope::{Ask, Purpose};
use fs_vault_envelope::{Proof, SealedIdentity, UnsealRefusal, Unsealer};

/// Key of this way in the registry.
pub const KEY: &str = "passphrase";
/// The secret text of an identity is a few hundred bytes; this bound keeps `unseal` from reading without end.
const OPEN_LIMIT_BYTES: u64 = 64 * 1024;

/// The passphrase way: a person knows something.
#[derive(Clone, Copy, Debug)]
pub struct PassphraseUnsealer {
    work: WorkFactor,
}

impl PassphraseUnsealer {
    /// With the work factor of the active profile.
    #[must_use]
    pub fn new(work: WorkFactor) -> Self {
        Self { work }
    }
}

impl Keyed for PassphraseUnsealer {
    fn key(&self) -> &str {
        KEY
    }
}

impl Unsealer for PassphraseUnsealer {
    fn proves(&self) -> Proof {
        Proof::Knowledge
    }

    fn seal(
        &self,
        identity: &VaultIdentity,
        ask: &dyn Ask,
    ) -> Result<SealedIdentity, UnsealRefusal> {
        let pass = ask
            .passphrase(Purpose::Seal)
            .ok_or(UnsealRefusal::NoPerson)?;
        let mut recipient = Recipient::new(SecretString::from(pass.expose()));
        recipient.set_work_factor(self.work.log_n());
        let encryptor =
            Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|_| UnsealRefusal::BadInput)?;
        let text = identity.to_secret_text();
        let mut out = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut out)
            .map_err(|_| UnsealRefusal::Refused)?;
        writer
            .write_all(text.expose_secret().as_bytes())
            .map_err(|_| UnsealRefusal::Refused)?;
        writer.finish().map_err(|_| UnsealRefusal::Refused)?;
        Ok(SealedIdentity::from_bytes(out))
    }

    fn unseal(
        &self,
        sealed: &SealedIdentity,
        ask: &dyn Ask,
    ) -> Result<VaultIdentity, UnsealRefusal> {
        let pass = ask
            .passphrase(Purpose::Unseal)
            .ok_or(UnsealRefusal::NoPerson)?;
        let decryptor = Decryptor::new(sealed.as_bytes()).map_err(|_| UnsealRefusal::Refused)?;
        let mut identity = Identity::new(SecretString::from(pass.expose()));
        identity.set_max_work_factor(WorkFactor::ceiling());
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|_| UnsealRefusal::Refused)?;
        let mut plain = Zeroizing::new(Vec::new());
        (&mut reader)
            .take(OPEN_LIMIT_BYTES)
            .read_to_end(&mut plain)
            .map_err(|_| UnsealRefusal::Refused)?;
        let text =
            String::from_utf8(std::mem::take(&mut *plain)).map_err(|_| UnsealRefusal::Refused)?;
        VaultIdentity::parse(&Secret::new(text)).ok_or(UnsealRefusal::Refused)
    }
}
