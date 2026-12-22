//! `AgeEnvelope`: the age v1 object behind `ValueEnvelope`.
//!
//! Pattern: Adapter – `ValueEnvelope` over the `age` crate; no own cipher, KDF or file format.

use std::io::{Read, Write};

use age::{Decryptor, Encryptor};
use fs_kernel_types::Secret;
use zeroize::Zeroizing;

use crate::ValueEnvelope;
use crate::binding::Binding;
use crate::header;
use crate::keys::{Recipient, VaultIdentity};
use crate::refusal::Refusal;
use crate::sealed::Sealed;

/// Security floor of one value, in bytes (a bound no profile may raise: it keeps `open` from reading without end).
const VALUE_FLOOR_BYTES: u64 = 1024 * 1024;
/// Room for the header around the value (ids, version, framing).
const HEADER_ROOM_BYTES: u64 = 256;

/// The age v1 envelope (post-quantum (pq) recipients).
#[derive(Clone, Copy, Debug, Default)]
pub struct AgeEnvelope;

impl ValueEnvelope for AgeEnvelope {
    fn seal(
        &self,
        bind: Binding,
        value: &Secret<Vec<u8>>,
        recipients: &[Recipient],
    ) -> Result<Sealed, Refusal> {
        if recipients.is_empty() {
            return Err(Refusal::NoRecipient);
        }
        if value.expose_secret().len() as u64 > VALUE_FLOOR_BYTES {
            return Err(Refusal::TooLarge);
        }
        let plain = header::encode(bind, value)?;
        let dyn_recipients = recipients.iter().map(|r| &r.0 as &dyn age::Recipient);
        let encryptor =
            Encryptor::with_recipients(dyn_recipients).map_err(|_| Refusal::NoRecipient)?;
        let mut out = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut out)
            .map_err(|_| Refusal::Refused)?;
        writer.write_all(&plain).map_err(|_| Refusal::Refused)?;
        writer.finish().map_err(|_| Refusal::Refused)?;
        Ok(Sealed::from_bytes(out))
    }

    fn open(
        &self,
        bind: Binding,
        sealed: &Sealed,
        identity: &VaultIdentity,
    ) -> Result<Secret<Vec<u8>>, Refusal> {
        let decryptor = Decryptor::new(sealed.as_bytes()).map_err(|_| Refusal::Refused)?;
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity.0 as &dyn age::Identity))
            .map_err(|_| Refusal::Refused)?;
        let mut plain = Zeroizing::new(Vec::new());
        (&mut reader)
            .take(VALUE_FLOOR_BYTES + HEADER_ROOM_BYTES)
            .read_to_end(&mut plain)
            .map_err(|_| Refusal::Refused)?;
        header::decode(bind, &plain)
    }
}
