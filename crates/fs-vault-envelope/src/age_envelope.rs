//! `AgeEnvelope`: the age v1 object behind `ValueEnvelope`.
//!
//! Pattern: Adapter – `ValueEnvelope` over the `age` crate; no own cipher, KDF or file format.

use std::io::{Read, Write};

use crate::secret::Secret;
use age::{Decryptor, Encryptor};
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
        // The plaintext is never longer than the ciphertext: the room is reserved once, so the Vec never grows while the secret comes in
        // (a growth would free an unwiped copy). `plain` stays `Zeroizing` at every step until `decode` has made the `Secret`.
        let room = usize::try_from(VALUE_FLOOR_BYTES + HEADER_ROOM_BYTES).unwrap_or(usize::MAX);
        let plain = read_plain(&mut reader, sealed.as_bytes().len().min(room), room)?;
        header::decode(bind, &plain)
    }
}

/// Reads the plaintext into ONE reserved buffer of `reserve` bytes (at most `limit` bytes are read); the buffer is wiped on drop and
/// never reallocated while the secret comes in.
fn read_plain(
    reader: &mut impl Read,
    reserve: usize,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let mut plain = Zeroizing::new(Vec::with_capacity(reserve));
    reader
        .take(u64::try_from(limit).unwrap_or(u64::MAX))
        .read_to_end(&mut plain)
        .map_err(|_| Refusal::Refused)?;
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::read_plain;

    #[test]
    fn a_plaintext_that_fits_the_reserve_is_read_without_regrowth() {
        for len in [0_usize, 1, 31, 32, 33, 255, 4096, 70_000] {
            let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let mut reader = std::io::Cursor::new(data.clone());
            let plain = read_plain(&mut reader, len, 1 << 21).expect("read");
            assert_eq!(plain.as_slice(), data.as_slice(), "length {len}");
            assert_eq!(plain.capacity(), len, "length {len}: no regrowth");
        }
    }
}
