//! The plaintext inside the age envelope: a tiny fixed native encoding, versioned by its first byte.
//!
//! Pattern: Adapter – this file is the one place that knows the layout. No schema language, no generated code: the layout is
//! `[version: 1 byte = 1][entry id: 16 bytes][entry version: 8 bytes big-endian][value length: 8 bytes big-endian][value]`, exact length,
//! nothing may follow. The golden vectors of the tests pin the bytes; a change of any byte of the layout needs a new version byte.

use fs_core_value::ObjectId;
use zeroize::Zeroizing;

use crate::binding::{Binding, EntryVersion};
use crate::refusal::Refusal;
use crate::secret::Secret;

/// The version byte of the layout described above.
pub(crate) const LAYOUT_VERSION: u8 = 1;
/// Bytes before the value: version, id, entry version, value length.
const HEAD_LEN: usize = 1 + 16 + 8 + 8;

pub(crate) fn encode(
    bind: Binding,
    value: &Secret<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let value = value.expose_secret();
    let len = u64::try_from(value.len()).map_err(|_| Refusal::Refused)?;
    // Reserve the exact size: a growing Vec would leave a smaller, unwiped copy behind at every reallocation.
    let mut out = Zeroizing::new(Vec::with_capacity(HEAD_LEN + value.len()));
    out.push(LAYOUT_VERSION);
    out.extend_from_slice(bind.id.as_bytes());
    out.extend_from_slice(&bind.version.get().to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(out)
}

/// Read the bytes and compare id AND version with `bind`; only then the value is handed out.
pub(crate) fn decode(bind: Binding, bytes: &[u8]) -> Result<Secret<Vec<u8>>, Refusal> {
    let head = bytes.get(..HEAD_LEN).ok_or(Refusal::Refused)?;
    if head[0] != LAYOUT_VERSION {
        return Err(Refusal::Refused);
    }
    let id: [u8; 16] = head[1..17].try_into().map_err(|_| Refusal::Refused)?;
    let version: [u8; 8] = head[17..25].try_into().map_err(|_| Refusal::Refused)?;
    let len: [u8; 8] = head[25..33].try_into().map_err(|_| Refusal::Refused)?;
    let len = usize::try_from(u64::from_be_bytes(len)).map_err(|_| Refusal::Refused)?;
    // The length claim is exact: nothing short, nothing after it.
    if bytes.len() - HEAD_LEN != len {
        return Err(Refusal::Refused);
    }
    let same_id = ObjectId::from_bytes(id).is_ok_and(|read| read == bind.id);
    if !same_id || EntryVersion::new(u64::from_be_bytes(version)) != bind.version {
        return Err(Refusal::Mismatch);
    }
    Ok(Secret::new(bytes[HEAD_LEN..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> ObjectId {
        ObjectId::from_bytes([n, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]).expect("an id")
    }

    fn bind() -> Binding {
        Binding::new(id(3), EntryVersion::new(1))
    }

    #[test]
    fn the_layout_is_pinned_by_a_golden_vector() {
        let value = Secret::new(b"value".to_vec());
        let bytes = encode(bind(), &value).expect("encode");
        let mut golden = vec![1u8, 3, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1];
        golden.extend_from_slice(&1u64.to_be_bytes());
        golden.extend_from_slice(&5u64.to_be_bytes());
        golden.extend_from_slice(b"value");
        assert_eq!(bytes.as_slice(), golden.as_slice());
    }

    #[test]
    fn a_stray_byte_a_short_message_or_another_version_byte_is_refused() {
        let value = Secret::new(b"value".to_vec());
        let bytes = encode(bind(), &value).expect("encode");
        assert!(decode(bind(), &bytes).is_ok());
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(decode(bind(), &longer).err(), Some(Refusal::Refused));
        assert_eq!(
            decode(bind(), &bytes[..bytes.len() - 1]).err(),
            Some(Refusal::Refused)
        );
        let mut other = bytes.to_vec();
        other[0] = 2;
        assert_eq!(decode(bind(), &other).err(), Some(Refusal::Refused));
        assert_eq!(decode(bind(), &[]).err(), Some(Refusal::Refused));
    }

    #[test]
    fn another_entry_or_another_version_is_a_mismatch() {
        let value = Secret::new(b"v".to_vec());
        let bytes = encode(bind(), &value).expect("encode");
        let other_id = Binding::new(id(4), EntryVersion::new(1));
        let other_version = Binding::new(id(3), EntryVersion::new(2));
        assert_eq!(decode(other_id, &bytes).err(), Some(Refusal::Mismatch));
        assert_eq!(decode(other_version, &bytes).err(), Some(Refusal::Mismatch));
    }

    #[test]
    fn every_length_round_trips_with_no_regrowth() {
        for len in (0..=70).chain([255, 256, 257, 1000, 4096, 70_000]) {
            let plain: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let value = Secret::new(plain.clone());
            let bytes = encode(bind(), &value).expect("encode");
            assert_eq!(bytes.capacity(), bytes.len(), "length {len}: no regrowth");
            let back = decode(bind(), &bytes).expect("decode");
            assert_eq!(back.expose_secret(), &plain, "length {len}");
        }
    }
}
