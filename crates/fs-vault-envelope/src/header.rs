//! The plaintext inside the age envelope: canonical Cap'n Proto of `SealedValue`.
//!
//! Pattern: Adapter – this file is the one place that knows the private schema.

use capnp::Word;
use capnp::message::{Builder, ReaderOptions, ScratchSpaceHeapAllocator};
use capnp::serialize;
use fs_kernel_types::{ObjectId, Secret, SecretId};
use zeroize::Zeroizing;

use crate::binding::{Binding, EntryVersion};
use crate::refusal::Refusal;
use crate::sealed_value_capnp::sealed_value;

/// Write `bind` and `value` as one canonical message (single segment, canonical pointers).
pub(crate) fn encode(
    bind: Binding,
    value: &Secret<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    // Both builders work in scratch space of OUR own that is sized to hold the whole message, so no segment of the value is ever
    // allocated on the heap: `ScratchSpaceHeapAllocator` writes zeroes over the words it used when the builder is dropped. (If the
    // size were ever too small, capnp would take a heap segment: still correct, only not wiped. The size below has slack.)
    let words = scratch_words(value.expose_secret().len());
    let mut plain_space = Word::allocate_zeroed_vec(words);
    let mut canonical_space = Word::allocate_zeroed_vec(words);
    let mut plain = Builder::new(ScratchSpaceHeapAllocator::new(Word::words_to_bytes_mut(
        &mut plain_space[..],
    )));
    {
        let mut root = plain.init_root::<sealed_value::Builder<'_>>();
        root.set_id(&bind.id.object_id().0);
        root.set_version(bind.version.get());
        root.set_value(value.expose_secret());
    }
    let mut canonical = Builder::new(ScratchSpaceHeapAllocator::new(Word::words_to_bytes_mut(
        &mut canonical_space[..],
    )));
    let root = plain
        .get_root_as_reader::<sealed_value::Reader<'_>>()
        .map_err(|_| Refusal::Refused)?;
    canonical
        .set_root_canonical(root)
        .map_err(|_| Refusal::Refused)?;
    let mut out = Zeroizing::new(Vec::new());
    serialize::write_message(&mut *out, &canonical).map_err(|_| Refusal::Refused)?;
    Ok(out)
}

/// Words of scratch space for a value of `value_len` bytes: the root pointer, the struct (one data word, two pointers), the id
/// (16 bytes) and the value padded to words, plus slack.
fn scratch_words(value_len: usize) -> usize {
    16 + value_len.div_ceil(8)
}

/// Read the message and compare id AND version with `bind`; only then the value is handed out.
pub(crate) fn decode(bind: Binding, bytes: &[u8]) -> Result<Secret<Vec<u8>>, Refusal> {
    let mut slice = bytes;
    let message = serialize::read_message_from_flat_slice(&mut slice, ReaderOptions::new())
        .map_err(|_| Refusal::Refused)?;
    // Nothing may follow the one message: the canonical claim is exact (review C1.2).
    if !slice.is_empty() {
        return Err(Refusal::Refused);
    }
    let root = message
        .get_root::<sealed_value::Reader<'_>>()
        .map_err(|_| Refusal::Refused)?;
    let id: [u8; 16] = root
        .get_id()
        .map_err(|_| Refusal::Refused)?
        .try_into()
        .map_err(|_| Refusal::Refused)?;
    let version = EntryVersion::new(root.get_version());
    if SecretId::new(ObjectId(id)) != bind.id || version != bind.version {
        return Err(Refusal::Mismatch);
    }
    let value = root.get_value().map_err(|_| Refusal::Refused)?;
    Ok(Secret::new(value.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind() -> Binding {
        Binding::new(SecretId::new(ObjectId([3; 16])), EntryVersion::new(1))
    }

    #[test]
    fn one_message_decodes_and_a_stray_byte_after_it_is_refused() {
        let value = Secret::new(b"value".to_vec());
        let mut bytes = encode(bind(), &value).expect("encode");
        assert!(decode(bind(), &bytes).is_ok());
        bytes.push(0);
        assert_eq!(decode(bind(), &bytes).err(), Some(Refusal::Refused));
    }

    #[test]
    fn every_length_round_trips_through_the_scratch_space() {
        for len in (0..=70).chain([255, 256, 257, 1000, 4096, 70_000]) {
            let plain: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let value = Secret::new(plain.clone());
            let bytes = encode(bind(), &value).expect("encode");
            let back = decode(bind(), &bytes).expect("decode");
            assert_eq!(back.expose_secret(), &plain, "length {len}");
        }
    }
}
