//! The plaintext inside the age envelope: canonical Cap'n Proto of `SealedValue`.
//!
//! Pattern: Adapter – this file is the one place that knows the private schema.

use capnp::Word;
use capnp::message::{Builder, ReaderOptions, ScratchSpaceHeapAllocator};
use capnp::serialize;
use fs_kernel_types::{ObjectId, Secret, SecretId};
use zeroize::{Zeroize, Zeroizing};

use crate::binding::{Binding, EntryVersion};
use crate::refusal::Refusal;
use crate::sealed_value_capnp::sealed_value;

/// Write `bind` and `value` as one canonical message (single segment, canonical pointers).
pub(crate) fn encode(
    bind: Binding,
    value: &Secret<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let words = scratch_words(value.expose_secret().len());
    encode_in(bind, value, words, words)
}

/// Scratch space of ours for one builder; wiped when it goes out of scope, whatever the builder did (capnp's own wipe of the used words
/// is a plain write, so this one is the `zeroize` one that the compiler may not drop).
struct Scratch(Vec<Word>);

impl Scratch {
    fn new(words: usize) -> Self {
        Self(Word::allocate_zeroed_vec(words))
    }

    fn start(&self) -> usize {
        self.0.as_ptr() as usize
    }

    fn end(&self) -> usize {
        self.start() + self.0.len() * 8
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        Word::words_to_bytes_mut(&mut self.0[..]).zeroize();
    }
}

/// Is the ONE segment of `builder` inside the scratch space `start..end`? Then it is a segment that is wiped; a heap segment (scratch
/// too small) is not, and a second segment is not either.
fn in_scratch<A: capnp::message::Allocator>(
    builder: &Builder<A>,
    start: usize,
    end: usize,
) -> bool {
    let segments = builder.get_segments_for_output();
    match &*segments {
        [segment] => {
            let at = segment.as_ptr() as usize;
            at >= start && at + segment.len() <= end
        }
        _ => false,
    }
}

/// `encode` with the size of the scratch space of each builder given (the canonical builder panics inside capnp when its single segment
/// does not fit, so only the plain one can be made too small here). The message is refused (never sealed) when a builder had to leave
/// its scratch space, because only the words the builder used INSIDE the scratch space are wiped when it is dropped.
/// Limit: when a builder is too small, capnp has already written the value into a heap segment before this refusal, so the refusal
/// prevents SEALING, not that copy. The sizes used in production (`scratch_words`) never reach that case.
fn encode_in(
    bind: Binding,
    value: &Secret<Vec<u8>>,
    plain_words: usize,
    canonical_words: usize,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    // Both builders work in scratch space of OUR own that is sized to hold the whole message, so no segment of the value is ever
    // allocated on the heap. The scratch spaces are declared FIRST: the builders drop first, then the spaces are wiped.
    let mut plain_space = Scratch::new(plain_words);
    let mut canonical_space = Scratch::new(canonical_words);
    let (plain_range, canonical_range) = (
        plain_space.start()..plain_space.end(),
        canonical_space.start()..canonical_space.end(),
    );
    let mut plain = Builder::new(ScratchSpaceHeapAllocator::new(Word::words_to_bytes_mut(
        &mut plain_space.0[..],
    )));
    {
        let mut root = plain.init_root::<sealed_value::Builder<'_>>();
        root.set_id(&bind.id.object_id().0);
        root.set_version(bind.version.get());
        root.set_value(value.expose_secret());
    }
    let mut canonical = Builder::new(ScratchSpaceHeapAllocator::new(Word::words_to_bytes_mut(
        &mut canonical_space.0[..],
    )));
    let root = plain
        .get_root_as_reader::<sealed_value::Reader<'_>>()
        .map_err(|_| Refusal::Refused)?;
    canonical
        .set_root_canonical(root)
        .map_err(|_| Refusal::Refused)?;
    if !in_scratch(&plain, plain_range.start, plain_range.end)
        || !in_scratch(&canonical, canonical_range.start, canonical_range.end)
    {
        return Err(Refusal::Refused);
    }
    // Reserve the exact size: a growing Vec would leave a smaller, unwiped copy behind at every reallocation.
    let size = serialize::compute_serialized_size_in_words(&canonical) * 8;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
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
            assert_eq!(bytes.capacity(), bytes.len(), "length {len}: no regrowth");
            let back = decode(bind(), &bytes).expect("decode");
            assert_eq!(back.expose_secret(), &plain, "length {len}");
        }
    }

    #[test]
    fn a_builder_that_leaves_its_scratch_space_is_refused() {
        let value = Secret::new(vec![7u8; 100]);
        assert_eq!(
            encode_in(bind(), &value, 4, scratch_words(100)).err(),
            Some(Refusal::Refused),
            "scratch too small: the message is not sealed"
        );
        let sealed =
            encode_in(bind(), &value, scratch_words(100), scratch_words(100)).expect("encode");
        assert_eq!(sealed.capacity(), sealed.len(), "no growth, no stray copy");
    }
}
