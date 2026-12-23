//! The plaintext inside the age envelope: canonical Cap'n Proto of `SealedValue`.
//!
//! Pattern: Adapter – this file is the one place that knows the private schema.

use capnp::message::{Builder, ReaderOptions};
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
    let mut plain = Builder::new_default();
    {
        let mut root = plain.init_root::<sealed_value::Builder<'_>>();
        root.set_id(&bind.id.object_id().0);
        root.set_version(bind.version.get());
        root.set_value(value.expose_secret());
    }
    let mut canonical = Builder::new_default();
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
}
