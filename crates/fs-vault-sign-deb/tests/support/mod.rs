//! Pattern: Test support – a small apt Release text, folders below the target folder of cargo, and the checks of both signatures
//! (`Release.gpg` with the verify operator of the same family; `InRelease` read and checked by rPGP's own cleartext reader, not by
//! this crate).
#![allow(dead_code)] // each test file uses only a part of the shared helpers

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::{KeyExpiry, OpenPgpSignature, SignatureClaim};
use pgp::composed::{CleartextSignedMessage, Deserializable, SignedPublicKey};
use pgp::packet::SignatureType;

/// A Release as `apt-ftparchive release` writes it (one suite, one index).
pub const RELEASE: &str = "Origin: FreeSynergy\n\
Label: FreeSynergy test\n\
Suite: stable\n\
Codename: stable\n\
Date: Wed, 30 Dec 2026 12:00:00 UTC\n\
Architectures: all\n\
Components: main\n\
Description: The test suite of the signing rows\n\
SHA256:\n \
4f2c3a1b9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1 512 main/binary-all/Packages\n";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A new folder under the target folder of cargo (never the system temp folder).
pub fn folder(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "sign-deb-{name}-{}-{}-{}",
        std::process::id(),
        now(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The files of a folder (to see that no output and no temporary file was left).
pub fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Whether the armored detached `signature` over `data` verifies with `public` for the purpose `repo-metadata`.
pub fn detached_verifies(data: &[u8], signature: &[u8], public: &str) -> bool {
    let outcome = OpenPgpSignature.decide(&SignatureClaim {
        data: data.to_vec(),
        signature: Some(signature.to_vec()),
        keys: vec![public.to_owned()],
        at: now() + 5,
        purpose: Some("repo-metadata".to_owned()),
        // a signature made now by a key valid now: the proof reads it the way a published file is read
        key_expiry: KeyExpiry::AtSigning,
    });
    matches!(outcome, Outcome::Yes(_))
}

/// The cleartext message of `in_release` as rPGP reads it (`None` when it does not parse).
pub fn parsed(in_release: &[u8]) -> Option<CleartextSignedMessage> {
    let text = std::str::from_utf8(in_release).ok()?;
    CleartextSignedMessage::from_string(text)
        .ok()
        .map(|(m, _)| m)
}

/// Whether `in_release` parses and its one signature is a text signature that verifies with a key of `public` over the signed
/// text rPGP computes (the verify operator `openpgp-detached` takes binary-document signatures only, so rPGP checks this one).
pub fn in_release_verifies(in_release: &[u8], public: &str) -> bool {
    let Some(message) = parsed(in_release) else {
        return false;
    };
    let [signature] = message.signatures() else {
        return false;
    };
    let (key, _) = SignedPublicKey::from_string(public).unwrap();
    let text = message.signed_text();
    signature.typ() == Some(SignatureType::Text)
        && (signature.verify(&key.primary_key, text.as_bytes()).is_ok()
            || key
                .public_subkeys
                .iter()
                .any(|sub| signature.verify(&sub.key, text.as_bytes()).is_ok()))
}

/// `text` with the first `from` replaced by `to`.
pub fn replaced(text: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(text).unwrap();
    assert!(text.contains(from), "the text holds {from:?}");
    text.replacen(from, to, 1).into_bytes()
}
