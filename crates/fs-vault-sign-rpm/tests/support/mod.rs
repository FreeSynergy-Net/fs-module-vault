//! Pattern: Test support – a small noarch package built with the foreign crate's builder, folders below the target folder of cargo,
//! and the rpm crate's `Verifying` trait over the verify operator of the same family.
#![allow(dead_code)] // each test file uses only a part of the shared helpers

use std::io::{self, Cursor};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_openpgp::{OpenPgpSignature, SignatureClaim};
use pgp::composed::{ArmorOptions, Deserializable, DetachedSignature};
use rpm::signature::Verifying;
use rpm::{BuildConfig, CompressionType, FileOptions, PackageBuilder};

/// The `name-version-arch` of the small package.
pub const EXPECT: &str = "fs-sign-probe-1.0.0-noarch";
/// The summary of the small package (a header text the tamper rows change).
pub const SUMMARY: &str = "a small test package";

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
        "sign-rpm-{name}-{}-{}-{}",
        std::process::id(),
        now(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Writes the small unsigned noarch package to `path`.
pub fn small_rpm(path: &Path) {
    let config = BuildConfig::v4()
        .compression(CompressionType::Gzip)
        .source_date(1_767_000_000_u32);
    PackageBuilder::new("fs-sign-probe", "1.0.0", "MIT", "noarch", SUMMARY)
        .using_config(config)
        .description("The package the signing rows sign.")
        .with_file_contents(
            b"hello from the signing rows\n".to_vec(),
            FileOptions::new("/usr/share/fs-sign-probe/hello.txt"),
        )
        .unwrap()
        .build()
        .unwrap()
        .write_file(path)
        .unwrap();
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

/// The rpm crate's verifier over the verify operator: the binary packet is armored again, the purpose must be `package`.
#[derive(Debug)]
pub struct OperatorVerifier {
    pub public: String,
}

impl Verifying for OperatorVerifier {
    type Signature = Vec<u8>;

    fn verify(&self, mut data: impl io::Read, signature: &[u8]) -> Result<(), rpm::Error> {
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes)?;
        let armored = DetachedSignature::from_bytes(Cursor::new(signature))
            .and_then(|s| s.to_armored_string(ArmorOptions::default()))
            .map_err(|e| rpm::Error::SignError(Box::new(e)))?;
        let outcome = OpenPgpSignature.decide(&SignatureClaim {
            data: bytes,
            signature: Some(armored.into_bytes()),
            keys: vec![self.public.clone()],
            at: now() + 5,
            purpose: Some("package".to_owned()),
        });
        match outcome {
            Outcome::Yes(_) => Ok(()),
            other => Err(rpm::Error::SignError(Box::new(io::Error::other(format!(
                "{other:?}"
            ))))),
        }
    }
}

/// Whether the package at `path` opens and its signature verifies with `public` (digests included).
pub fn verifies(path: &Path, public: &str) -> bool {
    rpm::Package::open(path).is_ok_and(|p| {
        p.verify_signature(OperatorVerifier {
            public: public.to_owned(),
        })
        .is_ok()
    })
}

/// The bytes of `path` with the first `from` replaced by `to` (same length).
pub fn replaced(path: &Path, from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let at = bytes
        .windows(from.len())
        .position(|w| w == from)
        .expect("the text is in the package");
    bytes[at..at + to.len()].copy_from_slice(to);
    bytes
}
