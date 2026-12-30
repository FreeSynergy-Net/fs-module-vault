//! Pattern: Test support – a small noarch package written by the format package, folders below the target folder of cargo, and a
//! reader of the signature header by hand (the head is at byte 96 after the lead) that checks the packet with the verify operator.
#![allow(dead_code)] // each test file uses only a part of the shared helpers

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fs_core_operators::{Operator, Outcome};
use fs_format_rpm::write;
use fs_lib_package_spec::{PackageKind, PackageSpec, SpecFile};
use fs_operator_signature_openpgp::{KeyExpiry, OpenPgpSignature, SignatureClaim};
use pgp::composed::{ArmorOptions, Deserializable, DetachedSignature};
use std::io::Cursor;

/// The four fields the build names for the small package.
pub const NAME: &str = "fs-sign-probe";
/// The version of the small package.
pub const VERSION: &str = "1.0.0";
/// The release of the small package.
pub const RELEASE: &str = "1";
/// The architecture of the small package.
pub const ARCH: &str = "noarch";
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
    let spec = PackageSpec {
        name: NAME.into(),
        arch: ARCH.into(),
        version: VERSION.into(),
        release: RELEASE.into(),
        license: "MIT".into(),
        summary: SUMMARY.into(),
        description: "The package the signing rows sign.".into(),
        url: None,
        files: vec![
            SpecFile::dir("/usr/share/freesynergy/programs/fs-sign-probe", 0o755).unwrap(),
            SpecFile::file(
                "/usr/share/freesynergy/programs/fs-sign-probe/hello.txt",
                b"hello from the signing rows\n".to_vec(),
                0o644,
                false,
            )
            .unwrap(),
        ],
        links: Vec::new(),
        requires: Vec::new(),
        provides: Vec::new(),
        obsoletes: Vec::new(),
        conflicts: Vec::new(),
        source_date: 1_767_000_000,
        kind: PackageKind::Program,
        capability_prefixes: Vec::new(),
        extra_binaries: Vec::new(),
    }
    .checked()
    .unwrap();
    let mut bytes = Vec::new();
    write(&spec, &mut bytes).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// The signature header of `bytes` and the main header: (index entries `(tag, kind, offset, count)`, the data store, the header
/// bytes exactly as stored, the start of the payload).
pub struct Parts {
    pub entries: Vec<(usize, usize, usize, usize)>,
    pub data: Vec<u8>,
    pub header: Vec<u8>,
}

pub fn parts(bytes: &[u8]) -> Parts {
    let lead = 96;
    let (count, size) = (word(bytes, lead + 8), word(bytes, lead + 12));
    let entries = (0..count)
        .map(|n| {
            let at = lead + 16 + n * 16;
            (
                word(bytes, at),
                word(bytes, at + 4),
                word(bytes, at + 8),
                word(bytes, at + 12),
            )
        })
        .collect();
    let data_at = lead + 16 + count * 16;
    let data = bytes[data_at..data_at + size].to_vec();
    let header_at = (data_at + size).next_multiple_of(8);
    let (hcount, hsize) = (word(bytes, header_at + 8), word(bytes, header_at + 12));
    let header = bytes[header_at..header_at + 16 + hcount * 16 + hsize].to_vec();
    Parts {
        entries,
        data,
        header,
    }
}

/// The binary signature packets of the signature header: the legacy slots `DSA` (267) and `RSA` (268).
pub fn packets(bytes: &[u8]) -> Vec<Vec<u8>> {
    let p = parts(bytes);
    p.entries
        .iter()
        .filter(|e| e.0 == 267 || e.0 == 268)
        .map(|e| p.data[e.2..e.2 + e.3].to_vec())
        .collect()
}

/// Whether the package at `path` carries exactly one header signature that verifies over its header with `public` (purpose
/// `package`).
pub fn verifies(path: &Path, public: &str) -> bool {
    let bytes = std::fs::read(path).unwrap();
    let [packet] = <[Vec<u8>; 1]>::try_from(packets(&bytes)).unwrap_or_default();
    if packet.is_empty() {
        return false;
    }
    let Ok(armored) = DetachedSignature::from_bytes(Cursor::new(&packet[..]))
        .and_then(|s| s.to_armored_string(ArmorOptions::default()))
    else {
        return false;
    };
    matches!(
        OpenPgpSignature.decide(&SignatureClaim {
            data: parts(&bytes).header,
            signature: Some(armored.into_bytes()),
            keys: vec![public.to_owned()],
            at: now() + 5,
            purpose: Some("package".to_owned()),
            key_expiry: KeyExpiry::AtSigning,
        }),
        Outcome::Yes(_)
    )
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
