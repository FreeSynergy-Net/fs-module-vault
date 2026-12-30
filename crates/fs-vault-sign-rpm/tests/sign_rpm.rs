//! Pattern: Arrange-Act-Assert (`sign_rpm` over a TEST vault: the signed package verifies with the vault's public key through the
//! verify operator over its header, a changed header, a changed payload and another key fail; a refusal of the vault, another package, a
//! signed input without re-signing, the input as output and an existing output write nothing).

mod support;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use fs_format_rpm::{Limits, read};
use fs_vault_sign::{AUDIT_FILE, PUBLIC_KEY_FILE, SignRefused, SigningPurposes, TestVault};
use fs_vault_sign_rpm::{RpmSignAsk, SignRpmRefused, sign_rpm};
use sha2::{Digest, Sha256};
use support::{
    ARCH, NAME, RELEASE, SUMMARY, VERSION, folder, names, packets, parts, replaced, small_rpm,
    verifies,
};

const PACKAGE: RpmSignAsk<'static> = RpmSignAsk {
    name: NAME,
    version: VERSION,
    release: RELEASE,
    arch: ARCH,
    resign: false,
};

struct Work {
    dir: PathBuf,
    vault: TestVault,
    public: String,
    input: PathBuf,
}

fn work(name: &str) -> Work {
    let dir = folder(name);
    let vault = TestVault::open_or_create(&dir.join("vault"), None).unwrap();
    let public = std::fs::read_to_string(dir.join("vault").join(PUBLIC_KEY_FILE)).unwrap();
    let input = dir.join("probe.rpm");
    small_rpm(&input);
    Work {
        dir,
        vault,
        public,
        input,
    }
}

fn sign(
    work: &Work,
    input: &Path,
    output: &Path,
    ask: &RpmSignAsk<'_>,
) -> Result<String, SignRpmRefused> {
    sign_rpm(input, output, &work.vault.signer, &work.vault.entry, ask).map(|s| s.fingerprint)
}

#[test]
fn a_signed_package_verifies_with_the_public_key_of_the_vault() {
    let w = work("good");
    let output = w.dir.join("signed.rpm");
    let signed = sign_rpm(&w.input, &output, &w.vault.signer, &w.vault.entry, &PACKAGE).unwrap();
    assert_eq!(signed.fingerprint, w.vault.fingerprint);
    assert!(verifies(&output, &w.public));
    let bytes = std::fs::read(&output).unwrap();
    assert_eq!(packets(&bytes).len(), 1, "one header signature");
    let header = Sha256::digest(parts(&bytes).header)
        .iter()
        .fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        });
    assert_eq!(signed.signed_sha256, header);
    let audit = std::fs::read_to_string(w.dir.join("vault").join(AUDIT_FILE)).unwrap();
    assert!(
        audit.contains("purpose package") && audit.contains(&header),
        "{audit}"
    );
    assert!(!verifies(&w.input, &w.public), "the input stays unsigned");
}

#[test]
fn a_changed_header_a_changed_payload_and_another_key_fail() {
    let w = work("tamper");
    let output = w.dir.join("signed.rpm");
    sign(&w, &w.input, &output, &PACKAGE).unwrap();
    let header = w.dir.join("header.rpm");
    let changed = SUMMARY.replace("small", "smalL");
    std::fs::write(
        &header,
        replaced(&output, SUMMARY.as_bytes(), changed.as_bytes()),
    )
    .unwrap();
    assert!(!verifies(&header, &w.public), "a changed header text");
    // the header signature covers the header, whose digests cover the payload: a changed payload byte keeps the signature good but
    // the reader of the format package (the file digests of the header against the payload) refuses the package
    let mut bytes = std::fs::read(&output).unwrap();
    assert!(
        read(&bytes, Limits::default(), &|| false).is_ok(),
        "the signed package reads"
    );
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert!(
        read(&bytes, Limits::default(), &|| false).is_err(),
        "a changed payload byte"
    );
    let other = work("other-key");
    assert_ne!(other.vault.fingerprint, w.vault.fingerprint);
    assert!(!verifies(&output, &other.public), "another key");
}

#[test]
fn a_refusal_of_the_vault_writes_no_output() {
    let w = work("purpose");
    let output = w.dir.join("signed.rpm");
    // a vault whose purposes data does not list `package` (the purpose is fixed by the crate, so the vault refuses)
    let without = SigningPurposes::from_toml(
        "notation = \"purpose@freesynergy.net\"\nmax_data_bytes = 1000000\n\
         [purpose.repo-metadata]\nmeaning = \"m\"\nper_hour = 10\n",
    )
    .unwrap();
    let vault = TestVault::open_with(&w.dir.join("without"), None, without).unwrap();
    assert_eq!(
        sign_rpm(&w.input, &output, &vault.signer, &vault.entry, &PACKAGE).map(|s| s.fingerprint),
        Err(SignRpmRefused::Vault(SignRefused::PurposeUnknown))
    );
    assert!(!output.exists());
    assert!(
        names(&w.dir).iter().all(|name| !name.contains("partial")),
        "no temporary file"
    );
}

#[test]
fn another_package_is_refused_before_the_vault_is_asked() {
    let w = work("expect");
    let output = w.dir.join("signed.rpm");
    let other = RpmSignAsk {
        version: "1.0.1",
        ..PACKAGE
    };
    assert_eq!(
        sign(&w, &w.input, &output, &other),
        Err(SignRpmRefused::PackageUnexpected)
    );
    assert!(!output.exists());
    assert!(
        !w.dir.join("vault").join(AUDIT_FILE).exists(),
        "no signature was made"
    );
}

#[test]
fn a_signed_input_is_refused_unless_it_is_signed_again() {
    let w = work("resign");
    let once = w.dir.join("once.rpm");
    sign(&w, &w.input, &once, &PACKAGE).unwrap();
    let twice = w.dir.join("twice.rpm");
    assert_eq!(
        sign(&w, &once, &twice, &PACKAGE),
        Err(SignRpmRefused::AlreadySigned)
    );
    assert!(!twice.exists());
    let again = RpmSignAsk {
        resign: true,
        ..PACKAGE
    };
    let other = work("resign-other");
    sign_rpm(
        &once,
        &twice,
        &other.vault.signer,
        &other.vault.entry,
        &again,
    )
    .unwrap();
    assert!(verifies(&twice, &other.public));
    assert!(
        !verifies(&twice, &w.public),
        "the earlier signature is gone"
    );
    assert_eq!(packets(&std::fs::read(&twice).unwrap()).len(), 1);
}

#[test]
fn the_input_as_output_and_an_existing_output_are_refused() {
    let w = work("places");
    assert_eq!(
        sign(&w, &w.input, &w.input, &PACKAGE),
        Err(SignRpmRefused::SameFile)
    );
    let existing = w.dir.join("existing.rpm");
    std::fs::write(&existing, b"kept").unwrap();
    assert_eq!(
        sign(&w, &w.input, &existing, &PACKAGE),
        Err(SignRpmRefused::OutputExists)
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"kept");
    let not_rpm = w.dir.join("not.rpm");
    std::fs::write(&not_rpm, b"no package").unwrap();
    assert_eq!(
        sign(&w, &not_rpm, &w.dir.join("out.rpm"), &PACKAGE),
        Err(SignRpmRefused::Unreadable)
    );
}
