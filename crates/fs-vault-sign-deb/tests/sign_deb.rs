//! Pattern: Arrange-Act-Assert (`sign_release` and `sign_release_file` over a TEST vault: `InRelease` and `Release.gpg` verify with
//! the vault's public key through the verify operator; a changed byte and another key fail; trailing whitespace follows the
//! cleartext rules; an empty Release, CR LF lines, a refusal of the vault and an existing output write nothing).

mod support;

use std::fmt::Write as _;
use std::path::PathBuf;

use fs_vault_sign::{AUDIT_FILE, PUBLIC_KEY_FILE, SignRefused, SigningPurposes, TestVault};
use fs_vault_sign_deb::{
    IN_RELEASE_FILE, RELEASE_GPG_FILE, SignDebRefused, sign_release, sign_release_file,
};
use sha2::{Digest, Sha256};
use support::{RELEASE, detached_verifies, folder, in_release_verifies, names, parsed, replaced};

struct Work {
    dir: PathBuf,
    vault: TestVault,
    public: String,
}

fn work(name: &str) -> Work {
    let dir = folder(name);
    let vault = TestVault::open_or_create(&dir.join("vault"), None).unwrap();
    let public = std::fs::read_to_string(dir.join("vault").join(PUBLIC_KEY_FILE)).unwrap();
    Work { dir, vault, public }
}

fn hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
}

fn sign(w: &Work, release: &[u8]) -> Result<fs_vault_sign_deb::SignedRelease, SignDebRefused> {
    sign_release(release, &w.vault.signer, &w.vault.entry)
}

#[test]
fn both_files_verify_with_the_public_key_of_the_vault_and_name_their_digests() {
    let w = work("good");
    let signed = sign(&w, RELEASE.as_bytes()).unwrap();
    assert_eq!(signed.fingerprint, w.vault.fingerprint);
    assert!(in_release_verifies(&signed.in_release, &w.public));
    assert!(detached_verifies(
        RELEASE.as_bytes(),
        &signed.release_gpg,
        &w.public
    ));
    let message = parsed(&signed.in_release).unwrap();
    assert_eq!(
        message.text(),
        RELEASE.trim_end_matches('\n'),
        "the clear text is the Release"
    );
    let canonical = RELEASE.trim_end_matches('\n').replace('\n', "\r\n");
    assert_eq!(message.signed_text(), canonical);
    assert_eq!(signed.release_sha256, hex(RELEASE.as_bytes()));
    assert_eq!(signed.text_sha256, hex(canonical.as_bytes()));
    let head = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: FreeSynergy\n";
    assert!(String::from_utf8_lossy(&signed.in_release).starts_with(head));
    assert!(
        String::from_utf8_lossy(&signed.release_gpg).starts_with("-----BEGIN PGP SIGNATURE-----\n")
    );
    let audit = std::fs::read_to_string(w.dir.join("vault").join(AUDIT_FILE)).unwrap();
    assert!(audit.contains("purpose repo-metadata"), "{audit}");
    assert!(
        audit.contains(&signed.release_sha256) && audit.contains(&signed.text_sha256),
        "{audit}"
    );
}

#[test]
fn a_changed_byte_another_key_and_a_changed_release_fail() {
    let w = work("tamper");
    let signed = sign(&w, RELEASE.as_bytes()).unwrap();
    let changed = replaced(&signed.in_release, "Suite: stable", "Suite: stablE");
    assert!(
        !in_release_verifies(&changed, &w.public),
        "a changed byte of the text"
    );
    let release = replaced(RELEASE.as_bytes(), "512 main", "513 main");
    assert!(
        !detached_verifies(&release, &signed.release_gpg, &w.public),
        "a changed Release"
    );
    let other = work("other-key");
    assert_ne!(other.vault.fingerprint, w.vault.fingerprint);
    assert!(!in_release_verifies(&signed.in_release, &other.public));
    assert!(!detached_verifies(
        RELEASE.as_bytes(),
        &signed.release_gpg,
        &other.public
    ));
}

#[test]
fn trailing_whitespace_is_kept_in_the_text_and_not_signed() {
    let w = work("whitespace");
    let release = RELEASE.replace("Suite: stable\n", "Suite: stable \t\n");
    let signed = sign(&w, release.as_bytes()).unwrap();
    assert!(in_release_verifies(&signed.in_release, &w.public));
    assert!(String::from_utf8_lossy(&signed.in_release).contains("\nSuite: stable \t\n"));
    assert!(detached_verifies(
        release.as_bytes(),
        &signed.release_gpg,
        &w.public
    ));
    let plain = sign(&w, RELEASE.as_bytes()).unwrap();
    assert_eq!(
        signed.text_sha256, plain.text_sha256,
        "the same signed text"
    );
    assert_ne!(signed.release_sha256, plain.release_sha256);
    let more = replaced(
        &plain.in_release,
        "Label: FreeSynergy test\n",
        "Label: FreeSynergy test  \n",
    );
    assert!(
        in_release_verifies(&more, &w.public),
        "added trailing spaces are not signed"
    );
}

#[test]
fn a_release_without_the_final_line_feed_signs_the_same_text() {
    let w = work("no-final-lf");
    let bare = RELEASE.trim_end_matches('\n');
    let signed = sign(&w, bare.as_bytes()).unwrap();
    assert!(in_release_verifies(&signed.in_release, &w.public));
    assert_eq!(
        signed.text_sha256,
        sign(&w, RELEASE.as_bytes()).unwrap().text_sha256
    );
    assert!(
        String::from_utf8_lossy(&signed.in_release)
            .contains("binary-all/Packages\n-----BEGIN PGP SIGNATURE-----\n")
    );
}

#[test]
fn an_empty_release_crlf_lines_and_other_text_are_refused_before_the_vault_is_asked() {
    let w = work("shape");
    assert_eq!(sign(&w, b""), Err(SignDebRefused::NotARelease));
    assert_eq!(sign(&w, b"hello\n"), Err(SignDebRefused::NotARelease));
    let crlf = RELEASE.replace('\n', "\r\n");
    assert_eq!(sign(&w, crlf.as_bytes()), Err(SignDebRefused::LineEndings));
    assert_eq!(SignDebRefused::LineEndings.code(), "release-not-lf");
    assert_eq!(SignDebRefused::NotARelease.code(), "not-a-release-file");
    assert!(
        !w.dir.join("vault").join(AUDIT_FILE).exists(),
        "no signature was made"
    );
}

#[test]
fn a_refusal_of_the_vault_writes_no_output() {
    let w = work("purpose");
    let (release, out) = (w.dir.join("Release"), w.dir.join("dist"));
    std::fs::write(&release, RELEASE).unwrap();
    std::fs::create_dir(&out).unwrap();
    // A vault whose data lists `repo-metadata` WITHOUT `text = true` refuses the text word before any key is opened.
    let plain = SigningPurposes::from_toml(
        "notation = \"purpose@freesynergy.net\"\nmax_data_bytes = 1000000\n\
         [purpose.repo-metadata]\nmeaning = \"m\"\nper_hour = 10\n",
    )
    .unwrap();
    let vault = TestVault::open_with(&w.dir.join("plain"), None, plain).unwrap();
    let refused = sign_release_file(&release, &out, &vault.signer, &vault.entry);
    assert_eq!(
        refused,
        Err(SignDebRefused::Vault(SignRefused::PurposeNotText))
    );
    assert!(
        !w.dir.join("plain").join(AUDIT_FILE).exists(),
        "no signature was made"
    );
    assert!(names(&out).is_empty(), "no output, no temporary file");
}

#[test]
fn the_files_are_written_once_and_never_overwritten() {
    let w = work("places");
    let (release, out) = (w.dir.join("Release"), w.dir.join("dist"));
    std::fs::write(&release, RELEASE).unwrap();
    std::fs::create_dir(&out).unwrap();
    let signed = sign_release_file(&release, &out, &w.vault.signer, &w.vault.entry).unwrap();
    assert_eq!(names(&out), [IN_RELEASE_FILE, RELEASE_GPG_FILE]);
    assert_eq!(
        std::fs::read(out.join(IN_RELEASE_FILE)).unwrap(),
        signed.in_release
    );
    assert_eq!(
        std::fs::read(out.join(RELEASE_GPG_FILE)).unwrap(),
        signed.release_gpg
    );
    let again = sign_release_file(&release, &out, &w.vault.signer, &w.vault.entry);
    assert_eq!(again, Err(SignDebRefused::OutputExists));
    assert_eq!(
        std::fs::read(out.join(IN_RELEASE_FILE)).unwrap(),
        signed.in_release
    );

    let half = w.dir.join("half");
    std::fs::create_dir(&half).unwrap();
    std::fs::write(half.join(RELEASE_GPG_FILE), b"kept").unwrap();
    let one = sign_release_file(&release, &half, &w.vault.signer, &w.vault.entry);
    assert_eq!(
        one,
        Err(SignDebRefused::OutputExists),
        "one of the two is enough"
    );
    assert_eq!(names(&half), [RELEASE_GPG_FILE]);

    let missing = sign_release_file(
        &w.dir.join("no-Release"),
        &w.dir.join("x"),
        &w.vault.signer,
        &w.vault.entry,
    );
    assert_eq!(missing, Err(SignDebRefused::Unreadable));
    let no_folder = sign_release_file(
        &release,
        &w.dir.join("no-folder"),
        &w.vault.signer,
        &w.vault.entry,
    );
    assert_eq!(no_folder, Err(SignDebRefused::Write));
    assert!(!w.dir.join("no-folder").exists());
}
