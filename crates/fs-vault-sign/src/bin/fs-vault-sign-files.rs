//! Pattern: Command – `fs-vault-sign-files [--passphrase-env NAME] <test-vault-dir> <purpose> <file>...`: signs every file with the
//! one key of a TEST vault (made in the folder on the first use, its public key in `public-key.asc`) and writes `<file>.asc` beside
//! it, one line `signed <file> fingerprint <FP>` per file. Only with the feature `testkeys`; never the organization's release key.
//!
//! # Guarantees
//! 1. The passphrase is never an argument: `--passphrase-env NAME` names the environment variable that holds it (used when the key
//!    is made); without it the new key is not locked.
//! 2. Nothing is overwritten: when any `<file>.asc` exists the tool refuses before it signs anything, and every `.asc` is created new.
//! 3. Plain `std` only: the same on Linux and Windows. Exit 0 when every file is signed, 1 on a refusal, 2 on a usage error.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fs_vault_envelope::Passphrase;
use fs_vault_sign::TestVault;

const USAGE: &str =
    "usage: fs-vault-sign-files [--passphrase-env NAME] <test-vault-dir> <purpose> <file>...";

struct Asked {
    passphrase_env: Option<OsString>,
    dir: PathBuf,
    purpose: String,
    files: Vec<PathBuf>,
}

fn asked(mut arguments: impl Iterator<Item = OsString>) -> Option<Asked> {
    let mut first = arguments.next()?;
    let mut passphrase_env = None;
    if first == "--passphrase-env" {
        passphrase_env = Some(arguments.next()?);
        first = arguments.next()?;
    }
    let purpose = arguments.next()?.into_string().ok()?;
    let files: Vec<PathBuf> = arguments.map(PathBuf::from).collect();
    (!files.is_empty()).then(|| Asked {
        passphrase_env,
        dir: PathBuf::from(first),
        purpose,
        files,
    })
}

fn signature_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".asc");
    PathBuf::from(name)
}

fn refuse(text: &str) -> ExitCode {
    eprintln!("fs-vault-sign-files: {text}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let Some(asked) = asked(std::env::args_os().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if let Some(existing) = asked
        .files
        .iter()
        .map(|f| signature_path(f))
        .find(|p| p.exists())
    {
        return refuse(&format!(
            "{} exists; nothing was signed",
            existing.display()
        ));
    }
    let passphrase = match &asked.passphrase_env {
        Some(name) => match std::env::var(name) {
            Ok(text) => Passphrase::new(text),
            Err(_) => return refuse("the passphrase variable is not set"),
        },
        None => None,
    };
    let vault = match TestVault::open_or_create(&asked.dir, passphrase) {
        Ok(vault) => vault,
        Err(problem) => return refuse(&format!("the test vault did not open: {problem}")),
    };
    for file in &asked.files {
        let Ok(data) = std::fs::read(file) else {
            return refuse(&format!("{} cannot be read", file.display()));
        };
        let signature = match vault.signer.sign(&vault.entry, &asked.purpose, data) {
            Ok(signature) => signature,
            Err(refused) => return refuse(&format!("{} not signed: {refused}", file.display())),
        };
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(signature_path(file))
            .and_then(|mut out| out.write_all(signature.armored().as_bytes()));
        if written.is_err() {
            return refuse(&format!(
                "{} cannot be written",
                signature_path(file).display()
            ));
        }
        println!(
            "signed {} fingerprint {}",
            file.display(),
            signature.fingerprint()
        );
    }
    ExitCode::SUCCESS
}
