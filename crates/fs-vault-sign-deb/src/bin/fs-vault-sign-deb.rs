//! Pattern: Command – `fs-vault-sign-deb [--passphrase-env NAME] <test-vault-dir> <Release> <outdir>`: signs one apt Release file with
//! the one key of a TEST vault (made in the folder on the first use, its public key in `public-key.asc`) for the purpose
//! `repo-metadata` and writes `<outdir>/InRelease` and `<outdir>/Release.gpg`; one line `signed <outdir> fingerprint <FP> sha256
//! <digest of the Release> text-sha256 <digest of the signed text of InRelease>`. Only with the feature `testkeys`; never the
//! organization's release key.
//!
//! # Guarantees
//! 1. The passphrase is never an argument: `--passphrase-env NAME` names the environment variable that holds it.
//! 2. Nothing is overwritten: an `InRelease` or a `Release.gpg` in the output folder is refused before the vault is asked.
//! 3. Plain `std` only: the same on Linux and Windows. Exit 0 when signed, 1 on a refusal, 2 on a usage error.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use fs_vault_envelope::Passphrase;
use fs_vault_sign::TestVault;
use fs_vault_sign_deb::sign_release_file;

const USAGE: &str =
    "usage: fs-vault-sign-deb [--passphrase-env NAME] <test-vault-dir> <Release> <outdir>";

struct Asked {
    passphrase_env: Option<OsString>,
    dir: PathBuf,
    release: PathBuf,
    out: PathBuf,
}

fn asked(mut arguments: impl Iterator<Item = OsString>) -> Option<Asked> {
    let mut passphrase_env = None;
    let mut places = Vec::new();
    while let Some(argument) = arguments.next() {
        if argument == "--passphrase-env" {
            passphrase_env = Some(arguments.next()?);
        } else if argument.to_string_lossy().starts_with("--") {
            return None;
        } else {
            places.push(PathBuf::from(argument));
        }
    }
    let [dir, release, out] = <[PathBuf; 3]>::try_from(places).ok()?;
    Some(Asked {
        passphrase_env,
        dir,
        release,
        out,
    })
}

fn refuse(text: &str) -> ExitCode {
    eprintln!("fs-vault-sign-deb: {text}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let Some(asked) = asked(std::env::args_os().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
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
    match sign_release_file(
        &asked.release,
        &asked.out,
        &vault.signer,
        &vault.entry,
        "repo-metadata",
    ) {
        Ok(signed) => {
            println!(
                "signed {} fingerprint {} sha256 {} text-sha256 {}",
                asked.out.display(),
                signed.fingerprint,
                signed.release_sha256,
                signed.text_sha256
            );
            ExitCode::SUCCESS
        }
        Err(refused) => refuse(&format!(
            "{} not signed: {refused}",
            asked.release.display()
        )),
    }
}
