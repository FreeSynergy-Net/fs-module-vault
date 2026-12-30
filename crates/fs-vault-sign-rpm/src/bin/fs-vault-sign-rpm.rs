//! Pattern: Command – `fs-vault-sign-rpm [--passphrase-env NAME] [--resign] --expect NAME-VERSION-ARCH <test-vault-dir> <input.rpm>
//! <output.rpm>`: signs one rpm package with the one key of a TEST vault (made in the folder on the first use, its public key in
//! `public-key.asc`) for the purpose `package` and writes the signed package; one line `signed <output> fingerprint <FP> sha256
//! <digest of the signed header>`. Only with the feature `testkeys`; never the organization's release key.
//!
//! # Guarantees
//! 1. The passphrase is never an argument: `--passphrase-env NAME` names the environment variable that holds it.
//! 2. `--expect` is required: a package that is not that `name-version-arch` is refused before the vault is asked.
//! 3. Nothing is overwritten; an input that carries a signature is refused without `--resign`.
//! 4. Plain `std` only: the same on Linux and Windows. Exit 0 when signed, 1 on a refusal, 2 on a usage error.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use fs_vault_envelope::Passphrase;
use fs_vault_sign::TestVault;
use fs_vault_sign_rpm::{RpmSignAsk, sign_rpm};

const USAGE: &str = "usage: fs-vault-sign-rpm [--passphrase-env NAME] [--resign] --expect NAME-VERSION-ARCH <test-vault-dir> <input.rpm> <output.rpm>";

struct Asked {
    passphrase_env: Option<OsString>,
    resign: bool,
    expect: String,
    dir: PathBuf,
    input: PathBuf,
    output: PathBuf,
}

fn asked(mut arguments: impl Iterator<Item = OsString>) -> Option<Asked> {
    let (mut passphrase_env, mut resign, mut expect) = (None, false, None);
    let mut places = Vec::new();
    while let Some(argument) = arguments.next() {
        if argument == "--passphrase-env" {
            passphrase_env = Some(arguments.next()?);
        } else if argument == "--resign" {
            resign = true;
        } else if argument == "--expect" {
            expect = Some(arguments.next()?.into_string().ok()?);
        } else {
            places.push(PathBuf::from(argument));
        }
    }
    let [dir, input, output] = <[PathBuf; 3]>::try_from(places).ok()?;
    Some(Asked {
        passphrase_env,
        resign,
        expect: expect?,
        dir,
        input,
        output,
    })
}

fn refuse(text: &str) -> ExitCode {
    eprintln!("fs-vault-sign-rpm: {text}");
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
    let ask = RpmSignAsk {
        purpose: "package",
        expect: &asked.expect,
        resign: asked.resign,
    };
    match sign_rpm(
        &asked.input,
        &asked.output,
        &vault.signer,
        &vault.entry,
        &ask,
    ) {
        Ok(signed) => {
            println!(
                "signed {} fingerprint {} sha256 {}",
                asked.output.display(),
                signed.fingerprint,
                signed.signed_sha256
            );
            ExitCode::SUCCESS
        }
        Err(refused) => refuse(&format!("{} not signed: {refused}", asked.input.display())),
    }
}
