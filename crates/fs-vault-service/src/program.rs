//! The program: compose the parts of one running vault service and serve until a stop signal.
//!
//! Pattern: Composition Root - the only place that knows which unseal way, which key source and which prompt a running service uses;
//! everything else gets them handed in (so the tests of the parts use fakes). Every failure ends the program with a REASON CODE on
//! stderr, never a value or an engine text (B9).
//!
//! Sources, first slice (CHECKLIST P5b2): the socket from `fs_rpc::default_socket("vault")`; the data folder from
//! `fs_rpc::default_data_dir("vault")` (the default vault place `vault.db` in it; a CHOSEN place waits for the human-only location
//! setting with a B1 proof, so none is accepted here); the person from the environment variable the starter sets (`FS_PERSON_IRI`;
//! interim until the card `ModuleStart` gives the starter's start data). The service refuses every introduction until the catalog
//! source `vault-facts` exists (`NoCatalogs`).

use std::path::PathBuf;

use fs_rpc::ServerIdentity;
use fs_types::{BasicValue, PersonArt, PersonRef, Reference};
use fs_vault::KeyAccount;
use fs_vault_keyring::{OsKeyring, RawProfile, UnsealProfile, Unsealers};
use fs_vault_pinentry::{PinentryAsk, PinentryPath};

use crate::prompt_texts;
use crate::start::{VaultFile, open_connections};
use crate::wire::run_service;

/// The environment variable in which the starter names the person (interim, see the module doc).
pub const PERSON_VARIABLE: &str = "FS_PERSON_IRI";

/// Why the program did not start: a stable code, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The starter did not name the person.
    NoPerson,
    /// No socket place or no data folder is known on this system.
    NoPlace,
    /// The prompt words are not a full set.
    NoTexts,
    /// There is no prompt program on this system yet (Windows: platform data still open).
    NoPrompt,
    /// The unseal profile or the key store could not be made.
    NoWay,
    /// The service ended with an error.
    Failed,
}

impl Refusal {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoPerson => "no-person",
            Self::NoPlace => "no-place",
            Self::NoTexts => "no-prompt-texts",
            Self::NoPrompt => "no-prompt-on-this-platform",
            Self::NoWay => "no-unseal-way",
            Self::Failed => "failed",
        }
    }
}

/// The person the starter named.
fn person(iri: &str) -> Option<PersonRef> {
    Some(PersonRef {
        id: Reference::parse(iri).ok()?,
        art: PersonArt::Person,
        abzug: None,
    })
}

/// The prompt program: a fixed absolute path (data), only where one exists.
#[allow(clippy::unnecessary_wraps)] // `None` on a system without a prompt program (not unix)
fn prompt_path() -> Option<PinentryPath> {
    #[cfg(unix)]
    return Some(PinentryPath::standard());
    #[cfg(not(unix))]
    return None;
}

/// Compose and serve; returns why it did not run, or `Ok` after a clean stop.
///
/// # Errors
/// [`Refusal`].
pub fn serve() -> Result<(), Refusal> {
    let iri = std::env::var(PERSON_VARIABLE).map_err(|_| Refusal::NoPerson)?;
    let me = person(&iri).ok_or(Refusal::NoPerson)?;
    let socket = fs_rpc::default_socket("vault").ok_or(Refusal::NoPlace)?;
    let data: PathBuf = fs_rpc::default_data_dir("vault").ok_or(Refusal::NoPlace)?;
    let file = VaultFile::standard(data.join("vault.db"));
    let texts = prompt_texts::parse(prompt_texts::SHIPPED).ok_or(Refusal::NoTexts)?;
    let ask = PinentryAsk::new(prompt_path().ok_or(Refusal::NoPrompt)?, texts);
    let profile = UnsealProfile::parse(&RawProfile::default()).map_err(|_| Refusal::NoWay)?;
    let account = KeyAccount::of(&iri);
    let identity = ServerIdentity::new("fs-vault-service", env!("CARGO_PKG_VERSION"));
    std::fs::create_dir_all(&data).map_err(|_| Refusal::NoPlace)?;
    run_service(&socket, identity, || async move {
        let ways = Unsealers::standard(
            &profile,
            OsKeyring::new().map_err(|_| std::io::Error::other("no-key-store"))?,
            account.clone(),
        )
        .map_err(|_| std::io::Error::other("no-unseal-way"))?;
        let unsealer = ways
            .active(&profile)
            .map_err(|_| std::io::Error::other("no-unseal-way"))?;
        let source = OsKeyring::new().map_err(|_| std::io::Error::other("no-key-store"))?;
        open_connections(&file, me, &account, &source, unsealer, &ask).await
    })
    .map_err(|_| Refusal::Failed)
}

/// The exit code of the program: 0 after a clean stop, 2 with the reason code on stderr otherwise.
#[must_use]
pub fn run() -> i32 {
    match serve() {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("fs-vault-service: {}", why.code());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_person_is_an_iri_or_nothing() {
        assert!(person("urn:uuid:0190aaaa-0000-7000-8000-000000000001").is_some());
        assert!(person("not an iri").is_none());
        assert!(person("").is_none());
    }

    #[test]
    fn the_codes_are_stable_words() {
        assert_eq!(Refusal::NoPerson.code(), "no-person");
        assert_eq!(Refusal::NoPrompt.code(), "no-prompt-on-this-platform");
    }
}
