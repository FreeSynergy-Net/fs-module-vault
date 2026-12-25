//! The program: compose the parts of one running vault service and serve until a stop signal.
//!
//! Pattern: Composition Root - the only place that knows which unseal way, which key source and which prompt a running service uses;
//! everything else gets them handed in (so the tests of the parts use fakes). Every failure ends the program with a REASON CODE on
//! stderr, never a value or an engine text (B9).
//!
//! Sources, first slice (CHECKLIST P5b2): the place from the way (`Reach::default_of`); the data folder from
//! `fs_rpc::default_data_dir("vault")` (the default vault place `vault.db` in it; a CHOSEN place waits for the human-only location
//! setting with a B1 proof, so none is accepted here); the person from the environment variable the starter sets (`FS_PERSON_IRI`;
//! interim until the card `ModuleStart` gives the starter's start data). The service refuses every introduction until the catalog
//! source `vault-facts` exists (`NoCatalogs`).

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use fs_kernel_types::{BasicValue, CheckedName, PersonArt, PersonRef, ProviderName, Reference};
use fs_rpc::{PrivateDataDir, Reach, ServerIdentity};
use fs_vault::{KeyAccount, OpenError, RuledAsk};
use fs_vault_envelope::Unsealer;
use fs_vault_keyring::{OsKeyring, PassphraseUnsealer, RawProfile, UnsealProfile, Unsealers};
use fs_vault_pinentry::{PinentryAsk, PinentryPath};

use crate::catalog::CatalogLook;
use crate::consent::ConsentLimits;
use crate::facts::Facts;
use crate::facts_read::read_facts_within;
use crate::facts_refresh::{RefreshTime, RefreshedLook, keep_fresh};
use crate::new_password::standard_rule;
use crate::prompt_texts;
use crate::start::{Composition, ManagementKit, VaultFile, open_connections};
use crate::wire::run_service;

/// The module that carries what the packages declare (its place is `Reach::default_of`).
const CATALOG_MODULE: &str = "catalog";

/// How often the service drops typed secrets nobody claimed in time (the life itself is the core's, at most ten minutes).
const INPUT_EXPIRY_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// The environment variable in which the starter names the person (interim, see the module doc).
pub const PERSON_VARIABLE: &str = "FS_PERSON_IRI";

/// Why the program did not start: a stable code, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotStarted {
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
    /// The service ended with an error; the code is the reason the open or the start gave (`vault-missing`, `key-wrong`, `busy`, ...).
    Failed(&'static str),
}

impl NotStarted {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoPerson => "no-person",
            Self::NoPlace => "no-place",
            Self::NoTexts => "no-prompt-texts",
            Self::NoPrompt => "no-prompt-on-this-platform",
            Self::NoWay => "no-unseal-way",
            Self::Failed(code) => code,
        }
    }
}

/// The person the starter named.
pub(crate) fn person(iri: &str) -> Option<PersonRef> {
    Some(PersonRef {
        id: Reference::parse(iri).ok()?,
        art: PersonArt::Person,
        abzug: None,
    })
}

/// The prompt program: a fixed absolute path (data), only where one exists.
#[allow(clippy::unnecessary_wraps)] // `None` on a system without a prompt program (not unix)
pub(crate) fn prompt_path() -> Option<PinentryPath> {
    // The program that sees the passphrase must be one nobody but the system can replace (never found through a search path).
    #[cfg(unix)]
    return PinentryPath::standard().trusted();
    #[cfg(not(unix))]
    return None;
}

/// Compose and serve; returns why it did not run, or `Ok` after a clean stop.
///
/// # Errors
/// [`NotStarted`].
pub fn serve() -> Result<(), NotStarted> {
    let iri = std::env::var(PERSON_VARIABLE).map_err(|_| NotStarted::NoPerson)?;
    let me = person(&iri).ok_or(NotStarted::NoPerson)?;
    let way = fs_kernel_service_shell::edge_way();
    let reach = reach_of(&way, "vault").ok_or(NotStarted::NoPlace)?;
    let data: PathBuf = fs_rpc::default_data_dir("vault").ok_or(NotStarted::NoPlace)?;
    // The folder is made private (this user only) before anything is put into it.
    let data = PrivateDataDir::prepare(&data).map_err(|_| NotStarted::NoPlace)?;
    let file = VaultFile::standard(data.path().join("vault.db"));
    let texts = prompt_texts::parse(prompt_texts::SHIPPED).ok_or(NotStarted::NoTexts)?;
    // The prompt of the unseal at start ends like every other: it closes itself after the wait and is ended after the grace (K2).
    let limits = ConsentLimits::standard();
    let ask = PinentryAsk::new(prompt_path().ok_or(NotStarted::NoPrompt)?, texts)
        .with_wait(limits.wait())
        .with_grace(limits.grace());
    let profile = UnsealProfile::parse(&RawProfile::default()).map_err(|_| NotStarted::NoWay)?;
    // One person, one key account: made from the parsed identity, never from the raw text (two spellings of one person).
    let account = KeyAccount::of(&me.id.canonical());
    let identity = ServerIdentity::new("fs-vault-service", env!("CARGO_PKG_VERSION"));
    run_service(&reach, identity, || async move {
        let ways = Unsealers::standard(
            &profile,
            OsKeyring::new().map_err(|_| std::io::Error::other("no-key-store"))?,
            &account,
        )
        .map_err(|_| std::io::Error::other("no-unseal-way"))?;
        let unsealer = ways
            .active(&profile)
            .map_err(|_| std::io::Error::other("no-unseal-way"))?;
        // The FIRST password is held to the same rule as a changed one (review M3.1).
        let first = RuledAsk::new(&ask, standard_rule());
        let management = management(&profile, unsealer, &ask);
        let catalog = catalog_look().await;
        open_connections(
            &file,
            me,
            unsealer,
            &first,
            Composition {
                management,
                catalog,
            },
        )
        .await
        .inspect(|connections| connections.spawn_input_expiry(INPUT_EXPIRY_EVERY))
    })
    .map_err(|e| NotStarted::Failed(known_code(&e.to_string())))
}

/// The place of `program` on `way`, or `None` when the way has none here.
fn reach_of(way: &fs_rpc::SharedWay, program: &str) -> Option<Reach> {
    Reach::default_of(way.clone(), &ProviderName::parse(program).ok()?)
}

/// What the installed packages declare, read at start and then again every refresh time (K13) from the running catalog module (all
/// pages). No catalog module running, or anything wrong with its answer: no facts, so every introduction is refused (the reason word
/// goes to stderr). Must run on the service's `LocalSet` (the reading task is local).
async fn catalog_look() -> Rc<dyn CatalogLook> {
    let Some(reach) = reach_of(&fs_kernel_service_shell::edge_way(), CATALOG_MODULE) else {
        return Rc::new(RefreshedLook::new(Facts::none()));
    };
    let time = RefreshTime::standard();
    let (every, reading) = (time.every(), time.reading());
    let first = read_facts_within(&reach, reading)
        .await
        .unwrap_or_else(|why| {
            eprintln!("fs-vault-service: no facts: {}", why.code());
            Facts::none()
        });
    let look = Rc::new(RefreshedLook::new(first));
    tokio::task::spawn_local(keep_fresh(
        Rc::clone(&look),
        every,
        RefreshTime::retry(),
        move || {
            let reach = reach.clone();
            async move { read_facts_within(&reach, reading).await }
        },
        |code| eprintln!("fs-vault-service: no facts: {code}"),
    ));
    look
}

/// Management (consent and changes) for the way that is active: only a way that proves KNOWLEDGE can check a typed password, so the
/// passphrase way gets a kit; the OS keyring way gets none (those verbs are absent until the OS presence check exists).
fn management(
    profile: &UnsealProfile,
    unsealer: &dyn Unsealer,
    ask: &PinentryAsk,
) -> Option<ManagementKit> {
    if unsealer.key() != fs_vault_keyring::PASSPHRASE_KEY {
        return None;
    }
    let limits = ConsentLimits::standard();
    Some(ManagementKit {
        // The same way, a second object over the same data: the registry owns the first.
        unsealer: Arc::new(PassphraseUnsealer::new(profile.work())),
        // Every password prompt of management closes itself after the wait of the consent (M1).
        ask: Arc::new(ask.clone().with_wait(limits.wait())),
        words: Arc::new(prompt_texts::parse_words(prompt_texts::SHIPPED)?),
        limits,
    })
}

/// The codes a start may end with: the open's own list (`OpenError::CODES`, defined once in fs-vault) and the two this program
/// adds; anything else, including text that looks like a value, is `failed`.
fn known_code(message: &str) -> &'static str {
    const OWN: [&str; 2] = ["no-key-store", "no-unseal-way"];
    OpenError::CODES
        .iter()
        .chain(OWN.iter())
        .copied()
        .find(|code| *code == message)
        .unwrap_or("failed")
}

/// The exit code of the program: 0 after a clean stop, 2 with the reason code on stderr otherwise. With no argument the program serves; with the one
/// word `repair-audit` it runs the person's repair of a broken audit chain by hand ([`crate::repair_mode`]); any other argument is refused.
#[must_use]
pub fn run() -> i32 {
    run_with(std::env::args().skip(1))
}

/// [`run`] with the arguments handed in (so a test does not need a process).
#[must_use]
pub fn run_with(mut args: impl Iterator<Item = String>) -> i32 {
    match (args.next().as_deref(), args.next()) {
        (None, _) => report(serve()),
        (Some(crate::repair_mode::REPAIR_WORD), None) => {
            match crate::repair_mode::repair_by_hand() {
                Ok(done) => {
                    println!(
                        "fs-vault-service: audit chain mended: {} lines kept, {} lines moved aside as evidence",
                        done.kept, done.moved
                    );
                    0
                }
                Err(why) => report(Err(why)),
            }
        }
        _ => {
            eprintln!("fs-vault-service: unknown-argument");
            2
        }
    }
}

fn report(result: Result<(), NotStarted>) -> i32 {
    match result {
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
    fn the_reason_of_the_open_is_passed_through_and_anything_else_is_failed() {
        assert_eq!(known_code("vault-missing"), "vault-missing");
        assert_eq!(known_code("busy"), "busy");
        assert_eq!(known_code("a value: CANARY-7f3a"), "failed");
        assert_eq!(NotStarted::Failed("key-wrong").code(), "key-wrong");
    }

    #[test]
    fn the_codes_are_stable_words() {
        assert_eq!(NotStarted::NoPerson.code(), "no-person");
        assert_eq!(NotStarted::NoPrompt.code(), "no-prompt-on-this-platform");
    }
}
