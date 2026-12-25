//! The person's own way back into a vault whose audit chain is broken: `fs-vault-service repair-audit`, started by hand in a terminal.
//!
//! Pattern: Command mode of the one program. It composes the same parts as the service (the place of the vault file, the way, the password prompt) and
//! asks the person's password through the same prompt path as the start; then it calls the repair of fs-vault, prints how many lines were kept and how
//! many were moved aside as evidence, and ends. It opens no socket and serves nothing: no runner, AI seat or module has any word that reaches it, and the
//! wire code never names it (a test reads the sources to keep it so).

use fs_kernel_types::BasicValue as _;
use fs_rpc::PrivateDataDir;
use fs_vault::OpenError;
use fs_vault::audit_chain::Repaired;
use fs_vault::audit_repair::repair_audit;
use fs_vault::start_lock::DEFAULT_WAIT;
use fs_vault_keyring::{OsKeyring, RawProfile, UnsealProfile, Unsealers};
use fs_vault_pinentry::PinentryAsk;

use crate::consent::ConsentLimits;
use crate::program::{NotStarted, PERSON_VARIABLE, person, prompt_path};
use crate::prompt_texts;

/// The word that starts this mode (the one argument the program takes).
pub const REPAIR_WORD: &str = "repair-audit";

/// Mend the audit chain of the person's vault; the person types the vault password at the prompt.
///
/// # Errors
/// [`NotStarted`]: the same reason words as the start (`no-person`, `no-place`, `no-prompt-texts`, `no-prompt-on-this-platform`, `no-unseal-way`) and the
/// open's own code (`unseal` for a wrong or refused password, `busy`, `vault-missing`, ...).
pub fn repair_by_hand() -> Result<Repaired, NotStarted> {
    let iri = std::env::var(PERSON_VARIABLE).map_err(|_| NotStarted::NoPerson)?;
    let me = person(&iri).ok_or(NotStarted::NoPerson)?;
    // The password is typed into this process: it is made not dumpable first, as the service is.
    crate::harden::harden_process().map_err(|_| NotStarted::Failed("harden"))?;
    let data = fs_rpc::default_data_dir("vault").ok_or(NotStarted::NoPlace)?;
    let data = PrivateDataDir::prepare(&data).map_err(|_| NotStarted::NoPlace)?;
    let path = data.path().join("vault.db");
    // The prompt says what this password authorizes (the repair), not "open the vault".
    let texts = prompt_texts::parse_repair(prompt_texts::SHIPPED).ok_or(NotStarted::NoTexts)?;
    let limits = ConsentLimits::standard();
    let ask = PinentryAsk::new(prompt_path().ok_or(NotStarted::NoPrompt)?, texts)
        .with_wait(limits.wait())
        .with_grace(limits.grace());
    let profile = UnsealProfile::parse(&RawProfile::default()).map_err(|_| NotStarted::NoWay)?;
    let account = fs_vault::KeyAccount::of(&me.id.canonical());
    let ways = Unsealers::standard(
        &profile,
        OsKeyring::new().map_err(|_| NotStarted::NoWay)?,
        &account,
    )
    .map_err(|_| NotStarted::NoWay)?;
    let unsealer = ways.active(&profile).map_err(|_| NotStarted::NoWay)?;
    let now = fs_objects::v5::Clock::system().now();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| NotStarted::Failed("io"))?
        .block_on(repair_audit(&path, unsealer, &ask, now, DEFAULT_WAIT))
        .map_err(|e: OpenError| NotStarted::Failed(e.code()))
}
