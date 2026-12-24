//! The `Ask` over pinentry.
//!
//! Pattern: Adapter – see the crate doc.

use std::time::Duration;

use fs_vault_envelope::{Ask, ConfirmLine, Passphrase, Purpose};
use secrecy::ExposeSecret;

use crate::path::PinentryPath;
use crate::session::{Session, SessionError};
use crate::texts::PromptTexts;
use crate::tty::OwnTerminal;

/// The default time a prompt gets after its own timeout before it is ended.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(3);

/// The default time a prompt gets between the polite signal and the kill.
pub const DEFAULT_COURTESY: Duration = Duration::from_millis(150);

/// Pattern: Adapter – asks the person through pinentry. `None` when the person cancels, types nothing, or no prompt can be started.
#[derive(Clone, Debug)]
pub struct PinentryAsk {
    program: PinentryPath,
    texts: PromptTexts,
    /// How long a password prompt stays open before it closes itself; none = the program's own default.
    wait: Option<Duration>,
    /// How long after its own timeout a prompt that is still there is ended (data; the default is [`DEFAULT_GRACE`]).
    grace: Duration,
    /// How long a prompt gets to put its terminal right after the polite signal before it is killed (data; default [`DEFAULT_COURTESY`]).
    courtesy: Duration,
    /// A terminal named by a test (feature `testing`); in the service it is always the process's own, looked at for every prompt.
    terminal: Option<OwnTerminal>,
}

impl PinentryAsk {
    /// Asks through the program at `program`, with the words of `texts` (resolved by the caller in the person's language).
    #[must_use]
    pub fn new(program: PinentryPath, texts: PromptTexts) -> Self {
        Self {
            program,
            texts,
            wait: None,
            grace: DEFAULT_GRACE,
            courtesy: DEFAULT_COURTESY,
            terminal: None,
        }
    }

    /// The same prompt told to draw on `name` of type `kind` (tests only: the service never takes a terminal from anybody). `None` when the name or
    /// the type is not of the plain shape of `tty.rs`.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_terminal_for_tests(mut self, name: &str, kind: &str) -> Option<Self> {
        self.terminal = Some(OwnTerminal::checked(name, kind)?);
        Some(self)
    }

    /// The same prompt, but a prompt that is still on the screen `grace` after its own timeout is ended.
    #[must_use]
    pub fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// The same prompt, but a prompt that is ended gets `courtesy` after the polite signal before the kill.
    #[must_use]
    pub fn with_courtesy(mut self, courtesy: Duration) -> Self {
        // Never longer than the ceiling: the end must not slip past the deadline.
        self.courtesy = courtesy.min(crate::ending::COURTESY_CEILING);
        self
    }

    /// The same prompt, but every password prompt (also setting a new one) closes itself after `wait`: no question stays on the screen
    /// for ever and none holds a thread for ever.
    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = Some(wait);
        self
    }
}

/// What one prompt is told before the password is asked.
struct Dialog<'a> {
    description: &'a str,
    prompt: &'a str,
    /// Whole seconds after which the program closes itself (`SETTIMEOUT`).
    timeout: Option<u16>,
    /// The repeat prompt and its mismatch text (setting a new password).
    repeat: Option<(&'a str, &'a str)>,
}

impl PinentryAsk {
    /// Runs one prompt in a program of our own; when `timeout` is set the program is ended `grace` after it, if it is still there.
    fn ask(&self, dialog: &Dialog<'_>) -> Option<Passphrase> {
        let deadline = dialog
            .timeout
            .map(|seconds| Duration::from_secs(u64::from(seconds)) + self.grace);
        let own = self.terminal.clone().or_else(OwnTerminal::of_this_process);
        let mut session = Session::open(
            self.program.as_path(),
            deadline,
            self.courtesy,
            own.is_none(),
        )
        .ok()?;
        let typed = Self::converse(&mut session, dialog, own.as_ref()).ok()??;
        Passphrase::new(typed.expose_secret().to_string())
    }

    fn converse(
        session: &mut Session,
        dialog: &Dialog<'_>,
        terminal: Option<&OwnTerminal>,
    ) -> Result<Option<secrecy::SecretString>, SessionError> {
        // A curses flavour needs the screen it draws on; a GUI flavour ignores these.
        if let Some(t) = terminal {
            for option in t.options() {
                session.request("OPTION", Some(&option))?;
            }
        }
        session.request("SETDESC", Some(dialog.description))?;
        session.request("SETPROMPT", Some(dialog.prompt))?;
        if let Some((repeat, mismatch)) = dialog.repeat {
            session.request("SETREPEAT", Some(repeat))?;
            session.request("SETREPEATERROR", Some(mismatch))?;
        }
        if let Some(seconds) = dialog.timeout {
            session.request("SETTIMEOUT", Some(&seconds.to_string()))?;
        }
        session.request("GETPIN", None)
    }
}

/// Whole seconds, at least one, as `SETTIMEOUT` takes them.
fn seconds(wait: Duration) -> u16 {
    u16::try_from(wait.as_secs().max(1)).unwrap_or(u16::MAX)
}

impl Ask for PinentryAsk {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        let t = &self.texts;
        let (prompt, description) = match purpose {
            Purpose::Seal => (&t.seal_prompt, &t.seal_description),
            Purpose::Unseal => (&t.unseal_prompt, &t.unseal_description),
        };
        self.ask(&Dialog {
            description: description.as_str(),
            prompt: prompt.as_str(),
            timeout: self.wait.map(seconds),
            repeat: (purpose == Purpose::Seal)
                .then_some((t.seal_repeat.as_str(), t.seal_mismatch.as_str())),
        })
    }

    fn confirm(&self, what: &ConfirmLine, within: Duration) -> Option<Passphrase> {
        // The prompt closes itself (SETTIMEOUT): a refused question is never left on the screen; if it does not, it is ended.
        self.ask(&Dialog {
            description: what.as_str(),
            prompt: self.texts.confirm_prompt.as_str(),
            timeout: Some(seconds(within)),
            repeat: None,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_is_no_passphrase_never_a_panic() {
        let ask = PinentryAsk::new(
            PinentryPath::new("/nonexistent/pinentry").unwrap(),
            crate::texts::test_texts(),
        );
        assert!(ask.passphrase(Purpose::Unseal).is_none());
    }

    #[test]
    fn a_big_courtesy_is_cut_to_the_ceiling() {
        let ask = PinentryAsk::new(
            PinentryPath::new("/nonexistent/pinentry").unwrap(),
            crate::texts::test_texts(),
        )
        .with_courtesy(Duration::from_secs(3600));
        assert_eq!(ask.courtesy, crate::ending::COURTESY_CEILING);
    }
}
