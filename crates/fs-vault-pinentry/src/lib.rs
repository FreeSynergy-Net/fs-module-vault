//! `PinentryAsk`: the passphrase is asked by the SERVICE, through the pinentry program, never relayed by a caller.
//!
//! Pattern: Adapter – the `Ask` capability of the envelope crate over the `pinentry` crate (the Assuan protocol of the `GnuPG` standard
//! passphrase prompt). The program is a fixed path given as DATA ([`PinentryPath`]), started by the service itself over its own
//! pipe, so the service draws no screen and a passphrase typed anywhere else is never accepted (B1, user yes 21.12.2026).
//!
//! The program is started and ended by this crate (`session.rs`): a prompt that outlives its timeout is killed.
//!
//! A curses flavour draws on the terminal of the SERVICE itself (`tty.rs`: only when no window system is in the environment, the terminal is
//! the service's own user's and its name is of a plain shape). The program then shares the foreground group of that terminal: a Ctrl-C there
//! also reaches the service; a curses prompt starts no helper (without its own group a helper would not be ended); the program opens the
//! terminal again by its name, so the name is re-resolved (same user only).
//!
//! Honest limit: the prompt is as trustworthy as the pinentry binary at that path and the display it opens on; a program of the
//! same OS user could still read the typed text from a compromised display server. This is the proof kind that exists on
//! Linux and macOS today; the OS presence check follows before V1.

mod ask;
mod clean_env;
mod ending;
mod path;
mod session;
mod texts;
mod tty;

pub use ask::{DEFAULT_COURTESY, DEFAULT_GRACE, PinentryAsk};
pub use path::{DEFAULT_PINENTRY, PinentryPath};
#[cfg(any(test, feature = "testing"))]
pub use texts::test_texts;
pub use texts::{PromptLine, PromptTexts};
