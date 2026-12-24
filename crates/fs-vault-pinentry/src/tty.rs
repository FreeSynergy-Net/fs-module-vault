//! The terminal of the service itself, for a pinentry of the tty flavour (curses).
//!
//! Pattern: Value object with a checked constructor (parse, don't validate) – a curses pinentry started over pipes has no screen of its own and says
//! "isatty" until it is told one (`OPTION ttyname`, `OPTION ttytype`). The terminal is the one the SERVICE is attached to (its own standard input,
//! never anything a caller names), and the name and the type are checked before they go into the protocol: a name under `/dev` of a plain
//! terminal shape, a type of plain characters. A service with no terminal (the normal case of a desktop session) tells the pinentry nothing, and
//! a GUI flavour ignores the options anyway.

use std::io::IsTerminal;

const MAX_NAME: usize = 32;
const MAX_KIND: usize = 32;

/// The terminal the prompt may draw on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnTerminal {
    name: String,
    kind: String,
}

impl OwnTerminal {
    /// `name` and `kind` when they are of the plain shape, else `None`.
    pub(crate) fn checked(name: &str, kind: &str) -> Option<Self> {
        let rest = name
            .strip_prefix("/dev/pts/")
            .or_else(|| name.strip_prefix("/dev/tty"))?;
        let plain_name = !rest.is_empty()
            && name.len() <= MAX_NAME
            && rest.chars().all(|c| c.is_ascii_alphanumeric());
        let plain_kind = !kind.is_empty()
            && kind.len() <= MAX_KIND
            && kind
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        (plain_name && plain_kind).then(|| Self {
            name: name.to_owned(),
            kind: kind.to_owned(),
        })
    }

    /// The terminal this process is attached to through its standard input, with the terminal type of its environment; `None` without one.
    pub(crate) fn of_this_process() -> Option<Self> {
        Self::of_this_process_in(std::env::vars_os())
    }

    /// The same for the environment `env` (what the prompt would inherit): a graphical session wins, the prompt is then a window and keeps its own
    /// process group and the group kill (Advisor 1, M1).
    pub(crate) fn of_this_process_in(
        env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Option<Self> {
        if graphical(env) || !std::io::stdin().is_terminal() {
            return None;
        }
        Self::of_stdin()
    }

    /// The terminal of standard input, when it is the service user's own (unix only; elsewhere there is none and the prompt is a window).
    #[cfg(unix)]
    fn of_stdin() -> Option<Self> {
        let stdin = rustix::stdio::stdin();
        // The terminal must be OURS: a service that was given someone else's terminal (sudo, su, a shared console) would draw the passphrase prompt
        // on their screen and take their keys (Advisor 2). Nothing is passed then, and the curses flavour fails closed.
        let owner = rustix::fs::fstat(stdin).ok()?.st_uid;
        if !ours(owner, rustix::process::geteuid().as_raw()) {
            return None;
        }
        // The name of the terminal of this process, as the system gives it (Linux, macOS, BSD).
        let name = rustix::termios::ttyname(stdin, Vec::new()).ok()?;
        Self::checked(name.to_str().ok()?, &std::env::var("TERM").ok()?)
    }

    #[cfg(not(unix))]
    fn of_stdin() -> Option<Self> {
        None
    }

    /// The terminal type, already checked: the only `TERM` the prompt gets.
    pub(crate) fn kind(&self) -> &str {
        &self.kind
    }

    /// The two `OPTION` parameters, in the order they are sent.
    pub(crate) fn options(&self) -> [String; 2] {
        [
            format!("ttyname={}", self.name),
            format!("ttytype={}", self.kind),
        ]
    }
}

/// Whether the terminal's owner is the user the service runs as.
#[cfg(unix)]
const fn ours(owner: u32, effective: u32) -> bool {
    owner == effective
}

/// Whether the environment names a window system.
fn graphical(env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> bool {
    env.into_iter()
        .any(|(name, value)| (name == "DISPLAY" || name == "WAYLAND_DISPLAY") && !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(a: &str, b: &str) -> (std::ffi::OsString, std::ffi::OsString) {
        (a.into(), b.into())
    }

    #[cfg(unix)]
    #[test]
    fn only_a_terminal_of_the_user_the_service_runs_as_is_used() {
        assert!(ours(1002, 1002));
        assert!(!ours(0, 1002), "root's console is not ours");
        assert!(!ours(1001, 1002), "another user's terminal is not ours");
    }

    #[test]
    fn a_window_system_in_the_environment_wins_over_the_terminal() {
        assert!(graphical([pair("DISPLAY", ":0")]));
        assert!(graphical([pair("WAYLAND_DISPLAY", "wayland-1")]));
        assert!(!graphical([pair("DISPLAY", ""), pair("TERM", "xterm")]));
        assert!(!graphical([pair("TERM", "xterm")]));
        assert!(OwnTerminal::of_this_process_in([pair("DISPLAY", ":0")]).is_none());
    }

    #[test]
    fn a_plain_terminal_is_accepted() {
        let t = OwnTerminal::checked("/dev/pts/22", "xterm-256color").expect("plain");
        assert_eq!(
            t.options(),
            ["ttyname=/dev/pts/22", "ttytype=xterm-256color"]
        );
        assert!(OwnTerminal::checked("/dev/tty1", "linux").is_some());
    }

    #[test]
    fn a_name_that_is_no_terminal_or_that_smuggles_a_line_is_refused() {
        for bad in [
            "",
            "/tmp/evil",
            "/dev/null",
            "/dev/pts/",
            "/dev/pts/1\nGETPIN",
            "/dev/pts/1 extra",
            "/dev/pts/../../etc/passwd",
            "/dev/tty%0AGETPIN",
            "../dev/pts/1",
            "/dev/pts/1234567890123456789012345678901234567890",
        ] {
            assert!(OwnTerminal::checked(bad, "xterm").is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_type_with_odd_characters_or_no_length_is_refused() {
        for bad in ["", "xterm\nBYE", "x term", "xterm;rm", &"x".repeat(40)] {
            assert!(OwnTerminal::checked("/dev/pts/1", bad).is_none(), "{bad:?}");
        }
    }
}
