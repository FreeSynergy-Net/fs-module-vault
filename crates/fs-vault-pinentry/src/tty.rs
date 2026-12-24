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
        if !std::io::stdin().is_terminal() {
            return None;
        }
        // `/proc/self/fd/0` names the terminal on Linux; where it does not exist nothing is passed (the curses flavour then fails closed).
        let name = std::fs::read_link("/proc/self/fd/0").ok()?;
        Self::checked(name.to_str()?, &std::env::var("TERM").ok()?)
    }

    /// The two `OPTION` parameters, in the order they are sent.
    pub(crate) fn options(&self) -> [String; 2] {
        [
            format!("ttyname={}", self.name),
            format!("ttytype={}", self.kind),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
