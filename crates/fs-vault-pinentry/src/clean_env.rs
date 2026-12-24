//! The environment a pinentry is started with: a small allow list, never what the service inherited (review M4.1).
//!
//! Pattern: Allow list – a program of the same user can set `PINENTRY_BINARY`, `PATH`, `LD_PRELOAD`, `GTK_MODULES` and
//! more in the session environment; Fedora's `/usr/bin/pinentry` is a root-owned script that obeys them. So the prompt
//! gets only what it needs to show a window, and a fixed `PATH`.

use std::ffi::OsString;
use std::process::Command;

/// The only variables handed on (besides every `LC_*`): where the window goes, the session bus, the language.
const KEPT: &[&str] = &[
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "LANG",
    // The type of the terminal a curses flavour draws on (the service's own terminal, see `tty.rs`).
    "TERM",
    // X11 is already named as an open limit (README); without it a pinentry has no window there.
    "DISPLAY",
];

/// The fixed search path: system places only, never the user's.
const FIXED_PATH: &str = "/usr/bin:/bin";

fn kept(name: &str) -> bool {
    KEPT.contains(&name) || name.starts_with("LC_")
}

/// What the prompt gets from `source` (normally the process environment): the allowed names, then the fixed `PATH`.
pub(crate) fn allowed(
    source: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let mut out: Vec<(OsString, OsString)> = source
        .into_iter()
        .filter(|(name, _)| name.to_str().is_some_and(kept))
        .collect();
    out.push((OsString::from("PATH"), OsString::from(FIXED_PATH)));
    out
}

/// Replace the whole environment of `command` by [`allowed`] of `source`.
pub(crate) fn apply(command: &mut Command, source: impl IntoIterator<Item = (OsString, OsString)>) {
    command.env_clear().envs(allowed(source));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(a: &str, b: &str) -> (OsString, OsString) {
        (OsString::from(a), OsString::from(b))
    }

    #[test]
    fn only_the_allowed_names_pass_and_path_is_fixed() {
        let got = allowed([
            pair("PINENTRY_BINARY", "/home/u/x"),
            pair("PATH", "/home/u/.local/bin"),
            pair("LD_PRELOAD", "/home/u/evil.so"),
            pair("LD_AUDIT", "/home/u/evil.so"),
            pair("GTK_MODULES", "evil"),
            pair("QT_PLUGIN_PATH", "/home/u/q"),
            pair("WAYLAND_DISPLAY", "wayland-0"),
            pair("LC_ALL", "de_DE.UTF-8"),
            pair("LANG", "en_US.UTF-8"),
        ]);
        let names: Vec<&str> = got.iter().filter_map(|(n, _)| n.to_str()).collect();
        assert_eq!(names, ["WAYLAND_DISPLAY", "LC_ALL", "LANG", "PATH"]);
        assert_eq!(got.last().expect("path").1, "/usr/bin:/bin");
    }

    // `/usr/bin/env` exists on Unix only; the allow-list row above runs everywhere.
    #[cfg(unix)]
    #[test]
    fn a_started_program_sees_nothing_else() {
        let mut command = Command::new("/usr/bin/env");
        apply(
            &mut command,
            [
                pair("PINENTRY_BINARY", "x"),
                pair("LD_PRELOAD", "y"),
                pair("LANG", "C"),
            ],
        );
        let out = command.output().expect("env runs");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("LANG=C") && text.contains("PATH=/usr/bin:/bin"));
        assert!(!text.contains("PINENTRY_BINARY") && !text.contains("LD_PRELOAD"));
    }
}
