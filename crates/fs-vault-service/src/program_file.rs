//! From the program file of a process to its shape in the trusted path: `module:<name>` or `program:<stem>`.
//!
//! Pattern: Specification (a pure test over a path; no file is read here) – the shape of the path only. It is HYGIENE, not a door:
//! it can say "this is a stranger" (refuse early), never "this may use a secret". Whether the file is the system's (owner, rights,
//! no link) is the second test, [`crate::SystemHygiene`] asks it of `fs-trusted-path`.

use std::path::{Component, Path};

/// Pattern: Value object – the shape of a program file of the trusted path: `module:<name>` or `program:<stem>` with `[a-z0-9-]`
/// names of at most 64 chars. A fact about a file for hygiene; it is no door name and the vault never stores it as consent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProgramFile(String);

impl ProgramFile {
    /// The shape of `text`, or `None` when it is neither `module:<name>` nor `program:<stem>`.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let name = text
            .strip_prefix("module:")
            .or_else(|| text.strip_prefix("program:"))?;
        let ok = !name.is_empty()
            && name.chars().count() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        ok.then(|| Self(text.to_owned()))
    }
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The text of one normal part of a path (`/`, `.` and `..` are no name).
#[cfg(unix)]
fn name(c: Component<'_>) -> Option<&str> {
    match c {
        Component::Normal(n) => n.to_str(),
        _ => None,
    }
}

/// The identity a program file would have, by the shape of its path alone:
/// `<modules dir>/<name>/service` is `module:<name>`, `<bin dir>/<stem>` is `program:<stem>`; every other path, a path with a
/// deeper or shorter rest, a name that is no `ProgramFile` and a file that was deleted after the start is `None`. The last one needs no own check: the
/// system writes `<path> (deleted)` into `/proc/<pid>/exe`, and a name with a space is no `ProgramFile`; the test `a_deleted_file_has_none` pins it.
#[cfg(unix)]
#[must_use]
pub fn program_of_exe(exe: &Path) -> Option<ProgramFile> {
    use fs_trusted_path::{EXE_SUFFIX, MODULES_DIR, SERVICE_STEM, STARTER_DIR};
    if let Ok(rest) = exe.strip_prefix(MODULES_DIR) {
        let mut parts = rest.components();
        let module = name(parts.next()?)?;
        let file = name(parts.next()?)?;
        let service = format!("{SERVICE_STEM}{EXE_SUFFIX}");
        return (parts.next().is_none() && file == service)
            .then(|| ProgramFile::new(&format!("module:{module}")))
            .flatten();
    }
    let rest = exe.strip_prefix(STARTER_DIR).ok()?;
    let mut parts = rest.components();
    let stem = name(parts.next()?)?;
    parts
        .next()
        .is_none()
        .then(|| ProgramFile::new(&format!("program:{stem}")))
        .flatten()
}

/// Windows has no `/usr` places here and no pid yet (WIN-HOST): no path is an identity (fail closed).
#[cfg(not(unix))]
#[must_use]
pub fn program_of_exe(exe: &Path) -> Option<ProgramFile> {
    let _ = (exe, Component::CurDir);
    None
}

/// The program file of process `pid`, as the system says it now (`readlink /proc/<pid>/exe`); `None` when it cannot be read
/// (the process is gone, or not dumpable for us, or no `/proc`): fail closed.
#[cfg(target_os = "linux")]
#[must_use]
pub fn exe_of_pid(pid: u32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// No `/proc` here: the program of a pid is unknown.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn exe_of_pid(_pid: u32) -> Option<std::path::PathBuf> {
    None
}

/// Whether two files are the same file on disk (same device and inode).
///
/// Pattern: Specification (a pure test over two `Metadata`; nothing is read here) – the file a process really runs against the
/// file the path names on this host.
#[cfg(unix)]
#[must_use]
pub fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Whether process `pid` really runs the file `exe` names on this host: `stat` of `/proc/<pid>/exe` follows the magic link to the
/// running file itself, `lstat` of `exe` is the host's file under that path; the two must be [`same_file`]. A process in
/// another mount namespace (`unshare -Urm`, a bind mount over `/usr/bin/true`) shows the path of its own view but runs another
/// file: that differs here. Any error is `false` (fail closed).
#[cfg(target_os = "linux")]
#[must_use]
pub fn runs_from(pid: u32, exe: &Path) -> bool {
    let (Ok(running), Ok(named)) = (
        std::fs::metadata(format!("/proc/{pid}/exe")),
        std::fs::symlink_metadata(exe),
    ) else {
        return false;
    };
    same_file(&running, &named)
}

/// No `/proc` here: nothing is confirmed.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn runs_from(_pid: u32, _exe: &Path) -> bool {
    false
}
