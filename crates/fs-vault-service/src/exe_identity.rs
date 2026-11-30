//! From the program file of a process to its identity in the trusted path: `module:<name>` or `program:<stem>`.
//!
//! Pattern: Specification (a pure test over a path; no file is read here) – the shape of the path only. Whether the file is the
//! system's (owner, rights, no link) is the second test, [`crate::SystemPeers`] asks it of `fs-trusted-path`.

use std::path::{Component, Path};

use fs_vault::ProgramId;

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
/// deeper or shorter rest, a name that is no `ProgramId` and a file that was deleted after the start is `None`. The last one needs no own check: the
/// system writes `<path> (deleted)` into `/proc/<pid>/exe`, and a name with a space is no `ProgramId`; the test `a_deleted_file_has_none` pins it.
#[cfg(unix)]
#[must_use]
pub fn program_of_exe(exe: &Path) -> Option<ProgramId> {
    use fs_trusted_path::{EXE_SUFFIX, MODULES_DIR, SERVICE_STEM, STARTER_DIR};
    if let Ok(rest) = exe.strip_prefix(MODULES_DIR) {
        let mut parts = rest.components();
        let module = name(parts.next()?)?;
        let file = name(parts.next()?)?;
        let service = format!("{SERVICE_STEM}{EXE_SUFFIX}");
        return (parts.next().is_none() && file == service)
            .then(|| ProgramId::new(&format!("module:{module}")).ok())
            .flatten();
    }
    let rest = exe.strip_prefix(STARTER_DIR).ok()?;
    let mut parts = rest.components();
    let stem = name(parts.next()?)?;
    parts
        .next()
        .is_none()
        .then(|| ProgramId::new(&format!("program:{stem}")).ok())
        .flatten()
}

/// Windows has no `/usr` places here and no pid yet (WIN-HOST): no path is an identity (fail closed).
#[cfg(not(unix))]
#[must_use]
pub fn program_of_exe(exe: &Path) -> Option<ProgramId> {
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
