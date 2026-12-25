//! From the program file of a process to its shape in the trusted path: `module:<name>` or `program:<stem>`.
//!
//! Pattern: Specification (a pure test over a path; no file is read here) – the shape of the path only. It is HYGIENE, not a door:
//! it can say "this is a stranger" (refuse early), never "this may use a secret". Whether the file is the system's (owner, rights,
//! no link) is the second test, [`crate::SystemHygiene`] asks it of `fs-kernel-trusted-path`.
//!
//! The shape is ONE object, [`ProgramLayout`], for every system: where the module folder and the program folder are, and how a
//! program file is called there (`service` / `<stem>` on Unix, `service.exe` / `<stem>.exe` on Windows). How the program file of
//! a peer is FOUND is the transport's part (Linux: the pid, `/proc`; Windows: the process behind the pipe, see `peer_pipe`);
//! both end in [`ProgramLayout::identify`].

use std::path::{Path, PathBuf};

use fs_kernel_trusted_path::{EXE_SUFFIX, ImagePath, SERVICE_STEM, has_suffix, system_modules_dir};

/// Pattern: Value object – the shape of a program file of the trusted path: `module:<name>` or `program:<stem>` with `[a-z0-9-]`
/// names of at most 64 chars. A fact about a file for hygiene; it is no door name and the vault never stores it as consent.
///
/// It NEVER grants (V5/D8): an identified program is only "not a stranger"; what it may do is the door's decision, and
/// [`crate::screen`] can only narrow that decision. Having no identity is never more permissive than having one.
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

/// Where the program files of the trusted path are, and what they are called: `<modules>/<name>/service[.exe]` is
/// `module:<name>`, `<bin>/<stem>[.exe]` is `program:<stem>`.
///
/// Pattern: Specification (the shape of a path alone; nothing is read) + Parameter Object (the places and the ending are data of
/// the object, so the Windows form is tested on every system). Compared with the system's own rule for file names
/// ([`ImagePath::is_same_file_as`]: case-blind on Windows, exact elsewhere). A place the system does not name (`None`) holds no
/// program: every path is then a stranger (fail closed).
#[derive(Clone, Debug)]
pub struct ProgramLayout {
    modules: Option<PathBuf>,
    bin: Option<PathBuf>,
    suffix: String,
}

impl ProgramLayout {
    /// The places of this system: Unix `/usr/libexec/freesynergy/modules` and `/usr/bin`, Windows `<anchor>\modules` and
    /// `<anchor>` (the anchor is the known folder `<ProgramFiles>\FreeSynergy`, asked of the shell); the ending of this system.
    #[must_use]
    pub fn standard() -> Self {
        Self::with(system_modules_dir(), standard_bin_dir(), EXE_SUFFIX)
    }

    /// Other places and another ending (the tests make their own, also the Windows form under Linux).
    #[must_use]
    pub fn with(modules: Option<PathBuf>, bin: Option<PathBuf>, suffix: &str) -> Self {
        // The same form as the path of an image (parts joined by the separator of this system, `.` gone), so a place named with
        // `/` or a closing separator still matches.
        let parts = |p: PathBuf| p.components().collect::<PathBuf>();
        Self {
            modules: modules.map(parts),
            bin: bin.map(parts),
            suffix: suffix.to_owned(),
        }
    }

    /// The identity a program file has by the shape of its path alone; every other path, a deeper or shorter rest, a name that is
    /// no [`ProgramFile`] and a file that was deleted after the start is `None`. The last one needs no own check: the system
    /// writes `<path> (deleted)` into `/proc/<pid>/exe`, and a name with a space is no `ProgramFile`.
    #[must_use]
    pub fn identify(&self, image: &ImagePath) -> Option<ProgramFile> {
        // The parts of the path alone: `.` in the middle goes, `..` stays (and is no name).
        let file: PathBuf = image.as_path().components().collect();
        self.module_of(&file).or_else(|| self.program_of(&file))
    }

    fn module_of(&self, file: &Path) -> Option<ProgramFile> {
        let folder = file.parent()?;
        let service = format!("{SERVICE_STEM}{}", self.suffix);
        let ok = same_path(folder.parent()?, self.modules.as_deref()?)
            && same_path(Path::new(file.file_name()?), Path::new(&service));
        let name = folder.file_name()?.to_str()?;
        ok.then(|| ProgramFile::new(&format!("module:{name}")))
            .flatten()
    }

    fn program_of(&self, file: &Path) -> Option<ProgramFile> {
        same_path(file.parent()?, self.bin.as_deref()?).then_some(())?;
        let name = file.file_name()?.to_str()?;
        let stem = if self.suffix.is_empty() {
            name
        } else if has_suffix(name, &self.suffix) {
            &name[..name.len() - self.suffix.len()]
        } else {
            return None;
        };
        ProgramFile::new(&format!("program:{stem}"))
    }
}

/// The folder of the program files of the starter (`/usr/bin`; Windows: the anchor itself).
#[allow(clippy::unnecessary_wraps)] // one signature on every system: Unix always has the folder, Windows only if the shell tells
fn standard_bin_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        Some(PathBuf::from(fs_kernel_trusted_path::STARTER_DIR))
    }
    #[cfg(not(unix))]
    {
        fs_kernel_trusted_path::system_share_dir()
    }
}

/// Are the two paths the same place by the rule of this system's file names?
fn same_path(a: &Path, b: &Path) -> bool {
    match (ImagePath::from_path(a), ImagePath::from_path(b)) {
        (Ok(a), Ok(b)) => a.is_same_file_as(&b),
        _ => false,
    }
}

/// The identity a program file would have on this system, by the shape of its path alone (see [`ProgramLayout::identify`]).
#[must_use]
pub fn program_of_exe(exe: &Path) -> Option<ProgramFile> {
    ProgramLayout::standard().identify(&ImagePath::from_path(exe).ok()?)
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
