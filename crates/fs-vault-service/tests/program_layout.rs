//! `ProgramLayout`: the shape of a program file on every system, the Windows form (`service.exe`, `<stem>.exe`) included.
//!
//! Pattern: Specification test – the layout is data (places and ending), so the Windows form runs under Linux too; the rows
//! that depend on the system's rule for file names (case) are gated.
use std::path::{Path, PathBuf};

use fs_kernel_trusted_path::ImagePath;
use fs_vault_service::ProgramLayout;

fn layout(suffix: &str) -> ProgramLayout {
    ProgramLayout::with(Some(PathBuf::from("/m")), Some(PathBuf::from("/b")), suffix)
}

fn id(layout: &ProgramLayout, path: &str) -> Option<String> {
    let image = ImagePath::from_path(Path::new(path)).unwrap();
    layout.identify(&image).map(|i| i.as_str().to_owned())
}

#[test]
fn the_ending_is_part_of_the_shape() {
    let windows = layout(".exe");
    assert_eq!(
        id(&windows, "/m/echo/service.exe").as_deref(),
        Some("module:echo")
    );
    assert_eq!(
        id(&windows, "/b/fs-starter.exe").as_deref(),
        Some("program:fs-starter")
    );
    let unix = layout("");
    assert_eq!(id(&unix, "/m/echo/service").as_deref(), Some("module:echo"));
    assert_eq!(
        id(&unix, "/b/fs-starter").as_deref(),
        Some("program:fs-starter")
    );
}

#[test]
fn a_file_without_the_ending_is_a_stranger_where_programs_have_one() {
    let windows = layout(".exe");
    for p in [
        "/m/echo/service",
        "/b/fs-starter",
        "/m/echo/service.exe.exe",
        "/b/a.exe.exe",
        "/b/.exe",
        "/m/echo/other.exe",
    ] {
        assert_eq!(id(&windows, p), None, "{p}");
    }
    // The other way round: an ending is no part of a name where programs have none.
    assert_eq!(id(&layout(""), "/b/fs-starter.exe"), None);
    assert_eq!(id(&layout(""), "/m/echo/service.exe"), None);
}

#[test]
fn every_other_shape_has_none_in_both_forms() {
    for suffix in ["", ".exe"] {
        let l = layout(suffix);
        for p in [
            "/b",
            "/m",
            "/b/a/b",
            "/b/../x",
            "/bx/prog",
            "/x/b/prog",
            "b/prog",
            "/b/with space",
            "/m/echo",
            "/m/echo/service/extra",
            "/mx/echo/service",
            "/m/Ec_ho/service",
            "/other/echo/service",
        ] {
            assert_eq!(id(&l, p), None, "{suffix} {p}");
        }
    }
}

#[test]
fn a_place_the_system_does_not_name_holds_no_program() {
    let none = ProgramLayout::with(None, None, "");
    assert_eq!(id(&none, "/m/echo/service"), None);
    assert_eq!(id(&none, "/b/fs-starter"), None);
}

#[cfg(not(windows))]
#[test]
fn where_file_names_have_a_case_the_places_match_exactly() {
    assert_eq!(id(&layout(".exe"), "/M/echo/service.exe"), None);
    assert_eq!(id(&layout(".exe"), "/m/echo/SERVICE.exe"), None);
}

/// Windows file names do not tell upper from lower case: the places and the file name match without regard to it (the name of
/// the program itself must still be a `ProgramFile`: lower case).
#[cfg(windows)]
#[test]
fn on_windows_the_places_match_without_regard_to_case() {
    let l = ProgramLayout::with(
        Some(PathBuf::from(r"C:\Program Files\FreeSynergy\modules")),
        Some(PathBuf::from(r"C:\Program Files\FreeSynergy")),
        ".exe",
    );
    assert_eq!(
        id(&l, r"c:\PROGRAM FILES\freesynergy\MODULES\echo\SERVICE.EXE").as_deref(),
        Some("module:echo")
    );
    assert_eq!(
        id(&l, r"C:\PROGRAM FILES\FREESYNERGY\fs-starter.EXE").as_deref(),
        Some("program:fs-starter")
    );
    assert_eq!(
        id(&l, r"C:\Program Files\FreeSynergy\modules\echo\service"),
        None
    );
}
