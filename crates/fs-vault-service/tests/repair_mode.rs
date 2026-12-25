//! The person's repair mode of the service program: the one argument it takes, and that no wire code reaches it.
//!
//! Pattern: Specification test over the argument rule and over the sources of the wire (a structural row: the words of the repair never appear there).

use fs_vault_service::program::run_with;

#[test]
fn an_unknown_argument_or_an_extra_one_is_refused_before_anything_starts() {
    assert_eq!(run_with(["nonsense".to_owned()].into_iter()), 2);
    assert_eq!(
        run_with(["repair-audit".to_owned(), "extra".to_owned()].into_iter()),
        2
    );
}

fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((
                path.display().to_string(),
                std::fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

#[test]
fn nothing_the_socket_serves_names_the_repair() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src.join("wire"), &mut files);
    for name in std::fs::read_dir(&src).unwrap() {
        let path = name.unwrap().path();
        let stem = path.file_name().unwrap().to_string_lossy().to_string();
        if stem.starts_with("served") && path.extension().is_some_and(|e| e == "rs") {
            files.push((stem, std::fs::read_to_string(&path).unwrap()));
        }
    }
    assert_ne!(files.len(), 0);
    for (name, text) in files {
        for word in ["repair_audit", "repair_mode", "repair-audit", "mend_log"] {
            assert!(!text.contains(word), "{name} names `{word}`");
        }
    }
}
