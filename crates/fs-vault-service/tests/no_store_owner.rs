//! H2 (card of Advisor 4 on 6b771b91): the service itself owns no old-store `Arc` that a locked-out core could not forget. The only owners are the three
//! parts of the core (repository, audit sink, changer); a grep of the service sources says no `Arc<Store>` and no `.store()` call lives there.

use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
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
fn the_service_sources_own_no_store() {
    let mut all = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    assert!(all.len() > 10, "the scan found the sources");
    for (name, text) in all {
        for needle in ["Arc<Store>", "fs_objects::v5::Store", ".store()"] {
            let code: String = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            // `.store(` on an atomic is fine; only the exact owners are named above.
            assert!(!code.contains(needle), "{name} mentions {needle}");
        }
    }
}
