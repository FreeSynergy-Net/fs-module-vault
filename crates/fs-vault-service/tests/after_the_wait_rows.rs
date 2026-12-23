//! Card N1 (advisor 3): every implementation of `LeaseSource`, `FieldSink` and `PendingSink` in `src` belongs to a file that
//! looks at the peer again after the last wait (`after_the_wait`). A new implementation in a file without that call turns the row
//! red, and the count below makes a new implementation visible at all.

use std::fs;
use std::path::Path;

const TRAITS: [&str; 3] = ["LeaseSource", "FieldSink", "PendingSink"];

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            out.push((path.display().to_string(), text));
        }
    }
}

#[test]
fn every_source_of_a_released_value_looks_again_after_the_wait() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut seen = 0;
    for (name, text) in &files {
        for line in text.lines() {
            let implements = TRAITS
                .iter()
                .any(|t| line.starts_with(&format!("impl {t} for ")));
            if implements {
                seen += 1;
                assert!(
                    text.contains("after_the_wait("),
                    "{name}: `{line}` is in a file that never calls after_the_wait"
                );
            }
        }
    }
    assert_eq!(
        seen, 4,
        "OneUse, InputSink, CancelInput and RotateSink: a new implementation needs this row looked at"
    );
}
