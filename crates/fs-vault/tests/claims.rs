//! The wording gate of the first tag: what the public files say about protection stays true. No file a person or another program reads says that the
//! vault hides a secret from a program or an AI helper of the same OS user, and every public summary carries the limit.
//!
//! Pattern: Specification test over the text of the repository (README, DESIGN, the package description, the texts, the catalog data and the doc comments of the
//! sources). The records that QUOTE a false claim in order to name it (THREATS, CHECKLIST, CHANGELOG) are not scanned.

use std::path::{Path, PathBuf};

/// Claims that are not true against a program of the same OS user (lower case; each was found in an earlier text).
const FALSE_CLAIMS: [&str; 10] = [
    "no agent may reach",
    "kept safe",
    "only allowed programs",
    "only a person writes",
    "hides secrets from",
    "hides your secrets from",
    "rollback-proof",
    "tamper-proof",
    "unbreakable",
    "cannot be read by any program",
];

/// The sentence every public summary keeps.
const LIMIT: &str = "no border between programs of one os user";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn files(dir: &Path, ext: &[&str], out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name != "target" && name != ".git" {
                files(&path, ext, out);
            }
        } else if path
            .extension()
            .is_some_and(|e| ext.iter().any(|x| e == *x))
        {
            out.push(path);
        }
    }
}

fn public_files() -> Vec<PathBuf> {
    let r = root();
    let mut all: Vec<PathBuf> = ["README.md", "DESIGN.md", "metainfo.xml"]
        .iter()
        .map(|f| r.join(f))
        .collect();
    for dir in ["texts", "catalog", "crates"] {
        files(&r.join(dir), &["mf2", "json", "toml", "rs"], &mut all);
    }
    all
}

#[test]
fn no_public_file_makes_a_claim_that_a_program_of_the_same_user_defeats() {
    for path in public_files() {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .to_lowercase();
        for claim in FALSE_CLAIMS {
            // The test files name the claims they forbid; they are not public text.
            if path.ends_with("tests/claims.rs") {
                continue;
            }
            assert!(!text.contains(claim), "{} says `{claim}`", path.display());
        }
    }
}

#[test]
fn the_readme_the_design_and_the_package_summary_carry_the_limit() {
    for name in ["README.md", "DESIGN.md", "metainfo.xml"] {
        let text = std::fs::read_to_string(root().join(name))
            .unwrap()
            .to_lowercase();
        assert!(text.contains(LIMIT), "{name} lacks the limit sentence");
    }
}

#[test]
fn the_readme_says_that_forget_is_not_a_wipe_of_the_file() {
    let text = std::fs::read_to_string(root().join("README.md"))
        .unwrap()
        .to_lowercase();
    assert!(text.contains("a deleted value can stay in the file"));
}
