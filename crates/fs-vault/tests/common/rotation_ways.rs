//! Doubles for the rotation rows: a way whose password comes from the ask, and a person who types a fixed word.
#![allow(dead_code)]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fs_vault::open_record::open_record;
use fs_vault::{Create, Opened};
use fs_vault_envelope::{
    Ask, Keyed, Passphrase, Proof, Purpose, SealedIdentity, UnsealRefusal, Unsealer, VaultIdentity,
};

pub const WAIT: Duration = Duration::from_secs(5);

/// A way whose password comes from the ASK (like the real passphrase way), with a chosen strength.
pub struct Way(pub Proof);

impl Keyed for Way {
    fn key(&self) -> &'static str {
        "pw"
    }
}

impl Unsealer for Way {
    fn proves(&self) -> Proof {
        self.0
    }
    fn seal(&self, i: &VaultIdentity, a: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        let word = a.passphrase(Purpose::Seal).ok_or(UnsealRefusal::NoPerson)?;
        let text = i.to_secret_text();
        Ok(SealedIdentity::from_bytes(
            format!("{}\n{}", word.expose(), text.expose_secret()).into_bytes(),
        ))
    }
    fn unseal(&self, s: &SealedIdentity, a: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        let word = a
            .passphrase(Purpose::Unseal)
            .ok_or(UnsealRefusal::NoPerson)?;
        let all = String::from_utf8(s.as_bytes().to_vec()).map_err(|_| UnsealRefusal::Refused)?;
        let (w, text) = all.split_once('\n').ok_or(UnsealRefusal::Refused)?;
        if w != word.expose() {
            return Err(UnsealRefusal::Refused);
        }
        VaultIdentity::parse(&fs_kernel_types::Secret::new(text.to_owned()))
            .ok_or(UnsealRefusal::Refused)
    }
}

/// The person types `word` (counted), after `delay`.
pub struct Types(pub &'static str, pub Duration, pub AtomicUsize);

impl Types {
    pub fn new(word: &'static str) -> Self {
        Self(word, Duration::ZERO, AtomicUsize::new(0))
    }
}

impl Ask for Types {
    fn passphrase(&self, _: Purpose) -> Option<Passphrase> {
        self.2.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.1);
        Passphrase::new(self.0.to_owned())
    }
}

pub async fn vault(dir: &Path) -> Opened {
    open_record(
        &dir.join("vault.db"),
        &Way(Proof::Knowledge),
        &Types::new("old-password"),
        1,
        Create::May,
        WAIT,
    )
    .await
    .unwrap()
}

pub fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap_or_default(),
            )
        })
        .filter(|(n, _)| !n.ends_with("lock"))
        .collect();
    all.sort();
    all
}

/// A way with another word than the record's (K5).
pub struct OtherWay;

impl Keyed for OtherWay {
    fn key(&self) -> &'static str {
        "other"
    }
}

impl Unsealer for OtherWay {
    fn proves(&self) -> Proof {
        Proof::Knowledge
    }
    fn seal(&self, _: &VaultIdentity, _: &dyn Ask) -> Result<SealedIdentity, UnsealRefusal> {
        Err(UnsealRefusal::Refused)
    }
    fn unseal(&self, _: &SealedIdentity, _: &dyn Ask) -> Result<VaultIdentity, UnsealRefusal> {
        Err(UnsealRefusal::Refused)
    }
}
