//! M1/M2: the key source blocks (like the OS keyring) and two starts overlap.
mod common;
use common::*;
use fs_vault::testing::TestUnsealer;
use fs_vault_envelope::NoPerson;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use fs_vault::testing::MemoryKeySource;
use fs_vault::{KeyAccount, RootKey, RootKeySource, open_or_init, root_key::SourceError};

/// Blocks like zbus' `block_on`: refuses to run on a thread that belongs to a Tokio runtime.
struct Blocking {
    inner: MemoryKeySource,
    creates: AtomicUsize,
    pause: Duration,
}

impl Blocking {
    fn new(pause: Duration) -> Self {
        Self {
            inner: MemoryKeySource::new(),
            creates: AtomicUsize::new(0),
            pause,
        }
    }
    fn off_runtime(&self) {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "blocking source called on a runtime thread"
        );
        std::thread::sleep(self.pause);
    }
}

impl RootKeySource for Blocking {
    fn name(&self) -> &'static str {
        "blocking"
    }
    fn fetch(&self, a: &KeyAccount) -> Result<Option<RootKey>, SourceError> {
        self.off_runtime();
        self.inner.fetch(a)
    }
    fn create(&self, a: &KeyAccount) -> Result<RootKey, SourceError> {
        self.off_runtime();
        self.creates.fetch_add(1, Ordering::SeqCst);
        self.inner.create(a)
    }
}

#[tokio::test]
async fn a_blocking_source_is_never_called_on_the_runtime_thread() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = Blocking::new(Duration::from_millis(10));
    open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
        .await
        .unwrap();
    open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 2)
        .await
        .unwrap();
    assert_eq!(src.creates.load(Ordering::SeqCst), 1);
}

#[test]
fn two_overlapping_starts_make_exactly_one_key_and_one_file() {
    let d = tempfile::tempdir().unwrap();
    let p = Arc::new(d.path().join("vault.db"));
    let src = Arc::new(Blocking::new(Duration::from_millis(150)));
    let gate = Arc::new(Barrier::new(2));
    let starts: Vec<_> = (0..2)
        .map(|i| {
            let (p, src, gate) = (p.clone(), src.clone(), gate.clone());
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                gate.wait();
                rt.block_on(async {
                    // dropped at once, so the engine's own file lock never meets the other start
                    open_or_init(&p, &account(), &*src, &TestUnsealer, &NoPerson, i)
                        .await
                        .map(drop)
                })
            })
        })
        .collect();
    for s in starts {
        assert_eq!(s.join().unwrap().err(), None);
    }
    assert_eq!(src.creates.load(Ordering::SeqCst), 1, "one key only");
    assert!(p.exists());
}
