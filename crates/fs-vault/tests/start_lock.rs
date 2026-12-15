//! The start lock lives as long as the core, and the wait for it is capped (`busy`), without a runtime timer.
//!
//! Pattern: Guard test – the lock is observed from outside: a second start on the same file.
mod common;
use common::*;
use fs_vault::testing::TestUnsealer;
use fs_vault_envelope::NoPerson;
use std::time::{Duration, Instant};

use fs_vault::testing::MemoryKeySource;
use fs_vault::{OpenError, RootKeySource as _, open_or_init, open_or_init_within};

const SHORT: Duration = Duration::from_millis(150);

/// A hang becomes a red test instead of a stuck suite (the runtime of `#[tokio::test]` has a timer).
async fn guarded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("the start hangs: no timeout")
}

/// `Duration::MAX` must not panic on the deadline sum; a free file is taken at once.
#[tokio::test]
async fn an_endless_wait_does_not_overflow() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let lock = guarded(fs_vault::StartLock::acquire(&p, Duration::MAX)).await;
    assert!(lock.is_ok(), "{lock:?}");
}

#[tokio::test]
async fn a_second_start_while_the_core_lives_is_busy_and_after_the_core_it_is_free() {
    let e = env().await;
    let (path, keys) = (e.path.clone(), MemoryKeySource::new());
    let r = guarded(open_or_init_within(
        &path,
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        2,
        SHORT,
    ))
    .await;
    assert_eq!(r.err(), Some(OpenError::Busy));
    assert_eq!(OpenError::Busy.code(), "busy");
    drop(e.core);
    let again = guarded(open_or_init_within(
        &path,
        &account(),
        &e.keys,
        &TestUnsealer,
        &NoPerson,
        3,
        SHORT,
    ))
    .await;
    assert!(again.is_ok(), "the lock goes with the core");
}

#[tokio::test]
async fn busy_never_makes_a_key_or_touches_the_file() {
    let e = env().await;
    let before = std::fs::read(&e.path).unwrap();
    let other = MemoryKeySource::new();
    let r = guarded(open_or_init_within(
        &e.path,
        &account(),
        &other,
        &TestUnsealer,
        &NoPerson,
        2,
        SHORT,
    ))
    .await;
    assert_eq!(r.err(), Some(OpenError::Busy));
    assert!(
        other.fetch(&account()).unwrap().is_none(),
        "no key was made while busy"
    );
    assert_eq!(std::fs::read(&e.path).unwrap(), before);
}

/// A runtime WITHOUT a time driver: a `tokio::time::sleep` in the wait would panic here.
#[test]
fn the_wait_is_capped_needs_no_timer_runtime_and_does_not_hang() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let out = rt.block_on(async {
            let e = env().await;
            let keys = MemoryKeySource::new();
            let t = Instant::now();
            let r = open_or_init_within(
                &e.path,
                &account(),
                &keys,
                &TestUnsealer,
                &NoPerson,
                2,
                SHORT,
            )
            .await;
            (r.err(), t.elapsed())
        });
        let _ = tx.send(out);
    });
    let (err, took) = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the second start hangs: no timeout");
    assert_eq!(err, Some(OpenError::Busy));
    assert!(took >= SHORT, "waited the cap, {took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
}

#[tokio::test]
async fn default_open_with_a_free_file_is_not_slowed_by_the_wait() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let t = Instant::now();
    let o = open_or_init(
        &p,
        &account(),
        &MemoryKeySource::new(),
        &TestUnsealer,
        &NoPerson,
        1,
    )
    .await
    .unwrap();
    assert!(t.elapsed() < Duration::from_secs(20));
    drop(o);
}

/// K1: the public way consumes `Opened`: the lock rides in the core, and with `Opened` consumed no store clone is left
/// outside the core (the fields are private, so a caller cannot keep one).
#[tokio::test]
async fn the_public_way_to_a_core_takes_the_lock_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let opened = guarded(open_or_init(
        &path,
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        1,
    ))
    .await
    .unwrap();
    let core = fs_vault::VaultCore::open(opened, me(), clock());
    let busy = guarded(open_or_init_within(
        &path,
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        2,
        SHORT,
    ))
    .await;
    assert_eq!(busy.err(), Some(OpenError::Busy), "the core holds the lock");
    drop(core);
    let again = guarded(open_or_init_within(
        &path,
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        3,
        SHORT,
    ))
    .await;
    assert!(again.is_ok(), "the lock and the store fell with the core");
}
