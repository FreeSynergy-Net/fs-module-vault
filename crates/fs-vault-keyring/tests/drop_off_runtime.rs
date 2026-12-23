//! Dropping `OsKeyring` on an async runtime thread must neither panic nor abort (the zbus store blocks on drop).
//!
//! Pattern: RAII guard test – the store behind `OsKeyring` must be released on a thread with no runtime. A probe
//! store (a Proxy around the mock store) records where it is dropped; with the real zbus store the same drop panics.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fs_kernel_types::Secret;
use fs_vault::KeyAccount;
use fs_vault_keyring::OsKeyring;
use keyring_core::api::CredentialStoreApi;
use keyring_core::mock::Store;
use keyring_core::{CredentialStore, Entry, Result};

/// Pattern: Proxy – hands every call to the mock store and notes where it was dropped.
struct Probe {
    inner: Arc<CredentialStore>,
    dropped: Arc<AtomicBool>,
    on_runtime: Arc<AtomicBool>,
    panic_on_drop: bool,
}

impl CredentialStoreApi for Probe {
    fn vendor(&self) -> String {
        "probe".into()
    }
    fn id(&self) -> String {
        "probe-1".into()
    }
    fn build(&self, s: &str, u: &str, m: Option<&HashMap<&str, &str>>) -> Result<Entry> {
        self.inner.build(s, u, m)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.on_runtime.store(
            tokio::runtime::Handle::try_current().is_ok(),
            Ordering::SeqCst,
        );
        self.dropped.store(true, Ordering::SeqCst);
        assert!(
            !self.panic_on_drop,
            "probe: the store panics while dropping"
        );
    }
}

fn ring(panic_on_drop: bool) -> (OsKeyring, Arc<AtomicBool>, Arc<AtomicBool>) {
    let dropped = Arc::new(AtomicBool::new(false));
    let on_runtime = Arc::new(AtomicBool::new(true));
    let store: Arc<CredentialStore> = Arc::new(Probe {
        inner: Store::new().unwrap(),
        dropped: dropped.clone(),
        on_runtime: on_runtime.clone(),
        panic_on_drop,
    });
    (OsKeyring::with_store(store).unwrap(), dropped, on_runtime)
}

fn key() -> Secret<Vec<u8>> {
    Secret::new(vec![7; 32])
}

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

fn check_drop_in_runtime() {
    let (r, dropped, on_runtime) = ring(false);
    r.put_bytes(&account(), &key()).unwrap();
    assert!(
        tokio::runtime::Handle::try_current().is_ok(),
        "this test runs on a runtime"
    );
    drop(r);
    assert!(
        dropped.load(Ordering::SeqCst),
        "store released before drop returns"
    );
    assert!(
        !on_runtime.load(Ordering::SeqCst),
        "store dropped on a thread without a runtime"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn drop_on_a_current_thread_runtime_releases_the_store_off_the_runtime() {
    check_drop_in_runtime();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_on_a_multi_thread_runtime_releases_the_store_off_the_runtime() {
    check_drop_in_runtime();
}

#[test]
fn drop_on_a_plain_thread_still_releases_the_store() {
    let (r, dropped, on_runtime) = ring(false);
    drop(r);
    assert!(dropped.load(Ordering::SeqCst));
    assert!(!on_runtime.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_panics_while_dropping_never_reaches_the_caller() {
    let (r, dropped, _) = ring(true);
    drop(r); // the panic stays in the drop thread; the process lives and the test goes on
    assert!(dropped.load(Ordering::SeqCst));
}

#[test]
fn a_ring_still_works_after_use_and_a_second_ring_is_independent() {
    let (a, ..) = ring(false);
    let (b, ..) = ring(false);
    assert!(a.get_bytes(&account()).unwrap().is_none());
    a.put_bytes(&account(), &key()).unwrap();
    assert_eq!(
        a.get_bytes(&account()).unwrap().unwrap().expose_secret(),
        key().expose_secret()
    );
    assert!(
        b.put_bytes(&account(), &key()).is_ok(),
        "own store, own entry"
    );
}
