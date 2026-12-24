//! K13: the facts are read again, so a removed package stops being declared and a new one becomes declared; a failed reading
//! declares nothing; the time is data held between its floors.
//!
//! Pattern: Table test over `RefreshedLook` and `keep_fresh` with a scripted reader.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use fs_kernel_interfaces::vault::{AccessKinds, VaultSettings};
use fs_vault_service::{
    CatalogLook, FactRow, Facts, FactsProblem, Part, RefreshTime, RefreshedLook, keep_fresh,
};

fn package(name: &str) -> Facts {
    let row = |id: &str, parent: Option<&str>, part, name: &str| FactRow {
        id: id.into(),
        parent: parent.map(str::to_owned),
        part,
        name: name.into(),
        basic: None,
    };
    Facts::from_rows(&[
        row("p", None, Part::Package, name),
        row("p#1", Some("p"), Part::Uses, "vault"),
        row("p#1#1", Some("p#1"), Part::Kind, "stream-key"),
    ])
}

fn declared(look: &RefreshedLook, name: &str) -> bool {
    let access = AccessKinds::standard(VaultSettings::standard())
        .parse_spec("runner", name, "")
        .expect("a runner");
    look.declared(&access).is_some()
}

#[test]
fn a_replaced_look_forgets_the_old_package_and_knows_the_new_one() {
    let look = RefreshedLook::new(package("fs-module-old"));
    assert!(declared(&look, "fs-module-old"));
    look.replace(package("fs-module-new"));
    assert!(!declared(&look, "fs-module-old"), "removed = not declared");
    assert!(declared(&look, "fs-module-new"));
}

#[test]
fn the_time_is_held_between_its_floors() {
    assert_eq!(RefreshTime::seconds(0).every(), Duration::from_secs(5));
    assert_eq!(
        RefreshTime::seconds(10_000).every(),
        Duration::from_secs(3600)
    );
    assert_eq!(RefreshTime::seconds(60).every(), Duration::from_secs(60));
    assert!(RefreshTime::parse("facts-refresh-seconds = \"x\"").is_err());
    assert!(RefreshTime::parse("not toml =").is_err());
    assert_eq!(RefreshTime::standard().every(), Duration::from_secs(60));
    assert_eq!(
        RefreshTime::seconds(3600).reading(),
        Duration::from_secs(10)
    );
    assert_eq!(RefreshTime::seconds(5).reading(), Duration::from_secs(5));
}

/// Wait (bounded) until `done` holds; the readings run on the same thread, so this only yields.
async fn until(done: impl Fn() -> bool) {
    for _ in 0..5000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("the reading did not happen");
}

#[tokio::test(flavor = "current_thread")]
async fn a_reading_that_fails_declares_nothing_and_the_next_good_one_restores() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let look = Rc::new(RefreshedLook::new(package("fs-module-a")));
            let step = Rc::new(Cell::new(0_u32));
            let gate = Rc::new(tokio::sync::Notify::new());
            let logged = Rc::new(RefCell::new(Vec::<&'static str>::new()));
            let (s, g, l) = (Rc::clone(&step), Rc::clone(&gate), Rc::clone(&logged));
            tokio::task::spawn_local(keep_fresh(
                Rc::clone(&look),
                Duration::from_millis(5),
                Duration::from_millis(5),
                move || {
                    s.set(s.get() + 1);
                    let n = s.get();
                    let g = Rc::clone(&g);
                    async move {
                        if n == 1 {
                            return Err(FactsProblem::NoService);
                        }
                        // the second reading waits until the test has looked at the failed one
                        g.notified().await;
                        Ok(package("fs-module-b"))
                    }
                },
                move |code| l.borrow_mut().push(code),
            ));
            until(|| !logged.borrow().is_empty()).await;
            assert!(!declared(&look, "fs-module-a"), "failed reading = nothing");
            assert!(!declared(&look, "fs-module-b"));
            assert_eq!(*logged.borrow(), vec!["catalog-not-running"]);
            gate.notify_one();
            until(|| declared(&look, "fs-module-b")).await;
            assert!(!declared(&look, "fs-module-a"));
        })
        .await;
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn a_catalog_that_accepts_and_never_answers_is_too_slow_not_a_hang() {
    use fs_vault_service::read_facts_within;
    let dir = tempfile::tempdir().expect("a folder");
    let path = dir.path().join("silent.sock");
    let listener = tokio::net::UnixListener::bind(&path).expect("bind");
    let silent = tokio::spawn(async move {
        let held = listener.accept().await; // accepts, never answers
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(held);
    });
    let got = tokio::task::LocalSet::new()
        .run_until(read_facts_within(
            &fs_rpc::Reach::named(
                fs_kernel_service_shell::edge_way(),
                path.to_str().expect("a UTF-8 path"),
            ),
            Duration::from_millis(200),
        ))
        .await;
    silent.abort();
    assert_eq!(got.err(), Some(FactsProblem::TooSlow));
}
