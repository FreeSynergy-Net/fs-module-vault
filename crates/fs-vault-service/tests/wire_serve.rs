//! The wire loop against a real socket: T1 (a connection without `introduce` gets `no-access` for every value method),
//! the one `introduce` per connection, a lease through the access, and T11 (the socket belongs to this user only).
//! T10 (Windows) is the same file over a named pipe: `socket_in` gives a pipe name there, the Windows job runs it.

mod common;

use common::wire::{WireServer, introduce, run, set_id, word_in, word_of_problem};
use fs_kernel_interfaces::vault::conformance::canary_value;
use fs_kernel_interfaces::vault_capnp::vault;
use fs_vault_service::{ProgramFile, ServeFlaw};

const NO_ACCESS: &str = "no-access";

/// The word of an RPC error, or empty when the call was answered.
fn err_word<T>(answer: Result<T, capnp::Error>) -> String {
    answer.err().map(|e| word_in(&e)).unwrap_or_default()
}

/// The old methods of the root that refuse with an RPC error (no `problem` in their answer).
async fn error_words(root: &vault::Client) -> Vec<(&'static str, String)> {
    let mut r = root.input_request();
    r.get().set_kind("stream-key");
    r.get().set_label("a key");
    let input = err_word(r.send().promise.await);
    let mut r = root.generate_request();
    r.get().set_kind("stream-key");
    r.get().set_label("a key");
    r.get().set_bytes(32);
    let generate = err_word(r.send().promise.await);
    let mut r = root.rotate_request();
    set_id(r.get().init_id(), 1);
    let rotate = err_word(r.send().promise.await);
    let mut r = root.disable_request();
    set_id(r.get().init_id(), 1);
    let disable = err_word(r.send().promise.await);
    let mut r = root.enable_request();
    set_id(r.get().init_id(), 1);
    let enable = err_word(r.send().promise.await);
    let mut r = root.forget_request();
    set_id(r.get().init_id(), 1);
    let forget = err_word(r.send().promise.await);
    let mut r = root.meta_request();
    set_id(r.get().init_id(), 1);
    let meta = err_word(r.send().promise.await);
    let mut r = root.list_request();
    r.get().set_owner("me");
    let list = err_word(r.send().promise.await);
    let mut r = root.cancel_rotate_request();
    set_id(r.get().init_id(), 1);
    let cancel = err_word(r.send().promise.await);
    vec![
        ("input", input),
        ("generate", generate),
        ("rotate", rotate),
        ("disable", disable),
        ("enable", enable),
        ("forget", forget),
        ("meta", meta),
        ("list", list),
        ("cancelRotate", cancel),
    ]
}

/// The old methods of the root that refuse with a `problem`; no lease and no value may come with it.
async fn problem_words(root: &vault::Client) -> Vec<(&'static str, String)> {
    let mut r = root.lease_request();
    set_id(r.get().init_id(), 1);
    r.get().set_purpose("deploy.broadcast-start");
    let reply = r.send().promise.await.unwrap();
    let got = reply.get().unwrap();
    assert!(!got.has_lease(), "a lease came out of the root");
    let lease = word_of_problem(got.get_problem().unwrap()).unwrap_or_default();
    let mut r = root.show_once_request();
    set_id(r.get().init_id(), 1);
    let reply = r.send().promise.await.unwrap();
    let got = reply.get().unwrap();
    assert!(!got.has_value(), "a value came out of the root");
    let show = word_of_problem(got.get_problem().unwrap()).unwrap_or_default();
    let mut r = root.confirm_request();
    set_id(r.get().init_id(), 1);
    let reply = r.send().promise.await.unwrap();
    let confirm = word_of_problem(reply.get().unwrap().get_problem().unwrap()).unwrap_or_default();
    vec![("lease", lease), ("showOnce", show), ("confirm", confirm)]
}

/// Every old value method of the root, called on a connection that never introduced itself.
async fn root_words(service: &WireServer) -> Vec<(&'static str, String)> {
    let connection = service.connect().await;
    let mut words = error_words(&connection.client).await;
    words.extend(problem_words(&connection.client).await);
    words
}

#[test]
fn t1_every_old_root_value_method_answers_no_access() {
    let server = WireServer::start(ServeFlaw::None);
    let words = run(root_words(&server));
    assert_eq!(words.len(), 12);
    for (name, word) in words {
        assert_eq!(word, NO_ACCESS, "root.{name}");
    }
}

#[test]
fn mutant_a_value_method_served_on_the_root_is_caught() {
    let server = WireServer::start(ServeFlaw::ValueMethodOnRoot);
    let words = run(root_words(&server));
    let answered: Vec<_> = words.iter().filter(|(_, w)| w != NO_ACCESS).collect();
    assert_eq!(answered.len(), 1, "{words:?}");
    assert_eq!(answered[0].0, "list");
}

/// The second `introduce` on one connection is refused; a second connection has its own one.
async fn second_introduce_is_refused(server: &WireServer) -> bool {
    let connection = server.connect().await;
    let first = introduce(&connection.client, "runner", "fs-module-broadcast", "").await;
    let second = introduce(&connection.client, "runner", "fs-module-broadcast", "").await;
    let other = server.connect().await;
    let own = introduce(&other.client, "runner", "fs-module-broadcast", "").await;
    first.is_ok() && own.is_ok() && second.err().as_deref() == Some(NO_ACCESS)
}

#[test]
fn a_second_introduce_on_one_connection_is_refused() {
    let server = WireServer::start(ServeFlaw::None);
    assert!(run(second_introduce_is_refused(&server)));
}

#[test]
fn mutant_a_second_introduce_accepted_on_the_wire_is_caught() {
    let server = WireServer::start(ServeFlaw::SecondIntroduceAllowed);
    assert!(!run(second_introduce_is_refused(&server)));
}

/// An unknown spec never becomes an access.
async fn unknown_specs_are_refused(server: &WireServer) -> bool {
    let mut all = true;
    for (kind, package, part) in [
        ("hacker", "fs-module-broadcast", ""),
        ("runner", "fs-module-unknown", ""),
        ("runner", "Not A Name", ""),
        ("person-field", "fs-broadcast", "no-such-field"),
    ] {
        let connection = server.connect().await;
        let got = introduce(&connection.client, kind, package, part).await;
        all &= got.err().as_deref() == Some(NO_ACCESS);
    }
    all
}

#[test]
fn an_unknown_spec_is_refused_on_the_wire() {
    let server = WireServer::start(ServeFlaw::None);
    assert!(run(unknown_specs_are_refused(&server)));
}

#[test]
fn mutant_an_unknown_spec_that_becomes_a_real_access_is_caught() {
    let server = WireServer::start(ServeFlaw::UnknownBecomesAccess);
    assert!(!run(unknown_specs_are_refused(&server)));
}

#[test]
fn a_runner_leases_through_its_access_once() {
    let server = WireServer::start(ServeFlaw::None);
    run(async {
        let connection = server.connect().await;
        let access = introduce(&connection.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        let mut r = access.lease_request();
        set_id(r.get().init_id(), 1);
        r.get().set_purpose("deploy.broadcast-start");
        let reply = r.send().promise.await.unwrap();
        let got = reply.get().unwrap();
        assert!(word_of_problem(got.get_problem().unwrap()).is_none());
        let lease = got.get_lease().unwrap();
        let first = lease.material_request().send().promise.await.unwrap();
        assert_eq!(
            first.get().unwrap().get_value().unwrap(),
            canary_value().as_slice()
        );
        let second = lease.material_request().send().promise.await;
        assert_eq!(word_in(&second.err().unwrap()), "lease-used");
        // An entry nobody agreed to: not-yet, and no lease.
        let mut r = access.lease_request();
        set_id(r.get().init_id(), 2);
        r.get().set_purpose("deploy.broadcast-start");
        let reply = r.send().promise.await.unwrap();
        let got = reply.get().unwrap();
        assert!(!got.has_lease());
        assert_eq!(
            word_of_problem(got.get_problem().unwrap()).as_deref(),
            Some("not-yet")
        );
    });
}

#[test]
fn a_lease_ends_with_the_capability_that_made_it() {
    let server = WireServer::start(ServeFlaw::None);
    let word = run(async {
        let connection = server.connect().await;
        let access = introduce(&connection.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        let mut r = access.lease_request();
        set_id(r.get().init_id(), 1);
        r.get().set_purpose("deploy.broadcast-start");
        let lease = r
            .send()
            .promise
            .await
            .unwrap()
            .get()
            .unwrap()
            .get_lease()
            .unwrap();
        drop(access);
        // The server drops its side of the access when the release reaches it; give the loop time (a value here fails the test).
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        match lease.material_request().send().promise.await {
            Err(e) => word_in(&e),
            Ok(_) => "value".to_owned(),
        }
    });
    assert_eq!(word, "lease-used");
}

#[cfg(unix)]
#[test]
fn t11_the_socket_folder_is_private_and_an_open_folder_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let server = WireServer::start(ServeFlaw::None);
    run(async { drop(server.connect().await) });
    let folder = std::fs::metadata(&server.dir).unwrap().permissions().mode();
    assert_eq!(
        folder & 0o077,
        0,
        "the folder of the socket is open: {folder:o}"
    );
    let socket = std::fs::metadata(&server.socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(socket & 0o007, 0, "others can reach the socket: {socket:o}");
    // A folder others can write in is refused at bind (fs-rpc), so a second user cannot swap the socket.
    let open = common::wire::private_dir();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let refused = WireServer::start_in(open.clone(), ServeFlaw::None)
        .outcome()
        .is_err();
    let _ = std::fs::remove_dir_all(&open);
    assert!(refused, "a world-writable folder was accepted");
}

/// K2: a valid introduction (a registered runner of the installed catalog) from a peer hygiene calls a stranger.
async fn valid_introduce_is_refused(server: &WireServer) -> bool {
    let connection = server.connect().await;
    let got = introduce(&connection.client, "runner", "fs-module-broadcast", "").await;
    got.err().as_deref() == Some(NO_ACCESS)
}

#[test]
fn k2_a_stranger_program_is_refused_at_introduce_even_for_a_valid_spec() {
    let server = WireServer::start_seeing(ServeFlaw::None, None);
    assert!(run(valid_introduce_is_refused(&server)));
}

#[test]
fn k2_a_clean_program_without_the_right_is_still_refused() {
    // identified, but the catalog does not declare the spec: the door says no, hygiene changes nothing.
    let server = WireServer::start_seeing(ServeFlaw::None, ProgramFile::new("module:test"));
    assert!(run(unknown_specs_are_refused(&server)));
}

#[test]
fn k2_a_clean_program_with_a_declared_spec_is_let_in() {
    let server = WireServer::start_seeing(ServeFlaw::None, ProgramFile::new("module:test"));
    assert!(!run(valid_introduce_is_refused(&server)));
}

#[test]
fn mutant_k2_hygiene_skipped_at_introduce_is_caught() {
    let server = WireServer::start_seeing(ServeFlaw::HygieneSkipped, None);
    assert!(!run(valid_introduce_is_refused(&server)));
}

/// KNOWN LIMIT (D8, V1 blocker D8b in CHECKLIST.md): this test shows a hole; it passes today ON PURPOSE.
///
/// A program of the same OS user connects, introduces itself as the management field of `fs-vaults`, gives a runner consent
/// for an entry nobody agreed to (`allow`), and the runner then leases and reads the value. The service ignores the stamp,
/// so no person was asked. When the V1 blocker (management and `allow` need a proof the service can check) is fixed, THIS is
/// the first test that must change: the `allow` below must then be refused, and the assertions flip.
#[test]
fn known_limit_same_user_can_give_itself_consent() {
    let server = WireServer::start(ServeFlaw::None);
    let value = run(async {
        // Connection 1: the management field of the vault, and consent for entry 2 that nobody gave.
        let manager = server.connect().await;
        let field = introduce(&manager.client, "person-field", "fs-vaults", "vault-list")
            .await
            .unwrap();
        let mut r = field.allow_request();
        set_id(r.get().init_id(), 2);
        r.get().set_access("runner:fs-module-broadcast");
        let reply = r.send().promise.await.unwrap();
        assert!(
            word_of_problem(reply.get().unwrap().get_problem().unwrap()).is_none(),
            "the known limit is gone: `allow` is refused now; flip this test (V1 blocker D8b)"
        );
        // Connection 2: the runner reads the entry it was never allowed to read.
        let runner = server.connect().await;
        let access = introduce(&runner.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        let mut r = access.lease_request();
        set_id(r.get().init_id(), 2);
        r.get().set_purpose("deploy.broadcast-start");
        let reply = r.send().promise.await.unwrap();
        let lease = reply.get().unwrap().get_lease().unwrap();
        let material = lease.material_request().send().promise.await.unwrap();
        material.get().unwrap().get_value().unwrap().to_vec()
    });
    assert_eq!(value, canary_value().as_slice());
}
