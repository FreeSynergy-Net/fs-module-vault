//! The wire loop against a real socket: T1 (a connection without `introduce` gets `no-access` for every value method),
//! the one `introduce` per connection, a lease through the access, and T11 (the socket belongs to this user only).
//! T10 (Windows) is the same file over a named pipe: `socket_in` gives a pipe name there, the Windows job runs it.

mod common;

use common::wire::{WireServer, introduce, run, set_id, word_in, word_of_problem};
use fs_kernel_interfaces::vault::conformance::canary_value;
use fs_kernel_interfaces::vault_capnp::vault;
use fs_vault_service::ServeFlaw;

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

/// K-17 (cut §4.7): a door over its pace hears `not-yet` and gets no lease, also on a NEW connection of the same program (the count is
/// per door name, on the service's own clock); the lease a door was granted before the pace ran out still works.
#[test]
fn a_door_over_its_lease_pace_hears_not_yet_even_on_a_new_connection() {
    let server = WireServer::start_paced(ServeFlaw::None, 2, 60);
    run(async {
        let ask = |access: fs_kernel_interfaces::vault_capnp::vault_access::Client| async move {
            let mut r = access.lease_request();
            set_id(r.get().init_id(), 1);
            r.get().set_purpose("deploy.broadcast-start");
            let reply = r.send().promise.await.unwrap();
            let got = reply.get().unwrap();
            (got.has_lease(), word_of_problem(got.get_problem().unwrap()))
        };
        let first = server.connect().await;
        let access = introduce(&first.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        assert!(ask(access.clone()).await.0, "the first lease");
        assert!(ask(access.clone()).await.0, "the second lease");
        let (leased, word) = ask(access).await;
        assert!(!leased, "a third lease within the window");
        assert_eq!(word.as_deref(), Some("not-yet"));
        let second = server.connect().await;
        let again = introduce(&second.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        let (leased, word) = ask(again).await;
        assert!(!leased, "a new connection does not start the count again");
        assert_eq!(word.as_deref(), Some("not-yet"));
    });
}
