//! A secret a dialog types FOR a module, on the wire: `input` with a target, `submit` hands back the cancel capability, the target's
//! door claims once with the target command, anyone else and any other command is refused, a cancel works only while it waits.
//!
//! Pattern: Integration test over the real socket (two connections: the typing field and the module's door).

mod common;

use common::wire::{WireServer, introduce, run, word_of_problem};
use fs_kernel_interfaces::vault_capnp::{pending_input, vault_access};
use fs_vault_service::ServeFlaw;

const COMMAND: &str = "broadcast.start";

/// The dialog types a value for the broadcast module: the id (as the request wants it) and the cancel capability.
async fn typed(
    field: &vault_access::Client,
    door: &str,
    command: &str,
) -> (Vec<u8>, pending_input::Client) {
    let mut input = field.input_request();
    {
        let mut p = input.get();
        p.set_kind("stream-key");
        p.set_label("typed in a dialog");
        p.set_target_door(door);
        p.set_target_command(command);
    }
    let reply = input.send().promise.await.unwrap();
    let secret = reply.get().unwrap().get_field().unwrap();
    let mut submit = secret.submit_request();
    submit.get().set_value(b"typed");
    let sent = submit.send().promise.await.unwrap();
    let out = sent.get().unwrap();
    let uuid = out.get_id().unwrap().get_id().unwrap();
    let mut id = uuid.get_hi().to_be_bytes().to_vec();
    id.extend_from_slice(&uuid.get_lo().to_be_bytes());
    (id, out.get_pending().unwrap())
}

fn set_id(mut out: fs_kernel_interfaces::vault_capnp::secret_id::Builder<'_>, id: &[u8]) {
    let hi = u64::from_be_bytes(id[..8].try_into().unwrap());
    let lo = u64::from_be_bytes(id[8..].try_into().unwrap());
    let mut uuid = out.reborrow().init_id();
    uuid.set_hi(hi);
    uuid.set_lo(lo);
}

/// The refusal word of `claimInput`, or `None` when it went through.
async fn claim(door: &vault_access::Client, id: &[u8], command: &str) -> Option<String> {
    let mut request = door.claim_input_request();
    {
        let mut p = request.get();
        set_id(p.reborrow().init_id(), id);
        p.set_command(command);
    }
    let reply = request.send().promise.await.unwrap();
    word_of_problem(reply.get().unwrap().get_problem().unwrap())
}

#[test]
fn the_target_door_claims_once_with_the_target_command_and_nobody_else_can() {
    let server = WireServer::start(ServeFlaw::None);
    run(async {
        let typing = server.connect().await;
        let field = introduce(&typing.client, "person-field", "fs-broadcast", "stream-key")
            .await
            .unwrap();
        let (id, _keep) = typed(&field, "runner:fs-module-broadcast", COMMAND).await;
        let module = server.connect().await;
        let door = introduce(&module.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        let other = server.connect().await;
        let stranger = introduce(&other.client, "runner", "fs-module-other", "")
            .await
            .unwrap();
        assert!(
            claim(&stranger, &id, COMMAND).await.is_some(),
            "another door claimed"
        );
        assert!(
            claim(&door, &id, "broadcast.stop").await.is_some(),
            "another command claimed"
        );
        assert!(
            claim(&field, &id, COMMAND).await.is_some(),
            "the typing field claimed"
        );
        assert_eq!(claim(&door, &id, COMMAND).await, None, "the clean claim");
        assert!(
            claim(&door, &id, COMMAND).await.is_some(),
            "a second claim went through"
        );
    });
}

#[test]
fn a_cancel_works_only_while_the_secret_waits() {
    let server = WireServer::start(ServeFlaw::None);
    run(async {
        let typing = server.connect().await;
        let field = introduce(&typing.client, "person-field", "fs-broadcast", "stream-key")
            .await
            .unwrap();
        let module = server.connect().await;
        let door = introduce(&module.client, "runner", "fs-module-broadcast", "")
            .await
            .unwrap();
        // cancelled before the claim: nothing to claim any more
        let (id, keep) = typed(&field, "runner:fs-module-broadcast", COMMAND).await;
        let done = keep.cancel_request().send().promise.await.unwrap();
        assert_eq!(
            word_of_problem(done.get().unwrap().get_problem().unwrap()),
            None
        );
        assert!(claim(&door, &id, COMMAND).await.is_some());
        // cancelled after the claim: refused, the module keeps what it took
        let (id, keep) = typed(&field, "runner:fs-module-broadcast", COMMAND).await;
        assert_eq!(claim(&door, &id, COMMAND).await, None);
        let late = keep.cancel_request().send().promise.await.unwrap();
        assert!(word_of_problem(late.get().unwrap().get_problem().unwrap()).is_some());
    });
}

#[test]
fn a_half_named_target_is_bad_input() {
    let server = WireServer::start(ServeFlaw::None);
    run(async {
        let typing = server.connect().await;
        let field = introduce(&typing.client, "person-field", "fs-broadcast", "stream-key")
            .await
            .unwrap();
        let mut input = field.input_request();
        {
            let mut p = input.get();
            p.set_kind("stream-key");
            p.set_label("typed");
            p.set_target_door("runner:fs-module-broadcast");
        }
        let reply = input.send().promise.await.unwrap();
        let word = word_of_problem(reply.get().unwrap().get_problem().unwrap());
        assert_eq!(word.as_deref(), Some("bad-input"));
    });
}
