//! The vault shows nothing through the generic read path: `page`, `blob` and `changes` REFUSE with a code (never an empty `Ok`, which
//! would say "no entries"), the feed never emits, and the rules allow no command and show no field and no record.
//!
//! Pattern: Specification (a row for each method of the reading half).

use std::cell::Cell;
use std::rc::Rc;

use fs_kernel_decision::{Decide, Ruling};
use fs_kernel_interfaces::module::kinds::FORBIDDEN;
use fs_kernel_interfaces::module::{
    Actor, Ask, Caller, ChangesQuery, Context, ModuleRead, PageQuery, RightsRules, Seen,
};
use fs_kernel_interfaces::owner::fake::person;
use fs_kernel_types::Utc;
use fs_module_vault_read::{NoCommands, VaultModule};

fn person_in_person() -> Context {
    let caller = Caller::Connection {
        system_id: "1000".into(),
        system_name: None,
    };
    let person = person("urn:uuid:018f3a52-7c1e-7b3a-9d4e-5a6b7c8d9e01");
    Context::from_connection(caller, Actor::Person, person)
}

fn module() -> VaultModule {
    VaultModule::new().expect("the module")
}

#[tokio::test]
async fn page_refuses_with_a_code() {
    let refused = module()
        .page(&person_in_person(), PageQuery::default())
        .await
        .expect_err("a page of the vault is never served");
    assert!(refused.is(FORBIDDEN), "{refused:?}");
    assert_eq!(refused.detail(), "vault-shows-nothing");
}

#[tokio::test]
async fn blob_refuses_with_a_code() {
    let refused = module()
        .blob(&person_in_person(), "any", "value")
        .await
        .expect_err("a blob of the vault is never served");
    assert!(refused.is(FORBIDDEN), "{refused:?}");
    assert_eq!(refused.detail(), "vault-shows-nothing");
}

#[tokio::test]
async fn changes_refuses_with_a_code() {
    let refused = module()
        .changes(&person_in_person(), ChangesQuery::default())
        .await
        .expect_err("the changes of the vault are never served");
    assert!(refused.is(FORBIDDEN), "{refused:?}");
    assert_eq!(refused.detail(), "vault-shows-nothing");
}

#[test]
fn the_feed_never_emits() {
    let heard = Rc::new(Cell::new(false));
    let seen = heard.clone();
    module().feed(Box::new(move |_| seen.set(true)));
    assert!(!heard.get());
}

#[test]
fn the_rules_allow_no_command_and_show_nothing() {
    let who = person_in_person();
    let ask = Ask::new(&who, "vault.list", None, Utc::from_millis(0));
    assert!(matches!(NoCommands.decide(&ask), Ruling::No(_)));
    assert!(NoCommands.hidden(&who, "any", "value").is_some());
    assert_eq!(NoCommands.sees(&who, "any"), Seen::Hidden);
}
