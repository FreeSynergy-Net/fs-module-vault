//! Reading the facts through the contract: a fake catalog module answers `page` of the form `declared@1.0.0` in pages; the reader
//! reads EVERY page, and anything wrong gives a problem word (no facts, so nothing is granted).
//!
//! Pattern: Fake server over capnp in the same process (no socket); the tree of rows is the one the catalog module makes.

#![allow(clippy::unused_async_trait_impl)] // the contract methods are async

use fs_kernel_interfaces::formsource_capnp::form_source;
use fs_vault_service::{FactsProblem, read_facts};

/// One row: (id, parent, part, name, basic).
type Row = (
    &'static str,
    Option<&'static str>,
    &'static str,
    &'static str,
    Option<&'static str>,
);

struct Fake {
    /// The pages in order; the cursor is the index of the next page as text.
    pages: Vec<Vec<Row>>,
    /// Answer every request with an error.
    refuse: bool,
}

impl form_source::Server for Fake {
    async fn page(
        self: capnp::capability::Rc<Self>,
        params: form_source::PageParams,
        mut results: form_source::PageResults,
    ) -> Result<(), capnp::Error> {
        if self.refuse {
            return Err(capnp::Error::failed("not-read-yet".into()));
        }
        let asked = params.get()?;
        assert_eq!(asked.get_form()?.to_str()?, "declared@1.0.0");
        assert_eq!(asked.get_scope()?.to_str()?, "", "ALL packages");
        let at: usize = match asked.get_cursor()?.get_opaque()? {
            [] => 0,
            bytes => std::str::from_utf8(bytes).unwrap().parse().unwrap(),
        };
        let rows = &self.pages[at];
        let mut out = results.get();
        let list = out.reborrow().init_page();
        let mut records = list.init_records(u32::try_from(rows.len()).unwrap());
        for (i, (id, parent, part, name, basic)) in rows.iter().enumerate() {
            let mut rec = records.reborrow().get(u32::try_from(i).unwrap());
            rec.set_id(*id);
            let mut pairs: Vec<(&str, &str)> = Vec::new();
            if let Some(p) = parent {
                pairs.push(("parent", p));
            }
            pairs.push(("part", part));
            pairs.push(("name", name));
            if let Some(b) = basic {
                pairs.push(("basic", b));
            }
            let mut values = rec.init_values(u32::try_from(pairs.len()).unwrap());
            for (k, (path, text)) in pairs.iter().enumerate() {
                let mut v = values.reborrow().get(u32::try_from(k).unwrap());
                v.set_path(*path);
                v.set_text(*text);
            }
        }
        if at + 1 < self.pages.len() {
            out.init_next().set_opaque((at + 1).to_string().as_bytes());
        }
        Ok(())
    }
}

fn mail_pages() -> Vec<Vec<Row>> {
    vec![
        vec![
            ("declared:app/fs-mail", None, "package", "fs-mail", None),
            (
                "declared:app/fs-mail#1",
                Some("declared:app/fs-mail"),
                "kind",
                "Login",
                None,
            ),
        ],
        vec![
            (
                "declared:app/fs-mail#1#1",
                Some("declared:app/fs-mail#1"),
                "field",
                "password",
                Some("secret"),
            ),
            (
                "declared:app/fs-mail#2",
                Some("declared:app/fs-mail"),
                "uses",
                "vault",
                None,
            ),
            (
                "declared:app/fs-mail#2#1",
                Some("declared:app/fs-mail#2"),
                "kind",
                "Login",
                None,
            ),
        ],
    ]
}

fn local<F: std::future::Future>(f: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&rt, f)
}

#[test]
fn every_page_is_read_before_the_facts_are_judged() {
    let facts = local(async {
        let client: form_source::Client = capnp_rpc::new_client(Fake {
            pages: mail_pages(),
            refuse: false,
        });
        read_facts(&client).await
    })
    .expect("the facts");
    // the password field is on the SECOND page, the uses row too: a reader that stopped after page one would find neither
    assert!(facts.declares_secret_field("fs-mail", "password"));
    assert_eq!(facts.kinds_used("fs-mail", "vault"), vec!["Login"]);
}

#[test]
fn a_service_that_refuses_gives_no_facts_never_no_secrets() {
    let got = local(async {
        let client: form_source::Client = capnp_rpc::new_client(Fake {
            pages: mail_pages(),
            refuse: true,
        });
        read_facts(&client).await
    });
    assert_eq!(got.err(), Some(FactsProblem::Refused));
}

#[test]
fn a_row_the_vault_does_not_understand_is_dropped_not_granted() {
    let pages = vec![vec![
        ("declared:x", None, "package", "fs-x", None),
        ("declared:x#1", Some("declared:x"), "mystery", "Login", None),
        ("declared:x#2", Some("declared:x"), "kind", "Login", None),
        (
            "declared:x#2#1",
            Some("declared:x#2"),
            "field",
            "token",
            Some("secret"),
        ),
    ]];
    let facts = local(async {
        let client: form_source::Client = capnp_rpc::new_client(Fake {
            pages,
            refuse: false,
        });
        read_facts(&client).await
    })
    .expect("the facts");
    assert!(facts.declares_secret_field("fs-x", "token"));
    assert!(!facts.declares_secret_field("fs-x", "other"));
}

#[test]
fn nothing_listening_is_no_service() {
    let got = local(async {
        fs_vault_service::read_facts_from(&fs_rpc::Reach::named(
            fs_kernel_service_shell::edge_way(),
            "/nonexistent/catalog.sock",
        ))
        .await
    });
    assert_eq!(got.err(), Some(FactsProblem::NoService));
}

#[test]
fn the_problem_words_are_stable() {
    assert_eq!(FactsProblem::NoService.code(), "catalog-not-running");
    assert_eq!(FactsProblem::Refused.code(), "catalog-refused");
    assert_eq!(FactsProblem::BadAnswer.code(), "catalog-bad-answer");
}
