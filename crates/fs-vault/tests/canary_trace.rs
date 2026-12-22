//! The canary test of the engine's log lines (RISK-vault TS-6, package P9): nothing the vault or its engine logs at TRACE, in a whole
//! life of an entry (input, rotate, lease, refusals), may carry the value, in plain or in hex.
//!
//! Pattern: Mutation test (a "scan that can see" row proves the capture works: a planted canary in a log line IS found).

mod common;
use common::*;
use fs_vault::Purpose;
use fs_vault::Verb;
use fs_vault::testing::spent;
use std::io;
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;

/// Keeps every line of every thread in one place.
#[derive(Clone, Default)]
struct Keep(Arc<Mutex<Vec<u8>>>);

impl io::Write for Keep {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Keep {
    type Writer = Keep;
    fn make_writer(&'a self) -> Keep {
        self.clone()
    }
}

fn hex_of(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut acc, x| {
        let _ = write!(acc, "{x:02x}");
        acc
    })
}

/// Standard base64 with padding (a log line could carry the value in this form).
fn base64_of(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, x)| acc | (u32::from(*x) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The value in every form a log line could carry it: plain, hex (both cases), base64.
fn seen(log: &[u8]) -> bool {
    let text = String::from_utf8_lossy(log);
    let hex = hex_of(CANARY);
    text.contains(std::str::from_utf8(CANARY).unwrap())
        || text.contains(&hex)
        || text.contains(&hex.to_uppercase())
        || text.contains(&base64_of(CANARY))
}

#[tokio::test]
async fn no_log_line_at_trace_carries_the_value() {
    let keep = Keep::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(keep.clone())
            .finish(),
    )
    .unwrap();

    // the scan can see: a planted canary in a log line is found (otherwise a silent capture would pass everything)
    tracing::trace!("planted {}", std::str::from_utf8(CANARY).unwrap());
    assert!(seen(&keep.0.lock().unwrap()), "the capture works");
    assert!(
        seen(base64_of(CANARY).as_bytes()),
        "the scan sees the base64 form"
    );
    assert!(
        seen(hex_of(CANARY).to_uppercase().as_bytes()),
        "the scan sees upper-case hex"
    );
    keep.0.lock().unwrap().clear();

    let e = env_store_audit().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(CANARY))
        .await
        .unwrap();
    agree(&e.core, id).await;
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(CANARY)).await.unwrap();
    e.core.confirm(&door(), id).await.unwrap();
    let lease = e
        .core
        .lease(&runner(), id, Purpose::new("deploy.x").unwrap())
        .await
        .unwrap();
    let _ = e.core.material(&lease).await.unwrap();
    // refusals (the engine and the vault both log on the way): a stranger's lease, a submit that is refused (no rotation open),
    // a confirm that is refused
    let _ = e.core.submit(&door(), id, secret(CANARY)).await;
    let _ = e.core.confirm(&door(), id).await;
    let _ = e
        .core
        .lease(&stranger(), id, Purpose::new("deploy.x").unwrap())
        .await;
    let _ = e.core.list(&door(), &me()).await.unwrap();
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();

    let log = keep.0.lock().unwrap().clone();
    assert!(
        !seen(&log),
        "a log line carries the value:\n{}",
        String::from_utf8_lossy(&log)
    );

    // K-04 (THREATS.md): the LABEL is as sensitive as the value: a second life of an entry whose label is a canary; the label may be
    // listed to the owner, but no log line at TRACE carries it, also not in the refusals.
    keep.0.lock().unwrap().clear();
    let mut named = new_entry();
    named.label = fs_vault::Label::new(LABEL_CANARY).unwrap();
    let id = e
        .core
        .input(&door(), named, secret(b"another-value-1"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let _ = e
        .core
        .lease(&stranger(), id, Purpose::new("deploy.x").unwrap())
        .await;
    let listed = e.core.list(&door(), &me()).await.unwrap();
    assert!(!listed.is_empty(), "the owner sees the entry");
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
    let log = String::from_utf8_lossy(&keep.0.lock().unwrap()).into_owned();
    assert!(
        !log.contains(LABEL_CANARY),
        "a log line carries the label:\n{log}"
    );
}

/// The label canary of the K-04 row.
const LABEL_CANARY: &str = "LABEL-5d1e-do-not-leak";
