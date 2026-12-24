//! By-hand run of the real pinentry (CHECKLIST: before a vault tag): one consent prompt that shows a sentence and closes itself.
//!
//! `cargo run -p fs-vault-pinentry --example by_hand -- <seconds> <sentence>` in a terminal (or a desktop session for a GUI flavour). Prints what the
//! prompt gave back and how long it took. Never shipped.

use std::time::{Duration, Instant};

use fs_vault_envelope::{Ask, ConfirmLine};
use fs_vault_pinentry::{PinentryAsk, PinentryPath, test_texts};

fn main() {
    let mut args = std::env::args().skip(1);
    let seconds: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(5);
    let sentence = args
        .next()
        .unwrap_or_else(|| "Allow the runner Broadcast to use the entry Mail login".to_owned());
    let Some(line) = ConfirmLine::new(sentence) else {
        eprintln!("the sentence is empty or holds a control character");
        return;
    };
    // A third argument names another program (an absolute path), for a run that logs what the prompt is told.
    let program = args
        .next()
        .and_then(PinentryPath::new)
        .unwrap_or_else(PinentryPath::standard);
    let ask = PinentryAsk::new(program, test_texts());
    let started = Instant::now();
    let answer = ask.confirm(&line, Duration::from_secs(seconds));
    println!(
        "answer: {} after {:.1} s (the prompt was told to close itself after {seconds} s)",
        if answer.is_some() {
            "a password was typed"
        } else {
            "none"
        },
        started.elapsed().as_secs_f64()
    );
}
