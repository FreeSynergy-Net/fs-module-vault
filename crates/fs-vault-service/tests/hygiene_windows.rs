//! Windows: the program behind a real named pipe is identified by its image (G3/G4), proven to be the peer, judge-only.
//!
//! Pattern: Specification test over a real pipe and a real child process. The child is a copy of this very test program, put at
//! the place the layout names (`<modules>\echo\service.exe`) or elsewhere; it connects to the pipe and waits to be killed.
#![cfg(windows)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use fs_trusted_path::windows::PeerProcess;
use fs_trusted_path::{ConnectedAt, ImagePath};
use fs_vault_service::{ProgramLayout, SystemHygiene};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

const PIPE_ENV: &str = "FS_VAULT_G3_PIPE";

/// The child's half: where the variable names a pipe, connect and wait. In a normal run of the tests it does nothing.
#[test]
fn child_end_of_the_pipe() {
    let Some(name) = std::env::var_os(PIPE_ENV) else {
        return;
    };
    let _pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .expect("the child cannot open the pipe");
    std::thread::sleep(std::time::Duration::from_secs(60));
}

/// A folder of this test (the plain form of its path: the system names images without `\\?\`).
fn folder(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fs-vault-g3-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    plain(&dir.canonicalize().unwrap())
}

fn plain(path: &Path) -> PathBuf {
    path.to_str()
        .and_then(|t| t.strip_prefix(r"\\?\"))
        .map_or_else(|| path.to_owned(), PathBuf::from)
}

fn pipe_name(tag: &str) -> OsString {
    format!(r"\\.\pipe\fs-vault-g3-{tag}-{}", std::process::id()).into()
}

/// A copy of this test program at `place`, started so that it connects to `pipe`.
fn spawn_copy(place: &Path, pipe: &OsString) -> Child {
    std::fs::create_dir_all(place.parent().unwrap()).unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), place).unwrap();
    Command::new(place)
        .args(["--exact", "child_end_of_the_pipe", "--nocapture"])
        .env(PIPE_ENV, pipe)
        .spawn()
        .expect("the child does not start")
}

fn layout_in(modules: &Path) -> ProgramLayout {
    ProgramLayout::with(Some(modules.to_owned()), None, ".exe")
}

/// The child that runs from `place`, connected to a new pipe; the server end and the child (to be killed by the caller).
async fn connected(place: &Path, tag: &str) -> (NamedPipeServer, Child) {
    let name = pipe_name(tag);
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let child = spawn_copy(place, &name);
    server.connect().await.expect("the child did not connect");
    (server, child)
}

fn end(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// The image of the peer, judged by the shape rule of the layout alone (the places of the system are not under test here).
fn judged(layout: &ProgramLayout, server: &NamedPipeServer, at: ConnectedAt) -> Option<String> {
    let peer = { let _ = at; PeerProcess::of_client_to_judge(server).ok()? };
    layout.identify(peer.image()).map(|i| i.as_str().to_owned())
}

#[tokio::test]
async fn the_right_image_is_an_identity() {
    let modules = folder("right").join("modules");
    let place = modules.join("echo").join("service.exe");
    let (server, child) = connected(&place, "right").await;
    let accepted = ConnectedAt::now();
    let got = judged(&layout_in(&modules), &server, accepted);
    end(child);
    assert_eq!(got.as_deref(), Some("module:echo"));
}

#[tokio::test]
async fn the_wrong_image_has_no_identity() {
    let root = folder("wrong");
    let elsewhere = root.join("elsewhere").join("service.exe");
    let (server, child) = connected(&elsewhere, "wrong").await;
    let accepted = ConnectedAt::now();
    // The layout names another modules folder: the real child is a stranger there.
    let got = judged(&layout_in(&root.join("modules")), &server, accepted);
    // ... and the very file name in the right folder, but another folder name rule: no layout place at all.
    let none = judged(&ProgramLayout::with(None, None, ".exe"), &server, accepted);
    end(child);
    assert_eq!(got, None);
    assert_eq!(none, None);
}

#[tokio::test]
async fn a_process_that_began_after_the_accept_is_not_the_peer() {
    let modules = folder("later").join("modules");
    let place = modules.join("echo").join("service.exe");
    // The moment the server says it accepted comes BEFORE the child exists: whatever process the pipe names now began later.
    let accepted = ConnectedAt::now();
    let (server, child) = connected(&place, "later").await;
    let got = judged(&layout_in(&modules), &server, accepted);
    let hygiene = SystemHygiene::standard().identify_pipe(&server, accepted);
    end(child);
    assert_eq!(got, None, "the since-bound refuses a later-started process");
    assert_eq!(hygiene, None);
}

/// The whole path of the vault: the real places of the system do not hold a copy in a temp folder, so no identity.
#[tokio::test]
async fn a_program_outside_the_system_places_has_no_identity_end_to_end() {
    let modules = folder("outside").join("modules");
    let place = modules.join("echo").join("service.exe");
    let (server, child) = connected(&place, "outside").await;
    let accepted = ConnectedAt::now();
    let got = SystemHygiene::standard().identify_pipe(&server, accepted);
    end(child);
    assert_eq!(got, None);
}

#[test]
fn the_image_of_this_very_process_is_a_stranger_in_target() {
    let me = ImagePath::from_path(&std::env::current_exe().unwrap()).unwrap();
    assert_eq!(ProgramLayout::standard().identify(&me), None);
}
