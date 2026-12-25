//! Windows: the program behind a real named pipe is identified by its image (G3/G4), proven to be the peer, judge-only.
//!
//! Pattern: Specification test over a real pipe and a real child process. The child is a copy of this very test program, put at
//! the place the layout names (`<modules>\echo\service.exe`) or elsewhere; it connects to the pipe and waits to be killed.
#![cfg(windows)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use capnp::capability::Client;
use fs_kernel_trusted_path::windows::PeerProcess;
use fs_kernel_trusted_path::{ConnectedAt, ImagePath};
use fs_kernel_types::{CheckedName, ProviderName};
use fs_rpc::{PerConnection, Reach, serve_callers};
use fs_vault_service::{HygieneSource, ProgramLayout, SystemHygiene};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::task::LocalSet;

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
fn spawn_copy(place: &Path, pipe: &std::ffi::OsStr) -> Child {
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
    let peer = PeerProcess::of_client_to_judge_since(server, at).ok()?;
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
    end(child);
    assert_eq!(got, None, "the since-bound refuses a later-started process");
}

#[test]
fn the_image_of_this_very_process_is_a_stranger_in_target() {
    let me = ImagePath::from_path(&std::env::current_exe().unwrap()).unwrap();
    assert_eq!(ProgramLayout::standard().identify(&me), None);
}

/// What the service saw of one connection: the identity by the layout alone and by the whole hygiene of the system.
#[derive(Debug)]
struct Seen {
    has_image: bool,
    by_layout: Option<String>,
    by_system: Option<String>,
}

/// A stand-in for the vault's factory: it asks the same `look` the vault asks, with the caller fs-rpc built at the real accept.
struct Recorder {
    layout: ProgramLayout,
    seen: tokio::sync::mpsc::UnboundedSender<Seen>,
}

impl PerConnection for Recorder {
    fn bootstrap(&mut self, caller: &fs_kernel_os::link::Caller) -> Client {
        let by_layout = caller
            .peer_image()
            .and_then(|i| self.layout.identify(i))
            .map(|i| i.as_str().to_owned());
        let by_system = SystemHygiene::standard()
            .with_layout(self.layout.clone())
            .look(caller)
            .map(|i| i.as_str().to_owned());
        let _ = self.seen.send(Seen {
            has_image: caller.peer_image().is_some(),
            by_layout,
            by_system,
        });
        capnp_rpc::new_future_client(futures::future::pending::<Result<Client, capnp::Error>>())
    }
}

/// A real service accept (fs-rpc's `serve_callers` on a real pipe) of a real child copy that runs from `place`.
async fn seen_by_the_service(place: &Path, modules: &Path, tag: &str) -> Seen {
    let name =
        ProviderName::parse(&format!("fs-vault-g3-svc-{tag}-{}", std::process::id())).unwrap();
    let reach = Reach::default_of(fs_kernel_service_shell::edge_way(), &name).unwrap();
    let (seen, mut heard) = tokio::sync::mpsc::unbounded_channel();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let recorder = Recorder {
        layout: layout_in(modules),
        seen,
    };
    let local = LocalSet::new();
    local
        .run_until(async {
            let bound = reach.listen().await.unwrap();
            let service = tokio::task::spawn_local(serve_callers(bound, recorder, async {
                let _ = stopped.await;
            }));
            let child = spawn_copy(place, reach.path().as_os_str());
            let got = tokio::time::timeout(std::time::Duration::from_secs(30), heard.recv())
                .await
                .expect("the service saw no connection")
                .expect("the recorder is gone");
            end(child);
            let _ = stop.send(());
            let _ = service.await;
            got
        })
        .await
}

#[tokio::test]
async fn the_service_accept_gives_the_right_image_an_identity() {
    let modules = folder("svc-right").join("modules");
    let place = modules.join("echo").join("service.exe");
    let seen = seen_by_the_service(&place, &modules, "right").await;
    assert!(seen.has_image, "the accept proves the peer: {seen:?}");
    assert_eq!(seen.by_layout.as_deref(), Some("module:echo"));
    // The temp folder is no system place: the whole hygiene still says no (it only ever narrows).
    assert_eq!(seen.by_system, None);
}

#[tokio::test]
async fn the_service_accept_gives_the_wrong_image_no_identity() {
    let root = folder("svc-wrong");
    let place = root.join("elsewhere").join("service.exe");
    let seen = seen_by_the_service(&place, &root.join("modules"), "wrong").await;
    assert!(seen.has_image, "{seen:?}");
    assert_eq!(seen.by_layout, None);
    assert_eq!(seen.by_system, None);
}
