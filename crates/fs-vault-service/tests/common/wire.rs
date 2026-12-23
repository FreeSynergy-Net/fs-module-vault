#![allow(dead_code)]
//! A real vault service on a real socket, and a client of it.
//!
//! Pattern: Abstract Factory (`WireServer` is the service under test, started on its own thread with its own `LocalSet`, because
//! every object of the service is `Rc`). The socket lives in a folder under the target dir of the build (`CARGO_TARGET_TMPDIR`),
//! never in `/tmp`, made private (0700) as fs-rpc demands. Transport-agnostic: on Windows the same tests run over a named pipe.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use fs_kernel_interfaces::vault::VaultSettings;
use fs_kernel_interfaces::vault::conformance::{VaultWorld, standard_world};
use fs_kernel_interfaces::vault_capnp::{secret_id, vault, vault_access};
use fs_kernel_types::{BasicValue, CheckedName, PersonArt, PersonRef, Reference};
use fs_vault_service::fakes::{FakeSource, FixedLife, ScriptedProof};
use fs_vault_service::wire::problem::word_of;
use fs_vault_service::{
    Connections, Consent, ConsentLimits, FixedHygiene, Flaws, FreshProof, Hardened, NoManagement,
    ProgramFile, ReaderLook, ServeFlaw, Wiring, serve_until,
};
use fs_vault_service::{DataLife, LeaseRate, PacedLife};
use serde_json::json;
use tokio::sync::oneshot;

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// The folder of one test server: private to this user, under the target dir.
pub fn private_dir() -> PathBuf {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = base.join(format!("w{}-{n}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The socket (a pipe name on Windows) of a new test server.
pub fn socket_in(dir: &Path) -> PathBuf {
    #[cfg(unix)]
    return dir.join("v.sock");
    #[cfg(windows)]
    let _ = dir;
    #[cfg(windows)]
    return fs_rpc::default_socket(&format!(
        "fs-vault-wire-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ))
    .unwrap();
}

fn contract_person() -> PersonRef {
    PersonRef {
        id: Reference::parse("urn:uuid:0190aaaa-0000-7000-8000-000000000001").unwrap(),
        art: PersonArt::Person,
        abzug: None,
    }
}

/// The installed catalogs of a world, as JSON per package.
fn source_of(world: &VaultWorld) -> FakeSource {
    let mut source = FakeSource::default();
    for (package, kinds) in &world.runners {
        let words: Vec<&str> = kinds.iter().map(CheckedName::as_str).collect();
        let catalog = json!({ "module": package.as_str(), "vault": { "runs_with": words } });
        source = source.with_catalog(package.as_str(), catalog);
    }
    for (package, field) in &world.fields {
        source = source
            .with_catalog(package.as_str(), json!({ "module": package.as_str() }))
            .with_field(package.as_str(), field.as_str());
    }
    source
}

/// The service on its own thread; dropping it stops the loop and joins the thread.
pub struct WireServer {
    pub dir: PathBuf,
    pub socket: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<io::Result<()>>>,
}

impl WireServer {
    /// A service over the standard world with `flaw` (`ServeFlaw::None` for the real one).
    pub fn start(flaw: ServeFlaw) -> Self {
        Self::start_in(private_dir(), flaw)
    }

    /// The same where management is confirmed by a person who always answers `proves` (a fresh proof for every verb).
    pub fn start_consenting(flaw: ServeFlaw, proves: bool) -> Self {
        Self::start_with_consent(
            private_dir(),
            flaw,
            Some(ProgramFile::new("module:test").unwrap()),
            Some(proves),
            None,
        )
    }

    /// The same where hygiene sees `program` on the other end of every connection (`None` = a stranger).
    pub fn start_seeing(flaw: ServeFlaw, program: Option<ProgramFile>) -> Self {
        Self::start_with(private_dir(), flaw, program)
    }

    /// The same in a folder of the caller's.
    pub fn start_in(dir: PathBuf, flaw: ServeFlaw) -> Self {
        Self::start_with(dir, flaw, Some(ProgramFile::new("module:test").unwrap()))
    }

    fn start_with(dir: PathBuf, flaw: ServeFlaw, program: Option<ProgramFile>) -> Self {
        Self::start_with_consent(dir, flaw, program, None, None)
    }

    /// The same where every door may take at most `max` leases in a window of `window_seconds` (the pace of K-17).
    pub fn start_paced(flaw: ServeFlaw, max: u32, window_seconds: u64) -> Self {
        Self::start_with_consent(
            private_dir(),
            flaw,
            Some(ProgramFile::new("module:test").unwrap()),
            None,
            Some((max, window_seconds)),
        )
    }

    fn start_with_consent(
        dir: PathBuf,
        flaw: ServeFlaw,
        program: Option<ProgramFile>,
        proves: Option<bool>,
        pace: Option<(u32, u64)>,
    ) -> Self {
        let socket = socket_in(&dir);
        let (stop, stopped) = oneshot::channel::<()>();
        let path = socket.clone();
        let join = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let local = tokio::task::LocalSet::new();
            local.block_on(&runtime, async move {
                let world = standard_world();
                let served = super::serve(&world, flaw);
                let consent: Rc<dyn Consent> = match proves {
                    Some(yes) => Rc::new(FreshProof::new(
                        served.core.clone(),
                        Arc::new(ScriptedProof(yes)),
                        ConsentLimits::standard(),
                        Rc::new(served.clock.clone()),
                        Hardened::for_tests(),
                    )),
                    None => Rc::new(NoManagement),
                };
                let wiring = Wiring {
                    core: served.core.clone(),
                    catalog: Rc::new(ReaderLook::standard(
                        source_of(&world),
                        VaultSettings::standard(),
                    )),
                    life: match pace {
                        Some((max, window)) => Rc::new(PacedLife::new(
                            DataLife::standard(),
                            LeaseRate::parse(&format!(
                                "max-leases = {max}\nwindow-seconds = {window}\n"
                            ))
                            .expect("a rate"),
                        )),
                        None => Rc::new(FixedLife(super::LIFE_SECONDS)),
                    },
                    clock: Rc::new(served.clock.clone()),
                    person: contract_person(),
                    hygiene: Rc::new(FixedHygiene(program)),
                    flaws: Flaws::with(flaw),
                    consent,
                    peers: Rc::new(fs_vault_service::peer_watch::Unwatched),
                };
                serve_until(&path, Connections::new(wiring), async move {
                    let _ = stopped.await;
                })
                .await
            })
        });
        Self {
            dir,
            socket,
            stop: Some(stop),
            join: Some(join),
        }
    }

    /// Stop the service and say how its loop ended.
    pub fn outcome(mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.join
            .take()
            .expect("joined once")
            .join()
            .expect("the service thread")
    }

    /// Reach the service (retry until it listens).
    pub async fn connect(&self) -> fs_rpc::Connection<vault::Client> {
        let mut last = None;
        for _ in 0..100 {
            match fs_rpc::connect::<vault::Client>(&self.socket).await {
                Ok(c) => return c,
                Err(e) => last = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the service did not listen: {last:?}");
    }
}

impl Drop for WireServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Run a client test on a fresh runtime and `LocalSet`.
pub fn run<F: Future>(f: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, f)
}

/// The id of entry `n` of the standard world.
pub fn set_id(mut out: secret_id::Builder<'_>, n: u8) {
    let bits = u128::from_be_bytes([n; 16]);
    let mut uuid = out.reborrow().init_id();
    uuid.set_hi(u64::try_from(bits >> 64).unwrap());
    uuid.set_lo(u64::try_from(bits & u128::from(u64::MAX)).unwrap());
}

/// The word of the refusal in an RPC error.
pub fn word_in(error: &capnp::Error) -> String {
    fs_rpc::Problem::from_error(error)
        .map(|p| word_of(&p.problem_type).to_owned())
        .unwrap_or_default()
}

/// The word of a `problem` in an answer; `None` when it is not set.
pub fn word_of_problem(
    p: fs_kernel_interfaces::common_capnp::problem::Reader<'_>,
) -> Option<String> {
    let t = p.get_type().ok()?.to_str().ok()?;
    (!t.is_empty()).then(|| word_of(t).to_owned())
}

/// `introduce`: the access, or the word of the refusal.
pub async fn introduce(
    root: &vault::Client,
    kind: &str,
    package: &str,
    part: &str,
) -> Result<vault_access::Client, String> {
    let mut req = root.introduce_request();
    {
        let mut spec = req.get().init_spec();
        spec.set_kind(kind);
        spec.set_package(package);
        spec.set_part(part);
    }
    let reply = req.send().promise.await.map_err(|e| word_in(&e))?;
    let r = reply.get().map_err(|e| word_in(&e))?;
    if r.has_problem() {
        return Err(word_of_problem(r.get_problem().unwrap()).unwrap_or_default());
    }
    r.get_access().map_err(|e| word_in(&e))
}
