# Design of fs-vault (TS-2a) and fs-vault-keyring (TS-2b)

- Pattern first: every trait and type names its pattern in its first doc line (State, Specification, Repository, Strategy, Observer, Facade).
- `open_or_init` has one table (plus the start lock: `busy`): no file + no key = make both; no file + key = use it; file + no key = `key-missing` (never a new key over an
  existing file); plain file + key = `file-not-encrypted`; wrong key = `key-wrong`; right key = open.
- Audit first: the core decides, writes the audit line, and only then acts. If the line cannot be written, the action did not happen.
- Values are opaque bytes in `fs_types::Secret`. They are stored as lower-case hex text in `vault_value` (the v5 layer allows blobs only in
  `object_original.bytes`) and never pass the change log. The file is encrypted (AES-256-GCM, Turso page encryption); page 1 stays plain (engine rule).
- Honest limits: copies in `turso::Value` rows, the hex text read from a row, the engine's own key copy and page cache are not wiped by us.
  The service ends its process on `lock` (a later slice). `forget` is logical now; the bytes are gone physically after the next key run.

## fs-vault-keyring (TS-2b)

- `OsKeyring` is an Adapter: keyring-core `Entry` in an explicit store (no global default store), exactly one entry per person and device: service `net.freesynergy.vault`, user = IRI of the person (from `KeyAccount`). No keyring logic of our own.
- `fetch`: no entry = `Ok(None)`; locked, unreachable or any other failure = `Err(Unavailable)`, NEVER `None` (else `open_or_init` would make a new key and lose the file). `create`: refuses when an entry exists, never overwrites. keyring-core has no "create only" call, so this is check-then-write: two writers at the very same moment are not excluded by the keyring itself; the start lock of `open_or_init` (held as long as the `VaultCore`) excludes a second vault start on the same file.
- Error texts are fixed by kind; the text of the store is not copied and no key byte or length is in any text. A stored value that is not 32 bytes is `Malformed`.
- Bytes from `get_secret` (a `Vec`) go into `fs_types::Secret` at once and are wiped when it drops; the copy inside `RootKey` is wiped by fs-objects. Copies inside keyring-core, zbus and the system service are not reachable (not wiped).
- Linux: zbus-secret-service-keyring-store 1.0.1 (feature `rt-tokio-crypto-rust`: no libdbus, no openssl). The Secret Service has, to our knowledge, no rule per program: any program of the same user can ask for the entry [not verified]. Windows: windows-native-keyring-store 1.1.0, Credential Manager, DPAPI per Windows user (same limit). macOS: not in stage 1 (no runner to test it); `OsKeyring::new` answers `Unavailable` there.
- Tests: `mock_store.rs`, `open_with_mock.rs` and `drop_off_runtime.rs` run everywhere against `keyring_core::mock`. `secret_service.rs` and `windows_cred.rs` are `#[ignore]` (need a real store) and are not part of the CI gate.
- Pins: `fs-objects` rev 5da30d77 (main, TS-2-pre: `Store::open_encrypted`); `fs-types` rev ddd9e136.

## fs-vault corrections (TS-2a fixes)

- One action at a time: every public `VaultCore` action takes one async mutex for its whole run (check, audit, act), so overlapping calls
  cannot undo `forget` or hand out a value after a `disable`. Overlap of two processes is excluded by the start lock below, which now lives as long as the `VaultCore` (one core per file).
- Start lock: `open_or_init` takes a file lock (`vault.db.lock`, `std::fs::File::try_lock`: flock on Unix, LockFileEx on Windows) and hands it out inside `Opened`; `VaultCore::holding` takes it over, so the lock lives as long as the core. A second start (same or other process) waits at most 30 s (`open_or_init_within` sets the cap) and then answers `busy`; nothing is changed and no key is made. The wait is a poll on a plain thread: no timer of the async runtime is needed (a runtime without a time driver would panic). Loose end for TS-2c: a core that is never built from `Opened` (`V5Entries` is public) is not covered; the service builds exactly one core.
- `open_or_init` fetches or makes the key and opens the file under that lock; the file is claimed with `create_new`. The key source is called on its own thread, never on the runtime (the OS keyring blocks).
- `Purpose` is a naming contract (1-3 dotted words, no 16-digit hex run), not proof: a very short lower-case word would pass. Never pass a value.
- Open errors: only a failed decryption is `key-wrong`; the lock held too long is `busy`; I/O is `io`; every other engine message is `store`. Never offer a new key for those. Note: AES-GCM cannot tell a wrong key from damaged encrypted pages, so a damaged file with the right key also reports `key-wrong`; no path offers a new key for an existing file.

## fs-vault-keyring: drop rule, locked store, real test (TS-2b drop fix)

- Drop rule: `OsKeyring` is an Adapter with an RAII guard. Its `Drop` releases the store on a thread of its own (no async runtime) and joins it. Reason: the zbus proxies inside the Linux store call `block_on` when they drop; on a Tokio thread that panics ("Cannot start a runtime from within a runtime"), and the panic inside a destructor aborts the process (rc=134). A panic in the drop thread is swallowed; if no thread can be started the drop runs in place under `catch_unwind`. The `RootKeySource` signature is unchanged. Calls of `fetch`/`create` still block (zbus) and must stay off the runtime thread: `open_or_init` already does that on its own thread.
- Nuance, locked store: gnome-keyring answers a lookup of a MISSING entry with an empty result, also while the collection is locked, so `fetch` gives `Ok(None)` there (measured, M3). A caller must not read `None` as "no key" without trying `create`: `create` is an error while the store is locked (nothing written). `open_or_init` does it right. The mock cannot show this (it either fails or says `NoEntry`), so there is no mock test; the real store is the only evidence.
- Tests: `drop_off_runtime.rs` (mock behind a probe store: drop on a current-thread and a multi-thread runtime, drop on a plain thread, a panicking store). `secret_service_runtime.rs` (`#[ignore]`): `open_or_init` and the drop on the runtime against a real gnome-keyring. Run it only on a private bus, never on a user session:
  `env -i PATH=/usr/bin:/bin HOME=$H XDG_RUNTIME_DIR=$X XDG_DATA_HOME=$H/.local/share dbus-run-session -- sh -c 'printf pw | gnome-keyring-daemon --unlock --components=secrets --daemonize; <test binary> --ignored'` with `$X` an empty 0700 directory and `$H` an empty directory of your own (build the binary first with `cargo test -p fs-vault-keyring --no-run`).
- Windows: `windows_cred.rs` is `#[ignore]`. The reusable `_windows-check.yml` (fs-release @704cdb32) has no input for extra test arguments (only packages, features, clippy-extra, no-fail-fast; inputs are checked against a word pattern), so the test does not run in CI. Card for fs-release: add an input for `-- --ignored` (or a second test step); until then run it by hand on Windows.
