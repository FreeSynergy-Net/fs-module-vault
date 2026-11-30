# Design of fs-vault (TS-2a) and fs-vault-keyring (TS-2b)

- Pattern first: every trait and type names its pattern in its first doc line (State, Specification, Repository, Strategy, Observer, Facade).
- `open_or_init` has one table: no file + no key = make both; no file + key = use it; file + no key = `key-missing` (never a new key over an
  existing file); plain file + key = `file-not-encrypted`; wrong key = `key-wrong`; right key = open.
- Audit first: the core decides, writes the audit line, and only then acts. If the line cannot be written, the action did not happen.
- Values are opaque bytes in `fs_types::Secret`. They are stored as lower-case hex text in `vault_value` (the v5 layer allows blobs only in
  `object_original.bytes`) and never pass the change log. The file is encrypted (AES-256-GCM, Turso page encryption); page 1 stays plain (engine rule).
- Honest limits: copies in `turso::Value` rows, the hex text read from a row, the engine's own key copy and page cache are not wiped by us.
  The service ends its process on `lock` (a later slice). `forget` is logical now; the bytes are gone physically after the next key run.
- Pins: `fs-objects` is pinned PROVISIONALLY to the branch `unreviewed/ts2-pre-open-encrypted` (rev 5da30d77); it moves to the main head when it has landed.

## fs-vault-keyring (TS-2b)

- `OsKeyring` is an Adapter: keyring-core `Entry` in an explicit store (no global default store), exactly one entry per person and device: service `net.freesynergy.vault`, user = IRI of the person (from `KeyAccount`). No keyring logic of our own.
- `fetch`: no entry = `Ok(None)`; locked, unreachable or any other failure = `Err(Unavailable)`, NEVER `None` (else `open_or_init` would make a new key and lose the file). `create`: refuses when an entry exists, never overwrites. keyring-core has no "create only" call, so this is check-then-write: two writers at the very same moment are not excluded (one vault process per person and device).
- Error texts are fixed by kind; the text of the store is not copied and no key byte or length is in any text. A stored value that is not 32 bytes is `Malformed`.
- Bytes from `get_secret` (a `Vec`) go into `fs_types::Secret` at once and are wiped when it drops; the copy inside `RootKey` is wiped by fs-objects. Copies inside keyring-core, zbus and the system service are not reachable (not wiped).
- Linux: zbus-secret-service-keyring-store 1.0.1 (feature `rt-tokio-crypto-rust`: no libdbus, no openssl). The Secret Service has, to our knowledge, no rule per program: any program of the same user can ask for the entry [not verified]. Windows: windows-native-keyring-store 1.1.0, Credential Manager, DPAPI per Windows user (same limit). macOS: not in stage 1 (no runner to test it); `OsKeyring::new` answers `Unavailable` there.
- Tests: `mock_store.rs` and `open_with_mock.rs` run everywhere against `keyring_core::mock`. `secret_service.rs` and `windows_cred.rs` are `#[ignore]` (need a real store) and are not part of the CI gate.
