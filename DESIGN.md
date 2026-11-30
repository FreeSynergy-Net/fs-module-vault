# Design of fs-vault (TS-2a)

- Pattern first: every trait and type names its pattern in its first doc line (State, Specification, Repository, Strategy, Observer, Facade).
- `open_or_init` has one table: no file + no key = make both; no file + key = use it; file + no key = `key-missing` (never a new key over an
  existing file); plain file + key = `file-not-encrypted`; wrong key = `key-wrong`; right key = open.
- Audit first: the core decides, writes the audit line, and only then acts. If the line cannot be written, the action did not happen.
- Values are opaque bytes in `fs_types::Secret`. They are stored as lower-case hex text in `vault_value` (the v5 layer allows blobs only in
  `object_original.bytes`) and never pass the change log. The file is encrypted (AES-256-GCM, Turso page encryption); page 1 stays plain (engine rule).
- Honest limits: copies in `turso::Value` rows, the hex text read from a row, the engine's own key copy and page cache are not wiped by us.
  The service ends its process on `lock` (a later slice). `forget` is logical now; the bytes are gone physically after the next key run.
- Pins: `fs-objects` is pinned PROVISIONALLY to the branch `unreviewed/ts2-pre-open-encrypted` (rev 5da30d77); it moves to the main head when it has landed.
