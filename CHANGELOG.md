# Changelog

Version = tag.

## Unreleased

- TS-2b (worker C3): new crate `fs-vault-keyring` with `OsKeyring`, the `RootKeySource` over keyring-core (Linux Secret Service via zbus pure Rust, Windows Credential Manager). A locked store is an error, never "no key"; `create` never overwrites. Tests against the keyring-core mock store; ignored tests for the real stores. Written with the help of Claude (Anthropic).
- Auf Deutsch: TS-2b (worker C3): neues Crate `fs-vault-keyring` mit `OsKeyring`, der `RootKeySource` über keyring-core (Linux Secret Service, Windows Credential Manager). Ein gesperrter Schlüsselbund ist ein Fehler, nie „kein Schlüssel“; `create` überschreibt nie. Tests gegen den Mock-Store; ignorierte Tests für die echten Stores. Geschrieben mit Hilfe von Claude (Anthropic).
- TS-2a (worker C3): new repository with the workspace scaffold and the crate `fs-vault` (core of the vault: state table, policy, `V5Entries`, `RootKeySource` + `open_or_init`, fail-closed audit, `VaultCore`). `fs-objects` pinned provisionally to `rev 5da30d77` (branch `unreviewed/ts2-pre-open-encrypted`). Written with the help of Claude (Anthropic).
- Auf Deutsch: TS-2a (worker C3): neues Repo mit Workspace-Gerüst und dem Crate `fs-vault` (Kern des Tresors). `fs-objects` vorläufig auf `rev 5da30d77` gepinnt. Geschrieben mit Hilfe von Claude (Anthropic).
- TS-2a fixes: one async mutex per core action (no race over `await`), `Purpose` shape (no hex run, short words), `open_or_init` (`try_exists`, `key-wrong` only for failed decryption, `io` code, key source off the runtime, start lock + `create_new`), `SourceError` re-export. Auf Deutsch: Korrekturen aus dem Review (Race, Purpose, open_or_init, Doku).
- Auf Deutsch: TS-2a-Korrekturen: ein async-Mutex je Kern-Aktion (kein Wettlauf über `await`), Form von `Purpose` (kein Hex-Lauf, kurze Wörter), `open_or_init` mit `try_exists`, eigenem Code `io` und Dateisperre, Schlüsselquelle auf eigenem Thread; Pattern-Zeile an den vier Traits, Hinweis „vorläufiger Pin“ entfernt.
