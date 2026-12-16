# FreeSynergy module vault

FreeSynergy module `vault`: a store for secrets (passwords, API keys, tokens) as a service. Stage 1 is a personal vault: one process per person
and device, values handed out only to doors the person agreed to for that entry (a door is a form field or a runner module given by the host, never a program file), every action written to an audit log first.

**What this is and is not.** The vault keeps values away from programs that do not ask for them and from AI helpers that run as another user. A program of the same operating-system user can introduce itself as any access the installed catalogs declare, including the vault's own management field, give itself consent and read the values; the vault is no border between programs of one user.

**Release note: working version, only lightly tested, may change; no border between programs of one OS user.** Do not put real passwords in it yet.

**Status: first slices (TS-2a, TS-2b), not for end users.** This repository so far holds the crate `fs-vault`, the core without OS dependency and
without capnp: the entry state table (`EntryState`), the policy (`Spec`), `EntryRepository` over an encrypted fs-objects v5 file
(`V5Entries`), the key source trait (`RootKeySource`, `open_or_init`) and the fail-closed audit log (`AuditLog`). The crate `fs-vault-keyring` (TS-2b) holds `OsKeyring`, the `RootKeySource` over the keyring of the system via keyring-core
(Linux: Secret Service via zbus, pure Rust; Windows: Credential Manager, DPAPI per Windows user; macOS is not in stage 1). The service on
fs-rpc (`fs-vault-service`) follows in a later slice. See `DESIGN.md`.

Parts built with the help of Claude (Anthropic).

Auf Deutsch: Das Crate `fs-vault-keyring` (TS-2b) liefert `OsKeyring`, die `RootKeySource` über den Schlüsselbund des Systems (keyring-core;
Linux: Secret Service, Windows: Credential Manager je Windows-Benutzer; macOS nicht in Stufe 1). Ein geschlossener oder nicht erreichbarer
Schlüsselbund ist immer ein Fehler, nie „kein Schlüssel“. Die Datei gegen einen echten Secret Service ist noch nicht belegt (siehe `DESIGN.md`).
