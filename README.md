# FreeSynergy module vault

FreeSynergy module `vault`: the vault for secrets (passwords, API keys, tokens) as a service. Stage 1 is a personal vault: one process per person
and device, values only handed out to programs of the trusted path that the entry allows, every action written to an audit log first.

**Status: first slice (TS-2a), not for end users.** This repository so far holds the crate `fs-vault`, the core without OS dependency and
without capnp: the entry state table (`EntryState`), the policy (`Spec`), `EntryRepository` over an encrypted fs-objects v5 file
(`V5Entries`), the key source trait (`RootKeySource`, `open_or_init`) and the fail-closed audit log (`AuditLog`). The OS keyring adapter
(`fs-vault-keyring`) and the service on fs-rpc (`fs-vault-service`) follow in later slices. See `DESIGN.md`.

Parts built with the help of Claude (Anthropic).
