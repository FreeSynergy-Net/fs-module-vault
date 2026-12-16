# Open work – fs-module-vault

These are the open items for this repo.

- [ ] 14.12. `crates/fs-vault` and `crates/fs-vault-keyring`: the git dependencies on `fs-kernel-types` and `fs-kernel-objects` (old revs). after fs-kernel-types/objects are landed under their new names, move this git dependency's `rev` to the landed head or a registry pin.
- [ ] After CN-1 (fs-kernel-connection base): long-lived revocable session leases for userbot ways (`setup-shared`, `setup-system`): the holder sees the session (device, since when, last use), one button revokes it (the kind ends it at the platform, the lease is deleted and never re-used); only the one process of that account opens the lease, the secret never appears in a log, error or crash report (PLAN-cooperation-platforms Revision 9, CONTRACT-connection Rev 2 and kit row 12). Changes: this repo.
- [x] 15.12. `fs-vault` (V4b): the age identity of the sealed values is stored only sealed by the active `Unsealer` (`vault_identity` holds way + sealed bytes); a file with a plain identity is refused (`identity-not-sealed`).
- [x] 15.12. V1 words (RISK-vault M4, D8): README, DESIGN, CHANGELOG say what is true; the release note line is in the README.
- [x] 15.12. V2: crate `fs-vault-envelope` (`ValueEnvelope`, age adapter, conformance kit with mutants).
- [x] 15.12. V3 (`fs-vault`): the repository stores sealed text and a version column, hex column gone; canary test with the outer encryption off; uses `fs-vault-envelope`.
- [x] 15.12. `fs-vault-envelope`: passphrase (scrypt) recipient and identity for V4 (done in `fs-vault-keyring`: `PassphraseUnsealer`, age scrypt, no extra feature); the `Unsealer` registry decides which recipient kinds exist.
- [ ] `fs-vault-envelope`: regenerate `src/sealed_value_capnp.rs` by a tool in fs-tool-release (today: the `regenerate` way of fs-kernel-interfaces, by hand).
- [ ] `fs-vault-envelope`: wipe the Cap'n Proto builder buffers (a zeroizing allocator) so the value is not left in freed memory; today a named honest limit.
- [ ] Before any tag: ONE Opus security review of V2 + V3 + V4 + V5 + V6 with fs-objects `crypto/*` and `turso/encryption.rs` (RISK-vault section 7).
- [x] 16.12.2026 `fs-vault-envelope`, `fs-vault-keyring`: replace the git pin of `fs-kernel-registry` (fs-kernel-interfaces rev b0b3979d, a development pin; the newest tag v0.7.1 lacks the crate) by the registry pin after interfaces 0.7.2 is served (CLAUDE.md section 4b allows dev pins only until the bundled release).
- [ ] `fs-vault-service` (V6): build the active `Unsealer` from the `UnsealProfile` through the `Unsealers` registry and hand it, with a real `Ask` (a prompt or the door), to `open_or_init`; today only tests call it.
- [ ] `fs-vault` (V4b): under the keyring way a lost key store entry makes the identity and the sealed values unrecoverable (no copy in the file, by design); say so in the user text of V6.
- [ ] `fs-vault` (V5 follow-up, V6): `introduce` once per connection resolves the spec in the vault's own catalog read (VA-M5) and fills `AccessKind::resolved(runs_with)`; today only tests and the kit make resolved doors.
- [ ] `fs-vault-service` (V6): put `hygiene::screen` in front of every door decision of a connection (it can only refuse earlier); the question "allow <module> to use '<label>'?" is drawn by the fs-vaults program through the person's host, the yes calls `VaultCore::allow` from a management field with `in_person` (D5, D5b).
- [ ] `fs-vault`, `fs-vault-envelope`, `fs-vault-keyring`: two copies of fs-types are in the graph (git pin ddd9e136 and registry 0.1.13 through fs-kernel-interfaces 0.7.3; no value crosses). When the git pins move to the registry, drop the dependency alias `fs-contract-types` and use `fs-types` only.
- [ ] `fs-vault` (V5): the facade methods still take the door by reference per call; the `Stamped`/stamp-window decorator (`HostVaultAccess`) and lease life come with V6 (D7).
