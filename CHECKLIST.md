# Open work – fs-module-vault

These are the open items for this repo.

- [ ] 14.12. `crates/fs-vault` and `crates/fs-vault-keyring`: the git dependencies on `fs-kernel-types` and `fs-kernel-objects` (old revs). after fs-kernel-types/objects are landed under their new names, move this git dependency's `rev` to the landed head or a registry pin.
- [ ] After CN-1 (fs-kernel-connection base): long-lived revocable session leases for userbot ways (`setup-shared`, `setup-system`): the holder sees the session (device, since when, last use), one button revokes it (the kind ends it at the platform, the lease is deleted and never re-used); only the one process of that account opens the lease, the secret never appears in a log, error or crash report (PLAN-cooperation-platforms Revision 9, CONTRACT-connection Rev 2 and kit row 12). Changes: this repo.
- [ ] `fs-vault` (V4): the age identity of the sealed values lives in the table `vault_identity` of the vault file today (inside the outer encryption, next to the ciphertext, so it does not help if the outer layer fails); move it to the key source (`Unsealer`, keyring or passphrase) and delete the table.
- [ ] `fs-vault-envelope`: passphrase (scrypt) recipient and identity for V4; the `Unsealer` registry decides which recipient kinds exist.
- [ ] `fs-vault-envelope`: regenerate `src/sealed_value_capnp.rs` by a tool in fs-tool-release (today: the `regenerate` way of fs-kernel-interfaces, by hand).
- [ ] `fs-vault-envelope`: wipe the Cap'n Proto builder buffers (a zeroizing allocator) so the value is not left in freed memory; today a named honest limit.
- [ ] Before any tag: ONE Opus security review of V2 + V3 + V4 + V6 with fs-objects `crypto/*` and `turso/encryption.rs` (RISK-vault section 7).
