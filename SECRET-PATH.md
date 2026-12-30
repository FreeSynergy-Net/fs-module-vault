# The path of a secret (one page, for the reviewers)

Where a secret value is, in order, with the function that holds it. A value is always a `Secret<Vec<u8>>` (zeroized on drop, never printed, never in an error).

## In
1. **Typed by the person for a module**: a dialog types it; `PendingInput` holds it in the SERVICE's memory only (never in the file, never listed), bound to the receiving door and command; `claim_input` (wire `claim.rs`) takes it once.
2. **Typed into an entry by a management field**: `VaultCore::input` / `submit` (`core.rs`, `core_manage.rs`). **Made by the vault**: `VaultCore::generate_of` (OS randomness).
3. A rotation's new value waits as `pending` until `confirm` (`core_manage.rs`).

## Seal
4. `V5Entries::insert` -> `insert_rows` (`store_insert.rs`) -> `ValueSeal::seal_entry` (`seal/entry.rs`): a NEW `EntryKey`, the value age-sealed to the entry's recipient under `Binding {id, version}` (`AgeEnvelope::seal`, plaintext by `header::encode`, canonical Cap'n Proto built in a scratch buffer that is zeroized on drop), the entry key wrapped to the identity's recipient (`EntryKey::wrap`).
5. The audit line goes FIRST (`VaultCore::gate` -> `StoreAudit::before`, chained in its own write transaction); then the rows in ONE write transaction (`Store::begin` = BEGIN IMMEDIATE); `RowGuard::seal` writes the MACs after the change, in the same transaction.

## Store
6. `vault_value.sealed` / `.wrapped` as hex text (and `.pending`, `.pending_wrapped`), in a page the engine encrypts with the file key. The entry row, the doors and the properties are rows under the same MAC set.

## Lease (no value moves)
7. `VaultCore::lease` (`core_read.rs`): the door's power, consent (`vault_allowed`), state, purpose coupling, the pace of the door (service `lease_rate.rs`); the audit line first. It returns `Lease {id, door, purpose}`: no value.

## Material (a value leaves here and by show-once, 11)
8. `VaultCore::material(&Lease)` (`core_read.rs`): ONE core turn; `guarded` looks at the state of the entry and the entry rows AGAIN (a `disable` or `forget` in between gives nothing); the catalog grant of a bound-door entry is NOT looked at again here (it is at the lease: `served.rs` `still_granted`); `V5Entries::value` (`store_v5.rs`): `RowGuard::verify` of the entry's rows (a damaged row refuses), read of the row, `ValueSeal::open_entry`: entry key unwrapped with the identity (`EntryKey::unwrap`, binding compared), value opened (`AgeEnvelope::open`, `header::decode` compares the binding with the row's id and version).
9. The service hands it to the caller in `wire/lease.rs` (`material`, around line 48): one call, then the lease releases itself.

## Out and wiped
10. The caller's connection receives the bytes; in the vault the `Value` is dropped (zeroized) when the answer is built. The Cap'n Proto scratch, the passphrase and the age identity are wiped on drop (the age identity by the age crate; `ValueSeal::wipe` is deliberately not built: the locked-out core forgets its seal until the process ends).
11. **Show once** (`core_manage.rs::show_once`, served in `served.rs` `show_once`): refused before any prompt unless the door is the management field or its name is on the entry (it made it, or the person agreed it: `policy.rs` `ShowScope`); a paced call; a fresh proof of the person that names what is shown; the entry is marked shown FIRST, then the value is read and handed to the caller once. This is the second place a value leaves the vault. The typed secret never goes through a generic write word.

## A signing key (crate `fs-vault-sign`, a library; no service word yet)
12. **In**: `VaultSigner::import_signing_key` takes the armored key and the passphrase over (`Secret`, `Passphrase`), builds `KeyMaterial` in ONE reserved, zeroizing buffer, makes a test signature through the operator (`import.rs` `key_check`) and seals it through `SealedKeySource::seal_key` (a new `EntryKey`, the value sealed to it, the entry key wrapped to the identity).
13. **Use**: `VaultSigner::sign` checks the purpose, the size and the hour first; `SealedKeySource::open_key` unwraps the entry key, opens the value, checks the layout and makes the operator's `SigningKey` (two copies of the texts into its zeroizing wrappers); the `SignClaim` that holds it is dropped right after `OpenPgpSign::decide`. Only the signature, the fingerprint and the audit record (no key, no data) leave.

## Where the value is NOT
Not in a log line, an error text, a page of the change log (the vault has none), a feed, a revision, the audit table (no value, no label), the metadata reads (`meta`, `list`), or the settings. Tests: `canary_trace.rs`, `no_value_out.rs`, `errors.rs`, `audit_first.rs`.

## Honest limits on this path
A client that holds a lease or the returned bytes keeps them; the same OS user can read a process's memory where the system allows ptrace (the service itself is made not dumpable); a deleted value can stay in free pages and the log until a compaction by copy.
