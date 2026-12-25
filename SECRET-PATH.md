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

## Material (the one place a value leaves)
8. `VaultCore::material(&Lease)` (`core_read.rs`): ONE core turn; `guarded` checks everything AGAIN (a `disable` or `forget` in between gives nothing); `V5Entries::value` (`store_v5.rs`): `RowGuard::verify` of the entry's rows (a damaged row refuses), read of the row, `ValueSeal::open_entry`: entry key unwrapped with the identity (`EntryKey::unwrap`, binding compared), value opened (`AgeEnvelope::open`, `header::decode` compares the binding with the row's id and version).
9. The service hands it to the caller in `wire/lease.rs` (`material`, around line 48): one call, then the lease releases itself.

## Out and wiped
10. The caller's connection receives the bytes; in the vault the `Value` is dropped (zeroized) when the answer is built. The Cap'n Proto scratch, the passphrase and the age identity are wiped on drop (the age identity by the age crate; `ValueSeal::wipe` is deliberately not built: the locked-out core forgets its seal until the process ends).
11. **Show once** (`core_manage.rs::show_once`) is not served over the wire yet (the service answers no-access); the typed secret never goes through a generic write word.

## Where the value is NOT
Not in a log line, an error text, a page of the change log (the vault has none), a feed, a revision, the audit table (no value, no label), the metadata reads (`meta`, `list`), or the settings. Tests: `canary_trace.rs`, `no_value_out.rs`, `errors.rs`, `audit_first.rs`.

## Honest limits on this path
A client that holds a lease or the returned bytes keeps them; the same OS user can read a process's memory where the system allows ptrace (the service itself is made not dumpable); a deleted value can stay in free pages and the log until a compaction by copy.
