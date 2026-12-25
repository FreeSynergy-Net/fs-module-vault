# Key map of the vault (one page, for the reviewers)

Every key the vault has, where it lives, what protects it, and what it protects. No key of our own cipher or format: age v1 (post-quantum recipients), HKDF/HMAC with SHA-256, the engine's page encryption.

| Key | Made by | Lives in | Protected by | Protects |
|---|---|---|---|---|
| **Vault password** | the person | in their head; typed at the service's own prompt (`PinentryAsk`), wiped after use (`Passphrase` is zeroizing) | - | the identity (the passphrase way) |
| **Way** (`passphrase`; the OS keyring way exists in code and is NOT selectable in the shipped build) | `Unsealers::standard` | the word is public in `vault.key` line 2 and again INSIDE the sealed record; the two are compared | - | which unsealer opens the identity |
| **Identity** (age pq identity, `VaultIdentity`) | `ValueSeal::generate` at create or at a rotation | `vault.key` line 3, sealed by the way: age scrypt recipient, work factor `log_n` between 16 (floor in code) and 22 (ceiling), data of the profile; under the keyring way: an OS keyring entry (a second service name, never the file key's) | the password (KDF floor above) | the record, every entry key (as the root recipient), every row MAC key |
| **Record** (`KeyRecord`) | `ValueSeal::seal_record` | `vault.key` line 4, age-sealed TO the identity; plaintext layout fixed, exact length: schema u16, way word (u8 length), db id 16 bytes, generation u64, file key 32 bytes | the identity (AEAD: a changed byte is refused) | the file key, the db binding |
| **File key** (32 random bytes, `RootKey::random`, OS randomness) | create and every rotation | only inside the record; in memory as `VaultFileKey` while the db is open | the record | all pages of `vault.db`: handed to the engine through fs-objects as a key declared `Cipher::Aes256Gcm`; the engine runs AES-256-GCM with a RANDOM 96-bit nonce per page write and EMPTY associated data, so a page is bound neither to its number nor to its file (THREATS X4; turso_core 0.8.3 `storage/encryption.rs`) |
| **Entry key** (one age pq identity per entry, `EntryKey::generate`) | the first write of an entry, and again at a rotation | the table `vault_value` columns `wrapped` and `pending_wrapped`, hex text | wrapped = age-sealed to the identity's recipient, bound to `Binding {entry id, write version}` | that entry's value (and its pending value of a rotation) |
| **Value** | the person types it, or the vault makes it (OS randomness) | `vault_value.sealed`, `.pending`, hex text | age-sealed to the ENTRY's own recipient, plaintext = canonical Cap'n Proto `SealedValue {binding, value}`; the reader compares the binding in the header with the row (id and version) | itself |
| **Row MAC key** (one per table) | `RowMacKey::derive`: HKDF-SHA256, salt `fs-vault-row-mac/1`, input the identity text, info `table:<name>` | in memory only, wiped on drop | the identity | `vault_entry` (+ digest of its children), `vault_allowed`, `vault_value`, `vault_entry_props`, `vault_audit` (the chain): HMAC-SHA256 over db id hash, `ROW_SCHEMA` (1), table, row id and EVERY other column with a type tag and a length |
| **Record counter MAC** | `RecordCounter::make`: the same row MAC (HKDF label `record-counter`), over the db id hash, `vault.key` schema 2, the generation and the count | line 5 of `vault.key`, rewritten after every counted db commit | the identity (no KDF run per write) | the count of security-relevant writes against a rolled-back db or an older `vault.key` |
| **Counter row** (`vault_counter`) | `RowGuard::counter_bump`: the row MAC over the count, the audit end and the digest (SHA-256 over the entry rows in id order: length-prefixed id and MAC) | one row in the db | the table MAC key | an older entry set, a cut audit end |
| **Audit chain** | `StoreAudit` | `vault_audit` columns `seq`, `prev`, `mac` | the table's MAC key; each line carries the MAC of the line before | the order and content of the log |

## Generations and what moves when
- **db binding** (`vault_binding`, slot `db`): hash of the db id and a generation counter; the record names the same id and generation, compared before any vault row is read. The MAC key does NOT contain the generation (a card: MAC key per generation).
- **Rotation (`change_way`)**: a new identity, a new file key, a new db (generation + 1); every row is copied, the audit chain is verified first and made again, every entry key is REWRAPPED (unwrapped with the old identity and wrapped to the new one; the entry key itself is NOT made again: `compaction.rs` `rewrap_value_row`), every row MAC is made again; swap by rename under a lock-out of the running core; the old file is freed, not wiped (named limit).
- **Forget**: the wrapped entry key row is destroyed (id-only tombstone stays); the freed cell may keep old bytes until a compaction by copy (named limit, K-09).

## Nonce sources and associated data
- age: its own random file key and nonce per message; the vault passes NO associated data (age has none): the binding sits INSIDE the plaintext and is compared after opening (X2).
- engine pages: AES-256-GCM, a random 96-bit nonce for every page write, EMPTY associated data (turso_core 0.8.3 `storage/encryption.rs` lines 301-311 and 940-943): a page is bound neither to its number nor to its file, so a page of the same file key can be swapped for another one (the row MACs and the counter, not the engine, catch that). Nonce budget: a random 96-bit nonce is safe for about 2^32 page writes under ONE file key (NIST SP 800-38D); the file key is made again at every create and every rotation, and the count of counted writes is the vault's own `writes` (K-25), so the budget is watched there (a card names the check).
- MACs: deterministic HMAC, no nonce; the row id and table are part of the input.

## What a rotation does not change (named limit)
Because the entry keys are rewrapped, not regenerated, an old `vault.key` with its old password and a copy of the old db still opens every value that has not been changed since the rotation: a rotation protects against the NEW file from the old password, not against an old copy of both. A value that must be safe against such a copy is rotated (`rotate` makes a new entry key with the new value).

## Files
`vault.db` (engine-encrypted), `vault.key` (five lines: `fs-vault-key 2`, way word, hex of the sealed identity, hex of the sealed record, the write count with its MAC; max 16 KiB, one answer for any other shape; a file of the first shape is refused, never migrated), `vault.key.new` and `vault.db.new` (a create or rotation in progress, settled by the next open), `vault.db.lock` (the start lock). File format words: magic `fs-vault-key 2`, record schema u16, `ROW_SCHEMA` 1, domain `vault` of the engine.

## Not covered (named limits)
Cutting the last audit lines and a consistent whole-file rollback (the K-25 counter); the old file after a rotation and a forgotten key's freed cell; the keyring way against a program of the same user; ptrace of a client that holds a lease. See THREATS.md.
