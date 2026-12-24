# Threats of the vault, per part and per kind

Written 22/23.12.2026 by the AI helper of the vault repo (Claude, c4) from the joint cut `CUT-vault-on-object-layer.md` (§4, §5) and the repo's own tests. English. This file is the threat model (V1 of the cut); the floors below are the rows of the conformance kit: each row names the test that proves it TODAY (native vault) or says `MISSING` (a card in `CHECKLIST.md`). The hosted vault must pass the same rows (Strangler Fig): a row is stated in words of the contract, never of the implementation.

## Assets and attackers

Assets: the plaintext value; the root key and the way the vault opens; the existence, label, kind and use counts of an entry; the allow list (which doors may use what); the audit trail.

Attackers: another person on the device; a same-user program (outside the threat model for plaintext, but it must never find a SHORTCUT: no prompt spoofing, no door that skips consent); an AI seat, a bot seat, a module seat, a run no person started; a hostile or broken module that declares access through the catalog; a memory or disk reader; a looping caller that spams prompts.

## Floors (rows of the kit)

| Row | Floor | Proved today by | State |
|---|---|---|---|
| K-01 | A seat that is not the owner's own person (AI, bot, module, a run no person started) gets not even existence: list, count, get, update, delete, restore and purge answer exactly what a missing entry answers | the host side decorator rows of the interfaces kit (K4/K5/K13, `HostVaultAccess`); `wire_serve.rs` `t1_every_old_root_value_method_answers_no_access` for the root | PARTIAL: no row yet for count/existence through the hosted words (card V1) |
| K-02 | The words clone, merge, link, archive, export, share (and any word that copies a value) do not exist on any vault kind; a sheet cannot un-refuse them | none (the hosted kinds do not exist yet) | MISSING (V2/H4) |
| K-03 | A sealed vault answers `vault-closed` for every word, also list, count and existence | `open_with_mock.rs`, `start_open.rs` (nothing opens without the unseal), `serve_own.rs` | PARTIAL |
| K-04 | No value, label or username in any log line, error text, page, revision or feed | `canary_trace.rs` `no_log_line_at_trace_carries_the_value`, `no_value_out.rs`, `audit_first.rs` `refusals_are_audited_with_their_code_and_no_value`, `errors.rs` | value and LABEL covered (`canary_trace.rs`, second life with a label canary); username MISSING (no such field native yet) |
| K-05 | Delete then restore keeps the value sealed under the same binding; after Forget nothing readable is left in THIS file (the tombstone is id-only, K-19) | `lifecycle.rs` `wipe_leaves_neither_value_nor_pending`, `races.rs` forget rows, `sealed_values.rs` | PARTIAL: value and tombstone are covered (K-19 built); the freed cell limit of K-09 R2 stays |
| K-06 | The value never enters through a generic write word, only through the typed-input/claim path | `typed_secret.rs`, `wire_typed_secret.rs` | covered (both on main) |
| K-07 | A lease is single use, bound to door and command, and ends with its life | `wire_serve.rs` `a_runner_leases_through_its_access_once`, `typed_secret` claim-once rows | covered |
| K-08 | A kind sheet that weakens a floor is refused at load | none | MISSING (V2/V3) |
| K-09 | Per-entry data keys: a value is sealed under its own key wrapped by the root key; Forget destroys the wrapped key, so the value cannot be read from THIS file after the Forget (a whole-file copy made BEFORE the Forget still holds the wrapped key and stays openable with the root key: honest limit); the deleted wrapped-key row is overwritten (secure_delete, WAL checkpoint TRUNCATE, vacuum) and the decrypted pages, freelist and WAL show no old wrapped-key bytes (MOVED after the first tag, 23.12.2026, advisors 3 + 4 on 4a5127e2: the README names the limit; V1 card, owner c4) | `sealed_values.rs` covers the binding, not a per-entry key | PARTLY (23.12.2026): each value has its own wrapped key (`tests/entry_keys.rs`, `sealed_values.rs`); R2 is PARTLY met: the log is truncated before and after the delete (`erase_after_forget.rs`); the freed cell in the MAIN file keeps the old wrapped key (the engine has no secure_delete, its VACUUM is an experimental switch of fs-objects); R5 (re-wrap on change_way) is built as the rotation, see K-18; no value of an earlier shape exists (no migration, a file of an earlier shape is set aside); the freed cell of a deleted row in the MAIN file keeps its old bytes (the engine has no secure_delete), and the old file of a rotation is freed, not wiped (card before V1: compaction by copy with an overwrite) |
| K-10 | An unanswered, wrong or timed-out unseal prompt leaves the file byte for byte as it was; the next start asks again | `start_open.rs` `an_unanswered_unseal_prompt_leaves_the_vault_locked_and_the_next_start_asks_again` | covered (wrong answer byte check: card) |
| K-11 | A prompt that ignores its timeout is ended with everything it started; a refused door makes no prompt | `fake_pinentry.rs` rows, `consent_prompt.rs` `a_door_that_may_not_forget_makes_nobody_type_a_password` | covered; the by-hand run with a real pinentry is open |
| K-12 | A person-started command only may trigger the restart that prompts; a growing wait follows a wrong, cancelled or timed-out prompt (limits as data with a floor) | none (the starter side) | MISSING (card, starter) |
| K-13 | A non-owner seat gets NotFound EVEN WHILE SEALED, never `vault-closed` (the sealed state is not an oracle for existence; cut §9 M3) | none | MISSING |
| K-14 | No search index, notification, export or plaintext backup of vault data exists (cut §4.4); the vault file is only ever backed up sealed | none (a negative: a test over the file system and the module's declared words) | MISSING |
| K-15 | A secret argument through the host is refused for shared words and natives, and filter or sort on a secret field is refused (the oracle; joint H3) | none (host words do not exist yet) | MISSING (H3) |
| K-16 | Disable and Enable are person-started with the lease cooldown; use counts are owner-only (cut §9 K1/K2) | `races.rs` disable/forget rows (the ORDER of the two only); the person-started cooldown and owner-only use counts have no row | PARTLY: order covered, cooldown and counts MISSING |
| K-17 | Reveal, lease and show-once have a rate limit and a cooldown floor no profile can lower (cut §4.7) | `consent_limits.rs`, `consent.rs` (proof prompts only) | covered for leases: `lease_rate.rs` (data `lease-rate.toml`, floors in code, per door name), `wire_serve.rs` `a_door_over_its_lease_pace_hears_not_yet_even_on_a_new_connection`; reveal/show-once rate: PARTIAL (proof prompts only) |
| K-18 | `change_way` is a ROTATION of the whole pair: a new identity and a new file key sealed by the NEW password, every row copied into a new `vault.db.new` (row MACs checked and made again, the entry keys wrapped to the new identity), swapped in under a lock-out of the running core, and the process ends after the answer. A leaked old password opens nothing of the new pair. LIMIT: the OLD file is freed, not wiped, and a copy of it made before stays openable by the old password; the old key copies in memory are freed only by the process end | `rotation_core.rs`, `rotation_commit_guards.rs`, `rotation_settle.rs`, `lockout_drop.rs`, `wire_change_way_real.rs` (the real socket, end to end) | PARTLY: the re-key is built; the overwrite of the old file is OPEN (card before V1) |
| K-19 | Forget leaves no label: at most an ID-ONLY tombstone (id, state Forgotten, forgotten-at); NO label, NO kind word, NO purpose, NO counts (joint final 23.12.) | `lifecycle.rs` `wipe_leaves_neither_value_nor_pending` (label, kind word, doors, rotation mark gone) | MET for the live file; the tombstone keeps id, state, created, owner id, owner kind and owner mark (needed for the ownership checks); the freed cells of the old row stay until compaction by copy (K-09 R2 limit) |
| K-20 | Describe never says whether a person has records of a facet kind (no count, no "empty") | none | MISSING (H-item, hosted words) |
| K-21 | After Forget the record's undo units, revisions and any tombstone data beyond the id are gone too: undo finds nothing and the file has no old label (an undo unit holds the previous metadata); undo of a write never restores a value (facet cut rows 8/9) | `lifecycle.rs` `wipe_leaves_neither_value_nor_pending` | MET by construction today: the vault keeps no undo units or revisions (tables.rs head: no history, no change feed, no undo); the day the facets add them, this row turns red-first and the erase joins the Forget |
| K-22 | No expiry notice exists in V1. Later, at most an opt-in, label-free (no label, no kind word, no id), LOCAL notice made by the vault itself, never through an outside channel (mail, chat, push) and never through a Notifying channel; the detail only inside the unsealed vault (Advisor 2; Advisor 1 allows a label-free notice to the owner: they settle the difference) | none (the notice does not exist) | not built (a card, not a V1 row) |
| K-23 | The allow list, entry states and kind properties cannot be forged through the vault file by a program of the same OS user (Opus review M2.1) | H3b: every row has a MAC under the vault identity (HKDF per table, db id, schema, row id, every column), the entry's MAC binds the digest of its children (doors, properties, value row), each read and each change verifies first (`row_guard.rs`, tests `row_macs.rs`, compaction row: a tampered row stops a rotation) | PARTLY: closed under the PASSWORD way (the file key and the identity are sealed by the password in `vault.key`: no read of the labels, no MAC without it); NOT closed under the keyring way (both sit in the OS keyring, same user) |
| K-24 | The password prompt is not started under a program-chosen environment and cannot be traced while the person types (review M4.1, M4.2) | `clean_env.rs` unit rows (environment cleared, fixed `PATH`) | PARTLY: environment closed; ptrace of the prompt and `LD_PRELOAD` at service start named as limits, card: refuse management when `ptrace_scope` is 0 or `LD_PRELOAD`/`LD_AUDIT` is set (user decision); TERMINAL (tty/curses flavour, `tty.rs`): the prompt is told ONLY the service's own terminal (stdin is a terminal, owned by the user the service runs as, name from `ttyname`, shape `/dev/pts/N` or `/dev/ttyN`, plain type), and only when no window system is in the environment; a GUI flavour keeps its own process group and the group kill. LIMITS: the program then shares the foreground group of that terminal, so a Ctrl-C there also reaches the service; a curses prompt starts no helper (without its own group a helper would not be ended); the program opens the terminal again by its name, so the name is re-resolved (same user only); terminal mode after a deadline end is checked by hand once (card) |
| K-25 | A file or an entry put back in an OLDER state (rollback or replay) | none yet: the MACs carry no time. WHAT STAYS: a consistent older copy of a whole entry (entry row and its children), a page within one generation, or of db and `vault.key` together verifies, and it can bring back a REVOKED access (a deleted door row) or the `active` state of an entry that was disabled. Nothing in the docs may claim that a revoke is rollback-proof | OPEN, accepted for the FIRST pre-V1 tag only (Advisor 3 + 4, 24.12.): before V1, or before anything relies on revocation, a counter of security-relevant writes (revoke, disable, forget, erase, rotate) goes into the sealed record in `vault.key` and into a MAC'd db meta row, written in the same step; db below record = refused. A consistent rollback of both files stays a named limit (needs an outside monotonic store) |
| K-26 | A cut or edited audit log (`vault_audit` has no MAC) | none | OPEN cards: the log as a hash chain (each line carries the hash of the line before); the MAC key per generation (generation in the HKDF info); a damaged row reported once to the person as an activity line without detail |

## The rows by facet (FINAL 23.12.: `CUT-vault-on-object-layer.md` §10; five facets, OwnerOnly is a later card)

Facets are abstract kind sheets that only set existing knobs; each ships ONE conformance kit that every extending kind must pass. `vault.entry` = Secret (which extends Sensitive + Forgettable) + PersonsOnly. The rows are written implementation-agnostic, so they become the facet kits.

| Facet | Meaning | Rows |
|---|---|---|
| Sensitive | labels and metadata hidden from every seat but the owner's own in-person connection; never in logs, errors, feeds, notifications, search, export, backup | K-03, K-04, K-14, K-16 (use counts), K-20, K-22 |
| PersonsOnly (the strategy's NoAi) | an AI, bot, module or unstamped-run seat gets NotFound for every word, even while sealed | K-01, K-13 |
| Forgettable | forget is a real erase: per-entry data keys (a required store capability), the wrapped key destroyed, no label left, the undo units purged | K-05, K-09, K-18, K-19, K-21 |
| Secret (extends Sensitive + Forgettable) | a value the host never stores or serves; typed input only; leases; refused words | K-02, K-06, K-07, K-15, K-17 |
| HumanOnly | the words it names need a person in person (never a run) | K-12, K-16, K-17 |

## Honest limit

In-memory zeroizing is not provable by a test. The types that hold a secret are named (`Secret<T>` of fs-types, `Passphrase` of fs-vault-envelope, `SecretString` in the pinentry session, the typed-input entries of `core_input.rs`); each wipes on drop and none implements `Debug` with its content. A memory reader on a running process (same user: ptrace, `/proc/<pid>/mem`, a core dump) is OUT of scope (also not wiped: the wire `material` result buffer and the Cap'n Proto message copies, review C4.4, beside the age buffers); the vault service hardens against dumps where the system allows it (`is_hardened`), nothing more.

## Per part

| Part | Asset | Attacker | What must hold |
|---|---|---|---|
| entry metadata | existence, label, kind, counts | another person, AI/bot seat, a module | K-01, K-04 (labels are sensitive), K-03 |
| value | the plaintext | all of the above, a memory reader | never in the host, never a String copy, zeroized, sealed under its binding (K-05, K-09) |
| unseal | the root key | a prompt spoofer, a looping caller | K-10, K-11, K-12 |
| typed input | the text a person types | the receiving module, an AI | the SecretSink musts M1-M4 (joint 23.12.), K-06 |
| lease | one use of a value | a replaying module | K-07 |

## Per entry kind

The base `vault.entry` and the kinds below are data (sheets) in the hosted shape; every kind only ADDS fields and never lowers a floor.

- `password` (username, url): the url is compared with the asking door's declared target, never "any"; username is as sensitive as the label.
- `api-key` (service, scope): single-use lease bound to door and command; rotate and confirm stay native.
- `ssh-key` (host): the private key should only SIGN (a signer object, stage 2); until then lease to the one allowed door; no show-once through a run.
- `token` (expiry): the vault enforces the expiry, never the module; no extension by update.
- `card` (holder, last digits): holder and digits are sensitive like labels.
- `note`: size cap as data; never indexed or searched; same floors.
- later folders, tags, attachments: names and member lists leak like labels; nothing shared; an attachment is a sealed value of its own, never previewed.

A hosted door must refuse, beyond today's native door: a read by any seat that is not the owner's own in-person connection; every word of K-02 (answered as "unknown command"); a write of the `value` field through a generic word; a read that would make the host hold plaintext; a restore or purge of an entry already crypto-erased; any reach to the vault file except by the vault binary; a kind that declares a weaker word list than the base.
