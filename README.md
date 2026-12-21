# FreeSynergy module vault

FreeSynergy module `vault`: a store for secrets (passwords, API keys, tokens) as a service. Stage 1 is a personal vault: one process per person
and device, values handed out only to doors the person agreed to for that entry (a door is a form field or a runner module given by the host, never a program file), every action written to an audit log first.

**What this is and is not.** The vault keeps values away from programs that do not ask for them and from AI helpers that run as another user. Consent and management ask your vault password every time (the operating system's own login check is planned, not built; under the OS keyring way and on Windows, management is absent, not open). The honest limit stays: a program of the same operating-system user can introduce itself as any access the installed catalogs declare, and the vault does not close reading what is already open (a client that holds a lease, the vault file under the keyring way, a debugger of the same user); the vault is no border between programs of one user.

**Release note: working version, only lightly tested, may change; no border between programs of one OS user.** Do not put real passwords in it yet.

**Status: pre-release, not for end users.** Nothing is tagged, packaged or served yet; the service binary composes and serves, but it refuses every introduction until the catalog read command `vault-facts` exists, and it was never tried with a real keyring or prompt (see `CHECKLIST.md`). The workspace holds `fs-vault` (core: entry state, policy, doors, sealed repository, audit), `fs-vault-envelope` (the one envelope of a value, age v1), `fs-vault-keyring` (the ways to open the vault's own identity: passphrase by default, OS keyring selectable) and `fs-vault-service` (the wire service on fs-rpc, hygiene of the peer program file, process hardening). Management and consent ask for a fresh proof (the vault password, through the service's own prompt; the OS login later) every time: `allow`, `forget`, `rotate`, `disable`, `enable` and `show_once` run only with it, in a hardened process over the passphrase way (Linux today). `change_way` has no wire method yet. See `DESIGN.md`.

Parts built with the help of Claude (Anthropic).
