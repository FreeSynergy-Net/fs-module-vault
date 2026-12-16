//! The program `fs-vault-service`: the wire loop is built (`wire::serve_until`, `wire::run_service`), the opening of the vault is not.
//!
//! Pattern: Facade – one call; it says clearly why this build still starts nothing: a vault is opened with the active unseal way
//! of the unseal profile and a way to ask the person (CHECKLIST), and without it there is no core to serve. Nothing is faked.

fn main() {
    eprintln!(
        "fs-vault-service: the socket loop is built, but this build cannot open the vault yet (the active unseal way and the way to \
         ask the person are not wired); nothing was started"
    );
    std::process::exit(2);
}
