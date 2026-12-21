//! The program `fs-vault-service`: composes the parts (`program::serve`) and serves on the socket of the person until a stop signal.
//!
//! Pattern: Facade – one call; the exit code is 0 after a clean stop and 2 with a reason code on stderr (never a value) otherwise.

fn main() {
    std::process::exit(fs_vault_service::program::run());
}
