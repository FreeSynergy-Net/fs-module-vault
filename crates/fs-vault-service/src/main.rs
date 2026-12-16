//! The program `fs-vault-service`: a placeholder. The service operation (facade, leases, serve) comes with TS-2c-b.
//!
//! Pattern: Facade – one call; today it only says clearly that this build does not serve.

fn main() {
    eprintln!(
        "fs-vault-service: this build is the base of the vault service (hygiene of the peer program file, hardening, error codes); \
         it does not serve yet, nothing was started"
    );
    std::process::exit(2);
}
