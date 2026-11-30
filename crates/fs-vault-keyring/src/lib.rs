//! `OsKeyring`: the `RootKeySource` of the vault over the keyring of the system.
//!
//! Pattern: Adapter – keyring-core mit dem Store des Systems hinter `RootKeySource`; genau EIN Eintrag je Person und
//! Gerät (der Schlüssel der Tresor-Datei). No keyring logic of our own: `keyring-core` does the work, the store of
//! the system (Secret Service on Linux, Credential Manager on Windows) holds the bytes.

mod keyring;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

pub use keyring::OsKeyring;
