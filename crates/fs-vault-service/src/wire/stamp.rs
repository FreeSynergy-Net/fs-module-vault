//! The stamp the served access is handed and ignores.
//!
//! Pattern: Null Object (a stamp that claims the least) - `VaultAccess` methods take the `&Stamped` of the door of the HOST
//! process, which is never on the wire (review R1). The service has none to give, and `ServedAccess` does not read it; the host
//! Decorator `HostVaultAccess` answers everything that needs a stamp before the call crosses the socket. So this stamp says only
//! what the system measured on the connection (the user id) and claims a BOT without a run: never "a person", never in person.
//! If a later change made the service read a stamp, this one would fail closed on every rule that needs a person.

use fs_contract_types::{CheckedName, CommandKey, KindName, PersonRef};
use fs_kernel_interfaces::module::{Actor, Caller, Context};
use fs_kernel_interfaces::object::{Command, Stamped};
use fs_kernel_interfaces::vault::StampClock;

/// Pattern: Factory - the stamp of one connection, made once, from what the system measured.
pub struct ServiceStamp {
    stamped: Stamped,
}

impl ServiceStamp {
    /// The stamp of a connection of the system user `system_id` (and `system_name` where the system tells it).
    ///
    /// # Panics
    /// Never: the two fixed words are checked by a test.
    #[must_use]
    pub fn of_connection(
        system_id: &str,
        system_name: Option<&str>,
        person: PersonRef,
        clock: &dyn StampClock,
    ) -> Self {
        let caller = Caller::Connection {
            system_id: system_id.to_owned(),
            system_name: system_name.map(str::to_owned),
        };
        let who = Context::from_connection(caller, Actor::Bot, person);
        let command = Command::new(
            KindName::parse("Entry").expect("a kind name"),
            "Update",
            &CommandKey::parse("vault.use").expect("a command key"),
        );
        Self {
            stamped: command.stamped_by_connection(who, clock.now()),
        }
    }

    /// The stamp.
    #[must_use]
    pub fn get(&self) -> &Stamped {
        &self.stamped
    }
}
