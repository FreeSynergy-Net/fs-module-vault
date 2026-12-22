//! The stamp the served access is handed and ignores.
//!
//! Pattern: Null Object (a stamp that claims the least) - `VaultAccess` methods take the `&Stamped` of the door of the HOST
//! process, which is never on the wire (review R1). The service has none to give, and `ServedAccess` does not read it; the host
//! Decorator `HostVaultAccess` answers everything that needs a stamp before the call crosses the socket. So this stamp says only
//! what the system measured on the connection (the user id) and claims a BOT without a run: never "a person", never in person.
//! If a later change made the service read a stamp, this one would fail closed on every rule that needs a person.

use fs_kernel_interfaces::module::{Actor, Caller, Context};
use fs_kernel_interfaces::object::{Command, Stamped};
use fs_kernel_interfaces::vault::StampClock;
use fs_kernel_types::{CheckedName, CommandKey, KindName, PersonRef};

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

    /// The same stamp for the command `key` the host stamped (the claim of a typed secret names the command it is for). `None` for a
    /// text that is no command key.
    #[must_use]
    pub fn with_command(&self, key: &str) -> Option<Stamped> {
        let key = CommandKey::parse(key).ok()?;
        let command = Command::new(KindName::parse("Entry").ok()?, "Update", &key);
        Some(command.stamped_by_connection(self.stamped.who().clone(), self.stamped.at()))
    }

    /// The stamp.
    #[must_use]
    pub fn get(&self) -> &Stamped {
        &self.stamped
    }
}
