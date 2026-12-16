//! The two one-use capabilities on the wire: the `Lease` (one value, once) and the `SecretInput` (one value in, once).
//!
//! Pattern: Adapter (server objects over the contract's `Lease` and `SecretField`, which are consumed by their one use). The
//! object holds the contract value in an `Option`: the first use takes it, a second finds it empty and is refused; dropping the
//! server object (the client let go of the capability, or the connection ended) drops the value, and a `Lease` dropped unused
//! releases itself. The value leaves the vault in exactly one place: `material`.

// The generated server trait is async; the methods that only refuse have nothing to await.
#![allow(clippy::unused_async_trait_impl)]

use std::cell::RefCell;

use capnp::capability::Rc as CapRc;
use fs_contract_types::Secret;
use fs_kernel_interfaces::vault::{Lease, SecretField, VaultDenied, VaultReason};
use fs_kernel_interfaces::vault_capnp::{lease as wire_lease, secret_input as wire_input};

use super::convert::id_out;
use super::problem::refused;

/// Pattern: Adapter - one lease, served.
pub struct WireLease {
    lease: RefCell<Option<Lease>>,
}

impl WireLease {
    /// The capability of `lease`.
    #[must_use]
    pub fn new(lease: Lease) -> Self {
        Self {
            lease: RefCell::new(Some(lease)),
        }
    }
}

impl wire_lease::Server for WireLease {
    async fn material(
        self: CapRc<Self>,
        _: wire_lease::MaterialParams,
        mut results: wire_lease::MaterialResults,
    ) -> Result<(), capnp::Error> {
        let taken = self.lease.borrow_mut().take();
        let Some(lease) = taken else {
            return Err(refused(VaultDenied::because(VaultReason::LeaseUsed)));
        };
        let value = lease.material().await.map_err(refused)?;
        results.get().set_value(Secret::expose_secret(&value));
        Ok(())
    }

    async fn release(
        self: CapRc<Self>,
        _: wire_lease::ReleaseParams,
        _: wire_lease::ReleaseResults,
    ) -> Result<(), capnp::Error> {
        drop(self.lease.borrow_mut().take());
        Ok(())
    }
}

/// Pattern: Adapter - one secret field, served.
pub struct WireInput {
    field: RefCell<Option<SecretField>>,
}

impl WireInput {
    /// The capability of `field`.
    #[must_use]
    pub fn new(field: SecretField) -> Self {
        Self {
            field: RefCell::new(Some(field)),
        }
    }
}

impl wire_input::Server for WireInput {
    async fn submit(
        self: CapRc<Self>,
        params: wire_input::SubmitParams,
        mut results: wire_input::SubmitResults,
    ) -> Result<(), capnp::Error> {
        let value = Secret::new(params.get()?.get_value()?.to_vec());
        let taken = self.field.borrow_mut().take();
        let Some(field) = taken else {
            return Err(refused(VaultDenied::because(VaultReason::BadInput)));
        };
        let id = field.submit(value).await.map_err(refused)?;
        id_out(&id, results.get().init_id());
        Ok(())
    }
}
