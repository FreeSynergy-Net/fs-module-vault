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
use fs_kernel_interfaces::vault::{Lease, PendingInput, SecretField, VaultDenied, VaultReason};
use fs_kernel_interfaces::vault_capnp::{
    lease as wire_lease, pending_input as wire_pending, secret_input as wire_input,
};
use fs_kernel_types::Secret;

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
        let (id, pending) = field.submit_pending(value).await.map_err(refused)?;
        let mut out = results.get();
        id_out(&id, out.reborrow().init_id());
        out.set_pending(capnp_rpc::new_client(WirePending::new(pending)));
        Ok(())
    }
}

/// Pattern: Adapter - the cancel of one waiting typed secret, served: held only by the dialog that made it.
pub struct WirePending {
    pending: RefCell<Option<PendingInput>>,
}

impl WirePending {
    /// The capability of `pending`.
    #[must_use]
    pub fn new(pending: PendingInput) -> Self {
        Self {
            pending: RefCell::new(Some(pending)),
        }
    }
}

impl Drop for WirePending {
    /// The release of the capability IS the cancel (advisors, 23.12.): the dialog let go of it, or its connection ended, before any
    /// module claimed the secret. An entry already claimed or cancelled is gone, so this then finds nothing and does nothing.
    fn drop(&mut self) {
        let Some(pending) = self.pending.get_mut().take() else {
            return;
        };
        // The service runs on a `LocalSet`; a drop outside one (a runtime that is going down) has nothing left to cancel for: the
        // entry dies with its connection, or at its expiry, whichever comes first.
        let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tokio::task::spawn_local(async move {
                let _ = pending.cancel().await;
            })
        }));
        drop(spawned);
    }
}

impl wire_pending::Server for WirePending {
    async fn cancel(
        self: CapRc<Self>,
        _: wire_pending::CancelParams,
        mut results: wire_pending::CancelResults,
    ) -> Result<(), capnp::Error> {
        // One use: a second cancel finds nothing and answers the same refusal as a cancel that came too late.
        let taken = self.pending.borrow_mut().take();
        let done = match taken {
            Some(pending) => pending.cancel().await,
            None => Err(VaultDenied::no_access()),
        };
        if let Err(why) = done {
            super::problem::problem_out(why, results.get().init_problem());
        }
        Ok(())
    }
}
