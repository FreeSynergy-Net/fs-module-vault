//! The root `Vault` of ONE connection: `introduce` once, and `lock`. Every other method of the old root answers `no-access`.
//!
//! Pattern: Proxy (the root) + Null Object (the old value methods) - the root has NO value method: the thirteen old ordinals
//! `@0..@12` except `lock @8` are kept on the wire only because ordinals are never removed, and each answers `no-access`
//! (a `problem` where the method has one, an RPC error with the same word where it has none). The value methods are served
//! only by the `VaultAccess` that `introduce` returns.

// The generated server trait is async; the methods that only refuse have nothing to await.
#![allow(clippy::unused_async_trait_impl)]

use std::rc::Rc;

use capnp::capability::Rc as CapRc;
use capnp_rpc::new_client;
use fs_kernel_interfaces::vault::VaultDenied;
use fs_kernel_interfaces::vault_capnp::vault as wire;

use super::access::WireAccess;
use super::problem::{problem_out, refused};
use super::stamp::ServiceStamp;
use crate::flaw::{Flaws, ServeFlaw};
use crate::root::{ServedRoot, WireSpec};

/// Pattern: Proxy - the root of one connection, served.
pub struct WireRoot {
    root: Rc<ServedRoot>,
    stamp: Rc<ServiceStamp>,
    flaws: Flaws,
}

impl WireRoot {
    /// The root of one connection.
    #[must_use]
    pub fn new(root: Rc<ServedRoot>, stamp: Rc<ServiceStamp>, flaws: Flaws) -> Self {
        Self { root, stamp, flaws }
    }

    /// The answer of every old value method.
    fn none() -> capnp::Error {
        refused(VaultDenied::no_access())
    }
}

/// An old method of the root that has no `problem` in its answer.
macro_rules! old_method {
    ($name:ident, $params:ident, $results:ident) => {
        async fn $name(
            self: CapRc<Self>,
            _: wire::$params,
            _: wire::$results,
        ) -> Result<(), capnp::Error> {
            Err(Self::none())
        }
    };
}

impl wire::Server for WireRoot {
    async fn introduce(
        self: CapRc<Self>,
        params: wire::IntroduceParams,
        mut results: wire::IntroduceResults,
    ) -> Result<(), capnp::Error> {
        let (kind, package, part) = {
            let spec = params.get()?.get_spec()?;
            (
                spec.get_kind()?.to_string()?,
                spec.get_package()?.to_string()?,
                spec.get_part()?.to_string()?,
            )
        };
        let spec = WireSpec {
            kind: &kind,
            package: &package,
            part: &part,
        };
        match self.root.introduce_spec(&spec).await {
            Ok(access) => {
                let served = WireAccess::new(access, self.stamp.clone());
                results.get().set_access(new_client(served));
            }
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn lock(
        self: CapRc<Self>,
        _: wire::LockParams,
        _: wire::LockResults,
    ) -> Result<(), capnp::Error> {
        // Audited, peer-checked and the process ends after the answer (V-M2); never the bare quick lock.
        self.root.lock_audited().await.map_err(refused)
    }

    async fn lease(
        self: CapRc<Self>,
        _: wire::LeaseParams,
        mut results: wire::LeaseResults,
    ) -> Result<(), capnp::Error> {
        problem_out(VaultDenied::no_access(), results.get().init_problem());
        Ok(())
    }

    async fn show_once(
        self: CapRc<Self>,
        _: wire::ShowOnceParams,
        mut results: wire::ShowOnceResults,
    ) -> Result<(), capnp::Error> {
        problem_out(VaultDenied::no_access(), results.get().init_problem());
        Ok(())
    }

    async fn confirm(
        self: CapRc<Self>,
        _: wire::ConfirmParams,
        mut results: wire::ConfirmResults,
    ) -> Result<(), capnp::Error> {
        problem_out(VaultDenied::no_access(), results.get().init_problem());
        Ok(())
    }

    async fn list(
        self: CapRc<Self>,
        _: wire::ListParams,
        mut results: wire::ListResults,
    ) -> Result<(), capnp::Error> {
        // MUTANT (feature `testing` only; `ServeFlaw::None` in a service build): a value method served on the root.
        if self.flaws.has(ServeFlaw::ValueMethodOnRoot) {
            results.get().init_items(0);
            return Ok(());
        }
        Err(Self::none())
    }

    old_method!(input, InputParams, InputResults);
    old_method!(generate, GenerateParams, GenerateResults);
    old_method!(rotate, RotateParams, RotateResults);
    old_method!(disable, DisableParams, DisableResults);
    old_method!(enable, EnableParams, EnableResults);
    old_method!(forget, ForgetParams, ForgetResults);
    old_method!(meta, MetaParams, MetaResults);
    old_method!(cancel_rotate, CancelRotateParams, CancelRotateResults);
}
