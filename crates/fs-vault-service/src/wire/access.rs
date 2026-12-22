//! The `VaultAccess` capability on the wire: the twelve things an introduced connection may ask.
//!
//! Pattern: Adapter (server object over `Rc<dyn VaultAccess>`) - every method reads its arguments into checked values FIRST (a bad
//! one is `bad-input`), then asks the access, then writes either the answer or the `problem` of the refusal. No decision lives
//! here. The capability lives as long as its connection holds it; dropping it drops the access, and every lease it made ends.

use std::rc::Rc;

use capnp::capability::Rc as CapRc;
use capnp_rpc::new_client;
use fs_kernel_interfaces::vault::{
    AccessName, InputTarget, NewEntry, Purpose, VaultAccess, VaultDenied, VaultReason,
};
use fs_kernel_interfaces::vault_capnp::vault_access as wire;
use fs_kernel_types::{CheckedName, CommandKey, Secret};

use super::convert::{id_in, id_out, meta_out, new_entry_in};
use super::lease::{WireInput, WireLease};
use super::problem::problem_out;
use super::stamp::ServiceStamp;

/// Pattern: Adapter - one introduced access, served.
pub struct WireAccess {
    access: Rc<dyn VaultAccess>,
    stamp: Rc<ServiceStamp>,
}

impl WireAccess {
    /// The capability of `access`, for the connection `stamp` belongs to.
    #[must_use]
    pub fn new(access: Rc<dyn VaultAccess>, stamp: Rc<ServiceStamp>) -> Self {
        Self { access, stamp }
    }
}

fn bad<T: CheckedName>(text: &str) -> Result<T, VaultDenied> {
    T::parse(text).map_err(|_| VaultDenied::because(VaultReason::BadInput))
}

/// The new entry of an `input` call; both target texts empty = for nobody in particular, both set = for that door and command (bound,
/// pending until claimed); one of them alone is `bad-input`.
fn entry(kind: &str, label: &str, door: &str, command: &str) -> Result<NewEntry, VaultDenied> {
    let new = new_entry_in(kind, label)?;
    match (door.is_empty(), command.is_empty()) {
        (true, true) => Ok(new),
        (false, false) => Ok(new.bound_to(InputTarget::new(
            AccessName::parse(door).map_err(|_| VaultDenied::because(VaultReason::BadInput))?,
            CommandKey::parse(command).map_err(|_| VaultDenied::because(VaultReason::BadInput))?,
        ))),
        _ => Err(VaultDenied::because(VaultReason::BadInput)),
    }
}

macro_rules! unit_method {
    ($name:ident, $params:ident, $results:ident, $call:ident) => {
        async fn $name(
            self: CapRc<Self>,
            params: wire::$params,
            mut results: wire::$results,
        ) -> Result<(), capnp::Error> {
            let id = id_in(params.get()?.get_id()?)?;
            let done = self.access.$call(&id, self.stamp.get()).await;
            if let Err(why) = done {
                problem_out(why, results.get().init_problem());
            }
            Ok(())
        }
    };
}

impl wire::Server for WireAccess {
    async fn lease(
        self: CapRc<Self>,
        params: wire::LeaseParams,
        mut results: wire::LeaseResults,
    ) -> Result<(), capnp::Error> {
        let p = params.get()?;
        let id = id_in(p.get_id()?)?;
        let purpose = bad::<Purpose>(p.get_purpose()?.to_str()?);
        let done = match purpose {
            Ok(purpose) => self.access.lease(&id, &purpose, self.stamp.get()).await,
            Err(why) => Err(why),
        };
        match done {
            Ok(lease) => results.get().set_lease(new_client(WireLease::new(lease))),
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn input(
        self: CapRc<Self>,
        params: wire::InputParams,
        mut results: wire::InputResults,
    ) -> Result<(), capnp::Error> {
        let p = params.get()?;
        let made = entry(
            p.get_kind()?.to_str()?,
            p.get_label()?.to_str()?,
            p.get_target_door()?.to_str()?,
            p.get_target_command()?.to_str()?,
        );
        let done = match made {
            Ok(new) => self.access.input(&new, self.stamp.get()).await,
            Err(why) => Err(why),
        };
        match done {
            Ok(field) => results.get().set_field(new_client(WireInput::new(field))),
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn show_once(
        self: CapRc<Self>,
        params: wire::ShowOnceParams,
        mut results: wire::ShowOnceResults,
    ) -> Result<(), capnp::Error> {
        let id = id_in(params.get()?.get_id()?)?;
        match self.access.show_once(&id, self.stamp.get()).await {
            Ok(value) => results.get().set_value(Secret::expose_secret(&value)),
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn generate(
        self: CapRc<Self>,
        params: wire::GenerateParams,
        mut results: wire::GenerateResults,
    ) -> Result<(), capnp::Error> {
        let p = params.get()?;
        let bytes = p.get_bytes();
        let made = entry(p.get_kind()?.to_str()?, p.get_label()?.to_str()?, "", "");
        let done = match made {
            Ok(new) => self.access.generate(&new, bytes, self.stamp.get()).await,
            Err(why) => Err(why),
        };
        match done {
            Ok(id) => id_out(&id, results.get().init_id()),
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn rotate(
        self: CapRc<Self>,
        params: wire::RotateParams,
        mut results: wire::RotateResults,
    ) -> Result<(), capnp::Error> {
        let id = id_in(params.get()?.get_id()?)?;
        match self.access.rotate(&id, self.stamp.get()).await {
            Ok(field) => results.get().set_field(new_client(WireInput::new(field))),
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    unit_method!(confirm, ConfirmParams, ConfirmResults, confirm);
    unit_method!(
        cancel_rotate,
        CancelRotateParams,
        CancelRotateResults,
        cancel_rotate
    );
    unit_method!(disable, DisableParams, DisableResults, disable);
    unit_method!(enable, EnableParams, EnableResults, enable);
    unit_method!(forget, ForgetParams, ForgetResults, forget);

    async fn claim_input(
        self: CapRc<Self>,
        params: wire::ClaimInputParams,
        mut results: wire::ClaimInputResults,
    ) -> Result<(), capnp::Error> {
        let p = params.get()?;
        let id = id_in(p.get_id()?)?;
        // The command key is the host's stamped one; the stamp itself never crosses the socket, so the service stamps it again here.
        let done = match self.stamp.with_command(p.get_command()?.to_str()?) {
            Some(stamped) => self.access.claim_input(&id, &stamped).await,
            None => Err(VaultDenied::because(VaultReason::BadInput)),
        };
        if let Err(why) = done {
            problem_out(why, results.get().init_problem());
        }
        Ok(())
    }

    async fn change_way(
        self: CapRc<Self>,
        _: wire::ChangeWayParams,
        mut results: wire::ChangeWayResults,
    ) -> Result<(), capnp::Error> {
        if let Err(why) = self.access.change_way(self.stamp.get()).await {
            problem_out(why, results.get().init_problem());
        }
        Ok(())
    }

    async fn meta(
        self: CapRc<Self>,
        params: wire::MetaParams,
        mut results: wire::MetaResults,
    ) -> Result<(), capnp::Error> {
        let id = id_in(params.get()?.get_id()?)?;
        match self.access.meta(&id, self.stamp.get()).await {
            Ok(meta) => meta_out(&meta, results.get().init_meta()),
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn list(
        self: CapRc<Self>,
        _: wire::ListParams,
        mut results: wire::ListResults,
    ) -> Result<(), capnp::Error> {
        match self.access.list(self.stamp.get()).await {
            Ok(all) => {
                let count = u32::try_from(all.len()).unwrap_or(0);
                let mut items = results.get().init_items(count);
                for (i, meta) in (0..).zip(&all) {
                    meta_out(meta, items.reborrow().get(i));
                }
            }
            Err(why) => problem_out(why, results.get().init_problem()),
        }
        Ok(())
    }

    async fn allow(
        self: CapRc<Self>,
        params: wire::AllowParams,
        mut results: wire::AllowResults,
    ) -> Result<(), capnp::Error> {
        let p = params.get()?;
        let id = id_in(p.get_id()?)?;
        let name = bad::<AccessName>(p.get_access()?.to_str()?);
        let done = match name {
            Ok(name) => self.access.allow(&id, &name, self.stamp.get()).await,
            Err(why) => Err(why),
        };
        if let Err(why) = done {
            problem_out(why, results.get().init_problem());
        }
        Ok(())
    }
}
