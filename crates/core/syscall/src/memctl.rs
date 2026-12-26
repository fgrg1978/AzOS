// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When reclaim may drop a volatile MemObj. The `Cap<Shm>` stays in the caller's table.
//! With `MM_RECLAIM_OFF` the object is never purged.

use azos_abi::cap::CapPerms;
use azos_abi::invoke::CLASS_CTL;
use azos_devif::memctl::VolatileMem;
use azos_devif::{outcome, Cap as WireCap, Out};
use azos_caps::cap::{targets, Cap, CapError, CapTarget};
use azos_ipc::memobj::{memobj_set_volatile_ref, MemObjError};

use crate::invoke::class_op;
use crate::khost::Caller;

pub struct Server(pub Caller);

impl Server {
    /// Endpoint `WRITE`, then the caller's `READ` on the `Cap<Shm>`, then the caller owns a volatile object.
    fn set(&self, mem: WireCap<VolatileMem>, volatile: bool) -> Out<bool> {
        if let Err(e) = self.0.gate::<bool>(CapPerms::WRITE) {
            return e;
        }
        let tid = self.0.tid;
        let Ok(handle) = crate::caps::open_handle(tid, mem.raw() as u64) else { return Out::err(outcome::BAD_ARGUMENT) };
        let cap: Cap<targets::Shm> = Cap::from_raw(handle);
        let r = match azos_caps::cap_store::with_table(tid, |t| t.get_op(cap, CapPerms::READ, class_op(<targets::Shm as CapTarget>::TYPE, CLASS_CTL))) {
            Some(Ok(r)) => r,
            Some(Err(e)) => {
                crate::handlers::note_typed_denial_for(tid, <targets::Shm as CapTarget>::TYPE, e);
                return Out::err(match e {
                    CapError::MissingPerms | CapError::Contained | CapError::Spent => outcome::DENIED,
                    _ => outcome::BAD_ARGUMENT,
                });
            }
            None => return Out::err(outcome::BAD_ARGUMENT),
        };
        // The process owns the object, not the thread.
        let owner = azos_sched::group::proc_tid(tid);
        match memobj_set_volatile_ref(owner, r, volatile) {
            Ok(purged) => {
                if volatile && !purged {
                    if let Some(b) = azos_sched::domain::budget(azos_sched::domain_of_tid(tid)) {
                        b.forget_dry();
                    }
                }
                Out::ok(purged)
            }
            Err(MemObjError::Cap(_)) => {
                self.0.deny(CapPerms::WRITE);
                Out::err(outcome::DENIED)
            }
            Err(_) => Out::err(outcome::BAD_ARGUMENT),
        }
    }
}

impl azos_devif::MemCtl for Server {
    fn set_volatile(&mut self, mem: WireCap<VolatileMem>) -> Out<bool> {
        self.set(mem, true)
    }

    fn set_nonvolatile(&mut self, mem: WireCap<VolatileMem>) -> Out<bool> {
        self.set(mem, false)
    }
}
