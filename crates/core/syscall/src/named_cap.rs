// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Finds the endpoint by name, not by rights or slot, so two grants with the same rights stay distinct.
//! A row that grants a right the task does not hold fails closed. "No grant" is not "nothing was asked".

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;

/// Does `p` hold every right of `need` and none of `deny`?
fn fits(p: CapPerms, need: CapPerms, deny: CapPerms) -> bool {
    p.contains(need) && p.bits() & deny.bits() == 0
}

/// The host key of the interface a kernel-hosted endpoint is called by (`i2c`, `gpio`).
fn interface(name: &[u8]) -> Option<u16> {
    core::str::from_utf8(name).ok().and_then(azos_devif::by_name).map(|i| i.key)
}

/// `tid`'s lowest-slot capability whose rights fit `need` and `deny`, on the live endpoint called `name`; with none, on the
/// interface called `name` that the kernel hosts, whichever of its resources the row grants.
pub fn held(tid: u32, name: &[u8], need: CapPerms, deny: CapPerms) -> Option<CapHandle> {
    first(tid, need, deny, |r| azos_ipc::endpoint::ref_is_named(r, name)).or_else(|| {
        let key = interface(name)?;
        first(tid, need, deny, |r| azos_ipc::endpoint::host_key_of_ref(r) == Some(key))
    })
}

fn first(tid: u32, need: CapPerms, deny: CapPerms, is: impl Fn(u32) -> bool) -> Option<CapHandle> {
    let want = |_: u32, _: u32, p: CapPerms| fits(p, need, deny);
    (0..)
        .map_while(|k| azos_caps::cap_store::with_table(tid, |t| t.handles_where(ty::ENDPOINT, want).nth(k)).flatten())
        .find(|&h| {
            azos_caps::cap_store::with_table(tid, |t| if t.is_void(h) { None } else { t.peek_raw(h).map(|(_, _, r)| r) })
                .flatten()
                .is_some_and(&is)
        })
}

/// Does topology row `row` grant a right on `endpoint.<name>`, or on the kernel-hosted interface `name`, that fits
/// `need` and `deny`, one the seeding does not withhold on purpose
/// (`builder::login_call_withheld`: the login right of a console no user is
/// enrolled on)?
pub fn row_grants(row: Option<usize>, name: &[u8], need: CapPerms, deny: CapPerms) -> bool {
    let Some(topo) = azos_topology::get() else { return false };
    let Some(task) = row.and_then(|r| topo.tasks().get(r)) else { return false };
    let key = interface(name);
    topo.caps_of(task).iter().any(|c| {
        c.kind == azos_abi::cap::CapKind::Endpoint
            && (azos_topology::types::endpoint_target(c) == Some(name)
                || key.is_some() && azos_devif::parse_target(c.target.as_str()).map(|(i, _)| i.key) == key)
            && fits(c.grant_perms(), need, deny)
            && !azos_topology::builder::login_call_withheld(c, topo.logins().len())
    })
}

/// The answer to `CAP_INFO_ENDPOINT` for `tid`, seeded from `row`: its
/// handle; `NotFound` when the row grants no such right; `CapStale` when it
/// grants one and `tid` holds none.
pub fn lookup(tid: u32, row: Option<usize>, name: &[u8], need: CapPerms, deny: CapPerms) -> Result<CapHandle, Status> {
    if let Some(h) = held(tid, name, need, deny) {
        return Ok(h);
    }
    Err(if row_grants(row, name, need, deny) { Status::CapStale } else { Status::NotFound })
}

/// `SYS_CAP_INFO` with `CAP_INFO_ENDPOINT`: `name_ptr`/`len` the endpoint's
/// name (without `endpoint.`), `masks` the rights wanted (bits 0..8) and
/// refused (bits 8..16).
pub(crate) fn sys_lookup(name_ptr: u64, len: u64, masks: u64) -> i64 {
    let len = len as usize;
    if len == 0 || len > azos_ipc::endpoint::ENDPOINT_NAME_MAX || masks >> 16 != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let mut name = [0u8; azos_ipc::endpoint::ENDPOINT_NAME_MAX];
    if let Err(e) = azos_sched::UserSlice::<u8>::new(name_ptr, len).read_into(&mut name[..len]) {
        return e.to_syscall_ret();
    }
    let (need, deny) = (CapPerms::from_bits_truncate(masks as u8), CapPerms::from_bits_truncate((masks >> 8) as u8));
    let me = azos_sched::current_task_tid();
    let row = crate::seed_row::row_of(me);
    match azos_caps::cap_store::found(me, || lookup(me, row, &name[..len], need, deny)) {
        Ok(h) => crate::caps::seal_ret(me, h),
        Err(e) => e.to_syscall_ret(),
    }
}
