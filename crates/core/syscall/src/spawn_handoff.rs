// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Endpoint entries move. Call right only, badged, no `READ`. The child keeps the spawner's place in the warrant tree.
//! Only a row's `receives` list accepts one. `Warrant::STAMPED` stays on every copy, so a seeded badge is not handed on.

use azos_abi::cap::{ty, CapHandle, CapPerms, CapType};
use azos_abi::error::Status;
use azos_abi::ushell::{role_set, Move, Role, RoleEntry, SPAWN_MAX_MOVES, STARTUP_ROLES};


pub const HANDED_RIGHTS: CapPerms = CapPerms::WRITE;

/// `CapKind` for anything but an endpoint. `CapPerms` without `WRITE` and `TRANSFER`, with `READ`, unbadged, or stamped.
pub fn check_held(kind: CapType, held: CapPerms, badge: u32, stamped: bool) -> Result<(), Status> {
    if kind != ty::ENDPOINT {
        return Err(Status::CapKind);
    }
    if !held.contains(CapPerms::WRITE) || !held.contains(CapPerms::TRANSFER) || held.contains(CapPerms::READ) {
        return Err(Status::CapPerms);
    }
    if badge == 0 || stamped {
        return Err(Status::CapPerms);
    }
    Ok(())
}

/// `Ok(false)` leaves an offer with the caller. `Denied` refuses a required one.
pub fn row_decision(received: bool, offered: bool) -> Result<bool, Status> {
    match (received, offered) {
        (true, _) => Ok(true),
        (false, true) => Ok(false),
        (false, false) => Err(Status::Denied),
    }
}


pub fn row_receives(row: Option<usize>, resource: u32) -> bool {
    let Some(topo) = azos_topology::get() else { return false };
    let Some(task) = row.and_then(|r| topo.tasks().get(r)) else { return false };
    topo.receives_of(task).iter().any(|n| azos_ipc::endpoint::ref_is_named(resource, n.as_bytes()))
}

/// A directory goes only where a signed row says. Canary `lend-without-row-optin-canary`: any row.
pub fn row_receives_dir(row: Option<usize>) -> bool {
    if cfg!(feature = "lend-without-row-optin-canary") {
        return true;
    }
    let Some(topo) = azos_topology::get() else { return false };
    row.and_then(|r| topo.tasks().get(r)).is_some_and(|t| t.receives_dir)
}

/// A refusal leaves the caller's table as it was. The badge and warrant place travel.
pub fn hand(caller: u32, child: u32, handle: CapHandle) -> Result<CapHandle, azos_caps::cap::CapError> {
    let mut x = azos_caps::cap_store::CapXfer::new(handle, false);
    x.rights = Some(HANDED_RIGHTS);
    let mut out = [CapHandle::from_raw(0); 1];
    azos_caps::cap_store::move_caps(caller, child, &[x], true, &mut out).map(|_| out[0])
}

/// Destroyed, not returned. Returned, it would be a WRITE-only copy under a handle the caller was never told.
pub fn drop_handed(child: u32, moved: CapHandle) {
    let _ = azos_caps::cap_store::delete_moved(child, moved);
}

/// Unbadged call right. A badged copy the owner lent is not the owner's client.
pub fn holds_client_right(tid: u32, owner: u32) -> bool {
    let call = |_: u32, badge: u32, p: CapPerms| badge == 0 && p.contains(CapPerms::WRITE);
    (0..).map_while(|k| azos_caps::cap_store::with_table(tid, |t| t.handles_where(ty::ENDPOINT, call).nth(k)).flatten())
        .any(|h| azos_ipc::endpoint::endpoint_dest_for(tid, h.as_raw()) == Ok(owner))
}


fn pipe_end_of_role(role: Role) -> u8 {
    if role.reads() { azos_ipc::memobj::PIPE_END_READ } else { azos_ipc::memobj::PIPE_END_WRITE }
}

#[derive(Clone, Copy)]
pub struct Moving {
    pub handle: u32,
    pub kind: CapType,
    pub rights: CapPerms,
    pub resource: u32,
    /// 0 until the move lands.
    pub moved: u32,
    pub ends: u8,
    pub offered: bool,
    /// Offered, and the row does not receive it. The child starts without the role.
    pub skipped: bool,
    pub landed: bool,
    /// Minted by the spawner. The kernel moves it. No descriptor, no owner.
    pub tree: bool,
}

const NOT_MOVING: Moving = Moving {
    handle: 0, kind: CapType::NULL, rights: CapPerms::NONE, resource: 0, moved: 0, ends: 0, offered: false,
    skipped: false, landed: false, tree: false,
};

/// Only `Role::Dir`, and only a directory the spawner minted. A tree its row granted is the row's.
fn dir_entry(role: Role, handle: u32, held: CapPerms, resource: u32, perms: u32) -> Result<Moving, Status> {
    if role != Role::Dir {
        return Err(Status::CapKind);
    }
    if !azos_caps::file_cap::is_minted_resource(resource) && !cfg!(feature = "lend-seeded-dir-canary") {
        return Err(Status::CapPerms);
    }
    let want = if perms == 0 { held } else { CapPerms::from_bits_truncate(perms as u8) };
    if !held.contains(want) {
        return Err(Status::CapPerms);
    }
    Ok(Moving { handle, kind: ty::FILE, rights: want, resource, tree: true, ..NOT_MOVING })
}


#[derive(Clone, Copy)]
struct Slot {
    role: Role,
    shape: u8,
    moving: usize,
}


pub struct Plan {
    pub moving: [Moving; SPAWN_MAX_MOVES],
    pub n: usize,
    console: bool,
    slots: [Slot; SPAWN_MAX_MOVES],
    nslots: usize,
}

/// The whole list, before anything moves. A descriptor may repeat as two roles with the same rights. An endpoint may not.
pub fn plan(me: u32, moves: &[Move]) -> Result<Plan, Status> {
    const NO_SLOT: Slot = Slot { role: Role::Console, shape: 0, moving: 0 };
    let mut p = Plan { moving: [NOT_MOVING; SPAWN_MAX_MOVES], n: 0, console: false, slots: [NO_SLOT; SPAWN_MAX_MOVES], nslots: 0 };
    for m in moves {
        let Some(role) = m.role() else { return Err(Status::Invalid) };
        if role == Role::Console {
            p.console = true;
            continue;
        }
        let slot = |moving: usize| Slot { role, shape: m.shape, moving };
        if let Some(i) = p.moving[..p.n].iter().position(|x| x.handle == m.handle) {
            if m.is_endpoint() || p.moving[i].kind == ty::ENDPOINT || p.moving[i].tree {
                return Err(Status::Invalid);
            }
            let want = if m.perms == 0 {
                p.moving[i].rights
            } else {
                CapPerms::from_bits_truncate(m.perms as u8).union(CapPerms::DELEGATE)
            };
            if want != p.moving[i].rights {
                return Err(Status::Invalid);
            }
            p.slots[p.nslots] = slot(i);
            p.nslots += 1;
            p.moving[i].ends |= pipe_end_of_role(role);
            continue;
        }
        let h = CapHandle::from_raw(m.handle);
        let peek = azos_caps::cap_store::with_table(me, |t| t.peek_raw(h)).flatten();
        let Some((kind, held, resource)) = peek else { return Err(Status::CapStale) };
        let entry = if m.is_endpoint() {
            let (badge, stamped) = azos_caps::cap_store::with_table(me, |t| {
                let stamped = t.warrant_of(h).map_or(true, |w| w.flags & azos_caps::cap::Warrant::STAMPED != 0);
                (t.ext_of(h).map_or(0, |e| e.badge), stamped)
            })
            .unwrap_or((0, true));
            check_held(kind, held, badge, stamped)?;
            Moving { handle: m.handle, kind, rights: HANDED_RIGHTS, resource, offered: m.offered(), ..NOT_MOVING }
        } else if kind == ty::FILE && azos_caps::file_cap::is_tree_resource(resource) {
            dir_entry(role, m.handle, held, resource, m.perms)?
        } else {
            match kind {
                ty::SHM => {}
                ty::FILE => {}
                _ => return Err(Status::CapKind),
            }
            if role == Role::Dir {
                return Err(Status::CapKind);
            }
            let want = if m.perms == 0 {
                held
            } else {
                CapPerms::from_bits_truncate(m.perms as u8).union(CapPerms::DELEGATE)
            };
            let needs = if kind == ty::SHM { CapPerms::DELEGATE } else { CapPerms::TRANSFER };
            if !held.contains(needs) || !held.contains(want) {
                return Err(Status::CapPerms);
            }
            Moving { handle: m.handle, kind, rights: want, resource, ends: pipe_end_of_role(role), ..NOT_MOVING }
        };
        p.moving[p.n] = entry;
        p.slots[p.nslots] = slot(p.n);
        p.nslots += 1;
        p.n += 1;
    }
    Ok(p)
}

impl Plan {
    pub fn decide_rows(&mut self, row: Option<usize>) -> Result<(), Status> {
        // A directory is never offered, so a row that does not receive one refuses the spawn.
        if self.moving[..self.n].iter().any(|m| m.tree) && !row_receives_dir(row) {
            return Err(Status::Denied);
        }
        for mv in self.moving[..self.n].iter_mut().filter(|m| m.kind == ty::ENDPOINT) {
            mv.skipped = !row_decision(row_receives(row, mv.resource), mv.offered)?;
        }
        Ok(())
    }

    /// Endpoints last, so a later failure can only be another endpoint. Skipped entries are absent.
    pub fn order(&self) -> ([usize; SPAWN_MAX_MOVES], usize) {
        let mut o = [0usize; SPAWN_MAX_MOVES];
        let mut k = 0;
        for last in [false, true] {
            for (i, m) in self.moving[..self.n].iter().enumerate() {
                if (m.kind == ty::ENDPOINT) == last && !m.skipped {
                    o[k] = i;
                    k += 1;
                }
            }
        }
        (o, k)
    }

    /// Last first. A pipe's copy drops in the child. `me` never lost its own. A second undo does nothing.
    pub fn undo(&mut self, me: u32, ctid: u32) {
        let (order, n) = self.order();
        for &i in order[..n].iter().rev() {
            let m = self.moving[i];
            if m.moved == 0 {
                continue;
            }
            let h = CapHandle::from_raw(m.moved);
            match m.kind {
                ty::ENDPOINT => drop_handed(ctid, h),
                ty::SHM => {
                    let _ = azos_caps::cap_store::with_table(ctid, |t| t.delete_raw(h));
                    azos_ipc::memobj::memobj_pipe_drop_all_ref(ctid, m.resource);
                    let _ = azos_ipc::memobj::memobj_release_ref(ctid, m.resource);
                }
                _ if m.tree => {
                    let mut out = [CapHandle::from_raw(0); 1];
                    let _ = azos_caps::cap_store::move_kernel(ctid, me, &[azos_caps::cap_store::CapXfer::new(h, false)], &mut out);
                }
                _ => {
                    if m.landed {
                        if let Some(o) = crate::file_ops::file_ops() {
                            let _ = o.set_owner(m.resource as i32, ctid, me);
                        }
                    }
                    let _ = azos_caps::cap_store::move_cap(ctid, me, h, None);
                }
            }
            self.moving[i].moved = 0;
            self.moving[i].landed = false;
        }
    }

    /// A child reads a role by its word, not by where the slot sits.
    pub fn startup_roles(&self, roles: &mut [RoleEntry; STARTUP_ROLES]) {
        if self.console {
            role_set(roles, RoleEntry::new(Role::Console, 0));
        }
        for s in &self.slots[..self.nslots] {
            if let Some(m) = self.moving.get(s.moving).filter(|m| !m.skipped && m.moved != 0) {
                role_set(roles, RoleEntry { shape: s.shape, ..RoleEntry::new(s.role, m.moved) });
            }
        }
    }
}
