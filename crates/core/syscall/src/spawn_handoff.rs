// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The endpoint entries of a `SYS_SPAWN_EX` move list (`MOVE_KIND_ENDPOINT`):
//! a call capability the spawner hands its child, the way a shell hands a job
//! its terminal.
//!
//! **What may go.** A `Cap<Endpoint>` with the call right (`WRITE`), held with
//! `TRANSFER`, without `READ` (a server's right never leaves its server), and
//! badged: the server tells the child from the spawner by the badge, and an
//! unbadged copy would be the spawner as far as the server can see.
//!
//! **How it goes.** It is MOVED, with the call right alone: the spawner's
//! handle goes stale and the child's copy keeps the place the spawner's had in
//! the warrant tree, so whoever derived it (the server that minted the badge)
//! still revokes it where it now sits. A DUP would leave the spawner a second
//! copy it has no use for, and a slot it must remember to close; the
//! revocation the child must not outlive is the server's, not the spawner's.
//!
//! **Where it may go.** Only into a row that names the endpoint in its
//! `receives` list (CAPS.TOML format 8): no row receives anything it does not
//! say, and the row grants nothing itself.
//!
//! **Whose badge.** Only a badge a server minted for the purpose
//! (`ENDPOINT_DERIVE`, from an unbadged source) is handed on. A badge the
//! kernel stamped at seeding carries `Warrant::STAMPED`, which every copy
//! derived or moved from it keeps (a DUP through a message included), and its
//! server may read authority into it (the `power` and `input` classes do):
//! handed to a child narrowed to WRITE, it would still say what the row was
//! granted.
//!
//! The lend list as a whole is planned here too ([`plan`], [`Plan`]): every
//! entry checked against the caller's table before anything moves, the rows
//! asked once the child's is known, the endpoint entries moved last, and the
//! child's roles laid out from what landed. `ushell.rs` does the moves
//! of the other kinds; `tests/host/syscall-tests` pulls this file in with
//! `#[path]` and drives the plan over the real tables and topology slot.

use azos_abi::cap::{ty, CapHandle, CapPerms, CapType};
use azos_abi::error::Status;
use azos_abi::ushell::{role_set, Move, Role, RoleEntry, SPAWN_MAX_MOVES, STARTUP_ROLES};

/// The rights the child's copy carries: the call right, nothing to pass on.
pub const HANDED_RIGHTS: CapPerms = CapPerms::WRITE;

/// May the capability the caller holds as `(kind, held, badge)` be handed to
/// a child, `stamped` saying its badge comes from the kernel's seeding
/// (`Warrant::STAMPED`)? `CapKind` for anything but an endpoint;
/// `CapPerms` for one without the call right, without `TRANSFER`, with
/// `READ`, unbadged, or stamped.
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

/// What a row's answer means for an entry: `Ok(true)` hand it, `Ok(false)`
/// leave it with the caller (an offered entry the row does not receive),
/// `Denied` refuse the spawn (a required one).
pub fn row_decision(received: bool, offered: bool) -> Result<bool, Status> {
    match (received, offered) {
        (true, _) => Ok(true),
        (false, true) => Ok(false),
        (false, false) => Err(Status::Denied),
    }
}

/// Does topology row `row` (the one the child was seeded from) receive the
/// endpoint the packed reference `resource` names? `false` without a row or a
/// topology.
pub fn row_receives(row: Option<usize>, resource: u32) -> bool {
    let Some(topo) = azos_topology::get() else { return false };
    let Some(task) = row.and_then(|r| topo.tasks().get(r)) else { return false };
    topo.receives_of(task).iter().any(|n| azos_ipc::endpoint::ref_is_named(resource, n.as_bytes()))
}

/// May topology row `row` be lent a directory (`receives_dir = true`)? `false`
/// without a row or a topology: a directory goes only where a signed row says
/// it may. Canary `lend-without-row-optin-canary`: any row.
pub fn row_receives_dir(row: Option<usize>) -> bool {
    if cfg!(feature = "lend-without-row-optin-canary") {
        return true;
    }
    let Some(topo) = azos_topology::get() else { return false };
    row.and_then(|r| topo.tasks().get(r)).is_some_and(|t| t.receives_dir)
}

/// Move the caller's `handle` into `child`'s table with [`HANDED_RIGHTS`]:
/// the child's handle. The badge travels with it, and so does its place in
/// the warrant tree. A refusal leaves the caller's table as it was.
pub fn hand(caller: u32, child: u32, handle: CapHandle) -> Result<CapHandle, azos_caps::cap::CapError> {
    let mut x = azos_caps::cap_store::CapXfer::new(handle, false);
    x.rights = Some(HANDED_RIGHTS);
    let mut out = [CapHandle::from_raw(0); 1];
    azos_caps::cap_store::move_caps(caller, child, &[x], true, &mut out).map(|_| out[0])
}

/// Undo a [`hand`] whose spawn did not go ahead: the child's copy is
/// destroyed, not given back. Back, it would be a WRITE-only copy under a
/// handle the caller was never told; the server that minted it lends another.
pub fn drop_handed(child: u32, moved: CapHandle) {
    let _ = azos_caps::cap_store::delete_moved(child, moved);
}

/// Does `tid` hold an unbadged call right on an endpoint task `owner` serves?
/// What lending console input asks of a task that is not its owner: the
/// owner's own client (the shell, through the right its row imports), not a
/// job holding a badged copy the owner lent it.
pub fn holds_client_right(tid: u32, owner: u32) -> bool {
    let call = |_: u32, badge: u32, p: CapPerms| badge == 0 && p.contains(CapPerms::WRITE);
    (0..).map_while(|k| azos_caps::cap_store::with_table(tid, |t| t.handles_where(ty::ENDPOINT, call).nth(k)).flatten())
        .any(|h| azos_ipc::endpoint::endpoint_dest_for(tid, h.as_raw()) == Ok(owner))
}

/// The end of a POSIX pipe a child's `role` names (`In` reads, any other
/// role writes; `Role::reads`, the rule `libsys` adopts the region by).
fn pipe_end_of_role(role: Role) -> u8 {
    if role.reads() { azos_ipc::memobj::PIPE_END_READ } else { azos_ipc::memobj::PIPE_END_WRITE }
}

/// One distinct handle of a move list, validated.
#[derive(Clone, Copy)]
pub struct Moving {
    pub handle: u32,
    pub kind: CapType,
    /// Rights the child gets.
    pub rights: CapPerms,
    /// The descriptor, the region or the endpoint's packed reference.
    pub resource: u32,
    /// The handle it takes in the child's table, once moved (0 before).
    pub moved: u32,
    /// For a pipe's region: the ends the child holds, by the roles it takes it as.
    pub ends: u8,
    /// An endpoint entry the child may go without (`MOVE_F_OFFER`).
    pub offered: bool,
    /// An offered endpoint the child's row does not receive: it stays with the
    /// caller and the child is started without the role.
    pub skipped: bool,
    /// Every step of its move landed (for a file, its owner too).
    pub landed: bool,
    /// A directory the spawner minted (`Role::Dir`): moved by the kernel, no
    /// descriptor and no owner.
    pub tree: bool,
}

const NOT_MOVING: Moving = Moving {
    handle: 0, kind: CapType::NULL, rights: CapPerms::NONE, resource: 0, moved: 0, ends: 0, offered: false,
    skipped: false, landed: false, tree: false,
};

/// The entry of a directory handle: only `Role::Dir` lends one, and only a
/// directory the spawner minted (`NODE_SUBDIR`): a tree its row granted is the
/// row's, so a spawner narrows it first. `CapKind` for any other role,
/// `CapPerms` for a tree its row granted or rights the handle lacks. The
/// child's rights are kept or lowered, and carry no `DUP` or `TRANSFER`.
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

/// One role of the lend list: the entry it names, with its shape.
#[derive(Clone, Copy)]
struct Slot {
    role: Role,
    shape: u8,
    moving: usize,
}

/// A lend list, checked: what moves, and which role each entry lends as.
pub struct Plan {
    pub moving: [Moving; SPAWN_MAX_MOVES],
    pub n: usize,
    console: bool,
    slots: [Slot; SPAWN_MAX_MOVES],
    nslots: usize,
}

/// Check the lend list `moves` against `me`'s table, whole, before anything
/// moves: each distinct handle once (a descriptor lent as two roles, `2>&1`,
/// with the same rights; an endpoint as one), a non-tree `Cap<File>` (moved,
/// `TRANSFER`), a pipe's `Cap<Shm>` (shared, `DUP` and `TRANSFER`), rights
/// kept or lowered; or an endpoint entry ([`check_held`]). `CapStale` for a
/// handle `me` does not hold, `CapKind` for a kind its entry may not carry,
/// `CapPerms` for missing rights, `Invalid` for a repeat that disagrees.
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
    /// Ask the child's row (`row`, the one it was seeded from) of every
    /// endpoint entry ([`row_receives`], [`row_decision`]): an offered one it
    /// does not receive is skipped, a required one refuses the spawn.
    pub fn decide_rows(&mut self, row: Option<usize>) -> Result<(), Status> {
        // A directory is lent only to a row that declares it receives one;
        // never offered, so a refusal is the spawn's.
        if self.moving[..self.n].iter().any(|m| m.tree) && !row_receives_dir(row) {
            return Err(Status::Denied);
        }
        for mv in self.moving[..self.n].iter_mut().filter(|m| m.kind == ty::ENDPOINT) {
            mv.skipped = !row_decision(row_receives(row, mv.resource), mv.offered)?;
        }
        Ok(())
    }

    /// The order the entries move in: every other kind first, the endpoints
    /// last, so that nothing after an endpoint's move can fail but another
    /// endpoint's. Skipped entries are not in it.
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

    /// Undo the moves of a spawn that does not go ahead, the last first: a
    /// moved file goes back to `me` (its owner too, once that moved), a
    /// pipe's shared copy and its reference are dropped in the child (`me`
    /// never lost its own), and a handed endpoint is destroyed
    /// ([`drop_handed`]). What did not move is left; a second undo does
    /// nothing.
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

    /// The child's roles: the console when the list lent it, each landed
    /// entry under the role it was lent as, nothing for a skipped one. Slots
    /// are taken in list order; a child reads a role by its word, not by
    /// where it sits.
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
