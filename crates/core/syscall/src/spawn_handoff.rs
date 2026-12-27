// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A directory and an endpoint are lent: the child gets a child of the spawner's capability, and the spawner keeps its own, whose
//! revoke takes back this launch's loan and no other's. An open file moves, since it is never copied. An endpoint goes as a call right
//! only, badged, no `READ`.
//! Only a row's `receives` list accepts one. `Warrant::STAMPED` stays on every copy, so a seeded badge is not handed on.

use azos_abi::cap::{ty, CapHandle, CapPerms, CapType, DirRights};
use azos_abi::error::Status;
use azos_sched::spawn::SpawnBuffer;
use azos_abi::ushell::{role_set, Move, Role, RoleEntry};
use alloc::vec::Vec;

/// The first read bounds allocation. All fields consumed by spawn come from the second read.
pub fn copy_request(mut read: impl FnMut(&mut [u8]) -> Result<(), Status>) -> Result<SpawnBuffer, Status> {
    use azos_abi::{ushell::SpawnReq, version::Header};
    let mut prefix = [0; 8];
    read(&mut prefix)?;
    let header = Header::from_word(u64::from_le_bytes(prefix));
    let len = SpawnReq::read_len(header, azos_limits::SPAWN_MOVES_MAX, azos_limits::SPAWN_ARGS_MAX)
        .ok_or(Status::Invalid)?;
    let len = if cfg!(feature = "spawn-args-ptr-trusted-canary") { len + 1 } else { len };
    let mut bytes = SpawnBuffer::new(len).ok_or(Status::NoMemory)?;
    read(&mut bytes)?;
    Ok(bytes)
}

/// The child `tid` has a reference on the region `r`, and the pipe ends `ends`. `Quota`: the row it starts under may not borrow
/// the region; `TableFull`: the region has no place for another holder.
///
/// Mutant `spawn-region-quota-hidden`.
pub fn region_to_child(tid: u32, r: u32, ends: u8) -> Result<(), Status> {
    use azos_ipc::memobj::{memobj_acquire_ref, memobj_pipe_hold, MemObjError};
    memobj_acquire_ref(tid, r).and_then(|_| memobj_pipe_hold(tid, r, ends)).map_err(|e| match e {
        MemObjError::Quota => Status::Quota,
        _ => Status::TableFull,
    })
}

/// Each argv or envp entry occupies one word on the 64-bit startup stack.
pub fn pointers_fit(count: usize) -> bool {
    count <= azos_limits::SPAWN_ARGS_MAX / core::mem::size_of::<u64>()
}

/// Where the move list of `req` starts. The tails end the request: they follow the fixed fields of its own minor, not this
/// kernel's. `None` when its declared size does not hold them.
pub fn moves_at(req: &azos_abi::ushell::SpawnReq) -> Option<usize> {
    let tails = req.nmoves as usize * core::mem::size_of::<Move>() + req.argv_bytes as usize + req.pers_bytes as usize;
    (req.version.size as usize).checked_sub(tails)
}

pub fn decode_request<'a>(
    bytes: &'a [u8], moves: &mut [Move],
) -> Result<(azos_abi::ushell::SpawnReq, &'a [u8], &'a [u8]), Status> {
    use azos_abi::ushell::SpawnReq;
    let req = SpawnReq::from_bytes(bytes).ok_or(Status::Invalid)?;
    req.check_header(azos_limits::SPAWN_MOVES_MAX, azos_limits::SPAWN_ARGS_MAX).map_err(|_| Status::Invalid)?;
    if !pointers_fit(req.argc as usize) || req.version.size as usize != bytes.len() { return Err(Status::Invalid); }
    let moves = moves.get_mut(..req.nmoves as usize).ok_or(Status::Invalid)?;
    let at = moves_at(&req).ok_or(Status::Invalid)?;
    let (entries, args) = bytes[at..].split_at(core::mem::size_of_val(moves));
    for (m, entry) in moves.iter_mut().zip(entries.chunks_exact(core::mem::size_of::<Move>())) {
        *m = Move::from_bytes(entry).ok_or(Status::Invalid)?;
    }
    let (argv, pers) = args.split_at(req.argv_bytes as usize);
    req.check_shape(moves, argv, pers, azos_limits::SPAWN_MOVES_MAX, azos_limits::SPAWN_ARGS_MAX)
        .map_err(|_| Status::Invalid)?;
    Ok((req, argv, pers))
}

pub struct ChildStartup<'a> {
    pub argv: &'a [u8],
    pub argc: u32,
    pub pers: &'a [u8],
    pub flags: u32,
    /// Kernel words in the child's table, sealed for its Domain by `write`.
    pub roles: &'a [RoleEntry],
    /// Where the child has the vDSO data page (`SpawnPrepared::vdso_base`).
    pub vdso: u64,
}

impl ChildStartup<'_> {
    pub fn write(&self, tid: u32, base: u64, out: &mut [u8]) -> Option<usize> {
        let mut sealed = [RoleEntry::default(); azos_limits::SPAWN_MOVES_MAX];
        let roles = sealed.get_mut(..self.roles.len())?;
        for (dst, src) in roles.iter_mut().zip(self.roles) {
            let handle = crate::caps::seal_role_word(tid, src.handle)?;
            *dst = RoleEntry { handle, ..*src };
        }
        azos_abi::ushell::layout_startup(
            out, base, self.argv, self.argc, self.pers, self.flags, roles,
            self.vdso, azos_limits::SPAWN_MOVES_MAX,
        )
    }
}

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

/// Destroyed, not returned: the spawner has its own.
pub fn drop_handed(child: u32, moved: CapHandle) {
    let _ = azos_caps::cap_store::delete_moved(child, moved);
}

/// Unbadged call right. A badged copy the owner lent is not the owner's client.
#[cfg(any(test, feature = "personality-linux"))]
pub fn holds_client_right(tid: u32, owner: u32) -> bool {
    let call = |_: u32, badge: u32, p: CapPerms| badge == 0 && p.contains(CapPerms::WRITE);
    (0..).map_while(|k| azos_caps::cap_store::with_table(tid, |t| t.handles_where(ty::ENDPOINT, call).nth(k)).flatten())
        .any(|h| azos_ipc::endpoint::endpoint_dest_for(tid, h.to_word()) == Ok(owner))
}


fn pipe_end_of_role(role: Role) -> u8 {
    if role.reads() { azos_ipc::memobj::PIPE_END_READ } else { azos_ipc::memobj::PIPE_END_WRITE }
}

#[derive(Clone, Copy)]
pub struct Moving {
    pub handle: CapHandle,
    pub kind: CapType,
    pub rights: CapPerms,
    /// The classes of a directory, which say its `rights` too.
    pub dir: DirRights,
    pub resource: u32,
    pub expiry_ns: u64,
    /// [`RoleEntry::at`]. One open file has one place, so every role it is lent as says the same.
    pub at: u64,
    /// 0 until the move lands.
    pub moved: CapHandle,
    /// The spawner's new handle, once [`Plan::undo`] brought it back.
    pub back: CapHandle,
    pub ends: u8,
    pub offered: bool,
    /// Offered, and the row does not receive it. The child starts without the role.
    pub skipped: bool,
    /// Minted by the spawner. The kernel lends it. No descriptor, no owner.
    pub tree: bool,
}

impl Moving {
    /// Does the spawner keep its own, with the child's beneath it?
    fn is_lent(&self) -> bool {
        self.tree || self.kind == ty::ENDPOINT
    }

    /// Is the child given a copy?
    fn is_copy(&self) -> bool {
        self.kind == ty::SHM || self.is_lent()
    }

    pub fn transfer(self, caller: u32, child: u32) -> Result<CapHandle, azos_caps::cap::CapError> {
        use azos_caps::cap_store::{move_caps, move_kernel, CapXfer};
        let mut x = CapXfer::new(self.handle, self.is_copy());
        x.rights = Some(self.rights);
        x.dir = self.tree.then_some(self.dir);
        x.expiry_ns = self.expiry_ns;
        let mut out = [azos_abi::cap::CAP_NULL];
        if self.is_lent() {
            // `plan` asked the right to lend of each.
            move_kernel(caller, child, &[x], &mut out)?;
        } else {
            move_caps(caller, child, &[x], true, &mut out)?;
        }
        Ok(out[0])
    }
}

const NOT_MOVING: Moving = Moving {
    handle: azos_abi::cap::CAP_NULL, kind: CapType::NULL, rights: CapPerms::NONE, dir: DirRights::NONE, resource: 0, expiry_ns: 0, at: 0, moved: azos_abi::cap::CAP_NULL, back: azos_abi::cap::CAP_NULL, ends: 0, offered: false,
    skipped: false, tree: false,
};

/// Only `Role::Dir`, and only a directory the spawner minted and may lend. A tree its row granted is the row's.
fn dir_entry(role: Role, handle: CapHandle, resource: u32, held: DirRights, want: DirRights) -> Result<Moving, Status> {
    if role != Role::Dir {
        return Err(Status::CapKind);
    }
    if !held.meets(DirRights::LEND) || !held.allows(want) {
        return Err(Status::CapPerms);
    }
    if !azos_caps::file_cap::is_minted_resource(resource) && !cfg!(feature = "lend-seeded-dir-canary") {
        return Err(Status::CapPerms);
    }
    // A root goes to one child, to look in: it cannot lend every file on, nor change one. Canary `root-lent-on-canary`.
    if azos_caps::file_cap::is_minted_root(resource) && !DirRights::VIEW.allows(want) && !cfg!(feature = "root-lent-on-canary") {
        return Err(Status::CapPerms);
    }
    Ok(Moving { handle, kind: ty::FILE, rights: want.perms(), dir: want, resource, tree: true, ..NOT_MOVING })
}


#[derive(Clone, Copy)]
struct Slot {
    role: Role,
    shape: u8,
    moving: usize,
}


/// Its lists are on the heap: a spawn's syscall frame is under the ELF load and the faults it takes.
pub struct Plan {
    pub moving: Vec<Moving>,
    pub n: usize,
    console: bool,
    slots: Vec<Slot>,
    nslots: usize,
}

/// `SPAWN_MOVES_MAX` of `with` on the heap. `NoMemory`: no room.
pub(crate) fn filled<T: Clone>(with: T) -> Result<Vec<T>, Status> {
    let mut v = Vec::new();
    v.try_reserve_exact(azos_limits::SPAWN_MOVES_MAX).map_err(|_| Status::NoMemory)?;
    v.resize(azos_limits::SPAWN_MOVES_MAX, with);
    Ok(v)
}

/// The whole list, before anything moves. A descriptor may repeat as two roles with the same rights. An endpoint may not.
pub fn plan(me: u32, moves: &[Move]) -> Result<Plan, Status> {
    const NO_SLOT: Slot = Slot { role: Role::Console, shape: 0, moving: 0 };
    if moves.len() > azos_limits::SPAWN_MOVES_MAX { return Err(Status::Invalid); }
    let mut p = Plan { moving: filled(NOT_MOVING)?, n: 0, console: false, slots: filled(NO_SLOT)?, nslots: 0 };
    for m in moves {
        let Some(role) = m.role() else { return Err(Status::Invalid) };
        if role == Role::Console {
            p.console = true;
            continue;
        }
        let h = crate::caps::open_handle(me, m.handle).map_err(|_| Status::CapStale)?;
        let (kind, held, resource) = azos_caps::cap_store::with_table(me, |t| t.peek_raw(h))
            .flatten().ok_or(Status::CapStale)?;
        let dir = azos_caps::cap_store::with_table(me, |t| t.dir_rights(h)).flatten().map(|d| (d, m.dir_rights().unwrap_or(DirRights::NONE)));
        if role == Role::Dir && dir.is_none() {
            return Err(Status::CapKind);
        }
        if m.perms == 0 || (dir.is_none() && m.perms & !u16::from(CapPerms::ALL.bits()) != 0) {
            return Err(Status::CapPerms);
        }
        let want = match dir {
            Some((_, want)) => want.perms(),
            None if m.same_rights() => held,
            None => CapPerms::from_bits_truncate(m.perms as u8),
        };
        if !held.contains(want) { return Err(Status::CapPerms); }
        let slot = |moving: usize| Slot { role, shape: m.shape, moving };
        if let Some(i) = p.moving[..p.n].iter().position(|x| x.handle == h) {
            let prev = &mut p.moving[i];
            if m.is_endpoint() || prev.kind == ty::ENDPOINT || prev.tree || role == Role::Dir
                || want != prev.rights || m.expiry_ns != prev.expiry_ns || m.at != prev.at {
                return Err(Status::Invalid);
            }
            p.slots[p.nslots] = slot(i);
            p.nslots += 1;
            prev.ends |= pipe_end_of_role(role);
            continue;
        }
        let entry = if m.is_endpoint() {
            let (badge, stamped) = azos_caps::cap_store::with_table(me, |t| {
                let stamped = t.warrant_of(h).map_or(true, |w| w.flags & azos_caps::cap::Warrant::STAMPED != 0);
                (t.ext_of(h).map_or(0, |e| e.badge), stamped)
            })
            .unwrap_or((0, true));
            check_held(kind, held, badge, stamped)?;
            Moving { handle: h, kind, rights: HANDED_RIGHTS, resource, offered: m.offered(), ..NOT_MOVING }
        } else if let Some((held, want)) = dir {
            dir_entry(role, h, resource, held, want)?
        } else {
            match kind {
                ty::SHM => {}
                ty::FILE => {}
                _ => return Err(Status::CapKind),
            }
            let needs = if kind == ty::SHM { CapPerms::DELEGATE } else { CapPerms::TRANSFER };
            if !held.contains(needs) || !held.contains(want) {
                return Err(Status::CapPerms);
            }
            Moving { handle: h, kind, rights: want, resource, ends: pipe_end_of_role(role), ..NOT_MOVING }
        };
        p.moving[p.n] = Moving { expiry_ns: m.expiry_ns, at: m.at, ..entry };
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
    pub fn order(&self) -> ([usize; azos_limits::SPAWN_MOVES_MAX], usize) {
        let mut o = [0usize; azos_limits::SPAWN_MOVES_MAX];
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

    /// Put the shared place of each file lent with a start offset there, for a child of a Linux layer: a native one begins
    /// at [`RoleEntry::at`] itself.
    pub fn place_files(&self) -> Result<(), Status> {
        #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
        for m in self.moving[..self.n].iter().filter(|m| m.kind == ty::FILE && !m.tree && m.at != 0) {
            if cfg!(feature = "role-offset-dropped-canary") { continue; }
            if i64::try_from(m.at) != Ok(crate::linux_place::seek(m.resource, m.at as i64, 0)) {
                return Err(Status::Invalid);
            }
        }
        Ok(())
    }

    /// Last first. What was lent and a pipe's copy drop in the child: `me` never lost its own, and has back what they took of its
    /// quota. A second undo does nothing.
    /// A file comes back under a new handle, for [`Plan::tell_back`]; one that cannot is closed and reported.
    pub fn undo(&mut self, me: u32, ctid: u32) {
        let (order, n) = self.order();
        for &i in order[..n].iter().rev() {
            let m = self.moving[i];
            if m.moved.is_null() {
                continue;
            }
            let h = m.moved;
            if m.is_copy() {
                azos_caps::cap_store::quota_back(me, m.handle, ctid, h);
            }
            match m.kind {
                _ if m.is_lent() => drop_handed(ctid, h),
                ty::SHM => {
                    let _ = azos_caps::cap_store::with_table(ctid, |t| t.delete_raw(h));
                    azos_ipc::memobj::memobj_pipe_drop_all_ref(ctid, m.resource);
                    let _ = azos_ipc::memobj::memobj_release_ref(ctid, m.resource);
                }
                _ => {
                    let x = [azos_caps::cap_store::CapXfer::new(m.handle, false)];
                    crate::ipc_handlers::undo_moves(ctid, me, &x, &[h], core::slice::from_mut(&mut self.moving[i].back));
                }
            }
            self.moving[i].moved = azos_abi::cap::CAP_NULL;
        }
    }

    /// Tell the running task `me` the handles of what [`Plan::undo`] brought back: `write` puts a word over the handle of
    /// an entry of `moves`, its request. One that cannot be written is closed, never left unnamed; `false` says so.
    #[must_use = "the spawner has to be told its request was not written"]
    pub fn tell_back(&self, me: u32, moves: &[Move], mut write: impl FnMut(usize, u64) -> bool) -> bool {
        let mut told = true;
        for m in self.moving[..self.n].iter().filter(|m| !m.back.is_null()) {
            let word = crate::caps::seal_handle(me, m.back);
            let mut wrote = true;
            for (i, _) in moves.iter().enumerate().filter(|(_, e)| crate::caps::peek_handle(me, e.handle) == Some(m.handle)) {
                wrote &= write(i, word);
            }
            if !wrote {
                crate::caps::close_unnamed(word);
                told = false;
            }
        }
        told
    }

    /// A child reads a role by its word, not by where the slot sits.
    pub fn startup_roles(&self, roles: &mut [RoleEntry]) {
        if self.console {
            role_set(roles, RoleEntry::new(Role::Console, 0));
        }
        for s in &self.slots[..self.nslots] {
            if let Some(m) = self.moving.get(s.moving).filter(|m| !m.skipped && !m.moved.is_null()) {
                role_set(roles, RoleEntry { shape: s.shape, at: m.at, ..RoleEntry::new(s.role, crate::caps::raw_role_word(m.moved)) });
            }
        }
    }
}
