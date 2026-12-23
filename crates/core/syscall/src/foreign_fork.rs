// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Capabilities and descriptors of a `SYS_FOREIGN_FORK` child (Kconfig
//! PERSONALITY_FOREIGN). A native program does not fork; `SYS_SPAWN_EX`
//! creates it. The child inherits the parent's descriptors as duplicates of
//! the same open file description, and its capabilities are seeded from its
//! own topology row, never from the parent's table. It runs the parent's
//! image, so the row is the one `crate::seed_row` stored for the parent.
//!
//! The runtime names a file or a pipe by its handle word. That table is
//! copied copy-on-write, so the child takes its parent's handle mask
//! (`cap_store::inherit_handle_mask`) and [`child_setup`] rebuilds the
//! capabilities at the parent's handles:
//!
//! 1. A file (not a directory-tree authority) or a pipe end is duplicated at
//!    the parent's handle (`ops.dup` with the owner moved, or another
//!    reference to the same pipe end). Any other entry is a reservation: an
//!    inert slot that resolves nothing and counts as no sender, so row seeding
//!    cannot occupy a slot the parent uses.
//! 2. A minted row capability that matches a reservation (kind, permissions,
//!    resource) keeps that handle, and the fresh copy is dropped, so a handle
//!    the parent looked up still names the same capability. Anything the
//!    parent no longer holds, and anything that is not a plain root (a badge,
//!    an op mask, or a deadline), keeps the slot it was minted in. A
//!    reservation would shed those caveats, so the parent's handle is stale.
//! 3. Once seeding ends, the matched reservations are filled and the leftover
//!    ones are freed with their generation, so a later
//!    grant in that slot is newer. A parent handle for something the child
//!    does not hold stays stale.
//!
//! A mapped `Cap<Shm>` is inherited at the same handle and address, shared
//! with the parent and not copy-on-write ([`inherit_shm`],
//! `azos_mm::cow::fork_share_range`). A POSIX pipe is a byte ring in one of
//! those regions. Sockets and other runtime objects (ports, rings, channels,
//! an unmapped region) are not inherited. `endpoint_inherit_at_fork` runs
//! afterwards, into free slots.
//!
//! relibc `dup` and `dup2`, and the Linux personality's `dup3`, alias small
//! fds onto one handle, with close-on-exec kept beside it. Both names reach
//! one `OpenDesc`, so offsets are already shared, and a fork duplicates each
//! distinct handle once. A kernel `dup` per alias would spend a slot and a
//! descriptor without changing either personality.
//!
//! Lock order, never two at once: the parent's table while a chunk is copied
//! out, then `KERNEL_FD_TABLE` (inside `ops.dup` or `set_owner`) or the region
//! table (`memobj`), then the child's table. This runs in the parent before
//! the child can run. Siblings share one table, so a close between chunks can
//! omit a descriptor. A close, unmap, move, or revoke of a mapped `Cap<Shm>`
//! during the copy fails the fork with `Again`, and the child never runs. So
//! does a revoke of any copied capability; one with a `QUOTA` fails it with `CapPerms`.

use azos_abi::cap::ty;
use azos_abi::cap::{CapHandle, CapPerms, CapType};
use azos_abi::error::Status;
use azos_caps::cap::{CapError, Warrant, MAX_CAPS_PER_TASK};
use azos_caps::cap_store::ForkAt;
use core::sync::atomic::Ordering;

use crate::seed_row::{record_row, row_of};

/// Entries copied out of the parent's table per lock hold.
const CHUNK: usize = 16;
/// Parent entries a row capability may take over. Past this many, it keeps the slot it was minted in.
const CANDIDATES: usize = 64;

/// Build `child`'s table from `parent`'s descriptors and their shared row. If a
/// duplicate fails, the fork fails with that error and the child never runs.
pub(crate) fn child_setup(parent: u32, child: u32) -> Result<(), Status> {
    let row = row_of(parent);
    // A `shadow = true` row makes the child weak before any copy or mint, so a failed fork stays closed.
    let shadow = row.is_some_and(|r| azos_topology::get().is_some_and(|t| t.tasks().get(r).is_some_and(|k| k.shadow)));
    if shadow && !azos_caps::cap_store::mark_weak(child) {
        return Err(Status::NoMemory);
    }
    let row_kinds = row.map_or(0u64, row_kind_mask);
    let mut cand = [(azos_abi::cap::CAP_NULL, CapPerms::NONE, 0u32); CANDIDATES];
    let mut taken = [false; CANDIDATES];
    let mut ncand = 0usize;

    let t_ph = azos_sched::prof::t();
    let mut from = 0usize;
    loop {
        let mut chunk = [(azos_abi::cap::CAP_NULL, CapPerms::NONE, 0u32); CHUNK];
        let Some((n, next)) =
            azos_caps::cap_store::with_table(parent, |t| t.scan(from, &mut chunk, |_| true))
        else {
            return Err(Status::NoMemory);
        };
        // Each duplicate runs with no table lock. Reservations for the chunk then take one hold of the child's table.
        let mut keep = [false; CHUNK];
        for (k, &(h, _, res)) in chunk[..n].iter().enumerate() {
            let kind = CapType::from_raw(h.kind()).unwrap_or(CapType::NULL);
            if inherits(parent, kind, res) {
                inherit_one(parent, child, h, kind, res)?;
            } else {
                keep[k] = true;
            }
        }
        let placed = azos_caps::cap_store::with_table(child, |t| {
            chunk[..n].iter().zip(keep).all(|(&(h, perms, res), k)| {
                !k || if cfg!(feature = "native-fork-copy-canary") {
                    t.install_at(h, perms, res, &Warrant::ROOT)
                } else {
                    t.reserve_at(h, perms, res)
                }
            })
        });
        if placed != Some(true) {
            return Err(Status::NoMemory);
        }
        for (&(h, perms, res), k) in chunk[..n].iter().zip(keep) {
            if !k {
                continue;
            }
            // Only a plain root can stand in for a row capability. The slot
            // has no badge, caveat, or warrant of its own.
            if row_kinds & (1u64 << (h.kind() & 63)) != 0
                && ncand < CANDIDATES
                && azos_caps::cap_store::read_table(parent, |t| t.is_plain_root(h)) == Some(true)
            {
                cand[ncand] = (h, perms, res);
                ncand += 1;
            }
        }
        if next >= MAX_CAPS_PER_TASK {
            break;
        }
        from = next;
    }

    azos_sched::prof::add(8, t_ph);
    let t_ph = azos_sched::prof::t();
    if let Some(row) = row {
        record_row(child, row);
        let filter = azos_sched::scheduler::current_syscall_filter();
        seed_child_row(child, row, &filter, &mut cand[..ncand], &mut taken[..ncand]);
    }

    azos_sched::prof::add(9, t_ph);
    let t_ph = azos_sched::prof::t();
    // The row capabilities that took a reserved slot go live there, the other reservations are freed
    // with the parent's generation, so a parent handle the child does not hold stays stale in it.
    #[cfg(not(feature = "native-fork-copy-canary"))]
    {
        let ok = azos_caps::cap_store::with_table(child, |t| {
            let filled = cand[..ncand]
                .iter()
                .zip(&taken[..ncand])
                .all(|(&(h, perms, res), &took)| !took || t.fill_reserved(h, perms, res, &Warrant::ROOT));
            t.release_reserved_all();
            filled
        });
        if ok != Some(true) {
            return Err(Status::NoMemory);
        }
    }
    azos_sched::prof::add(10, t_ph);
    Ok(())
}

/// Whether a fork child inherits `(kind, res)`. A mapped `Cap<Shm>` is shared
/// at the same address, not copy-on-write, so a POSIX pipe in that region
/// survives. An unmapped region stays with the row. A spawn inherits nothing
/// here and shares only what its move list names.
fn inherits(parent: u32, kind: CapType, res: u32) -> bool {
    if cfg!(feature = "native-fork-no-inherit-canary") {
        return false;
    }
    match kind {
        ty::CONSOLE => true,
        ty::FILE => !azos_caps::file_cap::is_tree_resource(res),
        ty::SHM => matches!(azos_ipc::memobj::memobj_mapping_of_ref(parent, res), Ok(Some(_))),
        _ => false,
    }
}

/// Give `child` the parent's mapped `Cap<Shm>` `h` (reference `r`) at the same
/// handle and address. Later maps cannot land on it, teardown leaves the
/// frames alone, and a failed step undoes what it did.
fn inherit_shm(parent: u32, child: u32, h: CapHandle, r: u32) -> Result<(), Status> {
    // A volatile object is not purged while the child's leaves are copied
    // and booked. A purged object is not inherited.
    let pinned = azos_ipc::memobj::memobj_pin_for_map(r).map_err(|_| Status::Again)?;
    let inherited = inherit_shm_pinned(parent, child, h, r);
    if pinned {
        azos_ipc::memobj::memobj_frames_unpin(r);
    }
    inherited
}

fn inherit_shm_pinned(parent: u32, child: u32, h: CapHandle, r: u32) -> Result<(), Status> {
    use azos_ipc::memobj::{self, MemObjError};
    let Ok(Some((va, pages))) = memobj::memobj_mapping_of_ref(parent, r) else { return Err(Status::Again) };
    let (Some(parent_space), Some(child_space)) = (azos_sched::task_aspace(parent), azos_sched::task_aspace(child)) else {
        return Err(Status::Again);
    };
    let (parent_pt, child_pt) = (parent_space.root(), child_space.root());
    let end = va + pages * azos_arch_api::PAGE_SIZE;
    if memobj::memobj_acquire_ref(child, r).is_err() {
        return Err(Status::Again);
    }
    // For a pipe region, the child holds the parent's ends, counted now
    // with the reference (`azos_bytepipe` keeps the counts).
    if memobj::memobj_pipe_inherit(parent, child, r).is_err() {
        let _ = memobj::memobj_release_ref(child, r);
        return Err(Status::NoMemory);
    }
    let release_child = || {
        memobj::memobj_pipe_drop_all_ref(child, r);
        let _ = memobj::memobj_release_ref(child, r);
    };
    // A swappable object's pages that are out have no leaf to copy.
    let sparse = memobj::memobj_describe_ref(r).is_ok_and(|d| d.attrs & memobj::ATTR_SWAPPABLE != 0);
    let mut leaves = azos_mm::cow::ForkLeaves { parent_pt, child_pt, va, pages, sparse };
    match memobj::memobj_inherit_ref(parent, child, r, child_space, va, pages, &mut leaves) {
        Ok(_) => {}
        Err(e) => {
            release_child();
            return Err(match e {
                MemObjError::Busy => Status::Busy,
                MemObjError::NoMem => Status::NoMemory,
                _ => Status::Again,
            });
        }
    };
    // Book the record, then install the capability. A failure takes them
    // back in the other order: the booking, the record with its leaves,
    // then the reference.
    let recorded = azos_mm::pager::reserve_obj(child_space, va, end, r).is_ok();
    let copied = if recorded { copy_cap(parent, child, h, r) } else { Err(Status::NoMemory) };
    if copied.is_err() {
        let _ = memobj::memobj_unmap_begin_ref(child, r);
        if recorded {
            let _ = azos_mm::pager::release_range(child_space, va, end);
        } else {
            azos_ipc::memobj::ChildLeaves::remove(&mut leaves);
        }
        memobj::memobj_unmap_end_ref(child, r);
        release_child();
    }
    copied
}

/// The child's copy of `parent`'s `h`, at the same handle and naming `resource`.
fn copy_cap(parent: u32, child: u32, h: CapHandle, resource: u32) -> Result<(), Status> {
    match azos_caps::cap_store::fork_copy(parent, h, child, resource, ForkAt::SameHandle, || {}) {
        Ok(_) => Ok(()),
        Err(CapError::MissingPerms) => Err(Status::CapPerms),
        Err(CapError::NoSpace) => Err(Status::NoMemory),
        Err(_) => Err(Status::Again),
    }
}

/// Give `child` its own reference to what `parent`'s `h` names, at the same handle.
fn inherit_one(parent: u32, child: u32, h: CapHandle, kind: CapType, res: u32) -> Result<(), Status> {
    let resource = match kind {
        ty::SHM => return inherit_shm(parent, child, h, res),
        // One kernel object, which a console handle of any task names.
        ty::CONSOLE => res,
        _ => {
            let Some(ops) = crate::file_ops::file_ops() else { return Err(Status::NoMemory) };
            let nfd = ops.dup(res as i32);
            if nfd < 0 {
                return Err(Status::NoMemory);
            }
            if ops.set_owner(nfd as i32, parent, child) != 0 {
                let _ = ops.close(nfd as i32);
                return Err(Status::NoMemory);
            }
            // The child owns it from here, so its exit closes it if the copy fails.
            nfd as u32
        }
    };
    copy_cap(parent, child, h, resource)
}

/// The candidate that is exactly `(kind, perms, res)`, searched from `cursor`.
/// Rows mint in a fixed order, so the next search is usually one step.
fn find_candidate(
    cand: &[(CapHandle, CapPerms, u32)],
    taken: &[bool],
    cursor: &mut usize,
    kind: CapType,
    perms: CapPerms,
    res: u32,
) -> Option<usize> {
    let n = cand.len();
    for k in 0..n {
        let i = (*cursor + k) % n;
        let (h, p, r) = cand[i];
        if !taken[i] && r == res && h.kind() == kind.raw() && p == perms {
            *cursor = i + 1;
            return Some(i);
        }
    }
    None
}

// Re-running every minter costs about a thousand instructions per capability.
// A kind that names no live object (`!objref::is_packed_kind`: a pin, a board
// channel, a sensor type, an interned path or image name, a singleton) is a
// pure function of the row and the board. The first fork records what each
// such capability minted, and later forks install those `(kind, perms,
// resource)` entries. Live objects (endpoints and channels, index plus
// generation) are minted again, as are entries the first filter withheld.
//
// The template holds only what the row's own minters produced, never a
// parent's table. Its seal covers the row, the topology, and every entry. A
// changed entry fails the seal; the template is dropped and rebuilt from the
// minters, never served (canaries
// `foreign-fork-template-tamper-canary`, `foreign-fork-template-noseal-canary`).

/// Row capabilities a template can hold; a longer row is minted every time.
const TMAX: usize = 64;
/// Rows with a template at once (replaced round-robin).
const TSLOTS: usize = 4;
const T_UNKNOWN: u8 = 0;
const T_MINTED: u8 = 1;
const T_NONE: u8 = 2;

#[derive(Clone, Copy)]
struct TEnt {
    state: u8,
    kind: u8,
    perms: u8,
    res: u32,
}
const TENT_NONE: TEnt = TEnt { state: T_UNKNOWN, kind: 0, perms: 0, res: 0 };

#[derive(Clone, Copy)]
struct Template {
    /// The row index plus one, or zero when the slot is free.
    row: u32,
    n: u32,
    seal: u64,
    ents: [TEnt; TMAX],
}
const TEMPLATE_NONE: Template = Template { row: 0, n: 0, seal: 0, ents: [TENT_NONE; TMAX] };

struct Templates {
    t: [Template; TSLOTS],
    next: usize,
}
static TEMPLATES: azos_sync::spinlock::SpinLock<Templates> =
    azos_sync::spinlock::SpinLock::new(Templates { t: [TEMPLATE_NONE; TSLOTS], next: 0 });
/// Templates refused by their seal since boot (each was rebuilt).
static TEMPLATE_SEAL_FAILS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Seal over the row, the topology's address, and every entry, mixed per word.
/// Not a MAC: it catches an entry changed in memory after it was recorded.
fn seal_of(row: u32, n: u32, ents: &[TEnt]) -> u64 {
    let topo = azos_topology::get().map_or(0usize, |t| t as *const _ as usize) as u64;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (row as u64) << 32 ^ n as u64;
    let mut mix = |v: u64| {
        h = (h ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^= h >> 29;
    };
    mix(topo);
    for e in ents {
        mix((e.state as u64) | (e.kind as u64) << 8 | (e.perms as u64) << 16 | (e.res as u64) << 32);
    }
    h
}

/// The sealed template of `row`, copied out, or `None` when there is none.
/// A failed seal drops it, and that drop is counted and reported once.
fn template_get(row: usize) -> Option<Template> {
    let key = row as u32 + 1;
    let mut g = TEMPLATES.lock();
    let i = g.t.iter().position(|t| t.row == key)?;
    let t = g.t[i];
    if !cfg!(feature = "foreign-fork-template-noseal-canary")
        && seal_of(t.row, t.n, &t.ents[..t.n as usize]) != t.seal
    {
        g.t[i] = TEMPLATE_NONE;
        drop(g);
        if TEMPLATE_SEAL_FAILS.fetch_add(1, Ordering::Relaxed) == 0 {
            azos_records::kwarn!(
                "[FORK] row {} capability template failed its seal: dropped, minted again", row);
        }
        return None;
    }
    Some(t)
}

fn template_put(row: usize, n: usize, ents: &[TEnt; TMAX]) {
    let mut t = Template { row: row as u32 + 1, n: n as u32, seal: 0, ents: *ents };
    t.seal = seal_of(t.row, t.n, &t.ents[..n]);
    #[cfg(feature = "foreign-fork-template-tamper-canary")]
    {
        // Gate canary: the first recorded entry without WRITE gains it after
        // the seal (a template holds only kinds that name no live object, so
        // an endpoint is never one; LXHELLO's is its read-only root).
        if let Some(e) = t.ents[..n].iter_mut().find(|e| {
            e.state == T_MINTED && e.perms & CapPerms::WRITE.bits() == 0
        }) {
            e.perms |= CapPerms::WRITE.bits();
        }
    }
    let mut g = TEMPLATES.lock();
    let i = match g.t.iter().position(|x| x.row == t.row || x.row == 0) {
        Some(i) => i,
        None => {
            let i = g.next % TSLOTS;
            g.next = g.next.wrapping_add(1);
            i
        }
    };
    g.t[i] = t;
}

/// Seed `child` from row `row` under the parent's `filter`. Use the template
/// where it has an answer, otherwise the minters, and record a template on
/// the row's first fork. A capability that matches a parent reservation keeps
/// that slot, marked in `taken`.
fn seed_child_row(
    child: u32,
    row: usize,
    filter: &azos_sched::filter::SyscallFilter,
    cand: &[(CapHandle, CapPerms, u32)],
    taken: &mut [bool],
) {
    let Some(topo) = azos_topology::get() else { return };
    let Some(task) = topo.tasks().get(row) else { return };
    let specs = topo.caps_of(task);
    let n = specs.len();
    let tpl = if n <= TMAX { template_get(row) } else { None };
    let mut al = Aligner { cand, taken, cursor: 0 };
    let mut remint = [false; TMAX];
    if let Some(tpl) = tpl {
        // One hold of the child's table for every entry the template answers.
        let _ = azos_caps::cap_store::with_table(child, |t| {
            for (i, cap) in specs.iter().enumerate() {
                if crate::spawn::withheld(cap, filter) || azos_topology::signed::launch_grant_withheld(topo, cap) {
                    continue;
                }
                let e = tpl.ents[i];
                match e.state {
                    T_MINTED => {
                        let kind = CapType::from_raw(e.kind).unwrap_or(CapType::NULL);
                        let perms = CapPerms::from_bits_truncate(e.perms);
                        if !al.take(kind, perms, e.res) {
                            let _ = t.grant_raw(kind, perms, e.res);
                        }
                    }
                    T_NONE => {}
                    _ => remint[i] = true,
                }
            }
        });
        for (i, cap) in specs.iter().enumerate() {
            if remint[i] {
                let _ = mint_one(child, row, cap, &mut al);
            }
        }
        return;
    }
    // No template: every minter, recording what each pure kind produced.
    let mut ents = [TENT_NONE; TMAX];
    for (i, cap) in specs.iter().enumerate() {
        if crate::spawn::withheld(cap, filter) || azos_topology::signed::launch_grant_withheld(topo, cap) {
            continue;
        }
        let got = mint_one(child, row, cap, &mut al);
        if i < TMAX && !azos_caps::cap::objref::is_packed_kind(cap.kind.into()) {
            ents[i] = match got {
                Some((kind, perms, res)) => {
                    TEnt { state: T_MINTED, kind: kind.raw(), perms: perms.bits(), res }
                }
                None => TEnt { state: T_NONE, ..TENT_NONE },
            };
        }
    }
    if n <= TMAX {
        template_put(row, n, &ents);
    }
}

/// Finds the parent reservation that is exactly a minted row capability ([`find_candidate`]).
struct Aligner<'a> {
    cand: &'a [(CapHandle, CapPerms, u32)],
    taken: &'a mut [bool],
    cursor: usize,
}

impl Aligner<'_> {
    /// True when a parent reservation is exactly `(kind, perms, res)`. It is filled with that capability once seeding ends.
    fn take(&mut self, kind: CapType, perms: CapPerms, res: u32) -> bool {
        let Some(i) = find_candidate(self.cand, self.taken, &mut self.cursor, kind, perms, res) else {
            return false;
        };
        self.taken[i] = true;
        true
    }
}

/// Mint one row capability into `child`. If a parent reservation is already that capability, drop the fresh mint.
fn mint_one(
    child: u32,
    row: usize,
    cap: &azos_topology::CapSpec<'_>,
    al: &mut Aligner<'_>,
) -> Option<(CapType, CapPerms, u32)> {
    let azos_ipc::cap_seed::SeedOutcome::Minted(m) =
        azos_ipc::cap_seed::seed_row_cap_ops(child, row, cap.kind, cap.grant_perms(), cap.target.as_str(), cap.ops)
    else {
        return None;
    };
    azos_caps::cap_store::with_table(child, |t| {
        let (kind, perms, res) = t.peek_raw(m)?;
        // A badged or caveated mint (an op mask) keeps its slot. A
        // placeholder would replace it with the bare capability.
        let plain = t.is_plain_root(m);
        if plain && al.take(kind, perms, res) {
            t.delete_raw(m);
        }
        Some((kind, perms, res))
    })
    .flatten()
}

/// Bit `k` is set when row `row` declares a capability of kind `k`.
fn row_kind_mask(row: usize) -> u64 {
    let Some(topo) = azos_topology::get() else { return 0 };
    let Some(task) = topo.tasks().get(row) else { return 0 };
    topo.caps_of(task).iter().fold(0u64, |m, c| m | 1u64 << ((c.kind as u8) & 63))
}
