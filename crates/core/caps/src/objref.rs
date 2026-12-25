// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Packed `CapSlot::resource`: `gen << idx_bits | idx`. Generation 0 is vacant, so a bare in-range index never matches a live object.
//! The index width is the smallest that holds `0..MAX`, not `MAX` itself. `Shm` uses the shared 12-bit layout and `IoRing` uses 8 index bits. Every legal `MAX_PORTS` (`range 4 65536`) leaves at least [`MIN_GEN_BITS`].
//! A wrap revokes one free slot's stale capabilities only (`sweep_index`). Still O(`MAX_TASKS`) cap-table locks, once per `gen_max` reuses of that slot, rather than widening `CapSlot::resource` to 64 bits. No pool lock is held across the walk.

use core::sync::atomic::{AtomicU32, Ordering};

use super::{ty, Cap, CapPerms, CapTarget, CapType};

pub use azos_common::slot_ref::{take_slot_gen, Layout, SlotGen, MIN_GEN_BITS, SHM};

/// `Cap<Port>`: sized by `azos_limits::MAX_PORTS`.
pub const PORT: Layout = Layout::for_slots(azos_limits::MAX_PORTS);
/// `Cap<IoRing>`: 8 index bits (the pool asserts its 16 slots fit).
pub const IO_RING: Layout = Layout::fixed(8);
/// `Cap<Endpoint>`: 8 index bits. The pool is a fixed 32 slots. A `MAX_ENDPOINTS` knob would change nothing.
pub const ENDPOINT: Layout = Layout::fixed(8);
/// `Cap<Domain>`: the domain key, one slot per task (`azos_sched::domain::LAYOUT`, which this crate cannot name under the host shims).
pub const DOMAIN: Layout = Layout::for_slots(azos_limits::MAX_TASKS);
/// `Cap<Socket>`: the socket number (`azos_net::socket::SOCKET_ID`), sized by `azos_limits::MAX_SOCKETS`.
pub const SOCKET: Layout = Layout::for_slots(azos_limits::MAX_SOCKETS);
/// `Cap<File>` naming a descriptor (`azos_fs::FILE_REF`). One naming a directory tree is past it and is not packed.
pub const FILE: Layout = azos_common::slot_ref::file(azos_limits::MAX_FDS);

/// `Cap<Mmio>`: a device of the hardware bus, 12 index bits (Kconfig `HWBUS_MAX_DEVICES` is at most 4096).
pub const MMIO: Layout = Layout::fixed(12);

const _: () = assert!(MMIO.gen_bits() >= MIN_GEN_BITS, "Mmio: fewer than 16 generation bits");
const _: () = assert!(PORT.gen_bits() >= MIN_GEN_BITS, "Port: fewer than 16 generation bits");
const _: () = assert!(SHM.gen_bits() >= MIN_GEN_BITS, "Shm: fewer than 16 generation bits");
const _: () = assert!(IO_RING.gen_bits() >= MIN_GEN_BITS, "IoRing: fewer than 16 generation bits");
const _: () = assert!(ENDPOINT.gen_bits() >= MIN_GEN_BITS, "Endpoint: fewer than 16 generation bits");
const _: () = assert!(DOMAIN.gen_bits() >= MIN_GEN_BITS, "Domain: fewer than 16 generation bits");
const _: () = assert!(SOCKET.gen_bits() >= MIN_GEN_BITS, "Socket: fewer than 16 generation bits");
const _: () = assert!(FILE.gen_bits() >= MIN_GEN_BITS, "File: fewer than 16 generation bits");
const _: () = assert!(
    FILE.holds(crate::file_cap::TREE_RESOURCE_BASE - 1) && !FILE.holds(crate::file_cap::TREE_RESOURCE_BASE),
    "File: a descriptor reference reads as a tree"
);

const _: () = assert!(
    azos_limits::MAX_PORTS as u64 <= 1u64 << PORT.idx_bits(),
    "Port: an index does not fit its layout"
);
const _: () = assert!(
    PORT.idx_bits() == 0 || azos_limits::MAX_PORTS as u64 > 1u64 << (PORT.idx_bits() - 1),
    "Port: the index width is not the smallest"
);

/// A wired IRQ resource has 10 line bits and the generation of the line's binding above them. Bit 31 identifies MSI and is outside
/// this layout. The generation is only meaningful to the kernel.
pub const IRQ_LINE_BITS: u32 = 10;
/// The binding of a PCI function's message: bits 30 and 31, then the number that names the binding alone.
pub const IRQ_MESSAGE: u32 = azos_abi::cap::retired_resource::IRQ_MSI_LINE | 1 << 30;
/// What a sweep of every message's handle walks as: line 0, which no controller has and no bind takes.
pub const IRQ_MESSAGE_SWEEP: u32 = 0;
static IRQ_SWEEPING: [AtomicU32; 1 << (IRQ_LINE_BITS - 5)] = [const { AtomicU32::new(0) }; 1 << (IRQ_LINE_BITS - 5)];

/// What to purge before a generation repeats: a pool kind's slot, a wired line for an IRQ capability that carries a generation. IRQ
/// seeds and MSI slots stay live across every wired binding wrap. The handles of the messages of PCI functions go together.
pub(crate) const fn sweep_slot(kind: CapType, resource: u32) -> Option<u32> {
    if kind.raw() == ty::IRQ.raw() {
        if resource & IRQ_MESSAGE == IRQ_MESSAGE {
            return Some(IRQ_MESSAGE_SWEEP);
        }
        if resource >= 1 << IRQ_LINE_BITS && resource & azos_abi::cap::retired_resource::IRQ_MSI_LINE == 0 {
            return Some(resource & ((1 << IRQ_LINE_BITS) - 1));
        }
        return None;
    }
    match layout(kind) {
        Some(l) if l.holds(resource) => Some(l.idx(resource)),
        _ => None,
    }
}

/// The layout of `kind`, or `None` for a kind that stores a bare resource.
#[inline]
pub const fn layout(kind: CapType) -> Option<Layout> {
    match kind {
        ty::PORT => Some(PORT),
        ty::SHM => Some(SHM),
        ty::IORING => Some(IO_RING),
        ty::ENDPOINT => Some(ENDPOINT),
        ty::DOMAIN => Some(DOMAIN),
        ty::SOCKET | ty::NET_LISTENER | ty::NET_STREAM | ty::NET_DATAGRAM => Some(SOCKET),
        ty::FILE => Some(FILE),
        ty::MMIO => Some(MMIO),
        _ => None,
    }
}

/// Does every capability of `kind` store a packed resource, which a table answers for by its index half? Not `File`: a directory
/// tree is a bare resource. Nor `Mmio`: who names a device by its whole handle asks for that one and for none that took its slot.
#[inline]
pub const fn is_packed_kind(kind: CapType) -> bool {
    layout(kind).is_some() && !matches!(kind, ty::FILE | ty::MMIO)
}

/// Pack for `kind`. A kind that is not packed stores `idx` as is.
#[inline]
pub const fn pack(kind: CapType, idx: u32, gen: u32) -> u32 {
    match layout(kind) {
        Some(l) => l.pack(idx, gen),
        None => idx,
    }
}

/// Index half of a packed `resource`, or the resource itself when `kind` is not packed.
#[inline]
pub const fn idx(kind: CapType, r: u32) -> u32 {
    match layout(kind) {
        Some(l) if l.holds(r) => l.idx(r),
        _ => r,
    }
}

/// Generation half of a packed `resource`, or 0 when `kind` is not packed.
#[inline]
pub const fn gen(kind: CapType, r: u32) -> u32 {
    match layout(kind) {
        Some(l) if l.holds(r) => l.gen(r),
        _ => 0,
    }
}

/// What `CapTable::lookup` compares: the index half for a packed kind, the whole resource for any other.
#[inline]
pub const fn resource_index(kind: CapType, r: u32) -> u32 {
    if is_packed_kind(kind) { idx(kind, r) } else { r }
}

/// `None` for a full table or a `tid` naming no live task.
/// Do not call with a cap-table lock held. `cap_store`'s locks do not nest.
pub fn grant_packed<T: CapTarget>(tid: u32, perms: CapPerms, r: u32) -> Option<Cap<T>> {
    debug_assert!(is_packed_kind(T::TYPE));
    crate::cap_store::grant::<T>(tid, perms, r)
}

// REQ-018
/// How many capabilities of `kind` naming index `idx` were revoked, across every per-task table.
/// The slot is free, so a match is stale. No pool lock: destroy holds a table lock, then a pool lock.
pub fn sweep_index(kind: CapType, idx: u32) -> usize {
    crate::cap_store::revoke_index_in_every_table(kind, idx)
}

/// First bit of each packed kind's indexes in [`SWEEPING`] (by `CapType::raw`; `u32::MAX` if unpacked), and the bit count.
const fn sweep_layout() -> ([u32; 256], usize) {
    let (mut base, mut raw, mut bits) = ([u32::MAX; 256], 0, 0usize);
    while raw < 256 {
        let packed = match CapType::from_raw(raw as u8) {
            Some(k) => layout(k),
            None => None,
        };
        if let Some(l) = packed {
            base[raw] = bits as u32;
            bits += 1 << l.idx_bits();
        }
        raw += 1;
    }
    (base, bits)
}

static SWEEP_BASE: [u32; 256] = sweep_layout().0;
const SWEEP_WORDS: usize = sweep_layout().1.div_ceil(32);

/// Indexes a wrap sweep is walking. Marked before the first table lock, so a move under a table the
/// sweep has released sees the mark: no capability lands behind the sweep.
static SWEEPING: [AtomicU32; SWEEP_WORDS] = [const { AtomicU32::new(0) }; SWEEP_WORDS];

/// The word and bit that mark `idx` of `kind` as swept; `None` for an unpacked kind.
pub(crate) fn sweep_mark(kind: CapType, idx: u32) -> Option<(&'static AtomicU32, u32)> {
    if kind == ty::IRQ {
        return Some((IRQ_SWEEPING.get(idx as usize / 32)?, 1 << (idx % 32)));
    }
    let b = SWEEP_BASE[kind.raw() as usize].checked_add(idx)? as usize;
    Some((SWEEPING.get(b / 32)?, 1 << (b % 32)))
}

/// Walks that take back ports or lines by range: a count for each of the two kinds, whose resources are no index.
static RANGE_WALKS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

/// The count of walks over `kind`, `None` for a kind no range walk takes.
pub(crate) fn range_walks(kind: CapType) -> Option<&'static AtomicU32> {
    match kind {
        ty::IRQ => Some(&RANGE_WALKS[0]),
        ty::IOPORT => Some(&RANGE_WALKS[1]),
        _ => None,
    }
}

/// Does `resource` of an interrupt capability name `line`: a wired one, as its seed or as a binding of it, or a slot (bit 31), which is
/// its own resource?
pub(crate) const fn names_line(resource: u32, line: u32) -> bool {
    if (resource | line) & azos_abi::cap::retired_resource::IRQ_MSI_LINE != 0 {
        return resource == line;
    }
    resource & ((1 << IRQ_LINE_BITS) - 1) == line
}

/// A move or copy of this capability would outlive the sweep of its index, or a walk over its kind, which takes every interrupt
/// capability but the handle of a function's message. The caller holds the receiving table lock.
pub(crate) fn being_swept(kind: CapType, resource: u32) -> bool {
    let ranged = kind != ty::IRQ || resource & IRQ_MESSAGE != IRQ_MESSAGE;
    if ranged && range_walks(kind).is_some_and(|w| w.load(Ordering::Relaxed) != 0) {
        return true;
    }
    sweep_slot(kind, resource).and_then(|i| sweep_mark(kind, i))
        .is_some_and(|(w, bit)| w.load(Ordering::Relaxed) & bit != 0)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    const KINDS: [Layout; 5] = [PORT, SHM, IO_RING, DOMAIN, SOCKET];

    // REQ-018
    #[kani::proof]
    fn pack_unpack_round_trip() {
        let k: usize = kani::any();
        kani::assume(k < KINDS.len());
        let l = KINDS[k];
        let i: u32 = kani::any();
        let g: u32 = kani::any();
        kani::assume(i <= l.idx_mask() && g <= l.gen_max());
        let r = l.pack(i, g);
        assert!(l.idx(r) == i);
        assert!(l.gen(r) == g);
    }

    // REQ-018
    #[kani::proof]
    fn a_taken_slot_generation_is_never_zero() {
        let k: usize = kani::any();
        kani::assume(k < KINDS.len());
        let next_gen: u32 = kani::any();
        if let SlotGen::Gen(gen) = take_slot_gen(next_gen, KINDS[k]) {
            assert!(gen != 0);
            assert!(gen <= KINDS[k].gen_max());
            assert!(gen == next_gen);
        }
    }

    // REQ-018
    #[kani::proof]
    fn a_bare_index_never_matches_a_live_generation() {
        let k: usize = kani::any();
        kani::assume(k < KINDS.len());
        let l = KINDS[k];
        let r: u32 = kani::any();
        let live: u32 = kani::any();
        kani::assume(r <= l.idx_mask());
        kani::assume(live != 0 && live <= l.gen_max());
        assert!(l.gen(r) != live);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKED: [(CapType, Layout); 8] = [
        (ty::PORT, PORT),
        (ty::SHM, SHM),
        (ty::IORING, IO_RING),
        (ty::DOMAIN, DOMAIN),
        (ty::SOCKET, SOCKET),
        (ty::NET_LISTENER, SOCKET),
        (ty::NET_STREAM, SOCKET),
        (ty::NET_DATAGRAM, SOCKET),
    ];

    /// `Shm` and `IoRing` are checked over their whole 8-bit index range.
    fn slots(kind: CapType) -> usize {
        match kind {
            ty::PORT => azos_limits::MAX_PORTS,
            ty::DOMAIN => azos_limits::MAX_TASKS,
            t if t.names_socket() => azos_limits::MAX_SOCKETS,
            _ => 1 << 8,
        }
    }

    fn edge_gens(l: Layout) -> [u32; 7] {
        let m = l.gen_max();
        [1, 2, 0xFF, 0x100, 0xFFFF, m - 1, m]
    }

    /// **Canary.** Size by `slots` instead of `slots - 1` in `for_slots`: 16 reads 5.
    #[test]
    fn the_index_width_is_the_smallest_that_holds_every_index() {
        let table: [(usize, u32); 16] = [
            (1, 0), (2, 1), (3, 2), (4, 2), (5, 3), (8, 3), (9, 4), (16, 4),
            (17, 5), (32, 5), (33, 6), (256, 8), (512, 9), (4096, 12), (4097, 13), (65536, 16),
        ];
        for (n, bits) in table {
            let l = Layout::for_slots(n);
            assert_eq!(l.idx_bits(), bits, "{n} slots");
            assert!((n as u64) <= 1u64 << l.idx_bits(), "{n}: index {} fits", n - 1);
            if bits > 0 {
                assert!((n as u64) > 1u64 << (bits - 1), "{n}: a narrower width would do");
            }
            assert_eq!(l.idx_bits() + l.gen_bits(), 32);
        }
    }

    #[test]
    fn every_profile_keeps_sixteen_generation_bits() {
        for (what, n, gen_bits) in [
            ("embedded ports", 8, 29), ("edge ports", 32, 27), ("fleet ports", 512, 23),
            ("range limit", 65536, 16),
        ] {
            let l = Layout::for_slots(n);
            assert_eq!(l.gen_bits(), gen_bits, "{what}");
            assert!(l.gen_bits() >= MIN_GEN_BITS, "{what}");
        }
        assert!(Layout::for_slots(65537).gen_bits() < MIN_GEN_BITS, "past the range the floor fails");
        assert_eq!(PORT, Layout::for_slots(azos_limits::MAX_PORTS));
        assert_eq!((SHM.idx_bits(), IO_RING.idx_bits()), (12, 8));
    }

    /// **Canary.** Shift the generation by one bit less in `Layout::pack`: the round trip fails for every kind.
    #[test]
    fn pack_round_trips_every_index_at_the_edge_generations() {
        for (kind, l) in PACKED {
            for i in 0..slots(kind) as u32 {
                for g in edge_gens(l) {
                    let r = l.pack(i, g);
                    assert_eq!((l.idx(r), l.gen(r)), (i, g), "{kind:?} idx {i} gen {g:#x}");
                    assert_eq!(r, pack(kind, i, g));
                    assert_eq!((idx(kind, r), gen(kind, r)), (i, g));
                }
            }
            assert_eq!(l.pack(l.idx_mask(), l.gen_max()), u32::MAX, "{kind:?}");
        }
    }

    /// **Canary.** Give `Shm` 4 index bits (`Layout::for_slots(16)`): the bare value 16 reads generation 1.
    #[test]
    fn a_bare_index_has_generation_zero() {
        for (kind, l) in PACKED {
            for i in 0..slots(kind) as u32 {
                assert_eq!(l.gen(i), 0, "{kind:?} {i}");
                assert_eq!(l.idx(i), i, "{kind:?} {i}");
            }
        }
    }

    #[test]
    fn the_pool_kinds_are_packed() {
        for (kind, l) in PACKED {
            assert!(is_packed_kind(kind), "{kind:?}");
            assert_eq!(layout(kind), Some(l));
        }
        for k in [CapType::NULL, ty::TASK, ty::NET] {
            assert!(!is_packed_kind(k), "{k:?}");
            assert_eq!(resource_index(k, 0x1234_5678), 0x1234_5678, "{k:?}");
            assert_eq!(gen(k, 0x1234_5678), 0, "{k:?}");
            assert_eq!(pack(k, 7, 99), 7, "{k:?}");
        }
        assert_eq!(resource_index(ty::SHM, SHM.pack(7, 99)), 7);
        assert_eq!(resource_index(ty::PORT, PORT.pack(7, 99)), 7);
    }

    /// **Canary.** Drop `holds` from `idx`: the tree reads as descriptor 3, and a sweep of that index revokes it.
    #[test]
    fn a_tree_is_no_descriptor() {
        let tree = crate::file_cap::TREE_RESOURCE_BASE + 3;
        let fd = pack(ty::FILE, 3, 99);
        assert_eq!((idx(ty::FILE, fd), gen(ty::FILE, fd)), (3, 99));
        assert_eq!((idx(ty::FILE, tree), gen(ty::FILE, tree)), (tree, 0));
        assert!(!crate::file_cap::is_tree_resource(FILE.pack(FILE.idx_mask(), FILE.gen_max())), "the largest reference");
        assert!(!is_packed_kind(ty::FILE));
        assert_eq!(resource_index(ty::FILE, fd), fd, "a lookup compares the whole reference");
    }

    // REQ-018
    /// `0` is the mid-sweep sentinel and answers `Wrap`.
    /// **Canary.** Return `Gen(next_gen)` for `next_gen > gen_max`: the wrap assertions below start passing a generation past the field's width to a pool's `pack`.
    #[test]
    fn take_slot_gen_hands_out_one_to_gen_max_then_wraps() {
        let mut widths = [Layout::fixed(16), Layout::fixed(12), Layout::fixed(8),
                          PORT, SHM];
        widths.sort_by_key(|l| l.gen_bits());
        for l in widths {
            assert_eq!(take_slot_gen(0, l), SlotGen::Wrap, "{l:?}: the mid-sweep sentinel");
            assert_eq!(take_slot_gen(1, l), SlotGen::Gen(1), "{l:?}");
            assert_eq!(take_slot_gen(2, l), SlotGen::Gen(2), "{l:?}");
            assert_eq!(take_slot_gen(l.gen_max(), l), SlotGen::Gen(l.gen_max()), "{l:?}: the last generation");
            assert_eq!(take_slot_gen(l.gen_max() + 1, l), SlotGen::Wrap, "{l:?}: exhausted");
            assert_eq!(take_slot_gen(u32::MAX, l), SlotGen::Wrap, "{l:?}");
        }
    }
}
