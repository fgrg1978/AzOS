// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A pool index and the generation of the object at that index, packed into
//! [`CapSlot::resource`](super::CapSlot) as `gen << idx_bits | idx`.
//!
//! `Port` uses the smallest width holding indices `0..MAX_PORTS` (the width
//! holds `MAX - 1`, not `MAX`). Kconfig bounds `MAX_PORTS` to `4..=65536`, so
//! at least [`MIN_GEN_BITS`] remain. `Shm` and `IoRing` stay at 8 index bits:
//! their pools are source literals this file is compiled without, and a bare
//! value below 256 is generation 0. Generation 0 is vacant, so a bare in-range
//! index never matches a live object.
//!
//! The generation is per slot (`next_gen[i]`, never reset by destroy).
//! [`SlotGen::Gen`] stamps that value; [`SlotGen::Wrap`] (including the
//! mid-sweep sentinel 0) makes the caller drop the pool lock, [`sweep_index`]
//! only that index, then retry at 1. The slot is free, so the sweep revokes
//! nothing live. It still takes O(`MAX_TASKS`) cap-table locks — the accepted
//! cost of not widening `CapSlot::resource` — once per `gen_max` reuses of
//! that one slot.
//!
//! Declared inside `cap.rs` and re-exported, so a host crate that mounts
//! `cap.rs` compiles this file with no mount of its own.

use super::{ty, Cap, CapPerms, CapTarget, CapType};

pub use azos_common::slot_ref::{take_slot_gen, Layout, SlotGen, MIN_GEN_BITS, SHM};

/// `Cap<Port>`: sized by `azos_limits::MAX_PORTS`.
pub const PORT: Layout = Layout::for_slots(azos_limits::MAX_PORTS);
/// `Cap<IoRing>`: 8 index bits (the pool asserts its 16 slots fit).
pub const IO_RING: Layout = Layout::fixed(8);
/// `Cap<Endpoint>`: 8 index bits. The pool is a fixed 32 slots; a Kconfig
/// knob would buy nothing those bits do not already give.
pub const ENDPOINT: Layout = Layout::fixed(8);

// Built profile keeps `MIN_GEN_BITS`. The Kconfig range is in the module doc.
const _: () = assert!(PORT.gen_bits() >= MIN_GEN_BITS, "Port: fewer than 16 generation bits");
const _: () = assert!(SHM.gen_bits() >= MIN_GEN_BITS, "Shm: fewer than 16 generation bits");
const _: () = assert!(IO_RING.gen_bits() >= MIN_GEN_BITS, "IoRing: fewer than 16 generation bits");
const _: () = assert!(ENDPOINT.gen_bits() >= MIN_GEN_BITS, "Endpoint: fewer than 16 generation bits");

// Every index `0..MAX` fits, and the width is the smallest that does.
const _: () = assert!(
    azos_limits::MAX_PORTS as u64 <= 1u64 << PORT.idx_bits(),
    "Port: an index does not fit its layout"
);
const _: () = assert!(
    PORT.idx_bits() == 0 || azos_limits::MAX_PORTS as u64 > 1u64 << (PORT.idx_bits() - 1),
    "Port: the index width is not the smallest"
);

/// The layout of `kind`, or `None` for a kind that stores a bare resource.
#[inline]
pub const fn layout(kind: CapType) -> Option<Layout> {
    match kind {
        ty::PORT => Some(PORT),
        ty::SHM => Some(SHM),
        ty::IORING => Some(IO_RING),
        ty::ENDPOINT => Some(ENDPOINT),
        _ => None,
    }
}

/// Does a capability of `kind` store a packed resource?
#[inline]
pub const fn is_packed_kind(kind: CapType) -> bool {
    layout(kind).is_some()
}

/// Pack for `kind`. A kind that is not packed stores `idx` as is.
#[inline]
pub const fn pack(kind: CapType, idx: u32, gen: u32) -> u32 {
    match layout(kind) {
        Some(l) => l.pack(idx, gen),
        None => idx,
    }
}

/// The index a `resource` of `kind` names: the index half for a packed kind,
/// the resource itself for every other kind.
#[inline]
pub const fn idx(kind: CapType, r: u32) -> u32 {
    match layout(kind) {
        Some(l) => l.idx(r),
        None => r,
    }
}

/// The generation half of a `resource` of `kind`; 0 for a kind that is not
/// packed.
#[inline]
pub const fn gen(kind: CapType, r: u32) -> u32 {
    match layout(kind) {
        Some(l) => l.gen(r),
        None => 0,
    }
}

/// Same as [`idx`]; the name `CapTable::lookup` reads.
#[inline]
pub const fn resource_index(kind: CapType, r: u32) -> u32 {
    idx(kind, r)
}

/// Mint a packed resource into `tid`'s table. `None` for a full table or a
/// `tid` with no live task. The `debug_assert` catches a packed kind minted
/// through the wrong path. Must not be called with a cap-table lock held.
pub fn grant_packed<T: CapTarget>(tid: u32, perms: CapPerms, r: u32) -> Option<Cap<T>> {
    debug_assert!(is_packed_kind(T::TYPE));
    crate::cap_store::grant::<T>(tid, perms, r)
}

/// Revoke every capability of `kind` naming index `idx`, in every table.
/// Returns how many. The caller has dropped the pool lock: this walk takes
/// one cap-table lock at a time, and `port_destroy_cap` takes table then pool.
pub fn sweep_index(kind: CapType, idx: u32) -> usize {
    crate::cap_store::revoke_index_in_every_table(kind, idx)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    const KINDS: [Layout; 3] = [PORT, SHM, IO_RING];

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

    const PACKED: [(CapType, Layout); 3] = [
        (ty::PORT, PORT),
        (ty::SHM, SHM),
        (ty::IORING, IO_RING),
    ];

    /// The pool size behind each packed kind, in the built profile. `Shm` and
    /// `IoRing` are checked over their whole 8-bit index range.
    fn slots(kind: CapType) -> usize {
        match kind {
            ty::PORT => azos_limits::MAX_PORTS,
            _ => 1 << 8,
        }
    }

    fn edge_gens(l: Layout) -> [u32; 7] {
        let m = l.gen_max();
        [1, 2, 0xFF, 0x100, 0xFFFF, m - 1, m]
    }

    /// 16 slots take 4 bits (16 itself is never an index). Canary: size by
    /// `slots` instead of `slots - 1` in `for_slots` and 16 reads 5.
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

    /// Profile defaults and the Kconfig range (`MAX_PORTS` 8/32/512, range
    /// `4..=65536`). The compile-time asserts cover only the built profile.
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
        assert_eq!((SHM.idx_bits(), IO_RING.idx_bits()), (8, 8));
    }

    /// Canary: shift the generation by one bit less in `Layout::pack`.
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

    /// Canary: give `Shm` 4 index bits (`Layout::for_slots(16)`); bare 16
    /// reads generation 1.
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
    fn port_shm_and_io_ring_are_packed() {
        for (kind, l) in PACKED {
            assert!(is_packed_kind(kind), "{kind:?}");
            assert_eq!(layout(kind), Some(l));
        }
        for k in [CapType::NULL, ty::FILE, ty::SOCKET] {
            assert!(!is_packed_kind(k), "{k:?}");
            assert_eq!(resource_index(k, 0x1234_5678), 0x1234_5678, "{k:?}");
            assert_eq!(gen(k, 0x1234_5678), 0, "{k:?}");
            assert_eq!(pack(k, 7, 99), 7, "{k:?}");
        }
        assert_eq!(resource_index(ty::SHM, SHM.pack(7, 99)), 7);
        assert_eq!(resource_index(ty::PORT, PORT.pack(7, 99)), 7);
    }

    /// Canary: return `Gen(next_gen)` for `next_gen > gen_max`.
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
