// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_abi::cap::swap_name::{grant_ok, of_target, MAX};
use azos_abi::cap::{ty, CapHandle, CapKind, CapPerms, HandleMask, HandleWord, CAP_NULL};

const SAMPLE: [(u32, u32); 5] = [(1, 0), (1, 5), (7, 1023), (0xFFFF, 1), (0xFFFF, 1023)];

fn handles() -> impl Iterator<Item = CapHandle> {
    SAMPLE.iter().map(|&(g, s)| CapHandle::pack_checked(ty::ENDPOINT, g, s).expect("fits"))
}

fn masks() -> impl Iterator<Item = HandleMask> {
    (0..64u64).map(|i| HandleMask::from_key(i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i << 7)))
}

#[test]
fn in_range_word_is_handle() {
    assert_eq!(CapHandle::from_wire(5).unwrap().to_wire(), 5);
    for h in handles() {
        assert_eq!(CapHandle::from_wire(h.to_wire()), Some(h));
        assert_eq!(CapHandle::from_word(h.to_word()), Some(h));
    }
}

/// **A word opens only when what is no field of a handle is 0 under the mask**: one flipped bit of the check, of the top of the slot or
/// bit 63 names nothing, and is never cut down to the handle in the rest.
///
/// **Canary (mutant `handle-check-unread`).** The word names the handle its other bits spell.
#[test]
fn flipped_check_opens_nothing() {
    for m in masks().chain([HandleMask::NONE]) {
        for h in handles() {
            for bit in (16..24).chain(40..57).chain([63]) {
                assert_eq!(CapHandle::open(h.seal(m) ^ 1u64 << bit, m), None, "bit {bit}");
            }
        }
    }
}

#[test]
fn bit_63_is_no_handle() {
    assert_eq!(CapHandle::from_wire(1u64 << 63), None);
    assert_eq!(CapHandle::from_wire(u64::MAX), None);
}

#[test]
fn a_return_is_never_negative() {
    for h in handles() {
        assert_eq!(h.to_ret() as u64, h.to_wire());
        assert!(h.to_ret() > 0);
    }
    assert!(CapHandle::ret_word(1u64 << 63) >= 0);
    assert!(CapHandle::ret_word(u64::MAX) >= 0);
}

#[test]
fn a_sealed_handle_opens() {
    for m in masks() {
        for h in handles() {
            assert_eq!(CapHandle::open(h.seal(m), m), Some(h));
        }
    }
}

#[test]
fn another_mask_opens_nothing() {
    let ms: Vec<_> = masks().collect();
    for h in handles() {
        for a in &ms {
            for b in &ms {
                if a.bits() != b.bits() {
                    assert_ne!(CapHandle::open(h.seal(*a), *b), Some(h));
                }
            }
        }
    }
}

#[test]
fn kind_stays_in_the_clear() {
    let m = HandleMask::from_key(u64::MAX);
    for h in handles() {
        let sealed = CapHandle::from_wire(h.seal(m)).expect("a sealed word is a word");
        assert_eq!(sealed.kind(), h.kind());
        assert_eq!(h.seal(m) >> 63, 0);
    }
}

#[test]
fn null_stays_null() {
    for m in masks() {
        assert_eq!(CAP_NULL.seal(m), 0);
        assert_eq!(CapHandle::open(0, m), None);
    }
    assert_eq!(CAP_NULL.seal(HandleMask::NONE), 0);
}

#[test]
fn mask_is_cut_to_region() {
    assert_eq!(HandleMask::from_key(u64::MAX).bits(), HandleMask::SEAL_REGION);
    assert_eq!(HandleMask::from_key(0).bits(), HandleMask::NONE.bits());
    let h = CapHandle::pack_checked(ty::ENDPOINT, 3, 4).expect("fits");
    assert_eq!(h.seal(HandleMask::NONE), h.to_wire());
}

#[test]
fn pack_checked_never_masks() {
    let g = CapHandle::MAX_GENERATION as u32;
    assert!(CapHandle::pack_checked(ty::ENDPOINT, g, (1 << CapHandle::SLOT_BITS) - 1).is_some());
    assert_eq!(CapHandle::pack_checked(ty::ENDPOINT, g + 1, 0), None);
    assert_eq!(CapHandle::pack_checked(ty::ENDPOINT, 0, 1 << CapHandle::SLOT_BITS), None);
}

#[test]
fn handle_word_is_register_wide() {
    use azos_abi::cap::{targets::File, Cap, CapRef};
    use core::mem::size_of;

    assert_eq!(size_of::<HandleWord>(), size_of::<usize>());
    assert_eq!(size_of::<CapHandle>(), size_of::<HandleWord>());
    assert_eq!(size_of::<HandleMask>(), size_of::<HandleWord>());
    assert_eq!(size_of::<Option<Cap<File>>>(), size_of::<HandleWord>());
    assert_eq!(size_of::<Option<CapRef<'static, File>>>(), size_of::<HandleWord>());
    assert_eq!(size_of::<HandleWord>(), 8, "the host has the 64-bit layout");
}

#[test]
fn fields_round_trip() {
    for (&(generation, slot), h) in SAMPLE.iter().zip(handles()) {
        assert_eq!(h.slot(), slot);
        assert_eq!(h.generation(), generation);
    }
}

/// **A target is `swap.` and a row name, whole.**
#[test]
fn the_target_names_one_row() {
    assert_eq!(of_target("swap.disk0"), Some("disk0"));
    assert_eq!(of_target("swap."), None);
    assert_eq!(of_target("disk0"), None);
    assert_eq!(of_target("swap.a/b"), None);
    assert_eq!(of_target(&format!("swap.{}", "a".repeat(MAX))).map(str::len), Some(MAX));
    assert_eq!(of_target(&format!("swap.{}", "a".repeat(MAX + 1))), None);
}

/// **A grant is `WRITE` alone and never lent**, and the type is a `Node` class of its own.
#[test]
fn a_grant_is_write_alone() {
    assert!(grant_ok("swap.disk0", CapPerms::WRITE, false));
    assert!(!grant_ok("swap.disk0", CapPerms::WRITE, true));
    assert!(!grant_ok("swap.disk0", CapPerms::RW, false));
    assert!(!grant_ok("swap.disk0", CapPerms::READ, false));
    assert!(!grant_ok("swap.", CapPerms::WRITE, false));
    assert_eq!(ty::SWAP.kind(), CapKind::Node);
    assert!(ty::SWAP != ty::FILE && ty::SWAP != ty::LAUNCH && ty::SWAP != ty::SOCKET);
}
