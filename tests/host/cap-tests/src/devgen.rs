// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The table is process-wide, so each test uses a key of its own.

use super::*;
use azos_common::devgen;
use crate::cap::targets::{Domain, Endpoint};
use crate::cap::{CapExt, Caveats, Warrant};

#[test]
fn a_bump_moves_one_device_and_the_generation_skips_zero() {
    assert_eq!(devgen::current(200, 5), 0);
    assert_eq!(devgen::bump(200, 5), Some(1));
    assert_eq!(devgen::bump(200, 5), Some(2));
    assert_eq!((devgen::current(200, 5), devgen::current(200, 6), devgen::current(201, 5)), (2, 0, 0));
    assert!(devgen::tracked(devgen::KEY_MOTOR) && !devgen::tracked(8) && !devgen::tracked(10));
    let mut g = 0;
    for _ in 0..65_535 {
        g = devgen::bump(202, 1).unwrap();
    }
    assert_eq!(g, 0xffff);
    assert_eq!(devgen::bump(202, 1), Some(1), "past 0xffff the generation is 1, never 0");
}

/// The generation rides the extension word between the badge and the rights
/// width, and a word that carries none decodes as it did.
#[test]
fn the_generation_sits_between_the_badge_and_the_rights() {
    let e = CapExt { badge: 0xdead_beef, gen: 0x1234, rights_hi: 0x56 };
    assert_eq!(e.encode(), 0x0056_1234_dead_beef);
    assert_eq!(CapExt::decode(e.encode()), e);
    assert_eq!(CapExt::decode(7), CapExt { badge: 7, gen: 0, rights_hi: 0 });
    assert_eq!(CapExt::NONE.encode(), 0);
}

/// **No capability holds a spare bit of the extension word**: a mint that asks for one is refused, and a grant, a
/// badged copy, a derive, a move, a message and a fork copy each leave them 0.
#[test]
fn spare_extension_bits_stay_zero() {
    let _g = guard();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let (a, b) = (fresh_task(), fresh_task());
    let mint = |rights_hi: u8| {
        cap_store::with_table(a.tid, |t| {
            t.grant_warranted(ty::ENDPOINT, CapPerms::WRITE, 3, CapExt { badge: 1, gen: 0, rights_hi }, Warrant::ROOT)
        })
        .flatten()
    };
    for bit in (0..u8::BITS).map(|i| 1u8 << i) {
        assert_eq!(mint(bit).is_some(), bit & CapExt::KNOWN != 0, "bit {bit:#x}");
        assert_eq!(mint(CapExt::KNOWN | bit).is_some(), bit & CapExt::KNOWN != 0, "bit {bit:#x} beside the known ones");
    }

    let spare = |tid: u32, h: CapHandle| {
        let ext = cap_store::with_table(tid, |t| t.ext_of(h)).flatten().expect("a live slot");
        ext.rights_hi & !CapExt::KNOWN
    };
    let plain: Cap<Endpoint> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 3).unwrap();
    let badged: Cap<Endpoint> = cap_store::grant_badged(a.tid, CapPerms::RW_DELEGATE, 3, 7).unwrap();
    let sticky: Cap<Endpoint> = cap_store::grant_badged_sticky(a.tid, CapPerms::RW_DELEGATE, 3, 1 << 30).unwrap();
    for h in [plain.raw(), badged.raw(), sticky.raw()] {
        assert_eq!(spare(a.tid, h), 0, "a grant");
        let fork = cap_store::fork_copy(a.tid, h, b.tid, 3, cap_store::ForkAt::FreeSlot, || {}).expect("a fork copy");
        assert_eq!(spare(b.tid, fork), 0, "a fork copy");
    }
    let child: Cap<Domain> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 9).unwrap();
    let derived = cap_store::derive_copy(a.tid, child.raw(), CapPerms::WRITE, 0, &Caveats::NONE, None).expect("a derive");
    assert_eq!(spare(a.tid, derived), 0, "a derive");
    for h in [plain.raw(), sticky.raw()] {
        let copy = cap_store::mint_badged(a.tid, h, 5, CapPerms::RW_DELEGATE).expect("a badged copy");
        assert_eq!(spare(a.tid, copy), 0, "a badged copy");
        let moved = cap_store::move_cap(a.tid, b.tid, copy, None).expect("a move");
        assert_eq!(spare(b.tid, moved), 0, "a move");
    }
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    let xs = [cap_store::CapXfer::new(sticky.raw(), false)];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut out), Err(CapError::MissingPerms), "a stamped badge cannot travel by message");
    let xs = [cap_store::CapXfer::new(plain.raw(), false)];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut out), Ok(1));
    assert_eq!(spare(b.tid, out[0]), 0, "a message");
}
