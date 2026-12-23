// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stage 2 and the SMMU (`s2.rs`, `smmu.rs`), over a unit that finishes its commands, or does not.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::ops::{self, RAM, SMMU};
use monitor::s2::stage2::S2Attrs;
use monitor::{s2, smmu};

const KEYS: u64 = RAM + 0x1_0000;

/// A unit that stops answering: every change says so, holds for the CPUs, and claims nothing for the devices.
#[test]
fn stuck_smmu_is_never_confinement() {
    start();
    assert!(holds(INV_HOST_S2));
    assert_eq!((host_map(HOLE[0]), host_map(KEYS)), (None, Some((KEYS, S2Attrs::RAM))));
    assert_eq!(smmu::init(SMMU, 0x2_0000, 255), Ok(5));
    assert_eq!(smmu::attach(3, SMMU_S2_ONLY, 0), OK);
    let boot_root = s2::host_s2().unwrap().1;
    assert_eq!(stream_root(3), boot_root);

    ops::stick(true);
    assert_eq!(s2::guard_pages(KEYS, 1), DMA_STALE);
    assert_eq!(host_map(KEYS), None, "out of the kernel's reach all the same");
    assert_eq!(ops::with(|m| m.wiped.clone()), [KEYS], "a device may still read it: nothing is left to read");
    assert!(!holds(INV_GUARDED));
    ops::stick(false);
    assert_eq!(s2::guard_pages(KEYS + 0x1000, 1), OK);
    assert!(holds(INV_GUARDED));
    assert_eq!(ops::with(|m| m.wiped.len()), 1, "a finished guard keeps what the kernel wrote in the page");

    ops::stick(true);
    assert_eq!(lock_image(), DMA_STALE);
    let root = s2::host_s2().unwrap().1;
    assert_ne!(root, boot_root);
    assert_eq!(stream_root(3), root, "the entry names the locked map, whether the unit read it or not");
    assert!(!host_writes(TEXT[0]) && host_map(TEXT[0]).is_some() && host_map(SMMU).is_none());
    assert_eq!(state::HYP.invariants() & (INV_IMAGE_RO | INV_EL1_EXEC_TEXT_ONLY | INV_SMMU), 0);

    assert!(host_writes(RO_INIT[0]));
    assert_eq!(s2::lock_ro_data(), DMA_STALE);
    assert!(!host_writes(RO_INIT[0]) && !holds(INV_RO_DATA));
    assert_eq!(s2::pool_read_only(TABLES, 0x2000), DMA_STALE);
    assert!(!host_writes(TABLES + 0x1000) && host_writes(TABLES + 0x2000));

    ops::stick(false);
    assert_eq!((s2::lock_ro_data(), s2::pool_read_only(TABLES, 0x2000)), (OK, OK), "asked again once the unit answers");
    assert!(holds(INV_RO_DATA));
    assert!(smmu::locked(0, root) && holds(INV_SMMU));
}
