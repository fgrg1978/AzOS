// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel-half page tables (`pt.rs`): the lock walks them, and every later word goes through the monitor.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::ptcheck::pte_fmt::{PXN, UXN};
use monitor::sysreg::{HFGWTR_TCR_EL1, HFGWTR_TTBR1_EL1};
use monitor::{ops, pin, pt};

const DATA: u64 = 0x4300_0000;

/// **Canary** `hyp-pt-check-skip-canary`: the image is remapped writable.
#[test]
fn locked_tables_refuse_image_writes() {
    start();
    assert_eq!(lock_image(), OK);
    build_tables();
    let lock = || pt::lock_pool(TABLES, TABLE_PAGES | 12 << 32, TABLES);
    assert_eq!(lock(), INVALID, "the core has not pinned");
    assert_eq!(pin::pin().0, OK);
    let spare = TABLES + 0x3000;
    ops::poke(spare, 1);
    assert_eq!(lock(), INVALID, "a page nothing links has a word in it");
    ops::poke(spare, 0);
    assert_eq!((lock(), lock()), (OK, DENIED), "a refusal left the lock free, the lock is once");
    assert!(holds(INV_KERNEL_TABLES) && !host_writes(TABLES) && !host_writes(spare));
    assert_eq!(pt::pool_range(), [TABLES, spare + 0x1000]);

    let data = leaf(DATA, PXN | UXN);
    assert_eq!(pt::set(slot(8), 0, data, 0), (OK, 0));
    assert_eq!(pt::set(slot(8), 0, 0, 0), (RACED, data), "the word found comes back");
    let text = ops::peek(slot(0));
    assert_eq!(pt::set(slot(0), text, leaf(TEXT[0], PXN | UXN), 0), (DENIED, 0));
    assert_eq!(pt::set(slot(9), 0, leaf(DATA, UXN), 0), (DENIED, 0), "writable and executable");
    assert_eq!((ops::peek(slot(0)), ops::peek(slot(8)), ops::peek(slot(9))), (text, data, 0));

    // A core that comes back runs on the locked root, whatever it held, and cannot leave it.
    ops::with(|m| (m.walk, m.hfgwtr) = ((0xbad0_0000, 0, 1), 0));
    pt::enter_pe();
    assert_eq!(ops::with(|m| (m.walk, m.hfgwtr)), ((TABLES, TCR, 1), HFGWTR_TCR_EL1 | HFGWTR_TTBR1_EL1));
    assert_eq!(pin::pin().0, OK);
    ops::with(|m| m.walk.0 = 0xbad0_0000);
    assert!(std::panic::catch_unwind(pin::pin).is_err(), "a core on other tables is parked");
    assert!(!holds(INV_KERNEL_TABLES));
}
