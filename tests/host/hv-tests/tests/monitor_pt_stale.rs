// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The table lock (`pt.rs`) when the SMMU does not finish: the kernel can no longer write its tables, so the monitor must.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::ops::{self, SMMU};
use monitor::ptcheck::pte_fmt::{PXN, UXN};
use monitor::{pin, pt, smmu};

#[test]
fn stale_table_lock_serves_writes() {
    start();
    assert_eq!(smmu::init(SMMU, 0x2_0000, 255), Ok(5));
    assert_eq!(lock_image(), OK);
    build_tables();
    assert_eq!(pin::pin().0, OK);
    ops::stick(true);
    let r = pt::lock_pool(TABLES, TABLE_PAGES | 12 << 32, TABLES);
    assert_eq!((r, applied(r)), (DMA_STALE, true));
    assert!(!host_writes(TABLES) && !holds(INV_KERNEL_TABLES), "read-only for the kernel, not claimed");
    let data = leaf(0x4300_0000, PXN | UXN);
    assert_eq!(pt::set(slot(8), 0, data, 0), (OK, 0));
    assert_eq!(ops::peek(slot(8)), data);
}
