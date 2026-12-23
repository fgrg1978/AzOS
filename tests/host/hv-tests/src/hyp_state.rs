// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the monitor reports as sealed, against a device that keeps its own copy of a translation.

#[expect(dead_code, reason = "the suite reads the seal and the entry check, not the ring")]
#[path = "../../../../crates/core/hyp-mon/src/state.rs"]
mod state;

use azos_hyp_api::{DENIED, DMA_STALE, INVALID, INV_RO_DATA, OK};
use state::HYP;
use std::cell::Cell;

/// **Canary** `hyp-seal-stale-dma-canary`: the seal is reported with the device's writable copy alive.
#[test]
fn seal_waits_for_device_translations() {
    let device_writes = Cell::new(true);
    assert_eq!(HYP.seal_ro_data(|| INVALID, || unreachable!("nothing to flush")), INVALID);
    for unit_finishes in [false, true] {
        let r = HYP.seal_ro_data(
            || OK,
            || {
                assert_eq!(HYP.invariants() & INV_RO_DATA, 0, "not reported before the flush");
                device_writes.set(!unit_finishes);
                unit_finishes
            },
        );
        assert_eq!(r, if unit_finishes { OK } else { DMA_STALE });
        assert_eq!(HYP.invariants() & INV_RO_DATA != 0, !device_writes.get());
    }
    assert_eq!(HYP.seal_ro_data(|| unreachable!("sealed once"), || true), DENIED);
}

/// The kernel's lock names the one entry; a request cannot.
#[test]
fn entry_comes_from_the_lock() {
    assert!(!HYP.accepts_entry(0) && !HYP.accepts_entry(0x1000), "nothing starts before the lock");
    HYP.set_legal_entry(0x2000);
    assert!(HYP.accepts_entry(0x2000) && !HYP.accepts_entry(0x1000));
}
