// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process-wide seam, so parallel tests share one fake. An AHCI harness thread
//! uses that model's sleep and wake; every other thread uses the block-queue timer.

use std::sync::Once;

use azos_sync::wait_seam::WaitSeam;

use crate::ahci_tests;
use crate::block_queue_tests::sleep_model;

pub struct Seam;

impl WaitSeam for Seam {
    fn current() -> u32 {
        if ahci_tests::harness_active() {
            ahci_tests::h_tid()
        } else {
            // The shim's "no scheduler" is `u32::MAX`; the seam's "not a task" is 0.
            match azos_sync::waitqueue::caller_tid() {
                u32::MAX => 0,
                t => t,
            }
        }
    }
    fn block_until(deadline: u64) -> bool {
        if ahci_tests::harness_active() { ahci_tests::h_block(deadline) } else { sleep_model::block_until(deadline) }
    }
    fn block_until_killable(deadline: u64) -> bool {
        Self::block_until(deadline)
    }
    fn wake(tid: u32) {
        if ahci_tests::harness_active() { ahci_tests::h_wake(tid) } else { sleep_model::wake(tid) }
    }
}

/// Install [`Seam`] (once per process).
pub fn install() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(azos_sync::wait_seam::install::<Seam>);
}
