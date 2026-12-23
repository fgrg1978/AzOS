// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The actuation core's hold on the address, for a test that already has the crate's serial lock.

use azos_common::envelope::{clear_setting_hold_for_test, set_setting_hold, StopSetting};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};

static LIVE: AtomicBool = AtomicBool::new(false);
static REFUSED: AtomicU32 = AtomicU32::new(0);

pub(crate) struct Machine;

impl Machine {
    /// At rest.
    pub(crate) fn new() -> Self {
        LIVE.store(false, SeqCst);
        REFUSED.store(0, SeqCst);
        clear_setting_hold_for_test();
        set_setting_hold(|s| {
            assert_eq!(s, StopSetting::Address);
            let live = LIVE.load(SeqCst);
            if live {
                REFUSED.fetch_add(1, SeqCst);
            }
            live
        });
        Machine
    }

    /// Its wheels turn, or it flies.
    pub(crate) fn moves(&self) {
        LIVE.store(true, SeqCst);
    }

    pub(crate) fn stops(&self) {
        LIVE.store(false, SeqCst);
    }

    /// Refusals since the last call. The real hold records each.
    pub(crate) fn refused(&self) -> u32 {
        REFUSED.swap(0, SeqCst)
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        LIVE.store(false, SeqCst);
        clear_setting_hold_for_test();
    }
}
