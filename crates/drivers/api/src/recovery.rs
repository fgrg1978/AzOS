// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Block, network, and USB host controllers share this. A command or a transmit ring that spends its budget calls [`Recovery::timed_out`]. While the class's rule allows one ([`Latch`]: `DEVICE_TIMEOUT_RESETS` in any `DEVICE_TIMEOUT_WINDOW_S` for the network and USB, for block devices as long as commands complete in between) the driver stops the device, confirms the stop, reprograms the same memory, and reports through [`Recovery::reset_done`]. Nothing is requeued. A started request is never recalled.
//! Confirm by virtio status 0, NVMe `CSTS.RDY` clear, the AHCI or NIC reset bit clear, or xHCI halted with its reset bit clear. The timed-out command ends `block::HwStatus::Timeout`. The others end `Reset`. A NIC drops the frames still in its ring. USB devices are gone, their transfers end `Disconnected`, and they are enumerated again. A spent budget, an unconfirmed stop, a reset that does not come back, or a protocol break ([`Recovery::latch`]) latches the device dead until reboot. Staging memory stays quarantined: a device whose stop was not confirmed may still be writing it. [`set_sink`] reports `block-timeout`, `net-timeout`, or `usb-host-fault`, with `action` from [`Action`]. A lost interrupt so does not take the boot disk or the only NIC until reboot.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

pub use crate::block::{StallClock, STALL_GAP_US};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// `block-timeout`. virtio-blk, NVMe, and AHCI.
    Block = 0,
    /// `net-timeout`. virtio-net, e1000e, and igc.
    Net = 1,
    /// `usb-host-fault`. An xHCI command timeout, plus the host-system and host-controller errors xHCI reports.
    Usb = 2,
}

/// `action` on that class's decision record. `block-timeout` already uses 3 and 4 in the request layer (the request failed, the device was taken offline), so this policy skips them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    Reset = 2,
    /// Timed out, reset budget spent. Dead until reboot.
    Latched = 5,
    /// The reset did not come back, the stop was not confirmed, or it would not program again. Dead until reboot.
    ResetFailed = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// This caller resets the device, then [`Recovery::reset_done`].
    Reset,
    /// Reset budget spent. This caller stops the device and quarantines its memory. The decision record gets written.
    Latch,
    /// Someone else is already resetting it, or it is already dead.
    Handled,
}

azos_common::ro_hook! {
    /// `sink(class, device, action, detail, waited_ms)`. `device` is the topology row. `detail` is the timed-out command's first sector, the frames the ring held, or `azos_usb::xhci::Fault::detail`. Called from reap or send, so no I/O to that device. No sink set: the event is dropped.
    static SINK: fn(Class, &'static str, Action, u64, u64);
}

pub fn set_sink(f: fn(Class, &'static str, Action, u64, u64)) {
    SINK.set(f);
}

/// When a device that stops answering is given up until reboot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Latch {
    /// At the timeout that finds this many resets in the last `window_s` seconds; 0 seconds: since boot. The rule of a ring-3
    /// driver's restarts ([`azos_common::window`]).
    ResetsWithin { resets: u8, window_s: u32 },
    /// When a reset fails, or at the timeout after this many resets in a row with no command completed since the first of them ([`Recovery::answered`]). A timeout that a reset cures costs its own command and no more, and a device that answers only its resets does not cost every caller its budget for ever.
    ResetsInRow(u8),
}

impl Latch {
    /// The rule of block devices: `spent` (Kconfig `BLK_LATCH_RESETS_SPENT`) counts resets in a window, else only resets in a row.
    pub const fn of_blocks(spent: bool, resets: u8, window_s: u32, in_row: u8) -> Self {
        if spent { Latch::ResetsWithin { resets, window_s } } else { Latch::ResetsInRow(in_row) }
    }
}

/// Kconfig's bound of `DEVICE_TIMEOUT_RESETS`.
const RESETS_MAX: usize = 3;

const LIVE: u8 = 0;
const RESETTING: u8 = 1;
const DEAD: u8 = 2;

/// No lock. One `static` per device. `name` is the topology row written into the decision record.
pub struct Recovery {
    class: Class,
    name: &'static str,
    latch: Latch,
    state: AtomicU8,
    resets: AtomicU8,
    /// Resets since a command last completed. Stops at 255.
    in_row: AtomicU8,
    /// When the resets of the window were, in seconds, oldest first. Only the caller that has the device `RESETTING` touches it.
    at: [AtomicU32; RESETS_MAX],
    in_window: AtomicU8,
}

impl Recovery {
    pub const fn new(class: Class, name: &'static str, resets: u8, window_s: u32) -> Self {
        Self::with_latch(class, name, Latch::ResetsWithin { resets, window_s })
    }

    pub const fn with_latch(class: Class, name: &'static str, latch: Latch) -> Self {
        if let Latch::ResetsWithin { resets, .. } = latch {
            assert!(resets as usize <= RESETS_MAX, "more resets than the window can remember");
        }
        Recovery {
            class, name, latch,
            state: AtomicU8::new(LIVE), resets: AtomicU8::new(0), in_row: AtomicU8::new(0),
            at: [const { AtomicU32::new(0) }; RESETS_MAX], in_window: AtomicU8::new(0),
        }
    }

    pub fn live(&self) -> bool {
        self.state.load(Ordering::Acquire) == LIVE
    }

    /// Mid-reset. A claim waits ([`crate::block::Claim::Busy`]). Nothing new is started.
    pub fn resetting(&self) -> bool {
        self.state.load(Ordering::Acquire) == RESETTING
    }

    pub fn dead(&self) -> bool {
        self.state.load(Ordering::Acquire) == DEAD
    }

    /// Resets since boot. Stops at 255.
    pub fn resets(&self) -> u8 {
        self.resets.load(Ordering::Acquire)
    }

    /// One caller that still sees the device live gets [`Verdict::Reset`] or [`Verdict::Latch`]. Everyone else, including a reset already in progress or a dead device, gets [`Verdict::Handled`]. `detail` and `waited_ms` go on the record. `now_s` is the seconds since boot.
    pub fn timed_out(&self, detail: u64, waited_ms: u64, now_s: u32) -> Verdict {
        if self.state.compare_exchange(LIVE, RESETTING, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Verdict::Handled;
        }
        // The state is `RESETTING`, so this caller alone decides and counts.
        let granted = match self.latch {
            Latch::ResetsWithin { resets, window_s } => self.charge(resets, window_s, now_s),
            Latch::ResetsInRow(_) if cfg!(feature = "latch-after-one-canary") => self.resets() < 1,
            Latch::ResetsInRow(most) => self.in_row.load(Ordering::Acquire) < most,
        };
        if !granted {
            self.state.store(DEAD, Ordering::Release);
            report(self, Action::Latched, detail, waited_ms);
            return Verdict::Latch;
        }
        for n in [&self.resets, &self.in_row] {
            n.store(n.load(Ordering::Acquire).saturating_add(1), Ordering::Release);
        }
        Verdict::Reset
    }

    /// Is one more reset within the budget? Then it is in the window.
    fn charge(&self, resets: u8, window_s: u32, now_s: u32) -> bool {
        let mut at: [u64; RESETS_MAX] = core::array::from_fn(|i| u64::from(self.at[i].load(Ordering::Relaxed)));
        let mut n = self.in_window.load(Ordering::Relaxed);
        let per_boot = window_s == 0 || cfg!(feature = "recovery-per-boot-canary");
        let interval = if per_boot { u64::MAX } else { u64::from(window_s) };
        let granted = azos_common::window::charge(&mut at, &mut n, resets as usize, interval, u64::from(now_s)).is_some();
        for (to, t) in self.at.iter().zip(at) {
            to.store(t as u32, Ordering::Relaxed);
        }
        self.in_window.store(n, Ordering::Relaxed);
        granted
    }

    /// A command a caller asked for has completed with success. The device's own bring-up after a reset does not count.
    #[inline]
    pub fn answered(&self) {
        if self.in_row.load(Ordering::Relaxed) != 0 && !cfg!(feature = "latch-row-kept-canary") {
            self.in_row.store(0, Ordering::Release);
        }
    }

    /// The reset [`timed_out`](Self::timed_out) handed out has finished. `ok` means programmed again and back in service. Otherwise latched dead. Both outcomes are recorded.
    pub fn reset_done(&self, ok: bool, detail: u64, waited_ms: u64) {
        if self.state.compare_exchange(RESETTING, if ok { LIVE } else { DEAD }, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        report(self, if ok { Action::Reset } else { Action::ResetFailed }, detail, waited_ms);
    }

    /// Latch dead now, no reset. A completion named no command it was given, and a reset would not explain that. `true` for the call that latched it. The request layer writes the record when it finds the device dead, not here.
    pub fn latch(&self) -> bool {
        self.state.swap(DEAD, Ordering::AcqRel) != DEAD
    }
}

fn report(r: &Recovery, action: Action, detail: u64, waited_ms: u64) {
    if let Some(f) = SINK.get() {
        f(r.class, r.name, action, detail, waited_ms);
    }
}

/// How long a NIC transmit ring may hold frames the device is not taking (`net-timeout`), in time the guest actually ran ([`StallClock`]). The driver holds it under the transmit lock. An empty ring stops the clock. A reclaim that frees frames starts it again.
/// [`StallClock`] credits a gap between looks longer than [`STALL_GAP_US`] as time the guest did not run. Sends are sparse (a DHCP or TCP retry is seconds apart), so while [`running`](Self::running) the poller looks every [`TX_LOOK_US`], or the ring never runs out of budget.
#[derive(Clone, Copy, Debug, Default)]
pub struct TxWatch {
    /// Last progress tick while frames were still outstanding. 0 means the ring is idle.
    since: u64,
    credit: u64,
}

impl TxWatch {
    pub const fn new() -> Self {
        TxWatch { since: 0, credit: 0 }
    }

    pub fn published(&mut self, now: u64, credit: u64) {
        if self.since == 0 {
            self.since = now.max(1);
            self.credit = credit;
        }
    }

    pub fn reclaimed(&mut self, now: u64, credit: u64, freed: usize, outstanding: usize) {
        if outstanding == 0 {
            self.since = 0;
        } else if freed != 0 {
            self.since = now.max(1);
            self.credit = credit;
        }
    }

    /// Call `stall.observe(now, ..)` before this.
    pub fn expired(&self, stall: &StallClock, now: u64, budget_ticks: u64) -> bool {
        self.since != 0 && stall.expired(now, self.since.saturating_add(budget_ticks), self.credit)
    }

    pub fn waited(&self, now: u64) -> u64 {
        if self.since == 0 { 0 } else { now.saturating_sub(self.since) }
    }

    pub fn clear(&mut self) {
        self.since = 0;
    }

    pub fn running(&self) -> bool {
        self.since != 0
    }
}

/// Half of [`STALL_GAP_US`], so a gap the stall clock credits is time the guest really did not run.
pub const TX_LOOK_US: u64 = STALL_GAP_US / 2;
