// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a kernel-placed controller does when its device stops answering.
//! Block, network, and USB host drivers share the policy.
//!
//! A command (block or USB host) or a transmit ring (network) that runs out
//! of its budget calls [`Recovery::timed_out`]. While resets remain (Kconfig
//! `DEVICE_TIMEOUT_RESETS`, default 1, counted per boot) the driver stops
//! the device and confirms the stop. Virtio status reads 0, NVMe `CSTS.RDY`
//! drops, the AHCI HBA reset bit clears, the NIC reset bit clears, or the
//! xHCI controller halts and its reset bit clears. Every command the device
//! held then ends with a typed error: `block::HwStatus::Timeout` for the one
//! whose budget ran out, `block::HwStatus::Reset` for the others. A NIC drops
//! the frames still in its ring. A USB host's devices are gone, their
//! transfers end `Disconnected`, and they are enumerated again. The driver
//! programs the device again over the same memory and reports the outcome
//! through [`Recovery::reset_done`]. Nothing is requeued. A started request
//! is never recalled (`azos_drv_block::queue`). The caller sees the error
//! and decides what to do with it.
//!
//! Once those resets are spent, the driver stops the device and latches it
//! dead until reboot. Staging memory stays quarantined. A device whose stop
//! was not confirmed may still be writing it. The same immediate latch
//! covers a stop that cannot be confirmed, a reset that does not bring the
//! device back, and a protocol break such as a completion that names no
//! command. The last of those goes through [`Recovery::latch`].
//!
//! Each reset and each latch is reported through [`set_sink`], on the
//! `block-timeout`, `net-timeout`, or `usb-host-fault` decision record
//! (`azos_decision`), with `action` taken from [`Action`].
//!
//! The budget stays finite. A device that wedges again after a clean reset
//! is failing, and a disk that keeps half-working is worse than a disk that
//! is gone. The first timeout is not the end of the device either. One lost
//! interrupt, or one firmware hiccup, would take the boot disk or the only
//! NIC out until reboot. Linux resets and continues (`nvme_reset_ctrl`,
//! `ndo_tx_timeout`).

use core::sync::atomic::{AtomicU8, Ordering};

pub use crate::block::{StallClock, STALL_GAP_US};

/// Which decision record receives this device's events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// `block-timeout`, for virtio-blk, NVMe, and AHCI.
    Block = 0,
    /// `net-timeout`, for virtio-net, e1000e, and igc.
    Net = 1,
    /// `usb-host-fault`. An xHCI command timeout, and the host-system and
    /// host-controller errors xHCI reports, all take this policy.
    Usb = 2,
}

/// What the policy did. The numbers are the `action` field of that class's
/// decision record. `block-timeout` uses 3 and 4 for the request layer
/// (the request failed, the device was taken offline), so the policy skips them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    /// Reset, programmed again, and back in service.
    Reset = 2,
    /// Timed out with the reset budget spent. Dead until reboot.
    Latched = 5,
    /// The reset did not bring it back. The stop was not confirmed, or it
    /// would not program again. Dead until reboot.
    ResetFailed = 6,
}

/// What the caller of [`Recovery::timed_out`] should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// This caller resets the device, then calls [`Recovery::reset_done`].
    Reset,
    /// The reset budget is spent. This caller stops the device and quarantines
    /// its memory. The decision record is written.
    Latch,
    /// Someone else is already resetting it, or it is already dead.
    Handled,
}

azos_common::ro_hook! {
    /// Where a reset or a latch is reported. The kernel writes the class's
    /// decision record and a console line. The arguments are
    /// `sink(class, device, action, detail, waited_ms)`. `device` is the
    /// driver's name for it, the topology row (`virtio-blk`, `nvme`,
    /// `e1000e`, `xhci`, and so on). `detail` is the first sector of the
    /// command that timed out (block), the number of frames the ring held
    /// (network), or the cause and TRB type of the command that went
    /// unanswered (USB host, `azos_usb::xhci::Fault::detail`). `waited_ms`
    /// is how long it waited. Called from the driver's reap or send path,
    /// so it must not do I/O to the device it is told about. With no sink
    /// set, the event is dropped.
    static SINK: fn(Class, &'static str, Action, u64, u64);
}

/// Install the sink. The kernel does this at boot.
pub fn set_sink(f: fn(Class, &'static str, Action, u64, u64)) {
    SINK.set(f);
}

const LIVE: u8 = 0;
const RESETTING: u8 = 1;
const DEAD: u8 = 2;

/// Where one device sits in the policy: live, mid-reset, or dead for good,
/// plus how many resets it has used. Lock-free. One per device, a `static`
/// in the driver.
pub struct Recovery {
    class: Class,
    /// Name written into the decision record. The topology row's name.
    name: &'static str,
    /// Resets allowed per boot. Kconfig `DEVICE_TIMEOUT_RESETS`.
    budget: u8,
    state: AtomicU8,
    resets: AtomicU8,
}

impl Recovery {
    /// A live device of `class`. `name` is what the record calls it, and
    /// `budget` is how many resets it may take this boot.
    pub const fn new(class: Class, name: &'static str, budget: u8) -> Self {
        Recovery { class, name, budget, state: AtomicU8::new(LIVE), resets: AtomicU8::new(0) }
    }

    /// In service. Commands may be started.
    pub fn live(&self) -> bool {
        self.state.load(Ordering::Acquire) == LIVE
    }

    /// Mid-reset. A claim waits ([`crate::block::Claim::Busy`]) and nothing new is started.
    pub fn resetting(&self) -> bool {
        self.state.load(Ordering::Acquire) == RESETTING
    }

    /// Latched dead until reboot.
    pub fn dead(&self) -> bool {
        self.state.load(Ordering::Acquire) == DEAD
    }

    /// Resets used since boot.
    pub fn resets(&self) -> u8 {
        self.resets.load(Ordering::Acquire)
    }

    /// A command, or the transmit ring, ran out of budget. `detail` and
    /// `waited_ms` go into the record. Exactly one caller that still sees
    /// the device live gets [`Verdict::Reset`] or [`Verdict::Latch`]. Everyone
    /// else, and every caller while a reset is in progress or the device is
    /// dead, gets [`Verdict::Handled`].
    pub fn timed_out(&self, detail: u64, waited_ms: u64) -> Verdict {
        let spent = self.resets.load(Ordering::Acquire) >= self.budget;
        let to = if spent { DEAD } else { RESETTING };
        if self.state.compare_exchange(LIVE, to, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Verdict::Handled;
        }
        if spent {
            report(self, Action::Latched, detail, waited_ms);
            return Verdict::Latch;
        }
        self.resets.fetch_add(1, Ordering::AcqRel);
        Verdict::Reset
    }

    /// The reset [`timed_out`](Self::timed_out) handed out has finished.
    /// `ok` means the device is programmed again and back in service.
    /// Otherwise it is latched dead. Both outcomes are recorded.
    pub fn reset_done(&self, ok: bool, detail: u64, waited_ms: u64) {
        if self.state.compare_exchange(RESETTING, if ok { LIVE } else { DEAD }, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        report(self, if ok { Action::Reset } else { Action::ResetFailed }, detail, waited_ms);
    }

    /// Latch dead immediately, with no reset. The device broke the protocol
    /// (a completion named no command it was given), and a reset would not
    /// explain that. Returns `true` for the call that latched it. The record
    /// is written by the request layer when it finds the device dead, not here.
    pub fn latch(&self) -> bool {
        self.state.swap(DEAD, Ordering::AcqRel) != DEAD
    }
}

fn report(r: &Recovery, action: Action, detail: u64, waited_ms: u64) {
    if let Some(f) = SINK.get() {
        f(r.class, r.name, action, detail, waited_ms);
    }
}

/// How long a NIC transmit ring may hold frames with the device taking none
/// of them (`net-timeout`). It remembers when the ring last made progress,
/// in time the guest actually ran ([`StallClock`]), the same way a block
/// command's budget is counted.
///
/// The driver holds this under its transmit lock. [`published`](Self::published)
/// after a frame goes on the ring, [`reclaimed`](Self::reclaimed) after
/// completed frames come off, [`expired`](Self::expired) when a send or the
/// network poller looks (`NetQueue::reap_tx`). An empty ring stops the clock.
/// A ring that is still moving restarts it on every reclaim that freed something.
///
/// [`StallClock`] credits every gap between looks longer than [`STALL_GAP_US`]
/// as time the guest did not run. A ring that still holds frames has to be
/// looked at more often than that. Sends alone are too sparse. A DHCP or TCP
/// retry is seconds apart, and every such gap would be credited, so the ring
/// would never run out of budget. While [`running`](Self::running), the poller
/// looks every [`TX_LOOK_US`].
#[derive(Clone, Copy, Debug, Default)]
pub struct TxWatch {
    /// Tick of the last progress while frames were still outstanding.
    /// 0 means the ring is idle.
    since: u64,
    /// Stall credit sampled at `since`.
    credit: u64,
}

impl TxWatch {
    pub const fn new() -> Self {
        TxWatch { since: 0, credit: 0 }
    }

    /// A frame went on the ring at tick `now`. `credit` is the stall clock's
    /// credit then. An idle ring starts its clock here.
    pub fn published(&mut self, now: u64, credit: u64) {
        if self.since == 0 {
            self.since = now.max(1);
            self.credit = credit;
        }
    }

    /// The reclaim at `now` freed `freed` frames and left `outstanding`.
    /// Empty stops the clock. Freeing anything while frames remain restarts it.
    pub fn reclaimed(&mut self, now: u64, credit: u64, freed: usize, outstanding: usize) {
        if outstanding == 0 {
            self.since = 0;
        } else if freed != 0 {
            self.since = now.max(1);
            self.credit = credit;
        }
    }

    /// The ring has held frames, with no progress, for `budget_ticks` at `now`.
    /// Call `stall.observe(now, ..)` before this.
    pub fn expired(&self, stall: &StallClock, now: u64, budget_ticks: u64) -> bool {
        self.since != 0 && stall.expired(now, self.since.saturating_add(budget_ticks), self.credit)
    }

    /// Ticks since the last progress, for the decision record. 0 when the ring is idle.
    pub fn waited(&self, now: u64) -> u64 {
        if self.since == 0 { 0 } else { now.saturating_sub(self.since) }
    }

    /// The ring was emptied by a reset, so the clock stops.
    pub fn clear(&mut self) {
        self.since = 0;
    }

    /// Frames are still outstanding, so the clock is running and the ring has
    /// to be looked at within [`TX_LOOK_US`].
    pub fn running(&self) -> bool {
        self.since != 0
    }
}

/// How often the network poller looks at a transmit ring whose [`TxWatch`]
/// is running. Well inside [`STALL_GAP_US`], so a gap the stall clock credits
/// is time the guest really did not run.
pub const TX_LOOK_US: u64 = STALL_GAP_US / 2;
