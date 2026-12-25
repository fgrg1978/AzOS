// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A disk that erases all of itself (`OwnErase`: NVMe Sanitize or Format, SATA SANITIZE DEVICE; Kconfig `BLK_ERASE_DEVICE`), for an installer's
//! erase alone ([`crate::install`]).
//! Its word is not enough: some of what the disk held is read before, and has to be gone after.
//! It takes minutes or hours and the disk goes on alone, through a reset and a power cut too, so nobody waits here: whoever wants its end looks again.

use crate::queue::{now_ns, ReqQueue, SECTOR};
use alloc::vec::Vec;
use azos_devif::block::OWNER_KERNEL;
use azos_drv_api::block::{EraseStep, HwQueue, OwnErase};
use azos_sync::SpinLock;

pub(crate) const ON: bool = crate::install::ON && (azos_limits::BLK_ERASE_DEVICE || cfg!(not(target_os = "none")));

/// How long the disk may show no step forward (Kconfig `BLK_ERASE_QUIET_MIN`).
const QUIET_MS: u64 = azos_limits::BLK_ERASE_QUIET_MIN as u64 * 60_000;
/// What the last requests of others get to end.
const LAST_REQUESTS_MS: u64 = 2_000;

/// Sectors looked at over the whole disk, and at its start, where a disk with anything on it has something.
const SPREAD: u64 = 64;
const HEAD: u64 = 32;

pub(crate) enum Own {
    /// The disk has no command that erases it and nothing else.
    Never,
    Running(u16),
    /// It failed, or it is not known that what was there is gone.
    Unproven,
    Proven,
}

/// Sectors that held something, and the sum of each.
struct Proof(Vec<(u64, u64)>);

impl Proof {
    fn of(hw: &dyn HwQueue, q: &ReqQueue) -> Proof {
        let step = (hw.caps().sectors / SPREAD).max(1);
        let places = (0..HEAD).chain((0..SPREAD).map(|i| i * step)).filter(|&s| s < hw.caps().sectors);
        Proof(places.filter_map(|s| Some((s, sum(hw, q, s)??))).collect())
    }

    /// Does none of them read as it did? One that does not read proves nothing.
    fn gone(&self, hw: &dyn HwQueue, q: &ReqQueue) -> bool {
        !self.0.is_empty() && self.0.iter().all(|&(s, was)| sum(hw, q, s).is_some_and(|now| now != Some(was)))
    }
}

/// FNV-1a of sector `at`; `Some(None)` when all its bytes are one value, as on a disk never written. `None`: it does not read.
fn sum(hw: &dyn HwQueue, q: &ReqQueue, at: u64) -> Option<Option<u64>> {
    let mut b = [0u8; SECTOR];
    q.read(hw, OWNER_KERNEL, at, 1, &mut b).ok()?;
    let fnv = b.iter().fold(0xCBF2_9CE4_8422_2325, |h: u64, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01B3));
    Some(b.iter().any(|&x| x != b[0]).then_some(fnv))
}

/// The last step forward the disk showed, and when.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Patience {
    part: u16,
    since_ms: u64,
}

impl Patience {
    pub(crate) fn new(part: u16, now_ms: u64) -> Patience {
        Patience { part, since_ms: now_ms }
    }

    /// `part`: what it says now, or `None` when it says nothing. `false`: it has stood still too long.
    pub(crate) fn hears(&mut self, part: Option<u16>, now_ms: u64) -> bool {
        if part.is_some_and(|p| p != self.part) {
            *self = Patience::new(part.unwrap_or(0), now_ms);
        }
        now_ms.saturating_sub(self.since_ms) < QUIET_MS
    }
}

/// The erase somebody waits for. One at a time: so are the questions.
static GOING: SpinLock<Option<(Proof, Patience)>> = SpinLock::new(None);

fn command_of(hw: &dyn HwQueue) -> Option<&dyn OwnErase> {
    if ON { hw.own_erase() } else { None }
}

/// Did an erase begun before this start of the machine not end, or fail? The disk is asked before its queue has users.
pub(crate) fn unfinished(hw: &dyn HwQueue) -> bool {
    command_of(hw).is_some_and(|own| matches!(own.look(), Some(EraseStep::Running(_) | EraseStep::Failed)))
}

/// Begin it, or join one that is under way. The caller has ended every capability to the disk.
pub(crate) fn begin(hw: &dyn HwQueue, q: &ReqQueue) -> Own {
    let Some(own) = command_of(hw) else { return Own::Never };
    let until = now_ms().saturating_add(LAST_REQUESTS_MS);
    while !q.idle() {
        if now_ms() >= until {
            return Own::Unproven;
        }
        pause(10);
    }
    let (proof, part) = match own.look() {
        // What it held before is not known any more.
        Some(EraseStep::Running(part)) => (Proof(Vec::new()), part),
        _ => {
            let proof = Proof::of(hw, q);
            if own.begin().is_err() {
                own.give_up();
                return Own::Unproven;
            }
            (proof, 0)
        }
    };
    *GOING.lock() = Some((proof, Patience::new(part, now_ms())));
    Own::Running(part)
}

/// Look at the one [`begin`] left under way.
pub(crate) fn go_on(hw: &dyn HwQueue, q: &ReqQueue) -> Own {
    let (Some(own), Some((proof, mut patience))) = (command_of(hw), GOING.lock().take()) else { return Own::Unproven };
    let part = match own.look() {
        Some(EraseStep::Running(part)) => Some(part),
        None => None,
        Some(EraseStep::Done) => return if proof.gone(hw, q) { Own::Proven } else { Own::Unproven },
        Some(EraseStep::Failed | EraseStep::Idle) => {
            own.give_up();
            return Own::Unproven;
        }
    };
    if !patience.hears(part, now_ms()) {
        return Own::Unproven;
    }
    let part = patience.part;
    *GOING.lock() = Some((proof, patience));
    Own::Running(part)
}

/// Nobody waits for it any more.
pub(crate) fn forget() {
    let was = GOING.lock().take();
    drop(was);
}

fn now_ms() -> u64 {
    now_ns() / 1_000_000
}

/// Sleep about `ms`, or spin where the caller cannot sleep.
pub(crate) fn pause(ms: u64) {
    let until = azos_time::now().saturating_add(azos_time::TIMER_FREQ.saturating_mul(ms) / 1000);
    if !azos_sync::wait_seam::block_until(until) {
        core::hint::spin_loop();
    }
}
