// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A periodic actuator row (`period_us`, `stale_after_us`, `safe_op`) that stops writing its bus devices is driven to its
//! safe state: each admitted write to a device the topology marks as an actuator stamps the row, and a move
//! that lands takes the device from the row that moved it before, whose silence then stops it no more. The system watchdog's pass asks [`due`], and the flusher runs [`apply`] (a bus write is I/O, never the pass's).
//! Which function a `safe_op` name runs is the device driver's to say ([`register_safe_op`]); a name nobody registered
//! is refused and recorded, and the device stays as it was. The record names the row and the device, never the bytes.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use azos_abi::cap::CapPerms;
use azos_common::hook::{Hook, SetError};
use azos_decision::{Rule, Verdict};
use azos_topology::{PeriodicSpec, Topology};

use crate::bus_actuator;

/// `Rule::SafeState`'s cause byte for a stale output of a periodic row.
pub const CAUSE_STALE: u64 = 6;
const STATE_COMMANDED: u64 = 1;
const STATE_SAFE: u64 = 2;

/// What a `safe_op` name does for one device.
pub struct SafeOp {
    pub name: &'static str,
    /// Is this the safe state of that device? Of another one it says nothing.
    pub serves: fn(iface: u16, badge: u32) -> bool,
    /// Drive the device to its safe state. Did it take it?
    pub apply: fn(iface: u16, badge: u32) -> bool,
    /// Do these bytes, sent by a task, do no more than that? Such a write is a stop, which is never refused.
    pub is_safe: fn(iface: u16, badge: u32, sent: &[u8]) -> bool,
}

const MAX_SAFE_OPS: usize = 4;
static OPS: [Hook<&'static SafeOp>; MAX_SAFE_OPS] = [const { Hook::new("BUS_SAFE_OPS") }; MAX_SAFE_OPS];

/// A device driver names the operation that makes its device safe. The same op again is a no-op.
pub fn register_safe_op(op: &'static SafeOp) -> Result<(), SetError> {
    for slot in &OPS {
        match slot.try_set(op) {
            Ok(()) => return Ok(()),
            Err(SetError::AlreadySet) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(SetError::AlreadySet)
}

fn safe_op_named(name: &[u8]) -> Option<&'static SafeOp> {
    OPS.iter().filter_map(Hook::get).find(|o| o.name.as_bytes() == name)
}

/// The stop of device `badge` of `iface` in the hands of a row that declares `p`.
fn stop_of(p: Option<&PeriodicSpec<'_>>, iface: u16, badge: u32) -> Option<&'static SafeOp> {
    safe_op_named(p?.safe_op.as_bytes()).filter(|o| (o.serves)(iface, badge))
}

/// Do the bytes `sent` by a task of `row` only drive device `badge` of `iface` to its safe state? `None`: nobody can
/// tell, for the row has no `safe_op` a driver registered for that device.
pub fn is_stop(row: usize, iface: u16, badge: u32, sent: &[u8]) -> Option<bool> {
    let op = stop_of(azos_topology::get()?.tasks().get(row)?.periodic.as_ref(), iface, badge)?;
    Some(!sent.is_empty() && (op.is_safe)(iface, badge, sent))
}

/// The devices `task` may write that any grant marks: interface key, badge and the grant's target.
fn each_output(topo: &Topology<'_>, task: &azos_topology::TaskSpec<'_>, mut f: impl FnMut(u16, u32, &str)) {
    for c in topo.caps_of(task).iter().filter(|c| c.is_bus_device() && topo.bus_device_is_actuator(c.target.as_bytes())) {
        if c.grant_perms().intersection(CapPerms::WRITE) == CapPerms::NONE {
            continue;
        }
        if let Some((iface, badge)) = azos_devif::parse_target(c.target.as_str()) {
            f(iface.key, badge, c.target.as_str());
        }
    }
}

/// Each marked device a row may write with no stop that a driver registered for it: the row's name, then the device's.
pub fn each_unknown_stop(topo: &Topology<'_>, mut f: impl FnMut(&str, &str)) {
    for task in topo.tasks() {
        each_output(topo, task, |iface, badge, device| {
            if stop_of(task.periodic.as_ref(), iface, badge).is_none() {
                f(task.name.as_str(), device);
            }
        });
    }
}

const ROWS: usize = azos_topology::MAX_TASKS;

/// Tick awake of each row's last admitted write to a marked device; 0: none yet, so nothing to go stale.
static LAST: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
/// The safe state was applied for the stale output since the row's last write.
static APPLIED: [AtomicBool; ROWS] = [const { AtomicBool::new(false) }; ROWS];

/// The row, from 1, that drives each marked device, by [`bus_actuator::position`]: the last whose move landed, or the first
/// that tried when none has. 0: nobody moved it.
static MOVER: [AtomicU16; azos_topology::MAX_CAPS_TOTAL] = [const { AtomicU16::new(0) }; azos_topology::MAX_CAPS_TOTAL];
const _: () = assert!(ROWS < u16::MAX as usize);

const fn mover(row: usize) -> u16 {
    row as u16 + 1
}

/// The clock the stamps and the spans are in, which stands while the machine sleeps: the kernel hands it over at boot, so this file reads no clock of its own.
pub struct Clock {
    pub now: fn() -> u64,
    /// The machine sleeps: no row can renew its output, so every output is stale at once.
    pub asleep: fn() -> bool,
    pub ticks_per_second: u64,
}

azos_common::ro_hook! {
    static CLOCK: &'static Clock;
}

/// Install the timer. Until then no write is stamped and no output goes stale.
pub fn set_clock(clock: &'static Clock) {
    CLOCK.set(clock);
}

/// Microseconds as timer ticks, saturating, at least one for a non-zero span.
fn ticks(us: u32, per_second: u64) -> u64 {
    let t = u128::from(us) * u128::from(per_second) / 1_000_000;
    u64::try_from(t).unwrap_or(u64::MAX).max(1)
}

/// Row `row` writes a marked device just now, a move or a stop: its output is fresh again.
pub fn note_write(row: usize) {
    let Some(clock) = CLOCK.get() else { return };
    note_write_at(row, (clock.now)());
}

/// [`note_write`] at tick `now`.
pub fn note_write_at(row: usize, now: u64) {
    if let (Some(last), Some(applied)) = (LAST.get(row), APPLIED.get(row)) {
        last.store(now.max(1), Ordering::Release);
        applied.store(false, Ordering::Release);
    }
}

/// Row `row` is about to move marked device `nth`. One that nobody drives is the row's from here on, whatever comes of the
/// move: its bytes may arrive in part.
pub fn begin_move(row: usize, nth: usize) {
    if let Some(m) = MOVER.get(nth) {
        let _ = m.compare_exchange(0, mover(row), Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// The move has ended. One that `landed` takes the device from the row that drove it; one that failed takes nothing.
pub fn end_move(row: usize, nth: usize, landed: bool) {
    if let Some(m) = MOVER.get(nth).filter(|_| landed) {
        m.store(mover(row), Ordering::Release);
    }
    // A stop applied while the bytes were on the bus did not know of them.
    if let Some(applied) = APPLIED.get(row) {
        applied.store(false, Ordering::Release);
    }
}

/// Host suites: the stamps are process-wide.
#[cfg(not(target_os = "none"))]
pub fn forget_writes_for_test() {
    LAST.iter().for_each(|l| l.store(0, Ordering::Release));
    APPLIED.iter().for_each(|a| a.store(false, Ordering::Release));
    MOVER.iter().for_each(|m| m.store(0, Ordering::Release));
}

/// Is device `badge` of `iface` the one row `row` drives ([`MOVER`])?
fn drives(topo: &Topology<'_>, row: usize, iface: u16, badge: u32) -> bool {
    let last = bus_actuator::position_in(topo, iface, badge).and_then(|nth| MOVER.get(nth));
    last.is_some_and(|w| w.load(Ordering::Acquire) == mover(row))
}

fn is_stale(row: usize, p: &PeriodicSpec<'_>, now: u64, clock: &Clock) -> bool {
    let last = LAST[row].load(Ordering::Acquire);
    last != 0 && !APPLIED[row].load(Ordering::Acquire)
        && ((clock.asleep)() || now.saturating_sub(last) > ticks(p.stale_after_us, clock.ticks_per_second))
}

fn each_stale(topo: &Topology<'_>, now: u64, mut f: impl FnMut(usize, &azos_topology::TaskSpec<'_>, &PeriodicSpec<'_>)) {
    let Some(clock) = CLOCK.get() else { return };
    if cfg!(feature = "bus-stale-never-canary") {
        return;
    }
    for (row, task) in topo.tasks().iter().enumerate().take(ROWS) {
        if let Some(p) = task.periodic.as_ref().filter(|p| is_stale(row, p, now, clock)) {
            f(row, task, p);
        }
    }
}

/// Has a periodic row's output gone stale at `now` (ticks awake)? Atomic loads over the topology; no I/O.
pub fn due(now: u64) -> bool {
    let Some(topo) = azos_topology::get() else { return false };
    let mut any = false;
    each_stale(topo, now, |_, _, _| any = true);
    any
}

/// Drive to its safe state every device that a stale row drives, once per stale output, and record each.
pub fn apply() {
    if let (Some(topo), Some(clock)) = (azos_topology::get(), CLOCK.get()) {
        apply_at(topo, (clock.now)());
    }
}

/// [`apply`] at `now`, over `topo`.
pub fn apply_at(topo: &Topology<'_>, now: u64) {
    each_stale(topo, now, |row, task, p| {
        if APPLIED[row].swap(true, Ordering::AcqRel) {
            return;
        }
        each_output(topo, task, |iface, badge, _| {
            if !drives(topo, row, iface, badge) {
                return;
            }
            let driven = stop_of(Some(p), iface, badge).is_some_and(|o| (o.apply)(iface, badge));
            azos_decision::record_receipt(
                Rule::SafeState,
                if driven { Verdict::Admit } else { Verdict::Refuse },
                row as u32,
                [STATE_SAFE, STATE_COMMANDED, u64::from(iface) << 40 | u64::from(badge) << 8 | CAUSE_STALE],
            );
        });
    });
}
