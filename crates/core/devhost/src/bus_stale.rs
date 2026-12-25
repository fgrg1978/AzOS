// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A periodic actuator row (`period_us`, `stale_after_us`, `safe_op`) that stops writing its bus devices is driven to its
//! safe state: each admitted write to a device the topology marks as an actuator stamps the row, the system
//! watchdog's pass asks [`due`], and the flusher runs [`apply`] (a bus write is I/O, never the pass's).
//! Which function a `safe_op` name runs is the device driver's to say ([`register_safe_op`]); a name nobody registered
//! is refused and recorded, and the device stays as it was. The record names the row and the device, never the bytes.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use azos_abi::cap::CapPerms;
use azos_common::hook::{Hook, SetError};
use azos_decision::{Rule, Verdict};
use azos_topology::{PeriodicSpec, Topology};

/// `Rule::SafeState`'s cause byte for a stale output of a periodic row.
pub const CAUSE_STALE: u64 = 6;
const STATE_COMMANDED: u64 = 1;
const STATE_SAFE: u64 = 2;

/// What a `safe_op` name does for one device.
pub struct SafeOp {
    pub name: &'static str,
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

/// Do the bytes `sent` by a task of `row` only drive device `badge` of `iface` to its safe state? `None`: nobody can
/// tell, for the row has no `safe_op` a driver registered.
pub fn is_stop(row: usize, iface: u16, badge: u32, sent: &[u8]) -> Option<bool> {
    let p = azos_topology::get()?.tasks().get(row)?.periodic.as_ref()?;
    let op = safe_op_named(p.safe_op.as_bytes())?;
    Some(!sent.is_empty() && (op.is_safe)(iface, badge, sent))
}

const ROWS: usize = azos_topology::MAX_TASKS;

/// Tick awake of each row's last admitted write to a marked device; 0: none yet, so nothing to go stale.
static LAST: [AtomicU64; ROWS] = [const { AtomicU64::new(0) }; ROWS];
/// The safe state was applied for the stale output since the row's last write.
static APPLIED: [AtomicBool; ROWS] = [const { AtomicBool::new(false) }; ROWS];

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

/// Row `row` wrote a marked device just now: its output is fresh again.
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

/// Drive every stale row's devices to their safe state, once per stale output, and record each device.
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
        let op = safe_op_named(p.safe_op.as_bytes());
        for c in topo.caps_of(task).iter().filter(|c| c.actuator && c.is_bus_device()) {
            if c.grant_perms().intersection(CapPerms::WRITE) == CapPerms::NONE {
                continue;
            }
            let Some((iface, badge)) = azos_devif::parse_target(c.target.as_str()).map(|(i, b)| (i.key, b)) else { continue };
            let driven = op.is_some_and(|o| (o.apply)(iface, badge));
            azos_decision::record_receipt(
                Rule::SafeState,
                if driven { Verdict::Admit } else { Verdict::Refuse },
                row as u32,
                [STATE_SAFE, STATE_COMMANDED, u64::from(iface) << 40 | u64::from(badge) << 8 | CAUSE_STALE],
            );
        }
    });
}
