// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A pin, a PWM channel or a bus device the signed topology marks as an actuator is driven as a wheel is: a move needs
//! an actuation row and the effect gate, a stop needs the right alone. An output nobody marks is the capability's alone.
//! A bus device is marked in its grant ([`crate::bus_actuator`]); a pin or a channel by a `[device.gpio.N]` or
//! `[device.pwm.N]` row whose `safe_state` says the level it rests at, `low` or `high`.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::cap::CapPerms;
use azos_devif::{gpio, key, outcome, Out};

use crate::caller::Caller;
use crate::{bus_actuator, bus_stale};

/// The strongest an output can be asked for, in percent.
pub const FULL: u32 = 100;

/// An op on a marked output. `pct` is how far from its rest it drives it; 0 is a stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputEffect {
    pub tid: u32,
    pub iface: u16,
    pub badge: u32,
    pub pct: u32,
    /// A stop of this output would be seen as one. When not, this move may be the stop its driver sends.
    pub stop_known: bool,
}

/// Commit the record, then run `op`, which says whether the output took it. The answer: is the record committed? A move
/// that is refused has none and does not run; a stop runs all the same.
pub type OutputGate = fn(&OutputEffect, &mut dyn FnMut() -> bool) -> bool;

azos_common::ro_hook! {
    /// Unset in a build without the effect gate: the row is asked, and the envelope is not.
    static OUTPUT_GATE: OutputGate;
}

/// Install the gate (the kernel, at boot, once).
pub fn set_output_gate(gate: OutputGate) {
    OUTPUT_GATE.set(gate);
}

/// Host suites: the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn clear_output_gate_for_test() {
    OUTPUT_GATE.clear_for_tests();
    for w in STOP_ON_RECORD.iter().chain(&STOP_FAILED) {
        w.store(0, Ordering::Release);
    }
}

/// The part of the time a line is high: `.0` of `.1`. Of 0, nobody knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level(pub u32, pub u32);

impl Level {
    pub const LOW: Level = Level(0, 1);
    pub const HIGH: Level = Level(1, 1);
    pub const UNKNOWN: Level = Level(0, 0);

    /// Itself at either end, unknown between: for an op whose level another thread may change before it runs.
    pub fn at_an_end(self) -> Level {
        if self.0 == 0 || self.0 >= self.1 { self } else { Level::UNKNOWN }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rest {
    Low,
    High,
    /// A word this build does not know: no op is a stop.
    Unknown,
}

impl Rest {
    fn of(word: &[u8]) -> Rest {
        match word {
            b"low" => Rest::Low,
            b"high" => Rest::High,
            _ => Rest::Unknown,
        }
    }

    /// Percent of the way from rest, rounded up: only the rest itself is 0.
    fn away(self, level: Level) -> u32 {
        let Level(high, whole) = level;
        let off = match self {
            Rest::Low => high.min(whole),
            Rest::High => whole.saturating_sub(high),
            Rest::Unknown => whole,
        };
        if whole == 0 {
            return FULL;
        }
        (u64::from(off) * u64::from(FULL)).div_ceil(u64::from(whole)) as u32
    }
}

const PWM_AT: usize = 0;
const BUS_AT: usize = PWM_AT + 32;
/// Last, so that a controller past the limit falls off the end and on no other output.
const PINS_AT: usize = BUS_AT + azos_topology::MAX_CAPS_TOTAL.next_multiple_of(32);
const STOP_WORDS: usize = PINS_AT / 32 + azos_limits::GPIO_CONTROLLERS as usize * 8;

/// One bit per output: a stop of it is on record, and nothing was let move it since. The same stop again tells the
/// recorder nothing, and a task that may only stop would fill it with them.
static STOP_ON_RECORD: Marks = [const { AtomicU32::new(0) }; STOP_WORDS];
/// Of a stop on record: the last one the device answered failed.
static STOP_FAILED: Marks = [const { AtomicU32::new(0) }; STOP_WORDS];
type Marks = [AtomicU32; STOP_WORDS];

/// The marked outputs an op reaches: `bits` counted from bit `base` of [`STOP_ON_RECORD`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lines {
    base: usize,
    bits: u32,
}

impl Lines {
    fn words(self, of: &'static Marks) -> impl Iterator<Item = (Option<&'static AtomicU32>, u32)> {
        let (word, bits) = (self.base / 32, u64::from(self.bits) << (self.base % 32));
        [(word, bits as u32), (word + 1, (bits >> 32) as u32)]
            .into_iter()
            .filter(|&(_, b)| b != 0)
            .map(move |(w, b)| (of.get(w), b))
    }

    /// Before a stop. Is it news to the recorder?
    fn note_stop(self) -> bool {
        self.words(&STOP_ON_RECORD)
            .fold(false, |news, (w, b)| news | w.is_none_or(|w| w.fetch_or(b, Ordering::AcqRel) & b != b))
    }

    /// The next stop is news. Before a move, and again after it for a stop that came in the middle: the output may have
    /// moved after that stop.
    fn forget_stop(self) {
        for w in self.words(&STOP_ON_RECORD) {
            if let (Some(w), b) = w {
                w.fetch_and(!b, Ordering::AcqRel);
            }
        }
    }

    /// Does the record of any of them say otherwise than `failed`?
    fn result_is_news(self, failed: bool) -> bool {
        self.words(&STOP_FAILED).any(|(w, b)| w.is_some_and(|w| w.load(Ordering::Acquire) & b != if failed { b } else { 0 }))
    }

    fn note_result(self, failed: bool) {
        for w in self.words(&STOP_FAILED) {
            match w {
                (Some(w), b) if failed => w.fetch_or(b, Ordering::AcqRel),
                (Some(w), b) => w.fetch_and(!b, Ordering::AcqRel),
                (None, _) => 0,
            };
        }
    }
}

/// What an op asks of the marked output it moves the most, and all the marked ones it reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    badge: u32,
    pct: u32,
    stop_known: bool,
    lines: Lines,
}

impl Ask {
    pub fn is_stop(self) -> bool {
        self.pct == 0
    }
}

/// Both of one op, so of one `base`.
fn most(a: Option<Ask>, b: Ask) -> Option<Ask> {
    let bits = a.map_or(0, |a| a.lines.bits) | b.lines.bits;
    let far = a.filter(|a| a.pct >= b.pct).unwrap_or(b);
    Some(Ask { lines: Lines { bits, ..far.lines }, ..far })
}

/// The marked outputs of `iface`, a pin or channel interface, and where each rests.
fn marks(iface: u16) -> impl Iterator<Item = (u32, Rest)> {
    let rows = azos_topology::get().map_or(&[] as &[_], |t| t.devices());
    rows.iter().filter(|d| !d.safe_state.is_empty()).filter_map(move |d| {
        let (i, badge) = azos_devif::parse_target(d.name.as_str())?;
        (i.key == iface).then(|| (badge, Rest::of(d.safe_state.as_bytes())))
    })
}

/// The marked pins among those `badge` names, `level(n)` being what the op drives its `n`th line to. `None`: none is marked.
pub fn pins(badge: u32, level: impl Fn(u32) -> Level) -> Option<Ask> {
    let (ctrl, first, n) = gpio::lines(badge)?;
    let mut ask = None;
    for (mark, rest) in marks(key::GPIO) {
        let Some((c, from, count)) = gpio::lines(mark) else { continue };
        if c != ctrl {
            continue;
        }
        for pin in from.max(first)..(from + count).min(first + n) {
            let lines = Lines { base: PINS_AT + usize::from(ctrl) * 256 + first as usize, bits: 1 << (pin - first) };
            ask = most(ask, Ask { badge: gpio::badge(ctrl, pin as u8), pct: rest.away(level(pin - first)), stop_known: true, lines });
        }
    }
    ask
}

/// The marked channels among those of `reach` (one bit each), `level(ch)` being what the op drives channel `ch` to.
pub fn channels(reach: u32, level: impl Fn(u32) -> Level) -> Option<Ask> {
    marks(key::PWM)
        .filter(|&(ch, _)| reach.checked_shr(ch).is_some_and(|r| r & 1 != 0))
        .fold(None, |ask, (ch, rest)| {
            let lines = Lines { base: PWM_AT, bits: 1 << ch };
            most(ask, Ask { badge: ch, pct: rest.away(level(ch)), stop_known: true, lines })
        })
}

/// The right to write: with containment, but for a marked output, where [`issue`] asks it once it knows a stop from a move.
pub fn writer<T: Default>(who: &Caller, marked: bool) -> Result<(), Out<T>> {
    if !marked {
        return who.gate(CapPerms::WRITE);
    }
    if who.holds(CapPerms::WRITE) {
        return Ok(());
    }
    who.deny(CapPerms::WRITE);
    Err(Out::err(outcome::DENIED))
}

/// Run `op` (number `op_nr` of `iface`), through the gate when it acts on a marked output.
pub fn issue<T: Default>(who: &Caller, iface: u16, op_nr: u16, ask: Option<Ask>, op: impl FnOnce() -> Out<T>) -> Out<T> {
    issue_checked(who, iface, op_nr, ask, op, || true)
}

/// [`issue`], for an op whose level another thread may change after `ask` was read: `at_rest` looks again once a stop has
/// run. One that did not leave the output at rest counts as a move, so the next stop is recorded.
pub fn issue_checked<T: Default>(
    who: &Caller,
    iface: u16,
    op_nr: u16,
    ask: Option<Ask>,
    op: impl FnOnce() -> Out<T>,
    at_rest: impl FnOnce() -> bool,
) -> Out<T> {
    let Some(Ask { badge, pct, stop_known, lines }) = ask else { return op() };
    if pct != 0 {
        if let Err(o) = who.gate(CapPerms::WRITE) {
            return o;
        }
        if !bus_actuator::row_admitted(who.tid, iface, badge, op_nr.into()) {
            return Out::err(outcome::REFUSED);
        }
    }
    let Some(gate) = OUTPUT_GATE.get() else { return op() };
    let effect = OutputEffect { tid: who.tid, iface, badge, pct, stop_known };
    if pct == 0 {
        return stop(gate, &effect, lines, op, at_rest);
    }
    let (mut op, mut out) = (Some(op), Out::err(outcome::REFUSED));
    gate(&effect, &mut || {
        lines.forget_stop();
        if let Some(op) = op.take() {
            out = op();
        }
        lines.forget_stop();
        out.is_ok()
    });
    out
}

/// A stop always runs, whatever the gate answers. It is recorded when it is news, and when its result is not the one on
/// record: the retry that lands after a failure is, the failures in between are not.
fn stop<T: Default>(
    gate: OutputGate,
    effect: &OutputEffect,
    lines: Lines,
    op: impl FnOnce() -> Out<T>,
    at_rest: impl FnOnce() -> bool,
) -> Out<T> {
    let news = lines.note_stop();
    let (mut op, mut out) = (Some(op), Out::err(outcome::REFUSED));
    let mut recorded = news
        && gate(effect, &mut || {
            if let Some(op) = op.take() {
                out = op();
            }
            out.is_ok()
        });
    if let Some(op) = op.take() {
        out = op();
    }
    let landed = out.is_ok();
    // Not the device's word: a caller could turn it at will with an argument out of range, and fill the recorder.
    let result = (landed || news || out.code == outcome::FAULT).then_some(!landed);
    if !news {
        recorded = !result.is_some_and(|failed| lines.result_is_news(failed)) || gate(effect, &mut || landed);
    }
    if let Some(failed) = result {
        lines.note_result(failed);
    }
    if !recorded || !at_rest() {
        lines.forget_stop();
    }
    out
}

/// What `sent` asks of the caller's bus device; `None`: it is not marked. The kernel cannot read what the bytes ask, so
/// all but the stop the caller's `safe_op` knows count as a full move.
pub fn sent_to(who: &Caller, iface: u16, sent: &[u8]) -> Option<Ask> {
    let nth = bus_actuator::position(iface, who.badge)?;
    let stop = azos_sched::seed_row::row_of(who.tid).and_then(|r| bus_stale::is_stop(r, iface, who.badge, sent));
    Some(Ask {
        badge: who.badge,
        pct: if stop == Some(true) { 0 } else { FULL },
        stop_known: stop.is_some(),
        lines: Lines { base: BUS_AT + nth, bits: 1 },
    })
}

/// A write of `sent` to a bus device; `marked` is [`bus_actuator::marked`]'s answer.
pub fn bus<T: Default>(who: &Caller, iface: u16, op_nr: u16, marked: bool, sent: &[u8], op: impl FnOnce() -> Out<T>) -> Out<T> {
    if !marked {
        return op();
    }
    let ask = sent_to(who, iface, sent);
    let moved = ask.as_ref().filter(|a| a.pct != 0).map(|a| a.lines.base - BUS_AT);
    issue(who, iface, op_nr, ask, || {
        // Once admitted: a refused write renews no output.
        let Some(row) = azos_sched::seed_row::row_of(who.tid) else { return op() };
        if let Some(nth) = moved {
            bus_stale::begin_move(row, nth);
        }
        bus_stale::note_write(row);
        let out = op();
        if let Some(nth) = moved {
            bus_stale::end_move(row, nth, out.is_ok());
        }
        out
    })
}

/// Why a `[device.NAME]` row with a `safe_state` marks no output, or not the one its writer meant. `None`: it is a good
/// mark, or a device of another kind.
pub fn bad_mark(name: &str, rest: &str) -> Option<&'static str> {
    let (iface, _) = name.split_once('.')?;
    match azos_devif::by_name(iface)?.key {
        key::I2C | key::SPI => Some("it marks nothing: a bus device is marked in its grant (class = \"actuator\")"),
        key::GPIO | key::PWM if azos_devif::parse_target(name).is_none() => Some("it marks nothing: it names no pin or channel"),
        key::GPIO | key::PWM if Rest::of(rest.as_bytes()) == Rest::Unknown => {
            Some("its safe_state is not low or high: every write counts as a full move, none as a stop")
        }
        _ => None,
    }
}

/// Boot, once the gate and the topology are in: say each [`bad_mark`], each marked bus device no registered stop
/// serves, and marks this build does not hold to an envelope.
pub fn say_bad_marks() {
    let marked = |t: &azos_topology::Topology<'_>| {
        t.actuator_devices().next().is_some() || marks(key::GPIO).chain(marks(key::PWM)).next().is_some()
    };
    if OUTPUT_GATE.get().is_none() && azos_topology::get().is_some_and(marked) {
        azos_records::kerr!("[SAFETY] outputs are marked as actuators and this build has no effect gate: they answer to their row alone");
    }
    for d in azos_topology::get().map_or(&[] as &[_], |t| t.devices()).iter().filter(|d| !d.safe_state.is_empty()) {
        if let Some(why) = bad_mark(d.name.as_str(), d.safe_state.as_str()) {
            azos_records::kerr!("[SAFETY] device row {}: {}", d.name.as_str(), why);
        }
    }
    if let Some(t) = azos_topology::get() {
        bus_stale::each_unknown_stop(t, |row, device| {
            azos_records::kerr!("[SAFETY] {} may move {} and no registered stop serves it: nothing drives it safe, and the e-stop latch refuses it no write", row, device);
        });
    }
}
