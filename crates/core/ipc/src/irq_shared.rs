// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 drivers sharing one legacy interrupt line (Kconfig `IRQ_INTX_SHARE`). A sharer is a slot of the binding table like a
//! message-signalled one: its capability names `MSI_LINE | SLOT_BASE + k`, the slot records the line and the PCI function the row's
//! device is, and its binding is the sharer's own entry (its port, key and CPU). The kernel mediates ([`azos_irq::intx`]): it reads each
//! function's Interrupt Status when the line fires, delivers only to the sharer whose function raised it, and silences that function
//! until the owner answers. With the option off nothing here is reachable: `mediated` is a constant `false`.

use crate::irq_bind::{end_binding, irq_remove, irq_remove_generation, irq_unbind_generation, line_refused, queue, seed_names, BindError, MSI_LINE};
use azos_abi::cap::CapHandle;
use azos_abi::error::Status;
use azos_decision::numbers::LineWhy;
use azos_irq::intx::{Ack as Verdict, Pci2, Policy, Refuse, Shared};
use azos_irq::lines::{self, Ack, IRQ_BINDINGS};
use azos_irq::{shared, IrqChip, CHIP};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Sharer slots sit above the message-signalled ones in the `MSI_LINE | k` space.
pub const SLOT_BASE: u32 = 0x8000;
const ENABLED: bool = azos_limits::IRQ_INTX_SHARE;
const SLOTS: usize = azos_limits::IRQ_INTX_LINES * azos_limits::IRQ_INTX_SHARERS;
const LINE_WORDS: usize = 1 << (azos_irq::lines::IRQ_LINE_BITS - 6);

azos_common::ro_hook! {
    /// Configuration access of this platform, set where the PCI host is known. Unset, no function can be read and none shares.
    pub static PCI: fn() -> &'static (dyn Pci2 + Sync);
}

struct Via(&'static (dyn Pci2 + Sync));

impl Pci2 for Via {
    fn interrupt_status(&self, function: u32) -> Option<bool> {
        self.0.interrupt_status(function)
    }
    fn interrupt_disable(&self, function: u32, off: bool) -> Option<bool> {
        self.0.interrupt_disable(function, off)
    }
}

fn pci() -> Option<Via> {
    PCI.get().map(|access| Via(access()))
}

#[derive(Clone, Copy)]
struct Slot {
    line: u32,
    function: u32,
    /// Binds of this slot between their join and their store, and the [`function_gone`] at work on it: the place is not given back, nor the
    /// slot to another function, while one is in flight.
    pending: u32,
    /// The function left the bus: no bind joins, and the slot is free once nothing is in flight.
    gone: bool,
}

impl Slot {
    const fn new(line: u32, function: u32) -> Self {
        Slot { line, function, pending: 0, gone: false }
    }
}

struct State {
    med: Shared,
    slots: [Option<Slot>; SLOTS],
}

impl State {
    const fn new() -> Self {
        State { med: Shared::new(), slots: [None; SLOTS] }
    }
}

/// Lock order: `IRQ_BINDINGS`, then `STATE`, then the route table of [`azos_irq::shared`].
static STATE: SpinLock<State> = SpinLock::new(State::new());

/// Lines whose interrupts the mediator takes: one load in the interrupt path.
static MEDIATED: [AtomicU64; LINE_WORDS] = [const { AtomicU64::new(0) }; LINE_WORDS];
/// Lines in [`MEDIATED`]: the budget window is only watched while there is one.
static ACTIVE: AtomicU32 = AtomicU32::new(0);
/// Milliseconds at the start of the budget window.
static WINDOW_START: AtomicU64 = AtomicU64::new(0);
/// Bindings marked `lost` that the tick has not served; changed only under the binding table's hold.
static EJECTING: AtomicU32 = AtomicU32::new(0);

fn bit(line: u32) -> Option<(usize, u64)> {
    let word = (line >> 6) as usize;
    (word < LINE_WORDS).then(|| (word, 1u64 << (line & 63)))
}

fn set(map: &[AtomicU64; LINE_WORDS], line: u32, on: bool) {
    if let Some((w, m)) = bit(line) {
        if on {
            map[w].fetch_or(m, Ordering::Release);
        } else {
            map[w].fetch_and(!m, Ordering::Release);
        }
    }
}

fn test(map: &[AtomicU64; LINE_WORDS], line: u32) -> bool {
    bit(line).is_some_and(|(w, m)| map[w].load(Ordering::Acquire) & m != 0)
}

/// `irq` is a sharer slot's resource word. A vector of a PCI function has one more bit set and is none.
pub const fn is_slot(irq: u32) -> bool {
    ENABLED && irq & MSI_LINE != 0 && (irq & !MSI_LINE) >= SLOT_BASE && azos_irq::lines::slot_function(irq).is_none()
}

const fn slot_index(irq: u32) -> Option<usize> {
    if !is_slot(irq) {
        return None;
    }
    let k = ((irq & !MSI_LINE) - SLOT_BASE) as usize;
    if k < SLOTS { Some(k) } else { None }
}

const fn slot_word(k: usize) -> u32 {
    MSI_LINE | (SLOT_BASE + k as u32)
}

/// The line's interrupt is the mediator's: the interrupt path must not mask it. Constant `false` with the option off.
#[inline(always)]
pub fn mediated(line: u32) -> bool {
    ENABLED && test(&MEDIATED, line)
}

/// The line a slot stands on.
pub fn line_of(irq: u32) -> Option<u32> {
    STATE.lock_irqsave().slots[slot_index(irq)?].map(|s| s.line)
}

/// The slot of `function` on `line`, made when it has none: what a row's `irqs.<selector>` grant names. `None` where sharing is off or
/// the table is full.
pub(crate) fn slot_for(line: u32, function: u32) -> Option<u32> {
    if !ENABLED {
        return None;
    }
    let mut s = STATE.lock_irqsave();
    let k = match s.slots.iter().position(|x| x.is_some_and(|x| x.function == function && x.line == line && !x.gone)) {
        Some(k) => k,
        None => {
            let k = s.slots.iter().position(Option::is_none)?;
            s.slots[k] = Some(Slot::new(line, function));
            k
        }
    };
    Some(slot_word(k))
}

/// Does slot `irq` stand for `function` on the bus? Asked under the lock of the table a capability of the slot goes to.
pub(crate) fn stands_for(irq: u32, function: u32) -> bool {
    slot_index(irq).is_some_and(|k| STATE.lock_irqsave().slots[k].is_some_and(|s| s.function == function && !s.gone))
}

/// A line nobody shares any more goes back to the controller, masked. Under `STATE`, so a join of the line cannot see it half gone.
fn forget_if_empty<C: IrqChip>(chip: &C, s: &State, line: u32) {
    if s.med.sharers(line) == 0 && test(&MEDIATED, line) {
        set(&MEDIATED, line, false);
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
        shared::release(chip, line);
    }
}

/// `owner` takes slot `irq`: the function is probed, then its line becomes the mediator's. The line and the place's number are
/// returned, with whether this call made the place (a task binding its slot again keeps the one it has).
pub(crate) fn join(irq: u32, owner: u32) -> Result<(u32, u32, bool), BindError> {
    let k = slot_index(irq).ok_or(BindError::NoMsi)?;
    let pci = pci().ok_or(BindError::NoMsi)?;
    let (line, joined) = {
        let mut s = STATE.lock_irqsave();
        let slot = s.slots[k].filter(|x| !x.gone || cfg!(feature = "intx-gone-slot-joins-canary")).ok_or(BindError::NoMsi)?;
        let joined = s.med.join(slot.line, slot.function, owner, true, &pci, Policy::build());
        if joined.is_ok() {
            if let Some(x) = s.slots[k].as_mut() {
                x.pending += 1;
            }
            if !test(&MEDIATED, slot.line) {
                set(&MEDIATED, slot.line, true);
                ACTIVE.fetch_add(1, Ordering::AcqRel);
            }
        }
        (slot.line, joined)
    };
    match joined {
        Ok((place, made)) => Ok((line, place, made)),
        Err(Refuse::Full | Refuse::Taken) => Err(BindError::Busy),
        Err(_) => {
            line_refused(owner, line, LineWhy::SharingRefused);
            Err(BindError::NoMsi)
        }
    }
}

/// Route the line slot `irq` stands on the first time a sharer binds it, and say which CPU it is on: the first router's, whatever CPU the
/// later sharers asked for. Only the binding with `serial` that still holds its place is routed for; any other asks for nothing, so a
/// line is never opened for a sharer that is gone. The binding is recorded on that CPU, as is every sharer when the line moves
/// ([`azos_irq::lines::irq_move_cpu`]).
pub fn route<C: IrqChip>(chip: &C, irq: u32, serial: u64, cpu: u32) -> Option<u32> {
    let k = slot_index(irq)?;
    let mut table = IRQ_BINDINGS.lock_irqsave();
    let b = table.msis_mut().find(|b| b.shared && b.irq == irq && b.serial == serial)?;
    let s = STATE.lock_irqsave();
    let slot = s.slots[k]?;
    if !s.med.holds(slot.function, b.place) {
        return None;
    }
    // The line is mediated before it is opened: the first interrupt must find the bit set.
    azos_arch_api::mmio::wmb();
    let at = shared::route(chip, slot.line, cpu)?;
    b.cpu = at;
    Some(at)
}

/// The end of a sharer's bind: its line is routed ([`route`]) and the binding `serial` stays only while `seed`, the capability it was
/// asked with, names the slot still. A function that left meanwhile took it back, and the slot may be another one's by now. `false`:
/// the bind is undone.
pub fn open<C: IrqChip>(chip: &C, irq: u32, tid: u32, seed: CapHandle, serial: u64, cpu: u32) -> bool {
    // The seed first: a binding of a slot another function took since must not have its line opened, even for the moment until it
    // is undone. The seed is revoked before the slot can be given again, and this binding was stored after that.
    let named = seed_names(tid, seed, irq) || cfg!(feature = "intx-open-without-seed-canary");
    let stands = (named || cfg!(feature = "intx-route-before-seed-canary")) && route(chip, irq, serial, cpu).is_some() && named;
    if !stands {
        irq_unbind_generation(chip, irq, tid, serial);
    }
    stands
}

/// A sharer goes (unbind, exit, a refused route): its function stays silent, its `place` goes, and the last one hands the line back. A
/// later place of the same slot or owner is left alone.
pub(crate) fn leave<C: IrqChip>(chip: &C, irq: u32, place: u32) {
    let (Some(k), Some(pci)) = (slot_index(irq), pci()) else { return };
    let mut s = STATE.lock_irqsave();
    let Some(slot) = s.slots[k] else { return };
    let _ = s.med.leave(slot.function, place, &pci);
    forget_if_empty(chip, &s, slot.line);
}

/// Slot of `function`, closed: no bind joins it, no grant names it, and its place on the line is gone.
fn close<C: IrqChip>(chip: &C, function: u32) -> Option<u32> {
    let mut s = STATE.lock_irqsave();
    let k = s.slots.iter().position(|x| x.is_some_and(|x| x.function == function && !x.gone))?;
    let slot = s.slots[k].as_mut()?;
    slot.gone = true;
    slot.pending += 1;
    let line = slot.line;
    if let (Some(place), Some(pci)) = (s.med.place_of(function), pci()) {
        let _ = s.med.leave(function, place, &pci);
    }
    forget_if_empty(chip, &s, line);
    Some(slot_word(k))
}

/// The PCI function left the bus, and its registers and Interrupt Status with it. The capabilities of its slot go from every table,
/// whoever binds it loses the binding, and its port is told `NoDevice`. The sharers of the other functions keep the line. A bind on its
/// way finds the slot closed, or its place gone when it asks for the route.
pub fn function_gone<C: IrqChip>(chip: &C, function: u32) {
    if !ENABLED {
        return;
    }
    while let Some(irq) = close(chip, function) {
        crate::cap_store::revoke_line(irq);
        while let Some(b) = lines::message_where(|b| b.irq == irq).filter(|_| !cfg!(feature = "intx-gone-untold-canary")) {
            end_binding(chip, irq, b.owner_task, Status::NoDevice);
        }
        release(&mut STATE.lock_irqsave().slots, irq);
    }
}

/// One user of slot `irq` is done with it; the last one of a slot whose function left frees it. The slot as it was left.
fn release(slots: &mut [Option<Slot>; SLOTS], irq: u32) -> Option<Slot> {
    let k = slot_index(irq)?;
    let slot = slots[k].as_mut()?;
    slot.pending = slot.pending.saturating_sub(1);
    let left = *slot;
    if left.gone && (left.pending == 0 || cfg!(feature = "intx-gone-slot-early-canary")) {
        slots[k] = None;
    }
    Some(left)
}

/// The line fired: deliver to the sharer whose function raised it. The interrupt path completes the line after.
pub fn dispatch(line: u32) {
    let Some(pci) = pci() else {
        shared::mask(&CHIP, line);
        return;
    };
    let delivery = {
        let mut s = STATE.lock_irqsave();
        let delivery = s.med.deliver(line, &pci);
        if delivery.mask_line {
            shared::mask(&CHIP, line);
        }
        delivery
    };
    for (function, place) in delivery.functions.into_iter().flatten() {
        serve(function, place, &pci);
    }
}

/// Queue the delivery to `function` on the binding that holds `place`. A place that changed hands since the delivery has no binding
/// here, and the delivery is given back.
fn serve(function: u32, place: u32, pci: &impl Pci2) {
    let mut dropped = None;
    let held = {
        let mut table = IRQ_BINDINGS.lock_irqsave();
        let binding = table.msis_mut().find(|b| b.shared && (b.place == place || cfg!(feature = "intx-serve-by-function-canary")));
        match binding {
            Some(b) if b.throttled => {
                lines::msi_drop(b);
                dropped = Some(b.owner);
                None
            }
            Some(b) => Some((b.port, b.epoch, b.irq, b.cpu, b.owner)),
            None => None,
        }
    };
    if let Some(owner) = dropped {
        azos_sched::scheduler::irq_time::note(owner);
    }
    let queued = held.is_some_and(|(port, epoch, irq, cpu, owner)| {
        let posted = queue(port, epoch, irq, cpu, owner);
        azos_sched::scheduler::freezer::irq_delivered(owner);
        posted == crate::port::PortPost::Queued
    });
    if !queued {
        STATE.lock_irqsave().med.undeliver(function, place, pci);
    }
}

/// The sharer's answer. A false claim costs it its place now and its binding at the next tick. The binding is found and the place
/// answered under one hold of the table, so a sharer that left and was replaced in between is not answered for.
pub fn ack(irq: u32, owner: u32) -> Ack {
    let (Some(k), Some(pci)) = (slot_index(irq), pci()) else { return Ack::NotBound };
    let mut table = IRQ_BINDINGS.lock_irqsave();
    let held = table
        .msis_mut()
        .find(|b| b.shared && b.irq == irq && (b.owner == owner || cfg!(feature = "intx-ack-ignores-owner-canary")))
        .map(|b| (b.serial, b.place));
    let Some((serial, place)) = held else { return Ack::NotBound };
    let mut s = STATE.lock_irqsave();
    let Some(slot) = s.slots[k] else { return Ack::NotBound };
    let verdict = s.med.ack(slot.function, place, &pci);
    if verdict == Verdict::FalseClaim {
        forget_if_empty(&CHIP, &s, slot.line);
        if let Some(b) = table.msis_mut().find(|b| b.shared && b.serial == serial) {
            if !b.lost {
                b.lost = true;
                EJECTING.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    drop(s);
    drop(table);
    match verdict {
        Verdict::Done => Ack::Unmask,
        Verdict::FalseClaim => {
            line_refused(owner, slot.line, LineWhy::FalseClaim);
            Ack::NotBound
        }
        Verdict::Unknown => Ack::NotBound,
    }
}

/// The bind of `irq` that joined `place` is over: `stored` says its binding is in the table. A failed bind gives the place back only
/// when no other bind of the slot is in flight and no binding holds it (another thread of the task may have stored one meanwhile).
pub(crate) fn settle<C: IrqChip>(chip: &C, irq: u32, place: u32, stored: bool) {
    let mut table = IRQ_BINDINGS.lock_irqsave();
    let mut s = STATE.lock_irqsave();
    let Some(Slot { line, function, pending, gone }) = release(&mut s.slots, irq) else { return };
    // The place of a function that left went with it.
    if stored || gone {
        return;
    }
    let idle = pending == 0;
    let held = table.msis_mut().any(|b| b.shared && b.place == place);
    if (idle && !held) || cfg!(feature = "intx-failed-bind-frees-place-canary") {
        if let Some(pci) = pci() {
            let _ = s.med.leave(function, place, &pci);
        }
        forget_if_empty(chip, &s, line);
    }
}

/// The next binding marked `lost`, unmarked: `(irq, owner, serial)`. The marks and the count change under the table's hold alone, so a
/// mark made while the tick looks is either seen or counted for the next tick; a count left by a binding that was replaced is cleared.
fn take_lost() -> Option<(u32, u32, u64)> {
    let mut table = IRQ_BINDINGS.lock_irqsave();
    let found = table.msis_mut().find(|b| b.shared && b.lost).map(|b| {
        b.lost = false;
        (b.irq, b.owner, b.serial)
    });
    if found.is_some() {
        EJECTING.fetch_sub(1, Ordering::AcqRel);
    } else {
        EJECTING.store(0, Ordering::Release);
    }
    found
}

/// Remove one lost binding, that one and no newer binding of the same owner. The answer came in under the caller's capability table,
/// which a removal must not reenter, so it waits for the tick; every callee takes irq-saving locks or atomics only.
fn drop_lost((irq, owner, serial): (u32, u32, u64)) {
    if cfg!(feature = "intx-eject-by-owner-canary") {
        let _ = irq_remove(&CHIP, irq, owner);
    } else {
        let _ = irq_remove_generation(&CHIP, irq, owner, serial);
    }
}

fn eject_pending() {
    while EJECTING.load(Ordering::Acquire) != 0 {
        let Some(lost) = take_lost() else { return };
        drop_lost(lost);
        if cfg!(feature = "intx-eject-one-per-tick-canary") {
            return;
        }
    }
}

/// The scheduler tick, `now_ms` the clock in milliseconds: it serves the ejections, and when a window (Kconfig `IRQ_INTX_WINDOW_MS`)
/// has passed, every sharer gets its deliveries back, a function silenced for want of budget may raise the line again, and a line the
/// kernel masked as unclaimed is opened once more. One atomic load while no line is shared.
pub fn tick(now_ms: impl FnOnce() -> u64) {
    if !ENABLED {
        return;
    }
    eject_pending();
    if ACTIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let now = now_ms();
    let start = WINDOW_START.load(Ordering::Relaxed);
    if now.wrapping_sub(start) < azos_limits::IRQ_INTX_WINDOW_MS as u64
        || WINDOW_START.compare_exchange(start, now, Ordering::AcqRel, Ordering::Relaxed).is_err()
    {
        return;
    }
    if let Some(pci) = pci() {
        STATE.lock_irqsave().med.replenish(&pci, Policy::build());
    }
    shared::reopen(&CHIP);
}

/// Back to boot state (host tests).
#[cfg(test)]
pub(crate) fn __reset_for_tests() {
    *STATE.lock_irqsave() = State::new();
    for w in MEDIATED.iter() {
        w.store(0, Ordering::Relaxed);
    }
    ACTIVE.store(0, Ordering::Relaxed);
    WINDOW_START.store(0, Ordering::Relaxed);
    EJECTING.store(0, Ordering::Relaxed);
    shared::reset_for_host_tests();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq_bind::{__irq_binding_for_tests, irq_bindings_of, irq_unbind, irq_unbind_all, Route};
    use azos_abi::cap::ty;
    use azos_irq::fake::{self, Op};
    use crate::port;
    use std::collections::HashMap;
    use std::sync::Mutex;

    const CHIP: azos_irq::fake::FakeChip = azos_irq::fake::FakeChip::NEW;
    const A: u32 = 41;
    const B: u32 = 42;
    const LINE: u32 = 5;
    const F_A: u32 = 0x10;
    const F_B: u32 = 0x18;
    const F_C: u32 = 0x28;

    #[derive(Clone, Copy, Default)]
    struct Func {
        raised: bool,
        off: bool,
        sticks: bool,
    }

    static BUS: Mutex<Option<HashMap<u32, Func>>> = Mutex::new(None);

    struct Fake;

    fn bus<R>(f: impl FnOnce(&mut HashMap<u32, Func>) -> R) -> R {
        f(BUS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new))
    }

    impl Pci2 for Fake {
        fn interrupt_status(&self, f: u32) -> Option<bool> {
            bus(|b| b.get(&f).map(|s| s.raised))
        }
        fn interrupt_disable(&self, f: u32, off: bool) -> Option<bool> {
            bus(|b| {
                let s = b.get_mut(&f)?;
                if s.sticks {
                    s.off = off;
                }
                Some(s.off)
            })
        }
    }

    fn access() -> &'static (dyn Pci2 + Sync) {
        &Fake
    }

    /// Two functions on `LINE` with slots 0 and 1, for a test that said `host_needs!(ENABLED, ..)`.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::harness::serial();
        port::__port_reset_for_tests();
        crate::irq_bind::__irq_bind_reset_for_tests();
        bus(|b| {
            b.clear();
            b.insert(F_A, Func { sticks: true, ..Func::default() });
            b.insert(F_B, Func { sticks: true, ..Func::default() });
        });
        PCI.set(access);
        let mut s = STATE.lock_irqsave();
        s.slots[0] = Some(Slot::new(LINE, F_A));
        s.slots[1] = Some(Slot::new(LINE, F_B));
        g
    }

    /// Off, no word is a sharer slot and no line is mediated.
    #[test]
    fn off_has_no_sharer_slot() {
        host_needs!(!ENABLED, "CONFIG_IRQ_INTX_SHARE=n");
        let _g = crate::harness::serial();
        assert!(!is_slot(MSI_LINE | SLOT_BASE) && !mediated(LINE), "off: nothing is a sharer slot");
    }

    /// A function's vector, and the handle that acknowledges it, never reach the mediator.
    #[test]
    fn function_vector_is_no_sharer() {
        assert_eq!(is_slot(slot_word(0)), ENABLED);
        for (rid, k) in [(0, 0), (0x0100, 3), (u16::MAX, 2047)] {
            assert!(!is_slot(azos_irq::lines::function_slot(rid, k).unwrap()), "{rid:#x} {k}");
        }
        assert!(!is_slot(crate::cap::objref::IRQ_MESSAGE | 1));
    }

    fn bind(k: usize, owner: u32, r: u32) -> Result<crate::irq_bind::Bound, BindError> {
        crate::irq_bind::irq_bind_port_plain(slot_word(k), owner, r, 0x70 + k as u64, Route::Cpu(0))
    }

    fn raise(f: u32) {
        bus(|b| b.get_mut(&f).unwrap().raised = true);
    }

    fn lower(f: u32) {
        bus(|b| b.get_mut(&f).unwrap().raised = false);
    }

    fn silent(f: u32) -> bool {
        bus(|b| b[&f].off)
    }

    fn pending(r: u32) -> bool {
        port::port_poll_ref(r).is_ok()
    }

    /// Only the sharer whose function raised the line is queued, and the line stays unmasked.
    ///
    /// Mutation: deliver to every sharer (`intx-mediator-deliver-all-canary`): the other port holds an event.
    #[test]
    fn only_the_raiser_is_queued() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        bind(1, B, rb).unwrap();
        raise(F_B);
        dispatch(LINE);
        assert!(!pending(ra), "the other sharer was woken");
        assert!(pending(rb));
        assert!(silent(F_B) && !silent(F_A), "the raiser is silent until it answers");
    }

    /// A delivery on a shared line is told to the freezer with its owner, as one on a line of its own is: a suspend that waits for
    /// that task ends.
    ///
    /// Mutant `shared-line-lets-freeze`.
    #[test]
    fn delivery_reaches_the_freezer() {
        use azos_sched::scheduler::freezer;
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        bind(1, B, rb).unwrap();
        freezer::irq_delivered(0);
        dispatch(LINE);
        assert_eq!(freezer::last_delivered(), 0, "nobody raised it");
        raise(F_B);
        dispatch(LINE);
        assert_eq!(freezer::last_delivered(), B);
    }

    /// An answer opens the function again; an answer with nothing delivered costs the sharer its place and its binding.
    ///
    /// Mutation: keep the place after a false claim (`intx-false-claim-keeps-line-canary`): the binding stays after the tick.
    #[test]
    fn false_claim_costs_the_binding() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        bind(1, B, rb).unwrap();
        raise(F_B);
        dispatch(LINE);
        lower(F_B);
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(1), B), Ack::Unmask);
        assert!(!silent(F_B));
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), A), Ack::NotBound, "A was delivered nothing");
        tick(|| 1_000_000);
        assert!(__irq_binding_for_tests(slot_word(0)).is_none());
        assert!(__irq_binding_for_tests(slot_word(1)).is_some());
        assert!(silent(F_A));
    }

    /// The last sharer to go hands the line back; before that the line stays the mediator's.
    ///
    /// Mutation: hand the line back at the first leave: the line is no longer mediated with one sharer left.
    #[test]
    fn last_sharer_releases_the_line() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        bind(1, B, rb).unwrap();
        assert!(mediated(LINE));
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        assert!(mediated(LINE) && silent(F_A));
        irq_unbind_all(&CHIP, B);
        assert!(!mediated(LINE));
        assert_eq!(irq_bindings_of(slot_word(1)), 0);
    }

    /// A function that cannot be silenced does not share, and a refused bind leaves nothing behind.
    ///
    /// Mutation: skip the probe in `join`: the bind is admitted.
    #[test]
    fn unmaskable_function_is_refused() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        bus(|b| b.get_mut(&F_A).unwrap().sticks = false);
        let ra = port::port_create_ref(A as usize).unwrap();
        assert_eq!(bind(0, A, ra), Err(BindError::NoMsi));
        assert!(!mediated(LINE));
        assert_eq!(irq_bindings_of(slot_word(0)), 0);
    }

    /// A task binding its slot again keeps the one place it has.
    ///
    /// Mutation: join twice: the second bind answers `Busy`.
    #[test]
    fn rebinding_keeps_one_place() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        bind(0, A, ra).unwrap();
        bind(0, A, ra).unwrap();
        assert_eq!(STATE.lock_irqsave().med.sharers(LINE), 1);
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        assert_eq!(STATE.lock_irqsave().med.sharers(LINE), 0);
    }

    /// Another task cannot take a slot that has an owner.
    #[test]
    fn slot_has_one_owner() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        assert_eq!(bind(0, B, rb), Err(BindError::Busy));
    }

    /// A message-signalled interrupt on vector N is no interrupt of a sharer whose line is N.
    ///
    /// Mutation: let `irq_msi_dispatch` match a sharer by its line (`msi-dispatch-takes-sharer-canary`): the sharer's port holds an event.
    #[test]
    fn vector_is_not_a_line() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        bind(0, A, ra).unwrap();
        assert!(!crate::irq_bind::irq_msi_dispatch(LINE), "no vector binding holds this number");
        assert!(!pending(ra));
    }

    fn routed(k: usize, owner: u32, r: u32, cpu: u32) -> crate::irq_bind::Bound {
        let bound = crate::irq_bind::irq_bind_port_plain(slot_word(k), owner, r, 0x70 + k as u64, Route::Cpu(cpu)).unwrap();
        assert!(route(&CHIP, slot_word(k), bound.serial, cpu).is_some());
        bound
    }

    fn cpu_of_binding(k: usize) -> u32 {
        __irq_binding_for_tests(slot_word(k)).unwrap().cpu
    }

    /// The line goes where its first router sent it; taking that CPU offline moves the line once, and every sharer follows.
    ///
    /// Mutation: skip the shared lines in `irq_move_cpu` (`intx-move-skips-line-canary`): the line and the sharers stay on CPU 0.
    #[test]
    fn offline_moves_the_shared_line() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        routed(0, A, ra, 0);
        routed(1, B, rb, 1);
        assert_eq!(cpu_of_binding(1), 0, "the second sharer is where the line is, not where it asked");
        let _ = fake::take_log();
        let moved = azos_irq::lines::irq_move_cpu(&CHIP, 0, 1, false);
        assert_eq!((moved.lines, moved.failed), (1, 0));
        assert_eq!(fake::take_log().iter().filter(|op| matches!(op, Op::Route(LINE, 1))).count(), 1, "one controller write for two sharers");
        assert_eq!((cpu_of_binding(0), cpu_of_binding(1)), (1, 1));
        assert_eq!(shared::cpu_of(LINE), Some(1));
        let back = azos_irq::lines::irq_move_cpu(&CHIP, 0, 1, true);
        assert_eq!((back.lines, back.failed), (1, 0));
        assert_eq!((cpu_of_binding(0), cpu_of_binding(1), shared::cpu_of(LINE)), (0, 0, Some(0)));
    }

    /// A line the controller will not move stays, and the move is counted as failed, not as done.
    ///
    /// Mutation: count the line as moved whatever the controller said: `failed` is 0.
    #[test]
    fn refused_move_keeps_the_line() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        routed(0, A, ra, 0);
        fake::refuse(LINE);
        let moved = azos_irq::lines::irq_move_cpu(&CHIP, 0, 1, false);
        assert_eq!((moved.lines, moved.failed), (0, 1));
        assert_eq!((cpu_of_binding(0), shared::cpu_of(LINE)), (0, Some(0)));
    }

    /// The last sharer to go also forgets the route: a later bind routes the line again.
    ///
    /// Mutation: skip `shared::release` in `leave`: the record outlives the line.
    #[test]
    fn last_leave_forgets_the_route() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        routed(0, A, ra, 0);
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        assert_eq!(shared::cpu_of(LINE), None);
        let _ = fake::take_log();
        routed(0, A, ra, 1);
        assert_eq!(shared::cpu_of(LINE), Some(1));
        assert!(fake::take_log().contains(&Op::Route(LINE, 1)));
    }

    /// A line masked as unclaimed is opened again by the next budget window.
    ///
    /// Mutation: drop `shared::reopen` from `tick`: the line stays masked.
    #[test]
    fn unclaimed_line_reopens() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        routed(0, A, ra, 0);
        for _ in 0..azos_irq::intx::UNCLAIMED_MAX {
            dispatch(LINE);
        }
        assert!(fake::is_masked(LINE), "nobody raised it: the kernel masks the line");
        tick(|| 1_000_000);
        assert!(!fake::is_masked(LINE));
    }

    /// A sharer that lost its place and binds again before the tick keeps the new binding: the tick removes the old one only.
    ///
    /// Mutation: remove by owner (`intx-eject-by-owner-canary`): the new binding goes.
    #[test]
    fn rebind_survives_the_eject() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        let first = bind(0, A, ra).unwrap();
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), A), Ack::NotBound, "nothing was delivered");
        let lost = take_lost().expect("the answer marked its binding");
        assert_eq!(lost.2, first.serial);
        let second = bind(0, A, ra).unwrap();
        assert_ne!(first.serial, second.serial);
        drop_lost(lost);
        assert_eq!(__irq_binding_for_tests(slot_word(0)).map(|b| b.serial), Some(second.serial));
        assert!(STATE.lock_irqsave().med.holds(F_A, __irq_binding_for_tests(slot_word(0)).unwrap().place));
    }

    /// A burst of false claims before one tick loses none of the ejections.
    ///
    /// Mutation: serve one ejection per tick (`intx-eject-one-per-tick-canary`): the others keep their bindings.
    #[test]
    fn false_claim_burst_all_go() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let n = SLOTS.min(9);
        let per = azos_limits::IRQ_INTX_SHARERS;
        for k in 0..n {
            let function = 0x40 + k as u32;
            bus(|b| b.insert(function, Func { sticks: true, ..Func::default() }));
            STATE.lock_irqsave().slots[k] = Some(Slot::new(LINE + 1 + (k / per) as u32, function));
            let owner = 100 + k as u32;
            let r = port::port_create_ref(owner as usize).unwrap();
            bind(k, owner, r).unwrap();
        }
        for k in 0..n {
            assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(k), 100 + k as u32), Ack::NotBound);
        }
        tick(|| 1_000_000);
        for k in 0..n {
            assert!(__irq_binding_for_tests(slot_word(k)).is_none(), "sharer {k} kept its binding");
        }
        assert_eq!(EJECTING.load(Ordering::Acquire), 0);
        assert!(!mediated(LINE + 1));
    }

    /// An answer of a task that left, arriving after another task took its slot, touches nothing of the new owner's.
    ///
    /// Mutation: take any owner's answer (`intx-ack-ignores-owner-canary`): the new owner's delivery is closed and its function opened.
    #[test]
    fn late_answer_spares_new_owner() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        bind(0, B, rb).unwrap();
        raise(F_A);
        dispatch(LINE);
        assert!(pending(rb) && silent(F_A), "the delivery is the new owner's");
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), A), Ack::NotBound);
        assert!(silent(F_A), "the late answer opened the function");
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), B), Ack::Unmask);
    }

    /// A delivery whose port is gone is given back: no place is lost and no answer is owed.
    ///
    /// Mutation: leave the function silent: the second assert fails.
    #[test]
    fn dead_port_returns_delivery() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        bind(0, A, ra).unwrap();
        port::port_destroy_ref(ra).unwrap();
        raise(F_A);
        dispatch(LINE);
        assert_eq!(STATE.lock_irqsave().med.sharers(LINE), 1);
        assert!(!silent(F_A));
    }

    /// The tick that serves an ejection between a rebind's place and its binding leaves the new place alone.
    ///
    /// Mutation: take any place at leave (`intx-ack-ignores-owner-canary`): the new place is gone and the delivery finds no binding.
    #[test]
    fn tick_between_join_and_store() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        bind(0, A, ra).unwrap();
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), A), Ack::NotBound, "nothing was delivered");
        let (_, place, made) = join(slot_word(0), A).unwrap();
        assert!(made);
        tick(|| 1_000_000);
        settle(&CHIP, slot_word(0), place, true);
        assert!(__irq_binding_for_tests(slot_word(0)).is_none(), "the old binding went");
        assert!(port::port_poll_ref(ra).is_ok(), "its owner was told");
        assert!(!pending(ra));
        let second = bind(0, A, ra).unwrap();
        assert_eq!(__irq_binding_for_tests(slot_word(0)).map(|b| (b.serial, b.place)), Some((second.serial, place)));
        raise(F_A);
        dispatch(LINE);
        assert!(pending(ra), "the new binding is served");
    }

    /// A slot that changed hands between the delivery and its queueing gives the new owner nothing of the old event.
    ///
    /// Mutation: find the binding by slot, not by place (`intx-serve-by-function-canary`): the new owner's port holds an event.
    #[test]
    fn new_owner_spared_old_event() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        let place_a = __irq_binding_for_tests(slot_word(0)).unwrap().place;
        raise(F_A);
        let delivery = {
            let mut s = STATE.lock_irqsave();
            s.med.deliver(LINE, &Via(access()))
        };
        assert_eq!(delivery.functions.iter().flatten().next(), Some(&(F_A, place_a)));
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        bind(0, B, rb).unwrap();
        serve(F_A, place_a, &Via(access()));
        assert!(!pending(rb), "the old event went to the new owner");
        assert!(!silent(F_A), "the new owner's function is not closed by the old delivery");
        assert!(STATE.lock_irqsave().med.holds(F_A, __irq_binding_for_tests(slot_word(0)).unwrap().place));
    }

    /// A line is routed for a sharer that still holds its place, and for none else: no record, no open line.
    ///
    /// Mutation: route without looking for the binding and its place: the second assert fails.
    #[test]
    fn route_needs_a_live_place() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        let gone = bind(0, A, ra).unwrap();
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        let _ = fake::take_log();
        assert_eq!(route(&CHIP, slot_word(0), gone.serial, 0), None, "the binding is gone");
        let lost = bind(1, B, rb).unwrap();
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(1), B), Ack::NotBound, "a false claim loses the place");
        assert_eq!(route(&CHIP, slot_word(1), lost.serial, 0), None, "the place is gone");
        assert_eq!(shared::cpu_of(LINE), None);
        assert!(!fake::take_log().iter().any(|op| matches!(op, Op::Route(..))));
    }

    /// Two owners that each answered without a delivery on one slot before a tick both lose their bindings.
    ///
    /// Mutation: keep one mark for the slot: A keeps a dead binding.
    #[test]
    fn two_claims_one_slot_gone() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        bind(0, A, ra).unwrap();
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), A), Ack::NotBound);
        bind(0, B, rb).unwrap();
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(0), B), Ack::NotBound);
        assert_eq!(irq_bindings_of(slot_word(0)), 2);
        tick(|| 1_000_000);
        assert_eq!(irq_bindings_of(slot_word(0)), 0);
    }

    /// A bind that fails after its join gives back only a place nobody else holds: a second bind of the task that stored its binding on
    /// the same place keeps it, and a place nobody holds goes.
    ///
    /// Mutation: always give the place back (`intx-failed-bind-frees-place-canary`): the other binding is left without its place.
    #[test]
    fn failed_bind_keeps_other_place() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        let (_, place, made) = join(slot_word(0), A).unwrap();
        assert!(made);
        bind(0, A, ra).unwrap();
        settle(&CHIP, slot_word(0), place, false);
        assert!(STATE.lock_irqsave().med.holds(F_A, place), "the stored binding lost its place");
        assert!(mediated(LINE));
        assert!(irq_unbind(&CHIP, slot_word(0), A));
        let (_, other, _) = join(slot_word(0), A).unwrap();
        settle(&CHIP, slot_word(0), other, false);
        assert!(!mediated(LINE), "a place nobody holds goes with its failed bind");
    }

    use crate::cap::{targets::Irq, Cap, CapPerms};
    use crate::cap_store;

    /// `tid` holds the capability of slot `k`, as its row would.
    fn seed(k: usize, tid: u32) -> Cap<Irq> {
        cap_store::reset(tid);
        cap_store::grant::<Irq>(tid, CapPerms::READ.union(CapPerms::TRANSFER), slot_word(k)).expect("a slot's capability")
    }

    fn holds(tid: u32, cap: Cap<Irq>) -> bool {
        cap_store::get(tid, cap, CapPerms::READ).is_ok()
    }

    /// A device is unplugged while its line is shared: the driver that had it is told there is nothing to come back to, and loses the
    /// slot; the one beside it is told nothing and goes on. The last to go gives the line back.
    ///
    /// Mutation: end no binding (`intx-gone-untold-canary`): the driver waits for ever.
    #[test]
    fn gone_device_tells_its_sharer() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (ra, rb) = (port::port_create_ref(A as usize).unwrap(), port::port_create_ref(B as usize).unwrap());
        let (sa, sb) = (seed(0, A), seed(1, B));
        routed(0, A, ra, 0);
        routed(1, B, rb, 0);
        raise(F_B);
        dispatch(LINE);
        function_gone(&CHIP, 0x20);
        assert_eq!(irq_bindings_of(slot_word(1)), 1, "another function left");
        function_gone(&CHIP, F_B);
        assert!(__irq_binding_for_tests(slot_word(1)).is_none());
        let told = |r| port::port_poll_ref(r).map(|e| (e.source_type, e.key, e.code));
        let mut last = told(rb);
        if last.is_ok_and(|e| e.0 == azos_abi::syscall_nr::PORT_EVENT_IRQ) {
            last = told(rb);
        }
        assert_eq!(last, Ok((azos_abi::syscall_nr::PORT_EVENT_SOURCE_GONE, 0x71, Status::NoDevice as u16)));
        assert_eq!((holds(B, sb), holds(A, sa)), (false, true));
        assert_eq!(bind(1, B, rb), Err(BindError::NoMsi), "it cannot take the slot again");
        assert_eq!(crate::irq_bind::irq_ack_msi(slot_word(1), B), Ack::NotBound, "an answer on its way");
        assert!(!pending(ra) && mediated(LINE));
        raise(F_A);
        dispatch(LINE);
        assert!(pending(ra), "the other driver keeps its interrupts");
        function_gone(&CHIP, F_A);
        assert!(!mediated(LINE));
        assert_eq!(shared::cpu_of(LINE), None);
    }

    /// The device goes while a bind of its slot is on its way: before the join it is refused, between the join and the store the slot
    /// waits for it and is no other function's, after the store the line is not opened for it.
    ///
    /// Mutation: let a closed slot be joined (`intx-gone-slot-joins-canary`), or give it to another function at once
    /// (`intx-gone-slot-early-canary`).
    #[test]
    fn bind_meets_a_leaving_device() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        let s = seed(0, A);
        let stored = bind(0, A, ra).unwrap();
        assert_eq!(close(&CHIP, F_A), Some(slot_word(0)), "the first step of the end");
        assert_eq!(bind(0, A, ra), Err(BindError::NoMsi));
        assert!(!open(&CHIP, slot_word(0), A, s.raw(), stored.serial, 0));
        assert_eq!((irq_bindings_of(slot_word(0)), shared::cpu_of(LINE)), (0, None));

        drop(_g);
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let (_, place, _) = join(slot_word(0), A).unwrap();
        function_gone(&CHIP, F_A);
        assert!(!mediated(LINE), "its place went");
        assert_ne!(slot_for(LINE, F_C), Some(slot_word(0)), "a bind of the old function is still on its way");
        settle(&CHIP, slot_word(0), place, true);
        assert!(!STATE.lock_irqsave().slots.iter().flatten().any(|s| s.function == F_A), "freed by the last one");
        assert_eq!(slot_for(LINE + 1, F_A), Some(slot_word(0)), "the device in its place, on its own line");
        assert_eq!(line_of(slot_word(0)), Some(LINE + 1));
    }

    /// The capability was checked, the device left, and another function took the slot, all before the join: the binding does not stay.
    ///
    /// Mutation: do not look at the capability again (`intx-open-without-seed-canary`): the first driver has the other's interrupts;
    /// route before the look (`intx-route-before-seed-canary`): the line opens for it until the undo.
    #[test]
    fn open_needs_the_seed() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        let s = seed(0, A);
        let bound = bind(0, A, ra).unwrap();
        assert!(open(&CHIP, slot_word(0), A, s.raw(), bound.serial, 0));
        assert_eq!(irq_bindings_of(slot_word(0)), 1);
        function_gone(&CHIP, F_A);
        assert_eq!(slot_for(LINE, F_B + 8), Some(slot_word(0)));
        bus(|b| b.insert(F_B + 8, Func { sticks: true, ..Func::default() }));
        let bound = bind(0, A, ra).unwrap();
        fake::take_log();
        assert!(!open(&CHIP, slot_word(0), A, s.raw(), bound.serial, 0));
        assert!(!fake::take_log().iter().any(|op| matches!(op, Op::Route(LINE, _) | Op::Unmask(LINE))), "the line was opened for the old driver");
        assert_eq!(irq_bindings_of(slot_word(0)), 0);
        assert!(!mediated(LINE));
    }

    /// The walk that takes a slot back finds its capabilities and no other slot's, and none slips past it to a table it has seen.
    ///
    /// **Mutants** `cap-slot-no-line` and `cap-slot-moves-in-walk`.
    #[test]
    fn slot_capability_goes_with_its_walk() {
        let _g = crate::harness::serial();
        let (a, b) = (seed(0, A), seed(1, B));
        let walks = crate::cap::objref::range_walks(ty::IRQ).unwrap();
        walks.fetch_add(1, Ordering::Relaxed);
        assert!(cap_store::move_cap(A, B, a.raw(), None).is_err(), "into a table the walk may have left");
        walks.fetch_sub(1, Ordering::Relaxed);
        let a = Cap::<Irq>::from_raw(cap_store::move_cap(A, B, a.raw(), None).expect("no walk, no refusal"));
        assert_eq!(cap_store::revoke_line(slot_word(0)), 1);
        assert_eq!((holds(B, a), holds(B, b)), (false, true));
    }

    /// A line the kernel masked as unclaimed moves with its CPU but stays masked until the next window.
    ///
    /// Mutation: leave the line open after the move (drop the re-mask in `move_lines`): the first assert fails.
    #[test]
    fn moved_masked_line_stays_masked() {
        host_needs!(ENABLED, "CONFIG_IRQ_INTX_SHARE=y");
        let _g = setup();
        let ra = port::port_create_ref(A as usize).unwrap();
        routed(0, A, ra, 0);
        for _ in 0..azos_irq::intx::UNCLAIMED_MAX {
            dispatch(LINE);
        }
        assert!(fake::is_masked(LINE));
        azos_irq::lines::irq_move_cpu(&CHIP, 0, 1, false);
        assert!(fake::is_masked(LINE), "the move opened a line the kernel had masked");
        assert_eq!(shared::cpu_of(LINE), Some(1));
        tick(|| 1_000_000);
        assert!(!fake::is_masked(LINE));
    }
}
