// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Envelope rule for `mic` and `cam`. Default-deny: a class has the effect only when an `[envelope.NAME]` row names it at a level other than `contained`.

use azos_topology::{EffectKind, EnvelopeSpec, MaybeStr};
#[cfg(test)]
use core::sync::atomic::{AtomicU32, Ordering};

/// Whether `class` has effect `kind`: a row for both that does not contain it.
pub fn admitted(kind: EffectKind, envelopes: &[EnvelopeSpec<'_>], class: &MaybeStr<'_>) -> bool {
    #[cfg(feature = "effect-default-allow-canary")]
    return !envelopes
        .iter()
        .any(|e| e.kind == kind && e.class == *class && e.level == azos_topology::Envelope::Contained);
    #[cfg(not(feature = "effect-default-allow-canary"))]
    envelopes
        .iter()
        .any(|e| e.kind == kind && e.class == *class && e.level != azos_topology::Envelope::Contained)
}

/// Effects the host suites grant every task (a bit per kind). They install no topology, so there is no row to ask.
#[cfg(test)]
static GRANTED: AtomicU32 = AtomicU32::new(0);

#[cfg(test)]
pub fn grant_all(kind: EffectKind) {
    GRANTED.fetch_or(1 << kind as u32, Ordering::AcqRel);
}

/// Tasks a suite withholds an effect from even when it is granted to all (kind, tid). Tid 0 is a free slot.
#[cfg(test)]
static WITHHELD: [(AtomicU32, AtomicU32); 8] = [const { (AtomicU32::new(0), AtomicU32::new(0)) }; 8];

#[cfg(test)]
pub fn withhold(kind: EffectKind, tid: u32) {
    for (k, t) in &WITHHELD {
        if t.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            k.store(kind as u32, Ordering::Release);
            return;
        }
    }
}

azos_common::ro_hook! {
    /// Where an indicator line goes. Until a build registers one, no sensor opens.
    static INDICATOR: fn(core::fmt::Arguments<'_>);
}

/// Register the place indicator lines are shown. Once, before ring 3.
pub fn set_indicator(f: fn(core::fmt::Arguments<'_>)) {
    INDICATOR.set(f);
}

/// The kernel console, printed at every log level, so no build compiles it out.
pub fn console_indicator(args: core::fmt::Arguments<'_>) {
    azos_records::kconsoleln!("{}", args);
}

/// Host suites only: no indicator is registered.
#[cfg(test)]
pub fn withhold_indicator() {
    INDICATOR.clear_for_tests();
}

/// Host suites only: the console is registered, as the kernel does at boot.
#[cfg(test)]
pub fn install_test_indicator() {
    set_indicator(console_indicator);
}

/// Take back every grant and withholding (host suites only).
#[cfg(test)]
pub fn clear_withheld() {
    install_test_indicator();
    GRANTED.store(0, Ordering::Release);
    for (_, t) in &WITHHELD {
        t.store(0, Ordering::Release);
    }
}

/// One indicator line for a live sensor, to the registered place.
pub fn indicate(args: core::fmt::Arguments<'_>) {
    if cfg!(feature = "mic-indicator-unshown-canary") {
        return;
    }
    if let Some(f) = INDICATOR.get() {
        f(args);
    }
}

/// Whether [`indicate`] reaches the person: only when a place is registered. A sensor never opens when it does not.
pub fn indicator_available() -> bool {
    if cfg!(feature = "mic-indicator-unchecked-canary") {
        return true;
    }
    INDICATOR.is_set()
}

/// Whether effect `kind` is admitted for `tid`'s class. No topology, or no row, grants nothing.
pub fn task_has(kind: EffectKind, tid: u32) -> bool {
    #[cfg(test)]
    if WITHHELD.iter().any(|(k, t)| t.load(Ordering::Acquire) == tid && k.load(Ordering::Acquire) == kind as u32) {
        return false;
    }
    #[cfg(test)]
    if GRANTED.load(Ordering::Acquire) & (1 << kind as u32) != 0 {
        return true;
    }
    let Some(topo) = azos_topology::get() else { return false };
    let Some(task) = azos_sched::seed_row::row_of(tid).and_then(|row| topo.tasks().get(row)) else { return false };
    admitted(kind, topo.envelopes(), &task.class_name)
}
