// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The first refusal ends the chain; a step that ran stays (not a transaction). A [`Class::Safe`] effect is never held.
//! `Rule::Speculative` numbers are `[phase, effect, detail]` with `effect` = `kind << 8 | class`. A gate refusal keeps the gate's own receipt.

use azos_decision::{Rule, Verdict};

use crate::effect_gate::{self, Class, Effect, Timing};

pub const HELD_MAX: usize = azos_limits::EFFECT_SPEC_HELD as usize;
pub const DOMAINS: usize = azos_limits::EFFECT_SPEC_DOMAINS as usize;
pub const WINDOW_MS: u64 = azos_limits::EFFECT_SPEC_WINDOW_MS as u64;

pub const PHASE_HOLD: u64 = 1;
pub const PHASE_COMMIT: u64 = 2;
pub const PHASE_ABORT: u64 = 3;
pub const PHASE_DEADLINE: u64 = 4;
pub const PHASE_LIMIT: u64 = 5;
pub const PHASE_HALTED: u64 = 6;
pub const PHASE_DENIED: u64 = 7;

#[derive(Clone, Copy)]
struct Held {
    e: Effect,
    t: Timing,
}

// All zero bytes, so the table is .bss: a slot is read only below its chain's length.
const EMPTY: Held = Held {
    e: Effect { kind: 0, class: Class::Safe, subject: 0, tid: 0, a0: 0, a1: 0 },
    t: Timing::NONE,
};

/// `domain` 0 is a free slot.
struct Chain {
    domain: u32,
    n: usize,
    /// When the first effect was held, timer ticks.
    since: u64,
    /// The e-stop arming number when the first effect was held. A stop since drops the chain: what it admitted was judged before the stop.
    arming: u64,
    items: [Held; HELD_MAX],
}

const FREE: Chain = Chain { domain: 0, n: 0, since: 0, arming: 0, items: [EMPTY; HELD_MAX] };

static CHAINS: azos_sync::SpinLock<[Chain; DOMAINS]> = azos_sync::SpinLock::new([FREE; DOMAINS]);

fn window_ticks() -> u64 {
    WINDOW_MS.saturating_mul(azos_time::TIMER_FREQ) / 1000
}

fn expired(c: &Chain, now: u64) -> bool {
    c.n != 0 && now.wrapping_sub(c.since) > window_ticks()
}

/// A stop landed since the chain's first hold, whether or not the latch is clear again. The stop path takes no lock of the chains: the chain finds out here.
fn stopped_since(c: &Chain) -> bool {
    #[cfg(not(feature = "spec-chain-survives-stop-canary"))]
    {
        c.n != 0 && c.arming != crate::estop::estop_arming()
    }
    #[cfg(feature = "spec-chain-survives-stop-canary")]
    {
        let _ = c;
        false
    }
}

fn effect_word(e: &Effect) -> u64 {
    (e.kind as u64) << 8 | e.class as u64
}

fn note(verdict: Verdict, tid: u32, phase: u64, effect: u64, detail: u64) -> u64 {
    azos_decision::record_receipt(Rule::Speculative, verdict, tid, [phase, effect, detail])
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HoldError {
    /// A stop: never held. The caller issues it through the gate now.
    Straight,
    /// The gate would refuse the effect now (the receipt is the dry run's, `id` the `Rule::Speculative` record that carries it).
    Refused { id: u64, dry: effect_gate::Receipt },
    /// The Domain's chain is at its limit, or no chain is free for it. `id` is the record.
    Full { id: u64 },
}

/// The gate's admission as it stands now, kept for [`commit`] when it would pass. Issues nothing and queues no effect record.
pub fn hold(domain: u32, e: &Effect, t: &Timing, now: u64) -> Result<usize, HoldError> {
    #[cfg(not(feature = "spec-hold-safe-canary"))]
    if e.class == Class::Safe {
        return Err(HoldError::Straight);
    }
    // Before the dry run: what it admits is judged at this number, and a stop and its signed release during the judging leave the chain at a number the stop has passed.
    let arming = crate::estop::estop_arming();
    let effect = effect_word(e);
    let dry = effect_gate::dry_run(e, t);
    if dry.verdict == Verdict::Refuse && e.class != Class::Safe {
        let detail = (dry.rule as u64) << 8 | dry.why.map_or(0, |w| w as u64);
        let id = note(Verdict::Refuse, e.tid, PHASE_HOLD, effect, detail);
        return Err(HoldError::Refused { id, dry });
    }
    let mut dropped = None;
    let outcome = {
        let mut chains = CHAINS.lock();
        let at = chains.iter().position(|c| c.domain == domain).or_else(|| chains.iter().position(|c| c.domain == 0));
        match at {
            None => Err(0),
            Some(i) => {
                let c = &mut chains[i];
                if expired(c, now) {
                    dropped = Some((c.items[0].e.tid, c.n, PHASE_DEADLINE));
                    c.n = 0;
                } else if stopped_since(c) {
                    dropped = Some((c.items[0].e.tid, c.n, PHASE_HALTED));
                    c.n = 0;
                }
                if c.n >= HELD_MAX && !cfg!(feature = "spec-limit-canary") {
                    Err(HELD_MAX as u64)
                } else {
                    c.domain = domain;
                    if c.n == 0 {
                        c.since = now;
                        c.arming = arming;
                    }
                    let slot = c.n.min(HELD_MAX - 1);
                    c.items[slot] = Held { e: *e, t: *t };
                    c.n = (c.n + 1).min(HELD_MAX);
                    Ok(c.n)
                }
            }
        }
    };
    if let Some((tid, n, phase)) = dropped {
        note(Verdict::Refuse, tid, phase, 0, n as u64);
    }
    match outcome {
        Ok(n) => {
            note(Verdict::Admit, e.tid, PHASE_HOLD, effect, n as u64 - 1);
            Ok(n)
        }
        Err(limit) => Err(HoldError::Full { id: note(Verdict::Refuse, e.tid, PHASE_LIMIT, effect, limit) }),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Replay {
    /// The gate admitted it and the device op ran.
    Issued,
    /// The machine is halted (a latched e-stop, containment): the device layer refuses motion on its own and writes no record.
    Halted,
    /// The gate refused it; the decision record id of its receipt.
    Refused(u64),
    /// The host does not let this step run for the committer: the capability for its device is not held now, its holder is gone or in another Domain, or no device serves it. Recorded here, so the step has a receipt.
    Denied,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub issued: u32,
    /// Steps dropped without being tried: after a refusal, or all of them for a chain whose deadline had passed.
    pub dropped: u32,
    /// The step the chain stopped at and its receipt (a decision record id).
    pub stopped: Option<(u32, u64)>,
    /// The chain's deadline had passed, or a stop landed since it was held: nothing was issued.
    pub expired: bool,
}

fn peek(domain: u32) -> Option<(u64, usize, u32, bool)> {
    let chains = CHAINS.lock();
    let c = chains.iter().find(|c| c.domain == domain && c.n != 0)?;
    Some((c.since, c.n, c.items[0].e.tid, stopped_since(c)))
}

/// One copy of one effect, so a long chain is never copied whole onto the caller's stack. With the chain's arming number and whether a stop has landed since it was taken.
fn item(domain: u32, i: usize) -> Option<(Held, usize, azos_common::order::Permit, bool)> {
    let chains = CHAINS.lock();
    let c = chains.iter().find(|c| c.domain == domain && c.n > i)?;
    Some((c.items[i], c.n, azos_common::order::Permit::at(c.arming), stopped_since(c)))
}

fn clear(domain: u32) -> usize {
    let mut chains = CHAINS.lock();
    chains.iter_mut().find(|c| c.domain == domain).map_or(0, |c| {
        let n = c.n;
        c.n = 0;
        c.domain = 0;
        n
    })
}

/// `false` if another hold arrived and the commit has more to do.
fn finish(domain: u32, step: usize) -> bool {
    let mut chains = CHAINS.lock();
    match chains.iter_mut().find(|c| c.domain == domain) {
        Some(c) if c.n > step && !cfg!(feature = "spec-commit-drops-late-canary") => false,
        Some(c) => {
            c.n = 0;
            c.domain = 0;
            true
        }
        None => true,
    }
}

/// Issue `domain`'s chain in order. A refusal or a halted machine ends the chain there, and so does a stop that lands between two steps. `replay` writes under the chain's arming number. Nothing held: an empty report.
/// An effect held by another task of the Domain while the commit runs is one more step (the chain is bounded by [`HELD_MAX`] either way).
pub fn commit(domain: u32, now: u64, mut replay: impl FnMut(&Effect, &Timing, azos_common::order::Permit) -> Replay) -> Report {
    let mut r = Report { issued: 0, dropped: 0, stopped: None, expired: false };
    let Some((since, n, tid, stopped)) = peek(domain) else { return r };
    if now.wrapping_sub(since) > window_ticks() || stopped {
        clear(domain);
        note(Verdict::Refuse, tid, if stopped { PHASE_HALTED } else { PHASE_DEADLINE }, 0, n as u64);
        r.dropped = n as u32;
        r.expired = true;
        return r;
    }
    let mut step = 0;
    while let Some((h, n, permit, stopped)) = item(domain, step) {
        let effect = effect_word(&h.e);
        let res = if stopped { Replay::Halted } else { replay(&h.e, &h.t, permit) };
        // Canary: the hold's admission is trusted, so a step the gate now refuses is counted as issued.
        #[cfg(feature = "spec-commit-trusts-hold-canary")]
        let res = Replay::Issued;
        match res {
            Replay::Issued => {
                r.issued += 1;
                note(Verdict::Admit, h.e.tid, PHASE_COMMIT, effect, step as u64);
            }
            Replay::Halted => {
                let id = note(Verdict::Refuse, h.e.tid, PHASE_HALTED, effect, step as u64);
                r.stopped = Some((step as u32, id));
            }
            Replay::Refused(receipt) => r.stopped = Some((step as u32, receipt)),
            Replay::Denied => {
                let id = note(Verdict::Refuse, h.e.tid, PHASE_DENIED, effect, step as u64);
                r.stopped = Some((step as u32, id));
            }
        }
        if r.stopped.is_some() {
            r.dropped = (n - step - 1) as u32;
            if r.dropped != 0 {
                note(Verdict::Refuse, h.e.tid, PHASE_ABORT, 0, r.dropped as u64);
            }
            break;
        }
        step += 1;
        // Ends in the lock that saw the chain empty, so a hold that lands now is a step.
        if finish(domain, step) {
            return r;
        }
    }
    clear(domain);
    r
}

pub fn abort(domain: u32) -> u32 {
    let Some((_, _, tid, _)) = peek(domain) else { return 0 };
    let n = clear(domain);
    note(Verdict::Admit, tid, PHASE_ABORT, 0, n as u64);
    n as u32
}

/// Drop every chain held past its deadline or across a stop, one record each.
pub fn sweep(now: u64) -> u32 {
    if cfg!(feature = "spec-no-abort-canary") {
        return 0;
    }
    let mut gone = [(0u32, 0usize, 0u64); DOMAINS];
    let mut k = 0;
    {
        let mut chains = CHAINS.lock();
        for c in chains.iter_mut().filter(|c| expired(c, now) || stopped_since(c)) {
            gone[k] = (c.items[0].e.tid, c.n, if expired(c, now) { PHASE_DEADLINE } else { PHASE_HALTED });
            k += 1;
            c.n = 0;
            c.domain = 0;
        }
    }
    for &(tid, n, phase) in &gone[..k] {
        note(Verdict::Refuse, tid, phase, 0, n as u64);
    }
    k as u32
}

pub fn held_count(domain: u32) -> usize {
    CHAINS.lock().iter().find(|c| c.domain == domain).map_or(0, |c| c.n)
}

#[cfg(not(target_os = "none"))]
pub fn clear_for_test() {
    for c in CHAINS.lock().iter_mut() {
        c.n = 0;
        c.domain = 0;
    }
}
