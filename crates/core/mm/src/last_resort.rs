// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's last resort when the pressure service is late or dead: one fixed rule, no score.
//! Pressure is on while a live Domain of the service's list is at `Critical`. Once it has been on for the
//! deadline and the service has neither asked a Domain to shrink nor ended one for as long, the kernel ends
//! the listed Domain with the largest stalled share, the most expendable first on a tie, and then waits a
//! whole deadline again. A Domain off the list is never a candidate: the caller passes listed ones only.
//!
//! [`Ended`] is shared with the other rule, a program that finds no frame (`shortage.rs`), and with the service.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_sync::SpinLock;

/// One live Domain of the list, in the list's order (most expendable first).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Victim {
    /// Its level is `Critical`.
    pub critical: bool,
    /// The stalled share of its last window, per mille.
    pub stall: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// No listed Domain is pressed.
    Quiet,
    /// Pressed, and the service still has time.
    Wait,
    /// End the victim at this index of the slice.
    End(usize),
}

/// Ticks of the clock the caller uses; 0 is "never".
static SERVICE_ACT: AtomicU64 = AtomicU64::new(0);

/// The pressure service asked a Domain to shrink or ended one at `now`.
pub fn note_service_act(now: u64) {
    SERVICE_ACT.fetch_max(now, Ordering::AcqRel);
}

pub fn last_service_act() -> u64 {
    SERVICE_ACT.load(Ordering::Acquire)
}

/// The deadline in ms: the configured one, never shorter than the service's own wait plus one look of the
/// kernel, since a live service is silent for `trim_wait_ms` between asking and ending.
#[must_use]
pub fn deadline_ms(configured: u32, trim_wait_ms: u32, poll_ms: u32) -> u64 {
    u64::from(configured).max(u64::from(trim_wait_ms) + u64::from(poll_ms))
}

/// The state between looks.
#[derive(Debug, Default)]
pub struct Watch {
    pressed_since: Option<u64>,
    ended_at: u64,
    last_look: u64,
}

impl Watch {
    pub const fn new() -> Self {
        Self { pressed_since: None, ended_at: 0, last_look: 0 }
    }

    /// The service cannot answer now (the machine is frozen for a suspend): the silence so far does not count, and the deadline starts over at the next look that finds pressure.
    pub fn hold(&mut self) {
        if !cfg!(feature = "last-resort-hold-noop-canary") {
            self.pressed_since = None;
        }
    }

    /// One look at `now`. `service_act` is [`last_service_act`]; `deadline` is in the same ticks. A gap between looks of more than two deadlines (the machine slept, or this task was not run) restarts the deadline: the kernel cannot tell the service's silence from its own.
    pub fn look(&mut self, now: u64, deadline: u64, service_act: u64, victims: &[Victim]) -> Step {
        let gap = now.saturating_sub(core::mem::replace(&mut self.last_look, now));
        if gap > deadline.saturating_mul(2) && !cfg!(feature = "last-resort-gap-ignored-canary") {
            self.pressed_since = None;
        }
        if !victims.iter().any(|v| v.critical) {
            self.pressed_since = None;
            return Step::Quiet;
        }
        let since = *self.pressed_since.get_or_insert(now);
        let quiet_from = if cfg!(feature = "kernel-kills-while-service-alive-canary") { since } else { since.max(service_act) };
        if now.saturating_sub(quiet_from.max(self.ended_at)) < deadline {
            return Step::Wait;
        }
        let mut pick = 0;
        for (i, v) in victims.iter().enumerate() {
            if v.stall > victims[pick].stall {
                pick = i;
            }
        }
        self.ended_at = now;
        Step::End(pick)
    }
}

/// How many Domains told to end are remembered.
const ENDED_MAX: usize = 8;

/// Key 0: a free place.
#[derive(Clone, Copy, Debug, Default)]
struct Told {
    key: u32,
    at: u64,
    whole: bool,
}

/// The Domains told to end for memory, by either rule of the kernel or by the pressure service. One holds its memory until its
/// tasks are gone: nobody else is ended meanwhile, for a grace at most.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ended {
    who: [Told; ENDED_MAX],
}

impl Ended {
    pub const fn new() -> Self {
        Self { who: [Told { key: 0, at: 0, whole: false }; ENDED_MAX] }
    }

    /// `key` was told to end at `now`. Told again, it keeps its first time, unless it is by force for the first time now. `whole`: every task of it, with no say in it. Such a
    /// one is not chosen again however long it takes. One that was asked, or that loses one program, may be after the grace.
    pub fn note(&mut self, key: u32, now: u64, whole: bool) {
        if key == 0 {
            return;
        }
        if let Some(i) = self.who.iter().position(|e| e.key == key) {
            if whole && !self.who[i].whole {
                self.who[i] = Told { key, at: now, whole };
            }
            return;
        }
        if let Some(e) = self.who.iter_mut().min_by_key(|e| (e.key != 0, e.at)) {
            *e = Told { key, at: now, whole };
        }
    }

    pub fn has(&self, key: u32) -> bool {
        self.who.iter().any(|e| e.whole && e.key == key)
    }

    pub fn forget(&mut self, key: u32) {
        for e in self.who.iter_mut().filter(|e| e.key == key) {
            *e = Told::default();
        }
    }

    /// Is one of them still there, told less than `grace` ago? Those `gone` are forgotten. So is one that was only asked, a grace
    /// after its own is over: asked again and again, it does not hold the kernel back for ever.
    pub fn busy(&mut self, now: u64, grace: u64, gone: &[u32]) -> bool {
        let mut busy = false;
        for e in self.who.iter_mut().filter(|e| e.key != 0) {
            let age = now.saturating_sub(e.at);
            let fresh = age < grace;
            if gone.contains(&e.key) || !(e.whole || age < grace.saturating_mul(2)) {
                *e = Told::default();
            } else {
                busy |= fresh;
            }
        }
        busy
    }

    fn keys(&self) -> [u32; ENDED_MAX] {
        self.who.map(|e| e.key)
    }
}

static ENDED: SpinLock<Ended> = SpinLock::new(Ended::new());

/// [`Ended::note`] of the kernel's one list.
pub fn note_ended(key: u32, now: u64, whole: bool) {
    ENDED.lock().note(key, now, whole);
}

/// The program of `key` told to end found its page first.
pub fn forget_ended(key: u32) {
    ENDED.lock().forget(key);
}

/// Was all of `key` told to end, and it still lives?
pub fn was_ended(key: u32) -> bool {
    ENDED.lock().has(key)
}

/// Does the kernel wait for a Domain told to end ([`Ended::busy`])? `live` runs with no lock held.
pub fn ended_busy(now: u64, grace: u64, live: impl Fn(u32) -> bool) -> bool {
    let told = ENDED.lock().keys();
    let gone = told.map(|key| if key == 0 || live(key) { 0 } else { key });
    ENDED.lock().busy(now, grace, &gone)
}
