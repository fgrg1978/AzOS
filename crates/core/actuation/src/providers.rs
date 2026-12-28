// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Providers the extensions install. The panic path and the timer interrupt walk this table, so the read side takes no lock.
//! An install after the boot seal (`azos_common::hook::seal`), or after the first boot phase, is refused.

use core::sync::atomic::{AtomicU8, Ordering};

use azos_common::hook::{Hook, SetError};
use azos_ext_api::{BootHook, EnableLine, Enforcer, Manifest, Provider, RecoveryCommand, SpawnLoop, API_LEVEL};

pub const MAX_PROVIDERS: usize = 4;
pub const MAX_MANIFESTS: usize = 4;

static PROVIDERS: [Hook<&'static Provider>; MAX_PROVIDERS] = [const { Hook::new("PROVIDERS") }; MAX_PROVIDERS];
static MANIFESTS: [Hook<&'static Manifest>; MAX_MANIFESTS] = [const { Hook::new("MANIFESTS") }; MAX_MANIFESTS];

/// Why [`install`] refused a manifest. Nothing of it is installed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Built against another contract level (the one it names).
    OtherLevel(u16),
    /// A hook for that phase, or the wiring its kinds need, would never run, so the kind would read as served with nothing behind it.
    PhasePassed,
    Full,
    Sealed,
}

/// Install `m`'s providers and hooks after those already in. The same manifest twice is a no-op.
/// Refused, with nothing installed, on a wrong level, once [`BootHook::Effects`] has run, when full, or after the seal.
pub fn install(m: &'static Manifest) -> Result<(), Refused> {
    if m.api_level != API_LEVEL {
        return Err(Refused::OtherLevel(m.api_level));
    }
    if PHASE.load(Ordering::Acquire) != INSTALLING {
        return Err(Refused::PhasePassed);
    }
    let known = MANIFESTS.iter().any(|s| s.get().is_some_and(|k| core::ptr::eq(k, m)));
    let new = m.providers.iter().filter(|&p| !PROVIDERS.iter().any(|s| s.get().is_some_and(|q| core::ptr::eq(q, p)))).count();
    let free = PROVIDERS.iter().filter(|s| !s.is_set()).count();
    if (!known && manifests() == MAX_MANIFESTS) || new > free {
        return Err(Refused::Full);
    }
    keep(m)?;
    for p in m.providers {
        register(p)?;
    }
    Ok(())
}

fn keep(m: &'static Manifest) -> Result<(), Refused> {
    for slot in &MANIFESTS {
        match slot.try_set(m) {
            Ok(()) => return Ok(()),
            Err(SetError::AlreadySet) => continue,
            Err(SetError::Sealed) => return Err(Refused::Sealed),
        }
    }
    Err(Refused::Full)
}

fn register(p: &'static Provider) -> Result<(), Refused> {
    for slot in &PROVIDERS {
        match slot.try_set(p) {
            Ok(()) => return Ok(()),
            Err(SetError::AlreadySet) => continue,
            Err(SetError::Sealed) => return Err(Refused::Sealed),
        }
    }
    Err(Refused::Full)
}

// Each phase runs once. A later one may follow an earlier one with the ones between skipped.
const INSTALLING: u8 = 0;
const EFFECTS: u8 = 1;
const CONFIG_LOADED: u8 = 2;
const DEVICES: u8 = 3;
const TASKS: u8 = 4;
static PHASE: AtomicU8 = AtomicU8::new(INSTALLING);

/// Panics when this phase, or a later one, has already run.
fn enter(phase: u8, name: &str) {
    if PHASE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < phase).then_some(phase)).is_err() {
        panic!("boot phase `{}` of the extension contract ran twice or out of order", name);
    }
}

fn each(mut f: impl FnMut(&'static Provider)) {
    for slot in &PROVIDERS {
        let Some(p) = slot.get() else { return };
        f(p);
    }
}

pub fn count() -> usize {
    PROVIDERS.iter().filter(|s| s.is_set()).count()
}

pub fn manifests() -> usize {
    MANIFESTS.iter().filter(|s| s.is_set()).count()
}

pub fn serves(kind: u8) -> bool {
    let mut served = false;
    each(|p| served |= p.kinds.contains(&kind));
    served
}

fn each_hook(mut f: impl FnMut(&BootHook)) {
    for slot in &MANIFESTS {
        let Some(m) = slot.get() else { return };
        m.hooks.iter().for_each(&mut f);
    }
}

pub fn config_loaded() {
    enter(CONFIG_LOADED, "config loaded");
    each_hook(|h| {
        if let BootHook::ConfigLoaded(f) = h {
            f();
        }
    });
}

/// [`BootHook::Effects`]. No manifest installs after this.
pub(crate) fn effects() {
    enter(EFFECTS, "effects");
    each_hook(|h| {
        if let BootHook::Effects(f) = h {
            f();
        }
    });
}

pub fn devices() {
    if !cfg!(feature = "devices-phase-canary") {
        enter(DEVICES, "devices");
    }
    each_hook(|h| {
        if let BootHook::Devices(f) = h {
            f();
        }
    });
}

/// [`BootHook::Tasks`], then each [`BootHook::EffectLoop`] via `spawn`.
pub fn start_tasks(enable_line: EnableLine, spawn: SpawnLoop) {
    enter(TASKS, "tasks");
    each_hook(|h| match h {
        BootHook::Tasks(f) => f(enable_line),
        BootHook::EffectLoop(l) => spawn(l),
        _ => {}
    });
}

pub fn each_enforcer(mut f: impl FnMut(&'static Enforcer)) {
    each_hook(|h| {
        if let BootHook::Enforcer(e) = h {
            f(e);
        }
    });
}

pub fn config_changed() {
    each_hook(|h| {
        if let BootHook::ConfigChanged(f) = h {
            if !cfg!(feature = "ext-console-hooks-canary") {
                f();
            }
        }
    });
}

pub fn security_report() {
    each_hook(|h| {
        if let BootHook::SecurityReport(f) = h {
            if !cfg!(feature = "ext-console-hooks-canary") {
                f();
            }
        }
    });
}

/// First installed component holding boot confirmation, with its current reason.
pub fn unhealthy() -> Option<(&'static str, &'static str)> {
    MANIFESTS.iter().map_while(|slot| slot.get()).find_map(|m| {
        m.hooks.iter().find_map(|hook| match hook {
            BootHook::Unhealthy(ask) => ask().map(|why| (m.name, why)),
            _ => None,
        })
    })
}

pub fn recovery_command(name: &[u8]) -> Option<&'static RecoveryCommand> {
    let mut found = None;
    each_hook(|h| {
        if let BootHook::RecoveryCommand(c) = h {
            if found.is_none() && c.name.as_bytes() == name && !cfg!(feature = "ext-console-hooks-canary") {
                found = Some(*c);
            }
        }
    });
    found
}

pub(crate) fn stop_all() {
    each(|p| (p.stop)());
}

#[inline]
pub(crate) fn panic_stop_all() {
    each(|p| (p.panic_stop)());
}

/// Panicked flag first, then every lock-free stop, on this hart rather than the next tick.
pub(crate) fn fatal_stop_all() {
    #[cfg(not(feature = "fatal-stop-order-canary"))]
    {
        azos_common::set_panicked();
        panic_stop_all();
    }
    #[cfg(feature = "fatal-stop-order-canary")]
    {
        panic_stop_all();
        azos_common::set_panicked();
    }
}

pub(crate) fn on_latch_all() {
    each(|p| {
        if let Some(f) = p.on_latch {
            f();
        }
    });
}

pub(crate) fn all_ready() -> bool {
    let mut ready = true;
    each(|p| ready &= p.ready.is_none_or(|r| r()));
    ready
}

/// Host tests: the tables are process-wide.
#[cfg(not(target_os = "none"))]
pub fn clear_for_tests() {
    for slot in &PROVIDERS {
        slot.clear_for_tests();
    }
    for slot in &MANIFESTS {
        slot.clear_for_tests();
    }
    PHASE.store(INSTALLING, Ordering::Release);
}
