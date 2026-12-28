// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Install each extension once at boot, requiring its manifest's API level to match.
//! The extension owns its devices, tasks and commands and runs its hooks at declared phases or events.

/// [`Provider`] and [`Manifest`] only grow by addition, each raising [`API_MINOR`].
pub const API_LEVEL: u16 = 1;
/// The contract's minor: the additions since its major.
pub const API_MINOR: u16 = 1;

pub struct Provider {
    /// Named in the boot banner and in a refused install.
    pub name: &'static str,
    /// Unowned effect kinds (`azos_actuation::kind`) are refused with a receipt.
    pub kinds: &'static [u8],
    /// Runs after the latch clamps writes; may take locks.
    pub stop: fn(),
    /// Lock-free stop for the panic handler and timer interrupt of a hart that saw another panic.
    pub panic_stop: fn(),
    /// Runs after the latch store and before the stop.
    pub on_latch: Option<fn()>,
    /// Ring-3 images start only when every provider's gate is ready.
    pub ready: Option<fn() -> bool>,
}

/// The kernel's enable of an interrupt line on the calling CPU; `true` when
/// the line is routed there.
pub type EnableLine = fn(line: u32) -> bool;

/// A hard-deadline effect loop registered as a safety task; its faults are never contained.
/// Created at the task phase on `TASK_CONTROL_PLACE`, outside the real-time band's budget.
pub struct EffectLoop {
    pub name: &'static str,
    /// The loop; it never returns.
    pub body: fn(usize),
    /// Its scheduler priority, inside the real-time band.
    pub priority: u32,
}

/// The kernel's creation of one [`EffectLoop`].
pub type SpawnLoop = fn(&'static EffectLoop);

/// All registered checks share one kernel enforcement task, each running at its declared period.
/// A check may latch the e-stop and record the reason without deciding motion.
pub struct Enforcer {
    pub name: &'static str,
    /// How often it runs, in milliseconds.
    pub period_ms: u32,
    /// One check, at timebase tick `now`.
    pub tick: fn(now: u64),
}

/// A command an extension adds to the recovery console.
pub struct RecoveryCommand {
    pub name: &'static str,
    /// Runs it; `args[0]` is the name.
    pub run: fn(args: &[&[u8]]),
}

/// Boot hooks run once per phase in install order; console hooks run on each event in install order.
#[derive(Clone, Copy)]
pub enum BootHook {
    /// After CONFIG.INI is loaded under its signed authority and applied.
    ConfigLoaded(fn()),
    /// Wire the write-ahead gate and safe-state drivers after the actuation core's own seams and before it reports installed.
    Effects(fn()),
    /// Run after the bus, entropy, PCI, storage, mounts, and signed config are ready, before the scheduler and controller binds.
    /// Attach static descriptors at reserved instance numbers without probing.
    Devices(fn()),
    /// Create kernel tasks with the system watchdog, before the scheduler starts.
    Tasks(fn(EnableLine)),
    /// At the same phase, in the same order: an effect loop the base creates.
    EffectLoop(&'static EffectLoop),
    /// A check the base's enforcement task runs.
    Enforcer(&'static Enforcer),
    /// Reload extension keys after a runtime configuration change is applied.
    ConfigChanged(fn()),
    /// The extension's lines in the recovery console's `security` overview.
    SecurityReport(fn()),
    /// A command of the recovery console.
    RecoveryCommand(&'static RecoveryCommand),
    /// Polled before boot confirmation. Return a reason while a required service is unhealthy.
    /// Runs in task context and must not wait.
    Unhealthy(fn() -> Option<&'static str>),
}

/// A manifest uses this count to assert that the enforcement task has room.
pub const fn enforcers_in(hooks: &[BootHook]) -> usize {
    let (mut i, mut n) = (0, 0);
    while i < hooks.len() {
        if let BootHook::Enforcer(_) = hooks[i] {
            n += 1;
        }
        i += 1;
    }
    n
}

/// An extension, as the base sees it.
pub struct Manifest {
    pub name: &'static str,
    /// The [`API_LEVEL`] it was built against.
    pub api_level: u16,
    /// Run in this order by every stop.
    pub providers: &'static [Provider],
    pub hooks: &'static [BootHook],
}
