// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Drivers own idle timing, wakelocks, and the record ring. After a restart the service writes the preset timeout back.
//! A driver's records are consumed once per writer instance.

use azos_devif::power::runtime::{badge_key, device_key, Event, Record, CLASS_READ, RECORDS};
use azos_devif::power::{PM_STAT_RECORDED, PM_STAT_RECORD_BASE};

use crate::policy::Preset;

pub const MAX_DEVICES: usize = 4;

/// What the device is for. That picks how long it may sit idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Request-only controller. Autosuspend will not leave a safety input stale.
    Io,
    /// Failsafe monitor. Only a preset that trades freshness for endurance may autosuspend it.
    /// The first read after resume has to be a new measurement.
    Monitor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    /// Name in [`DEVICES`]. Builds `endpoint.pm-<name>`, and the grant carries the device key.
    pub name: &'static str,
    pub class: Class,
}

/// Each driver serves `DevicePower` on a task-hosted endpoint. There is no kernel host key.
/// A granted endpoint capability is what authorizes the call.
pub const DEVICES: [Spec; 2] = [
    Spec { name: "gpio", class: Class::Io },
    Spec { name: "ina", class: Class::Monitor },
];

/// First pool slot whose device key matches and whose badge carries the read class.
/// Handles follow [`DEVICES`] order. `None` where no grant matched.
pub fn resolve<F: FnMut(u32) -> Option<(usize, u32)>>(mut held: F) -> [Option<usize>; MAX_DEVICES] {
    let mut out = [None; MAX_DEVICES];
    for i in 0..azos_limits::IPC_ENDPOINTS as u32 {
        let Some((handle, badge)) = held(i) else { continue };
        if badge as u8 & CLASS_READ == 0 || badge_key(badge) == 0 {
            continue;
        }
        for (slot, spec) in out.iter_mut().zip(DEVICES.iter()) {
            if slot.is_none() && device_key(spec.name) == Some(badge_key(badge)) {
                *slot = Some(handle);
            }
        }
    }
    out
}

/// Idle timeout, milliseconds. 0 means the device never autosuspends.
pub const fn idle_ms(p: Preset, c: Class) -> u32 {
    match (p, c) {
        (Preset::Performance, _) => 0,
        (Preset::Balanced, Class::Io) => 5_000,
        (Preset::Balanced, Class::Monitor) => 0,
        (Preset::Endurance, Class::Io) => 1_000,
        (Preset::Endurance, Class::Monitor) => 15_000,
    }
}

/// While degraded, request-only devices idle sooner as charge falls.
/// The battery monitor stays awake. A stale sample would freeze the level.
pub const fn idle_ms_at(p: Preset, c: Class, level: u8) -> u32 {
    let base = idle_ms(p, c);
    match (c, level) {
        (_, 0) => base,
        (Class::Monitor, _) => if cfg!(feature = "pw-monitor-canary") { base } else { 0 },
        (Class::Io, 1) => cap_ms(base, 2_000),
        (Class::Io, 2) => cap_ms(base, 1_000),
        (Class::Io, _) => cap_ms(base, 250),
    }
}

/// `base` capped at `max`. A 0, which means never, is replaced by `max`.
const fn cap_ms(base: u32, max: u32) -> u32 {
    if base == 0 || base > max { max } else { base }
}

/// Calls the service makes on one device.
pub trait DeviceLink {
    /// `DevicePower::stats(sel)`. `None` if the device gave no answer.
    fn stats(&self, sel: u32) -> Option<u64>;
    /// `DevicePower::set_idle_timeout(ms)`. `true` when the device applied it.
    fn set_idle_timeout(&mut self, ms: u32) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// The device gave no answer. Reported once, until it does.
    Unreachable,
    /// Counters went backwards: the driver restarted and forgot its timeout.
    Restarted,
    Applied(u32),
    /// One stored record: wrapping time in ms, the event, and its argument.
    Record { t_ms: u32, event: Event, arg: u32 },
    /// Records the ring overwrote before they were read.
    Lost(u32),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tracked {
    /// Records consumed so far. Last `PM_STAT_RECORDED` this tracker saw.
    seen: u32,
    /// Timeout the live driver accepted. Cleared when the link drops or the driver restarts.
    applied_ms: Option<u32>,
    unreachable: bool,
}

impl Tracked {
    pub const fn new() -> Self {
        Tracked { seen: 0, applied_ms: None, unreachable: false }
    }

    /// Write the wanted timeout, then emit records from oldest to newest.
    /// A record counter that went backwards belongs to a new driver, so the old timeout is dropped.
    pub fn poll<L: DeviceLink>(&mut self, link: &mut L, want_ms: u32, out: &mut dyn FnMut(Change)) {
        let Some(recorded) = link.stats(PM_STAT_RECORDED).map(|w| w as u32) else {
            if !self.unreachable {
                self.unreachable = true;
                out(Change::Unreachable);
            }
            self.applied_ms = None;
            return;
        };
        self.unreachable = false;
        if recorded < self.seen {
            // Record counters only grow. A drop means this driver just started.
            self.seen = 0;
            self.applied_ms = None;
            out(Change::Restarted);
        }
        let want = want_ms;
        if self.applied_ms != Some(want) && link.set_idle_timeout(want) {
            self.applied_ms = Some(want);
            out(Change::Applied(want));
        }
        let fresh = recorded.wrapping_sub(self.seen);
        let read = fresh.min(RECORDS as u32);
        if fresh > read {
            out(Change::Lost(fresh - read));
        }
        for k in (0..read).rev() {
            let Some(w) = link.stats(PM_STAT_RECORD_BASE + k) else { break };
            if let Some((t_ms, event, arg)) = Record::unpack(w) {
                out(Change::Record { t_ms, event, arg });
            }
        }
        self.seen = recorded;
    }
}

pub const fn event_name(e: Event) -> &'static str {
    match e {
        Event::Suspend => "suspend",
        Event::AutoSuspend => "autosuspend",
        Event::Resume => "resume",
        Event::ResumeOnUse => "resume-on-use",
        Event::Grant => "wakelock-granted",
        Event::Release => "wakelock-released",
        Event::Lapse => "wakelock-lapsed",
        Event::Refuse => "wakelock-refused",
        Event::CallbackFailed => "callback-failed",
        Event::SuspendHeld => "suspend-held",
    }
}
