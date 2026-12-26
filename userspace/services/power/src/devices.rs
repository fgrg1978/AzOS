// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Drivers own idle timing, wakelocks, and the record ring. After a restart the service writes the preset timeout back.
//! A driver's records are consumed once per writer instance.

use azos_devif::power::runtime::{badge_class, Event, Record, CLASS_READ, RECORDS};
use azos_devif::power::{PM_STAT_RECORDED, PM_STAT_RECORD_BASE};

pub use azos_devif::power::runtime::DeviceClass as Class;

use crate::policy::Preset;

pub const MAX_DEVICES: usize = azos_limits::POWER_DEVICES;

/// A device this service manages: the endpoint its driver serves `DevicePower` on, and what its signed row says it is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant<H> {
    pub handle: H,
    pub class: Class,
}

/// Every device the topology granted, in pool order, and how many more there are than [`MAX_DEVICES`].
/// The badge says which grants are devices, so no device is named here.
pub fn resolve<H: Copy>(mut held: impl FnMut(u32) -> Option<(H, u32)>) -> ([Option<Grant<H>>; MAX_DEVICES], usize) {
    let mut out = [None; MAX_DEVICES];
    let mut found = 0;
    for i in 0..azos_limits::IPC_ENDPOINTS as u32 {
        let Some((handle, badge)) = held(i) else { continue };
        let Some(class) = badge_class(badge).filter(|_| badge as u8 & CLASS_READ != 0) else { continue };
        if cfg!(feature = "pw-devices-canary") && out.iter().flatten().any(|g: &Grant<H>| g.class == class) {
            continue;
        }
        if let Some(slot) = out.get_mut(found) {
            *slot = Some(Grant { handle, class });
        }
        found += 1;
    }
    (out, found.saturating_sub(MAX_DEVICES))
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

/// Longest wait for one driver, ms: a hung one holds the service, and the power key, no longer. As long as a system suspend
/// waits for it, and well inside the time a press is good for.
pub const ANSWER_MS: u64 = {
    let ms = azos_limits::POWER_DEVICE_ANSWER_MS as u64;
    if ms < 10_000 { ms } else { 10_000 }
};

/// The monotonic time, ns: `page_ns`, or `call`'s on a machine whose shared page gives no clock (0).
pub fn now_ns(page_ns: u64, call: impl FnOnce() -> u64) -> u64 {
    if page_ns != 0 { page_ns } else { call() }
}

/// When a driver asked at `now_ns` must have answered. Never 0, which is no end.
pub fn answer_by(now_ns: u64) -> u64 {
    now_ns.saturating_add(ANSWER_MS * 1_000_000)
}

/// One pass over the devices. `before` runs before each is asked: whatever cannot wait for all of them goes there.
pub fn poll_all<L: DeviceLink>(
    devs: &mut [Option<L>],
    tracked: &mut [Tracked],
    before: &mut dyn FnMut(&mut L),
    mut each: impl FnMut(usize, &mut L, &mut Tracked),
) {
    for (i, (dev, t)) in devs.iter_mut().zip(tracked).enumerate() {
        let Some(dev) = dev else { continue };
        before(dev);
        each(i, dev, t);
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
