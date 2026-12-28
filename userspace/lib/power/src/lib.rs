// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Setters on the kernel `energypolicy` endpoint. 0 means applied, `1..POLICY_REFUSED_COUNT` means refused by a kernel limit and recorded (`POLICY_REFUSED_*` in `azos_abi::power`). Bit 31 set means the call failed and the low bits are the `azos_devif::outcome` (no right, malformed, no `energy` in the kernel).

#![no_std]
#![forbid(unsafe_code)]

pub use azos_abi::power::*;
pub use azos_devif::outcome;

pub trait PowerPolicy {
    /// Choose the governor: [`POLICY_GOV_FIXED`] or [`POLICY_GOV_DEADLINE_FLOOR`].
    fn set_governor(&mut self, gov: u32) -> u32;
    /// Restrict domain `domain` to OPP indices `min..=max` (slowest first).
    fn set_opp_range(&mut self, domain: u32, min: u32, max: u32) -> u32;
    fn set_headroom(&mut self, pct: u32) -> u32;
    /// Shortest interval between two governor evaluations, microseconds.
    fn set_rate_limit(&mut self, us: u32) -> u32;
    /// Deepest idle state the idle governor may pick. [`POLICY_IDLE_UNLIMITED`] lifts the limit.
    fn set_idle_depth(&mut self, depth: u32) -> u32;
    /// Cap domain `domain` at `mw` milliwatts. 0 lifts the cap.
    fn set_power_cap(&mut self, domain: u32, mw: u32) -> u32;
    /// Park the CPUs of `bits` in word `word` (bit n = CPU `64 * word + n`) and unpark the others of that word.
    fn set_parked(&mut self, word: u32, bits: u64) -> u32;
    /// Among the domains of word `word`, place QoS class `class` on those of `bits`.
    fn set_qos_domains(&mut self, class: u32, word: u32, bits: u64) -> u32;
    /// Report the charge (percent) and the degrade level held.
    fn report_battery(&mut self, soc_pct: u32, level: u32) -> u32;
    /// A state word (`POLICY_STATE_*`, or a [`policy_sel`]). [`WORD_ERR`] if the call failed.
    fn state(&self, sel: u32) -> u64;
    /// A statistics word (`POLICY_STATS_*`). [`WORD_ERR`] if the call failed.
    fn stats(&self, sel: u32) -> u64;
}

pub const VERDICT_FAILED: u32 = 1 << 31;
pub const WORD_ERR: u64 = u64::MAX;

pub const fn verdict_of(code: u32, value: u32) -> u32 {
    match code {
        outcome::OK => 0,
        outcome::REFUSED => value,
        c => VERDICT_FAILED | c,
    }
}

pub const fn word_of(code: u32, value: u64) -> u64 {
    if code == outcome::OK {
        value
    } else {
        WORD_ERR
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Applied,
    Refused(u32),
    Failed(u32),
}

impl Verdict {
    pub const fn of(v: u32) -> Verdict {
        if v == 0 {
            Verdict::Applied
        } else if v & VERDICT_FAILED != 0 {
            Verdict::Failed(v & !VERDICT_FAILED)
        } else {
            Verdict::Refused(v)
        }
    }
}

pub const fn refusal_name(code: u32) -> &'static str {
    match code {
        POLICY_REFUSED_NO_MODEL => "no-model",
        POLICY_REFUSED_GOVERNOR => "governor",
        POLICY_REFUSED_DOMAIN => "domain",
        POLICY_REFUSED_RANGE => "range",
        POLICY_REFUSED_SAFETY_FLOOR => "safety-floor",
        POLICY_REFUSED_DEADLINE_FLOOR => "deadline-floor",
        POLICY_REFUSED_HEADROOM => "headroom",
        POLICY_REFUSED_RATE_LIMIT => "rate-limit",
        POLICY_REFUSED_IDLE_DEPTH => "idle-depth",
        POLICY_REFUSED_PARK => "park",
        POLICY_REFUSED_QOS => "qos",
        POLICY_REFUSED_BATTERY => "battery",
        _ => "unknown",
    }
}

pub const fn suspend_refusal_name(code: u32) -> &'static str {
    match code {
        SUSPEND_REFUSED_DISABLED => "disabled",
        SUSPEND_REFUSED_NO_FIRMWARE => "no-firmware",
        SUSPEND_REFUSED_NO_RESUME_ENTRY => "no-resume-entry",
        SUSPEND_REFUSED_NO_ACPI_S3 => "no-acpi-s3",
        SUSPEND_REFUSED_CPUS_ONLINE => "cpus-online",
        SUSPEND_REFUSED_NO_WAKE_SOURCE => "no-wake-source",
        SUSPEND_REFUSED_FREEZE_FAILED => "freeze-failed",
        SUSPEND_REFUSED_DEVICE_BUSY => "device-busy",
        SUSPEND_REFUSED_SAVE_FAILED => "save-failed",
        SUSPEND_REFUSED_ENTER_FAILED => "enter-failed",
        SUSPEND_REFUSED_NO_FREEZER => "no-freezer",
        SUSPEND_REFUSED_IN_PROGRESS => "in-progress",
        SUSPEND_REFUSED_ASSERTED => "asserted",
        SUSPEND_REFUSED_EFFECT_LIVE => "effect-live",
        SUSPEND_REFUSED_WAKE_PENDING => "wake-pending",
        SUSPEND_REFUSED_DRIVER_BUSY => "driver-busy",
        SUSPEND_REFUSED_PROVENANCE => "provenance",
        SUSPEND_REFUSED_GUEST_RUNS => "guest-runs",
        _ => "unknown",
    }
}

pub const fn hotplug_refusal_name(code: u32) -> &'static str {
    match code {
        HOTPLUG_REFUSED_NOT_POSSIBLE => "not-possible",
        HOTPLUG_REFUSED_NO_CHANGE => "no-change",
        HOTPLUG_REFUSED_BOOT_CPU => "boot-cpu",
        HOTPLUG_REFUSED_LAST_CPU => "last-cpu",
        HOTPLUG_REFUSED_CALLER_CPU => "caller-cpu",
        HOTPLUG_REFUSED_REAL_TIME => "real-time",
        HOTPLUG_REFUSED_ISOLATED => "isolated",
        HOTPLUG_REFUSED_PINNED => "pinned",
        HOTPLUG_REFUSED_NOT_AT_PREFIX_EDGE => "not-at-prefix-edge",
        HOTPLUG_REFUSED_NO_FIRMWARE => "no-firmware",
        HOTPLUG_REFUSED_BUSY => "busy",
        HOTPLUG_REFUSED_TIMEOUT => "timeout",
        HOTPLUG_REFUSED_FIRMWARE_REFUSED => "firmware-refused",
        HOTPLUG_REFUSED_NEVER_STOPPED => "never-stopped",
        HOTPLUG_REFUSED_INTERRUPT_STAYS => "interrupt-stays",
        _ => "unknown",
    }
}
