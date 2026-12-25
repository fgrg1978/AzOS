// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Power` interface on the `power` endpoint (shutdown, reboot, suspend, CPUs online, `sched_hz`) and `EnergyPolicy` on `energypolicy`. Holding one is no right on the other.
//! An op needs its class (`READ` observes, `WRITE` changes). The check runs on every call, against the calling image's topology row, not only under the console lockdown.
//! On a refusal nothing of the operation happens, a `SAFETY_CAP_DENIED_TYPED`
//! record is made (bounded per task, as every typed denial), and `[AUTHORITY] <cmd> REFUSED` prints only when that record was handed to the recorder.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_common::envelope::{setting_held, StopSetting};
use azos_abi::cap::CapPerms;
use azos_abi::power::*;
use azos_devif::{outcome, Out};

use crate::khost::Caller;

pub struct Server(pub Caller);

const NO_KEY: u64 = u64::MAX;
/// Presses of the power key. [`NO_KEY`] until a source is armed.
static POWER_KEY: AtomicU64 = AtomicU64::new(NO_KEY);

/// Once, before the key's line is unmasked.
pub fn power_key_armed() {
    POWER_KEY.store(0, Ordering::Release);
}

pub fn power_key_in_use() -> bool {
    POWER_KEY.load(Ordering::Acquire) != NO_KEY
}

/// From the key's interrupt. A press while the machine is suspended wakes it and is not one to turn it off.
pub fn power_key_pressed() {
    if azos_sched::scheduler::freezer::request_full() {
        return;
    }
    POWER_KEY.fetch_add(1, Ordering::Relaxed);
}

fn power_key() -> Out<u64> {
    match POWER_KEY.load(Ordering::Acquire) {
        NO_KEY => Out::err(outcome::UNSUPPORTED),
        n => Out::ok(n),
    }
}

impl Server {
    /// The caller may use op class `class` for `cmd`. Otherwise the refusal is recorded, and printed once handed to the recorder.
    fn gate<T: Default>(&self, class: CapPerms, cmd: &'static str) -> Result<(), Out<T>> {
        if self.0.allows(class) {
            return Ok(());
        }
        self.0.deny_cmd(class, cmd);
        Err(Out::err(outcome::DENIED))
    }

    fn armed_for_flight(&self, cmd: &'static str) -> Out<()> {
        azos_records::kwarn!("[POWER] {} REFUSED: the vehicle is armed for flight (tid {})", cmd, self.0.tid);
        Out::err(outcome::REFUSED)
    }
}

#[cfg(feature = "energy")]
impl Server {
    /// Applied, or refused by a kernel limit with its reason. The policy records it, and the console line says so.
    fn verdict(&self, setter: u64, r: Result<(), u32>) -> Out<u32> {
        match r {
            Ok(()) => Out::ok(0),
            Err(why) => {
                azos_records::kwarn!(
                    "[ENERGY] policy setter {} REFUSED: reason {} (tid {}, recorded)",
                    setter, why, self.0.tid);
                Out::new(outcome::REFUSED, why)
            }
        }
    }
}

impl azos_devif::Power for Server {
    fn shutdown(&mut self) -> Out<()> {
        if let Err(o) = self.gate(CapPerms::WRITE, "shutdown") {
            return o;
        }
        azos_records::kprintln!("[POWER] shutdown by tid {} (ring 3)", self.0.tid);
        let crate::handlers::ArmedForFlight = crate::handlers::power_off_orderly();
        self.armed_for_flight("shutdown")
    }

    fn reboot(&mut self) -> Out<()> {
        if let Err(o) = self.gate(CapPerms::WRITE, "reboot") {
            return o;
        }
        azos_records::kprintln!("[POWER] reboot by tid {} (ring 3)", self.0.tid);
        let crate::handlers::ArmedForFlight = crate::handlers::reboot_orderly();
        self.armed_for_flight("reboot")
    }

    fn suspend(&mut self) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "pm suspend") {
            return o;
        }
        azos_records::kprintln!("[PM] Entering suspend... (tid {}, ring 3)", self.0.tid);
        let domain = azos_caps::cap_store::domain_key_of(self.0.tid);
        match azos_drv_power::pm::pm_suspend(self.0.tid, domain) {
            0 => {
                azos_records::kprintln!("[PM] Resumed from suspend (tid {})", self.0.tid);
                Out::ok(0)
            }
            why => {
                azos_records::kwarn!("[PM] suspend REFUSED: reason {} (tid {}, recorded)", why, self.0.tid);
                // The caller gets the reason too (`Reason::code`), as the setters do.
                Out::new(outcome::REFUSED, why)
            }
        }
    }

    fn wake_all(&mut self) -> Out<()> {
        if let Err(o) = self.gate(CapPerms::WRITE, "pm wake_all") {
            return o;
        }
        if !azos_limits::SUSPEND_FREEZER {
            return Out::err(outcome::UNSUPPORTED);
        }
        if azos_sched::scheduler::freezer::request_full() {
            Out::ok(())
        } else {
            Out::err(outcome::NO_RESOURCE)
        }
    }

    fn sched_hz(&self) -> Out<u64> {
        if let Err(o) = self.gate(CapPerms::READ, "sched_hz") {
            return o;
        }
        Out::ok(azos_time::sched_hz_get() as u64)
    }

    fn set_sched_hz(&mut self, hz: u64) -> Out<()> {
        if let Err(o) = self.gate(CapPerms::WRITE, "sched_hz set") {
            return o;
        }
        if !(POWER_SCHED_HZ_MIN..=POWER_SCHED_HZ_MAX).contains(&hz) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if setting_held(StopSetting::TickRate { hz }) {
            return Out::err(outcome::REFUSED);
        }
        azos_time::sched_hz_set(hz);
        azos_records::kprintln!("[SCHED] Scheduler rate set to {} Hz (tid {}, ring 3)", hz, self.0.tid);
        Out::ok(())
    }

    fn cpu_online(&mut self, cpu: u32, on: u32) -> Out<u32> {
        // Same right as a power-policy setter (`WRITE`, the console's `power policy set`).
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        if on > 1 {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if !azos_limits::CPU_HOTPLUG {
            return Out::err(outcome::UNSUPPORTED);
        }
        // Recorded (rule `cpu-hotplug`) and printed by the scheduler's hotplug path, refusal included.
        let r = if on == 0 {
            azos_sched::smp::cpu_offline(cpu as usize)
        } else {
            azos_sched::smp::cpu_online(cpu as usize)
        };
        // The MSI vectors the change moved. Their owners rebind for the new message. The move ran in the scheduler, below the ports.
        azos_ipc::irq_bind::post_moved();
        match r {
            Ok(n) => Out::ok(n as u32),
            Err(why) => Out::new(outcome::REFUSED, why.code()),
        }
    }

    fn sync(&mut self) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "sync") {
            return o;
        }
        // The same sync the orderly power-off runs (`FileOps::sync_all`).
        let r = crate::file_ops::file_ops().map(|o| o.sync_all()).unwrap_or_default();
        azos_records::kprintln!("[POWER] sync by tid {}: {} volume(s) synced, {} failed, {} timed out",
            self.0.tid, r.volumes, r.failed, r.timed_out);
        match r.failed + r.timed_out {
            0 => Out::ok(r.volumes),
            bad => Out::new(outcome::FAULT, bad),
        }
    }
}

/// The set word `word` of these interfaces exists.
fn word_exists(word: u32) -> bool {
    word < POWER_CPU_WORDS
}

impl azos_devif::EnergyPolicy for Server {
    fn set_governor(&mut self, gov: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_GOVERNOR, azos_sched::energy::policy_set_governor(gov).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = gov;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn set_opp_range(&mut self, domain: u32, min: u32, max: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        if domain > 0xFFFF || min > 0xFF || max > 0xFF {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_OPP_RANGE, azos_sched::energy::policy_set_opp_range(domain, min, max).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        Out::err(outcome::UNSUPPORTED)
    }

    fn set_headroom(&mut self, pct: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_HEADROOM, azos_sched::energy::policy_set_headroom(pct).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = pct;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn set_rate_limit(&mut self, us: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_RATE_LIMIT, azos_sched::energy::policy_set_rate_limit(us).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = us;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn set_idle_depth(&mut self, depth: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_IDLE_DEPTH, azos_sched::energy::policy_set_idle_depth(depth).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = depth;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn set_power_cap(&mut self, domain: u32, mw: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        if domain > 0xFFFF {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_POWER_CAP, azos_sched::energy::policy_set_power_cap(domain, mw).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = mw;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn set_parked(&mut self, word: u32, bits: u64) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        if !word_exists(word) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_PARK, azos_sched::energy::policy_set_parked(word, bits).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = bits;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn set_qos_domains(&mut self, class: u32, word: u32, bits: u64) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        if class > 0xFFFF || !word_exists(word) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_QOS_DOMAINS, azos_sched::energy::policy_set_qos_domains(class, word, bits).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = bits;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn report_battery(&mut self, soc_pct: u32, level: u32) -> Out<u32> {
        if let Err(o) = self.gate(CapPerms::WRITE, "power policy set") {
            return o;
        }
        if soc_pct > 0xFF || level > 0xFF {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        #[cfg(feature = "energy")]
        {
            self.verdict(POLICY_SETTER_BATTERY, azos_sched::energy::policy_report_battery(soc_pct, level).map_err(|w| w.code()))
        }
        #[cfg(not(feature = "energy"))]
        Out::err(outcome::UNSUPPORTED)
    }

    fn state(&self, sel: u32) -> Out<u64> {
        if let Err(o) = self.gate(CapPerms::READ, "power policy get") {
            return o;
        }
        if u64::from(sel) == POLICY_STATE_POWER_KEY {
            return power_key();
        }
        #[cfg(feature = "energy")]
        {
            azos_sched::energy::policy_state(sel).map_or(Out::err(outcome::BAD_ARGUMENT), Out::ok)
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = sel;
            Out::err(outcome::UNSUPPORTED)
        }
    }

    fn stats(&self, sel: u32) -> Out<u64> {
        if let Err(o) = self.gate(CapPerms::READ, "power policy get") {
            return o;
        }
        #[cfg(feature = "energy")]
        {
            azos_sched::energy::policy_stats(sel as u64).map_or(Out::err(outcome::BAD_ARGUMENT), Out::ok)
        }
        #[cfg(not(feature = "energy"))]
        {
            let _ = sel;
            Out::err(outcome::UNSUPPORTED)
        }
    }
}
