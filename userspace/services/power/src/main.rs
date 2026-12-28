// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `POWER.ELF` is the power policy server and the shell's power tool. Decisions are made here. The kernel enforces the limits.
//! Timing floors belong to the kernel, and it keeps CPU 0 and the last CPU of every domain online.
//! A battery report older than `ENERGY_BATTERY_REPORT_TIMEOUT_MS` holds the kernel reserve until a fresh report is accepted.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod battery;
mod degrade;
mod devices;
mod lines;
mod orders;
mod policy;

use azos_libsys as sys;
use sys::roles::Role;
use sys::dev::{EnergyPolicyCall, PowerCall, SensorCall};
use azos_devif::powermon::Record;
use azos_power::*;
use devices::{Change, Class, DeviceLink, Grant, Tracked, MAX_DEVICES};
use policy::{Decision, Levels, Machine, Outcome, Preset, Step};

const SERVE_PERIOD_MS: u64 = 2_000;

struct Kernel {
    c: sys::dev::PowerClient<sys::dev::Ep>,
    policy: sys::dev::EnergyPolicyClient<sys::dev::Ep>,
}

impl Kernel {
    fn new() -> Self {
        // Handle 0 never resolves. A missing grant then comes back as `NO_SERVER`.
        let ep = |key| sys::dev::Ep(sys::dev::lookup(key, 0).unwrap_or(0));
        Kernel {
            c: sys::dev::PowerClient::new(ep(sys::dev::key::POWER)),
            policy: sys::dev::EnergyPolicyClient::new(ep(sys::dev::key::ENERGY_POLICY)),
        }
    }
}

/// Packed verdict: the failure bit plus the kernel's refusal reason.
fn verdict(r: Result<sys::dev::Out<u32>, sys::dev::IdlError>) -> u32 {
    match r {
        Ok(o) => verdict_of(o.code, o.value),
        Err(_) => VERDICT_FAILED | sys::dev::outcome::NO_SERVER,
    }
}

fn word(r: Result<sys::dev::Out<u64>, sys::dev::IdlError>) -> u64 {
    match r {
        Ok(o) => word_of(o.code, o.value),
        Err(_) => WORD_ERR,
    }
}

impl PowerPolicy for Kernel {
    fn set_governor(&mut self, gov: u32) -> u32 {
        verdict(self.policy.set_governor(gov))
    }
    fn set_opp_range(&mut self, domain: u32, min: u32, max: u32) -> u32 {
        verdict(self.policy.set_opp_range(domain, min, max))
    }
    fn set_headroom(&mut self, pct: u32) -> u32 {
        verdict(self.policy.set_headroom(pct))
    }
    fn set_rate_limit(&mut self, us: u32) -> u32 {
        verdict(self.policy.set_rate_limit(us))
    }
    fn set_idle_depth(&mut self, depth: u32) -> u32 {
        verdict(self.policy.set_idle_depth(depth))
    }
    fn set_power_cap(&mut self, domain: u32, mw: u32) -> u32 {
        verdict(self.policy.set_power_cap(domain, mw))
    }
    fn set_parked(&mut self, word: u32, bits: u64) -> u32 {
        verdict(self.policy.set_parked(word, bits))
    }
    fn set_qos_domains(&mut self, class: u32, word: u32, bits: u64) -> u32 {
        verdict(self.policy.set_qos_domains(class, word, bits))
    }
    fn report_battery(&mut self, soc_pct: u32, level: u32) -> u32 {
        verdict(self.policy.report_battery(soc_pct, level))
    }
    fn state(&self, sel: u32) -> u64 {
        word(self.policy.state(sel))
    }
    fn stats(&self, sel: u32) -> u64 {
        word(self.policy.stats(sel))
    }
}

#[derive(Clone, Copy)]
struct Device {
    ep: sys::dev::Ep,
    class: Class,
    /// When its driver must have answered, ns ([`answer_by`]).
    until: u64,
}

fn now_ns() -> u64 {
    devices::now_ns(sys::vdso_now_ns(), sys::uptime_ecall)
}

/// The end of a wait for a driver that starts now.
fn answer_by() -> u64 {
    devices::answer_by(now_ns())
}

type Client = sys::dev::power::DevicePowerClient<sys::dev::Ep>;

impl Device {
    fn client(&self) -> Client {
        Client::new(self.ep).with_deadline(self.until)
    }
}

/// The devices the row grants, found once: later polls do not walk the capability pool again.
fn open_devices() -> [Option<Device>; MAX_DEVICES] {
    let (held, excess) = devices::resolve(|i| {
        let h = sys::caps::find::<sys::targets::Endpoint>(i).ok()?;
        sys::caps::info(h).ok().map(|info| (h.raw(), info.badge))
    });
    if excess != 0 {
        put(Role::Log, b"power: ");
        put_num(Role::Log, false, excess as u64);
        put(Role::Log, b" device(s) past POWER_DEVICES are not managed\n");
    }
    held.map(|g| g.map(|Grant { handle, class }| Device { ep: sys::dev::Ep(handle), class, until: 0 }))
}

/// The name its driver gives, or the class and the slot while no driver answers.
fn put_device(to: Role, index: usize, dev: &Device) {
    let (name, n) = dev.stats(sys::dev::power::PM_STAT_NAME).map(sys::dev::power::runtime::device_name).unwrap_or_default();
    if n != 0 {
        return put(to, &name[..n]);
    }
    put_str(to, dev.class.name());
    put(to, b" device ");
    put_num(to, false, index as u64);
}

impl DeviceLink for Device {
    fn stats(&self, sel: u32) -> Option<u64> {
        sys::dev::value(sys::dev::power::DevicePowerCall::stats(&self.client(), sel)).ok()
    }
    fn set_idle_timeout(&mut self, ms: u32) -> bool {
        sys::dev::succeeded(sys::dev::power::DevicePowerCall::set_idle_timeout(&mut self.client(), ms))
    }
}

static OUT: lines::Line<128> = lines::Line::new();
static LOG: lines::Line<128> = lines::Line::new();

fn put(to: Role, b: &[u8]) {
    let line = if matches!(to, Role::Out) { &OUT } else { &LOG };
    line.push(b, |whole| _ = sys::roles::write_all(to, whole));
}

fn put_num(to: Role, neg: bool, mut v: u64) {
    let mut d = [0u8; 21];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        d[i] = b'-';
    }
    put(to, &d[i..]);
}

fn parse(a: &[u8]) -> Option<u64> {
    if a.is_empty() || a.len() > 10 {
        return None;
    }
    let mut v = 0u64;
    for &b in a {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u64;
    }
    Some(v)
}

fn usage() -> i32 {
    put(Role::Log, b"usage: power serve|apply [PRESET] | state | devices | cpu N online|offline | suspend | reboot | shutdown | sched_hz [HZ]\n");
    2
}

fn put_str(to: Role, s: &str) {
    put(to, s.as_bytes());
}

fn log_decision(d: &Decision) {
    put(Role::Out, b"[power] ");
    if d.retry {
        put(Role::Out, b"  retry ");
    }
    match d.step {
        Step::Governor(g) => {
            put(Role::Out, b"set_governor ");
            put_num(Role::Out, false, g as u64);
        }
        Step::OppRange { domain, min, max } => {
            put(Role::Out, b"set_opp_range d");
            put_num(Role::Out, false, domain as u64);
            put(Role::Out, b" ");
            put_num(Role::Out, false, min as u64);
            put(Role::Out, b"..");
            put_num(Role::Out, false, max as u64);
        }
        Step::Headroom(h) => {
            put(Role::Out, b"set_headroom ");
            put_num(Role::Out, false, h as u64);
        }
        Step::RateLimit(r) => {
            put(Role::Out, b"set_rate_limit ");
            put_num(Role::Out, false, r as u64);
        }
        Step::IdleDepth(n) => {
            put(Role::Out, b"set_idle_depth ");
            put_num(Role::Out, false, n as u64);
        }
        Step::PowerCap { domain, mw } => {
            put(Role::Out, b"set_power_cap d");
            put_num(Role::Out, false, domain as u64);
            put(Role::Out, b" ");
            put_num(Role::Out, false, mw as u64);
            put(Role::Out, b" mW");
        }
        Step::Parked(mask) => {
            put(Role::Out, b"set_parked ");
            put_num(Role::Out, false, mask);
        }
        Step::QosDomains { class, domains } => {
            put(Role::Out, b"set_qos_domains class ");
            put_num(Role::Out, false, class as u64);
            put(Role::Out, b" -> domains ");
            put_num(Role::Out, false, domains);
        }
    }
    match d.verdict {
        Verdict::Applied => put(Role::Out, b" -> applied\n"),
        Verdict::Refused(why) => {
            put(Role::Out, b" -> refused (");
            put_str(Role::Out, refusal_name(why));
            put(Role::Out, b")\n");
        }
        Verdict::Failed(errno) => {
            put(Role::Out, b" -> failed, errno ");
            put_num(Role::Out, false, errno as u64);
            put(Role::Out, b"\n");
        }
    }
}

fn log_outcome(preset: Preset, level: u8, o: &Outcome) {
    put(Role::Out, b"[power] profile ");
    put_str(Role::Out, preset.name());
    if level != 0 {
        put(Role::Out, b" at degrade level ");
        put_num(Role::Out, false, level as u64);
    }
    if o.no_model {
        put(Role::Out, if o.failed { b": the kernel reads no energy model, nothing to govern\n" as &[u8] } else { b": no energy model, nothing to govern\n" });
        return;
    }
    put(Role::Out, b": applied ");
    put_num(Role::Out, false, o.applied as u64);
    put(Role::Out, b", refused ");
    put_num(Role::Out, false, o.refused as u64);
    put(Role::Out, b", fallbacks ");
    put_num(Role::Out, false, o.fallbacks as u64);
    put(Role::Out, if o.failed { b", FAILED\n" } else { b"\n" });
}

fn preset_from(k: &Kernel, arg: Option<&[u8]>, serve: bool) -> Result<Preset, i32> {
    let from_mode: fn(u64) -> Option<Preset> = if serve { policy::serve_preset } else { Preset::from_mode };
    match arg {
        Some(name) => Preset::from_name(name).ok_or_else(|| {
            put(Role::Log, b"power: preset is performance, balanced or endurance\n");
            2
        }),
        None => from_mode(k.state(POLICY_STATE_MODE as u32)).ok_or_else(|| {
            put(Role::Log, b"power: the kernel reported no energy mode\n");
            1
        }),
    }
}

fn apply_plan(k: &mut Kernel, base: Preset, level: u8, levels: &Levels, machine: Option<&Machine>) -> Outcome {
    let (plan, o) = policy::apply_plan(k, base, level, levels, machine, &mut log_decision);
    log_outcome(plan.preset, level, &o);
    o
}

/// The machine's power key, as the service last read it.
struct Key {
    seen: u64,
}

impl Key {
    /// Answer a press since the last look. The outcome of the reading.
    fn look(&mut self, k: &mut Kernel) -> u32 {
        let answer = k.policy.state(POLICY_STATE_POWER_KEY as u32);
        let code = answer.as_ref().map_or(sys::dev::outcome::NO_SERVER, |o| o.code);
        let presses = word(answer);
        if policy::key_pressed(self.seen, presses) {
            put(Role::Out, b"[power] power key: powering off\n");
            let _ = k.c.shutdown();
            put(Role::Out, b"[power] the power-off was refused\n");
        }
        self.seen = presses;
        code
    }
}

fn poll_devices(
    k: &mut Kernel,
    key: &mut Key,
    tracked: &mut [Tracked; MAX_DEVICES],
    devs: &mut [Option<Device>; MAX_DEVICES],
    preset: Preset,
    level: u8,
) {
    let mut before = |dev: &mut Device| {
        key.look(k);
        dev.until = answer_by();
    };
    devices::poll_all(devs, tracked, &mut before, |i, dev, t| {
        let who = *dev;
        t.poll(dev, devices::idle_ms_at(preset, who.class, level), &mut |c| log_change(i, &who, c));
    });
}

const SENSOR_POWER: u32 = sys::SENSOR_INSTANCE_POWER as u32;

/// The monitor's record, if it is one to act on now.
fn read_sample() -> Option<Record> {
    let ep = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_POWER)?;
    let s = sys::dev::value(sys::dev::SensorClient::new(sys::dev::Ep(ep)).with_deadline(answer_by()).read()).ok()?;
    Record::current(&s, now_ns(), battery::MAX_AGE_NS)
}

fn log_change(index: usize, dev: &Device, c: Change) {
    put(Role::Out, b"[power] ");
    put_device(Role::Out, index, dev);
    match c {
        Change::Unreachable => put(Role::Out, b": no DevicePower endpoint answers\n"),
        Change::Restarted => put(Role::Out, b": restarted; its idle timeout is lost\n"),
        Change::Applied(ms) => {
            put(Role::Out, b": idle timeout ");
            put_num(Role::Out, false, ms as u64);
            put(Role::Out, b" ms\n");
        }
        Change::Record { t_ms, event, arg } => {
            put(Role::Out, b": ");
            put_str(Role::Out, devices::event_name(event));
            put(Role::Out, b" arg ");
            put_num(Role::Out, false, arg as u64);
            put(Role::Out, b" at ");
            put_num(Role::Out, false, t_ms as u64);
            put(Role::Out, b" ms\n");
        }
        Change::Lost(n) => {
            put(Role::Out, b": ");
            put_num(Role::Out, false, n as u64);
            put(Role::Out, b" records overwritten unread\n");
        }
    }
}

fn watch_battery(
    k: &mut Kernel,
    rows: &degrade::Rows,
    est: &mut battery::Estimator,
    level: u8,
    reserve: &mut bool,
) -> u8 {
    let sample = if rows.rows().is_empty() { None } else { read_sample() };
    let w = degrade::watch(k, rows, est, level, sample);
    let (Some(soc), Some(verdict)) = (w.soc, w.verdict) else { return level };
    match verdict {
        Verdict::Applied => {}
        Verdict::Refused(why) => {
            put(Role::Out, b"[power] battery report refused (");
            put_str(Role::Out, refusal_name(why));
            put(Role::Out, b")\n");
            return level;
        }
        Verdict::Failed(_) => return level,
    }
    if w.level != level {
        if sample.is_none() {
            put(Role::Out, b"[power] the battery monitor gives no reading: the pack is taken as empty\n");
        }
        put(Role::Out, b"[power] battery ");
        put_num(Role::Out, false, soc as u64);
        put(Role::Out, b"%: degrade level ");
        put_num(Role::Out, false, level as u64);
        put(Role::Out, b" -> ");
        put_num(Role::Out, false, w.level as u64);
        put(Role::Out, b"\n");
    }
    let held = k.state(POLICY_STATE_BATTERY as u32) >> 16 & 1 != 0;
    if held != *reserve {
        *reserve = held;
        put(Role::Out, if held {
            b"[power] the kernel holds the battery reserve: lowest legal clocks\n" as &[u8]
        } else {
            b"[power] the battery reserve is lifted\n"
        });
    }
    w.level
}

fn levels_of(k: &Kernel, rows: &degrade::Rows) -> Levels {
    let mut entries = [(0u8, 0u8); degrade::MAX_ROWS];
    for (e, r) in entries.iter_mut().zip(rows.rows()) {
        *e = (r.level, r.battery_pct);
    }
    let reserve = degrade::reserve_pct(k).unwrap_or(policy::RESERVE_UNKNOWN_PCT);
    Levels::derive(&entries[..rows.rows().len().min(entries.len())], reserve)
}

fn apply_cmd(serve: bool) -> i32 {
    if sys::arg(3).is_some() {
        return usage();
    }
    let mut k = Kernel::new();
    // Before any driver is asked: a press while the devices are set up counts too.
    let mut key = Key { seen: k.state(POLICY_STATE_POWER_KEY as u32) };
    let preset = match preset_from(&k, sys::arg(2), serve) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let machine = Machine::read(&k);
    let rows = degrade::Rows::load(&k).unwrap_or(degrade::Rows::NONE);
    let levels = levels_of(&k, &rows);
    let mut level = 0u8;
    let mut o = apply_plan(&mut k, preset, level, &levels, machine.as_ref());
    if !serve {
        return i32::from(o.failed);
    }
    if !o.serves() {
        return 1;
    }
    let mut est = battery::Estimator::new();
    let mut reserve = false;
    let mut tracked = [Tracked::new(); MAX_DEVICES];
    let mut devs = open_devices();
    poll_devices(&mut k, &mut key, &mut tracked, &mut devs, policy::preset_at(preset, level), level);
    // Re-apply when another client changes the policy. The period alone does not.
    let signatures = |k: &Kernel| (policy::signature(k), machine.as_ref().map(|m| policy::budget_signature(k, m)));
    let mut sig = signatures(&k);
    let mut denials = policy::Denials::default();
    // Background QoS, so a row that enables timer slack may wake us late.
    let _ = sys::sched::qos(sys::sched::Qos::Background);
    loop {
        sys::sleep(SERVE_PERIOD_MS);
        if denials.enough(key.look(&mut k)) {
            put(Role::Log, b"power: this row may not use the energypolicy endpoint, stopping\n");
            return 0;
        }
        // Battery first. The level from this report has to cover the rest of the pass.
        let next = watch_battery(&mut k, &rows, &mut est, level, &mut reserve);
        if next != level {
            level = next;
            if !o.no_model {
                o = apply_plan(&mut k, preset, level, &levels, machine.as_ref());
                if o.failed {
                    return 1;
                }
                sig = signatures(&k);
            }
        }
        poll_devices(&mut k, &mut key, &mut tracked, &mut devs, policy::preset_at(preset, level), level);
        if o.no_model {
            continue;
        }
        let now = signatures(&k);
        if now != sig {
            put(Role::Out, b"[power] the policy moved under us; re-applying\n");
            o = apply_plan(&mut k, preset, level, &levels, machine.as_ref());
            if o.failed {
                return 1;
            }
            sig = signatures(&k);
        }
    }
}

fn state_cmd() -> i32 {
    if sys::arg(2).is_some() {
        return usage();
    }
    let k = Kernel::new();
    let line = |name: &str, sel: u64, stats: bool| {
        let w = if stats { k.stats(sel as u32) } else { k.state(sel as u32) };
        put_str(Role::Out, name);
        if w == WORD_ERR {
            put(Role::Out, b" ?\n");
        } else {
            put(Role::Out, b" ");
            put_num(Role::Out, false, w);
            put(Role::Out, b"\n");
        }
        w != WORD_ERR
    };
    let watchdog_word = k.state(POLICY_STATE_WATCHDOG as u32);
    if watchdog_word != WORD_ERR {
        put_str(Role::Out, policy::watchdog_name(watchdog_word));
        put_num(Role::Out, false, watchdog_word & 0xFFFF_FFFF);
        put(Role::Out, b"\n");
    }
    if !line("mode", POLICY_STATE_MODE, false) {
        put(Role::Log, b"power: the kernel refused or has no energy policy\n");
        return 1;
    }
    line("governor", POLICY_STATE_GOVERNOR, false);
    line("domains", POLICY_STATE_DOMAINS, false);
    line("headroom_pct", POLICY_STATE_HEADROOM, false);
    line("rate_limit_us", POLICY_STATE_RATE_LIMIT, false);
    line("idle_depth", POLICY_STATE_IDLE_DEPTH, false);
    line("parked", policy_sel(POLICY_SEL_PARKED, 0, 0) as u64, false);
    let battery_word = k.state(POLICY_STATE_BATTERY as u32);
    if battery_word != WORD_ERR {
        let soc = battery_word & 0xFF;
        put(Role::Out, b"battery_soc_pct ");
        if soc == POLICY_SOC_UNKNOWN as u64 {
            put(Role::Out, b"?");
        } else {
            put_num(Role::Out, false, soc);
        }
        put(Role::Out, b"\n");
        for (name, v) in [
            ("battery_level", battery_word >> 8 & 0xFF),
            ("battery_reserve_held", battery_word >> 16 & 1),
            ("battery_rows", battery_word >> 24 & 0xFF),
            ("battery_stale", battery_word >> 32 & 1),
            ("battery_reserve_pct", battery_word >> 40 & 0xFF),
        ] {
            put_str(Role::Out, name);
            put(Role::Out, b" ");
            put_num(Role::Out, false, v);
            put(Role::Out, b"\n");
        }
    }
    line("evals", POLICY_STATS_EVALS, true);
    line("changes", POLICY_STATS_CHANGES, true);
    line("applied", POLICY_STATS_APPLIED, true);
    line("refused", POLICY_STATS_REFUSED, true);
    line("floor_wins", POLICY_STATS_FLOOR_WINS, true);
    line("degrades", POLICY_STATS_DEGRADES, true);
    line("reserve_entries", POLICY_STATS_RESERVE_ENTRIES, true);
    line("stale_entries", POLICY_STATS_STALE_ENTRIES, true);
    0
}

fn devices_cmd() -> i32 {
    if sys::arg(2).is_some() {
        return usage();
    }
    let mut any = false;
    for (i, dev) in open_devices().iter_mut().enumerate() {
        let Some(dev) = dev else { continue };
        any = true;
        dev.until = answer_by();
        let state = sys::dev::value(sys::dev::power::DevicePowerCall::state(&dev.client()));
        put_device(Role::Out, i, dev);
        put(Role::Out, match state {
            Ok(sys::dev::power::PM_ACTIVE) => b" active" as &[u8],
            Ok(_) => b" suspended",
            Err(_) => b" ?",
        });
        for (name, sel) in [
            ("idle_timeout_ms", sys::dev::power::PM_STAT_IDLE_TIMEOUT_MS),
            ("held", sys::dev::power::PM_STAT_HELD),
            ("suspends", sys::dev::power::PM_STAT_SUSPENDS),
            ("auto", sys::dev::power::PM_STAT_AUTO_SUSPENDS),
            ("resumes", sys::dev::power::PM_STAT_RESUMES),
            ("granted", sys::dev::power::PM_STAT_GRANTED),
            ("expired", sys::dev::power::PM_STAT_EXPIRED),
            ("refused", sys::dev::power::PM_STAT_REFUSED),
        ] {
            put(Role::Out, b" ");
            put_str(Role::Out, name);
            put(Role::Out, b"=");
            match dev.stats(sel) {
                Some(v) => put_num(Role::Out, false, v),
                None => put(Role::Out, b"?"),
            }
        }
        put(Role::Out, b"\n");
    }
    if any { 0 } else { 1 }
}

fn refused(what: &[u8], code: u32) -> i32 {
    put(Role::Log, b"power: ");
    put(Role::Log, what);
    put(Role::Log, b" refused: ");
    put_num(Role::Log, false, code as u64);
    put(Role::Log, b"\n");
    1
}

/// `NO_SERVER` on a `#[once_only]` op leaves the outcome unknown. Do not send it again.
fn unanswered(what: &[u8], code: u32) -> i32 {
    if code != sys::dev::outcome::NO_SERVER {
        return refused(what, code);
    }
    put(Role::Log, b"power: ");
    put(Role::Log, what);
    put(Role::Log, b" got no answer: the outcome is unknown, not retried\n");
    1
}

/// Sync filesystems before reboot or power-off.
/// Keep going if that fails. The kernel syncs again on the orderly shutdown path.
fn sync_first(k: &mut Kernel) {
    match k.c.sync() {
        Ok(o) if o.is_ok() => {
            put(Role::Out, b"power: filesystems synced (");
            put_num(Role::Out, false, o.value as u64);
            put(Role::Out, b" volume(s))\n");
        }
        Ok(o) => {
            put(Role::Log, b"power: sync: outcome ");
            put_num(Role::Log, false, o.code as u64);
            put(Role::Log, b", ");
            put_num(Role::Log, false, o.value as u64);
            put(Role::Log, b" volume(s) not confirmed; going on\n");
        }
        Err(_) => put(Role::Log, b"power: sync got no answer; going on\n"),
    }
}

fn served(r: Result<sys::dev::Out<()>, sys::dev::IdlError>) -> Result<(), u32> {
    match r {
        Ok(o) if o.is_ok() => Ok(()),
        Ok(o) => Err(o.code),
        Err(_) => Err(sys::dev::outcome::NO_SERVER),
    }
}

fn put_reason(what: &[u8], code: u32, name: &str) {
    put(Role::Log, b"power: ");
    put(Role::Log, what);
    put(Role::Log, b" refused: reason ");
    put_num(Role::Log, false, code as u64);
    put(Role::Log, b" (");
    put_str(Role::Log, name);
    put(Role::Log, b")\n");
}

fn cpu_cmd() -> i32 {
    let (Some(n), Some(dir)) = (sys::arg(2).and_then(parse), sys::arg(3)) else { return usage() };
    let on = match dir {
        b"online" => 1,
        b"offline" => 0,
        _ => return usage(),
    };
    if sys::arg(4).is_some() || n > u32::MAX as u64 {
        return usage();
    }
    let mut k = Kernel::new();
    match k.c.cpu_online(n as u32, on) {
        Ok(o) if o.is_ok() => {
            put(Role::Out, b"power: cpu ");
            put_num(Role::Out, false, n);
            put(Role::Out, if on == 1 { b" online, cpus online " } else { b" offline, tasks moved " });
            put_num(Role::Out, false, o.value as u64);
            put(Role::Out, b"\n");
            0
        }
        Ok(o) if o.code == sys::dev::outcome::REFUSED => {
            put_reason(b"cpu change", o.value, hotplug_refusal_name(o.value));
            1
        }
        Ok(o) => refused(b"cpu", o.code),
        Err(_) => refused(b"cpu", sys::dev::outcome::NO_SERVER),
    }
}

#[sys::main(panic_exit = 70)]
/// 0 on success, 1 when a call is refused or fails, 2 on bad usage.
fn run() -> i32 {
    // The component manager starts the row with no arguments; a shell passes at least the name.
    if sys::argc() == 0 {
        return apply_cmd(true);
    }
    let op_name = sys::arg(1).unwrap_or(b"");
    if !orders::taken(azos_limits::CONSOLE_LOCKDOWN, op_name) {
        put(Role::Log, b"power: this console takes `power shutdown` and `power reboot` only\n");
        return 2;
    }
    match op_name {
        b"serve" => return apply_cmd(true),
        b"apply" => return apply_cmd(false),
        b"state" => return state_cmd(),
        b"devices" => return devices_cmd(),
        b"cpu" => return cpu_cmd(),
        b"suspend" | b"reboot" | b"shutdown" | b"sched_hz" => {}
        _ => return usage(),
    }
    let hz = match (op_name, sys::arg(2)) {
        (b"sched_hz", Some(a)) => match parse(a) {
            Some(hz) if (sys::power::POWER_SCHED_HZ_MIN..=sys::power::POWER_SCHED_HZ_MAX).contains(&hz) => Some(hz),
            _ => {
                put(Role::Log, b"power: sched_hz takes 10..10000\n");
                return 2;
            }
        },
        (_, Some(_)) => return usage(),
        (_, None) => None,
    };
    if sys::arg(3).is_some() {
        return usage();
    }
    let mut k = Kernel::new();
    match (op_name, hz) {
        (b"suspend", _) => match k.c.suspend() {
            Ok(o) if o.is_ok() => put(Role::Out, b"power: resumed\n"),
            Ok(o) if o.code == sys::dev::outcome::REFUSED => {
                put_reason(b"suspend", o.value, suspend_refusal_name(o.value));
                return 1;
            }
            Ok(o) => return refused(op_name, o.code),
            Err(_) => return refused(op_name, sys::dev::outcome::NO_SERVER),
        },
        // `#[once_only]` power-off may get no answer. Do not send it again.
        (b"reboot", _) => {
            sync_first(&mut k);
            if let Err(c) = served(k.c.reboot()) {
                return unanswered(op_name, c);
            }
        }
        (b"shutdown", _) => {
            sync_first(&mut k);
            if let Err(c) = served(k.c.shutdown()) {
                return unanswered(op_name, c);
            }
        }
        (_, Some(hz)) => match served(k.c.set_sched_hz(hz)) {
            Ok(()) => {
                put(Role::Out, b"sched_hz set ");
                put_num(Role::Out, false, hz);
                put(Role::Out, b"\n");
            }
            Err(c) => return refused(op_name, c),
        },
        (_, None) => match k.c.sched_hz() {
            Ok(o) if o.is_ok() => {
                put(Role::Out, b"sched_hz ");
                put_num(Role::Out, false, o.value);
                put(Role::Out, b"\n");
            }
            Ok(o) => return refused(op_name, o.code),
            Err(_) => return refused(op_name, sys::dev::outcome::NO_SERVER),
        },
    }
    0
}
