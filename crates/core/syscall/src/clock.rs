// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The discipline steers a rate and the page holds it from a base instant, so
//! [`tick`] does nothing until a ramp ends and never waits for the lock.
//! A step is recorded after the discipline lock is released.
//! [`seed_wall`] sets the wall clock from the RTC. The discipline waits for
//! agreeing reference samples before stepping it, and bounds what a source
//! the topology does not trust may step: only PTP from a master the topology
//! pins (`[clock] trusted`, the `clock.ptp.pinned` badge) is trusted, and
//! only while the topology pins one. The operator's step and the write of
//! the chip each need their own badge.

use azos_abi::cap::CapPerms;
use azos_abi::time::ClockId;
use azos_decision::{Rule, Verdict as Decision};
use azos_devif::clock::{FILTERED, ROLE_RTC, ROLE_STEP, SLEWED, SOURCE_GNSS, SOURCE_NTP, SOURCE_PTP, SOURCE_PTP_PINNED, STATE_SEEDED, STATE_SYNCED, STATE_UNSET, STEPPED};
use azos_devif::{outcome, ClockStatus, Out};
use azos_time::clockdisc::{self, Cause, Discipline, Params, State, Verdict};
use azos_sync::SpinLock;
use azos_topology::{Installed, Topology};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::khost::Caller;

/// The loops' constants (Kconfig): every node runs them until the topology's
/// `[clock]` row carries its own.
static DISC: SpinLock<Discipline> = SpinLock::new(Discipline::new(Params::DEFAULT));

/// Monotonic ns of the last write of the chip; [`NEVER`] before the first.
static RTC_WRITTEN_NS: AtomicU64 = AtomicU64::new(NEVER);
const NEVER: u64 = u64::MAX;

/// The clock was seeded before the topology was installed: TAI reads as UTC
/// until [`topology_installed`]. Written under [`DISC`].
static TAI_OWED: AtomicBool = AtomicBool::new(false);

/// What a real-time clock's host can fail with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcFault {
    /// The chip says its time is lost.
    Lost,
    /// The bus failed.
    Bus,
    /// The chip cannot hold the time.
    Range,
    /// The effect gate refused the record of the set.
    Refused,
}

/// The board's real-time clock, as the kernel hosts it
/// (`kernel/src/boot/rtc.rs`): the chip behind a lock, and the write-ahead
/// record of a set. The syscall layer is core and links no driver, so the
/// kernel, the composition root, installs it.
pub trait RtcHost: Sync {
    /// The chip's time, UTC seconds since 1970-01-01.
    fn read(&self) -> Result<u64, RtcFault>;
    /// Set the chip. `tid` is the task the effect is charged to (0: the
    /// kernel). The effect record is written before the chip is.
    fn set(&self, unix_secs: u64, tid: u32) -> Result<(), RtcFault>;
}

static RTC: SpinLock<Option<&'static dyn RtcHost>> = SpinLock::new(None);

/// Install the board's RTC (boot, once).
pub fn install_rtc(host: &'static dyn RtcHost) {
    *RTC.lock_irqsave() = Some(host);
}

fn rtc() -> Option<&'static dyn RtcHost> {
    *RTC.lock_irqsave()
}

/// The RTC's time, UTC seconds. `None`: no chip, or it does not answer.
pub fn rtc_seconds() -> Option<u64> {
    rtc()?.read().ok()
}

/// Back to a clock nobody set. Test-only, as `entropy.rs::__entropy_clear_for_tests`.
#[cfg(test)]
pub fn __clock_reset_for_tests() {
    __clock_params_for_tests(Params::DEVELOPMENT);
}

/// [`__clock_reset_for_tests`] with `p` as the loops' constants.
#[cfg(test)]
pub fn __clock_params_for_tests(p: Params) {
    let mut d = DISC.lock_irqsave();
    *d = Discipline::new(p);
    publish_state(&d);
    drop(d);
    *RTC.lock_irqsave() = None;
    RTC_WRITTEN_NS.store(NEVER, Ordering::Relaxed);
    TAI_OWED.store(false, Ordering::Relaxed);
}

/// Trust the samples of `source` in the test discipline.
#[cfg(test)]
pub fn __clock_trust_for_tests(source: u32) -> bool {
    DISC.lock_irqsave().trust(source)
}

/// Does the signed topology pin a PTP master? Without one the pinned label
/// is a source like any other.
fn masters_pinned() -> bool {
    azos_topology::get().is_some_and(|t| t.clock().pins_masters())
}

/// The earliest wall clock a reference may step to, unix seconds; it only rises.
pub fn raise_floor(unix_secs: u64) {
    DISC.lock_irqsave().raise_floor(unix_secs.saturating_mul(1_000_000_000));
}

/// Monotonic nanoseconds, the clock the discipline and the SNTP exchange share.
fn mono_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

/// The `[clock]` row's TAI-UTC table, `(utc_secs, tai_offset)` oldest first.
fn leaps<'a>(topology: Option<&'a Topology<'_>>) -> impl Iterator<Item = (u64, u16)> + 'a {
    topology.map_or(&[][..], |t| t.clock().leaps()).iter().map(|l| (l.utc_secs, l.tai_offset))
}

/// The topology is in: a clock seeded before it gets TAI from its table. REAL
/// and the rate do not move. Boot, once, before any task.
pub fn topology_installed(topology: Installed) {
    let d = DISC.lock_irqsave();
    if tai_owed() {
        azos_mm::vdso::vdso_step_wall(mono_ns, 0, d.rate_ppb(), leaps(Some(&*topology)));
        TAI_OWED.store(false, Ordering::Release);
    }
}

/// Does TAI still wait for the topology's table?
pub fn tai_owed() -> bool {
    TAI_OWED.load(Ordering::Acquire)
}

/// TAI minus monotonic at `mono_ns`, for the stamp of a record. `None` while TAI reads as UTC for want of the table.
pub fn record_tai_offset(mono_ns: u64) -> Option<u64> {
    (!tai_owed()).then(|| azos_mm::vdso::clock_offsets().tai_offset(mono_ns))
}

/// What [`tick`] reads without the lock, after every change of the
/// discipline. The caller holds it.
fn publish_state(d: &Discipline) {
    azos_time::set_clock_ramp_end(azos_abi::time::ns_to_ticks_ceil(d.ramp_end_ns(), azos_time::TIMER_FREQ));
}

/// Bring the phase up to the monotonic time `now`; a ramp that ended by then
/// publishes the rate that follows it. The caller holds the discipline.
fn advance(d: &mut Discipline, now: u64) {
    if d.tick(now) {
        azos_mm::vdso::vdso_set_rate(mono_ns, d.rate_ppb());
    }
}

/// End a ramp whose time has come. From the timer interrupt, on every hart.
pub fn tick() {
    let end = azos_time::clock_ramp_end();
    if end == 0 || azos_time::now() < end {
        return;
    }
    let Some(mut d) = DISC.try_lock_irqsave() else { return };
    advance(&mut d, mono_ns());
    publish_state(&d);
}

/// Take a measurement. `measure` gets the real offset (wall minus monotonic,
/// ns) the page publishes for now, with any ramp that ended before it already
/// applied, so an offset computed from it is against the clock the discipline
/// steers; it returns `(offset_ns, delay_ns)`.
fn feed(measure: impl FnOnce(u64) -> (i64, u64), source: u32) -> Verdict {
    let now = mono_ns();
    let pinned = masters_pinned();
    let (verdict, cause) = {
        let mut d = DISC.lock_irqsave();
        if pinned || cfg!(feature = "pinned-label-self-trusted-canary") {
            d.trust(clockdisc::source::PTP_PINNED);
        }
        advance(&mut d, now);
        let real = azos_mm::vdso::clock_offsets().real_offset(now);
        let (offset, delay) = measure(real);
        let v = d.sample(now, now.saturating_add(real), offset, delay, source);
        publish(&mut d, now, &v);
        (v, d.cause())
    };
    finish(&verdict, cause, source != clockdisc::source::GNSS);
    verdict
}

/// Put what the discipline decided on the page and publish what the timer
/// reads. The page follows the discipline under its lock: no ramp ends
/// between the verdict and the step.
fn publish(d: &mut Discipline, now: u64, v: &Verdict) {
    match *v {
        Verdict::Stepped { delta_ns, .. } => azos_mm::vdso::vdso_step_wall(|| now, delta_ns, d.rate_ppb(), leaps(azos_topology::get())),
        // The new rate starts at the live counter; TAI is re-derived too.
        Verdict::Slewed => azos_mm::vdso::vdso_step_wall(mono_ns, 0, d.rate_ppb(), leaps(azos_topology::get())),
        Verdict::Filtered | Verdict::Refused { .. } => {}
    }
    publish_state(d);
}

/// After the lock: the record of a step made or refused, and with `keep` the chip behind a step. A receiver's step is not
/// kept: the time a boot starts from counts as another source's, and a forged one would come back as that.
fn finish(v: &Verdict, cause: Cause, keep: bool) {
    record(v, cause);
    if keep && matches!(v, Verdict::Stepped { .. }) {
        persist_wall();
    }
    wall_stepped(v);
}

/// A step that moved the wall clock reaches the port timers that follow it, with no clock lock held.
fn wall_stepped(v: &Verdict) {
    if matches!(v, Verdict::Stepped { delta_ns, .. } if *delta_ns != 0) {
        azos_ipc::port::port_clock_stepped(&azos_mm::vdso::clock_offsets(), azos_abi::time::ClockId::KIND_REAL);
    }
}

/// Set the wall clock to `unix_secs` from the real-time clock, once at boot,
/// before any reference. Only a clock nothing has set is seeded (`false`
/// otherwise). The step is recorded like any other
/// (`Rule::ClockStep`, `Admit`, limit 0: it has none). Before the topology is
/// installed TAI reads as UTC; [`topology_installed`] corrects it.
pub fn seed_wall(unix_secs: u64) -> bool {
    seed_wall_with(unix_secs, azos_topology::peek())
}

pub(crate) fn seed_wall_with(unix_secs: u64, topology: Option<&Topology<'_>>) -> bool {
    let Some(target) = unix_secs.checked_mul(1_000_000_000).and_then(|ns| i64::try_from(ns).ok()) else {
        return false;
    };
    let now = mono_ns();
    let delta = {
        let mut d = DISC.lock_irqsave();
        if !d.seed() {
            return false;
        }
        publish_state(&d);
        let wall = now.saturating_add(azos_mm::vdso::clock_offsets().real_offset(now));
        let delta = target.saturating_sub(i64::try_from(wall).unwrap_or(i64::MAX));
        TAI_OWED.store(topology.is_none(), Ordering::Relaxed);
        azos_mm::vdso::vdso_step_wall(|| now, delta, d.rate_ppb(), leaps(topology));
        delta
    };
    let stepped = Verdict::Stepped { delta_ns: delta, limit_ns: 0 };
    record(&stepped, Cause::Source);
    wall_stepped(&stepped);
    true
}

/// Claim the right to write the chip now: one write per `RTC_WRITEBACK_MIN_S`.
fn rtc_write_due(now: u64) -> bool {
    if cfg!(feature = "rtc-writeback-every-step-canary") {
        return true;
    }
    let min = azos_limits::RTC_WRITEBACK_MIN_S as u64 * 1_000_000_000;
    RTC_WRITTEN_NS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |last| {
            (last == NEVER || now.saturating_sub(last) >= min).then_some(now)
        })
        .is_ok()
}

/// Write the wall clock into the real-time clock, so the next boot starts
/// from it. After a step; a failure is a line, not an error: the wall clock
/// is right, only its backup is not. Two steps closer than
/// `RTC_WRITEBACK_MIN_S` write once.
fn persist_wall() {
    let Some(host) = rtc() else { return };
    let now = mono_ns();
    if !rtc_write_due(now) {
        return;
    }
    let wall = now.saturating_add(azos_mm::vdso::clock_offsets().real_offset(now));
    if let Err(e) = host.set(wall / 1_000_000_000, 0) {
        azos_records::kwarn!("[RTC] the wall clock was not written back: {:?}", e);
    }
}

/// The `Rule::ClockStep` record of a step made or refused; none for anything
/// else. The first number is the clock in its low 32 bits and the [`Cause`]
/// in the bits above.
fn record(v: &Verdict, cause: Cause) {
    let (dec, delta, limit) = match *v {
        Verdict::Stepped { delta_ns, limit_ns } => (Decision::Admit, delta_ns, limit_ns),
        Verdict::Refused { delta_ns, limit_ns } => (Decision::Refuse, delta_ns, limit_ns),
        Verdict::Slewed | Verdict::Filtered => return,
    };
    let clock = ClockId::REAL.raw();
    azos_decision::record(Rule::ClockStep, dec, clock, [clock as u64 | (cause as u64) << 32, delta.unsigned_abs(), limit as u64]);
}

/// A completed SNTP exchange (`azos_net::ntp::set_exchange_sink`).
pub fn ntp_exchange(ex: &azos_net::ntp::Exchange) {
    feed(|real| ex.measure(real), clockdisc::source::NTP);
}

/// The time a satellite receiver gave: `utc_ns` (unix nanoseconds) arrived at `at_ns` of the monotonic clock, at most
/// `late_ns` after the instant it names.
pub fn gnss_time(utc_ns: u64, at_ns: u64, late_ns: u64) -> Verdict {
    let offset = |real: u64| {
        let ours = at_ns.saturating_add(real);
        i64::try_from(utc_ns as i128 - ours as i128).unwrap_or(if utc_ns > ours { i64::MAX } else { i64::MIN })
    };
    feed(|real| (offset(real), late_ns), clockdisc::source::GNSS)
}

/// How the discipline stands now: the phase is brought up to date first.
pub fn status() -> ClockStatus {
    let now = mono_ns();
    let s = {
        let mut d = DISC.lock_irqsave();
        advance(&mut d, now);
        publish_state(&d);
        d.snapshot()
    };
    ClockStatus {
        state: match s.state {
            State::Seeded => STATE_SEEDED,
            State::Unset => STATE_UNSET,
            State::Synced => STATE_SYNCED,
        },
        source: s.source,
        freq_ppb: s.freq_ppb,
        phase_ns: s.phase_ns,
        steps: s.steps,
        rejected: s.rejected,
    }
}

/// The answer for a chip that did not give or take the time.
fn rtc_outcome(e: RtcFault) -> u32 {
    match e {
        RtcFault::Lost => outcome::NOT_READY,
        RtcFault::Bus => outcome::FAULT,
        RtcFault::Range => outcome::BAD_ARGUMENT,
        RtcFault::Refused => outcome::REFUSED,
    }
}

/// The `Clock` interface served for one caller.
pub struct Server(pub Caller);

const _: () = assert!(SOURCE_NTP == clockdisc::source::NTP && SOURCE_PTP == clockdisc::source::PTP);
const _: () = assert!(SOURCE_PTP_PINNED == clockdisc::source::PTP_PINNED);
const _: () = assert!(SOURCE_GNSS == clockdisc::source::GNSS);

/// A source a capability may carry: a receiver is the kernel's own, and the roles are no sources.
const fn is_source(id: u32) -> bool {
    matches!(id, SOURCE_NTP | SOURCE_PTP | SOURCE_PTP_PINNED)
}
const _: () = assert!(!is_source(ROLE_RTC) && !is_source(ROLE_STEP) && ROLE_STEP != ROLE_RTC);

impl azos_devif::Clock for Server {
    /// In order: the right (`WRITE`: the call moves time, and containment
    /// refuses it); the badge, which must name a source (`DENIED`); the
    /// argument, which must name a source (`BAD_ARGUMENT`) and the badge's
    /// (`DENIED`); then the discipline decides. The sample is credited to the
    /// badge: the argument is the caller's word, the badge the topology's.
    fn sample(&mut self, offset_ns: i64, delay_ns: u64, source: u32) -> Out<u32> {
        if let Err(refused) = self.0.gate::<u32>(CapPerms::WRITE) {
            return refused;
        }
        let badge = self.0.badge;
        if !is_source(badge) {
            return Out::err(outcome::DENIED);
        }
        if !is_source(source) {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if source != badge && !cfg!(feature = "clock-source-from-caller-canary") {
            return Out::err(outcome::DENIED);
        }
        let credited = if cfg!(feature = "clock-source-from-caller-canary") { source } else { badge };
        match feed(|_| (offset_ns, delay_ns), credited) {
            Verdict::Slewed => Out::ok(SLEWED),
            Verdict::Stepped { .. } => Out::ok(STEPPED),
            Verdict::Filtered => Out::ok(FILTERED),
            Verdict::Refused { .. } => Out::err(outcome::REFUSED),
        }
    }

    fn status(&self) -> Out<ClockStatus> {
        if let Err(refused) = self.0.gate::<ClockStatus>(CapPerms::READ) {
            return refused;
        }
        Out::ok(status())
    }

    /// In order: the right (`READ`), the chip, then its answer.
    fn rtc_read(&self) -> Out<u64> {
        if let Err(refused) = self.0.gate::<u64>(CapPerms::READ) {
            return refused;
        }
        let Some(host) = rtc() else { return Out::err(outcome::NO_RESOURCE) };
        match host.read() {
            Ok(secs) => Out::ok(secs),
            Err(e) => Out::err(rtc_outcome(e)),
        }
    }

    /// In order: the right (`WRITE`: the RTC is what the next boot believes,
    /// and containment refuses it); the badge, which must be `clock.rtc`
    /// (`DENIED`: a sampler's `WRITE` moves time only through the discipline,
    /// and the operator's step is another badge); the chip; the write rate
    /// (`BUSY` inside `RTC_WRITEBACK_MIN_S` of the last write, a step's
    /// included). The host writes the effect record before the chip.
    fn rtc_set(&mut self, unix_secs: u64) -> Out<()> {
        if let Err(refused) = self.0.gate::<()>(CapPerms::WRITE) {
            return refused;
        }
        if self.0.badge != ROLE_RTC && !cfg!(feature = "rtc-set-with-sample-right-canary") {
            return Out::err(outcome::DENIED);
        }
        let Some(host) = rtc() else { return Out::err(outcome::NO_RESOURCE) };
        if !rtc_write_due(mono_ns()) {
            return Out::err(outcome::BUSY);
        }
        match host.set(unix_secs, self.0.tid) {
            Ok(()) => Out::ok(()),
            Err(e) => Out::err(rtc_outcome(e)),
        }
    }

    /// In order: the right (`WRITE`: the call moves time); the badge, which
    /// must be `clock.step` (`DENIED`); the time, which must fit the clock
    /// (`BAD_ARGUMENT`). The clock jumps to `unix_secs` whatever the window
    /// and the floor say; the step is recorded with the operator as its
    /// cause, and written back to the chip like any step.
    fn operator_step(&mut self, unix_secs: u64) -> Out<u32> {
        if let Err(refused) = self.0.gate::<u32>(CapPerms::WRITE) {
            return refused;
        }
        if self.0.badge != ROLE_STEP {
            return Out::err(outcome::DENIED);
        }
        let Some(target) = unix_secs.checked_mul(1_000_000_000).and_then(|ns| i64::try_from(ns).ok()) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        let now = mono_ns();
        let verdict = {
            let mut d = DISC.lock_irqsave();
            advance(&mut d, now);
            let wall = now.saturating_add(azos_mm::vdso::clock_offsets().real_offset(now));
            let delta = target.saturating_sub(i64::try_from(wall).unwrap_or(i64::MAX));
            let v = d.operator_step(now, delta);
            publish(&mut d, now, &v);
            v
        };
        finish(&verdict, Cause::Operator, true);
        Out::ok(STEPPED)
    }
}
