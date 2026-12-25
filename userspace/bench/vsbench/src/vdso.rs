// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! vDSO lanes: vDSO against syscall, random bytes, the task page, the periodic timer and the idle wake-ups.
use crate::bench_core::{batch, Abi, Vdso, Random, draws_differ, N_RANDOM_16, N_RANDOM_4K, RANDOM_4K, N_VDSO};
use crate::{put_u, report, fail_line};

/// Same operation by vDSO and by syscall. Read `vdso / syscall` within one kernel: it cancels the trap. A missing path is reported (Linux serves `getcpu` from the vDSO and AzOS does not).
pub(crate) fn vdso_lanes(abi: &(impl Abi + Vdso), floor_ns: u64) {
    if !abi.vdso_ready() {
        // No number. Falling back to the syscall would measure a trap and label it vDSO.
        abi.write(b"[VSBENCH] vdso: unavailable, no numbers\n");
        return;
    }

    // On RISC-V `rdtime` is a user instruction. Both kernels enable `scounteren.TM`, so this is the same code on both sides: the floor the other two paths are read against.
    let t_r = batch(N_VDSO, || { core::hint::black_box(crate::bench_core::rdtime()); });
    report(abi, b"clock  [rdtm]", t_r, N_VDSO, floor_ns);

    let t_v = batch(N_VDSO, || { core::hint::black_box(abi.clock_vdso()); });
    report(abi, b"clock  [vdso]", t_v, N_VDSO, floor_ns);
    let t_s = batch(N_VDSO, || { core::hint::black_box(abi.clock_syscall()); });
    report(abi, b"clock  [call]", t_s, N_VDSO, floor_ns);

    match (abi.cpu_vdso(), abi.cpu_syscall()) {
        (Some(_), Some(_)) => {
            let c_v = batch(N_VDSO, || { core::hint::black_box(abi.cpu_vdso()); });
            report(abi, b"getcpu [vdso]", c_v, N_VDSO, floor_ns);
            let c_s = batch(N_VDSO, || { core::hint::black_box(abi.cpu_syscall()); });
            report(abi, b"getcpu [call]", c_s, N_VDSO, floor_ns);
        }
        _ => abi.write(b"[VSBENCH] getcpu: this kernel offers it by neither path\n"),
    }
}

/// `getrandom` for 16 B and for 4 KiB. AzOS draws 48 B per call to its entropy endpoint, so its 4 KiB lane is 86 calls; Linux is one syscall.
pub(crate) fn random_lanes(abi: &(impl Abi + Random), floor_ns: u64) {
    if !abi.random_open() {
        abi.write(b"[VSBENCH] getrandom: unavailable, no numbers\n");
        return;
    }
    measure_random(abi, floor_ns, [b"getrandom-16", b"getrandom-4k"], |buf| abi.random(buf));
}

pub(crate) fn measure_random(abi: &impl Abi, floor_ns: u64, labels: [&[u8]; 2],
                             mut draw: impl FnMut(&mut [u8]) -> bool) {
    let mut buffer = [0u8; RANDOM_4K];
    for (label, size, samples) in [(labels[0], 16, N_RANDOM_16), (labels[1], RANDOM_4K, N_RANDOM_4K)] {
        let buf = &mut buffer[..size];
        let mut tail = [0u8; 16];
        // Check the end of the buffer so a short fill cannot pass.
        let offset = size - tail.len();
        buf.fill(0);
        if !draw(buf) {
            fail_line(abi, label, -1);
            continue;
        }
        tail.copy_from_slice(&buf[offset..]);
        buf.fill(0);
        if !(draw(buf) && draws_differ(&tail, &buf[offset..])) {
            fail_line(abi, label, -1);
            continue;
        }
        let mut complete = true;
        let ticks = batch(samples, || { complete &= draw(core::hint::black_box(&mut *buf)); });
        if complete {
            report(abi, label, ticks, samples, floor_ns);
        } else {
            fail_line(abi, label, -1);
        }
    }
}

#[cfg(feature = "azos")]
pub(crate) const SENSOR_ENCODER: u32 = 2;
#[cfg(feature = "azos")]
const SENSOR_ODOM: u32 = 1;
/// Spins for one timer-interrupt publication: several 100 Hz ticks under `-icount`, seconds of wall time on hardware. Hitting the bound means the publisher is not running.
#[cfg(feature = "azos")]
const VDSO_PUBLISH_SPINS: u64 = 20_000_000;

/// The task vDSO page: a held sensor against the endpoint `read`, and the page's counters against `DOMAIN_TASKINFO`.
/// Canaries run before any number is taken, each printing `FAIL rc=` only when broken. Authority: a null handle (no sensor endpoint) is refused. Scope: odometry, which this task did not bind, never appears, before or after another bind. Publication: the page names this task, and it carries the bound sensor whenever the endpoint has a reading of it.
#[cfg(feature = "azos")]
pub(crate) fn vdso_task_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;
    let page = match sys::vdso_task_map() {
        Ok(page) => page,
        Err(e) => { fail_line(abi, b"vdso-task map", -(e.code() as i64)); return; }
    };
    if !wait_publish(&page, 0) { fail_line(abi, b"vdso-task page never published", -2); return; }
    match page.counters() {
        c if sys::domain::task_id().is_ok_and(|t| t.raw() == c.owner_tid) && c.publishes > 0 => {
            abi.write(b"[VSBENCH] vdso-task page: publishes=");
            put_u(abi, c.publishes);
            abi.write(b" cpu_time_ticks=");
            put_u(abi, c.cpu_time);
            abi.write(b" sw_vol=");
            put_u(abi, c.switches_voluntary);
            abi.write(b" sw_pre=");
            put_u(abi, c.switches_preempted);
            abi.write(b" ready_site=");
            put_u(abi, c.last_ready_site as u64);
            abi.write(b"\n");
        }
        c => fail_line(abi, b"vdso-task page owner/publishes", c.owner_tid as i64),
    }
    let t_cv = batch(N_VDSO, || { core::hint::black_box(page.counters()); });
    report(abi, b"taskinfo [vdso]", t_cv, N_VDSO, floor_ns);
    let t_cs = batch(N_VDSO, || { core::hint::black_box(abi.ctx_switches()); });
    report(abi, b"taskinfo [call]", t_cs, N_VDSO, floor_ns);
    sensor_lanes(abi, &page, floor_ns);
}

/// Waits for a publication of the timer interrupt past number `past`. `false`: the publisher is not running.
#[cfg(feature = "azos")]
fn wait_publish(page: &azos_libsys::TaskPage, past: u64) -> bool {
    for _ in 0..VDSO_PUBLISH_SPINS {
        if page.counters().publishes > past { return true; }
        core::hint::spin_loop();
    }
    false
}

/// `sensor-read-vdso` and `sensor-read-call`. The odometry task acquires the encoder, so a kernel that parks its tasks has no reading and gives no number.
#[cfg(feature = "azos")]
fn sensor_lanes(abi: &impl Abi, page: &azos_libsys::TaskPage, floor_ns: u64) {
    use azos_libsys as sys;
    let Some(cap) = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_ENCODER) else {
        fail_line(abi, b"sensor-read-vdso sensor endpoint lookup", -2);
        return;
    };
    let mut buf = [0u8; 32];

    // Canary: authority.
    if sys::dev::sensor_bind_vdso(0).is_ok() {
        fail_line(abi, b"vdso-sensor bind accepted a handle that names no sensor", 0);
    }
    // Canary: scope. The page was published at least once, so an unmasked publisher would have written by now.
    if page.sensor(SENSOR_ENCODER, &mut buf).is_some()
        || page.sensor(SENSOR_ODOM, &mut buf).is_some()
    {
        fail_line(abi, b"vdso-sensor data visible before any bind", -1);
    }
    if sys::dev::sensor_bind_vdso(cap) != Ok(true) {
        fail_line(abi, b"vdso-sensor bind encoder", -1);
        return;
    }
    // Canary: publication of the bound sensor, and still nothing for the unbound one after a publication that saw the bind.
    if !wait_publish(page, page.counters().publishes) { fail_line(abi, b"vdso-task page stopped", -2); return; }
    if page.sensor(SENSOR_ODOM, &mut buf).is_some() {
        fail_line(abi, b"vdso-sensor odometry visible without a bind", -3);
    }
    if page.sensor(SENSOR_ENCODER, &mut buf).is_none() {
        // The endpoint reads the stream the page is copied from: a reading here and none there is a lost publication.
        match sys::dev::sensor_read(cap, &mut buf) {
            Err(sys::dev::outcome::NOT_READY) => abi.write(b"[VSBENCH] sensor-read: nothing acquires the encoder on this kernel, no number\n"),
            Ok(_) => fail_line(abi, b"vdso-sensor encoder never published", -2),
            Err(c) => fail_line(abi, b"sensor-read", c as i64),
        }
        return;
    }

    // Canary: the published slot's acquisition stamp is on the reader's clock, the one its producer gave the sample: never 0, never ahead of the reader, and younger than one second.
    let mut flags = None;
    match page.sensor(SENSOR_ENCODER, &mut buf) {
        Some(v) => {
            flags = Some(v.flags);
            let now = sys::vdso_now_ns();
            if v.acq_ns == 0 || v.acq_ns > now || now - v.acq_ns >= 1_000_000_000 {
                fail_line(abi, b"vdso-sensor encoder acq_ns", v.acq_ns as i64);
            }
        }
        None => fail_line(abi, b"vdso-sensor encoder unreadable", -5),
    }
    // Canary: the reading's acquisition stamp is on the reader's clock, taken by the odometry task no later than the call and within a second before it, the encoder's 16 bytes and the flags the page carries for it.
    let mut tsbuf = [0u8; 64];
    let t0 = sys::vdso_now_ns();
    let r = sys::dev::sensor_read(cap, &mut tsbuf);
    let t1 = sys::vdso_now_ns();
    match r {
        Ok(smp) if smp.len == 16 && smp.acq_ns <= t1 && t0 - smp.acq_ns.min(t0) < 1_000_000_000 && smp.acq_ns != 0 && Some(smp.flags) == flags => {}
        Ok(smp) => fail_line(abi, b"sensor-read stamp/length/flags", smp.len as i64),
        Err(c) => fail_line(abi, b"sensor-read", c as i64),
    }

    let t_v = batch(N_VDSO, || { core::hint::black_box(page.sensor(SENSOR_ENCODER, &mut buf)); });
    report(abi, b"sensor-read-vdso", t_v, N_VDSO, floor_ns);
    let t_s = batch(N_VDSO, || { let _ = core::hint::black_box(sys::dev::sensor_read(cap, &mut buf)); });
    report(abi, b"sensor-read-call", t_s, N_VDSO, floor_ns);
}

/// Wakes `timer-periodic` records, after [`TIMER_PERIODIC_WARM`].
const TIMER_PERIODIC_N: usize = 500;
const TIMER_PERIODIC_WARM: usize = 20;
/// Period: 1 ms, rt-motor's.
const TIMER_PERIODIC_NS: u64 = 1_000_000;

/// `timer-periodic`: sleeps to absolute deadlines one period apart and records how late each wake is (`now - deadline`, ns, on the clock the sleep is defined on).
/// AzOS: `SYS_SLEEP_UNTIL` against the vDSO clock. Linux: `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` against the vDSO `clock_gettime(CLOCK_MONOTONIC)`. Not an ns/op lane (the period is the op). One line: `[VSBENCH] timer-periodic 1ms: wakes=N late_ns mean=.. p50=.. p99=.. max=.. overruns=..`. A deadline already past (the previous wake was later than a period) is an overrun: the next deadline is re-based on the clock, so one stall is not counted again.
pub(crate) fn timer_periodic_lane(abi: &(impl Abi + Vdso)) {
    let mut late = [0u64; TIMER_PERIODIC_N];
    let mut overruns = 0u64;
    let mut next = timer_now_ns(abi) + TIMER_PERIODIC_NS;
    for i in 0..TIMER_PERIODIC_WARM + TIMER_PERIODIC_N {
        timer_sleep_until_ns(next);
        let t = timer_now_ns(abi);
        if i >= TIMER_PERIODIC_WARM {
            late[i - TIMER_PERIODIC_WARM] = t.saturating_sub(next);
        }
        next += TIMER_PERIODIC_NS;
        if next <= t {
            overruns += 1;
            next = t + TIMER_PERIODIC_NS;
        }
    }
    late.sort_unstable();
    let sum: u64 = late.iter().sum();
    abi.write(b"[VSBENCH] timer-periodic 1ms: wakes=");
    put_u(abi, TIMER_PERIODIC_N as u64);
    abi.write(b" late_ns mean=");
    put_u(abi, sum / TIMER_PERIODIC_N as u64);
    abi.write(b" p50=");
    put_u(abi, late[TIMER_PERIODIC_N / 2]);
    abi.write(b" p99=");
    put_u(abi, late[TIMER_PERIODIC_N * 99 / 100]);
    abi.write(b" max=");
    put_u(abi, late[TIMER_PERIODIC_N - 1]);
    abi.write(b" overruns=");
    put_u(abi, overruns);
    abi.write(b"\n");
}

/// `idle-wakeups/s` window: a 1 Hz housekeeping timer is 30 counts in it, not a rounding step.
/// `tools/bench/vsbench_idle_gate.py` refuses a shorter window.
const IDLE_WINDOW_NS: u64 = 30_000_000_000;
/// Sleeps of one window: a wake before the deadline is slept again, a few times at most.
const IDLE_SLEEPS_MAX: u32 = 4;

/// `idle-wakeups/s`: timer interrupts on every CPU while this task sleeps through one window and nothing else of vsbench runs.
/// The count is [`Abi::timer_irqs`] before and after. Not an ns/op lane. One line:
/// `[VSBENCH] <side> idle-wakeups/s: irqs=N window_ms=M per_s_x100=R`, or `... idle-wakeups/s: unavailable`.
pub(crate) fn idle_wakeups_lane(abi: &(impl Abi + Vdso)) {
    let before = abi.timer_irqs();
    let t0 = timer_now_ns(abi);
    let deadline = t0 + IDLE_WINDOW_NS;
    let mut now = t0;
    for _ in 0..IDLE_SLEEPS_MAX {
        if now >= deadline { break; }
        timer_sleep_until_ns(deadline);
        now = timer_now_ns(abi);
    }
    let after = abi.timer_irqs();
    abi.write(b"[VSBENCH] ");
    abi.write(crate::SIDE);
    abi.write(b" idle-wakeups/s: ");
    let (Some(a), Some(b)) = (before, after) else {
        abi.write(b"unavailable\n");
        return;
    };
    let irqs = b.saturating_sub(a);
    let window_ms = (now - t0) / 1_000_000;
    abi.write(b"irqs=");
    put_u(abi, irqs);
    abi.write(b" window_ms=");
    put_u(abi, window_ms);
    abi.write(b" per_s_x100=");
    put_u(abi, irqs.saturating_mul(100_000).checked_div(window_ms).unwrap_or(0));
    abi.write(b"\n");
}

#[cfg(feature = "azos")]
pub(crate) fn timer_now_ns(_abi: &impl Vdso) -> u64 {
    azos_libsys::vdso_now_ns()
}
#[cfg(feature = "azos")]
pub(crate) fn timer_sleep_until_ns(deadline: u64) {
    let _ = azos_libsys::time::sleep_until(deadline);
}
#[cfg(feature = "linux")]
pub(crate) fn timer_now_ns(abi: &impl Vdso) -> u64 {
    if abi.vdso_ready() { abi.clock_vdso() } else { abi.clock_syscall() }
}
#[cfg(feature = "linux")]
pub(crate) fn timer_sleep_until_ns(deadline: u64) {
    crate::abi_linux::sleep_until_abs_ns(deadline);
}
