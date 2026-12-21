// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Energy row (`energy-smoke`): the fake two-domain model, one `[ENERGY]` verdict per check. Under `-icount shift=0` a printed nanosecond is one instruction.
//! Canary `energy-model-canary` (boot does not read the topology's model): FAIL.
//! Canary `energy-validate-canary` (validation accepts everything): FAIL.
//! Canaries `energy-util-canary` (dispatch records the task as not running: busy reads 0) and
//! `energy-switchout-canary` (switch-out leaves it running: it still reads busy after sleeping): FAIL.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};
use azos_energy::{EnergyMode, ModelFault, ModelSource, Seams};
use azos_sched::{task_block_outcome, BlockOutcome, WaitReason};

const CTL_PRIO: u32 = 14;
const BUSY_PRIO: u32 = 18;
const BUSY_MS: u64 = 300;
const IDLE_MS: u64 = 200;
/// Whole window of compute, minus the other tasks on that CPU, on a scale of 1024.
const BUSY_MIN: u32 = 800;
/// Four empty windows read 0. 200 ms is six PELT half-lives.
const IDLE_MAX: u32 = 50;
const COST_CALLS: u32 = 10_000;

/// `FAKE_ENERGY_MODEL` with no idle states and the big domain's third OPP at 250 mW, under the second's 300 mW. Power must rise with frequency, so this OPP is the refusal.
const INVALID_MODEL: &[u8] = br#"
[energy]
mode = "performance"

[energy.domain.little]
cpus = 1
opps = [
  { freq_khz = 400000, capacity = 160, power_mw = 30 },
  { freq_khz = 800000, capacity = 320, power_mw = 90 },
  { freq_khz = 1200000, capacity = 480, power_mw = 190 },
]

[energy.domain.big]
cpus = 2
opps = [ { freq_khz = 500000, capacity = 256, power_mw = 120 }, { freq_khz = 1000000, capacity = 512, power_mw = 300 },
  { freq_khz = 1500000, capacity = 768, power_mw = 250 },
  { freq_khz = 2000000, capacity = 1024, power_mw = 1100 } ]
"#;

static BUSY_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static BUSY_DONE: AtomicBool = AtomicBool::new(false);
static BUSY_END: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn ms(ms: u64) -> u64 {
    TIMER_FREQ.saturating_mul(ms) / 1_000
}
fn ns(t: u64) -> u64 {
    ((t as u128) * 1_000_000_000u128 / TIMER_FREQ.max(1) as u128) as u64
}
fn isa() -> &'static str {
    if cfg!(target_arch = "riscv64") { "riscv64" } else { "aarch64" }
}
fn block_until(deadline: u64) {
    while now() < deadline {
        if task_block_outcome(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
            while now() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}
fn self_idx() -> usize {
    azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX)
}

pub fn spawn() {
    azos_sched::task_create_affinity("energy-ctl", ctl_task, 0, CTL_PRIO, 0);
    kprintln!("[ENERGY] created energy-ctl on cpu 0");
}

fn busy_task(_: usize) {
    BUSY_IDX.store(self_idx(), Ordering::Release);
    let end = now() + ms(BUSY_MS);
    while now() < end {
        core::hint::spin_loop();
    }
    BUSY_END.store(now(), Ordering::Release);
    BUSY_DONE.store(true, Ordering::Release);
    loop {
        block_until(now() + ms(10_000));
    }
}

fn check_model() {
    let m = azos_sched::energy::model();
    let d = m.domains();
    let shape_ok = m.source == ModelSource::Topology
        && d.len() == 2
        && d[0].cpus == 0b01
        && d[1].cpus == 0b10
        && d[0].opps().len() == 3
        && d[1].opps().len() == 4
        && d[0].idle_states().len() == 2
        && d[1].idle_states().len() == if cfg!(feature = "energy-gov-smoke") { 2 } else { 1 }
        && d[1].max_capacity() == 1024
        && d[0].idle_states()[1].name() == b"retention";
    // `energy-gov-smoke` opts into E3/E4 and declares WCET reference clocks. Otherwise the mode is performance and the seams are `Seams::TODAY`.
    #[cfg(not(feature = "energy-gov-smoke"))]
    let (want_mode, want_seams, wref_ok) = (EnergyMode::Performance, Seams::TODAY, d.iter().all(|x| x.wcet_ref_khz == 0));
    #[cfg(feature = "energy-gov-smoke")]
    let (want_mode, want_seams, wref_ok) = (
        EnergyMode::Balanced,
        Seams {
            placement: azos_energy::Placement::Legacy,
            governor: azos_energy::Governor::DeadlineFloor,
            idle: azos_energy::IdleGovernor::Teo,
        },
        d.len() == 2 && d[0].wcet_ref_khz == 800_000 && d[1].wcet_ref_khz == 1_000_000,
    );
    let mode_ok = azos_sched::energy::mode() == want_mode;
    let seams_ok = azos_sched::energy::seams() == want_seams && wref_ok;
    let verdict = if shape_ok && mode_ok && seams_ok { "PASS" } else { "FAIL" };
    kprintln!(
        "[ENERGY] model {} {} source={} domains={} opps={} mode={} seams={:?} expected={}",
        verdict, isa(), m.source.as_str(), d.len(), m.opp_count(),
        azos_sched::energy::mode().as_str(), azos_sched::energy::seams(), seams_ok,
    );
}

fn check_refuse(num_cpus: usize) {
    let spec = match azos_topology::parser::parse_energy(INVALID_MODEL) {
        Ok(s) => s,
        Err(e) => {
            kprintln!("[ENERGY] refuse FAIL {} the invalid model did not even parse: {:?}", isa(), e);
            return;
        }
    };
    let (m, r) = azos_energy::resolve(&spec.model, None, None, None, num_cpus);
    let want = Some(ModelFault::PowerNotIncreasing { domain: 1, opp: 2 });
    if r.topology_fault == want && m.source == ModelSource::None && m.domains().is_empty() {
        kprintln!("[ENERGY] refuse PASS {} fault={:?} model=none", isa(), r.topology_fault);
    } else {
        kprintln!(
            "[ENERGY] refuse FAIL {} fault={:?} model={} domains={}",
            isa(), r.topology_fault, m.source.as_str(), m.domains().len(),
        );
    }
}

fn check_util() {
    let start = now();
    azos_sched::task_create_affinity("energy-busy", busy_task, 0, BUSY_PRIO, 1);
    let deadline = start + ms(BUSY_MS * 20);
    while !BUSY_DONE.load(Ordering::Acquire) && now() < deadline {
        block_until(now() + ms(5));
    }
    let idx = BUSY_IDX.load(Ordering::Acquire);
    if !BUSY_DONE.load(Ordering::Acquire) || idx == usize::MAX {
        kprintln!("[ENERGY] util FAIL {} the busy task did not finish", isa());
        return;
    }
    let busy = azos_sched::energy::task_util(idx);
    let cpu1 = azos_sched::energy::cpu_util(1);
    let end = BUSY_END.load(Ordering::Acquire);
    block_until(end + ms(IDLE_MS));
    let idle = azos_sched::energy::task_util(idx);
    let ok = busy >= BUSY_MIN && cpu1 >= BUSY_MIN && idle <= IDLE_MAX;
    kprintln!(
        "[ENERGY] util {} {} busy={} cpu1={} after_{}ms_idle={} (need >= {} / >= {} / <= {})",
        if ok { "PASS" } else { "FAIL" }, isa(), busy, cpu1, IDLE_MS, idle, BUSY_MIN, BUSY_MIN, IDLE_MAX,
    );
}

fn ctl_task(_: usize) {
    // Let boot settle (the robot tasks' own start-up bursts).
    block_until(now() + ms(500));
    let num_cpus = azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire);
    check_model();
    check_refuse(num_cpus);
    check_util();
    #[cfg(feature = "energy-gov-smoke")]
    gov::check();
    let me = self_idx();
    let sw = azos_sched::energy::probe_switch_cost(0, me, COST_CALLS);
    let tk = azos_sched::energy::probe_tick_cost(0, me, COST_CALLS);
    kprintln!(
        "[ENERGY] cost {} switch_hook={} ns/call tick_hook={} ns/call (x{}; instructions under -icount shift=0)",
        isa(), ns(sw) / COST_CALLS as u64, ns(tk) / COST_CALLS as u64, COST_CALLS,
    );
    kprintln!("[ENERGY] done {}", isa());
    loop {
        block_until(now() + ms(10_000));
    }
}

/// Balanced model (`energy-gov-smoke`). CPU 0 is little (OPPs 160/320/480, WCET floor OPP 1 at 800 MHz). CPU 1 is big (256/512/768/1024, floor OPP 1 at 1 GHz, idle `wfi` and `retention`: exit 120 us, residency 500 us).
/// Checks run on CPU 1, quiet at boot (on aarch64 `behavior` keeps CPU 0 busy). QEMU models no clock and no idle power, so these see decisions only.
/// Quiet, the big domain stays on its WCET floor (I6). A burst drives it to the top. Density 0.6 raises it to OPP 2 (0.6 × 1024 × 1.2 = 737 > 512, I1), and release returns it to the floor. No sampled OPP goes under its floor.
/// Quiet, CPU 1 picks `retention` at least once. A 100 us deadline is under the 120 us exit, so it never does, and slack limits some choices (I3). No choice exceeds the slack.
#[cfg(feature = "energy-gov-smoke")]
mod gov {
    use super::*;
    use core::sync::atomic::AtomicU8;
    use azos_sched::energy::{domain_opp, gov_stats, idle_stats};

    const CPU: usize = 1;
    static RT_STATE: AtomicU8 = AtomicU8::new(0); // 0 pending, 1 reserved, 2 refused
    static RT_STOP: AtomicBool = AtomicBool::new(false);
    static BURST_DONE: AtomicBool = AtomicBool::new(false);
    static MIN_OPP: [AtomicU8; 2] = [AtomicU8::new(u8::MAX), AtomicU8::new(u8::MAX)];

    fn rt_task(_: usize) {
        let me = self_idx();
        let r = azos_sched::rt::Reservation {
            runtime_us: 60, period_us: 1_000, deadline_us: 100, cpu_mask: 1 << CPU, band: false,
            level: BUSY_PRIO,
        };
        match azos_sched::rt::reserve(me, r) {
            Ok(_) => RT_STATE.store(1, Ordering::Release),
            Err(e) => {
                kprintln!("[ENERGY] gov: reservation refused: {}", e.name());
                RT_STATE.store(2, Ordering::Release);
            }
        }
        while !RT_STOP.load(Ordering::Acquire) {
            block_until(now() + ms(5));
        }
        azos_sched::task_exit();
    }

    fn burst_task(_: usize) {
        let end = now() + ms(100);
        while now() < end {
            core::hint::spin_loop();
        }
        BURST_DONE.store(true, Ordering::Release);
        azos_sched::task_exit();
    }

    /// Highest big-domain OPP seen while sleeping `ms_` in 5 ms steps and sampling both domains.
    fn watch(ms_: u64) -> u8 {
        let end = now() + ms(ms_);
        let mut hi = 0;
        while now() < end {
            block_until(now() + ms(5));
            for d in 0..2 {
                let o = domain_opp(d);
                if o != azos_sched::energy::OPP_BOOT {
                    MIN_OPP[d].fetch_min(o, Ordering::Relaxed);
                }
            }
            hi = hi.max(domain_opp(CPU));
        }
        hi
    }

    pub(super) fn check() {
        // Quiet: the util check's busy task has ended.
        watch(150);
        let quiet = domain_opp(CPU);
        let quiet_util = azos_sched::energy::cpu_util_at(CPU, now());
        let i0 = idle_stats(CPU);
        watch(200);
        let i1 = idle_stats(CPU);
        let quiet_ret = i1.picks[1] - i0.picks[1];

        let before = domain_opp(CPU);
        azos_sched::task_create_affinity("energy-burst", burst_task, 0, BUSY_PRIO, CPU as i8);
        let mut busy_max = 0;
        let give_up = now() + ms(2_000);
        while !BURST_DONE.load(Ordering::Acquire) && now() < give_up {
            busy_max = busy_max.max(watch(5));
        }
        watch(150);

        azos_sched::task_create_affinity("energy-rt", rt_task, 0, BUSY_PRIO, CPU as i8);
        let give_up = now() + ms(1_000);
        while RT_STATE.load(Ordering::Acquire) == 0 && now() < give_up {
            block_until(now() + ms(5));
        }
        let reserved = RT_STATE.load(Ordering::Acquire) == 1;
        watch(100);
        let with_rt = domain_opp(CPU);
        let r0 = idle_stats(CPU);
        watch(200);
        let r1 = idle_stats(CPU);
        let rt_ret = r1.picks[1] - r0.picks[1];
        let rt_slack = r1.by_slack - r0.by_slack;
        RT_STOP.store(true, Ordering::Release);
        watch(100);
        let released = domain_opp(CPU);
        let g = gov_stats();
        let mins = (MIN_OPP[0].load(Ordering::Relaxed), MIN_OPP[1].load(Ordering::Relaxed));

        let gov_ok = quiet == 1 && before == 1 && busy_max == 3 && reserved && with_rt == 2
            && released == 1 && mins.0 >= 1 && mins.1 >= 1 && g.why[1] > 0 && g.why[2] > 0;
        kprintln!(
            "[ENERGY] gov {} {} big_quiet={} (util {}) big_before_burst={} big_burst_max={} rt_reserved={} \
             big_with_rt={} big_after_release={} min_opp_little/big={}/{} evals={} changes={} \
             why(schedutil/deadline/wcet)={}/{}/{} (need 1, 1, 3, true, 2, 1, >=1/>=1; \
             decisions recorded; a clock moves only through THERMAL)",
            if gov_ok { "PASS" } else { "FAIL" }, isa(), quiet, quiet_util, before, busy_max, reserved,
            with_rt, released, mins.0, mins.1, g.evals, g.changes, g.why[0], g.why[1], g.why[2],
        );
        let idle_ok = quiet_ret > 0 && reserved && rt_ret == 0 && rt_slack > 0 && r1.i3_violations == 0;
        kprintln!(
            "[ENERGY] idle {} {} cpu1_retention_quiet={} cpu1_retention_with_rt={} rt_slack_limited={} \
             i3_violations={} history_limited={} intercepts={} picks_cpu1={:?} \
             (need >0, 0, >0, 0; every state entered as wfi)",
            if idle_ok { "PASS" } else { "FAIL" }, isa(), quiet_ret, rt_ret, rt_slack,
            r1.i3_violations, r1.by_history, r1.intercepts, r1.picks,
        );
    }
}
