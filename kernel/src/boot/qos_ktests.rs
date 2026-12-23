// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! QEMU models no cache controller, so a partitioned row is not isolated here.

use azos_arch::Cpu;
use azos_arch_api::qos::{self, mech};
use azos_decision::{Rule, Verdict};
use azos_sched::domain;
use azos_sched::timeprot::{self, Ctx, Held, Policy};

azos_ktest::ktest! {
    fn qos_partition_not_isolated_here() {
        let c = azos_arch::ARCH.qos_controller();
        let plan = qos::Plan::new();
        plan.publish([1]);
        let iso = qos::isolation(1, c, plan.rank(1)).map_err(qos::Refusal::code);
        let ctl = (c.kind as u64) << 16 | c.alloc_max as u64;
        let run = azos_topology::boot_admission::partition_receipt(0, 1, iso, ctl, false);
        let refuse = azos_topology::boot_admission::partition_receipt(0, 1, iso, ctl, true);
        if c.isolates() {
            if cfg!(feature = "qemu") {
                return Err("QEMU models no cache controller, yet one isolates");
            }
            return if run.verdict == Verdict::Admit { Ok(()) } else { Err("an isolating controller's row is not admitted") };
        }
        if run.verdict != Verdict::Place || refuse.verdict != Verdict::Refuse {
            return Err("a row this machine cannot isolate is recorded isolated");
        }
        if !matches!(run.numbers[2], 1 | 2) {
            return Err("the record does not say no tag or no controller");
        }
        Ok(())
    }
}

azos_ktest::ktest! {
    fn tp_switch_runs_cpu_flushes() {
        let arch = &azos_arch::ARCH;
        let caps = arch.time_protect_caps();
        crate::kprintln!("[TP] flushes on this CPU: {:#x} (1 L1D, 2 branch)", caps);
        let d = domain::create().ok_or("no free Domain")?;
        let from = Held { group: d ^ 0x8000_0000, partition: 0, isolated: false };
        let to = Held { group: d, partition: 0, isolated: false };
        let ran = timeprot::protect(from, to, 0, || arch.now_ticks(), |m| arch.time_protect(m));
        let wrote = timeprot::record_once(d, from, to, ran);
        let mut found = None;
        azos_decision::for_each(|r| {
            if r.rule == Rule::TimeProtection as u8 && r.subject == d {
                found = Some((r.verdict, r.n[2]));
            }
        });
        while domain::live(d) != 0 {
            domain::leave(d);
        }
        if ran != caps & mech::L1D {
            return Err("the switch ran other flushes than the CPU has");
        }
        let want = if ran != 0 { Verdict::Admit } else { Verdict::Deny } as u8;
        if !wrote || found != Some((want, ran as u64)) {
            return Err("the protected switch's record does not name what ran");
        }
        Ok(())
    }
}

azos_ktest::ktest! {
    fn predictor_barrier_follows_cpu() {
        let arch = &azos_arch::ARCH;
        let caps = arch.time_protect_caps();
        let (a, b) = (domain::create().ok_or("no free Domain")?, domain::create().ok_or("no free Domain")?);
        let (prev, next) = (Ctx::of(a), Ctx::of(b));
        if !timeprot::needs_barrier(Policy::All, prev, next) || timeprot::needs_barrier(Policy::All, next, next) {
            return Err("the all policy does not tell two Domains from one");
        }
        let ran = timeprot::barrier(prev, next, |m| arch.time_protect_into(m, b));
        let mut found = None;
        azos_decision::for_each(|r| {
            if r.rule == Rule::TimeProtection as u8 && r.subject == b {
                found = Some((r.verdict, r.n[2]));
            }
        });
        for k in [b, a] {
            while domain::live(k) != 0 {
                domain::leave(k);
            }
        }
        if caps & mech::BRANCH != 0 && ran != mech::BRANCH {
            return Err("a CPU with the branch barrier did not run it");
        }
        if ran & !mech::BRANCH != 0 {
            return Err("the barrier ran more than the branch barrier");
        }
        let want = if ran != 0 { Verdict::Admit } else { Verdict::Deny } as u8;
        if found != Some((want, ran as u64)) {
            return Err("the barrier's record does not name what ran");
        }
        crate::kprintln!("[TP] predictor barrier on this CPU: {:#x} (2 branch)", ran);
        Ok(())
    }
}
