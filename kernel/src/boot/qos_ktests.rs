// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Partition admission and time protection on the machine the ktest kernel
//! runs on: the controller its probe found, and the flushes its CPU runs.
//! Under QEMU no ISA models a cache controller (MPAM, RDT or CBQRI), so a
//! partitioned row is not isolated; aarch64 `-cpu max` models FEAT_SPECRES,
//! riscv64 architects no flush.

use azos_arch::Cpu;
use azos_arch_api::qos::{self, mech};
use azos_decision::{Rule, Verdict};
use azos_sched::domain;
use azos_sched::timeprot::{self, Held};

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
        if cfg!(target_arch = "riscv64") && caps != 0 {
            return Err("riscv64 claims a flush the ISA does not architect");
        }
        #[cfg(all(target_arch = "aarch64", feature = "qemu"))]
        if azos_arch_api::isa::aarch64::SPECRES.allowed() && caps & mech::BRANCH == 0 {
            return Err("QEMU -cpu max models FEAT_SPECRES, yet no branch flush");
        }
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
        if ran != caps & mech::FLUSH {
            return Err("the switch ran other flushes than the CPU has");
        }
        let want = if ran != 0 { Verdict::Admit } else { Verdict::Deny } as u8;
        if !wrote || found != Some((want, ran as u64)) {
            return Err("the protected switch's record does not name what ran");
        }
        Ok(())
    }
}
