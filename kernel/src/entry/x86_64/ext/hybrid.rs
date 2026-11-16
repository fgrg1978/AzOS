// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The core types the x86_64 CPUs report (CPUID leaves 0x1A and 0x80000026)
//! and the performance levels their firmware control gives (AMD CPPC, Intel
//! HWP), as the scheduler's core classes and its energy model (`boot::energy`)
//! read them. The CPUID reading is `azos_arch::ext::hybrid`; shared boot code
//! reaches it only through these calls, so it names no ISA-specific arch
//! module.

use core::sync::atomic::{AtomicU16, Ordering};

use azos_arch::ext::hybrid::{recorded, CoreKind, MAX_RECORDED};
use azos_energy::model::{CoreClass, MAX_MODEL_CPUS};

const _: () = assert!(MAX_RECORDED == MAX_MODEL_CPUS);

/// Highest performance level each CPU read from the firmware's control
/// (AMD CPPC `highest_perf`, Intel HWP `highest_performance`); 0 for none.
static LEVEL: [AtomicU16; MAX_RECORDED] = [const { AtomicU16::new(0) }; MAX_RECORDED];

/// Kconfig X86_CPPC_CAPACITY: core capacities come from the performance
/// levels; off, from the CPUID core types.
const BY_LEVELS: bool = azos_limits::X86_CPPC_CAPACITY;

/// Read the calling CPU's highest performance level and record it as `cpu`'s.
/// Each CPU reads its own control, as it comes up.
#[cfg(feature = "energy")]
pub(crate) fn record_level_this_cpu(cpu: usize) {
    use azos_arch::cpu::pstate;
    use azos_thermal::x86::{read_range, Perf, Platform};

    struct Local(usize);
    impl Platform for Local {
        fn this_cpu(&self) -> usize {
            self.0
        }
        fn cpu_online(&self, _: usize) -> bool {
            true
        }
        fn rdmsr(&mut self, _: usize, msr: u32) -> Option<u64> {
            Some(azos_arch::cpu::rdmsr(msr))
        }
        fn wrmsr(&mut self, _: usize, msr: u32, v: u64) -> bool {
            azos_arch::cpu::wrmsr(msr, v);
            true
        }
    }

    if !BY_LEVELS || cpu >= MAX_RECORDED {
        return;
    }
    let perf = match pstate::detect().perf {
        pstate::Perf::None => return,
        pstate::Perf::Hwp => Perf::Hwp,
        pstate::Perf::Cppc => Perf::Cppc,
    };
    if let Ok(range) = read_range(&mut Local(cpu), cpu, perf) {
        LEVEL[cpu].store(range.highest as u16, Ordering::Release);
    }
}

/// Without the energy runtime there is no reader of the level control.
#[cfg(not(feature = "energy"))]
pub(crate) fn record_level_this_cpu(_cpu: usize) {}

/// The levels of CPUs `0..online`, or `None` unless every one read one.
fn recorded_levels(online: usize) -> Option<[u16; MAX_RECORDED]> {
    let mut out = [0u16; MAX_RECORDED];
    for (slot, level) in out.iter_mut().zip(LEVEL.iter()).take(online) {
        *slot = level.load(Ordering::Acquire);
    }
    (online <= MAX_RECORDED && out[..online].iter().all(|&l| l != 0)).then_some(out)
}

/// Every CPU has recorded: the scheduler's core classes, capacities and
/// preferred-core ranks follow, with or without an energy model. From the
/// firmware's performance levels when every CPU read one; else from the CPUID
/// core types: the performance cores are class 0, and a kind the CPU does not
/// name counts as the small class, so no budget is ever admitted on it as if
/// it were big.
pub(crate) fn install_core_classes(online: usize) {
    use azos_energy::model::CPUID_EFFICIENCY_CAPACITY;
    use azos_sched::topo;
    let flat = canary!("asym-capacity-flat");
    if let Some(l) = recorded_levels(online).filter(|_| BY_LEVELS).and_then(|v| topo::core_levels(&v[..online])) {
        topo::install_core_types(
            |c| l.class(c),
            |c| if flat { topo::CAPACITY_SCALE } else { l.capacity(c) },
            |c| l.rank(c),
        );
        azos_records::kprintln!("[TOPO] performance levels: {} core class(es)", l.classes);
        if topo::differs() {
            crate::boot::smp::report_core_classes(online, l.classes as u64);
            crate::boot::late_core_class_check(online);
        }
        return;
    }
    if (0..online).any(|c| recorded_class(c).is_none()) {
        azos_records::kwarn!("[TOPO] a CPU recorded no core type: every CPU counts as equal");
        return;
    }
    let small = |c: usize| !matches!(recorded_class(c), Some(CoreClass::Uniform | CoreClass::Performance));
    topo::install_core_types(
        |c| small(c) as u8,
        |c| if small(c) && !flat { CPUID_EFFICIENCY_CAPACITY } else { topo::CAPACITY_SCALE },
        |_| 0,
    );
    if topo::differs() {
        crate::boot::smp::report_core_classes(online, 2);
        crate::boot::late_core_class_check(online);
    }
}

/// Record the boot CPU's own core type; does it report one (a hybrid part)?
#[cfg(feature = "energy")]
pub(crate) fn boot_cpu_reports_a_core_type() -> bool {
    azos_arch::ext::hybrid::record_this_cpu(0) != CoreKind::Uniform || canary!("x86-hybrid-synth")
}

/// The class CPU `cpu` recorded when it came up; `None` if it recorded none.
pub(crate) fn recorded_class(cpu: usize) -> Option<CoreClass> {
    // QEMU has one CPU type per machine: the first half are the small cores.
    if canary!("x86-hybrid-synth") {
        let small = cpu < azos_percpu::nr_cpu_ids() / 2;
        return recorded(cpu).map(|_| if small { CoreClass::Efficiency } else { CoreClass::Performance });
    }
    recorded(cpu).map(|k| match k {
        CoreKind::Uniform => CoreClass::Uniform,
        CoreKind::Performance => CoreClass::Performance,
        CoreKind::Efficiency => CoreClass::Efficiency,
        CoreKind::Unrecognised => CoreClass::Unknown,
    })
}

/// The TSC rate in kHz: the one clock x86 can read.
#[cfg(feature = "energy")]
pub(crate) fn tsc_khz() -> u32 {
    (azos_arch::timer::tsc_hz() / 1000).min(u32::MAX as u64) as u32
}
