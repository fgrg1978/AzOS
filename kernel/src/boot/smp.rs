// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A CPU that differs from the boot CPU's committed facts parks before its first lock. Loads and stores only.
//! Publish `CORE_ONLINE` before `enable_all`, or a tick can dispatch idle and skip the store. riscv64 rewrites `tp` on every idle iteration.

use crate::*;
use azos_arch::{ArchEntry, Cpu, Interrupts, ARCH};
use azos_arch_api::vuln::{joins, Joins};
use azos_decision::numbers::CpuFact;
use azos_sched::topo::{self, CpuRaw, Level};
use core::sync::atomic::{AtomicU64, Ordering};

// The DT parser's "not named" is the topology's.
#[cfg(not(target_arch = "x86_64"))]
const _: () = assert!(azos_dtb::DT_TOPO_NONE == topo::NONE);
// Masks are one word.
const _: () = assert!(azos_limits::NR_CPUS <= topo::MAX_CPUS);

/// ASID bits, then [`ArchEntry::cpu_commitments`](azos_arch_api::contract), then [`ArchEntry::open_defects`](azos_arch_api::contract).
static COMMITTED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// A CPU that differs: the [`CpuFact`] + 1, its value on that CPU, its value on the boot CPU, and 1 if it runs anyway.
static DIFFERS: [[AtomicU64; 4]; azos_limits::NR_CPUS as usize] = [const { [const { AtomicU64::new(0) }; 4] }; azos_limits::NR_CPUS as usize];
/// What the line about a CPU says of each fact found by the CPU itself.
const FACTS: [(CpuFact, &str); 6] = [
    (CpuFact::AsidBits, "ASID bits"),
    (CpuFact::MustBeEqual, "a value that must be equal"),
    (CpuFact::SelectedFeature, "a selected feature"),
    (CpuFact::ProtectionRegister, "a protection register"),
    (CpuFact::PageTableLock, "the page-table pool lock"),
    (CpuFact::CoreDefect, "the core defects it is open to"),
];

/// Boot CPU, before it starts any other.
pub(crate) fn commit_boot_cpu_facts() {
    use azos_arch::Mmu as _;
    let (equal, have) = ARCH_ENTRY.cpu_commitments();
    for (slot, v) in COMMITTED.iter().zip([ARCH.asid_bits() as u64, equal, have, ARCH_ENTRY.open_defects().0]) {
        slot.store(v, Ordering::Release);
    }
}

/// The calling CPU differs. The boot CPU says and records it. `runs`: it comes online all the same; else see [`refuse_this_cpu`].
pub(crate) fn note_difference(cpu: usize, fact: CpuFact, value: u64, boot: u64, runs: bool) {
    if let Some(slot) = DIFFERS.get(cpu) {
        slot[1].store(value, Ordering::Relaxed);
        slot[2].store(boot, Ordering::Relaxed);
        slot[3].store(runs as u64, Ordering::Relaxed);
        slot[0].store(fact.code() + 1, Ordering::Release);
    }
}

/// The calling CPU stays offline, interrupts masked. The boot CPU reports it. Before [`azos_sched::smp::note_cpu_checked`] says it fits.
pub(crate) fn refuse_this_cpu(cpu: usize, fact: CpuFact, value: u64, boot: u64) -> ! {
    let _ = ARCH.disable_all();
    note_difference(cpu, fact, value, boot, false);
    azos_sched::smp::note_cpu_checked(cpu, true);
    ARCH.halt()
}

pub(crate) fn refuse_if_it_differs(cpu: usize) {
    park_if_it_differs(cpu);
    azos_sched::smp::note_cpu_checked(cpu, false);
}

/// Parks before the first lock: a CAS may be one of the facts, and no value is the minimum once code has run from it.
/// A CPU that passes is not yet counted as one that fits.
pub(crate) fn park_if_it_differs(cpu: usize) {
    use azos_arch::Mmu as _;
    if canary!("asym-cpu-refusal-off") {
        return;
    }
    let (equal, mut have) = ARCH_ENTRY.cpu_commitments();
    let asid = ARCH.asid_bits() as u64;
    let last = cpu + 1 == azos_percpu::nr_cpu_ids();
    let claimed = last && canary!("asym-cpu-mismatch-last");
    if last && canary!("asym-cpu-feature-last") {
        have &= !(1u64 << 63 >> have.leading_zeros().min(63));
    }
    let [want_asid, want_equal, want_have] = [0, 1, 2].map(|i| COMMITTED[i].load(Ordering::Acquire));
    let differs = if (asid < want_asid && ARCH.asid_bits_readable()) || claimed {
        Some((CpuFact::AsidBits, asid, want_asid))
    } else if equal != want_equal {
        Some((CpuFact::MustBeEqual, equal, want_equal))
    } else if want_have & !have != 0 {
        Some((CpuFact::SelectedFeature, have, want_have))
    } else {
        None
    };
    if let Some((fact, value, boot)) = differs {
        refuse_this_cpu(cpu, fact, value, boot);
    }
    let (open, required) = ARCH_ENTRY.open_defects();
    let boot = COMMITTED[3].load(Ordering::Acquire);
    match joins(open, required, boot) {
        Joins::Same => {}
        // One line per CPU: a protection register that differs says more, and this runs a second time after it was noted.
        Joins::Exposed if DIFFERS.get(cpu).is_some_and(|s| s[0].load(Ordering::Relaxed) == 0) => {
            note_difference(cpu, CpuFact::CoreDefect, open, boot, true)
        }
        Joins::Exposed => {}
        Joins::Refused => refuse_this_cpu(cpu, CpuFact::CoreDefect, open, boot),
    }
}

pub(crate) fn report_refused_cpus() {
    let mut refused = 0;
    for (cpu, slot) in DIFFERS.iter().enumerate() {
        let fact = slot[0].load(Ordering::Acquire);
        if fact != 0 {
            let Some(&(fact, name)) = FACTS.iter().find(|(f, _)| f.code() + 1 == fact) else { continue };
            let [value, boot, runs] = [1, 2, 3].map(|w| slot[w].load(Ordering::Relaxed));
            if runs != 0 {
                azos_records::kwarn!("[SMP] CPU {} runs on: {} differs from the boot CPU ({:#x}, boot {:#x})", cpu, name, value, boot);
                azos_decision::numbers::record_cpu_refused(azos_decision::Verdict::Admit, cpu as u32, fact, boot, value);
                continue;
            }
            azos_records::kerr!("[SMP] CPU {} refused: {} differs from the boot CPU ({:#x}, boot {:#x}): it stays offline", cpu, name, value, boot);
            azos_decision::numbers::record_cpu_refused(azos_decision::Verdict::Refuse, cpu as u32, fact, boot, value);
            refused += 1;
        }
    }
    kprintln!("[SMP] {} CPU(s) refused for differing from the boot CPU", refused);
}

/// Both `boot.S` files call this once the CPU has a stack and a trap vector. Never returns.
#[unsafe(no_mangle)]
pub extern "C" fn secondary_main(hart_id: usize) -> ! {
    // riscv64's `tp` is an ordinary register, so an early Rust call can clobber the hart id `boot.S` stored.
    ARCH.set_percpu_base(hart_id);
    refuse_if_it_differs(hart_id);

    // Below `NR_CPUS` but outside the possible mask: no per-CPU area. Park before the timer, while interrupts are still masked.
    if !azos_percpu::cpu_possible(hart_id) {
        kprintln!("[SMP] hart {} is not a possible CPU (nr_cpu_ids {}) — parking (no per-CPU area)",
                  hart_id, azos_percpu::nr_cpu_ids());
        loop { ARCH.wait_for_interrupt(); }
    }
    super::narrow_hwcap_to_this_cpu(hart_id);
    #[cfg(feature = "ktest")]
    azos_crypto::rng::fill_any(&mut [0]);
    secondary_hw_init(hart_id);

    ARCH.enable_all();

    // riscv64 SBI and the timer ISR may use `tp` as scratch, and the tick reads it as the hart id.
    loop {
        ARCH.set_percpu_base(hart_id);
        ARCH.wait_for_interrupt();
    }
}

/// Cold start and the saved-context path both run this: that path keeps registers and the stack, not the controller or the timer.
pub(crate) fn secondary_hw_init(hart_id: usize) {
    ARCH.set_percpu_base(hart_id);
    ARCH_ENTRY.secondary_irq_init(hart_id);
    ARCH_ENTRY.secondary_tlb_online(hart_id);
    ARCH_ENTRY.secondary_timer_init(hart_id);
    ARCH_ENTRY.secondary_publish_online(hart_id);
    let _ = azos_irq::managed::settle_online();
}

/// `reg` is the hart id (riscv64), the MPIDR (aarch64) or the APIC id (x86). `None` when disabled or past `NR_CPUS`.
#[cfg(any(feature = "energy", not(target_arch = "x86_64")))]
pub(crate) fn cpu_of_dt_reg(reg: u64) -> Option<usize> {
    #[cfg(not(target_arch = "aarch64"))]
    let hw = reg as usize;
    #[cfg(target_arch = "aarch64")]
    let hw = azos_arch::cpu::mpidr_affinity_key(reg) as usize;
    azos_percpu::cpu_of_hw(hw)
}

/// A node that is no CPU of this boot (disabled, or past `NR_CPUS`) labels nothing.
#[cfg(not(target_arch = "x86_64"))]
fn firmware_labels(n: usize, dtb_ptr: usize, raw: &mut [CpuRaw]) -> topo::Source {
    if dtb_ptr == 0 {
        return topo::Source::None;
    }
    // SAFETY: `dtb_ptr` is the firmware's blob, mapped and bounds-checked by the parser.
    let Some(dt) = (unsafe { azos_dtb::dtb_cpu_topology(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8) }) else {
        return topo::Source::None;
    };
    let mut stated = dt.has_cpu_map;
    for c in dt.cpus() {
        let Some(cpu) = cpu_of_dt_reg(c.reg) else { continue };
        if cpu < n {
            raw[cpu] = CpuRaw {
                core: c.core,
                cluster: c.cluster,
                llc: topo::NONE,
                node: topo::NONE,
                package: c.socket,
                dmips: c.capacity_dmips_mhz,
            };
            stated |= c.capacity_dmips_mhz != 0;
        }
    }
    if stated { topo::Source::Dt } else { topo::Source::None }
}

// arch-only: x86 names its CPUs from the ACPI MADT.
#[cfg(target_arch = "x86_64")]
use crate::entry::x86_64::smp::firmware_labels;

/// Kept for the ktest: by then the ring has moved on.
#[cfg(feature = "ktest")]
pub(crate) static ASYM_OFF_RECEIPT: AtomicU64 = AtomicU64::new(0);

/// With `SCHED_ASYM_CPUS` off the difference is recorded, so a budget measured on one core type is not admitted on another unnoticed.
pub(crate) fn report_core_classes(cpus: usize, classes: u64) {
    if topo::ASYM {
        kprintln!("[TOPO] {} core classes: the biggest is class 0", classes);
    } else if !canary!("asym-n-silent") {
        azos_records::kwarn!("[TOPO] {} core classes but SCHED_ASYM_CPUS is off: every CPU counts as equal", classes);
        let _id = azos_decision::record_receipt(azos_decision::Rule::AsymCpus, azos_decision::Verdict::Place, cpus as u32, [classes, 0, 0]);
        #[cfg(feature = "ktest")]
        ASYM_OFF_RECEIPT.store(_id, Ordering::Relaxed);
    }
}

const SHOWN_GROUPS: usize = 4;

/// Before the scheduler starts.
pub(crate) fn install_topology(num_cpus: usize, dtb_ptr: usize) {
    let n = num_cpus.min(topo::MAX_CPUS);
    let mut raw = [CpuRaw::UNKNOWN; topo::MAX_CPUS];
    let source = firmware_labels(n, dtb_ptr, &mut raw);
    super::numa::place_cpus(n, |cpu, node| raw[cpu].node = node as u32);
    let built = topo::build(&raw[..n], source);
    topo::install(&built);
    if canary!("asym-capacity-flat") {
        topo::install_core_types(topo::class, |_| topo::CAPACITY_SCALE, topo::rank);
    }

    kprintln!("[TOPO] {} CPU(s) from {}", topo::installed(), topo::source().name());
    for level in Level::ALL {
        let (groups, lo, hi) = topo::summary(level);
        // The lowest CPU in a mask names that group.
        let mut shown = [topo::Mask::EMPTY; SHOWN_GROUPS];
        let mut k = 0;
        for cpu in 0..topo::installed() {
            let m = topo::mask(level, cpu);
            if m.first() == Some(cpu) && k < SHOWN_GROUPS {
                shown[k] = m;
                k += 1;
            }
        }
        let more = if groups > k { " ..." } else { "" };
        if lo == hi {
            kprintln!("[TOPO] {:<7} {} x {}: {:x?}{}", level.name(), groups, lo, &shown[..k], more);
        } else {
            kprintln!("[TOPO] {:<7} {} groups of {}..{}: {:x?}{}", level.name(), groups, lo, hi, &shown[..k], more);
        }
    }
    if built.capacity_partial {
        azos_records::kwarn!("[TOPO] only some CPUs state capacity-dmips-mhz: every CPU counts as equal");
    }
    if !topo::ASYM {
        kprintln!("[TOPO] capacity {} on every CPU (SCHED_ASYM_CPUS off)", topo::CAPACITY_SCALE);
    } else if topo::capacity_known() {
        let caps = || (0..topo::installed()).map(topo::capacity);
        kprintln!("[TOPO] capacity {}..{} of {}", caps().min().unwrap_or(0), caps().max().unwrap_or(0),
            topo::CAPACITY_SCALE);
    } else {
        kprintln!("[TOPO] capacity {} on every CPU (not stated)", topo::CAPACITY_SCALE);
    }
    if built.differs {
        report_core_classes(n, built.class_count() as u64);
    }
    if topo::irregular() {
        azos_records::kwarn!("[TOPO] the firmware's levels do not nest: groups merged until each holds the one inside it");
    }
}
