// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each AP is started with INIT-SIPI-SIPI.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_records::kprintln;
use azos_sched::topo::{self, CpuRaw, Source};

use super::irq::{CORE_ONLINE, IPI_RECEIVED, TICK_PER_HART};

core::arch::global_asm!(
    include_str!("asm/ap_entry.S"),
    max_harts = const crate::MAX_HARTS,
    dmb = const azos_arch::mmu::DIRECT_MAP_BASE,
    options(att_syntax)
);

/// What the firmware says about CPUs `0..n` on x86_64: the ACPI PPTT when it
/// lists every one of them (by the ACPI processor id the MADT gives its APIC
/// id), else CPUID, decoded once here and applied to each CPU's APIC id.
pub(crate) fn firmware_labels(n: usize, _dtb_ptr: usize, raw: &mut [CpuRaw]) -> Source {
    use azos_arch::firmware::platform::{cpuid, platform};
    let p = platform();
    let n = n.min(p.n_cpus);
    if let (Some(pptt), Some(madt)) = (p.acpi.pptt.as_ref(), p.madt()) {
        let listed = |i: usize| {
            let uid = madt.cpus().iter().find(|c| c.apic_id == p.apic_ids[i])?.uid;
            pptt.for_uid(uid)
        };
        if (0..n).all(|i| listed(i).is_some()) {
            for i in 0..n {
                if let Some(c) = listed(i) {
                    raw[i] = CpuRaw {
                        core: c.core,
                        cluster: c.cluster,
                        llc: c.llc,
                        node: topo::NONE,
                        package: c.package,
                        dmips: 0,
                    };
                }
            }
            return Source::Pptt;
        }
    }
    let shape = topo::cpuid_shape(cpuid);
    if shape == topo::CpuidShape::NONE {
        return Source::None;
    }
    for i in 0..n {
        raw[i] = shape.ids(p.apic_ids[i], 0);
    }
    Source::Cpuid
}

/// Interrupts stay off until `secondary_main`.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_secondary_entry(cpu: usize) -> ! {
    super::ext::cpu_init::init_cpu(cpu);
    // Per CPU. A CPU that cannot deny writes to the pool leaves it open for the whole system.
    #[cfg(feature = "pt-protection")]
    if azos_mm::ptprot::keyed() {
        use azos_arch::ArchPlatform;
        if !azos_arch::ARCH.pt_lock_this_cpu() || (last_cpu(cpu) && canary!("ap-ptlock-fail-last")) {
            crate::boot::smp::refuse_this_cpu(cpu, azos_decision::numbers::CpuFact::PageTableLock, 0, 1);
        }
        kprintln!("[MM] CPU {}: page-table pool write-protected", cpu);
    }
    // The boot CPU's patch, before this CPU's CPUID and its mitigation MSRs.
    super::ext::ucode::this_cpu(cpu);
    // CPUID first: the registers below are written from it. `wake_harts` waits for the verdict, so the hold comes after.
    crate::boot::smp::park_if_it_differs(cpu);
    check_protection(cpu);
    azos_sched::smp::note_cpu_checked(cpu, false);
    // Held here, interrupts off, until every CPU has recorded. No CPU enters the scheduler before that.
    super::ext::hybrid::record_level_this_cpu(cpu);
    azos_arch::ext::hybrid::record_this_cpu(cpu);
    while !CORE_TYPES_RELEASE.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    // IA32_SPEC_CTRL, EFER.AIBRS, DE_CFG, MCU_OPT_CTRL are per CPU. The boot CPU decided.
    azos_arch::ext::mitigations::apply_this_cpu();
    // A CPU taken offline left its context here. A first start has none.
    if super::resume::WANTED {
        let area = azos_arch::smp::resume_area(cpu);
        if !area.is_null() {
            // SAFETY: the slot `resume_area` handed over, saved by this CPU.
            unsafe { super::resume::azos_cpu_resume_restore(area) }
        }
    }
    crate::boot::smp::secondary_main(cpu)
}

fn last_cpu(cpu: usize) -> bool {
    cpu + 1 == azos_percpu::nr_cpu_ids()
}

/// Set this CPU's paging and protection registers and compare what they read back with the boot CPU's. Returns only for a CPU that may run.
fn check_protection(cpu: usize) {
    use azos_arch::cpu::guards::{join, prot, Join};
    use azos_decision::numbers::CpuFact;
    let caps = crate::boot_hooks::paging_caps();
    let _ = azos_arch::mmu::cpu::setup_paging_regs_secondary(&caps);
    let st = azos_arch::mmu::cpu::enable_access_protection_secondary(&caps);
    // CR4.CET and IA32_S_CET are per CPU.
    let ibt = crate::boot_hooks::enable_ibt();
    // Per core. A no-op unless the boot CPU wanted it.
    let split_lock = azos_arch::ext::splitlock::enable_this_cpu();
    let mut mine = protection(&st, ibt, split_lock);
    if last_cpu(cpu) && canary!("ap-protection-mismatch-last") {
        mine ^= prot::SMEP;
    }
    let boot = BOOT_PROTECTION.load(Ordering::Acquire);
    match join(mine, boot, azos_limits::X86_AP_PROTECTION_REQUIRED) {
        Join::Same => {}
        Join::Differs => crate::boot::smp::note_difference(cpu, CpuFact::ProtectionRegister, mine as u64, boot as u64, true),
        Join::Refused => crate::boot::smp::refuse_this_cpu(cpu, CpuFact::ProtectionRegister, mine as u64, boot as u64),
    }
}

/// Set once. A CPU that comes up later finds it set.
static CORE_TYPES_RELEASE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);


fn poll_until(s: u64, done: impl Fn() -> bool) -> bool {
    use azos_arch::{Cpu, ARCH};
    let deadline = deadline_s(s);
    while !done() {
        if ARCH.now_ticks() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// The boot CPU's [`protection`], published by [`wake_secondaries`] before
/// any secondary starts: what each one must match.
static BOOT_PROTECTION: AtomicU32 = AtomicU32::new(0);

/// A CPU's paging and protection readback, one bit each: what a secondary
/// compares with the boot CPU's.
fn protection(st: &azos_arch::mmu::PagingState, ibt: bool, split_lock: bool) -> u32 {
    use azos_arch::cpu::guards::prot;
    [(st.nxe, prot::NXE), (st.wp, prot::WP), (st.pge, prot::PGE), (st.pcide, prot::PCIDE), (st.smep, prot::SMEP),
     (st.smap, prot::SMAP), (st.umip, prot::UMIP), (ibt, prot::IBT), (split_lock, prot::SPLIT_LOCK), (st.pks, prot::PKS)]
        .iter()
        .fold(0, |w, &(on, bit)| if on { w | bit } else { w })
}

/// Ticks a secondary must take before it counts as running its timer.
const MIN_TICKS: u64 = 3;

/// The clock value `s` seconds from now.
fn deadline_s(s: u64) -> u64 {
    use azos_arch::{Cpu, ARCH};
    ARCH.now_ticks().wrapping_add(azos_arch::timer::TICK_HZ.saturating_mul(s))
}

fn wait_until(deadline: u64, done: impl Fn() -> bool) -> bool {
    use azos_arch::{Cpu, ARCH};
    while !done() {
        if ARCH.now_ticks() >= deadline {
            return false;
        }
        ARCH.wait_for_interrupt();
    }
    true
}

pub(crate) fn wake_secondaries(num_cpus: usize) {
    BOOT_PROTECTION.store(
        protection(&azos_arch::mmu::cpu::state(), crate::boot_hooks::ibt_on(),
                   azos_arch::ext::splitlock::active_this_cpu()),
        Ordering::Release);

    azos_console::uart::enable_smp_lock();
    kprintln!("[SMP] UART lock enabled");
    kprintln!("[SMP] Starting {} secondary CPU(s) via INIT-SIPI-SIPI...", num_cpus.saturating_sub(1));
    super::ext::hybrid::record_level_this_cpu(0);
    azos_arch::ext::hybrid::record_this_cpu(0);
    let from = azos_arch::Cpu::now_ticks(&azos_arch::ARCH);
    // SAFETY: boot CPU, once, after the per-CPU areas and stacks exist.
    let online = unsafe { azos_sched::smp::wake_harts(num_cpus) };
    let took = azos_arch::Cpu::now_ticks(&azos_arch::ARCH).wrapping_sub(from) / (azos_arch::timer::TICK_HZ / 1_000_000).max(1);
    kprintln!("[SMP] {} of {} CPU(s) running after {} us", online, num_cpus, took);
    if online != num_cpus {
        azos_records::kwarn!("[SMP] WARNING: only {}/{} CPUs started — degraded to {} online CPU(s)",
            online, num_cpus, online);
    }
    azos_sched::smp::NUM_ONLINE_CPUS.store(online, Ordering::SeqCst);
    if online < azos_sched::MAX_CPUS {
        let rescued = azos_sched::rebalance_from_offline_cpus(online, num_cpus);
        if rescued != 0 {
            kprintln!("[SMP] rescued {} task(s) off CPUs that never came up", rescued);
        }
    }

    // The started secondaries record their core type and wait in their entry;
    // the core classes and the energy model are installed, then they go on
    // (`CORE_TYPES_RELEASE`). A secondary that never records is named, and
    // neither takes it for a CPU of any type.
    for cpu in 1..online {
        if !poll_until(2, || azos_arch::ext::hybrid::recorded(cpu).is_some()) {
            azos_records::kerr!("[SMP] CPU {} started but never recorded its core type", cpu);
        }
    }
    super::ext::hybrid::install_core_classes(online);
    #[cfg(feature = "energy")]
    crate::boot::install_energy_after_smp(num_cpus, online);
    CORE_TYPES_RELEASE.store(true, Ordering::Release);

    let p = azos_arch::firmware::platform::platform();
    for cpu in 1..online {
        if !wait_until(deadline_s(2), || CORE_ONLINE[cpu].load(Ordering::Acquire)) {
            azos_records::kerr!("[SMP] FAILED: CPU {} never published online", cpu);
            continue;
        }
        kprintln!("[SMP] CPU {} online: APIC ID {}", cpu, p.apic_ids[cpu]);
        let ticked = wait_until(deadline_s(2), || TICK_PER_HART[cpu].load(Ordering::Acquire) >= MIN_TICKS);
        let ticks = TICK_PER_HART[cpu].load(Ordering::Acquire);
        if ticked {
            kprintln!("[SMP] CPU {} took {} ticks (>= {})", cpu, ticks, MIN_TICKS);
        } else {
            azos_records::kerr!("[SMP] FAILED: CPU {} took only {} tick(s), expected >= {}", cpu, ticks, MIN_TICKS);
        }
    }

    if online > 1 {
        use azos_arch::{Interrupts, ARCH};
        let target = 1usize;
        let before = IPI_RECEIVED[target].load(Ordering::Acquire);
        kprintln!("[IPI] CPU 0 sending the reschedule IPI to CPU {}...", target);
        ARCH.send_ipi(target);
        if wait_until(deadline_s(2), || IPI_RECEIVED[target].load(Ordering::Acquire) > before) {
            kprintln!("[IPI] sent by CPU 0, received by CPU {}: count={}",
                target, IPI_RECEIVED[target].load(Ordering::Acquire));
        } else {
            azos_records::kerr!("[IPI] FAILED: CPU {} never took the reschedule IPI", target);
        }
    }
}

/// Which CPUs had a CR3 published as their online step ended, before their first switch.
#[cfg(feature = "ktest")]
static JOINED: [core::sync::atomic::AtomicBool; crate::MAX_HARTS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::MAX_HARTS];

#[cfg(feature = "ktest")]
pub(crate) fn note_joined(cpu: usize) {
    if let Some(slot) = JOINED.get(cpu) {
        slot.store(azos_arch::tlb::AZOS_HART_CR3[cpu].load(Ordering::Relaxed) != 0, Ordering::Release);
    }
}

// A kernel-only CPU's context switch never writes CR3, so only the online step publishes it. By the time this test runs
// the earlier ones have put a user root on every CPU, which publishes too: it reads what the online step left (`JOINED`).
// The empty request is always the IPI.
// Runtime canary `x86-tlb-join-skip`: the APs publish nothing when they come online, and this test goes not ok before any request is posted.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn tlb_kernel_shootdown_names_every_online_cpu() {
        use azos_arch::{tlb, Cpu as _, ARCH};
        if azos_percpu::nr_cpu_ids() < 2 {
            return azos_ktest::skip!("needs 2 CPUs (the shooter and a target)");
        }
        let me = ARCH.hart_id();
        let mut want = azos_percpu::online();
        want.clear(me);
        let missing = tlb::unreachable_online(&want, me, tlb::hart_bound(),
                                              |c| tlb::AZOS_HART_CR3[c].load(Ordering::Relaxed) != 0
                                                  && (c == 0 || JOINED[c].load(Ordering::Acquire)));
        if !missing.is_empty() {
            kprintln!("# tlb: CPUs {:?} published no CR3 as they came online (online mask {:?}, CPU {} runs the test)",
                      missing.words(), want.words(), me);
            return Err("an online CPU published no CR3 as it came online: a kernel-wide shootdown would not name it");
        }
        let named = tlb::shootdown_kernel(0, 0);
        if named != want {
            kprintln!("# tlb: the empty kernel request named {:?}, online CPUs {:?}", named.words(), want.words());
            return Err("the kernel-wide request did not name every online CPU");
        }
        Ok(())
    }
}
