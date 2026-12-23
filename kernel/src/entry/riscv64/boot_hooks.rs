// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `stvec`, the PLIC or AIA, Sstc against SBI `set_timer`, Zicboz, the MMIO windows, and the `sie` enables.

use azos_records::kprintln;
use azos_arch::cpu;
use azos_arch::Interrupts;
use azos_arch::FirmwareMemory;
use azos_arch_api::isa::riscv64 as policy;

/// The ISA name the scheduler smoke lines print.
#[cfg(any(feature = "lat-smoke", feature = "pifast-smoke", feature = "sched-rt-smoke", feature = "sched-rt-util"))]
pub(crate) const ISA: &str = "riscv64";
use core::sync::atomic::{AtomicU32, Ordering};


/// One bit per [`Dt`] entry. No DTB leaves it zero.
static DT_ISA: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
#[repr(u32)]
enum Dt { Zicboz = 1, Sstc = 2, Svpbmt = 4, Zba = 8, Zbb = 16, Zbs = 32, V = 64, Aia = 128, F = 256, D = 512,
         Zawrs = 1024, Zacas = 2048, Zihintpause = 4096, H = 8192, Svnapot = 16384, Svadu = 32768, Ssqosid = 65536,
         Sscofpmf = 131072, Zicfiss = 262144, Zicfilp = 524288 }

/// `--features rvv` on a config with RV_V = n means probe. The feature compiled the vector code in.
const V_POLICY: azos_arch_api::isa::ExtPolicy =
    if cfg!(feature = "rvv") && !policy::V.allowed() {
        azos_arch_api::isa::ExtPolicy::Probe
    } else {
        policy::V
    };

fn dt_has(bit: Dt) -> bool {
    DT_ISA.load(Ordering::Relaxed) & bit as u32 != 0
}

pub struct Firmware {
    info: Option<azos_dtb::DtbInfo>,
    /// The boot hart is CPU 0, then `/cpus` in document order.
    cpus: azos_percpu::CpuMap,
}

/// A window in the vDSO page's 2 MiB slot is refused. The bus refuses one.
#[inline(always)]
pub fn pre_console(fw_table: usize, dt: Option<&azos_dtb::DtbInfo>) {
    use azos_board::{BoardSource, ConsoleKind};
    if dt.is_none() {
        return;
    }
    // SAFETY: the firmware's tree, which `early_main` just parsed in place.
    let Ok(board) = (unsafe { azos_board::Dtb::new(fw_table as *const u8) }).probe() else { return };
    let Ok(board) = azos_board::publish(board) else { return };
    let chosen = board.console.is_some_and(|c| {
        let dw = match c.kind {
            ConsoleKind::Ns16550 => false,
            ConsoleKind::DwApb => true,
            ConsoleKind::Pl011 | ConsoleKind::Bcm2835Aux => return false,
        };
        !azos_abi::vdso::vdso_shares_a_2mib_slot_with(c.base as usize, 0x1000)
            && azos_console::uart::select_console(c.base as usize, c.reg_shift, c.io_width == 4, dw, c.irq)
    });
    // QEMU virt's UART is only a fallback where it is not RAM (the K1's RAM
    // starts at 0).
    let m = board.memory;
    let uart = azos_drv_base::platform::hw::UART_BASE as u64;
    if !chosen && m.size != 0 && (m.base..m.base.saturating_add(m.size)).contains(&uart) {
        azos_console::uart::select_no_console();
    }
}

/// Until `stvec` is set, an exception jumps to 0. The exit reads the slot's magic word, so the stacks are armed first.
#[inline(always)]
pub fn trap_init() {
    crate::irq_stacks_arm();
    crate::trap_init();
}

#[inline(always)]
pub fn boot_banner(hart_id: usize, dtb_ptr: usize) {
    kprintln!();
    kprintln!("========================================");
    kprintln!("  AzOS Rust kernel booted!");
    kprintln!("========================================");
    kprintln!();
    kprintln!("[BOOT] Hart ID:  {}", hart_id);
    kprintln!("[BOOT] DTB addr: {:#x}", dtb_ptr);

}

pub fn kernel_cmdline(dtb_ptr: usize, out: &mut [u8]) -> Option<usize> {
    if dtb_ptr == 0 {
        return None;
    }
    // SAFETY: the firmware's device-tree pointer, as `dtb_parse` reads it.
    unsafe { azos_dtb::dtb_bootargs(dtb_ptr as *const u8, out) }
}

/// Does one hart's device-tree entry declare the baseline level and every `require`d extension? The kernel may be compiled with them,
/// so a hart without one is never started: it could trap before any check of its own.
fn has_required(i: &azos_dtb::DtbInfo) -> bool {
    (!policy::LEVEL_NEEDS_FD || i.isa_f && i.isa_d)
        && (!policy::LEVEL_NEEDS_V || i.isa_v)
        && [(V_POLICY, i.isa_v), (policy::ZICBOZ, i.isa_zicboz), (policy::ZICBOM, i.isa_zicbom), (policy::SSTC, i.isa_sstc),
            (policy::SVPBMT, i.isa_svpbmt), (policy::SVNAPOT, i.isa_svnapot), (policy::SVADU, i.isa_svadu),
            (policy::ZBA, i.isa_zba), (policy::ZBB, i.isa_zbb), (policy::ZBS, i.isa_zbs), (policy::ZAWRS, i.isa_zawrs),
            (policy::ZACAS, i.isa_zacas), (policy::ZIHINTPAUSE, i.isa_zihintpause), (policy::ZKR, i.isa_zkr), (policy::H, i.isa_h),
            (policy::SSQOSID, i.isa_ssqosid), (policy::SSCOFPMF, i.isa_sscofpmf), (policy::ZICFISS, i.isa_zicfiss),
            (policy::ZICFILP, i.isa_zicfilp)]
            .iter().all(|&(p, has)| has || p != azos_arch_api::isa::ExtPolicy::Require)
}

#[inline(always)]
pub fn firmware_table(hart_id: usize, dtb_ptr: usize, mut dt: Option<azos_dtb::DtbInfo>) -> Firmware {
    let dropped = match &mut dt {
        // SAFETY: `info` is what `dtb_parse` returned for this tree.
        Some(info) => unsafe { azos_dtb::dtb_drop_harts(dtb_ptr as *const u8, info, hart_id as u64, has_required) },
        None => azos_dtb::DroppedHarts::NONE,
    };
    match &dt {
        Some(info) => {
            let compat = azos_dtb::dtb_compatible_str(info);
            kprintln!("[DTB] Parsed FDT — {} CPUs, mem={:#x}+{:#x}, timer={}",
                info.num_cpus, info.mem_base, info.mem_size, info.timer_freq);
            if info.plic_base != 0 {
                kprintln!("[DTB] UART={:#x}, PLIC={:#x}", info.uart_base, info.plic_base);
            } else {
                kprintln!("[DTB] UART={:#x}, PLIC=none", info.uart_base);
            }
            kprintln!("[DTB] Compatible: {}", core::str::from_utf8(compat).unwrap_or("?"));
        }
        None if dtb_ptr != 0 => azos_records::kerr!("[DTB] Parse failed (invalid or unsupported FDT)"),
        None => {}
    }
    crate::entry::riscv64::smp::note_dropped_harts(dropped.regs());
    let cpus = crate::boot::dtb_cpu_map(if dt.is_some() { dtb_ptr } else { 0 }, hart_id, dropped.regs(), |reg| reg as usize);
    Firmware { info: dt, cpus }
}

/// Before the MMIO mapping and the IRQ init. Both consult the selection.
#[inline(always)]
pub fn irqchip_probe(fw: &Firmware) {
    let Some(info) = &fw.info else { return };
    // A window in the vDSO page's 2 MiB slot is not taken. QEMU virt's window is a fallback only where it is not RAM.
    let b = azos_board::board();
    match b.plic {
        Some(p) if azos_abi::vdso::vdso_shares_a_2mib_slot_with(p.base as usize, 0x40_0000) => {
            azos_records::kerr!("[DTB] PLIC {:#x} shares the vDSO page's 2 MiB slot: not used", p.base);
            azos_arch::irq::plic::configure(0, &[]);
        }
        Some(p) => {
            if p.harts == 0 {
                azos_records::kerr!("[DTB] PLIC {:#x}: no hart context map read: no hart takes its interrupts", p.base);
            }
            azos_arch::irq::plic::configure(p.base as usize, &p.s_context[..p.harts as usize]);
        }
        None => {
            let m = b.memory;
            let plic = azos_arch::irq::plic::base() as u64;
            if m.size != 0 && (m.base..m.base.saturating_add(m.size)).contains(&plic) {
                azos_arch::irq::plic::configure(0, &[]);
            }
        }
    }
    // Kconfig RV_AIA = n: the PLIC, even when the DTB has an APLIC.
    if policy::AIA.allowed() && info.aplic_base != 0 && info.imsic_base != 0 {
        let layout = azos_arch::irq::imsic::GroupLayout {
            base: info.imsic_base,
            num_ids: info.imsic_num_ids,
            hart_stride: azos_arch::irq::imsic::GroupLayout::stride_for_guest_bits(
                info.imsic_guest_index_bits),
        };
        azos_irq::irqchip::select_aia(info.aplic_base, info.aplic_num_sources, layout);
        kprintln!("[DTB] AIA: APLIC={:#x} sources={} IMSIC={:#x} ids={} stride={:#x}",
            info.aplic_base, info.aplic_num_sources, info.imsic_base,
            info.imsic_num_ids, layout.hart_stride);
    }
}

/// A timebase that disagrees with `TIMER_FREQ` throws off every µs and ms calculation.
#[inline(always)]
pub fn timer_probe(fw: &Firmware) {
    let Some(info) = &fw.info else { return };
    // Kconfig RV_SSTC = n: SBI, even when cpu@0 declares Sstc.
    azos_arch::irq::clint::timer_select(
        cfg!(not(feature = "timer-sbi-only")) && policy::SSTC.gate(info.isa_sstc),
    );
    let kernel_timer_hz = azos_limits::TIMER_FREQ as u64;
    if info.timer_freq != 0 && info.timer_freq != kernel_timer_hz {
        azos_records::kwarn!("[DTB] WARNING: timer_freq mismatch — DTB={}Hz kernel={}Hz, \
            timing calculations will drift", info.timer_freq, kernel_timer_hz);
    }
}

/// Before `pmm::init`. `alloc_page`'s first zero-fill consults the choice.
/// Runtime gate canary `canary=zicboz-skip`: the DTB's Zicboz is ignored.
#[inline(always)]
pub fn cpu_features(fw: &Firmware) {
    let Some(info) = &fw.info else { return };
    let mut dt = 0u32;
    for (on, bit) in [(info.isa_zicboz, Dt::Zicboz), (info.isa_sstc, Dt::Sstc),
                      (info.isa_svpbmt, Dt::Svpbmt), (info.isa_zba, Dt::Zba),
                      (info.isa_zbb, Dt::Zbb), (info.isa_zbs, Dt::Zbs), (info.isa_v, Dt::V),
                      (info.aplic_base != 0 && info.imsic_base != 0, Dt::Aia),
                      (info.isa_f, Dt::F), (info.isa_d, Dt::D),
                      (info.isa_zawrs, Dt::Zawrs), (info.isa_zacas, Dt::Zacas),
                      (info.isa_zihintpause, Dt::Zihintpause), (info.isa_h, Dt::H),
                      (info.isa_svnapot, Dt::Svnapot), (info.isa_svadu, Dt::Svadu),
                      (info.isa_ssqosid, Dt::Ssqosid), (info.isa_sscofpmf, Dt::Sscofpmf),
                      (info.isa_zicfiss, Dt::Zicfiss), (info.isa_zicfilp, Dt::Zicfilp)] {
        if on {
            dt |= bit as u32;
        }
    }
    DT_ISA.store(dt, Ordering::Relaxed);
    // Kconfig RV_ZICBOZ = n: the DTB's Zicboz is ignored (as the canary does).
    if !canary!("zicboz-skip") {
        azos_arch::cache::zicboz_select(policy::ZICBOZ.gate(info.isa_zicboz), info.cboz_block_size);
    }
    // Kconfig RV_ZICBOM = n leaves `cbo.clean` / `cbo.flush` off. A non-coherent DMA master needs them.
    azos_arch::cache::zicbom_select(policy::ZICBOM.gate(info.isa_zicbom), info.cbom_block_size);
    // Kconfig RV_ZKR = n never reads `seed`. M-mode may leave mseccfg.SSEED clear.
    azos_arch::seed::select(policy::ZKR.gate(info.isa_zkr));
    // `present` on the `[ISA]` `pmu` row is the programmable counter, not `cycle`.
    azos_arch::pmu::select();
    // Overflow sampling (`sample=` on the `[PMU]` line) needs `scountovf` and the programmable counter.
    azos_arch::pmu::sscofpmf_select(policy::SSCOFPMF.allowed(), dt_has(Dt::Sscofpmf));
    crate::boot::pmu_report("riscv64", azos_arch::pmu::verify());
    // Kconfig n hides Zbb / V from the kernel's own users and from the vDSO hwcap.
    crate::boot::note_dtb_isa(policy::ZBB.gate(info.isa_zbb), info.isa_zbc, info.isa_zknh,
                              V_POLICY.gate(info.isa_v));
    #[cfg(feature = "rvv")]
    azos_arch::fp::set_usable(V_POLICY.gate(info.isa_v));
    spin_select(info.isa_zacas, info.isa_zawrs, info.isa_zihintpause);
}

/// Canary `spin-ext-claim`: claim Zacas and Zawrs whatever the device tree says.
/// The execution probe must refute a false claim and the locks stay on LR/SC.
fn spin_select(dt_zacas: bool, dt_zawrs: bool, dt_pause: bool) {
    let claim = canary!("spin-ext-claim");
    let v = azos_arch::spin::select(policy::ZACAS.gate(dt_zacas || claim),
                                    policy::ZAWRS.gate(dt_zawrs || claim),
                                    policy::ZIHINTPAUSE.gate(dt_pause));
    kprintln!("[SPIN] cas: {}{}; wait: {}{}",
        if azos_arch::spin::zacas_on() { "amocas (Zacas)" } else { "lr/sc" },
        if v.zacas_refuted { " (zacas claimed, refuted by the execution probe)" } else { "" },
        if azos_arch::spin::zawrs_on() { "lr+wrs.nto (Zawrs)" }
            else if azos_arch::spin::pause_on() { "pause" } else { "poll" },
        if v.zawrs_refuted { " (zawrs claimed, refuted by the execution probe)" } else { "" });
}

#[inline(always)]
pub fn firmware_memory(fw: &Firmware) -> FirmwareMemory {
    use azos_drv_base::platform::hw;
    let (mem_start, mem_size, from_firmware) = match &fw.info {
        Some(i) if i.mem_base != 0 && i.mem_size != 0 => (i.mem_base, i.mem_size, true),
        _ => (hw::RAM_BASE, crate::FALLBACK_MEM_SIZE, false),
    };
    let (cpu_count, cpu_source) = match &fw.info {
        Some(i) => (i.num_cpus, "DTB"),
        None => (0, "none"),
    };
    FirmwareMemory { mem_start, mem_size, from_firmware, cpu_count, cpu_map: fw.cpus, cpu_source }
}

/// A PLIC binding is `#interrupt-cells = 1` and carries no trigger. Only an APLIC `sourcecfg` does.
#[inline(always)]
pub fn irq_trigger_controller() -> Option<azos_dtb::IrqController> {
    azos_irq::irqchip::is_aia().then_some(azos_dtb::IrqController::AplicS)
}

#[inline(always)]
pub fn irq_triggers(found: Option<azos_dtb::IrqTriggers>) {
    match found {
        Some(t) => {
            for line in 1..azos_arch::irq::plic::MAX_IRQS {
                if let Some(edge) = t.edge(line) {
                    azos_irq::user_irq::note_dtb_trigger(line, edge);
                }
            }
            let (n, e) = t.counts();
            kprintln!("[IRQ] DTB triggers (APLIC-S): {} sources, {} edge", n, e);
        }
        None => kprintln!("[IRQ] DTB triggers: no S-domain APLIC with 2-cell specifiers"),
    }
}

#[inline(always)]
pub fn firmware_done(_dtb_ptr: usize, num_cpus: usize) {
    let sstc_on = match azos_arch::irq::clint::timer_select(false) {
        azos_arch::irq::clint::TimerMode::Sstc => { kprintln!("[TIMER] stimecmp (Sstc)"); true }
        azos_arch::irq::clint::TimerMode::Sbi => { kprintln!("[TIMER] SBI set_timer"); false }
    };
    // Under `-cpu rv64,sstc=off` the read traps. The boot carries on.
    #[cfg(feature = "qemu")]
    kprintln!("[TIMER] stimecmp probe: {}",
        if azos_arch::irq::clint::stimecmp_probe() { "readable" } else { "trapped" });
    let zicboz_on = azos_arch::cache::zicboz_select(false, 0);
    kprintln!("[MM] Zicboz cbo.zero fast path: {}",
        if zicboz_on { "enabled" } else { "scalar fallback" });
    let zicbom_on = azos_arch::cache::zicbom_select(false, 0);
    // The memory-type field of a leaf. Framebuffer write-combining.
    let svpbmt_on = azos_arch::mmu::svpbmt_select(policy::SVPBMT.allowed(), dt_has(Dt::Svpbmt));
    // 64 KiB leaves. No enable bit. The device tree is the probe.
    let svnapot_on = azos_arch::ext::napot::select(policy::SVNAPOT.allowed(), dt_has(Dt::Svnapot));
    // Whether the hart sets the A bit itself. The firmware enables it.
    let svadu_on = azos_arch::mmu::svadu_select(policy::SVADU.allowed(), dt_has(Dt::Svadu));
    // `n` executes nothing.
    azos_arch::tlb::svinval_select(policy::SVINVAL.allowed(), azos_arch::tlb::svinval_probe);
    crate::entry::riscv64::ext::hv::select(dt_has(Dt::H));
    // Before the first task is switched in. The probe also reads the RCID/MCID widths.
    if azos_arch::ext::ssqosid::select(policy::SSQOSID.allowed(), dt_has(Dt::Ssqosid),
                                       azos_arch::ext::ssqosid::trap_probe) {
        kprintln!("[QOS] Ssqosid srmcfg: partitions 1..={} (RCID = MCID = partition id)",
            azos_arch::ext::ssqosid::max_partition());
    }
    // A hart before Priv 1.12 has none. Each secondary writes its own in `secondary_irq_init`.
    azos_arch::ext::senvcfg::select(policy::SENVCFG.allowed(), azos_arch::ext::senvcfg::trap_probe);
    #[cfg(feature = "hv")]
    crate::entry::riscv64::ext::hv::wire(sstc_on);
    isa_report(zicboz_on, zicbom_on, sstc_on, svpbmt_on, svnapot_on, svadu_on);
    kprintln!("[BOOT] Online CPUs: {} (NR_CPUS: {})", num_cpus, crate::MAX_HARTS);
    kprintln!();
}

/// A level above the hart, or a `require`d extension it lacks, refuses the boot.
fn isa_report(zicboz_on: bool, zicbom_on: bool, sstc_on: bool, svpbmt_on: bool, svnapot_on: bool, svadu_on: bool) {
    use azos_arch_api::isa::Ext;
    if policy::LEVEL_NEEDS_FD && !(dt_has(Dt::F) && dt_has(Dt::D)) {
        crate::boot::isa::refuse_level(policy::LEVEL, "F and D (cpu@0 riscv,isa)");
    }
    if policy::LEVEL_NEEDS_V && !dt_has(Dt::V) {
        crate::boot::isa::refuse_level(policy::LEVEL, "V (cpu@0 riscv,isa)");
    }
    let e = |name, symbol, policy, present| Ext { name, symbol, policy, present };
    crate::boot::isa::report(policy::LEVEL, &[
        e("zicboz", "RV_ZICBOZ", policy::ZICBOZ, zicboz_on),
        e("zicbom", "RV_ZICBOM", policy::ZICBOM, zicbom_on),
        e("sstc", "RV_SSTC", policy::SSTC, sstc_on),
        e("svpbmt", "RV_SVPBMT", policy::SVPBMT, svpbmt_on),
        e("svnapot", "RV_SVNAPOT", policy::SVNAPOT, svnapot_on),
        e("svadu", "RV_SVADU", policy::SVADU, svadu_on),
        e("svinval", "RV_SVINVAL", policy::SVINVAL, azos_arch::tlb::svinval_on()),
        e("zba", "RV_ZBA", policy::ZBA, dt_has(Dt::Zba)),
        e("zbb", "RV_ZBB", policy::ZBB, dt_has(Dt::Zbb)),
        e("zbs", "RV_ZBS", policy::ZBS, dt_has(Dt::Zbs)),
        e("v", "RV_V", V_POLICY, dt_has(Dt::V)),
        e("aia", "RV_AIA", policy::AIA, azos_irq::irqchip::is_aia()),
        e("zawrs", "RV_ZAWRS", policy::ZAWRS, azos_arch::spin::verdict().1),
        e("zacas", "RV_ZACAS", policy::ZACAS, azos_arch::spin::verdict().0),
        e("zihintpause", "RV_ZIHINTPAUSE", policy::ZIHINTPAUSE, azos_arch::spin::verdict().2),
        e("zkr", "RV_ZKR", policy::ZKR, azos_arch::seed::available()),
        e("h", "RV_H", policy::H, crate::entry::riscv64::ext::hv::present()),
        e("ssqosid", "RV_SSQOSID", policy::SSQOSID, azos_arch::ext::ssqosid::available()),
        e("senvcfg", "RV_SENVCFG", policy::SENVCFG, azos_arch::ext::senvcfg::available()),
        e("pmu", "RV_PMU", policy::PMU, azos_arch::pmu::present()),
        e("sscofpmf", "RV_SSCOFPMF", policy::SSCOFPMF, azos_arch::pmu::sscofpmf()),
        e("zicfiss", "RV_ZICFISS", policy::ZICFISS, dt_has(Dt::Zicfiss)),
        e("zicfilp", "RV_ZICFILP", policy::ZICFILP, dt_has(Dt::Zicfilp)),
    ]);
}

#[inline(always)]
pub fn mmu_enabled() {
    kprintln!("[MM] Sv39 paging ENABLED");
    crate::entry::riscv64::smp::publish_kernel_satp();
}

/// User tables copy only the kernel half. RAM is not mapped in the user range.
#[inline(always)]
pub fn restrict_low_half() {}

#[inline(always)]
pub fn verify_guards() {}

#[inline(always)]
pub fn post_heap(heap_start: usize, kernel_end_aligned: usize) {
    crate::entry::riscv64::ext::zicboz::selfcheck();
    kprintln!();

    // S-mode cannot write PMP CSRs. OpenSBI sets a permissive PMP. W^X is the page tables.
    {
        use azos_arch::ext::pmp::{pmp_regions, N_PMP_REGIONS};
        use azos_drv_base::platform::hw::KERNEL_LOAD;
        // Physical addresses: the image's end is its frame's, not the slid VA
        // a KASLR boot runs it at (`heap_start` is already physical).
        let pmp = pmp_regions(KERNEL_LOAD, azos_mm::addr::virt_to_phys(kernel_end_aligned), heap_start, crate::HEAP_SIZE);
        kprintln!("[PMP] Intended policy ({} regions + deny catch-all):", N_PMP_REGIONS);
        for (i, r) in pmp.iter().enumerate() {
            kprintln!("[PMP]  {}: {:20}  {:010x}-{:010x}  {}{}{}",
                i, r.name,
                r.base, r.base + r.size,
                if r.perm.r { 'R' } else { '-' },
                if r.perm.w { 'W' } else { '-' },
                if r.perm.x { 'X' } else { '-' },
            );
        }
        kprintln!("[PMP] Running under OpenSBI — W^X enforced by VMM page tables");
        kprintln!();
    }

}

#[inline(always)]
pub fn irqchip_init(hart_id: usize, _dtb_ptr: usize) {
    if azos_irq::irqchip::is_aia() {
        kprintln!("[IRQ] Initializing AIA (APLIC MSI mode + IMSIC)...");
    } else {
        kprintln!("[IRQ] Initializing PLIC...");
    }
    azos_irq::irqchip::init(hart_id as u32);
    azos_irq::irqchip::init_aia_domain();
}

/// STIE waits until `scheduler::start`. Earlier, the tick preempts `kernel_main` and the boot CPU never reaches `wake_harts`.
#[inline(always)]
pub fn irq_enable_early() {
    let sie = cpu::read_sie();
    cpu::write_sie(sie | cpu::SIE_SEIE | cpu::SIE_SSIE);
    azos_arch::ARCH.enable_all();
}

/// QEMU `virt` wires slot `n` to `VIRTIO_IRQ_BASE + n`. VF2 and K1 have no virtio-mmio window.
#[inline(always)]
pub fn virtio_mmio_line(slot: usize, _base: usize) -> Option<u32> {
    #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
    { Some(azos_drv_base::platform::hw::VIRTIO_IRQ_BASE + slot as u32) }
    #[cfg(any(feature = "starfive", feature = "spacemit"))]
    { let _ = slot; None }
}

/// The returned hart is the context [`kernel_line_release`] masks, whichever hart that runs on.
pub fn kernel_line_enable(irq: u32) -> Option<u32> {
    let hart = azos_arch::Cpu::hart_id(&azos_arch::ARCH) as u32;
    let _ = azos_irq::irqchip::wire_aia_source(irq, hart);
    azos_irq::irqchip::enable_irq(hart, irq);
    Some(hart)
}

/// The message that raises identity `token` on `cpu`: its IMSIC file, where the identity is enabled first. The file it leaves keeps it
/// enabled, for a message already on its way.
#[cfg(feature = "nvme")]
pub fn retarget_vector(_route: u32, _vec: u16, token: u32, cpu: u32) -> Option<Option<(u64, u32)>> {
    if !azos_irq::irqchip::enable_irq(cpu, token) {
        return None;
    }
    azos_irq::irqchip::msi_target_addr(cpu).map(|addr| Some((addr, token)))
}

pub fn kernel_line_release(irq: u32, hart: u32) {
    azos_irq::irqchip::release_wired(hart, irq);
}

#[cfg(feature = "net")]
#[inline(always)]
pub fn net_mmio_unmask(hart: usize, line: u32) {
    if let Some(cfg) = azos_irq::irqchip::wire_aia_source(line, hart as u32) {
        kprintln!("[IRQ] APLIC source {} -> hart {} sourcecfg={:#x}", line, hart, cfg);
    }
    azos_irq::irqchip::enable_irq(hart as u32, line);
}

#[inline(always)]
pub fn console_line() -> bool {
    crate::trap::Kernel::console_rx().1
}

/// The UART's interrupt: the same handler on every ISA, registered before the line is enabled.
pub fn console_irq(hart_id: usize, _dtb_ptr: usize) {
    if !crate::boot::line_handlers::bind(
        azos_console::uart::console_irq(), crate::boot::line_handlers::console, azos_irq::desc::THREADABLE)
    {
        return;
    }
    if let Some(cfg) = azos_irq::irqchip::wire_aia_source(
        azos_console::uart::console_irq(), hart_id as u32)
    {
        kprintln!("[IRQ] APLIC source {} -> hart {} sourcecfg={:#x}",
            azos_console::uart::console_irq(), hart_id, cfg);
    }
    azos_irq::irqchip::enable_irq(hart_id as u32, azos_console::uart::console_irq());
    azos_console::uart::enable_irq();
    azos_console::uart::set_rx_wake_wired();
    kprintln!("[IRQ] UART IRQ enabled (ring buffer RX)");
    azos_console::uart::enable_tx_irq();
    crate::irq_thread::register(azos_console::uart::console_irq(), azos_topology::IrqLineClass::Console);
}

/// `scounteren.TM` lets U-mode read the counter. `vdso-force-syscall` keeps the trap.
#[inline(always)]
pub fn timebase_hz() -> u64 {
    azos_time::TIMER_FREQ
}

/// An IMSIC file is enabled by CSR from its own hart: another hart asks through the mailbox and an IPI.
#[inline(always)]
pub fn msi_hooks() -> azos_arch_api::MsiHooks {
    azos_arch_api::MsiHooks {
        supported: || azos_irq::irqchip::is_aia() && crate::boot::dma::ring3_msi_allowed(),
        alloc: azos_irq::irqchip::user_msi_alloc,
        free: azos_irq::irqchip::user_msi_free,
        enable: azos_irq::irqchip::user_msi_enable,
        message: |id, hart, _rid| {
            azos_irq::irqchip::msi_target_addr(hart).map(|a| (a, id))
        },
    }
}

/// The first hart a ring-3 line may be routed to. Each secondary joins in `secondary_main`.
#[inline(always)]
pub fn irq_routing_init(hart_id: usize) {
    azos_irq::user_irq::set_boot_hart(hart_id as u32);
    kprintln!("[IRQ] Traps + interrupts active");
    kprintln!();
}

#[inline(always)]
pub fn smp_probe(_dtb_ptr: usize) {}

#[inline(always)]
pub fn timer_init() {}

#[inline(always)]
pub fn boot_selftests() {}

pub fn arch_map_late_mmio() {}

/// Never returns: arms the tick, restates `tp`, and starts the scheduler.
pub fn arch_enter_scheduler(hart_id: usize) -> ! {
    crate::boot_stack_report();

    // `kernel_main` is no task. A tick that switches away saves nothing and drops the rest of this function.
    if cpu::read_sie() & cpu::SIE_STIE != 0 {
        azos_records::kerr!("[SCHED] Boot hart FAILED: timer interrupt enabled before the end of kernel_main");
    }
    kprintln!("[SCHED] Starting scheduler on boot CPU — tasks will now preempt...");
    kprintln!();
    let _ = azos_arch::ARCH.disable_all();

    // Before STIE. An IPI can already arrive, and `trap_resched` returns while this is false.
    crate::trap::RESCHED.set_live();

    azos_time::set_next_tick(hart_id as u32);
    cpu::write_sie(cpu::read_sie() | cpu::SIE_STIE);

    // From here `context_switch` keeps `tp`: it saves `context.tp` as bookkeeping and never loads it.
    unsafe { core::arch::asm!("mv tp, {}", in(reg) hart_id, options(nostack, nomem)); }

    azos_sched::start()
}

/// No legacy port pair: without an ECAM window every function reads as absent.
#[cfg(feature = "pci")]
pub fn pci_port_read32(_bus: u8, _device: u8, _function: u8, _offset: u16) -> u32 {
    u32::MAX
}

#[cfg(feature = "pci")]
pub fn pci_port_write32(_bus: u8, _device: u8, _function: u8, _offset: u16, _val: u32) {}

/// Before the `.data.ro_after_init` seal. The hook is a set-once `azos_common::ro_hook!`.
pub fn install_resume() {
    crate::entry::riscv64::resume::install();
}


#[cfg(feature = "ktest")]
pub(crate) const USER_STATE: &[&str] = &["scounteren", "senvcfg"];

/// `scounteren` opens the clock and at most `cycle` and `instret`, never an `hpmcounter`.
#[cfg(feature = "ktest")]
pub(crate) fn user_visible_state_wrong(_cpu: usize, bad: &mut dyn FnMut(usize, u64)) {
    let en: u64;
    // SAFETY: an S-mode CSR read.
    unsafe { core::arch::asm!("csrr {0}, scounteren", out(reg) en, options(nomem, nostack, preserves_flags)) };
    // CY (bit 0), TM (1), IR (2): TM always, nothing above IR.
    if en & !0b111 != 0 || en & 0b010 == 0 {
        bad(0, en);
    }
    match azos_arch::ext::senvcfg::read() {
        Some(v) if v != azos_arch::ext::senvcfg::USER_ENV => bad(1, v as u64),
        _ => {}
    }
}
