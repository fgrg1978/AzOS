// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `stvec`, the PLIC or AIA, Sstc against SBI `set_timer`, Zicboz, the MMIO windows, and the `sie` enables.

use azos_records::kprintln;
use azos_arch::cpu;
use azos_arch::Interrupts;
use azos_arch::{FirmwareMemory, MemorySource};
use azos_arch_api::isa::riscv64 as policy;

/// The ISA name the scheduler smoke lines print.
#[cfg(any(feature = "lat-smoke", feature = "pifast-smoke", feature = "sched-rt-smoke", feature = "sched-rt-util"))]
pub(crate) const ISA: &str = "riscv64";
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};


/// One bit per [`Dt`] entry. No DTB leaves it zero.
static DT_ISA: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
#[repr(u32)]
enum Dt { Zicboz = 1, Sstc = 2, Svpbmt = 4, Zba = 8, Zbb = 16, Zbs = 32, V = 64, Aia = 128,
         Zawrs = 1024, Zacas = 2048, Zihintpause = 4096, H = 8192, Svnapot = 16384, Svadu = 32768, Ssqosid = 65536,
         Sscofpmf = 131072, Zicfiss = 262144, Zicfilp = 524288, Svade = 1048576 }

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
    /// The tree the firmware gave, read or not. 0: none.
    dtb: usize,
    /// The boot hart is CPU 0, then `/cpus` in document order.
    cpus: azos_percpu::CpuMap,
}

/// The console is the firmware's.
static FIRMWARE_CONSOLE: AtomicBool = AtomicBool::new(false);

/// The UART the tree names, or none: a window in the vDSO page's 2 MiB slot is refused, as the bus refuses one.
/// QEMU's is taken only by a QEMU build given no tree.
#[inline(always)]
pub fn pre_console(fw_table: usize, dt: Option<&azos_dtb::DtbInfo>) {
    use azos_board::{choose, BoardSource, Choice, ConsoleKind};
    use azos_drv_base::platform::hw;
    // SAFETY: the firmware's tree, which `early_main` just parsed in place.
    let board = dt.and_then(|_| unsafe { azos_board::Dtb::new(fw_table as *const u8) }.probe().ok());
    let named = board.and_then(|b| azos_board::publish(b).ok()).and_then(|b| b.console).filter(|c| {
        let dw = match c.kind {
            ConsoleKind::Ns16550 => false,
            ConsoleKind::DwApb => true,
            ConsoleKind::Pl011 | ConsoleKind::Bcm2835Aux => return false,
        };
        !azos_abi::vdso::vdso_shares_a_2mib_slot_with(c.base as usize, 0x1000)
            && azos_console::uart::select_console(c.base as usize, c.reg_shift, c.io_width == 4, dw, c.irq)
    });
    // Kconfig RV_DBCN: the firmware's console when no UART is driven, or whatever the tree names.
    let firmware = |wanted: bool| {
        let on = wanted && azos_arch::firmware::debug_console_available();
        if on {
            azos_console::uart::select_firmware_console(azos_arch::firmware::debug_console_byte);
        }
        FIRMWARE_CONSOLE.store(on, Ordering::Relaxed);
        on
    };
    if firmware(azos_limits::RV_DBCN_ALWAYS) {
        return;
    }
    match choose(named, fw_table != 0, azos_drv_base::ON_QEMU) {
        Choice::Found(_) => {}
        Choice::Configured => {
            azos_console::uart::select_console(hw::UART_BASE, 0, false, false, hw::UART_IRQ);
        }
        Choice::Absent => {
            if !firmware(!azos_limits::RV_DBCN_NEVER) {
                azos_console::uart::select_no_console();
            }
        }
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
    if FIRMWARE_CONSOLE.load(Ordering::Relaxed) {
        kprintln!("[BOOT] Console:  the firmware's (SBI DBCN), output only");
    } else if azos_console::uart::mmio_base() == 0 {
        azos_records::kwarn!("[BOOT] Console:  none: no UART this kernel drives is named, lines go to the kernel log only");
    }

}

pub fn kernel_cmdline(dtb_ptr: usize, out: &mut [u8]) -> Option<usize> {
    if dtb_ptr == 0 {
        return None;
    }
    // SAFETY: the firmware's device-tree pointer, as `dtb_parse` reads it.
    unsafe { azos_dtb::dtb_bootargs(dtb_ptr as *const u8, out) }
}

/// One of [`policy::Level::tokens`] in the parsed tree. A token the parser does not read is one no hart has.
fn declares(i: &azos_dtb::DtbInfo, token: &str) -> bool {
    match token {
        "f" => i.isa_f,
        "d" => i.isa_d,
        "v" => i.isa_v,
        "zba" => i.isa_zba,
        "zbb" => i.isa_zbb,
        "zbs" => i.isa_zbs,
        "zihintpause" => i.isa_zihintpause,
        "zicbom" => i.isa_zicbom,
        "zicboz" => i.isa_zicboz,
        "zfhmin" => i.isa_zfhmin,
        "svpbmt" => i.isa_svpbmt,
        "zawrs" => i.isa_zawrs,
        "zicond" => i.isa_zicond,
        "zcb" => i.isa_zcb,
        "zfa" => i.isa_zfa,
        "svnapot" => i.isa_svnapot,
        "sstc" => i.isa_sstc,
        "sscofpmf" => i.isa_sscofpmf,
        _ => false,
    }
}

/// Does one hart's device-tree entry declare the baseline level and every `require`d extension? The kernel may be compiled with them,
/// so a hart without one is never started: it could trap before any check of its own.
fn has_required(i: &azos_dtb::DtbInfo) -> bool {
    policy::LEVEL.lacks(|t| declares(i, t)).is_none()
        && [(V_POLICY, i.isa_v), (policy::ZICBOZ, i.isa_zicboz), (policy::ZICBOM, i.isa_zicbom), (policy::SSTC, i.isa_sstc),
            (policy::SVPBMT, i.isa_svpbmt), (policy::SVNAPOT, i.isa_svnapot), (policy::SVADU, i.isa_svadu),
            (policy::ZBA, i.isa_zba), (policy::ZBB, i.isa_zbb), (policy::ZBS, i.isa_zbs), (policy::ZAWRS, i.isa_zawrs),
            (policy::ZACAS, i.isa_zacas), (policy::ZIHINTPAUSE, i.isa_zihintpause), (policy::ZKR, i.isa_zkr), (policy::H, i.isa_h),
            (policy::SSQOSID, i.isa_ssqosid), (policy::SSCOFPMF, i.isa_sscofpmf), (policy::ZICFISS, i.isa_zicfiss),
            (policy::ZICFILP, i.isa_zicfilp)]
            .iter().all(|&(p, has)| has || p != azos_arch_api::isa::ExtPolicy::Require)
}

/// This hart's identity, by the firmware.
pub(crate) fn this_core() -> Option<azos_arch::cpu::errata::CoreId> {
    azos_arch::firmware::core_ids().map(|[vendor, arch, imp]| azos_arch::cpu::errata::CoreId { vendor, arch, imp })
}

#[inline(always)]
pub fn firmware_table(hart_id: usize, dtb_ptr: usize, mut dt: Option<azos_dtb::DtbInfo>) -> Firmware {
    if let Some(info) = &mut dt {
        let id = this_core();
        let verdict = azos_arch::cpu::errata::ghostwrite(id);
        if let Some(id) = id {
            kprintln!("[ERRATA] core {:#x}:{:#x}:{:#x} ghostwrite: {}", id.vendor, id.arch, id.imp, verdict.label());
        }
        if let Some(why) = verdict.open() {
            azos_records::kwarn!("[ERRATA] ghostwrite: {}", why);
        }
        // The one reader of the tree's V: the kernel's own users, the hwcap and a `require` all follow it.
        info.isa_v &= azos_arch::cpu::errata::vector_allowed(id);
    }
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
    Firmware { info: dt, dtb: dtb_ptr, cpus }
}

/// Before the MMIO mapping and the IRQ init. Both consult the selection.
#[inline(always)]
pub fn irqchip_probe(fw: &Firmware) {
    use azos_arch::irq::plic;
    use azos_board::{choose, Choice};
    // A window in the vDSO page's 2 MiB slot is not taken.
    let named = azos_board::board().plic.filter(|p| {
        let clear = !azos_abi::vdso::vdso_shares_a_2mib_slot_with(p.base as usize, 0x40_0000);
        if !clear {
            azos_records::kerr!("[DTB] PLIC {:#x} shares the vDSO page's 2 MiB slot: not used", p.base);
        }
        clear
    });
    match choose(named, fw.dtb != 0, azos_drv_base::ON_QEMU) {
        Choice::Found(p) => {
            if p.harts == 0 {
                azos_records::kerr!("[DTB] PLIC {:#x}: no hart context map read: no hart takes its interrupts", p.base);
            }
            plic::configure(p.base as usize, &p.s_context[..p.harts as usize]);
        }
        // QEMU's, as the driver starts.
        Choice::Configured => {}
        Choice::Absent => plic::configure(0, &[]),
    }
    let Some(info) = &fw.info else { return };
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
        let (files, entries) = imsic_files(fw.dtb);
        if files == entries && files != 0 {
            kprintln!("[DTB] IMSIC: {} of {} harts have a supervisor file", files, entries);
        } else {
            azos_records::kerr!("[DTB] IMSIC: {} of {} harts have a supervisor file", files, entries);
        }
    }
}

/// Publishes the supervisor file of every hart the S-level IMSIC node names.
/// Returns `(files, harts named)`. A hart without one takes no MSI.
fn imsic_files(dtb: usize) -> (usize, usize) {
    use azos_arch::irq::imsic::{self, File, Geometry};
    // SAFETY: the firmware's tree, which `firmware_table` read.
    let Some(t) = (unsafe { azos_dtb::dtb_imsic_files(dtb as *const u8) }) else { return (0, 0) };
    let lines = &t.harts[..t.n as usize];
    let named = lines.iter().filter(|&&h| h != azos_dtb::IMSIC_NO_HART).count();
    let regions = &t.regions[..t.n_regions as usize];
    let Some(g) = Geometry::from_dt(t.guest_index_bits, t.hart_index_bits, t.group_index_bits, t.group_index_shift, lines.len())
    else {
        return (0, named);
    };
    let entries = lines.iter().enumerate().filter(|&(_, &h)| h != azos_dtb::IMSIC_NO_HART).map(|(i, &h)| (i, h));
    let n = if canary!("imsic-flat-stride") {
        let base = regions[0].0;
        imsic::publish(entries.map(|(_, hart)| File { hart, addr: base + hart as u64 * g.stride(), index: hart }), regions)
    } else {
        imsic::publish(imsic::resolve(&g, regions, entries), regions)
    };
    (n, named)
}

/// The clock starts here, from the firmware's rate. Without one the board's (Kconfig `RV_TIMEBASE_HZ`); a rate that cannot be is a machine whose deadlines cannot be kept.
#[inline(always)]
pub fn timer_probe(fw: &Firmware) {
    if let Some(info) = &fw.info {
        // Kconfig RV_SSTC = n: SBI, even when cpu@0 declares Sstc.
        azos_arch::irq::clint::timer_select(
            cfg!(not(feature = "timer-sbi-only")) && policy::SSTC.gate(info.isa_sstc),
        );
    }
    let hz = match fw.info.as_ref().map(|i| (i.timer_freq, i.timer_freq_differs)) {
        Some((_, true)) => panic!("[TIMER] the harts' timebase-frequency differ: no common clock"),
        Some((hz, _)) if hz != 0 => hz,
        _ => {
            let hz = azos_limits::RV_TIMEBASE_HZ as u64;
            azos_records::kwarn!("[TIMER] the firmware gives no timebase-frequency: {} Hz (RV_TIMEBASE_HZ)", hz);
            hz
        }
    };
    if !azos_arch::timer::clock_init(hz) {
        panic!("[TIMER] timebase-frequency {} Hz is not a counter's rate", hz);
    }
    if canary!("clock-scale-skip") {
        azos_arch::timer::clock_unscaled();
    }
    kprintln!("[TIMER] time CSR at {} Hz, clock at {} Hz", hz, azos_time::TIMER_FREQ);
}

/// Before `pmm::init`. `alloc_page`'s first zero-fill consults the choice.
/// Runtime gate canary `canary=zicboz-skip`: the DTB's Zicboz is ignored.
#[inline(always)]
pub fn cpu_features(fw: &Firmware) {
    // Before anything uses the level. Canary `canary=rv-level-ignore`: it is not checked.
    if let Some(missing) = policy::LEVEL.lacks(|t| fw.info.as_ref().is_some_and(|i| declares(i, t))) {
        if !canary!("rv-level-ignore") {
            crate::boot::isa::refuse_level(policy::LEVEL.name(), missing);
        }
    }
    let Some(info) = &fw.info else { return };
    let mut dt = 0u32;
    for (on, bit) in [(info.isa_zicboz, Dt::Zicboz), (info.isa_sstc, Dt::Sstc),
                      (info.isa_svpbmt, Dt::Svpbmt), (info.isa_zba, Dt::Zba),
                      (info.isa_zbb, Dt::Zbb), (info.isa_zbs, Dt::Zbs), (info.isa_v, Dt::V),
                      (info.aplic_base != 0 && info.imsic_base != 0, Dt::Aia),
                      (info.isa_zawrs, Dt::Zawrs), (info.isa_zacas, Dt::Zacas),
                      (info.isa_zihintpause, Dt::Zihintpause), (info.isa_h, Dt::H),
                      (info.isa_svnapot, Dt::Svnapot), (info.isa_svadu, Dt::Svadu),
                      (info.isa_ssqosid, Dt::Ssqosid), (info.isa_sscofpmf, Dt::Sscofpmf),
                      (info.isa_zicfiss, Dt::Zicfiss), (info.isa_zicfilp, Dt::Zicfilp),
                      (info.isa_svade, Dt::Svade)] {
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
    #[cfg(feature = "rvv")]
    azos_arch::fp::set_usable(V_POLICY.gate(info.isa_v));
    spin_select(info.isa_zacas, info.isa_zawrs, info.isa_zihintpause);
    publish_hwcap(info);
}

/// Kconfig n hides an extension from the kernel's own users and from the vDSO hwcap. Zicboz and Zicbom are not here: ring 3 has them only
/// through `senvcfg` (`senvcfg::USER_ENV`). Zawrs and Zacas are what the execution probe saw, as a hart may trap `wrs.nto` (`mstatus.TW`).
fn publish_hwcap(info: &azos_dtb::DtbInfo) {
    use azos_abi::vdso::*;
    let fd = info.isa_f && info.isa_d;
    azos_arch::ext::user_isa::publish(fd, info.isa_ztso);
    crate::boot::note_dtb_isa(&[
        (policy::ZBB.gate(info.isa_zbb), HWCAP_RV_ZBB), (info.isa_zbc, HWCAP_RV_ZBC), (info.isa_zknh, HWCAP_RV_ZKNH),
        (V_POLICY.gate(info.isa_v), HWCAP_RV_V), (fd, HWCAP_RV_FD), (policy::ZBA.gate(info.isa_zba), HWCAP_RV_ZBA),
        (policy::ZBS.gate(info.isa_zbs), HWCAP_RV_ZBS), (info.isa_zicond, HWCAP_RV_ZICOND), (fd && info.isa_zfa, HWCAP_RV_ZFA),
        (fd && info.isa_zfhmin, HWCAP_RV_ZFH), (info.isa_zcb, HWCAP_RV_ZCB), (azos_arch::spin::zawrs_on(), HWCAP_RV_ZAWRS),
        (azos_arch::spin::zacas_on(), HWCAP_RV_ZACAS), (info.isa_ztso, HWCAP_RV_ZTSO),
    ]);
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
    let (mem_start, mem_size, source) = match &fw.info {
        // RAM may start at 0 (the K1): only the size says the node was read.
        Some(i) if i.mem_size != 0 => (i.mem_base, i.mem_size, MemorySource::Firmware),
        _ => MemorySource::without_firmware(azos_limits::BOOT_RAM_FALLBACK, hw::RAM_BASE, azos_limits::RAM_SIZE),
    };
    // A bank past the map of RAM has no address.
    let limit = azos_arch::mmu::kaslr::ram_ceiling(azos_mm::kstack::WINDOW);
    let mem_size = mem_size.min(limit.saturating_sub(mem_start));
    let (cpu_count, cpu_source) = match &fw.info {
        Some(i) => (i.num_cpus, "DTB"),
        None => (0, "none"),
    };
    FirmwareMemory { mem_start, mem_size, source, cpu_count, cpu_map: fw.cpus, cpu_source }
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
    // Whether the hart sets the A bit itself. Canary `canary=svadu-token-trust`: `svade` beside `svadu` is ignored.
    let svade = dt_has(Dt::Svade) && !canary!("svadu-token-trust");
    let svadu_on = azos_arch::mmu::svadu_select(policy::SVADU.allowed(), dt_has(Dt::Svadu), svade,
                                                azos_arch::firmware::ask_pte_ad_update);
    kprintln!("[MM] PTE A/D update: {}", if svadu_on { "hardware (Svadu)" } else { "software (Svade)" });
    misaligned_hart_init(0);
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

/// Kconfig RV_MISALIGNED_KILL, on each hart: the firmware stops emulating misaligned accesses of ring 3. Canary `canary=misaligned-boot-only`: only the boot hart asks.
pub(crate) fn misaligned_hart_init(cpu: usize) {
    if !azos_limits::RV_MISALIGNED_KILL || (cpu != 0 && canary!("misaligned-boot-only")) {
        return;
    }
    let e = azos_arch::firmware::ask_misaligned_delegation();
    if e != 0 {
        azos_records::kwarn!("[ISA] cpu {}: misaligned accesses of ring 3 stay with the hart or its firmware (FWFT error {})", cpu, e);
    }
}

/// A `require`d extension the boot did not find refuses the boot.
fn isa_report(zicboz_on: bool, zicbom_on: bool, sstc_on: bool, svpbmt_on: bool, svnapot_on: bool, svadu_on: bool) {
    use azos_arch_api::isa::Ext;
    let e = |name, symbol, policy, present| Ext { name, symbol, policy, present };
    crate::boot::isa::report(policy::LEVEL.name(), &[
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
        e("imsic-ipi", "RV_IPI_IMSIC", policy::IPI_IMSIC, azos_arch::ipi::reserved()),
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
    use azos_arch::mmu::satp;
    // Canary `canary=satp-mode-fixed`: the probe is skipped and the hart answers Sv39.
    match satp::probe_this_hart(canary!("satp-mode-fixed")) {
        Some(deepest) => {
            satp::set_active(satp::select(deepest, satp::CAP, satp::LAYOUT_MAX));
            kprintln!("[MM] {} paging ENABLED (deepest satp mode {}, cap {})",
                satp::active().name(), deepest.name(), satp::CAP.name());
        }
        None => kprintln!("[MM] {} paging ENABLED (satp mode not probed)", satp::active().name()),
    }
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
    if policy::IPI_IMSIC.allowed() {
        let on = !canary!("ipi-firmware-forced")
            && azos_arch::ipi::open(azos_percpu::nr_cpu_ids(), azos_mm::vmm::va_is_kernel_mapped);
        if !on && policy::IPI_IMSIC == azos_arch_api::isa::ExtPolicy::Require {
            panic!("[IRQ] RV_IPI_IMSIC is require: a hart has no IMSIC file the kernel can write");
        }
        kprintln!("[IRQ] IPIs and remote fences: {}", if on { "IMSIC" } else { "firmware" });
    }
}

/// STIE waits until `scheduler::start`. Earlier, the tick preempts `kernel_main` and the boot CPU never reaches `wake_harts`.
#[inline(always)]
pub fn irq_enable_early() {
    let sie = cpu::read_sie();
    cpu::write_sie(sie | cpu::SIE_SEIE | cpu::SIE_SSIE);
    azos_arch::ARCH.enable_all();
}

/// The virtio-mmio transports of the machine.
#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub fn firmware_virtio(dtb_ptr: usize, sink: &mut dyn FnMut(azos_drv_virtio::virtio::slots::Window)) {
    crate::boot::hwbus::tree_virtio(dtb_ptr, sink)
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
pub fn retarget_vector(rid: u32, _vec: u16, token: u32, cpu: u32) -> Option<Option<(u64, u32)>> {
    if !azos_irq::irqchip::enable_irq(cpu, token) {
        return None;
    }
    let file = azos_irq::irqchip::msi_target_addr(cpu)?;
    azos_dma::registry::domain_for(Some(rid)).message((file, token)).ok().map(Some)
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
    let irq = azos_console::uart::console_irq();
    if irq == 0 {
        kprintln!("[IRQ] no UART interrupt in the DTB: RX interrupt not wired, console polled");
        return;
    }
    if !crate::boot::line_handlers::bind(irq, crate::boot::line_handlers::console, azos_irq::desc::THREADABLE) {
        return;
    }
    if let Some(cfg) = azos_irq::irqchip::wire_aia_source(irq, hart_id as u32) {
        kprintln!("[IRQ] APLIC source {} -> hart {} sourcecfg={:#x}", irq, hart_id, cfg);
    }
    azos_irq::irqchip::enable_irq(hart_id as u32, irq);
    azos_console::uart::enable_irq();
    azos_console::uart::set_rx_wake_wired();
    kprintln!("[IRQ] UART IRQ enabled (ring buffer RX)");
    azos_console::uart::enable_tx_irq();
    crate::irq_thread::register(irq, azos_topology::IrqLineClass::Console);
}

#[inline(always)]
pub fn timebase_hz() -> u64 {
    azos_time::TIMER_FREQ
}

/// An IMSIC file is enabled by CSR from its own hart: another hart asks through the mailbox and an IPI.
#[inline(always)]
pub fn msi_hooks() -> azos_arch_api::MsiHooks {
    azos_arch_api::MsiHooks {
        supported: || azos_irq::irqchip::is_aia() && crate::boot::dma::ring3_msi_allowed(false),
        alloc: azos_irq::irqchip::user_msi_alloc,
        free: |id| {
            if !identity_unrouted(id) {
                azos_records::kwarn!("[IRQ] message identity {} stays with its function: the IOMMU did not let it go", id);
                return;
            }
            azos_irq::irqchip::user_msi_free(id)
        },
        enable: azos_irq::irqchip::user_msi_enable,
        message: |id, hart, rid| {
            let file = azos_irq::irqchip::msi_target_addr(hart)?;
            #[cfg(feature = "iommu-riscv")]
            if rid != azos_arch_api::MSI_RID_NONE {
                return crate::boot::dma::msi_message(rid, id, file, msi_window_at()?);
            }
            let _ = rid;
            Some((file, id))
        },
    }
}

/// No function raises identity `id` through an IOMMU any more, so it can be another's.
pub fn identity_unrouted(id: u32) -> bool {
    #[cfg(feature = "iommu-riscv")]
    let gone = crate::boot::dma::msi_unroute(id);
    #[cfg(not(feature = "iommu-riscv"))]
    let gone = {
        let _ = id;
        true
    };
    gone
}

/// Where a function's MSI window is: at the interrupt files, which are nobody's memory. The unit takes the writes before they reach one.
#[cfg(feature = "iommu-riscv")]
fn msi_window_at() -> Option<u64> {
    let files = azos_irq::irqchip::msi_target_addr(0)?;
    Some(files & !(azos_iommu::riscv::MSI_WINDOW_BYTES - 1))
}

/// Where function `rid` writes its messages behind an IOMMU: a window in which each page raises one identity. Never an interrupt
/// file, which takes any identity from whoever reaches it. `None` without AIA, or with a unit that makes no window; `Err` when
/// it makes them and this function got none.
#[cfg(feature = "iommu-riscv")]
pub fn msi_doorbell(rid: u32) -> Result<Option<azos_iommu::domain::Region>, azos_iommu::IommuError> {
    msi_window_at().map_or(Ok(None), |at| crate::boot::dma::msi_window(rid, at))
}

/// The device tree names memory and the platform's registers.
pub const FIRMWARE_WINDOWS: Option<fn(&mut dyn FnMut(azos_drv_bus::hwbus::WindowRefusal, u64, u64)) -> bool> = None;

/// No firmware service in ring 3 here.
pub const FIRMWARE_OFFER: Option<fn()> = None;

/// The device tree says nothing of whose the errors of PCI Express are.
#[cfg(feature = "pci")]
pub(crate) const FIRMWARE_ERRORS: Option<crate::boot::pci_errors::Firmware> = None;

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

/// VF2 and K1 have no virtio-mmio window.
pub fn arch_map_late_mmio() {
    #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
    crate::boot::hwbus::map_virtio_windows();
}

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
