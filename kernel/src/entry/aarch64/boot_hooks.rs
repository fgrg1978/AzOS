// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The aarch64 steps of early boot: SCTLR and the DTB, the GIC, PSCI and the EL1 timer.

use azos_arch_api::isa::aarch64 as policy;

/// The ISA name the scheduler smoke lines print.
#[cfg(any(feature = "lat-smoke", feature = "pifast-smoke", feature = "sched-rt-smoke", feature = "sched-rt-util"))]
pub(crate) const ISA: &str = "aarch64";
use core::sync::atomic::{AtomicU64, Ordering};
use azos_records::kprintln;
use azos_arch::{FirmwareMemory, MemorySource};
use azos_arch::irq::{bcm2836, gic, gicv2};
use azos_arch::{timer as arch_timer, Interrupts, ARCH};
use azos_drv_base::platform::hw;
use core::sync::atomic::Ordering as AOrdering;

static SCTLR_BEFORE_FIRST_LOCK: AtomicU64 = AtomicU64::new(0);

pub struct Firmware {
    info: Option<azos_dtb::DtbInfo>,
    cpus: azos_percpu::CpuMap,
    gic: Option<azos_irq::gic::Gic>,
}

/// Written by boot.S before the drop, or left 0 when none was needed.
fn entered_at_el2() -> bool {
    unsafe extern "C" {
        static boot_entry_el: u8;
    }
    unsafe { core::ptr::read_volatile(&raw const boot_entry_el) != 0 }
}

/// Before `uart::init`. Its spinlock is the first atomic, and the MMU must already be on.
#[inline(always)]
pub fn pre_console(dtb_ptr: usize, dt: Option<&azos_dtb::DtbInfo>) {
    arch_timer::clock_init();
    SCTLR_BEFORE_FIRST_LOCK.store(azos_arch::sysregs::read_sctlr_el1(), Ordering::Relaxed);
    console_probe(dtb_ptr, dt);
    publish_board(dtb_ptr, dt);
    // Before the first lock. `+lse` or `+rcpc` would fault on an older core at that atomic.
    let regs = azos_arch::cpu::features::read_id_regs();
    if let Some(missing) = azos_arch::cpu::features::level_missing(&regs, policy::LEVEL_MINOR) {
        crate::boot::isa::refuse_level(policy::LEVEL, missing);
    }
    // `A64_PAN=probe`. Every UserAccess window keys on this, and boot.S already set PSTATE.PAN from it.
    azos_arch::sysregs::pan_init(regs.pan());
}


fn publish_board(dtb_ptr: usize, dt: Option<&azos_dtb::DtbInfo>) {
    use azos_board::BoardSource;
    if dt.is_none() {
        return;
    }
    // SAFETY: the loader's tree, readable through the bootstrap map.
    if let Ok(b) = unsafe { azos_board::Dtb::new(dtb_ptr as *const u8) }.probe() {
        let _ = azos_board::publish(b);
    }
}

/// The UART the tree names, or none: QEMU's PL011 stays only in a QEMU build given no tree. The early trap follows.
fn console_probe(dtb_ptr: usize, dt: Option<&azos_dtb::DtbInfo>) {
    use azos_board::{choose, Choice};
    match choose(console_from_dt(dtb_ptr, dt), dtb_ptr != 0, azos_drv_base::ON_QEMU) {
        Choice::Found(()) | Choice::Configured => {}
        Choice::Absent => {
            azos_console::uart::select_no_console();
            crate::entry::aarch64::AZOS_EARLY_UART.store(0, Ordering::Relaxed);
        }
    }
}

/// 0 means the tree named no UART.
static DT_CONSOLE: AtomicU64 = AtomicU64::new(0);
static DT_CONSOLE_AUX: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static DT_DEVICE_BLOCKS: AtomicU64 = AtomicU64::new(0);

/// What the tree does not call RAM leaves the bootstrap maps, which took the whole DRAM gigabyte for it: a Pi 3's console sits there, and is Device after this. A tree that gives no map is refused in `early_main`.
fn restrict_window(tree: *const u8) {
    let mut map = azos_dtb::BootMemMap::EMPTY;
    // SAFETY: the loader's tree, readable through the bootstrap map.
    let (read, size) = unsafe { (azos_dtb::dtb_mem_map(tree, azos_arch::PAGE_SIZE as u64, &mut map), azos_dtb::dtb_probe(tree)) };
    let (Ok(()), Some((_, size)), false) = (read, size, map.ram().is_empty()) else { return };
    let pa = |va: usize| azos_mm::addr::virt_to_phys(va) as u64;
    let image = (pa(&raw const crate::_text_start as usize), pa(&raw const crate::_kernel_end as usize));
    let tree = (tree as u64, tree as u64 + size as u64);
    let meets = |r: (u64, u64), s: u64, e: u64| r.0 < e && s < r.1;
    let n = crate::entry::aarch64::early_restrict_window(|s, e| map.mappable(s, e) || meets(image, s, e) || meets(tree, s, e));
    DT_DEVICE_BLOCKS.store(n as u64, Ordering::Relaxed);
}

/// A console past both gigabytes of the bootstrap map gets its own block.
fn console_from_dt(dtb_ptr: usize, dt: Option<&azos_dtb::DtbInfo>) -> Option<()> {
    dt?;
    let p = dtb_ptr as *const u8;
    restrict_window(p);
    // SAFETY: the loader's tree, readable through the bootstrap map.
    let node = unsafe { azos_dtb::dtb_stdout_node(p) }?;
    let mut found = None;
    // SAFETY: as above.
    unsafe {
        azos_dtb::dtb_devices(p, &mut |d| {
            if d.dt_node != node {
                return;
            }
            let lists = |name: &[u8]| d.compatible.split(|&b| b == 0).any(|c| c == name);
            if lists(b"arm,pl011") {
                found = Some((d.base as usize, azos_console::uart::ConsoleUart::Pl011));
            } else if lists(b"brcm,bcm2835-aux-uart") {
                found = Some((d.base as usize, azos_console::uart::ConsoleUart::Bcm2835Aux));
            }
        });
    }
    // Past both gigabytes (a Pi 5, past 64 GiB) gets its own Device block. One the map cannot reach is not selected.
    let (base, kind) = found.filter(|&(base, _)| crate::entry::aarch64::early_map_device(base as u64))?;
    azos_console::uart::select_console(base, kind);
    DT_CONSOLE.store(base as u64, Ordering::Relaxed);
    let aux = kind == azos_console::uart::ConsoleUart::Bcm2835Aux;
    DT_CONSOLE_AUX.store(aux, Ordering::Relaxed);
    // The early trap drives only a PL011.
    crate::entry::aarch64::AZOS_EARLY_UART.store(if aux { 0 } else { base as u64 }, Ordering::Relaxed);
    Some(())
}

/// boot.S installs the vector before `kernel_main`.
#[inline(always)]
pub fn trap_init() {}


#[inline(always)]
pub fn boot_banner(hart_id: usize, dtb_ptr: usize) {
    let entry_el_2 = entered_at_el2();
    let sctlr_before_first_lock = SCTLR_BEFORE_FIRST_LOCK.load(Ordering::Relaxed);

    kprintln!();
    kprintln!("========================================");
    kprintln!("  AzOS Rust kernel booted! (aarch64)");
    kprintln!("========================================");
    kprintln!();
    kprintln!("[BOOT] Hart ID:    {}", hart_id);
    kprintln!("[BOOT] DTB addr:   {:#x}", dtb_ptr);
    kprintln!("[BOOT] Entered at: EL{} ({})", if entry_el_2 { 2 } else { 1 },
        if entry_el_2 { "dropped to EL1 via _azos_drop_to_el1" } else { "QEMU started us at EL1 directly" });
    #[cfg(feature = "hyp-monitor")]
    crate::entry::aarch64::ext::hyp_monitor::report();
    #[cfg(not(feature = "hyp-monitor"))]
    crate::entry::aarch64::ext::hv_vectors::report();
    match DT_CONSOLE.load(Ordering::Relaxed) {
        0 if azos_console::uart::mmio_base() == 0 => azos_records::kwarn!(
            "[BOOT] Console:    none: no UART this kernel drives is named, lines go to the kernel log only"),
        0 => kprintln!("[BOOT] Console:    PL011 at {:#x} (QEMU's: no device tree)", hw::UART_BASE),
        base => kprintln!("[BOOT] Console:    {} at {:#x} (device tree stdout-path); {} block(s) past RAM mapped Device",
            if DT_CONSOLE_AUX.load(Ordering::Relaxed) { "BCM2835 mini UART" } else { "PL011" },
            base, DT_DEVICE_BLOCKS.load(Ordering::Relaxed)),
    }
    kprintln!();

    // Canary: drop `bl aarch64_early_mmu_init` from boot.S and this reads OFF. QEMU tolerates the exclusive access that follows.
    kprintln!("[MM] SCTLR_EL1.M before first spinlock: {} ({:#x})",
        if sctlr_before_first_lock & azos_arch::sysregs::SCTLR_EL1_M != 0 { "ON" } else { "OFF" },
        sctlr_before_first_lock);

    // ---- FDT handoff proof (task 1) ----
    //
    // `dtb_probe` reads only the header (magic + totalsize); `dtb_parse`
    // below does the full structure-block walk for mem_base/mem_size.
    // Kept separate so this marker asserts the x0 handoff itself,
    // independent of whether the fuller walk finds a `/memory` node.
    let dtb_probe = if dtb_ptr != 0 {
        unsafe { azos_dtb::dtb_probe(dtb_ptr as *const u8) }
    } else {
        None
    };
    match dtb_probe {
        // MARKER, asserted by the gate. Canary: boot the plain ELF
        // (skip the `llvm-objcopy -O binary` step) instead of the
        // `.img` — QEMU hands x0 == 0 for that load method, so this line
        // never prints and the
        // gate's grep for it fails.
        Some((magic, totalsize)) => kprintln!(
            "[BOOT] FDT at x0: magic={:#010x} totalsize={} bytes", magic, totalsize),
        None => kprintln!(
            "[BOOT] FDT at x0: none (x0={:#x}) — no Image-format DTB handoff, \
             falling back to platform defaults", dtb_ptr),
    }

    // Soft-float Rust would not touch CPACR_EL1. The asm `fmul`/`fadd` traps (EC=0x07) if FPEN is clear.
    let fp = f64::from_bits(crate::entry::aarch64::ext::selftests::fp_self_check(1.5f64.to_bits(), 0.25f64.to_bits()));
    kprintln!("[BOOT] FP/SIMD at EL1: 1.5*1.5+0.25 = {}", fp);
}


pub fn kernel_cmdline(dtb_ptr: usize, out: &mut [u8]) -> Option<usize> {
    if dtb_ptr == 0 {
        return None;
    }
    // SAFETY: the firmware's device-tree pointer, as `dtb_parse` reads it.
    unsafe { azos_dtb::dtb_bootargs(dtb_ptr as *const u8, out) }
}

#[inline(always)]
pub fn firmware_table(_hart_id: usize, dtb_ptr: usize, dt: Option<azos_dtb::DtbInfo>) -> Firmware {
    // The boot PE is CPU 0. Each `/cpus` node's `reg` is an MPIDR affinity.
    let boot = azos_arch::cpu::read_mpidr().affinity_key() as usize;
    let cpus = crate::boot::dtb_cpu_map(if dt.is_some() { dtb_ptr } else { 0 }, boot, &[],
        |reg| azos_arch::cpu::mpidr_affinity_key(reg) as usize);
    #[cfg(feature = "hyp-monitor")]
    crate::entry::aarch64::ext::hyp_monitor::report_dma_hole(dtb_ptr, dt.is_some());
    if dtb_ptr == 0 {
        return Firmware { info: None, cpus, gic: None };
    }
    match &dt {
        Some(info) if info.mem_size != 0 => {
            kprintln!("[DTB] Parsed FDT — mem={:#x}+{:#x} ({} CPUs)",
                info.mem_base, info.mem_size, info.num_cpus);
        }
        Some(_) => kprintln!("[DTB] Parsed FDT but no usable /memory node — falling back"),
        None => azos_records::kerr!("[DTB] Parse failed (invalid or unsupported FDT)"),
    }
    let gic = if dt.is_some() { dtb_gic(dtb_ptr) } else { None };
    if dt.is_some() {
        spin_table_release(dtb_ptr, &cpus);
    }
    Firmware { info: dt, cpus, gic }
}

/// Released now. The release word is a physical address the bootstrap map still reaches. The null guard later takes that page out of the linear map.
fn spin_table_release(dtb_ptr: usize, cpus: &azos_percpu::CpuMap) {
    unsafe extern "C" {
        fn _aarch64_spin_pen();
    }
    let mut spin = [azos_dtb::SpinCpu::default(); azos_percpu::NR_CPUS];
    // SAFETY: the firmware's tree, readable through the bootstrap map.
    let found = unsafe { azos_dtb::dtb_spin_table(dtb_ptr as *const u8, &mut spin) };
    #[cfg(feature = "hyp-monitor")]
    crate::entry::aarch64::ext::hyp_monitor::refuse_spin_table(found.unwrap_or(0));
    let Some(n) = found else { return };
    let pen = azos_mm::addr::virt_to_phys(_aarch64_spin_pen as *const () as usize) as u64;
    let mut released = 0;
    for c in &spin[..n.min(spin.len())] {
        let key = azos_arch::cpu::mpidr_affinity_key(c.reg) as usize;
        // CPU 0 is this one. A CPU the map left out stays in the firmware's loop.
        let Some(cpu) = (1..cpus.len()).find(|&i| cpus.hw_id(i) == Some(key)) else { continue };
        // SAFETY: the tree's release word, identity-mapped by the bootstrap map. `pen` is its physical address.
        unsafe { azos_arch::smp::spin_table_release(cpu, c.release_addr, pen) };
        released += 1;
    }
    if released != 0 {
        kprintln!("[SMP] spin table: {} CPU(s) released into the kernel's pen at {:#x}", released, pen);
    }
}


fn dtb_gic(dtb_ptr: usize) -> Option<azos_irq::gic::Gic> {
    let p = dtb_ptr as *const u8;
    let mut found = azos_irq::gic::Finder::new();
    // SAFETY: the firmware's device-tree pointer, as `dtb_cpu_map` reads it.
    let _ = unsafe {
        azos_dtb::dtb_devices_with_regs(p, &mut |d, reg| {
            // One or two cells, as Linux takes it.
            let stride = azos_dtb::dtb_node_prop(p, d.dt_node, b"redistributor-stride")
                .map_or(0, |v| v.iter().fold(0u64, |n, &b| n << 8 | b as u64));
            found.node(&azos_irq::gic::Node {
                compatible: d.compatible,
                reg,
                rdist_regions: azos_dtb::dtb_node_u32(p, d.dt_node, b"#redistributor-regions").unwrap_or(1),
                rdist_stride: stride,
            })
        })
    };
    found.done()
}

/// The controller the tree names, before the device windows are mapped. With no tree only a QEMU build has a map to fall back on.
#[inline(always)]
pub fn irqchip_probe(fw: &Firmware) {
    use azos_irq::gic::{Gic, MAX_ITS, MAX_RDIST_REGIONS};
    const _: () = assert!(MAX_RDIST_REGIONS == gic::MAX_RDIST_REGIONS && MAX_ITS == gic::MAX_ITS);
    match fw.gic {
        Some(Gic::V2 { gicd, gicc }) => {
            gicv2::select(gicd.0, gicd.1, gicc.0, gicc.1);
            kprintln!("[GIC] device tree names a GICv2: GICD={:#x} (+{:#x}) GICC={:#x} (+{:#x})",
                gicd.0, gicd.1, gicc.0, gicc.1);
        }
        Some(Gic::Bcm2836 { local, armctrl }) => {
            bcm2836::select(local.0, local.1, armctrl.0, armctrl.1);
            kprintln!("[IRQ] device tree names no GIC but the BCM2836 pair: local={:#x} (+{:#x}) \
                       armctrl={:#x} (+{:#x})", local.0, local.1, armctrl.0, armctrl.1);
        }
        Some(Gic::V3(v3)) => {
            let ram = fw.info.as_ref().map_or((0, 0), |i| (i.mem_base, i.mem_size));
            if v3.overlaps(ram.0, ram.1) {
                azos_records::kerr!("[GIC] FAILED: the device tree puts a GICv3 window over RAM");
                return;
            }
            // The resident monitor walks one run of frames.
            if cfg!(feature = "hyp-monitor") && (v3.rdist().len() != 1 || v3.stride != 0) {
                azos_records::kerr!("[GIC] FAILED: more than one redistributor run, which the split monitor does not drive");
                return;
            }
            let mut its = v3.its.windows();
            // It drives one, and takes a requester id for a DeviceID: with several it could not say whose.
            if cfg!(feature = "hyp-monitor") && its.len() > 1 {
                azos_records::kerr!("[ITS] FAILED: {} ITSes, and the split monitor drives one: none is used", its.len());
                its = &[];
            }
            if v3.its.left_out != 0 {
                azos_records::kwarn!("[ITS] {} more than this kernel holds: no MSI for the functions behind them", v3.its.left_out);
            }
            gic::select_v3(v3.gicd, v3.rdist(), v3.stride, its);
            kprintln!("[GIC] device tree names a GICv3: GICD={:#x} (+{:#x}) GICR={:#x?} stride {:#x} ITS={:#x?}",
                v3.gicd.0, v3.gicd.1, v3.rdist(), v3.stride, its);
        }
        Some(Gic::Refused(why)) => azos_records::kerr!("[GIC] FAILED: the device tree's GICv3 has {}", why),
        None if cfg!(feature = "qemu") => gic::select_virt(),
        None => azos_records::kerr!("[GIC] FAILED: the device tree names no interrupt controller this kernel drives"),
    }
}

/// Nothing to choose: the EL1 virtual timer; its frequency is read live from
/// `CNTFRQ_EL0` in `timer_init`.
#[inline(always)]
pub fn timer_probe(_fw: &Firmware) {
    if canary!("clock-scale-skip") {
        arch_timer::clock_unscaled();
    }
}

/// Kconfig `A64_BTI_ENFORCE`: the kernel text's leaves become guarded pages (the
/// GP bit is what enforces BTI; `SCTLR_EL1.BT1`, already set by boot.S on every
/// CPU, only makes `paciasp` strict), when the CPU has FEAT_BTI and `A64_BTI`
/// allows it. After the W^X pass, so the leaves are the
/// final 4 KiB ones. Runtime gate canary `canary=bti-guard-skip`: the text stays
/// unguarded.
pub fn guard_kernel_text() {
    use azos_arch::Mmu;
    if !azos_limits::A64_BTI_ENFORCE
        || !policy::BTI.gate(azos_arch::cpu::features::detect().bti)
        || canary!("bti-guard-skip")
    {
        return;
    }
    // SAFETY: linker symbols, addresses only.
    let (start, end) = unsafe { (&crate::_text_start as *const u8 as usize, &crate::_text_end as *const u8 as usize) };
    let (pages, skipped) = azos_mm::vmm::guard_range(start, end);
    azos_arch::ARCH.flush_tlb_all();
    BTI_GUARDED_PAGES.store(pages, Ordering::Relaxed);
    // MARKER, asserted by the gate's `bti` rows (arm phase).
    kprintln!("[CFI] aarch64 bti enforced: {} kernel text pages guarded, {} skipped; SCTLR_EL1.BT1={} (paciasp strict)",
        pages, skipped, azos_arch::cpu::cfi::pac_bt_strict_this_cpu());
}

/// Pages of kernel text [`guard_kernel_text`] guarded.
pub(crate) static BTI_GUARDED_PAGES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn errata_build() -> azos_arch::cpu::errata::Build {
    azos_arch::cpu::errata::Build { compiled_around_835769: azos_limits::A64_ERRATUM_835769, guests: cfg!(feature = "hv") }
}

/// `errata::open_mask` of the calling CPU.
pub(crate) fn open_errata() -> u64 {
    azos_arch::cpu::errata::open_mask(azos_arch::cpu::read_midr(), azos_arch::cpu::read_revidr(), errata_build())
}

/// The boot CPU's core errata, one line each. Another CPU open to one it is not is told apart when it comes up (`boot::smp`).
fn report_errata() {
    use azos_arch::cpu::errata;
    let midr = azos_arch::cpu::read_midr();
    kprintln!("[ERRATA] {} {} r{}p{}", midr.implementer_name(), midr.part_name(), midr.variant, midr.revision);
    for (id, v) in errata::of(midr, azos_arch::cpu::read_revidr(), errata_build()) {
        match v.open() {
            Some(what) => azos_records::kwarn!("[ERRATA] {} open: {}", id, what),
            None => kprintln!("[ERRATA] {}: {}", id, v.label()),
        }
    }
}

/// The `[ISA]` line: each extension's Kconfig choice against the ID
/// registers (`azos_arch::cpu::features`; the DTB plays no part). The users act
/// on the same resolution: the vDSO hwcap and the SHA-256 selection
/// (`boot::seams::detect_hwcap`) mask what is `n`. A `require`d extension
/// the CPU lacks refuses the boot.
#[inline(always)]
pub fn cpu_features(_fw: &Firmware) {
    use azos_arch_api::isa::Ext;
    report_errata();
    let regs = azos_arch::cpu::features::read_id_regs();
    let f = regs.features();
    // Kconfig A64_MPAM: the ID registers, then one trap-safe touch of the MPAM
    // registers (`n` touches nothing); A64_SPECRES: the ID register alone.
    let mpam_id = azos_arch::ext::qos::mpam_present(regs.pfr0, regs.pfr1);
    let specres = azos_arch::ext::qos::specres(regs.isar1);
    let csv2 = azos_arch::ext::qos::csv2(regs.pfr0);
    let branch = azos_arch::ext::qos::select(policy::MPAM.allowed(), mpam_id, azos_arch::ext::qos::probe,
        policy::SPECRES.allowed(), specres, csv2, azos_arch::ext::qos::scxt_probe);
    kprintln!("[QOS] predictor barrier: {} (csv2={})", branch.label(), csv2);
    let mpam = if policy::MPAM.allowed() { azos_arch::ext::qos::max_partition() != 0 } else { mpam_id };
    if azos_arch::ext::qos::max_partition() != 0 {
        kprintln!("[QOS] MPAM: PARTID 1..={}", azos_arch::ext::qos::max_partition());
    }
    let e = |name, symbol, policy, present| Ext { name, symbol, policy, present };
    crate::boot::isa::report(policy::LEVEL, &[
        e("lse", "A64_LSE", policy::LSE, f.lse),
        e("pan", "A64_PAN", policy::PAN, regs.pan()),
        e("crc32", "A64_CRC32", policy::CRC32, f.crc32),
        e("pauth", "A64_PAUTH", policy::PAUTH, f.pauth),
        e("bti", "A64_BTI", policy::BTI, f.bti),
        e("mte", "A64_MTE", policy::MTE, f.mte),
        e("gcs", "A64_GCS", policy::GCS, regs.gcs()),
        e("poe", "A64_POE", policy::POE, regs.s1poe()),
        e("s1pie", "A64_S1PIE", policy::S1PIE, regs.s1pie()),
        e("sve", "A64_SVE", policy::SVE, regs.sve()),
        e("aes", "A64_AES", policy::AES, f.aes),
        e("pmull", "A64_PMULL", policy::PMULL, f.pmull),
        e("sha2", "A64_SHA2", policy::SHA2, f.sha2),
        e("rng", "A64_RNG", policy::RNG, f.rng),
        e("e0pd", "A64_E0PD", policy::E0PD, regs.e0pd()),
        e("wfxt", "A64_WFXT", policy::WFXT, regs.wfxt()),
        e("tlbirange", "A64_TLBIRANGE", policy::TLBIRANGE, regs.tlbirange()),
        e("hafdbs", "A64_HAFDBS", policy::HAFDBS, regs.hafdbs()),
        e("pmu", "A64_PMU", policy::PMU, regs.pmuv3()),
        e("mpam", "A64_MPAM", policy::MPAM, mpam),
        e("specres", "A64_SPECRES", policy::SPECRES, specres >= 1),
    ]);
    // Kconfig A64_E0PD, before the secondaries start: they write TCR_BOOT_VALUE as published here.
    // The line prints the readback, so a `probe` on a core without it reads false.
    let e0pd = if policy::E0PD.gate(regs.e0pd()) {
        // SAFETY: EL1, FEAT_E0PD present (just probed), TCR_BOOT_VALUE published by boot.S.
        unsafe { azos_arch::mmu::setup::enable_e0pd1() }
    } else {
        false
    };
    kprintln!("[MM] aarch64 E0PD1={} (EL0 access to the kernel half {})", e0pd,
        if e0pd { "faults without a walk" } else { "walks the table" });
    // Kconfig A64_HAFDBS, the same way. Without it (Cortex-A53, A72) page aging pays an Access Flag
    // fault per aged page that is touched again.
    let ha = if policy::HAFDBS.gate(regs.hafdbs()) {
        // SAFETY: EL1, FEAT_HAFDBS present (just probed), TCR_BOOT_VALUE published by boot.S.
        unsafe { azos_arch::mmu::setup::enable_ha() }
    } else {
        false
    };
    kprintln!("[MM] aarch64 HA={} (Access flag set {})", ha, if ha { "by the PE" } else { "by the fault path" });
    // Kconfig A64_HW_DIRTY: the PE records a store in the DBM leaf. Needs HA, HAFDBS level 2 and no DBM erratum.
    let hd = if azos_limits::A64_HW_DIRTY && ha && azos_arch::cpu::hd_usable_here() {
        // SAFETY: EL1, HA on, FEAT_HAFDBS with the dirty state and no erratum core (`hd_usable_here`), TCR_BOOT_VALUE published.
        unsafe { azos_arch::mmu::setup::enable_hd() }
    } else {
        false
    };
    kprintln!("[MM] aarch64 HD={} (dirty state {})", hd, if hd { "set by the PE" } else { "not tracked" });
    // Kconfig KHEAP_MTE_*: this CPU's `MAIR_EL1` already holds the Tagged attribute (`mmu::mte::mair`); the tag controls go on here and `TCR_BOOT_VALUE` carries them to the secondaries.
    // SAFETY: EL1 on the boot CPU, after the MMU is on and `TCR_BOOT_VALUE` is published; the trampoline set `HCR_EL2.ATA` for an image that asks for tags.
    let tags = unsafe { azos_arch::mmu::mte::enable_this_cpu(true) };
    // Each trap entry resumes the checks and a user-copy window suspends them (`sysregs::UserAccess`). Canaries
    // `mte-entry-tco-kept` and `mte-user-window-checked` leave each as the hardware has it.
    azos_arch::mmu::mte::ENTRY_CHECKS.store(tags && !canary!("mte-entry-tco-kept"), core::sync::atomic::Ordering::Relaxed);
    azos_arch::sysregs::WINDOW_TCO.store(tags && !canary!("mte-user-window-checked"), core::sync::atomic::Ordering::Relaxed);
    if azos_limits::KHEAP_MTE_SYNC || azos_limits::KHEAP_MTE_ASYNC {
        kprintln!("[MM] aarch64 heap tags={} ({})", tags,
            if !tags { "FEAT_MTE2 absent or A64_MTE n: the heap is untagged" } else if azos_limits::KHEAP_MTE_ASYNC { "asynchronous checks" } else { "synchronous checks" });
    }
    // Kconfig A64_PAUTH / A64_BTI: boot.S turned SCTLR_EL1.EnIA on before it
    // entered Rust (`cpu::cfi`); the BTI pads are in the code, but the kernel
    // text has no GP pages, so nothing is enforced. The line prints the readback.
    // `proc-keys` (Kconfig A64_PAUTH_PROC_KEYS): every process has keys of its
    // own and the trap entry swaps APIA at the EL0 boundary.
    kprintln!("[CFI] aarch64 pac-ret={} proc-keys={} (A64_PAUTH {}); bti: landing pads built in (A64_BTI {}; enforcement is reported after W^X)",
        azos_arch::cpu::cfi::signing_enabled(),
        azos_arch::cpu::cfi::proc_keys_active(),
        if policy::PAUTH.allowed() { "probe/require" } else { "n" },
        if policy::BTI.allowed() { "probe/require" } else { "n" });
    // The entropy pool's CPU seed source (Kconfig A64_RNG): RNDRRS when the
    // ID register has FEAT_RNG; `install_entropy` draws from it.
    azos_arch::seed::select(policy::RNG.gate(f.rng));
    // The performance counters (Kconfig A64_PMU): this CPU's now, each
    // secondary's in `secondary_irq_init`; `Pmu` (`wcet::read_cycles`, lockdep's
    // hold times, vsbench) and the tracer read them.
    azos_arch::pmu::select(regs.pmuv3(), ((regs.dfr0 >> 8) & 0xF) as u8);
    // The shootdown's range form (Kconfig A64_TLBIRANGE), chosen before any
    // secondary can shoot down.
    azos_arch::ext::tlbi_range::select(regs.tlbirange());
    azos_arch::pmu::start_this_cpu();
    crate::boot::pmu_report("aarch64", azos_arch::pmu::verify());
    // `SpinWait`'s CAS: CASA/CASAL when A64_LSE allows and
    // the ID register says so. Canary `spin-ext-claim`: claimed whatever
    // the CPU says, so on a core without LSE the first lock traps.
    let lse = azos_arch::spin::select(f.lse || canary!("spin-ext-claim"));
    // The wait hint's second wait as `WFET` (Kconfig A64_WFXT); the same
    // canary claims it, so on a core without FEAT_WFxT the first contended
    // wait is an Undefined Instruction.
    azos_arch::ext::wfxt::select(regs.wfxt() || canary!("spin-ext-claim"));
    kprintln!("[SPIN] cas: {}; wait: ldaxr+{}", if lse { "cas (LSE)" } else { "ldaxr/stlxr" },
              if azos_arch::ext::wfxt::wfxt_on() { "wfet" } else { "wfe" });
}

/// Per CPU, from boot.S, once the MMU and the high half are up and before the
/// signed-return key (`x0` = 1 on the boot CPU, 0 on a secondary): decide
/// (`azos_arch::ext::mitigations`) and write this CPU's controls, `PSTATE.SSBS`
/// and, through the firmware, `ARCH_WORKAROUND_2`. The boot CPU has no console
/// and no PSCI conduit yet: it takes the ID-register part here and the rest in
/// [`mitigations`], after `smp_probe` selected the conduit. A secondary has
/// both, and a `require`d choice its own core leaves vulnerable powers the
/// machine off with the reason on the UART (the boot CPU's line cannot speak
/// for a core of another type).
#[no_mangle]
pub extern "C" fn azos_spec_apply(boot_cpu: u64) {
    use azos_arch::ext::mitigations as m;
    let pol = m::policies();
    if boot_cpu != 0 {
        // No conduit yet, so no firmware answer: `mitigations()` picks the vectors before any EL0 entry.
        m::apply_this_cpu(&m::decide(&m::probe(), &pol));
        return;
    }
    let probe = m::probe_with_firmware(&pol);
    let r = m::decide(&probe, &pol);
    m::apply_this_cpu(&r);
    install_vectors(&r);
    if let Some(f) = r.refusal(&pol) {
        use core::fmt::Write;
        let midr = azos_arch::cpu::read_midr();
        crate::boot::isa::refuse(|w| write!(w, "[MITIGATE] REFUSED: secondary cpu {} {}: {} is vulnerable ({}); Kconfig {}=require",
                                            midr.implementer_name(), midr.part_name(), f.name, f.why, f.symbol));
    }
}

/// The vector table this CPU's Spectre v2 and Spectre-BHB verdicts need (trap_entry.S).
pub(crate) fn vectors_for(r: &azos_arch::ext::mitigations::Report) -> usize {
    use azos_arch::ext::mitigations::BhbClear;
    unsafe extern "C" {
        static _vectors: u8;
        static _vectors_clrbhb: u8;
        static _vectors_bhb_loop: u8;
        static _vectors_bhb_smc: u8;
        static _vectors_bhb_hvc: u8;
        static _vectors_v2_smc: u8;
        static _vectors_v2_hvc: u8;
    }
    use azos_arch::firmware::{conduit, Conduit};
    if r.fw_v2 {
        return if conduit() == Conduit::Smc { &raw const _vectors_v2_smc as usize } else { &raw const _vectors_v2_hvc as usize };
    }
    match r.bhb_clear {
        BhbClear::None => &raw const _vectors as usize,
        BhbClear::Insn => &raw const _vectors_clrbhb as usize,
        BhbClear::Loop(_) => &raw const _vectors_bhb_loop as usize,
        BhbClear::Fw if conduit() == Conduit::Smc => &raw const _vectors_bhb_smc as usize,
        BhbClear::Fw => &raw const _vectors_bhb_hvc as usize,
    }
}

fn install_vectors(r: &azos_arch::ext::mitigations::Report) {
    use azos_arch::ext::mitigations::{record_this_cpu, BhbClear, AZOS_BHB_K};
    if let BhbClear::Loop(k) = r.bhb_clear {
        AZOS_BHB_K.fetch_max(k as u64, core::sync::atomic::Ordering::AcqRel);
    }
    record_this_cpu(if cfg!(feature = "a64-bhb-guest-exit-skip-canary") { BhbClear::None } else { r.bhb_clear }, r.fw_v2);
    if cfg!(feature = "a64-bhb-vectors-skip-canary") {
        return;
    }
    // SAFETY: EL1; every table is the kernel's own, 2 KiB aligned, and a loop table runs a count of at least 1.
    unsafe { core::arch::asm!("msr VBAR_EL1, {0}", "isb", in(reg) vectors_for(r), options(nostack, preserves_flags)) };
}

/// Kconfig `A64_MIT_*` (config/axes/Kconfig.security) on the boot CPU: decide
/// from the ID registers, the MIDR and the firmware's answers
/// (`azos_arch::ext::mitigations`), finish what boot.S could not (the firmware
/// workaround needs the conduit), print the verdicts. A `require`d choice the
/// tree cannot close stops the boot. Runs after `smp_probe` selected the PSCI
/// conduit and before the secondaries are woken.
fn mitigations() {
    use azos_arch::ext::mitigations as m;
    let pol = m::policies();
    let probe = m::probe_with_firmware(&pol);
    let r = m::decide(&probe, &pol);
    m::apply_this_cpu(&r);
    install_vectors(&r);
    if let Some(f) = r.refusal(&pol) {
        use core::fmt::Write;
        crate::boot::isa::refuse(|w| write!(w, "[MITIGATE] REFUSED: {} is vulnerable ({}); Kconfig {}=require",
                                            f.name, f.why, f.symbol));
    }
    let midr = azos_arch::cpu::read_midr();
    kprintln!("[MITIGATE] cpu {} {} midr {:#x}: csv2={} csv2_3={} csv3={} ssbs={} ecbhb={} clrbhb={} bhb_loop={} fw(wa1={} wa2={} wa3={})",
        midr.implementer_name(), midr.part_name(), midr.raw, probe.csv2(), probe.csv2_3(), probe.csv3(), probe.ssbs(), probe.ecbhb(),
        probe.clrbhb(), m::bhb_loop(probe.implementer, probe.part), probe.fw.wa1.label(), probe.fw.wa2.label(), probe.fw.wa3.label());
    let clear = match r.bhb_clear {
        m::BhbClear::None => "none",
        m::BhbClear::Insn => "clrbhb",
        m::BhbClear::Loop(_) => "loop",
        m::BhbClear::Fw => "firmware",
    };
    kprintln!("[MITIGATE] spectre_v2={} ssb={} bhb={} meltdown={} (SSBS cleared: {}, ARCH_WORKAROUND_2: {}, bhb_clear={} k={}, ARCH_WORKAROUND_1 per entry: {})",
        r.spectre_v2.label(), r.ssb.label(), r.bhb.label(), r.meltdown.label(), r.clear_ssbs, r.fw_ssbd, clear,
        m::AZOS_BHB_K.load(core::sync::atomic::Ordering::Acquire), r.fw_v2);
    for (name, v) in r.rows() {
        if let Some(why) = v.open() {
            azos_records::kwarn!("[MITIGATE] {} is {}: {}", name, v.label(), why);
        }
    }
}

/// RAM from the DTB's `/memory` banks, or Kconfig's (`BOOT_RAM_FALLBACK`), and the
/// logical-CPU map (`/cpus`; the boot core is CPU 0, boot.S: `TPIDR_EL1` = 0).
#[inline(always)]
pub fn firmware_memory(fw: &Firmware) -> FirmwareMemory {
    let (mem_start, mem_size, source) = match &fw.info {
        // RAM may start at 0 (a Raspberry Pi 3): only the size says the
        // node was read.
        Some(i) if i.mem_size != 0 => (i.mem_base, i.mem_size, MemorySource::Firmware),
        _ => MemorySource::without_firmware(azos_limits::BOOT_RAM_FALLBACK, hw::RAM_BASE, azos_limits::RAM_SIZE),
    };
    // Kconfig KASLR: the linear map reaches `LINEAR_MAP_BYTES` of physical
    // address (256 GiB at a 4 KiB granule) and the image window begins where
    // it ends; RAM above is left out, as x86_64 leaves out what its direct
    // map cannot hold.
    let mem_size = if azos_arch::mmu::kaslr::ENABLED {
        let limit = azos_arch::mmu::kaslr::LINEAR_MAP_BYTES as usize;
        mem_size.min(limit.saturating_sub(mem_start))
    } else {
        mem_size
    };
    let (cpu_count, cpu_source) = match &fw.info {
        Some(i) => (i.num_cpus, "DTB"),
        None => (0, "none"),
    };
    FirmwareMemory { mem_start, mem_size, source, cpu_count, cpu_map: fw.cpus, cpu_source }
}

/// Where the PMM's frame descriptors start. The boot maps (the alias in
/// `TTBR1_EL1` and the identity map in `TTBR0_EL1`) reach one gigabyte of RAM,
/// yet `vmm::init` writes page-table pages into whatever frame the PMM hands
/// out, the top of RAM first, and a secondary's boot stack is a PMM run. The
/// tables for the RAM past that gigabyte go first in the reserved prefix, below the
/// descriptors.
pub fn pmm_floor(mem_start: usize, mem_size: usize, _image_start_pa: usize, image_end_pa: usize) -> usize {
    let (start, end) = (mem_start as u64, (mem_start + mem_size) as u64);
    let pages = 2 * crate::entry::aarch64::boot_alias_extension_pages(start, end);
    if pages == 0 {
        return image_end_pa;
    }
    let floor = image_end_pa + pages * azos_arch::PAGE_SIZE;
    let dram_base = crate::entry::aarch64::BOOT_DRAM_BASE.load(Ordering::Relaxed) as usize;
    // Past the gigabyte the alias maps, the tables cannot be written: the old
    // rule, which `pmm::init` refuses with the reason.
    if floor > dram_base + azos_arch::mmu::BOOT_WINDOW as usize {
        return image_end_pa;
    }
    if !canary!("a64-boot-alias-narrow") {
        crate::entry::aarch64::extend_boot_alias(start, end, image_end_pa as u64);
        kprintln!("[MM] Boot maps extended over RAM up to {:#x} ({} table pages)", end, pages);
    }
    floor
}

/// Nothing: the blob is reserved (`early_main`) and read again after the GIC
/// is up.
#[inline(always)]
pub fn firmware_done(_dtb_ptr: usize, _num_cpus: usize) {}

/// The kernel table now in `TTBR1_EL1` (`vmm::enable_paging` calls
/// `ARCH.switch_kernel_pt`); the MMU itself has been on since boot.S's
/// `aarch64_early_mmu_init`, and TTBR0 is untouched until
/// `restrict_low_half`.
#[inline(always)]
pub fn mmu_enabled() {
    kprintln!("[MM] Kernel page tables active (TTBR1_EL1 switched)");

    // publish the REAL kernel table's PA for every secondary's
    // TTBR1_EL1 attach (`crate::entry::aarch64::aarch64_secondary_ttbr1_attach`)
    // — safe to read `vmm::kernel_pagetable()` (it takes a `Mutex`) HERE
    // because this PE's own MMU has been on since `aarch64_early_mmu_init`
    // ran in `boot.S`, before `kernel_main` was even called. Before this
    // store, `SECONDARY_TTBR1_PA` reads `0` and that function refuses, so the
    // secondary parks — see `SECONDARY_TTBR1_PA`'s own doc for why a
    // secondary must never attach the boot alias.
    crate::entry::aarch64::SECONDARY_TTBR1_PA.store(
        azos_mm::vmm::kernel_pagetable(), Ordering::Release);

    // `SECONDARY_TTBR0_PA`/`AARCH64_KERNEL_TTBR0` are deliberately
    // NOT published here. At this point `TTBR0_EL1` on THIS hart is still
    // `azos_mm::vmm::kernel_pagetable()` — the SAME table just installed
    // above into `TTBR1_EL1` — because `install_device_only_ttbr0()` (a few
    // lines below, after W^X/NX) has not replaced it yet. Publishing that
    // value here is exactly the bug those two statics' doc comments record:
    // every secondary, and hart 0's own first idle dispatch, would keep the
    // whole kernel image (RAM included) reachable by physical address
    // through TTBR0 forever. The real publish is after the device-only
    // table is installed, below.
}

/// Before the null guard means anything on this ISA: the low half must stop
/// being the bootstrap identity map.
#[inline(always)]
pub fn restrict_low_half() {
    // Before the null guard means anything on this ISA: the low half must
    // stop being the bootstrap identity map. Until this runs, TTBR0 still
    // maps all RAM (so a kernel bug can reach any page by its physical
    // number) and covers VA 0 with a device block (so a null dereference
    // does not fault). After it, the low half holds device windows only —
    // and each task's own table gets those same windows when it is created.
    match azos_mm::vmm::install_device_only_ttbr0() {
        Ok(pages) => {
            kprintln!(
                "[MM] Low half is device-only: {} MMIO pages in TTBR0, RAM unreachable by PA", pages);
            // publish the device-only root NOW, not the full
            // kernel table published-then-abandoned above — this is the
            // value every secondary's own TTBR0_EL1 attaches
            // (`aarch64_secondary_mmu_init`) and the value context_switch.S
            // re-installs into TTBR0_EL1 on hart 0's first switch into an
            // idle kernel task. `install_device_only_ttbr0()` returns a page
            // count, not the root's PA, and it already ran `ARCH.switch_pt`
            // (a `TTBR0_EL1` write) on THIS hart as its last step — so the
            // PA is recovered with a plain readback rather than a second
            // `crates/core/mm` call (out of this migration's ownership; see
            // `sysregs::read_ttbr0_el1`'s own doc).
            let device_only_pa = (azos_arch::sysregs::read_ttbr0_el1() & !0xFFF) as usize;
            crate::entry::aarch64::SECONDARY_TTBR0_PA.store(device_only_pa, Ordering::Release);
            crate::entry::aarch64::AARCH64_KERNEL_TTBR0.store(device_only_pa as u64, Ordering::Release);
        }
        Err(_) => {
            azos_records::kerr!("[MM] FAILED: could not build the device-only TTBR0 table");
            // Fall back to publishing the FULL kernel table rather than
            // leaving SECONDARY_TTBR0_PA/AARCH64_KERNEL_TTBR0 at their
            // zero-init value. `0` is not "keep whatever was there" the
            // way it is for TTBR1 (SECONDARY_TTBR1_PA's `0` parks the
            // secondary);
            // TTBR0_EL1 = 0 on a secondary that then attaches it
            // (`aarch64_secondary_mmu_init`) makes EVERY translation
            // through the low half fault, including the UART/GIC MMIO
            // windows that secondary needs to bring itself up at all — a
            // silent hang, not a degraded-but-running kernel. The
            // already-red FAILED line above is what should make this
            // build fail the gate; stranding every secondary on top of it
            // is not an extra proof of the same bug, just a worse one.
            let kpt = azos_mm::vmm::kernel_pagetable();
            crate::entry::aarch64::SECONDARY_TTBR0_PA.store(kpt, Ordering::Release);
            crate::entry::aarch64::AARCH64_KERNEL_TTBR0.store(kpt as u64, Ordering::Release);
        }
    }
    enable_s1pie();
}

/// Kconfig A64_S1PIE: indirect permissions on the boot CPU, now that only the
/// kernel's own tables are live (TTBR1 the kernel root, TTBR0 device-only:
/// the boot identity map's hand-built words are not in the scheme), and
/// before any other CPU runs; they follow (`aarch64_secondary_stage1`). The
/// line prints the readback. Runtime gate canaries: `canary=s1pie-skip`
/// leaves PIE off, `canary=s1pie-gcs-rw` gives the GCS index plain read-write.
fn enable_s1pie() {
    use azos_arch::mmu::pie;
    if azos_limits::A64_S1PIE_NEVER {
        return;
    }
    let pir = if canary!("s1pie-gcs-rw") {
        pie::with_nibble(pie::PIR_EL1_VALUE, pie::GCS_INDEX, pie::PIE_RW_O)
    } else {
        pie::PIR_EL1_VALUE
    };
    let on = !canary!("s1pie-skip") && pie::enable_boot_cpu(pir);
    // MARKER, asserted by the gate's `s1pie` rows.
    kprintln!("[MM] aarch64 S1PIE={} (stage-1 indirect permissions; PIR_EL1 {:#018x}, PIRE0_EL1 {:#018x}, GCS index {})",
        on, pie::pir_live(), pie::PIRE0_EL1_VALUE, pie::GCS_INDEX);
}

/// The null and stack guards read back from the page table, and the opt-in
/// PAN probe (`pan-probe`).
#[inline(always)]
pub fn verify_guards() {
    // Read back BOTH guards rather than trust the calls above returned —
    // the same principle `verify_wx`/`verify_no_exec_outside_image` apply to
    // W^X/NX a few lines up. MARKERS, asserted by the gate.
    //
    // The null guard's `unmapped` readback is expected to be `true` even
    // with `null_guard()` deleted: VA 0 sits below `hw::RAM_BASE`, so
    // `vmm::init()` never mapped it in the first place — see that call's
    // doc. This readback proves "a null dereference finds nothing mapped",
    // not specifically that `null_guard()`'s own `unmap()` did the work; the
    // gate's canary for this line temporarily maps page 0 before reading
    // it back, not just removes the call (removing the call alone does not
    // discriminate here — see the task's closing report for why).
    {
        let kpt = azos_mm::vmm::kernel_pagetable();
        if azos_mm::vmm::translate(kpt, 0).is_none() {
            kprintln!("[MM] Null guard readback: page 0 unmapped");
        } else {
            azos_records::kerr!("[MM] FAILED: null guard readback — page 0 still translates");
        }
        let (unmapped, total) = azos_sched::stack_guard_readback();
        if unmapped == total {
            kprintln!("[MM] Stack guard readback: {}/{} stack bottoms unmapped", unmapped, total);
        } else {
            azos_records::kerr!("[MM] FAILED: stack guard readback — {}/{} stack bottoms unmapped",
                unmapped, total);
        }
    }

    // O3.2 (PAN): a fresh USER-tagged page, read from EL1
    // OUTSIDE any UserAccess window — must fault now that SCTLR_EL1.SPAN=0
    // (mmu/boot.rs) sets PSTATE.PAN on every EL0->EL1 exception. A scratch VA
    // well clear of the kernel image/heap so this cannot collide with a
    // real mapping (`AlreadyMapped` would abort the probe, not the boot).
    #[cfg(feature = "pan-probe")]
    {
        use azos_arch::PagePerms;
        const PAN_PROBE_VA: usize =
            azos_arch::mmu::KERNEL_VA_OFFSET as usize + 0x6000_0000;
        match azos_mm::pmm::alloc_page() {
            Ok(page) => {
                let pt = azos_mm::vmm::kernel_pagetable();
                match azos_mm::vmm::map(pt, PAN_PROBE_VA, page.as_usize(), PagePerms::USER_RW) {
                    Ok(()) => {
                        kprintln!("[MM] PAN PROBE: reading user page at {:#x} \
                                   from EL1 outside UserAccess (must fault)", PAN_PROBE_VA);
                        let v = unsafe { core::ptr::read_volatile(PAN_PROBE_VA as *const u8) };
                        azos_records::kerr!("[MM] PAN PROBE FAILED: read {:#x} did not fault (byte={:#x})",
                            PAN_PROBE_VA, v);
                    }
                    Err(e) => kprintln!("[MM] PAN PROBE: could not map scratch page: {:?}", e),
                }
            }
            Err(_) => kprintln!("[MM] PAN PROBE: could not allocate a scratch page"),
        }
    }
}

/// The boot stack's high-water mark (the same report riscv64 prints from
/// `arch_enter_scheduler`).
#[inline(always)]
pub fn post_heap(_heap_start: usize, _kernel_end_aligned: usize) {
    crate::boot_stack_report();
}

/// The clock's rate, which the vDSO page (`install_vdso`) publishes next to the
/// multiplier that takes ring 3's `CNTVCT_EL0` to it.
#[inline(always)]
pub fn timebase_hz() -> u64 {
    arch_timer::freq_hz()
}

/// GICv3: the IRQ stacks first, then the distributor, redistributor(0)
/// and CPU interface, with the timer PPI and SGI 0. GICv2: the same without a
/// redistributor (the CPU interface and the SGI/PPI registers are the boot
/// CPU's own), after the hardware's architecture revision is read against the
/// tree's word for it. The GIC and ITS windows
/// were mapped by `early_main` (`kernel_mmio_windows`) before the kernel
/// table went live and are in the device-only TTBR0, so no mapping is
/// written into a live table here (the reason a TLB flush once followed it).
#[inline(always)]
pub fn irqchip_init(_hart_id: usize, dtb_ptr: usize) {
    kprintln!();

    // Per-CPU IRQ stack: magic word + published [base, top), BEFORE
    // anything below can take an interrupt — same ordering
    // constraint riscv64's `irq_stacks_arm()` documents.
    crate::aarch64_irq_stacks_arm();
    timer_line(dtb_ptr);

    if bcm2836::active() {
        let [(local, _), (armctrl, _)] = bcm2836::windows();
        gic::init_distributor();
        gic::init_cpu_interface();
        gic::enable_ppi(crate::entry::aarch64::timer_ppi());
        gic::enable_ppi(0);
        kprintln!("[IRQ] BCM2836 local={:#x} + armctrl={:#x} initialized, PPI {} (timer) + SGI 0 (mailbox 0) enabled",
            local, armctrl, crate::entry::aarch64::timer_ppi());
        return;
    }
    if gicv2::active() {
        let [(gicd, _), (gicc, _)] = gicv2::windows();
        let rev = gicv2::hardware_arch_rev();
        kprintln!("[GIC] GICv2 MMIO mapped: GICD={:#x} GICC={:#x}, GICD_PIDR2 architecture revision {}",
            gicd, gicc, rev);
        gic_named_or_halt(2, rev);
        gic::init_distributor();
        gic::init_cpu_interface();
        gic::enable_ppi(crate::entry::aarch64::timer_ppi());
        gic::enable_ppi(0);
        kprintln!("[GIC] GICv2 distributor + CPU interface initialized, PPI {} + SGI 0 enabled",
            crate::entry::aarch64::timer_ppi());
        pmu_irq(dtb_ptr);
        return;
    }

    if !gic::v3_selected() {
        azos_records::kerr!("[GIC] FAILED: no interrupt controller: no timer tick can arrive; halting");
        azos_arch::Cpu::halt(&ARCH);
    }
    kprintln!("[GIC] MMIO mapped: GICD={:#x} GICR={:#x} (x{} frames)",
        gic::gicd_base(), gic::gicr_base(), crate::MAX_HARTS);
    // SAFETY: the distributor window is mapped (the line above), and a GICv3 one spans GICD_PIDR2.
    let rev = gicv2::pidr2_arch_rev(unsafe { azos_arch_api::mmio::read32(gic::gicd_base() + gicv2::GICD_PIDR2_V3) });
    gic_named_or_halt(3, rev);

    if canary!("mmio-writeback") {
        // SAFETY: GICD_CTLR rewritten with its own value by a post-indexed store
        // of offset 0, a plain store but for its encoding.
        unsafe {
            let ctlr = azos_arch_api::mmio::read32(gic::gicd_base());
            core::arch::asm!("str {v:w}, [{a}], #0", a = inout(reg) gic::gicd_base() => _, v = in(reg) ctlr,
                options(nostack, preserves_flags));
        }
    }
    gic::init_distributor();
    if gic::init_boot_redistributor().is_none() {
        azos_records::kerr!("[GIC] FAILED: no redistributor has the boot CPU's affinity; halting");
        azos_arch::Cpu::halt(&ARCH);
    }
    // Also sets ICC_SRE_EL1.SRE=1 — task 2's EL1-path requirement.
    // On the EL2 crate::entry path `_azos_drop_to_el1` already granted EL1
    // permission to touch that bit (ICC_SRE_EL2.SRE+Enable); this is
    // what actually turns the EL1 system-register interface on,
    // needed on BOTH crate::entry paths.
    gic::init_cpu_interface();
    gic::enable_ppi(crate::entry::aarch64::timer_ppi());
    // SGI 0 — this kernel's cross-core IPI (Phase 4). Enabled on hart 0
    // here, on every secondary inside `smp::secondary_init`'s caller
    // (`secondary_main`) — see `crate::entry::aarch64::irq::handle_irq`
    // for the receive side.
    gic::enable_ppi(0);
    kprintln!("[GIC] distributor + redistributor(0) + CPU interface \
               initialized, PPI {} + SGI 0 enabled", crate::entry::aarch64::timer_ppi());
    pmu_irq(dtb_ptr);
}

/// The controller the device tree named, and so the driver the boot took, is the one the distributor says it is; else
/// the boot stops with both names. Runtime canary `canary=gic-named-wrong`: the tree is read as naming the other one.
fn gic_named_or_halt(named: u32, rev: u32) {
    let named = if canary!("gic-named-wrong") { 5 - named } else { named };
    if gicv2::revision_fits(named, rev) {
        kprintln!("[GIC] GICD_PIDR2 architecture revision {} fits the GICv{} the device tree names", rev, named);
        return;
    }
    azos_records::kerr!("[GIC] FAILED: the device tree names a GICv{} but GICD_PIDR2 says architecture revision {}; halting",
        named, rev);
    azos_arch::Cpu::halt(&ARCH);
}

/// The INTID of a line each CPU has its own of, as the tree wires it to the controller the boot drives.
fn cpu_line(dtb_ptr: usize, what: azos_dtb::CpuLine) -> Option<u32> {
    if dtb_ptr == 0 {
        return None;
    }
    let cells = if bcm2836::active() { 2 } else { 3 };
    // SAFETY: the firmware's DTB, mapped at its linear-map address (as `console_irq` reads it).
    match unsafe { azos_dtb::dtb_cpu_line(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8, what, cells) }? {
        azos_dtb::LineId::Ppi(intid) => Some(intid),
        azos_dtb::LineId::Local(source) => bcm2836::local_intid(source),
    }
}

/// The tick's line, from the timer node, before any CPU enables it.
fn timer_line(dtb_ptr: usize) {
    let found = cpu_line(dtb_ptr, azos_dtb::CpuLine::VirtTimer);
    if dtb_ptr != 0 && !found.is_some_and(gic::set_virt_timer_ppi) {
        azos_records::kwarn!("[TIMER] the device tree gives no line for the virtual timer: INTID {}, the architecture's",
            gic::virt_timer_ppi());
    }
}

/// Nothing yet: `timer_init` unmasks IRQs once the tick is armed.
#[inline(always)]
pub fn irq_enable_early() {}

/// The virtio-mmio transports of the machine.
pub fn firmware_virtio(dtb_ptr: usize, sink: &mut dyn FnMut(azos_drv_virtio::virtio::slots::Window)) {
    crate::boot::hwbus::tree_virtio(dtb_ptr, sink)
}

/// Enable a kernel driver's line (`boot::blk_irq`): the SPI routed to this
/// CPU. The distributor masks a line for every CPU, so the context returned
/// is 0.
pub fn kernel_line_enable(intid: u32) -> Option<u32> {
    let mpidr = azos_arch::cpu::read_mpidr().raw;
    gic::route_spi(intid, mpidr, false);
    Some(0)
}

/// Give back a line [`kernel_line_enable`] enabled: masked at the
/// distributor and no longer the kernel's.
pub fn kernel_line_release(intid: u32, _: u32) {
    gic::release_spi(intid);
}

/// Route `line` (an edge SPI on QEMU `virt`) to this PE and enable it.
/// `entry::aarch64::trap::handle_irq` dispatches it to the NIC.
// Kconfig NET: the network bring-up (`boot::net`) is its only caller.
#[cfg(feature = "net")]
#[inline(always)]
pub fn net_mmio_unmask(_hart: usize, line: u32) {
    let mpidr = azos_arch::cpu::read_mpidr().raw;
    gic::route_spi(line, mpidr, true);
}

/// The PMU's overflow interrupt (Kconfig `PROFILER_PMU`): the DTB `pmu`
/// node's PPI, published for `handle_irq` and each secondary's
/// `secondary_irq_init`, and enabled on this PE. The PMU raises it only
/// while the profiler has a counter's `PMINTENSET_EL1` bit set. Without
/// one the profiler samples on the tick.
fn pmu_irq(dtb_ptr: usize) {
    if !azos_limits::PROFILER_PMU {
        return;
    }
    match cpu_line(dtb_ptr, azos_dtb::CpuLine::Pmu) {
        Some(intid) => {
            azos_arch::pmu::set_irq(intid);
            gic::enable_ppi(intid);
            kprintln!("[PMU] overflow interrupt: DTB PPI INTID {} (profiler sampling)", intid);
        }
        None => kprintln!("[PMU] overflow interrupt: none in the DTB (the profiler samples on the tick)"),
    }
}

/// The PL011's FIFO emptied into the console ring; whether a reader was woken.
pub fn console_line() -> bool {
    crate::entry::aarch64::irq::pl011_rx()
}

/// The PL011's receive/transmit interrupt.
#[inline(always)]
pub fn console_irq(_hart_id: usize, dtb_ptr: usize) {
    // PL011 console RX on interrupts, the riscv64 PLIC/APLIC
    // UART path's twin. The INTID comes from the DTB's PL011 node (QEMU
    // `virt`: `interrupts = <0 1 4>`, SPI 1 level -> INTID 33). Wired only when that node's `reg` is the UART
    // this kernel drives; otherwise the console stays polled (the
    // shell's 20 ms `readline` poll of the FIFO), exactly as before.
    //
    // Order: publish the INTID for `handle_irq` -> route + enable the
    // SPI at the GIC -> unmask RX/RX-timeout in the PL011 (which also
    // switches `uart::can_read` to the ring). IRQs are still masked at
    // the PE here (`ARCH.enable_all()` is below), and a byte already
    // waiting in the FIFO raises the level line as soon as they are not.
    {
        let found = if dtb_ptr != 0 {
            unsafe {
                azos_dtb::dtb_pl011_irq(
                    azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8)
            }
        } else {
            None
        };
        match found {
            Some(p) if p.base == azos_console::uart::mmio_base() => {
                if !crate::boot::line_handlers::bind(p.intid, crate::boot::line_handlers::console, azos_irq::desc::THREADABLE) {
                    return;
                }
                azos_console::uart::set_console_irq(p.intid);
                crate::entry::aarch64::PL011_RX_INTID.store(p.intid, AOrdering::Release);
                let mpidr = azos_arch::cpu::read_mpidr().raw;
                gic::set_spi_priority(p.intid, gic::CONSOLE_PRIORITY);
                gic::route_spi(p.intid, mpidr, p.edge);
                let (router, edge, enabled) = gic::spi_state(p.intid);
                kprintln!("[IRQ] PL011 {:#x}: DTB INTID {} ({}), \
                           IROUTER={:#x} (MPIDR {:#x}) enabled={}",
                    p.base, p.intid, if edge { "edge" } else { "level" }, router, mpidr, enabled);
                #[cfg(not(feature = "pl011-rx-irq-canary"))]
                {
                    azos_console::uart::enable_irq();
                    azos_console::uart::set_rx_wake_wired();
                    kprintln!("[IRQ] PL011 RX interrupt enabled (ring buffer RX)");
                    // The same SPI now feeds the PL011 from the
                    // console's TX ring. Not under the RX canary: that
                    // row's console stays polled end to end.
                    azos_console::uart::enable_tx_irq();
                    // Kconfig IRQ_THREADED: the SPI's handler may move to the
                    // IRQ thread.
                    crate::irq_thread::register(p.intid, azos_topology::IrqLineClass::Console);
                }
                #[cfg(feature = "pl011-rx-irq-canary")]
                kprintln!("[IRQ] PL011 RX interrupt LEFT MASKED (pl011-rx-irq-canary): console polled");
            }
            Some(p) => kprintln!("[IRQ] PL011 in DTB at {:#x}, not the console at {:#x}: \
                                  RX interrupt not wired, console polled", p.base, azos_console::uart::mmio_base()),
            None => kprintln!("[IRQ] no PL011 interrupt in the DTB (dtb={:#x}): \
                               RX interrupt not wired, console polled", dtb_ptr),
        }
    }
}

/// Trigger types for ring-3 SPIs come from the GIC node the boot drives. The
/// BCM2836 pair has none to program: every line is a level.
#[inline(always)]
pub fn irq_trigger_controller() -> Option<azos_dtb::IrqController> {
    if bcm2836::active() {
        return None;
    }
    Some(if gicv2::active() {
        azos_dtb::IrqController::GicV2
    } else {
        azos_dtb::IrqController::GicV3
    })
}

/// The controller the boot drives, for the log lines.
fn gic_name() -> &'static str {
    if bcm2836::active() { "BCM2836" } else if gicv2::active() { "GICv2" } else { "GICv3" }
}

/// Trigger types for ring-3 SPIs: `Gic::route_user`
/// programs ICFGR from these instead of always level. The boot line names
/// two lines QEMU `virt` describes with opposite triggers (the PL031's SPI 2
/// level, the first virtio-mmio slot's SPI 16 edge). Noting them only fills
/// `gic`'s own tables: no GIC access, so it runs before the GIC is up.
#[inline(always)]
pub fn irq_triggers(found: Option<azos_dtb::IrqTriggers>) {
    {
        match found {
            Some(t) => {
                for intid in 32..1020 {
                    if let Some(edge) = t.edge(intid) {
                        gic::note_dtb_trigger(intid, edge);
                    }
                }
                let (n, e) = t.counts();
                let name = |i: u32| match gic::dtb_trigger(i) {
                    Some(true) => "edge",
                    Some(false) => "level",
                    None => "absent",
                };
                kprintln!("[IRQ] DTB triggers ({}): {} SPIs, {} edge; INTID 34 {}, INTID 48 {}",
                    gic_name(), n, e, name(34), name(48));
            }
            None => kprintln!("[IRQ] DTB triggers: no {} node with 3-cell specifiers", gic_name()),
        }
    }
}

/// Where function `rid` writes its messages: the translation page of its ITS, which has no other register and raises only what was
/// mapped for the DeviceID the bus gives the function.
#[cfg(feature = "iommu-smmuv3")]
pub fn msi_doorbell(rid: u32) -> Result<Option<azos_iommu::domain::Region>, azos_iommu::IommuError> {
    #[cfg(not(feature = "hyp-monitor"))]
    {
        let page = crate::entry::aarch64::ext::its_route::ring3::doorbell(rid);
        Ok(page.map(|(pa, len)| azos_iommu::domain::Region::doorbell(pa, len)))
    }
    #[cfg(feature = "hyp-monitor")]
    {
        let _ = rid;
        Ok(None)
    }
}

/// A ring-3 driver's message is an LPI of its function's ITS.
#[inline(always)]
pub fn msi_hooks() -> azos_arch_api::MsiHooks {
    #[cfg(all(feature = "pci", not(feature = "hyp-monitor")))]
    {
        use crate::entry::aarch64::ext::its_route::ring3;
        // An LPI is enabled with its mapping, once `message` knows the function.
        azos_arch_api::MsiHooks {
            supported: ring3::supported,
            alloc: ring3::alloc,
            free: ring3::free,
            enable: |_, _| true,
            message: ring3::message,
        }
    }
    // No PCI host, or a monitor that takes no mapping back.
    #[cfg(not(all(feature = "pci", not(feature = "hyp-monitor"))))]
    {
        azos_arch_api::MsiHooks {
            supported: || false,
            alloc: || None,
            free: |_| {},
            enable: |_, _| false,
            message: |_, _, _| None,
        }
    }
}

/// The device tree names memory and the platform's registers.
pub const FIRMWARE_WINDOWS: Option<fn(&mut dyn FnMut(azos_drv_bus::hwbus::WindowRefusal, u64, u64)) -> bool> = None;

/// No firmware service in ring 3 here.
pub const FIRMWARE_OFFER: Option<fn()> = None;

/// The device tree says nothing of whose the errors of PCI Express are.
#[cfg(feature = "pci")]
pub(crate) const FIRMWARE_ERRORS: Option<crate::boot::pci_errors::Firmware> = None;

/// Every ITS, on hart 0's redistributor.
#[inline(always)]
pub fn irq_routing_init(hart_id: usize) {
    // The boot CPU's affinity, for `PORT_SRC_IRQ`'s routing to a CPU by
    // its kernel index (the secondaries say theirs when they come up).
    azos_arch::cpu::note_cpu_mpidr(hart_id, azos_arch::cpu::read_mpidr().raw);
    // A GICv2 has no ITS: no LPIs, so no MSI-X through the PCI host (the
    // devices fall back to INTx), and `rd_base` below would name an
    // unmapped window.
    if gicv2::active() {
        kprintln!("[ITS] none: a GICv2 has no ITS (PCI MSI-X stays unrouted)");
        return;
    }
    if bcm2836::active() {
        kprintln!("[ITS] none: the BCM2836 pair has no ITS");
        return;
    }
    if gic::its_window(0).is_none() {
        kprintln!("[ITS] none: the device tree names no ITS (PCI MSI-X stays unrouted)");
        return;
    }
    for i in 0..gic::MAX_ITS {
        if let Some((its_base, _)) = gic::its_window(i) {
            its_up(i, its_base);
        }
    }
    #[cfg(feature = "pci")]
    if its_ready() {
        crate::entry::aarch64::ext::its_route::open_lpi_pool();
    }
}

/// LPIs on the frame `init_boot_redistributor` programmed. Not fatal: only the PCI MSI-X path of the functions behind this ITS needs it.
fn its_up(i: usize, its_base: usize) {
    let its_rd_base = gic::boot_redistributor();
    #[cfg(not(feature = "hyp-monitor"))]
    let Some(owner) = azos_arch::irq::its::DirectIts::take(i) else { return };
    #[cfg(not(feature = "hyp-monitor"))]
    // SAFETY: PMM hands out exclusive, zeroed, physically contiguous and aligned RAM.
    let mut its = unsafe { owner.bind(its_base, its_rd_base, azos_arch::irq::its::ItsMemory {
        allocate: |bytes, align| {
            let page = azos_arch::PAGE_SIZE;
            let pa = azos_mm::pmm::alloc_contiguous_aligned(bytes.div_ceil(page), align.max(page)).ok()?;
            Some((pa.as_usize() as u64, azos_mm::addr::phys_to_virt(pa.as_usize())))
        },
        release: |pa, bytes| {
            let page = azos_arch::PAGE_SIZE;
            for i in 0..bytes.div_ceil(page) {
                azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa as usize + i * page));
            }
        },
    }) };
    #[cfg(feature = "hyp-monitor")]
    let mut its = azos_arch::irq::its::ItsDriver::with_remote(
        its_base, &crate::entry::aarch64::ext::hyp_monitor::ItsCalls,
    );
    match its.init(its_rd_base) {
        Ok(()) => {
            *ITS[i].lock() = Some(its);
            ITS_READY.store(true, core::sync::atomic::Ordering::Release);
            kprintln!("[ITS] enabled: base={:#x} rd_base(cpu0)={:#x}",
                its_base, its_rd_base);
        }
        Err(e) => azos_records::kwarn!("[ITS] {:#x}: init failed: {:?} (PCI MSI-X behind it stays unrouted)", its_base, e),
    }
}

/// The PSCI conduit.
#[inline(always)]
pub fn smp_probe(dtb_ptr: usize) {
    #[cfg(all(feature = "pci", feature = "fw-device-tree", not(feature = "hyp-monitor")))]
    crate::entry::aarch64::ext::its_route::note_firmware(dtb_ptr);
    let entry_el_2 = entered_at_el2();
    // PSCI conduit — must be selected before ANY `cpu_on` (Phase 4's
    // `wake_harts`, near the end of this function). Prefer the FDT's
    // own `/psci` `method` property; fall back to the crate::entry-EL
    // heuristic (`firmware::select_conduit_from_entry_el`) only when the
    // FDT has none — see that function's own doc for why crate::entry EL
    // alone is not always right (`virtualization=on` makes `HVC` from
    // EL1 trap to OUR OWN unhandled EL2 vector instead of reaching
    // QEMU's PSCI shim).
    let psci_from_fdt = if dtb_ptr != 0 {
        // The DTB sits in RAM at a PHYSICAL address the bootloader chose.
        // Once the low half stops mapping RAM, reading it through that raw
        // number faults — the kernel's own view is what resolves.
        unsafe {
            azos_arch::firmware::select_conduit_from_fdt(
                azos_mm::addr::phys_to_virt(dtb_ptr) as u64)
        }
    } else {
        false
    };
    if !psci_from_fdt {
        azos_arch::firmware::select_conduit_from_entry_el(entry_el_2);
    }
    kprintln!("[SMP] PSCI conduit: {:?} (from {})",
        azos_arch::firmware::conduit(),
        if !psci_from_fdt { "crate::entry EL" }
        else if azos_arch::firmware::conduit() == azos_arch::firmware::Conduit::None { "FDT: no /psci node" }
        else { "FDT /psci" });
    #[cfg(feature = "hyp-monitor")]
    crate::entry::aarch64::ext::hyp_monitor::refuse_no_conduit(
        azos_arch::firmware::conduit() == azos_arch::firmware::Conduit::None,
        azos_percpu::nr_cpu_ids());
    mitigations();
}

/// The EL1 virtual timer: the live frequency, the timebase `handle_irq`
/// converts ticks with, the periodic tick, then IRQs unmasked.
#[inline(always)]
pub fn timer_init() {
    let live_hz = arch_timer::freq_hz();
    kprintln!("[TIMER] CNTFRQ_EL0: {} Hz, the clock ticks at {} Hz", arch_timer::counter_hz(), live_hz);

    // Publish for `handle_irq` (`kernel/src/entry/aarch64/trap.rs`) to convert
    // CNTVCT_EL0 ticks to milliseconds on every timer IRQ — see
    // `VDSO_TIMEBASE_HZ`'s own doc. Must happen before IRQs are
    // unmasked below, so the first tick never reads a stale 0.
    crate::entry::aarch64::VDSO_TIMEBASE_HZ.store(live_hz, AOrdering::Release);
    // This PE's EL0-visible state (`CNTVCT_EL0` readable by ring 3, the
    // other EL0 timer controls off, `TPIDRRO_EL0` zero) — see
    // `sysregs::init_el0_state`'s own doc. Hart 0 only here;
    // `secondary_irq_init` does the same for every secondary, since these
    // are per-PE registers.
    azos_arch::sysregs::init_el0_state();
    azos_arch::cpu::features::init_ras();
    crate::entry::aarch64::irq::arm_periodic_timer();
    kprintln!("[TIMER] periodic tick armed: period={} ticks (~{} Hz)", azos_time::tick_period(), azos_time::sched_hz_get());

    ARCH.enable_all();
    kprintln!("[TRAP] IRQs unmasked (DAIF.I clear)");
}

/// VirtIO-MMIO is not live before this point on aarch64 (Phase 1 above only
/// mapped GICD/GICR/UART) — this maps the whole window right before
/// `install_entropy()` needs it. No-op on riscv64, which already mapped
/// this window during its own early VMM bring-up — see
/// `entry::riscv64::boot_hooks::arch_map_late_mmio`.
///
/// This runs after `install_device_only_ttbr0`, writing new PTEs into the
/// table already live in `TTBR0_EL1`: `map_mmio_region` ends with the
/// barrier and TLB invalidate the next access needs.
pub fn arch_map_late_mmio() {
    crate::boot::hwbus::map_virtio_windows();
}

/// Final hand-off to the scheduler: the shared "[SCHED] Starting
/// scheduler..." line, close the window between `SCHED_LIVE` going true and
/// the first dispatch (K-A12), then `azos_sched::start()` — never
/// returns. Verbatim cut from the former aarch64 `kernel_main`'s own tail.
pub fn arch_enter_scheduler(_hart_id: usize) -> ! {
    kprintln!("[SCHED] Starting scheduler on boot CPU — tasks will now preempt...");
    // Close the same window `start()`'s own doc comment (K-A12) warns
    // about: IRQs are unmasked and the timer has been ticking since Phase
    // 2, so without this a tick could land between `SCHED_LIVE` going true
    // and `start()` actually dispatching a task, reaching `schedule()`
    // with no current task ever set. `start()` disables interrupts again
    // itself right after this (`let _`, same discard-the-token shape,
    // same reason: it never returns) — this call only has to survive the
    // few instructions between here and that one.
    {
        use azos_arch::Interrupts;
        let _ = azos_arch::ARCH.disable_all();
    }
    crate::trap::RESCHED.set_live();
    azos_sched::start()
}

// Each is published only after its initialization succeeds, by its place in the tree (`gic::its_window`).
static ITS: [azos_sync::SpinLock<Option<azos_arch::irq::its::ItsDriver>>; gic::MAX_ITS] =
    [const { azos_sync::SpinLock::new(None) }; gic::MAX_ITS];
static ITS_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "pci")]
pub fn with_its<R>(i: usize, f: impl FnOnce(&mut azos_arch::irq::its::ItsDriver) -> R) -> Option<R> {
    ITS.get(i)?.lock().as_mut().map(f)
}

/// This PE gets a collection of its own in every ITS, so a queue's vector may land here. A refusal leaves every vector on the boot CPU.
pub fn its_attach_cpu(_cpu: usize, _rd_base: usize) {
    #[cfg(feature = "pci")]
    if its_ready() && _rd_base != 0 {
        for i in 0..gic::MAX_ITS {
            if let Some(Err(e)) = with_its(i, |its| its.attach_cpu(_cpu, _rd_base)) {
                azos_records::kwarn!("[ITS] CPU {} has no collection in ITS {} ({:?}): no vector moves there", _cpu, i, e);
            }
        }
    }
}

/// Message vector `vec` of the function at `route` (`ItsRoute::its_slot`) lands on `cpu` from now on. The message in the device stays: the ITS
/// translates it.
#[cfg(feature = "nvme")]
pub fn retarget_vector(route: u32, vec: u16, _token: u32, cpu: u32) -> Option<Option<(u64, u32)>> {
    with_its(route as usize >> 16, |its| its.move_event(route as usize & 0xffff, u32::from(vec), cpu))?.ok().map(|()| None)
}

/// Did `ItsDriver::init` succeed for one ITS at least? `false` on a machine without one.
pub fn its_ready() -> bool {
    ITS_READY.load(core::sync::atomic::Ordering::Acquire)
}

/// No legacy port pair: without an ECAM window every function reads as absent.
#[cfg(feature = "pci")]
pub fn pci_port_read32(_bus: u8, _device: u8, _function: u8, _offset: u16) -> u32 {
    u32::MAX
}

#[cfg(feature = "pci")]
pub fn pci_port_write32(_bus: u8, _device: u8, _function: u8, _offset: u16, _val: u32) {}

/// The saved-context path (CPU hotplug, power-down idle states): hands the
/// arch crate its resume hook and the save slots. Boot CPU, before the
/// `.data.ro_after_init` seal (the hook is a set-once `azos_common::ro_hook!`)
/// and so before any CPU can use the path.
pub fn install_resume() {
    crate::entry::aarch64::resume::install();
}

/// ktest `user_visible_state_is_set_on_every_cpu` (`boot/sched/ktests/user_state.rs`): the
/// registers [`user_visible_state_wrong`] reads, by its `bad` index.
#[cfg(feature = "ktest")]
pub(crate) const USER_STATE: &[&str] = &["TPIDRRO_EL0", "CNTKCTL_EL1", "SCTLR_EL1", "MDSCR_EL1", "AMUSERENR_EL0"];

/// ktest `user_visible_state_is_set_on_every_cpu`: `bad(i, value)` for each
/// register of [`USER_STATE`] this CPU holds at a value ring 3 can reach and
/// no task was given. aarch64: `TPIDRRO_EL0` is 0; of `CNTKCTL_EL1`'s EL0
/// bits only EL0VCTEN is set; `SCTLR_EL1`'s EL0 controls and SPAN are the
/// boot word's (`sysregs::SCTLR_EL1_BOOT`, SPAN by the PAN policy);
/// `MDSCR_EL1` traps the debug channel with no debug event on; and
/// `AMUSERENR_EL0` is 0 where the AMU is (`sysregs::init_el0_state`).
#[cfg(feature = "ktest")]
pub(crate) fn user_visible_state_wrong(_cpu: usize, bad: &mut dyn FnMut(usize, u64)) {
    use azos_arch::sysregs::*;
    let (ro, ctl, sctlr, mdscr): (u64, u64, u64, u64);
    // SAFETY: EL1 reads of four system registers.
    unsafe {
        core::arch::asm!("mrs {0}, TPIDRRO_EL0", "mrs {1}, CNTKCTL_EL1", "mrs {2}, SCTLR_EL1", "mrs {3}, MDSCR_EL1",
            out(reg) ro, out(reg) ctl, out(reg) sctlr, out(reg) mdscr, options(nomem, nostack, preserves_flags))
    };
    let el0 = CNTKCTL_EL0PCTEN | CNTKCTL_EL0VCTEN | CNTKCTL_EL0VTEN | CNTKCTL_EL0PTEN;
    if ro != 0 {
        bad(0, ro);
    }
    if ctl & el0 != CNTKCTL_EL0VCTEN {
        bad(1, ctl);
    }
    if sctlr & SCTLR_EL1_EL0 != sctlr_el1_boot(pan_in_use()) & SCTLR_EL1_EL0 {
        bad(2, sctlr);
    }
    if mdscr & (MDSCR_EL1_SS | MDSCR_EL1_TDCC | MDSCR_EL1_KDE | MDSCR_EL1_MDE) != MDSCR_EL1_BOOT {
        bad(3, mdscr);
    }
    if amu_present(azos_arch::cpu::features::read_id_regs().pfr0) {
        let v: u64;
        // SAFETY: AMUSERENR_EL0 (by its encoding) exists: the AMU is present.
        unsafe { core::arch::asm!("mrs {0}, S3_3_C13_C2_3", out(reg) v, options(nomem, nostack, preserves_flags)) };
        if v != 0 {
            bad(4, v);
        }
    }
}
