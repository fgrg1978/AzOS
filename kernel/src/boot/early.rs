// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The generic early boot: `boot::early_main`, the first Rust on the boot CPU
//! after `kernel_main` is entered, on every ISA.
//!
//! It owns the steps every ISA runs, their order and their log lines:
//! console, firmware table, CPU discovery, page allocator, panic-record
//! region, kernel page tables, W^X/NX, null and stack guards, heap. Where the
//! ISAs differ it calls the [`ArchEntry`] hooks of `crate::ARCH_ENTRY`
//! (kernel/src/entry/<isa>/arch_entry.rs over `boot_hooks.rs`), in the order
//! the trait declares them. The hooks are `#[inline(always)]` on a
//! zero-sized type: no `dyn`, no table, the call is the hook body.
//!
//! Linux splits the same way: `start_kernel` (generic) and `setup_arch`
//! plus its `*_init` callbacks (per ISA). `tools/lint/boot_seq_lint.py` keeps the
//! common steps here, in one order for every ISA.

use azos_arch::{ArchEntry, Cpu, MemorySource, PAGE_SIZE};
use azos_records::kprintln;

use crate::{EarlyBoot, ARCH_ENTRY};

#[cfg(all(feature = "image-digest-skip-canary", not(all(feature = "qemu", feature = "qemu-dev-keys"))))]
compile_error!("image-digest-skip-canary (tools/gate CI_FAST) starts programs without their digest: only a QEMU build with the test keys may");

/// Stop the boot CPU for good after a FAILED line: nothing past this point
/// can run without what just failed.
pub(crate) fn halt() -> ! {
    loop {
        azos_arch::ARCH.wait_for_interrupt();
    }
}

fn irqs_off(f: &mut dyn FnMut()) {
    use azos_arch::Interrupts;
    let was = azos_arch::ARCH.disable_all();
    f();
    azos_arch::ARCH.restore(was);
}

/// The read-back of the image's own page-table protection failed (`stage`:
/// 1 W^X, 2 NX outside the image, 3 the image's read-only alias, 4 its
/// unmapped data alias, 5 RAM the kernel must not map): the kernel is not what the boot planned, so the boot
/// stops after a sealed record. Runtime gate canary `canary=mm-fail-continue`
/// lets the boot go on, for the rows whose test reads the broken mapping back
/// (`wx-skip`, `nx-skip`, `data-alias-keep`).
fn mm_readback_failed(stage: u64, first: usize, bad: usize) {
    azos_decision::numbers::record_boot_stage(
        azos_decision::Verdict::Refuse,
        azos_decision::numbers::BootStage::PageTables,
        [stage, first as u64, bad as u64],
    );
    if canary!("mm-fail-continue") {
        return;
    }
    azos_records::kerr!("[MM] page-table read-back failed (stage {}): halting the boot", stage);
    halt()
}

/// The image's alias in the RAM map, `[text, read-only end, end)` in whole
/// pages: `_text_start`, `_rodata_end` and `_kernel_end` there. `None` where
/// the image has no second address.
fn image_alias() -> Option<[usize; 3]> {
    if !azos_mm::addr::image_is_separate() {
        return None;
    }
    let (text, ro_end, end) =
        (&raw const crate::_text_start as usize, &raw const crate::_rodata_end as usize, &raw const crate::_kernel_end as usize);
    let base = azos_mm::addr::phys_to_virt(azos_mm::addr::virt_to_phys(text));
    let up = |va: usize| (base + (va - text) + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    Some([up(text), up(ro_end), up(end)])
}

/// The pages of `[start, end)` the kernel's table still translates, and the first.
fn mapped_pages(kpt: usize, start: usize, end: usize) -> (usize, usize) {
    (start..end).step_by(PAGE_SIZE).filter(|&va| azos_mm::vmm::translate(kpt, va).is_some())
        .fold((0, 0), |(n, first), va| (n + 1, if n == 0 { va } else { first }))
}

/// `tid`'s creator and Domain key, `(0, 0)` for a task that is gone.
fn task_lineage(tid: u32) -> (u32, u32) {
    let Some(domain) = azos_sched::tid_domain(tid) else { return (0, 0) };
    (azos_sched::scheduler::parent_of_tid(tid), domain)
}

/// The launch a record of `rule` about `subject` names, 0 for a subject of no Domain or one that is gone.
fn record_launch(rule: u8, subject: u32) -> u64 {
    use azos_decision::owned::{subject_of, Subject};
    azos_sched::domain::recorded_launch(match subject_of(rule, subject) {
        Subject::Task(tid) => azos_sched::tid_domain(tid).unwrap_or(azos_sched::domain::NONE),
        Subject::Domain(key) => key,
        Subject::None => azos_sched::domain::NONE,
    })
}

/// The `[KASLR]` line (Kconfig `KASLR`, every ISA): whether the image was
/// slid, the entropy bits of the slide and which seed sources fed it. The base
/// address is printed only with Kconfig `KASLR_PRINT_SLIDE`: the line is on the
/// console and in the crash log, and an image above General keeps its layout out
/// of both.
fn kaslr_report() {
    use azos_arch::mmu::kaslr;
    if !kaslr::ENABLED {
        kprintln!("[KASLR] n: the image runs at its link address");
        return;
    }
    let sources = kaslr::seed_sources();
    let seed = |bit| if sources & bit != 0 { "yes" } else { "-" };
    if !kaslr::image_slid() {
        kprintln!("[KASLR] probe: no seed, the image runs at its link address");
    } else if azos_limits::KASLR_PRINT_SLIDE {
        let base = unsafe { &crate::_text_start as *const u8 as usize };
        kprintln!("[KASLR] image slid to {:#x}, {} bits, seed: {} {} dt {}", base, kaslr::slide_bits(),
                  kaslr::HW_SOURCE, seed(azos_arch_api::kaslr::SEED_HW), seed(azos_arch_api::kaslr::SEED_DT));
    } else {
        kprintln!("[KASLR] image slid, {} bits, seed: {} {} dt {}", kaslr::slide_bits(),
                  kaslr::HW_SOURCE, seed(azos_arch_api::kaslr::SEED_HW), seed(azos_arch_api::kaslr::SEED_DT));
    }
}

/// Take the device tree blob `[start, end)` out of the page allocator, in
/// whole pages. `reserve_range` leaves alone the pages that are not free (the
/// image, the frame descriptors) and those past the managed range: neither
/// can be handed out.
fn reserve_fdt(start: usize, end: usize) {
    let dtb_start = start & !(PAGE_SIZE - 1);
    let dtb_end = (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    azos_mm::pmm::reserve_range(dtb_start, dtb_end - dtb_start);
    azos_mm::vmm::note_kernel_span(dtb_start, dtb_end);
    kprintln!("[MM] DTB reserved: {:#x} - {:#x} ({} bytes)", dtb_start, dtb_end, end - start);
}

/// The RAM claim, cut to the Kconfig ceiling and (device tree)
/// stripped of device windows, before `pmm::init` sizes its descriptor array
/// from it; a claim that cannot hold the image halts.
fn vet_ram(mem: &azos_arch::FirmwareMemory, (start, size): (usize, usize), image: (usize, usize),
           map: Option<&azos_dtb::BootMemMap>, fw_table: usize) -> (usize, usize)
{
    let vet = mem.source.vetted(azos_limits::FW_MEM_VET);
    let ceiling = (azos_limits::FW_MEM_CEILING_MIB as u64) << 20;
    let mut windows = [(0u64, 0u64); 64];
    let mut found = 0;
    if let Some(map) = map.filter(|_| vet) {
        let end = (start as u64).saturating_add(size as u64);
        // Bank by bank: a device between two banks is not a claim on RAM.
        for &(lo, hi) in map.ram().iter().filter(|b| b.1 > start as u64 && b.0 < end) {
            let free = windows.get_mut(found..).unwrap_or(&mut []);
            // SAFETY: the tree `early_main` parsed; every read is bounded by its header.
            match unsafe { azos_dtb::dtb_mem_windows(fw_table as *const u8, lo, hi, free) } {
                Some(n) => found += n,
                None => azos_records::kwarn!("[MM] the device tree is damaged: the device windows read before it are used"),
            }
        }
        if found > windows.len() {
            azos_records::kerr!("[MM] FAILED: {} device windows overlap the firmware's RAM claim, more than the {} the boot checks",
                                found, windows.len());
            halt();
        }
        // A `/reserved-memory` child with a driver's `compatible` reads as a device, but its RAM is out of the allocator.
        let mut kept = 0;
        for i in 0..found {
            let (lo, len) = windows[i];
            let hi = lo.saturating_add(len);
            if !map.keeps(lo, hi) || (lo < image.1 as u64 && hi > image.0 as u64) {
                windows[kept] = windows[i];
                kept += 1;
            }
        }
        found = kept;
    }
    use azos_memory_api::FirmwareRam;

    match azos_mm::pmm::Pmm::vet_range(start, size, ceiling, image, vet, &windows[..found]) {
        Ok(v) => {
            if v.clamped {
                azos_records::kwarn!("[MM] firmware RAM {:#x} + {} MiB cut to the ceiling of {} MiB (FW_MEM_CEILING_MIB)",
                                     start, size >> 20, azos_limits::FW_MEM_CEILING_MIB);
            }
            if v.trimmed {
                azos_records::kwarn!("[MM] firmware RAM {:#x} + {} MiB overlaps {} device window(s): kept {:#x} + {} MiB",
                                     start, size >> 20, found, v.base, v.size >> 20);
            }
            (v.base, v.size)
        }
        Err(why) => {
            azos_records::kerr!("[MM] FAILED: refused {} RAM {:#x} + {:#x}: {:?} (kernel image {:#x}..{:#x})",
                                if mem.source == MemorySource::Firmware { "firmware" } else { "Kconfig" }, start, size, why, image.0, image.1);
            halt();
        }
    }
}

/// Console, trap vector, firmware table, memory map, page tables (W^X/NX,
/// guards), heap, then the ISA's interrupt controller, console interrupt,
/// timer and self-tests. Returns what `kernel_main` needs past this point.
pub(crate) fn early_main(boot_hw_id: usize, fw_table: usize) -> EarlyBoot {
    azos_records::open_early();
    super::entropy_pool::install_pool();
    let a = &ARCH_ENTRY;
    // The boot CPU is logical CPU 0, whatever hardware id it has
    // (`boot_hw_id`: riscv64's `mhartid`, 0 on the other ISAs): the hooks
    // below that name a CPU take the logical id.
    let hart_id = crate::boot::BOOT_CPU;
    let fw_table = super::dt_source::select(fw_table);
    // The device tree, when the firmware handed one (`dtb_parse` checks the
    // FDT magic first, so a non-FDT table such as x86_64's PVH start_info
    // parses to `None`). Read before the console: it may say which device the
    // console is and what memory is RAM (aarch64's `pre_console`). The walk
    // takes no lock.
    // With it, the digest of the image, from an entry that carries the kernel itself.
    let (dt, _own_image) = if cfg!(feature = "fw-device-tree") && fw_table != 0 {
        let p = fw_table as *const u8;
        unsafe { (azos_dtb::dtb_parse(p), azos_dtb::dtb_root_child_prop(p, b"chosen", b"azos,image-sha256")) }
    } else {
        (None, None)
    };
    a.pre_console(fw_table, dt.as_ref());

    // Which device is the console, chosen here rather than hardcoded at every
    // call site. A ring-3 console write goes through `uart::console_write`,
    // which dispatches on this registration; the kernel's own `kprintln!` and
    // `kernel/src/panic.rs` deliberately stay on the direct path: a panic
    // handler that depends on a registered implementation prints nothing
    // exactly when it matters. Runs on the boot CPU before
    // `enable_smp_lock()`, which is the contract `console_register` states.
    azos_console::uart::init();
    #[cfg(not(feature = "console-route-canary"))]
    azos_console::uart::console_register(&azos_console::uart::CONSOLE);
    // Gate-only: a console whose effect is VISIBLE, so the row can tell a live
    // registration from the silent fallback. See `uart::CanaryConsole`.
    #[cfg(feature = "console-route-canary")]
    azos_console::uart::console_register(&azos_console::uart::CANARY_CONSOLE);

    a.trap_init();
    a.boot_banner(boot_hw_id, fw_table);
    if azos_limits::DEV_RELAXED_ACCESS {
        azos_records::kwarn!(
            "[SECURITY] DEVELOPMENT ACCESS: console lockdown and console login off by default, \
             MCP operator warrant on the console; not for a release image"
        );
    }
    super::security::warn_weaker_than_level();
    azos_decision::set_irqs_off(irqs_off);
    // The clock the decision records are stamped with and a capability
    // denial's durable record is rate-limited on (DECISION_DENY_DURABLE_PER_SEC):
    // the timebase, from the first record on (on x86_64 uncalibrated until
    // timer_probe: those records carry FLAG_CLOCK_UNCALIBRATED).
    if azos_decision::DURABLE || azos_decision::ON {
        azos_decision::set_clock(azos_time::now, azos_time::TIMER_FREQ);
        azos_decision::set_clock_flags(azos_console::klog::stamp_flags);
        azos_decision::set_launch_of(record_launch);
    }
    // A security event about a task names its creator and its Domain, read
    // from the task table without a lock.
    if azos_records::SECURITY {
        azos_decision::set_lineage(task_lineage);
    }

    super::dt_source::report(fw_table);

    // ---- Firmware table: interrupt controller, timer and CPU extensions are
    // chosen from it (`dt`, parsed above) BEFORE `pmm::init` (the page
    // allocator's zero-fill consults the CPU-extension choice on its very
    // first call).
    // Kconfig CANARY_RUNTIME: `canary=` on the command line, before the
    // first `canary!` site (the stack guards below).
    crate::canary_rt::arm_from_cmdline(|out| a.kernel_cmdline(fw_table, out));
    #[cfg(feature = "image-digest-skip-canary")]
    azos_records::kwarn!("[FAST] this kernel does not check the digest of a program: for repeating a row, no evidence");
    // Kconfig CHAOS / DECISION_RECORDS_DEV: `chaos=` held until boot init is
    // done, and both subsystems' runtime canaries.
    crate::boot::chaos::arm_from_cmdline(|out| a.kernel_cmdline(fw_table, out));
    #[cfg(feature = "hung-smoke")]
    crate::drv_supervisor::hung_setup_from_cmdline(|out| a.kernel_cmdline(fw_table, out));
    // The slot the loader says it loaded (`azos.slot=`): the boot's own
    // account of which image runs, before any record is read.
    #[cfg(feature = "boot-slots")]
    crate::boot::ota::note_loader_slot(|out| a.kernel_cmdline(fw_table, out));
    #[cfg(feature = "boot-slots")]
    crate::boot::ota::note_own_image(_own_image);
    // Kconfig LOCKDEP + KTEST: `canary=lockdep-early-abba` plants an ABBA
    // inversion here, before the scheduler (ktest `lockdep_boot_phase_clean`).
    #[cfg(feature = "ktest")]
    crate::ktest::lockdep_early_abba();
    // Kconfig LOCKDEP: what lockdep queued before the console existed (and
    // the canary above), printed now rather than at the ktest runner or the
    // `log-flush` task. The boot hart alone runs: the one drainer.
    if azos_sync::lockdep::ON {
        azos_sched::lockdep_log::reports("# ");
    }
    // The boot protocol, from the table itself: an FDT (riscv64, aarch64) or
    // not (x86_64's PVH start_info). Only an FDT has a `totalsize` to keep
    // out of pstore's way below.
    let fw_is_fdt = dt.is_some();
    let fw_range = if cfg!(feature = "fw-device-tree") && fw_is_fdt {
        // SAFETY: dtb_parse validated the header and bounded totalsize.
        unsafe { azos_dtb::dtb_probe(fw_table as *const u8) }
            .and_then(|(_, total)| Some((fw_table, fw_table.checked_add(total as usize)?)))
    } else {
        None
    };
    // SAFETY: dtb_parse validated the firmware blob and its declared size; the boot mapping is still live.
    let fw_blob = fw_range.map(|(start, end)| unsafe { core::slice::from_raw_parts(start as *const u8, end - start) });
    // Memory placement from the tree, which also turns its RAM claim into the span of every memory node.
    let mut dt = dt;
    let mut numa = fw_blob.and_then(super::numa::from_device_tree);
    if let (Some(n), Some(info)) = (&numa, dt.as_mut()) {
        n.claim(info);
    }
    let fw = a.firmware_table(boot_hw_id, fw_table, dt);
    // The partition the loader booted from, before any disk is brought up.
    super::boot_part::note(a.boot_partition(), |out| a.kernel_cmdline(fw_table, out));
    if numa.is_none() {
        numa = super::numa::from_acpi();
    }
    a.irqchip_probe(&fw);
    a.timer_probe(&fw);
    // Kconfig LOCKDEP: the timer's rate, for hold times (LOCK_MAX_HOLD_US),
    // as soon as the clock means it: x86_64's `now_ticks` counts raw TSC
    // cycles until `timer_probe` calibrates it; riscv64's rate is a constant
    // and aarch64's is CNTFRQ_EL0. Holds that start before this are not
    // timed (`lockdep::stamp`); order, level, interrupt-safety and scope
    // checks already ran from the first lock.
    if azos_sync::lockdep::ON {
        azos_sync::lockdep::set_timebase_hz(a.timebase_hz());
    }
    a.cpu_features(&fw);
    kaslr_report();
    let mem = a.firmware_memory(&fw);
    if mem.source == MemorySource::Nobody {
        azos_records::kerr!("[MM] boot refused: the firmware names no RAM, and this image does not assume any (BOOT_RAM_FALLBACK)");
        halt();
    }
    // The logical-CPU map, and the firmware's CPU count cut to the Kconfig
    // ceiling `NR_CPUS` (with a warning) and never 0: this CPU is running,
    // whatever the table says.
    let num_cpus = crate::boot::discover_cpus(azos_percpu::FirmwareCpus {
        map: mem.cpu_map,
        found: mem.cpu_count,
        source: mem.cpu_source,
    });
    super::entropy_pool::install_environment();
    let (mem_start, mem_size) = (mem.mem_start, mem.mem_size);
    // The tree's RAM banks and what the firmware keeps in them, read through
    // the boot's own mapping of the blob, before anything is allocated.
    let mut tree_ram = azos_dtb::BootMemMap::EMPTY;
    if fw_is_fdt {
        super::dt_ram::read(fw_table, &mut tree_ram, (mem.source == MemorySource::Kconfig).then_some((mem_start, mem_size)));
    }
    let dt_map = fw_is_fdt.then_some(&tree_ram);
    // The PCI host bridge's ECAM and `ranges`, for `kernel_main`'s PCI block.
    // Read now, through the boot's own mapping of the blob: on aarch64 the low
    // half stops mapping it once it holds devices only.
    let pci_host = if cfg!(feature = "fw-device-tree") && fw_table != 0 {
        unsafe { azos_dtb::dtb_pci_host(fw_table as *const u8) }
    } else {
        None
    };
    // Trigger types (edge/level) for ring-3 lines, read now for
    // the same reason, on every ISA.
    if cfg!(feature = "fw-device-tree") && fw_table != 0 {
        if let Some(ctl) = a.irq_trigger_controller() {
            a.irq_triggers(unsafe { azos_dtb::dtb_irq_triggers(fw_table as *const u8, ctl) });
        }
    }
    a.firmware_done(fw_table, num_cpus);

    // ---- Page allocator ----
    let kernel_end = &raw const crate::_kernel_end as usize;
    let kernel_end_aligned = (kernel_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    // `pmm` manages PHYSICAL frames (the table's `/memory` range is physical);
    // `kernel_end_aligned` is the image's own VA, which the W^X sweep below
    // takes. The two are equal where the kernel runs identity-mapped
    // (riscv64) and differ by `KERNEL_VA_OFFSET` where it runs in the upper
    // half (aarch64).
    let kernel_end_pa = azos_mm::addr::virt_to_phys(kernel_end_aligned);
    // The image's frames: where the loader put it (on x86_64 anywhere in RAM).
    let kernel_start_va = unsafe { &crate::_text_start as *const u8 as usize };
    let kernel_start_pa = azos_mm::addr::virt_to_phys(kernel_start_va);
    kprintln!("[MM] Kernel end:  {:#x} (aligned: {:#x})", kernel_end, kernel_end_aligned);
    let fw_range = if cfg!(feature = "fw-device-tree") && fw_is_fdt {
        // SAFETY: dtb_parse validated the header and bounded totalsize.
        unsafe { azos_dtb::dtb_probe(fw_table as *const u8) }
            .and_then(|(_, total)| Some((fw_table, fw_table.checked_add(total as usize)?)))
    } else {
        None
    };
    let (mem_start, mem_size) = match dt_map {
        Some(map) => super::dt_ram::from_image_bank(map, mem_start, mem_size, (kernel_start_pa, kernel_end_pa)),
        None => (mem_start, mem_size),
    };
    let (mem_start, mem_size) =
        vet_ram(&mem, (mem_start, mem_size), (kernel_start_pa, kernel_end_pa), dt_map, fw_table);
    // Where the frame descriptors may go: past the image, and past what the
    // tree reserves there.
    let (mem_size, tables_pa) = match dt_map {
        Some(map) => super::dt_ram::place_tables(map, mem_start, mem_size, (kernel_start_pa, kernel_end_pa), fw_range),
        None => {
            super::dt_ram::without_tree(mem_start, mem_size);
            (mem_size, kernel_end_pa)
        }
    };
    if mem.source == MemorySource::Firmware {
        kprintln!("[MM] RAM detected via {}: {:#x} - {:#x} ({} MiB)",
            if fw_is_fdt { "DTB" } else { "the firmware memory map" }, mem_start, crate::mem_range_end(mem_start, mem_size), mem_size >> 20);
    } else {
        azos_records::kwarn!("[MM] the firmware names no RAM; assumed from Kconfig RAM_SIZE: {:#x} - {:#x} ({} MiB)",
            mem_start, crate::mem_range_end(mem_start, mem_size), mem_size >> 20);
    }

    let ram_mib = dt_map.map_or(mem_size, |map| super::dt_ram::ram_bytes(map, mem_start, mem_size)) >> 20;
    if ram_mib < azos_limits::BOOT_MIN_RAM_MIB {
        azos_records::kerr!("[MM] boot refused: {} MiB RAM below minimum {} MiB (BOOT_MIN_RAM_MIB)",
                            ram_mib, azos_limits::BOOT_MIN_RAM_MIB);
        halt();
    }

    // MARKER, asserted by the gate. Canary: hand-build a DTB `/memory` node
    // with `mem_base` > this image's own `_kernel_end` (impossible on real
    // hardware: the image is loaded INTO the range it reports) and this line
    // prints instead of `pmm::init` underflowing `kernel_end - mem_start`
    // into a board reset.
    // The frame descriptors go at `pmm_floor` (the image's end where the image
    // starts RAM; on x86_64 the lowest RAM that holds them), and every frame
    // below it stays reserved.
    let pmm_floor = a.pmm_floor(mem_start, mem_size, kernel_start_pa, tables_pa);
    if let Some(n) = &numa {
        azos_mm::pmm::set_numa(n.map);
        azos_mm::pmm::set_cpu_domains(n.cpus);
    }
    if !azos_mm::pmm::init(mem_start, mem_size, pmm_floor) {
        azos_records::kerr!("[MM] FAILED: refused memory map — mem_start {:#x}, size {:#x}, kernel_end {:#x} \
                   (RAM starting after the kernel's own image is impossible on real hardware; \
                   or the range is empty, or too small for the frame descriptors)",
                   mem_start, mem_size, pmm_floor);
        halt();
    }
    // The image's own frames, as a range: where it is not below the
    // descriptors (x86_64, wherever the loader put it) nothing else keeps them
    // out of the allocator; where it is, they are reserved already.
    azos_mm::pmm::reserve_range(kernel_start_pa, kernel_end_pa - kernel_start_pa);
    // Reserved frames that are in use: their state is the one of a hole, so the device-window check is told.
    azos_mm::vmm::note_kernel_span(kernel_start_pa, kernel_end_pa);
    let (descriptors, descriptors_end) = azos_mm::pmm::descriptor_span();
    azos_mm::vmm::note_kernel_span(descriptors, descriptors_end);
    if let Some(n) = &numa {
        if n.span.is_some() {
            let (ram_start, ram_size) = azos_mm::pmm::managed_range();
            n.map.gaps(ram_start / PAGE_SIZE, (ram_start + ram_size) / PAGE_SIZE,
                       |from, to| azos_mm::pmm::reserve_range(from * PAGE_SIZE, (to - from) * PAGE_SIZE));
        }
        kprintln!("[MM] NUMA: {} node(s) from the {}{}", n.map.nodes(), n.source,
                  if n.dropped != 0 { " (some ranges had no room: their frames are on node 0)" } else { "" });
    }

    // The boot stack is the linker scripts' `.stack` section, below
    // `_kernel_end`, so the image's range above has just reserved it.
    {
        let stack_start = &raw const crate::_stack_start as usize;
        let stack_end = &raw const crate::_stack_end as usize;
        kprintln!("[MM] Boot stack reserved: {:#x} - {:#x} ({} KiB)",
            stack_start, stack_end, (stack_end - stack_start) >> 10);
    }

    // The device tree blob, out of the page allocator on every ISA that boots
    // with one: `kernel_main` parses it again long after this (the SoC
    // frameworks, hwbus, entropy, the framebuffer, energy, thermal, the CPU
    // topology), and the firmware leaves it in RAM the allocator manages
    // (OpenSBI near the top of RAM, QEMU's aarch64 `virt` past the image,
    // U-Boot at its `fdt_addr`). Runtime canary `fdt-reserve-skip`: nothing
    // is reserved (ktest `mm_fdt_reserved`).
    let reserved_fdt = fw_range.filter(|_| !canary!("fdt-reserve-skip"));
    if let Some((start, end)) = reserved_fdt {
        reserve_fdt(start, end);
    }
    #[cfg(feature = "ktest")]
    crate::ktest::note_fdt(fw_range);
    // Any other firmware table (x86_64: the memory-map holes and the boot
    // information).
    a.reserve_firmware_table(fw_table);
    if let Some(map) = dt_map {
        super::dt_ram::reserve(map, mem_start, mem_size);
    }

    // Panic record region (pstore): the top of RAM, out of the allocator
    // before anything allocates. QEMU may put the firmware table near the top
    // of RAM, so its range is passed to rule out an overlap.
    crate::pstore::reserve(mem_start, mem_size, (kernel_start_pa, kernel_end_pa), fw_range);

    // The final RAM map can exclude a firmware DTB that the boot map can read.
    // Retain a copy before switching tables, after reserving the original pages
    // and pstore so the allocator cannot place the copy over either of them.
    let dtb_ptr = if let (Some((start, end)), Some(source)) = (fw_range, fw_blob) {
        // A tree between two banks is not in RAM the final map keeps.
        let ram = dt_map.map_or((0, 0), |map| super::dt_ram::bank_holding(map, mem_start, mem_size, (start, end)));
        let retained = super::dtb_placement::retain_dtb(start, source, ram, |bytes| {
                // A copy must not overlap its source, even with the reserve canary armed.
                if reserved_fdt.is_none() {
                    reserve_fdt(start, end);
                }
                let pa = azos_mm::pmm::alloc_contiguous(bytes.div_ceil(PAGE_SIZE)).ok()?;
                // SAFETY: the allocated run is disjoint from the reserved source,
                // holds `bytes` writable bytes and stays owned by the kernel.
                let destination = unsafe { core::slice::from_raw_parts_mut(pa.as_mut_ptr::<u8>(), bytes) };
                Some((pa.as_usize(), destination))
            });
        let Some(pa) = retained else {
            azos_records::kerr!("[MM] FAILED: could not retain firmware DTB");
            halt();
        };
        if pa != start {
            kprintln!("[MM] DTB relocated into managed RAM ({} bytes)", end - start);
        }
        pa
    } else if cfg!(feature = "fw-device-tree") {
        0
    } else {
        fw_table
    };
    kprintln!("[MM] PMM: {} total pages, {} free, {} used, {} MiB of RAM, {} KiB of frame descriptors",
        azos_mm::pmm::total_pages(),
        azos_mm::pmm::free_pages(),
        azos_mm::pmm::used_pages(),
        (azos_mm::pmm::total_pages() * PAGE_SIZE) >> 20,
        azos_mm::frame::table_bytes(azos_mm::pmm::total_pages()) >> 10);
    // MARKER, asserted by the gate (PMM frame count > 0). A PMM with no free
    // page after reserving the image cannot build a page table; vmm::init is
    // next. Name the reason instead of failing there.
    if azos_mm::pmm::free_pages() == 0 {
        azos_records::kerr!("[MM] FAILED: no free pages after reserving the kernel \
                   ({} pages managed, image ends at {:#x})",
            azos_mm::pmm::total_pages(), kernel_end_aligned);
        halt();
    }

    // ---- Kernel page tables. VMM before the heap: `vmm::init` takes its
    // page-table pages from the PMM right after the image and the frame
    // descriptors (`pmm::init` put them there), and the heap starts at the
    // first PMM page it did not take.
    {
        kprintln!("[MM] Initializing VMM ({})...", <crate::arch_entry::Entry as ArchEntry>::PAGE_TABLES);
        // Where the user address space ends: the slots above it are
        // kernel-only, linked into every root (Kconfig RV_KERNEL_GLOBAL puts
        // G on their leaves), so it is recorded before the kernel map.
        azos_mm::vmm::set_user_ceiling(azos_sched::process::USER_STACK_TOP);
        if canary!("kernel-l1-copy") {
            azos_mm::vmm::canary_kernel_l1_copy();
        }
        match azos_mm::vmm::init(mem_start, mem_size) {
            Ok(()) => kprintln!("[MM] VMM initialized (megapages), kernel PT created"),
            Err(e) => {
                azos_records::kerr!("[MM] VMM init FAILED: {:?}", e);
                halt();
            }
        }
        // `init` mapped the whole span; before any device window is.
        if let Some(first) = dt_map.and_then(|map| super::dt_ram::unmap(map, mem_start, mem_size)) {
            mm_readback_failed(5, first, 1);
        }
        // The image at its run address, where that is not inside the RAM
        // map `init` built (x86_64: image in the top 2 GiB, RAM in the
        // direct map; aarch64 once KASLR slid it into its own window).
        // Constant-folded away on riscv64.
        if azos_mm::addr::image_is_separate() {
            match azos_mm::vmm::map_kernel_image(kernel_start_va, kernel_end_aligned) {
                Ok(n) => kprintln!("[MM] Kernel image mapped at {:#x} onto {:#x} ({} KiB), RAM in the direct map at {:#x}",
                                   kernel_start_va, kernel_start_pa, n >> 10,
                                   azos_mm::addr::phys_to_virt(0)),
                Err(e) => {
                    azos_records::kerr!("[MM] FAILED: kernel image map: {:?}", e);
                    halt();
                }
            }
        }

        // Device windows, mapped before the table goes live: the console
        // (where it is memory-mapped), then the ISA's and board's own. Each is
        // recorded, so a device-only user half (aarch64 TTBR0) gets the same
        // windows.
        {
            if <crate::arch_entry::Entry as ArchEntry>::CONSOLE_MMIO && azos_console::uart::mmio_base() != 0 {
                let _ = super::map_mmio_region(azos_console::uart::mmio_base(), 0x1000);
            }
            for (base, bytes) in a.kernel_mmio_windows() {
                let _ = super::map_mmio_region(base, bytes);
            }
            kprintln!("[MM] Platform MMIO mapped ({})", super::platform_name());
        }

        azos_mm::vmm::enable_paging();
        a.mmu_enabled();

        // ASID space: Kconfig ASID_BITS narrowed to what this MMU implements.
        {
            use azos_arch::Mmu;
            let hw = azos_arch::ARCH.asid_bits();
            let max = azos_sched::set_hw_asid_bits(hw);
            kprintln!("[MM] ASID: hw {} bits, ASID_BITS {}, user ASIDs 1..={} ({})",
                      hw, azos_limits::ASID_BITS, max,
                      if azos_sched::asid::retaining() { "TLB kept across switches, generations" }
                      else { "full TLB flush on every switch" });
        }

        // W^X: remap the image with per-section permissions. The megapages
        // covering it are split into 4 KiB pages first, because different
        // sections need different permissions.
        unsafe {
            let text_start = &crate::_text_start as *const u8 as usize;
            let text_end = &crate::_text_end as *const u8 as usize;
            let ro_start = &crate::_rodata_start as *const u8 as usize;
            let ro_end = &crate::_rodata_end as *const u8 as usize;
            let data_start = &crate::_data_start as *const u8 as usize;
            // Inside the data range, so `enforce_wx` maps it RW for the boot's
            // hook installers; `boot::seal_ro_after_init` flips it later.
            azos_mm::vmm::set_ro_after_init(
                &crate::__ro_after_init_start as *const u8 as usize,
                &crate::__ro_after_init_end as *const u8 as usize,
            );

            let unsplit = azos_mm::vmm::split_mega_range(text_start, kernel_end_aligned);
            if unsplit != 0 {
                azos_records::kwarn!("[MM] W^X WARN: {} megapage(s) unsplit (out of memory)", unsplit);
            }

            // Runtime gate canary `canary=wx-skip`: the image keeps its boot-time leaves.
            if !canary!("wx-skip") {
                azos_mm::vmm::enforce_wx(
                    text_start, text_end,
                    ro_start, ro_end,
                    data_start, kernel_end_aligned,
                );
            }

            // Read the page table back rather than trust the remap:
            // `enforce_wx` returns nothing, `remap_range` skips anything that
            // is not a valid 4 KiB leaf, and the split above can fail.
            let rep = azos_mm::vmm::verify_wx(
                text_start, text_end,
                ro_start, ro_end,
                data_start, kernel_end_aligned,
            );
            if rep.is_clean() {
                // MARKER, asserted by the gate's `mm: W^X verified` scenario.
                // Free of regex metacharacters on purpose: `qemu_run` greps it
                // with a plain BRE, where `W^X` would not match.
                kprintln!(
                    "[MM] W^X ok: {} pages checked, RX/RO/RW as planned",
                    rep.checked,
                );
            } else {
                // A kernel whose text is writable is a finding, not a warning;
                // the counts say which of the four ways it failed.
                azos_records::kerr!(
                    "[MM] W^X FAILED: {} pages checked, {} W+X, {} wrong-flags, \
                     {} unmapped, {} unsplit-mega, first bad {:#x}",
                    rep.checked, rep.write_exec, rep.wrong_flags,
                    rep.unmapped, rep.unsplit_megapage, rep.first_bad,
                );
                mm_readback_failed(
                    1, rep.first_bad,
                    rep.write_exec + rep.wrong_flags + rep.unmapped + rep.unsplit_megapage,
                );
            }

            // The other half of W^X: everything that is NOT the image.
            // `vmm::init` maps all of RAM executable because the kernel runs
            // out of it before `enable_paging`; the X comes off here, with
            // paging live. The sweep walks the
            // kernel's own table, so its range is in kernel VAs: on aarch64 a
            // low VA and its upper-half alias resolve to the SAME entries, and
            // a sweep started at a physical address would strip X from the
            // kernel's own text.
            let mem_start_va = azos_mm::addr::phys_to_virt(mem_start);
            let mem_end_va = azos_mm::addr::phys_to_virt(crate::mem_range_end(mem_start, mem_size));
            let stripped = {
                // Runtime gate canary `canary=nx-skip`: the sweep covers nothing.
                let mem_end_va = if canary!("nx-skip") { mem_start_va } else { mem_end_va };
                azos_mm::vmm::strip_exec_outside_image(
                    mem_start_va, mem_end_va, text_start, kernel_end_aligned,
                )
            };
            // Read back rather than trust the sweep's own count.
            let left = azos_mm::vmm::verify_no_exec_outside_image(
                mem_start_va, mem_end_va, text_start, kernel_end_aligned,
            );
            // The `mm_wx_image` / `mm_nx_outside_image` ktests re-read these.
            #[cfg(feature = "ktest")]
            crate::ktest::note_image(crate::ktest::Image {
                text: (text_start, text_end), ro: (ro_start, ro_end),
                data: (data_start, kernel_end_aligned), mem: (mem_start_va, mem_end_va),
            });
            if left.is_empty() {
                // MARKER, asserted by the gate's `mm: W^X verified` scenario.
                kprintln!(
                    "[MM] NX outside the image: {} MiB stripped, none left executable",
                    stripped.bytes() >> 20,
                );
            } else {
                azos_records::kerr!(
                    "[MM] NX FAILED: {} MiB still executable outside the image \
                     ({} megapages, {} pages, first {:#x})",
                    left.bytes() >> 20, left.megapages, left.pages, left.first,
                );
                mm_readback_failed(2, left.first, left.megapages + left.pages);
            }

            // An image mapped apart from the RAM map (x86_64 always, riscv64
            // and aarch64 once KASLR slid it) has a second address there. The
            // alias of its text and read-only data is read-only and not
            // executable; the alias of its writable sections is unmapped, as
            // a write through its fixed address would skip the slide.
            if let Some([a0, e0, d1]) = image_alias() {
                let unsplit = azos_mm::vmm::split_mega_range(a0, e0);
                azos_mm::vmm::enforce_wx(a0, a0, a0, e0, e0, e0);
                let rep = azos_mm::vmm::verify_wx(a0, a0, a0, e0, e0, e0);
                if rep.is_clean() && unsplit == 0 {
                    kprintln!("[MM] Image alias in the RAM map: {} pages read-only, not executable", rep.checked);
                } else {
                    azos_records::kerr!(
                        "[MM] FAILED: image alias in the RAM map: {} checked, {} W+X, {} wrong-flags, \
                         {} unmapped, {} unsplit, first bad {:#x}",
                        rep.checked, rep.write_exec, rep.wrong_flags, rep.unmapped,
                        rep.unsplit_megapage + unsplit, rep.first_bad,
                    );
                    mm_readback_failed(
                        3, rep.first_bad,
                        rep.write_exec + rep.wrong_flags + rep.unmapped + rep.unsplit_megapage + unsplit,
                    );
                }
                let kpt = azos_mm::vmm::kernel_pagetable();
                if !canary!("data-alias-keep") {
                    azos_mm::vmm::unmap_kernel_range(kpt, e0, d1);
                }
                let (left, first) = mapped_pages(kpt, e0, d1);
                if left == 0 {
                    kprintln!("[MM] Image data alias in the RAM map: {} pages unmapped", (d1 - e0) / PAGE_SIZE);
                } else {
                    azos_records::kerr!(
                        "[MM] FAILED: image data alias in the RAM map: {} of {} pages still mapped, first {:#x}",
                        left, (d1 - e0) / PAGE_SIZE, first,
                    );
                    mm_readback_failed(4, first, left);
                }
            }
        }

        a.text_final();
        a.restrict_low_half();

        // Null pointer guard: page 0 unmapped, so a null dereference faults.
        azos_mm::vmm::null_guard();
        kprintln!("[MM] Null pointer guard active (page 0 unmapped)");

        // Task stacks in their own window, each below an unmapped guard, so
        // an overflow faults instead of corrupting silently. Runtime gate
        // canary `canary=stack-guard-skip`: the guards are mapped too.
        let skip = canary!("stack-guard-skip");
        if !azos_sched::setup_stack_guard_pages(skip, super::placement::draw()) {
            azos_records::kerr!("[MM] FAILED: the kernel stack window overlaps a mapping");
            halt();
        }
        super::placement::report();
        if !skip {
            kprintln!("[MM] Stack guard pages active");
        }

        a.verify_guards();

        // ── Guard-page fault probes (opt-in only; never in a normal boot) ──
        //
        // The "active" lines prove the PTE is gone, not that an access traps
        // there rather than reading stale data through a TLB entry the unmap
        // forgot to flush. Each feature touches ONE guard and never returns:
        // the boot must die in the same kernel page-fault path an accidental
        // overflow or null dereference takes. The gate's `<isa> guard: ...`
        // rows read the address back off the fault line and require it to
        // equal the one printed here.
        #[cfg(feature = "guard-fault-probe-stack")]
        {
            let addr = azos_sched::stack_guard_addr(0);
            kprintln!("[MM] GUARD PROBE: writing to stack guard at {:#x} (must fault)", addr);
            unsafe { core::ptr::write_volatile(addr as *mut u8, 0xAA) };
            azos_records::kerr!("[MM] GUARD PROBE FAILED: write to {:#x} did not fault", addr);
        }
        #[cfg(feature = "guard-fault-probe-null")]
        {
            kprintln!("[MM] GUARD PROBE: writing to null guard at {:#x} (must fault)", 0usize);
            unsafe { core::ptr::write_volatile(0usize as *mut u8, 0xAA) };
            azos_records::kerr!("[MM] GUARD PROBE FAILED: write to {:#x} did not fault", 0usize);
        }
    }

    // ---- Heap: pages on demand from the page allocator, up to the ceiling.
    // `heap_start` is only where free RAM starts now; the heap itself has no range.
    let heap_start = azos_mm::pmm::next_free_addr();
    #[cfg(feature = "kasan")]
    match azos_mm::kasan::boot() {
        Some(n) => kprintln!("[KASAN] shadow {} KiB, checking on", n / 1024),
        None => kprintln!("[KASAN] no free run for the shadow: not checking"),
    }
    #[cfg(feature = "fw-device-tree")]
    if let Some((source_start, source_end)) = reserved_fdt {
        let start = dtb_ptr;
        let end = start + (source_end - source_start);
        // The boot tables and the frame descriptors, the reserved prefix's only other content.
        let descriptors_end = pmm_floor + azos_mm::frame::table_bytes(azos_mm::pmm::total_pages());
        let clear_of = |lo: usize, hi: usize| end <= lo || start >= hi;
        if start >= mem_start && end <= crate::mem_range_end(mem_start, mem_size)
            && clear_of(kernel_start_pa, kernel_end_pa) && clear_of(tables_pa, descriptors_end)
        {
            let ptr = azos_mm::addr::phys_to_virt(start) as *mut u8;
            // SAFETY: the boot CPU owns the retained FDT in the writable RAM map.
            let blob = unsafe { core::slice::from_raw_parts_mut(ptr, end - start) };
            if start == source_start {
                super::entropy::install_dt_seed(blob);
            } else {
                // The original seed cannot be erased outside owned RAM.
                azos_dtb::dtb_take_rng_seed(blob, &mut []);
                azos_records::kwarn!("[ENTROPY] original device tree outside reserved writable RAM, skipping rng-seed");
            }
        } else {
            azos_records::kwarn!("[ENTROPY] device tree outside reserved writable RAM, skipping rng-seed");
        }
    }
    super::entropy::install_jitter();
    azos_mm::kheap::init(crate::HEAP_SIZE);
    kprintln!("[MM] Heap: on demand, ceiling {} KiB", crate::HEAP_SIZE / 1024);
    kprintln!("[MM] Heap initialized");
    super::caches::init();

    {
        // MARKER, asserted by the gate: a real heap allocation, not just an
        // announcement that `kheap::init` returned.
        let mut v = alloc::vec![1u32, 2, 3, 4, 5];
        v.push(6);
        kprintln!("[MM] Heap test: Vec = {:?}", v);
    }

    a.post_heap(heap_start, kernel_end_aligned);

    // The heap is out of the lists and nothing reserves RAM from here on:
    // single-frame allocations and frees go through the per-hart caches.
    azos_mm::pmm::enable_cpu_caches();

    // the vDSO timing page user space reads directly, at the timebase
    // the ISA reports. Before any task can exec.
    crate::install_vdso(a.timebase_hz(), a.vdso_counter_scale());

    // ---- Interrupts: the controller, the console line, ring-3 lines, then
    // the timer. The boot CPU's own tick is armed where the ISA's
    // `timer_init` says (riscv64 defers it to `enter_scheduler`).
    a.irqchip_init(hart_id, dtb_ptr);
    a.irq_enable_early();
    a.console_irq(hart_id, dtb_ptr);
    // The controller of ring-3 lines is this build's `IrqChip`
    // (`azos_irq::CHIP`): the line table, the scheduler's throttle edges and
    // CPU hotplug call it directly. The MSI vector ops are the ISA's.
    let msi = a.msi_hooks();
    azos_ipc::irq_bind::set_msi_ops(azos_ipc::irq_bind::MsiOps {
        supported: msi.supported,
        alloc: msi.alloc,
        free: msi.free,
        enable: msi.enable,
        message: msi.message,
    });
    // Proxy execution: the pick follows a reservation holder's call to its
    // server, and a lent budget that runs out tells that server.
    azos_sched::rt::set_call_server_hook(azos_ipc::fastcall::call_server_of);
    azos_sched::rt::set_proxy_timeout_hook(azos_ipc::fastcall::proxy_timed_out);
    azos_sched::rt::set_call_key_hook(azos_ipc::fastcall::call_key_of);
    azos_sched::rt::set_call_budget_hook(azos_syscall::ipc_v2::call_budget_spent);
    a.irq_routing_init(hart_id);
    a.smp_probe(dtb_ptr);
    a.timer_init();
    a.boot_selftests();

    let ram = (mem_start as u64, crate::mem_range_end(mem_start, mem_size) as u64);
    EarlyBoot { num_cpus, pci_host, ram, dtb_ptr }
}

// Where the image has a second address in the RAM map, no page of the alias of
// its writable sections translates and a static's alias lies in that range;
// elsewhere a static has one address. Canary `canary=data-alias-keep`.
#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn mm_image_data_alias_unmapped() {
        static PROBE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0x4441_5441);
        let va = &PROBE as *const core::sync::atomic::AtomicUsize as usize;
        let alias = azos_mm::addr::phys_to_virt(azos_mm::addr::virt_to_phys(va));
        let Some([_, d0, d1]) = image_alias() else {
            return if alias == va { Ok(()) } else { Err("an image the RAM map holds has a second address") };
        };
        if !(d0..d1).contains(&alias) {
            return Err("a static's RAM-map alias lies outside the range the boot unmaps");
        }
        let kpt = azos_mm::vmm::kernel_pagetable();
        if mapped_pages(kpt, d0, d1).0 != 0 {
            return Err("the RAM map still maps the alias of the image's writable sections");
        }
        if azos_mm::vmm::translate(kpt, va).is_none() {
            return Err("the static's own image address does not translate");
        }
        Ok(())
    }
}
