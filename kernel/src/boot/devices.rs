// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::*;

#[inline(always)]
#[cfg_attr(not(feature = "pci"), expect(unused_variables, reason = "the CPU count is forwarded to PCI device discovery"))]
pub(crate) fn bring_up_devices(early: &EarlyBoot, dtb_ptr: usize, num_cpus: usize) {
    kprintln!("========================================");
    kprintln!(" Phase 6: Storage + Network");
    kprintln!("========================================");
    kprintln!();

    // Stores function pointers only, so it does not need `azos_sched::init`, but it has to be in before anything can wake, block, boost, or exit.
    install_sched_hooks();

    #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
    boot::hwbus::note_firmware_virtio(dtb_ptr);
    ARCH_ENTRY.map_late_mmio();
    boot::hwbus::enumerate_firmware(dtb_ptr);
    // Clock, reset, regulator, and power domains (Kconfig SOC_FRAMEWORKS).
    #[cfg(feature = "soc")]
    boot::soc::install(dtb_ptr);
    // Seeds the wall clock before the network, so a boot record can carry a date (Kconfig DRV_RTC).
    #[cfg(feature = "rtc")]
    boot::rtc::install();
    // E-stop GPIO and the watchdog, with clocks on and no task yet. Armed later (`watchdog::hw_init`). The panic pin drive is a no-op until this has run.
    boot::hwbus::bind_safety();
    // Before actuation claims this UART for the e-stop channel.
    #[cfg(feature = "starfive")]
    boot::hwbus::attach_uart_bridge();
    #[cfg(feature = "spacemit")]
    boot::hwbus::attach_k1_sdhci();
    let mut counts = azos_crypto::measure::DmaCounts::default();
    boot::dma_init(early.ram, &mut counts);
    boot::hwbus::bind(&["virtio-rng"]);
    // PL022 before a TPM that may sit on it. DesignWare SSIs bind after PCI (`install_board_hw`): the RP1 answers only once its BAR is assigned.
    #[cfg(feature = "spi-pl022")]
    boot::hwbus::bind(&["spi-pl022"]);
    install_entropy(dtb_ptr);

    // Before the block device. With Kconfig DRV_NVME an NVMe controller attached here is the disk `blkdev::init` finds.
    #[cfg(feature = "pci")]
    boot::pci::bring_up(early, num_cpus, &mut counts);
    if let Some(offer) = crate::boot_hooks::FIRMWARE_OFFER {
        offer();
    }
    boot::measure::dma(counts);

    boot::hwbus::bind(&["virtio-blk", "dw-mshc"]);
    let disk = azos_drv_block::blkdev::init();
    boot::boot_part::report(disk.is_ok());
    match disk {
        Ok(()) => {
            kprintln!("[FS] Block device OK ({} sectors)",
                azos_drv_block::blkdev::capacity_sectors());
            publish_partitions();
        }
        Err(()) => kprintln!("[FS] Block device not found (no disk)"),
    }
    // Persisted seed, mixed and replaced before any draw but virtio-rng, then the canary (it needs the pool as seeded as it will get).
    install_entropy_seed();
    finish_entropy_boot();
    install_floors();

    // Before any WCET or jitter read. `rdcycle` is the core clock and the tree has no constant for it; `TIMER_FREQ` is about 375x off on the VF2.
    azos_wcet::calibrate_cpu_freq();
    kprintln!("[WCET] CPU clock measured: {} cycles/us",
              azos_wcet::cycles_per_us());

    install_ring3_seams();

    kprintln!("[FS] tmpfs ready — per mount max {} entries, {} KiB cap",
        azos_fs::TMPFS_MAX_FILES,
        azos_fs::TMPFS_MAX_BYTES / 1024);

    // File data goes through the page cache from the first mount. The `fs-wb` task it wakes is a no-op until that task exists.
    boot::pagecache::install_page_cache();

    let disk = azos_drv_block::blkdev::capacity_sectors() > 0;
    let mounted = disk && match azos_fs::fat32_mount() {
        Ok(()) => {
            let r = azos_fs::fat32_mount_report();
            fat32_check_report(&r);
            let at_fat = match azos_fs::vfs_mount(b"/fat", azos_fs::FS_TYPE_FAT32) {
                Ok(())  => {
                    kprintln!("[FS] FAT32 mounted at /fat");
                    #[cfg(feature = "boot-slots")]
                    install_boot_set();
                    true
                }
                Err(()) => {
                    azos_records::kerr!("[FS] FAT32 vfs_mount failed");
                    false
                }
            };
            #[cfg(feature = "fat-barrier-smoke")]
            fat_barrier_smoke();
            #[cfg(feature = "blk-discard-smoke")]
            blk_discard_smoke();
            // Before `robot_init()`.
            install_flight_recorder();
            // Previous boot's panic record goes to /fat/CRASH.LOG after the recorder: rotating that log is irreversible, and refused while nothing can record it.
            if at_fat {
                pstore::recover();
                #[cfg(feature = "pstore-smoke")]
                pstore::smoke();
            }
            true
        }
        Err(()) => {
            let r = azos_fs::fat32_mount_report();
            if r.refused {
                fat32_check_report(&r);
            } else {
                azos_records::kerr!("[FS] FAT32 mount failed (disk not FAT32?)");
            }
            false
        }
    };
    // Before `robot_init()`, as the replay above.
    if !mounted {
        start_without_recorder(boot::boot_part::no_volume(disk));
    }
    azos_actuation::unfinished::boot();
    kprintln!();

    // Never validated on hardware. QEMU has no model of this peripheral, and the PHY calibration is placeholder data, so a real monitor should not be expected to sync.
    #[cfg(feature = "hdmi")]
    boot::hwbus::attach_display();
}
