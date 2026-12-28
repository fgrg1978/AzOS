// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

#[inline(always)]
pub(crate) fn init_scheduler(num_cpus: usize) {
    kprintln!("========================================");
    kprintln!(" Phase 5: SMP Scheduler ({} CPUs)", num_cpus);
    kprintln!("========================================");
    kprintln!();

    #[cfg(feature = "virtio-input")]
    boot::hwbus::settle(&["virtio-input"]);
    #[cfg(not(feature = "virtio-input"))]
    boot::hwbus::settle(&[]);

    // Before the rows: real-time budgets are admitted against these core classes.
    boot::smp::install_topology(num_cpus);

    boot::qos::discover();

    #[cfg(feature = "blk-repair-target")]
    boot::repair_disk::keep_disks_shut();
    // Before the scheduler, so a spawn can take its caps and class from the rows.
    let installed = install_topology(num_cpus);
    azos_syscall::clock::topology_installed(installed.0);
    install_safety_authority(installed);
    #[cfg(feature = "sysimage")]
    boot::install_sysimage();
    #[cfg(feature = "hv")]
    install_hv(num_cpus);
    #[cfg(feature = "net")]
    install_firewall();
    install_azvol();
    // Before any task is seeded: the server's row is granted the region.
    #[cfg(feature = "fs-ext4-ring3")]
    {
        boot::ext4::install_region();
        boot::ext4::install_mounts();
    }
    #[cfg(feature = "usb-hid-ring3")]
    boot::usb_hid::install_region();
    // Before the first task. Each does nothing unless its backend is the one built.
    boot::swap::install_swap();
    boot::swap::install_swap_file();
    boot::swap::install_swap_extents();
    boot::swap::install_swap_ctl();
    // Mounts and the entropy pool exist now.
    boot::keys::install_keystore_roots();
    #[cfg(feature = "estop-ingress")]
    azos_safety_core::estop_in::provision();
    boot::hwbus::reconcile();
    kprintln!("[BOOT] build type: {}", if azos_limits::BUILD_TYPE_CERTIFIABLE {
        "certifiable"
    } else if azos_limits::BUILD_TYPE_RELEASE {
        "release"
    } else {
        "dev"
    });
    // `init=` is read before anything ring 3 starts.
    crate::console_mode::read_cmdline();
    #[cfg(feature = "fb-generic")]
    boot::fb::init();
    boot::show_no_volume(false);
    boot::identity::show_code();
    boot::klog_region::install();
    #[cfg(feature = "mm-reclaim")]
    crate::tasks::install_pressure_victim_minter();
    // The input ring exists before any input line is enabled.
    #[cfg(any(feature = "virtio-input", feature = "ps2", feature = "usb-hid", feature = "fb-console"))]
    boot::term_regions::install();
    #[cfg(feature = "energy")]
    install_energy(num_cpus);
    #[cfg(any(feature = "energy", feature = "thermal"))]
    boot::thermal::install();

    azos_sched::init();

    // aarch64 spawns this later: an early read sees `counter at wake = 0`. Both sites share the statics.
    #[cfg(all(feature = "sched-hooks-smoke", not(target_arch = "aarch64"), not(feature = "ktest")))]
    sched_hooks_smoke::spawn();
}
