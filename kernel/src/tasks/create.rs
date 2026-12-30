// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel tasks created once the scheduler is up and before any secondary CPU runs.

use crate::*;

#[cfg(feature = "boot-selftests")]
const NUM_WORKERS: usize = 15;
/// Left for the rest of boot. A full pool panics in the infallible `task_create`.
#[cfg(feature = "boot-selftests")]
const WORKER_POOL_RESERVE: usize = 16;

#[inline(always)]
pub(crate) fn create_first_tasks(num_cpus: usize) {
    // Optimistic DTB count. `wake_harts` later stores how many actually started.
    // Ready queues cannot be touched cross-CPU once a hart is live.
    azos_sched::smp::NUM_ONLINE_CPUS.store(num_cpus, Ordering::SeqCst);

    // An empty per-CPU queue makes `block_current` return to ring 3 already Blocked.
    for cpu in 0..num_cpus {
        azos_sched::task_create_affinity(
            "idle", idle_task, 0, azos_sched::IDLE_PRIORITY, cpu as i8);
    }
    kprintln!("[SCHED] Created {} idle tasks (one per hart)", num_cpus);

    #[cfg(target_arch = "aarch64")]
    {
        // Both pinned to one hart. Unpinned, each runs alone and they never interleave.
        #[cfg(feature = "boot-selftests")]
        azos_sched::task_create_affinity(
            "phase3-a", phase3_task_a, 0, azos_sched::DEFAULT_PRIORITY, PHASE3_HART);
        #[cfg(feature = "boot-selftests")]
        azos_sched::task_create_affinity(
            "phase3-b", phase3_task_b, 0, azos_sched::DEFAULT_PRIORITY, PHASE3_HART);
        #[cfg(feature = "boot-selftests")]
        kprintln!("[SCHED] task A and task B created (priority {}, round-robin, \
                   {} iterations each, both on hart {})",
                   azos_sched::DEFAULT_PRIORITY, PHASE3_TARGET_ITERS, PHASE3_HART);

        // Here, not right after `install_sched_hooks`. That site returns from `wait` before the producer runs.
        #[cfg(all(feature = "sched-hooks-smoke", not(feature = "ktest")))]
        sched_hooks_smoke::spawn();

        // `task_yield` never migrates. Only a wake re-runs `find_best_cpu`.
        #[cfg(feature = "boot-selftests")]
        azos_sched::task_create(
            "smp-migrate-probe", aarch64_migrate_probe_task, 0, azos_sched::DEFAULT_PRIORITY);
        #[cfg(feature = "boot-selftests")]
        kprintln!("[SCHED] Created smp-migrate-probe task");

        // After `NUM_ONLINE_CPUS`, before `wake_harts`. A pin computed earlier sees one CPU.
        create_sys_wdt_task(azos_sched::place::pin(azos_sched::place::SYS_WDT));
    }

    if azos_limits::CONSOLE_LOCKDOWN {
        kprintln!("[CONSOLE] lockdown: no kernel console task");
    } else if !azos_limits::RECOVERY_CONSOLE {
        kprintln!("[CONSOLE] no recovery console (RECOVERY_CONSOLE=n)");
    } else {
        azos_sched::task_create("recovery", recovery_task, 0,
                                azos_limits::TASK_RECOVERY_PRIORITY as u32);
        kprintln!("[SCHED] Created recovery task");
    }
}

#[inline(always)]
pub(crate) fn create_service_tasks(hart_id: usize) {
    if azos_fs::fat32_mounted() {
        create_fs_writeback_task();
    }
    create_readahead_task();
    create_ioring_worker_task();
    crate::boot::seclog::create_task();
    #[cfg(feature = "tpm")]
    crate::boot::tpm::create_stop_vouch_task();
    crate::boot::seed_hold::create_task();
    #[cfg(feature = "tpm")]
    crate::boot::floor_loss::create_task();
    #[cfg(feature = "blk-repair-target")]
    crate::boot::repair_disk::create_task();
    #[cfg(feature = "key-rotation")]
    azos_sched::task_create("recovery-check", crate::boot::recovery_check_task, 0, azos_sched::DEFAULT_PRIORITY);
    #[cfg(all(feature = "qemu", feature = "use-robot"))]
    if azos_records::log::LOG_LEVEL >= azos_records::log::level::INFO {
        azos_sched::task_create("bench-boot", bench_boot_task, 0, azos_limits::BOOT_BENCH_PRIORITY as u32);
    }
    create_rcu_callback_task();
    create_capsweep_task();
    create_contain_task();
    #[cfg(feature = "mm-reclaim")]
    create_reclaim_task();
    if azos_limits::SCHED_PSI {
        azos_sched::task_create("psi", psi_task, 0, azos_sched::DEFAULT_PRIORITY);
    }
    #[cfg(feature = "decisions-console")]
    create_decision_console_task();
    #[cfg(any(feature = "energy", feature = "thermal"))]
    boot::thermal::create_task();
    wire_virtio_blk_irq();
    #[cfg(any(feature = "starfive", feature = "spacemit", feature = "mmc-flush-smoke"))]
    wire_mmc_irq();
    #[cfg(feature = "mmc-flush-smoke")]
    mmc_irq_smoke_spawn();
    #[cfg(feature = "nvme")]
    azos_drv_block::nvme_boot::wire_nvme_irq();
    #[cfg(feature = "ahci")]
    azos_drv_block::ahci_boot::wire_ahci_irq();
    #[cfg(feature = "usb-hc")]
    boot::usb::start_usb_task();
    #[cfg(feature = "virtio-input")]
    wire_virtio_input_irq();
    #[cfg(feature = "ps2")]
    wire_ps2_irq();
    #[cfg(feature = "fb-generic")]
    boot::gpu_irq::wire_virtio_gpu_irq();
    #[cfg(feature = "virtio-snd")]
    boot::snd_irq::wire_virtio_snd_irq();
    boot::line_handlers::register_vectors();
    #[cfg(feature = "boot-selftests")]
    azos_sched::task_create("ipc-demo", ipc_demo_task, 0, azos_sched::DEFAULT_PRIORITY);
    #[cfg(feature = "boot-selftests")]
    kprintln!("[SCHED] Created ipc-demo task");

    // Before any task runs. Until then `rvv_ctx_switch` is a no-op, so a refusal is only this print.
    #[cfg(all(target_arch = "riscv64", feature = "rvv"))]
    #[cfg_attr(not(feature = "boot-selftests"), expect(unused_variables, reason = "only the self-test asks"))]
    let rvv_state_saved = if azos_arch::fp::usable() {
        match azos_arch::fp::init_vector_state() {
            Ok(vlenb) => {
                kprintln!("[RVV] vlenb={} — vector state save/restore enabled", vlenb);
                true
            }
            Err(vlenb) => {
                kprintln!(
                    "[RVV] vlenb={} exceeds MAX_VLEN_BYTES={} — vector state save disabled, V not enabled for tasks",
                    vlenb, azos_arch::fp::MAX_VLEN_BYTES);
                false
            }
        }
    } else {
        kprintln!("[RVV] no V on this hart — scalar kernels, no vector state");
        false
    };

    #[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "boot-selftests"))]
    if rvv_state_saved {
        azos_sched::task_create("rvv-bench", crate::entry::riscv64::ext::rvv_selftest::rvv_bench_task, 0, azos_sched::DEFAULT_PRIORITY);
        kprintln!("[SCHED] Created rvv-bench task");
    }

    // Same hart. A switch keyed by hart id would alias both tasks onto one record.
    #[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "rvv-isolation-probe"))]
    {
        use crate::entry::riscv64::ext::rvv_selftest::rvv_isolation_probe_task;
        azos_sched::task_create_affinity(
            "rvv-iso-0", rvv_isolation_probe_task, 0,
            azos_sched::DEFAULT_PRIORITY, 0);
        azos_sched::task_create_affinity(
            "rvv-iso-1", rvv_isolation_probe_task, 1,
            azos_sched::DEFAULT_PRIORITY, 0);
        kprintln!("[SCHED] Created rvv-iso-0/rvv-iso-1 tasks (RVV isolation probe) [hart 0]");
    }

    #[cfg(all(feature = "use-robot", any(feature = "i2c-dw", feature = "spacemit")))]
    {
        install_i2c_service_kick();
        azos_sched::task_create("i2c-svc", i2c_service_task, 0,
            azos_limits::I2C_SERVICE_PRIORITY as u32);
    }

    #[cfg(feature = "can-mcp2515")]
    if azos_drv_bus::can::can_backend() == azos_drv_bus::can::CanBackend::Mcp2515 {
        azos_sched::task_create("can-svc", crate::boot::can::can_service_task, 0,
            azos_limits::CAN_MCP2515_PRIORITY as u32);
    }

    #[cfg(feature = "ipc-census")]
    {
        azos_sched::task_create(
            "ipc-census", ipc_census_task, 0, azos_sched::DEFAULT_PRIORITY);
        kprintln!("[SCHED] Created ipc-census task (ipc-trace: fast-IPC slot states)");
    }

    #[cfg(feature = "net")]
    if boot::network_allowed() {
        install_net_hooks();
        assert!(start_net_poll() && start_net_clients(), "sched: task pool full");
    }
    // The unit's own interrupts stay off.
    #[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
    if boot::iommu_up() {
        azos_sched::task_create("iommu-faults", boot::fault_task, 0,
                                azos_limits::TASK_IOMMU_FAULTS_PRIORITY as u32);
        kprintln!("[SCHED] Created iommu-faults task (every {} ms)", azos_limits::IOMMU_FAULT_POLL_MS);
    }
    #[cfg(feature = "pci")]
    if boot::pci_errors::watching() {
        azos_sched::task_create("pcie-errors", boot::pci_errors::task, 0,
                                azos_limits::TASK_IOMMU_FAULTS_PRIORITY as u32);
    }

    #[cfg(feature = "boot-slots")]
    install_ota_boot_good_hook();
    // aarch64 already created it. Before `wake_secondaries`.
    #[cfg(not(target_arch = "aarch64"))]
    create_sys_wdt_task(azos_sched::place::pin(azos_sched::place::SYS_WDT));

    // Busy workers at DEFAULT_PRIORITY starve the OTA listener and the companion dial.
    #[cfg(feature = "boot-selftests")]
    let skip_for_ota = azos_config::CFG_OTA_AUTO_RECV_PORT
        .load(Ordering::Relaxed) != 0;
    #[cfg(feature = "boot-selftests")]
    let skip_for_companion = azos_config::BEHAVIOR_SERVER_PORT
        .load(Ordering::Relaxed) != 0;
    // `try_task_create_affinity` is outside the bench-minimal gate, so these still run and pollute yield numbers.
    #[cfg(feature = "boot-selftests")]
    let skip_for_bench = cfg!(feature = "bench-minimal");
    #[cfg(feature = "boot-selftests")]
    if skip_for_ota || skip_for_companion || skip_for_bench {
        let reason = if skip_for_bench { "bench-minimal" }
            else if skip_for_ota { "ota_auto_recv_port" } else { "behavior_server_port" };
        kprintln!("[SCHED] Skipping {} stress-test workers ({} set)", NUM_WORKERS, reason);
    } else {
        let spare = azos_sched::free_task_slots().saturating_sub(WORKER_POOL_RESERVE);
        let n = NUM_WORKERS.min(spare);
        for i in 0..n {
            if azos_sched::try_task_create_affinity("worker", worker_task, i,
                azos_sched::DEFAULT_PRIORITY, -1).is_none() {
                break;
            }
            kprintln!("[SCHED] Created worker task {}", i);
        }
        if n < NUM_WORKERS {
            kprintln!("[SCHED] {} of {} stress-test workers created ({} task slots kept free)",
                n, NUM_WORKERS, WORKER_POOL_RESERVE);
        }
    }
    kprintln!();

    // A cut value fails somewhere else: a path reads as missing, an IP as unreachable.
    {
        let cut = azos_config::cfg_truncated_count();
        if cut > 0 {
            azos_records::kwarn!("[CONFIG] WARNING: {} value(s) in CONFIG.INI exceeded {} \
                       bytes and were truncated — the running config is NOT \
                       what is on disk", cut, azos_config::MAX_VAL);
        }
        let dropped = azos_config::cfg_dropped_count();
        if dropped > 0 {
            azos_records::kwarn!("[CONFIG] WARNING: {} line(s) in CONFIG.INI did not fit \
                       in {} entries and were dropped — the running config is \
                       NOT what is on disk", dropped, azos_config::MAX_ENTRIES);
        }
    }

    #[cfg(feature = "autorun")]
    if let Some(path) = azos_config::cfg_get(b"autorun") {
        if !path.is_empty() {
            let len = path.len().min(AUTORUN_PATH_MAX - 1);
            let mut kept = [0u8; AUTORUN_PATH_MAX];
            kept[..len].copy_from_slice(&path[..len]);
            AUTORUN_PATH.put(kept);
            // `exec_user` keeps this priority. Inside the RT band the tick will not preempt it, and it starves `net-poll`.
            azos_sched::task_create_affinity("autorun", autorun_task, len,
                                        AUTORUN_PRIORITY, azos_sched::place::pin(azos_sched::place::AUTORUN));
            kprintln!("[SCHED] Created autorun task: {}",
                core::str::from_utf8(&path[..len]).unwrap_or("?"));
        }
    }

    irq_thread::start(hart_id);

    // From the kernel. A task inherits its creator's page table, and a restart must not inherit a dying ring-3 root.
    let start_rows = azos_topology::get().is_some_and(|t| t.tasks().iter().any(|r| r.start));
    // An elastic row needs the supervisor even when nothing else starts.
    let elastic_rows = azos_topology::get().is_some_and(|t| t.tasks().iter().any(|r| r.place.elastic()));
    if start_rows || elastic_rows {
        drv_supervisor::start();
    }

    #[cfg(feature = "fs-ext4-ring3")]
    crate::boot::ext4::start_call_task();

    #[cfg(feature = "board-io")]
    if crate::powermon::init() == Some(azos_topology::placement::Host::Kernel) {
        #[cfg(feature = "ina219-kmodule")]
        let host: fn(usize) = ina219_kmod_host_task;
        #[cfg(not(feature = "ina219-kmodule"))]
        let host: fn(usize) = ina219_host_task;
        if drv_supervisor::start_kernel_host("ina219", host, azos_sched::DEFAULT_PRIORITY).is_some() {
            kprintln!("[INA219] placement: kernel (host task created)");
        }
    }
    #[cfg(feature = "board-io")]
    if buzzer::init() == Some(azos_topology::placement::Host::Kernel) {
        if drv_supervisor::start_kernel_host(buzzer::HOST_NAME, buzzer_host_task, azos_sched::DEFAULT_PRIORITY).is_some() {
            kprintln!("[BUZZER] placement: kernel (host task created)");
        }
    }

    #[cfg(feature = "rtc-ring3")]
    crate::boot::rtc::start();

    if start_rows {
        azos_sched::task_create("drv-launch", boot_launch_task, 0,
                                    azos_sched::DEFAULT_PRIORITY);
    }
}
