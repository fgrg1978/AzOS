// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Steps `kernel_main` calls, in order. Each is `#[inline(always)]` so the boot stays one frame on the boot stack.

mod early;
pub(crate) mod dt_ram;
pub(crate) mod dt_source;
mod dtb_placement;
pub(crate) mod placement;
pub(crate) mod caches;
pub(crate) mod isa;
pub(crate) mod spin_patch;
mod livepatch;
pub(crate) use livepatch::install_livepatch;
pub(crate) use early::early_main;
mod devices;
pub(crate) use devices::bring_up_devices;
mod boot_disk;
mod boot_part;
pub(crate) use boot_disk::install_boot_disk;
mod identity;
mod persist;
pub(crate) mod qos;
pub(crate) use persist::recover_persistent_state;
mod entropy;
pub(crate) mod measure;
pub(crate) use entropy::*;
#[cfg(feature = "tpm")]
pub(crate) mod tpm;
#[cfg(feature = "tpm")]
pub(crate) mod floor_loss;
#[cfg(feature = "rtc")]
pub(crate) mod rtc;
#[cfg(feature = "can-mcp2515")]
pub(crate) mod can;
#[cfg(any(feature = "usb-hc", feature = "can-mcp2515", feature = "soc", feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "gpio-power-key"))]
pub(crate) mod dt_tree;
mod config_auth;
pub(crate) use config_auth::*;
pub(crate) mod entropy_pool;
mod accounts;
mod record_pair;
mod weaker;
mod safety_authority;
pub(crate) use safety_authority::install_safety_authority;
mod topology;
mod floors;
pub(crate) use topology::*;
#[cfg(feature = "sysimage")]
mod sysimage;
#[cfg(feature = "sysimage")]
pub(crate) use sysimage::install_sysimage;
mod refusal_codes;
#[cfg(feature = "energy")]
mod energy;
#[cfg(any(feature = "energy", feature = "thermal"))]
pub(crate) mod thermal;
#[cfg(feature = "fan")]
pub(crate) mod fan;
#[cfg(feature = "energy")]
pub(crate) use energy::*;
#[cfg(any(feature = "virtio-input", feature = "ps2", feature = "usb-hid", feature = "fb-console"))]
pub(crate) mod term_regions;
pub(crate) mod klog_region;
pub(crate) mod seclog;
#[cfg(feature = "inspect")]
mod inspect;
#[cfg(feature = "inspect")]
mod inspect_metrics;
#[cfg(feature = "inspect")]
mod inspect_views;
#[cfg(feature = "inspect")]
pub(crate) use inspect::install_inspect;
#[cfg(all(feature = "inspect", feature = "ktest"))]
pub(crate) use inspect::bad_free_metric;
#[cfg(all(feature = "inspect", feature = "lat-trace", feature = "lat-smoke"))]
pub(crate) use inspect::refresh_now as inspect_refresh_now;
#[cfg(all(feature = "inspect", feature = "lat-trace"))]
pub(crate) use inspect::public_str as inspect_public_str;
pub(crate) fn platform_name() -> &'static str {
    let b = azos_board::board();
    if b.name_len != 0 { b.name() } else { azos_drv_base::platform::hw::PLATFORM_NAME }
}

#[cfg(all(feature = "inspect", feature = "lat-trace"))]
pub(crate) fn inspect_num(n: u64) -> inspect_metrics::Num {
    inspect_metrics::Num::name("", n)
}
mod sched;
pub(crate) use sched::kthreads::{create_rcu_callback_task, create_sys_wdt_task};
mod sync;
mod ipc;
pub(crate) use ipc::create_ioring_worker_task;
mod caps;
mod fs;
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) use fs::fs_wb_hold;
pub(crate) use fs::{create_fs_writeback_task, create_readahead_task, fs_wb_now_ms, fs_wb_wake};
mod rt;
mod sched_init;
pub(crate) use sched_init::init_scheduler;
mod manager_lost;
pub(crate) use manager_lost::{manager_lost, manager_lost_in_the_air};
mod launch;
pub(crate) use launch::*;
pub(crate) mod safe_set;
pub(crate) mod seed_hold;
pub(crate) mod pagecache;
mod blk_irq;
pub(crate) use blk_irq::*;
pub(crate) mod irq_host;
#[cfg(all(feature = "ahci", feature = "boot-selftests"))]
mod ahci;
#[cfg(all(feature = "ahci", feature = "boot-selftests"))]
pub(crate) use ahci::*;
#[cfg(any(feature = "usb-host", feature = "pci"))]
pub(crate) mod usb;
mod trusted_screen;
mod install_target;
#[cfg(feature = "usb-hid")]
mod usb_hid;
#[cfg(feature = "usb-ring3")]
mod usb_ring3;
#[cfg(feature = "virtio-input")]
mod input_irq;
#[cfg(feature = "virtio-input")]
pub(crate) use input_irq::*;
#[cfg(feature = "fb-generic")]
pub(crate) mod gpu_irq;
#[cfg(feature = "virtio-snd")]
pub(crate) mod snd_irq;
#[cfg(feature = "pci")]
pub(crate) mod intx_pci;
pub(crate) mod line_handlers;
#[cfg(feature = "ps2")]
mod ps2_irq;
#[cfg(feature = "ps2")]
pub(crate) use ps2_irq::*;

/// Start a kernel task a machine has at most one of, at the boot or once it runs. `false`: the task pool has no room, and the next call tries again.
#[cfg(feature = "net")]
pub(crate) fn start_once(started: &core::sync::atomic::AtomicBool, name: &str, entry: fn(usize), priority: u32, cpu: i8) -> bool {
    use core::sync::atomic::Ordering;

    if started.swap(true, Ordering::AcqRel) {
        return true;
    }
    let made = azos_sched::task_create_if_room(name, entry, 0, priority, cpu).is_some();
    if !made {
        started.store(false, Ordering::Release);
    }
    made
}

/// Interrupt context. Returns whether a task was woken.
#[cfg(any(feature = "virtio-input", feature = "ps2", feature = "usb-hid", feature = "usb-cdc-console"))]
pub(crate) fn console_rx_wake() -> bool {
    let tid = azos_console::uart::rx_waiter_take();
    tid != 0 && azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)))
}
pub(crate) mod swap;
pub(crate) mod numa;
#[cfg(feature = "hv")]
mod hv;
#[cfg(feature = "hv")]
pub(crate) use hv::install_hv;
pub(crate) mod hwbus;
pub(crate) mod driver_records;
#[cfg(feature = "soc")]
pub(crate) mod soc;
#[cfg(feature = "net")]
mod net;
#[cfg(feature = "net")]
pub(crate) use net::*;
mod network;
pub(crate) use network::start_network;
// crash counter, PMP policy, stack canary.
mod security;
pub(crate) use security::report_security;
pub(crate) mod keys;
mod azvol;
pub(crate) use azvol::{fat32_check_report, install_azvol};
#[cfg(feature = "fs-ext4-ring3")]
pub(crate) mod ext4;
#[cfg(feature = "pkg-boot-apply")]
pub(crate) mod pkg_boot;
#[cfg(all(feature = "pkg-boot-apply", not(feature = "boot-slots")))]
compile_error!("Kconfig PKG_BOOT_APPLY needs BOOT_SLOTS: its trial reads the boot counter, its floor rises at a confirmed boot");
#[cfg(feature = "pci")]
pub(crate) mod pci;
#[cfg(feature = "pci")]
mod pci_msi;
#[cfg(feature = "pci")]
pub(crate) mod pci_errors;
pub(crate) mod dma;
pub(crate) use dma::*;
mod fd_claim;
mod seams;
pub(crate) use seams::*;
// command line, canaries, ktests.
pub(crate) mod chaos;
#[cfg(feature = "ktest")]
mod asym_ktests;
#[cfg(feature = "ktest")]
mod pt_ktests;
#[cfg(feature = "ktest")]
mod freezer_ktests;
#[cfg(all(feature = "ktest", feature = "system-suspend"))]
mod suspend_ktests;
#[cfg(feature = "ktest")]
mod sched_ktests;
#[cfg(feature = "ktest")]
mod blk_ktests;
#[cfg(all(feature = "ktest", feature = "use-robot"))]
mod ext_ktests;
#[cfg(feature = "ktest")]
mod qos_ktests;
#[cfg(feature = "ktest")]
mod contain_ktests;
#[cfg(feature = "ktest")]
mod device_window_ktests;
#[cfg(all(feature = "ktest", not(feature = "use-robot")))]
mod effect_ktests;
#[cfg(feature = "ktest")]
mod stop_ktests;
mod board;
pub(crate) use board::*;
mod robot;
pub(crate) use robot::*;
pub(crate) mod sensors;
#[cfg(feature = "boot-slots")]
mod ota;
#[cfg(feature = "boot-slots")]
pub(crate) use ota::*;
#[cfg(all(feature = "secure-boot-enforced", not(feature = "boot-slots")))]
compile_error!("Kconfig SECURE_BOOT_ENFORCED verifies the boot slot's image: it needs BOOT_SLOTS");
mod stacks;
pub(crate) use stacks::*;
// `.data.ro_after_init` becomes read-only here, after the last hook write.
mod seal;
pub(crate) use seal::seal_ro_after_init;
#[cfg(any(feature = "pt-protection", feature = "pt-protection-asked"))]
pub(crate) use seal::lock_pt_pool;

/// The registers of the device window at `base`, which [`map_mmio_region`] mapped before the first access: a driver names only
/// offsets inside it.
#[cfg(any(feature = "usb-hc", feature = "pci", feature = "gpio-power-key"))]
pub(crate) fn registers(base: usize) -> azos_drvkit::Window {
    // SAFETY: as the doc says.
    unsafe { azos_drvkit::Window::new(base) }
}

/// `false` when refused. The first full record is printed. Later ones are only counted. A page that could not be mapped leaves the window unusable.
pub(crate) fn map_mmio_region(base: usize, size: usize) -> bool {
    use core::sync::atomic::{AtomicBool, Ordering};
    static SAID: AtomicBool = AtomicBool::new(false);
    match azos_mm::vmm::map_mmio_region(base, size) {
        Ok(()) => true,
        Err(azos_common::error::KernelError::CapacityFull) => {
            if !SAID.swap(true, Ordering::Relaxed) {
                azos_records::kerr!("[MM] device window {:#x} (+{:#x}) NOT mapped: the record holds \
                    MAX_MMIO_REGIONS = {} windows (make config); later refusals are counted, not printed",
                    base, size, azos_limits::MAX_MMIO_REGIONS);
            }
            false
        }
        Err(e) => {
            azos_records::kerr!("[MM] device window {:#x} (+{:#x}) NOT mapped: {:?}", base, size, e);
            false
        }
    }
}
mod percpu;
pub(crate) use percpu::*;
#[cfg(feature = "fb-generic")]
pub(crate) mod fb;
// Entered from `boot.S` by symbol (`#[no_mangle]`). Nothing in Rust names them.
pub(crate) mod smp;

#[inline(always)]
pub(crate) fn install_sched_hooks() {
    sync::install_lockdep_hooks();
    sched::install_task_hooks();
    sched::install_ushell_hooks();
    ipc::install_memobj_hooks();
    ipc::install_lazy_wakeups();
    caps::install_cap_hooks();
    sched::install_ipc_runtime();
    sync::install_waitgraph_hooks();
    sched::install_sched_runtime();
    sync::install_futex_hooks();
    sync::install_waitqueue_hooks();
    rt::install_rt_hooks();
    rt::install_decision_hooks();
}
