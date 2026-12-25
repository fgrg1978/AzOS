// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot object caches. `MM_PRELOAD_CACHES` fills and seals them.

use azos_common::zeroed::Zeroed;
use azos_memory_api::BootCache;
use azos_mm::cache::{reserve_boot_bytes, run_boot_caches, Failed};
use azos_net::tcp::{self, TcpConn};

const _: () = assert!(core::mem::align_of::<TcpConn>() <= azos_arch::PAGE_SIZE);

fn tcp_conns(len: usize) -> Option<Zeroed> {
    if canary!("tcp-table-alloc-fail") { return None; }
    reserve_boot_bytes(tcp::conn_table_bytes(len))
}

struct Tcp;
struct Endpoint;
struct MemObj;
struct FatBoot;
struct ExecBounce;
struct CellCache;
struct Tasks;

/// Provision and preload order.
type Caches = (Tcp, Endpoint, MemObj, FatBoot, ExecBounce, CellCache, Tasks);

fn ok_or(done: bool, name: &'static str) -> Result<(), &'static str> {
    if done { Ok(()) } else { Err(name) }
}

impl BootCache for Tcp {
    fn provision() -> Result<(), &'static str> {
        let pages = azos_mm::pmm::total_pages();
        let len = if azos_limits::TCP_SIZING {
            azos_limits::sizing::sublinear(pages, azos_limits::TCP_SIZING_PER_ISQRT as u32,
                azos_limits::TCP_SIZING_RAM_SHARE as u32, core::mem::size_of::<TcpConn>(),
                4, tcp::TCP_MAX_CONNS)
        } else { tcp::TCP_MAX_CONNS };
        tcp::set_conn_source(tcp_conns);
        ok_or(tcp::provision(len), "TCP connection table")?;
        azos_records::kprintln!("[MM] TCP table: {} of {} connections ({} MiB RAM)",
            tcp::capacity(), tcp::TCP_MAX_CONNS, (pages * azos_arch::PAGE_SIZE) >> 20);
        Ok(())
    }
    fn preload() -> bool { true }
    fn sealed() -> bool { tcp::capacity() != 0 }
}

impl BootCache for Endpoint {
    fn provision() -> Result<(), &'static str> { ok_or(azos_ipc::endpoint::provision(), "endpoint table") }
    fn preload() -> bool { true }
    fn sealed() -> bool { azos_ipc::endpoint::array_sealed() }
}

impl BootCache for MemObj {
    fn provision() -> Result<(), &'static str> { ok_or(azos_mm::memobj::provision(), "MemObj headers") }
    fn preload() -> bool { true }
    fn sealed() -> bool { azos_mm::memobj::table_complete() }
}

impl BootCache for FatBoot {
    fn provision() -> Result<(), &'static str> { Ok(()) }
    fn preload() -> bool { azos_fs::fat32::preload_boot_cache() }
    fn sealed() -> bool { azos_fs::fat32::boot_cache_sealed() }
}

impl BootCache for ExecBounce {
    fn provision() -> Result<(), &'static str> { Ok(()) }
    fn preload() -> bool { azos_syscall::handlers::preload_exec_bounce() }
    fn sealed() -> bool { azos_syscall::handlers::exec_bounce_sealed() }
}

impl BootCache for CellCache {
    fn provision() -> Result<(), &'static str> { Ok(()) }
    fn preload() -> bool { azos_caps::cap_store::preload_cells() }
    fn sealed() -> bool { azos_caps::cap_store::CELL_CACHE.is_sealed() }
}

impl BootCache for Tasks {
    fn provision() -> Result<(), &'static str> { Ok(()) }
    fn preload() -> bool { azos_sched::scheduler::preload_tasks() }
    fn sealed() -> bool { azos_sched::scheduler::tasks_sealed() }
}

/// After `kheap::init`, before the first user switch.
pub(crate) fn init() {
    match run_boot_caches::<Caches>() {
        Ok(()) => {}
        Err(Failed::Provision(name)) => {
            azos_records::kerr!("[MM] FAILED: no memory for the {}", name);
            crate::boot::early::halt();
        }
        Err(Failed::Preload) => azos_records::kprintln!("[MM] preload: a boot cache could not be filled"),
    }
}

#[cfg(feature = "ktest")]
pub(crate) fn all_sealed() -> bool { azos_mm::cache::boot_caches_sealed::<Caches>() }

#[cfg(feature = "ktest")]
mod ktests {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::{Acquire, Release}};

    use azos_sched::domain;

    use crate::boot::swap;
    use crate::ktest::wait;

    static RT_KEY: AtomicU32 = AtomicU32::new(0);
    static FAIR_KEY: AtomicU32 = AtomicU32::new(0);
    static GO: AtomicBool = AtomicBool::new(false);

    fn member(fair: usize) {
        let key = azos_sched::scheduler::current_domain().unwrap_or(domain::NONE);
        (if fair == 0 { &RT_KEY } else { &FAIR_KEY }).store(key, Release);
        let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
        for _ in 0..10_000 {
            if GO.load(Acquire) {
                break;
            }
            azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + per_ms));
        }
    }

    // A Domain that is not locked but holds a real-time task is never offered to reclaim, and swap is told so.
    // Canary `reclaim-rt-pin-skip`: the real-time task is not asked.
    azos_ktest::ktest_late! {
        fn reclaim_spares_a_domain_with_a_real_time_task() {
            RT_KEY.store(domain::NONE, Release);
            FAIR_KEY.store(domain::NONE, Release);
            GO.store(false, Release);
            azos_sched::task_create_affinity("c1-rt-pin", member, 0, 5, -1);
            azos_sched::task_create_affinity("c1-fair-pin", member, 1, azos_sched::DEFAULT_PRIORITY, -1);
            wait("a member task never started", || RT_KEY.load(Acquire) != domain::NONE && FAIR_KEY.load(Acquire) != domain::NONE)?;
            let (rt, fair) = (RT_KEY.load(Acquire), FAIR_KEY.load(Acquire));
            let r = (|| {
                if rt == fair {
                    return Err("the two members share a Domain: the case proves nothing");
                }
                if domain::mem_locked(rt) || domain::mem_locked(fair) {
                    return Err("a member's Domain is locked: the case proves nothing");
                }
                if !swap::pins_memory(rt) {
                    return Err("a Domain with a real-time task is offered to reclaim");
                }
                if swap::pins_memory(fair) {
                    return Err("a Domain of fair tasks is spared");
                }
                wait("swap is not told the real-time Domain is pinned", || {
                    swap::note_pins(rt);
                    swap::slot_pinned(domain::index(rt))
                })?;
                swap::note_pins(fair);
                if swap::slot_pinned(domain::index(fair)) {
                    return Err("swap is told a Domain of fair tasks is pinned");
                }
                Ok(())
            })();
            GO.store(true, Release);
            r
        }
    }
}
