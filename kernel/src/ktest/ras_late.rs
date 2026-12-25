// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hardware errors handed to the kernel as an ISA's decoder does, with no hardware that fails: each costs the boot one frame.
//! The end of the task that met one is a boot row's (`aarch64: a bus error ends its task`).
use azos_arch_api::ras::{Action, BadAddr, Context, HwError, Severity};

/// The object's first pages, one for each way out of service.
const PAGES: usize = 3;
const KEY: u64 = 0x5241_5300;

fn report(severity: Severity, context: Context, pa: usize) -> HwError {
    HwError { severity, context, addr: BadAddr::Phys(pa as u64), syndrome: 0 }
}

/// Was the port told of the object since the last call?
fn told(port: u32) -> bool {
    use azos_abi::syscall_nr::PORT_EVENT_OBJECT;
    azos_ipc::port::port_poll_ref(port).is_ok_and(|e| (e.source_type, e.key) == (PORT_EVENT_OBJECT, KEY))
}

/// Hand `e` over as many times as `times`: is the frame then out of service, and was the watcher told?
fn leaves_service(e: HwError, times: usize, pa: usize, port: u32) -> Result<(), &'static str> {
    use azos_mm::pmm::is_retired;
    if is_retired(pa) {
        return Err("the frame was out of service before its error");
    }
    for _ in 0..times {
        crate::trap::ras::note(0, &e);
        // The reclaim task takes reports too: whichever comes first acts on it.
        #[cfg(feature = "mm-reclaim")]
        crate::trap::ras::take_deferred();
    }
    super::wait("a frame with an error stayed in service", || is_retired(pa))?;
    super::wait("the port that watches the object was not told", || told(port))
}

fn each_way(obj: u32, port: u32) -> Result<(), &'static str> {
    let mut va = [0; PAGES];
    if azos_mm::memobj::memobj_frames_pin(obj, &mut va) != Ok(PAGES) {
        return Err("the object's frames did not pin");
    }
    azos_mm::memobj::memobj_frames_unpin(obj);
    let pa = va.map(azos_mm::addr::virt_to_phys);
    azos_ipc::port::port_bind_object_as(port, azos_ipc::port::PortSourceKind::Object(obj), obj as u64, KEY, None).map_err(|_| "no bind")?;
    let consumed = report(Severity::Recoverable, Context::User, pa[0]);
    if consumed.action() != Action::EndTask {
        return Err("an error user code consumed does not end its task");
    }
    leaves_service(consumed, 1, pa[0], port)?;
    // From here the report comes from code that may hold any lock.
    if !cfg!(feature = "mm-reclaim") {
        return Ok(());
    }
    leaves_service(report(Severity::Deferred, Context::Kernel, pa[1]), 1, pa[1], port)?;
    match azos_limits::MM_RETIRE_CORRECTED as usize {
        0 => Ok(()),
        // The kept reports of one poll are 32: the test drains after each.
        n => leaves_service(report(Severity::Corrected, Context::Kernel, pa[2]), n, pa[2], port),
    }
}

// Canary `canary=ras-holder-untold`: the frame goes and nobody hears.
azos_ktest::ktest_late! {
    fn ras_report_retires_and_tells() {
        use azos_ipc::memobj::{memobj_create_spec, memobj_release_ref, MemPerms, MemSpec};
        let tid = azos_sched::scheduler::current_task_tid();
        let port = azos_ipc::port::port_create_ref(tid as usize).ok_or("no port")?;
        let done = memobj_create_spec(tid, PAGES, &MemSpec::anon(MemPerms::ReadWrite)).map_err(|_| "no object").and_then(|obj| {
            let done = each_way(obj, port);
            let _ = memobj_release_ref(tid, obj);
            done
        });
        let _ = azos_ipc::port::port_destroy_ref(port);
        done
    }
}

// The assembly of `user_copy` against the plain copy, over its two loads and the turn from one to the other.
azos_ktest::ktest_late! {
    fn ras_user_copy_is_a_copy() {
        use azos_arch::{ArchPlatform as _, ARCH};
        let mut from = [0u8; 80];
        from.iter_mut().zip(1u8..).for_each(|(b, i)| *b = i);
        for (d, s) in [(0, 0), (0, 3), (5, 0), (8, 8)] {
            for n in [0, 1, 7, 8, 15, 16, 17, 33, 64] {
                let mut to = [0u8; 80];
                // SAFETY: `n + 8` is inside both arrays, which are apart.
                let whole = unsafe { ARCH.user_copy(to.as_mut_ptr().add(d), from.as_ptr().add(s), n) };
                if !whole || to[d..d + n] != from[s..s + n] || to[d + n..].iter().any(|&b| b != 0) {
                    return Err("the copy that can be given up is not a copy");
                }
            }
        }
        if ARCH.user_copy_recovery(azos_sched::task_yield as *const () as usize).is_some() {
            return Err("an error outside the copy would be taken for one in it");
        }
        Ok(())
    }
}

// The copy reads past the end of RAM, where the bus answers with an error (Kconfig `RAS_USER_COPY`, gate row `ktest user copy given up (arm)`).
azos_ktest::ktest_late! {
    // arch-only: QEMU answers a read of no memory with a synchronous external abort on aarch64; it raises neither cause 19 nor #MC
    #[cfg(target_arch = "aarch64")]
    fn ras_user_copy_is_given_up() {
        use azos_arch::{ArchPlatform as _, Mmu as _, PagePerms, ARCH};
        if !azos_limits::RAS_USER_COPY {
            return Ok(());
        }
        let va = super::ktest_scratch_va().ok_or("no unmapped kernel VA past RAM")?;
        let kpt = azos_mm::vmm::kernel_pagetable();
        azos_mm::vmm::map(kpt, va, azos_mm::addr::virt_to_phys(va), PagePerms::KERNEL_RW).map_err(|_| "the page past RAM did not map")?;
        let mut to = [0u8; 32];
        // SAFETY: mapped above; no memory answers there and the copy is given up at its first load.
        let whole = unsafe { ARCH.user_copy(to.as_mut_ptr(), va as *const u8, to.len()) };
        azos_mm::vmm::unmap_kernel(kpt, va);
        ARCH.flush_tlb_page(va);
        if whole { Err("a copy from no memory said it was whole") } else { Ok(()) }
    }
}
