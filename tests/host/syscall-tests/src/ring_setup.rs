// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `ioring_ops_guards`: `SYS_RING_SETUP` beside a sibling thread that shares the capability table.

use super::*;

fn live() -> usize {
    (0..azos_ipc::io_ring::MAX_IO_RINGS as u32).filter(|&i| azos_ipc::io_ring::io_ring_owner(i).is_some()).count()
}

/// Rings the sibling thread found a handle to.
static SIBLING_FOUND: AtomicU32 = AtomicU32::new(0);

/// A sibling thread of the caller destroys every ring the process's table names.
fn sibling_destroys_rings() {
    let tid = azos_sched::current_proc_tid();
    let found: Vec<_> = azos_caps::cap_store::with_table(tid, |t| t.handles_where(ty::IORING, |_, _, _| true).collect()).expect("the table");
    for h in found {
        SIBLING_FOUND.fetch_add(1, Ordering::SeqCst);
        let _ = sys_ioring_destroy_typed(h.user_word(tid));
    }
}

/// **A ring is named only once its page is mapped and recorded.** A sibling thread looks through the table while the page is mapped
/// and not recorded: were the handle there, its destroy would free the page, and this thread would leave it mapped.
#[test]
fn setup_names_ring_last() {
    let _g = serial();
    let (s, pt) = ring3();
    let before = live();
    SIBLING_FOUND.store(0, Ordering::SeqCst);
    crate::ipc_handlers::__set_ring_mapped(Some(sibling_destroys_rings));
    let cap = sys_ioring_create_typed(SCRATCH as u64, 0, 0);
    crate::ipc_handlers::__set_ring_mapped(None);
    assert_eq!(SIBLING_FOUND.load(Ordering::SeqCst), 0, "the handle was found before the ring was whole");
    assert!(cap > 0, "create returned {cap}");
    let mut out = [0u8; 8];
    assert_eq!(azos_sched::UserPtr::<[u8; 8]>::new(SCRATCH as u64).read().map(|b| out = b), Ok(()));
    let va = u64::from_le_bytes(out) as usize;
    let h = azos_caps::cap::Cap::<azos_caps::cap::targets::IoRing>::from_raw(table_handle(s.tid, cap as u64));
    let r = azos_caps::cap_store::get(s.tid, h, CapPerms::RW).expect("the handle");
    assert_eq!(azos_ipc::io_ring::io_ring_user_va(r), Ok(va), "the ring knows its mapping");
    assert_eq!(live(), before + 1);
    // From here a sibling may: the page goes with its mapping.
    sibling_destroys_rings();
    assert_eq!(SIBLING_FOUND.load(Ordering::SeqCst), 1);
    assert_eq!(azos_mm::vmm::translate_user(pt, va, true), None, "a freed page stayed mapped");
    assert_eq!(live(), before);
}

/// A kernel task gets the ring's physical address in its own memory. An address below the floor is refused and the ring goes back.
///
/// Mutant `kernel-ring-raw`.
#[test]
fn kernel_ring_setup_asks_floor() {
    let _g = serial();
    let _s = ring3();
    let before = live();
    azos_sched::set_current_user_pt(0);
    let setup = |out: &mut [u8; 8]| sys_ioring_create_typed(out.as_mut_ptr() as u64, 0, 0);
    let mut out = [0u8; 8];
    let cap = setup(&mut out);
    assert!(cap > 0, "create returned {cap}");
    let phys = u64::from_le_bytes(out) as usize;
    assert!(azos_mm::pmm::is_freeable(phys), "{phys:#x} is no frame of a ring");
    assert_eq!((sys_ioring_destroy_typed(cap as u64), live()), (0, before));
    azos_sched::shim_set_kernel_floor(usize::MAX);
    let mut kept = [0x11; 8];
    assert_eq!(setup(&mut kept), Status::Fault.to_syscall_ret());
    assert_eq!((kept, live()), ([0x11; 8], before), "a refused setup left something behind");
}

/// A setup whose handle finds no room takes the ring and its mapping back.
#[test]
fn unnamed_ring_is_undone() {
    let _g = serial();
    let (s, pt) = ring3();
    let before = live();
    while azos_caps::cap_store::grant::<azos_caps::cap::targets::Port>(s.tid, CapPerms::READ, 0).is_some() {}
    assert_eq!(sys_ioring_create_typed(SCRATCH as u64, 0, 0), Status::TableFull.to_syscall_ret());
    assert_eq!(live(), before, "a ring nobody can name stayed");
    let mut out = [0u8; 8];
    assert_eq!(azos_sched::UserPtr::<[u8; 8]>::new(SCRATCH as u64).read().map(|b| out = b), Ok(()));
    assert_eq!(azos_mm::vmm::translate_user(pt, u64::from_le_bytes(out) as usize, true), None, "its page stayed mapped");
}
