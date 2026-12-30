// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// What `SYS_CAP_REVOKE` answers: the replacement handle, with `CAP_REVOKE_PENDING` beside it while another hart's unmap is unfinished.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::cap::{CapHandle, CapPerms};
use azos_abi::syscall_nr::CAP_REVOKE_PENDING;
use azos_caps::cap::targets::File;
use azos_caps::cap_store;
use azos_sched::domain::{self, Key};
use std::sync::{mpsc, Mutex};

const SLOT_A: usize = 3;
const SLOT_B: usize = 4;
const TID_A: u32 = 0x7400_0001;
const TID_B: u32 = 0x7400_0002;

static RAN: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);

fn recording(group: u32, owner: u32) {
    RAN.lock().unwrap_or_else(|e| e.into_inner()).push((group, owner));
}

fn blocking(_group: u32, _owner: u32) {
    let Some((entered, release)) = HOLD.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
    entered.send(()).unwrap();
    let _ = release.recv();
}

/// Two tasks in two Domains and a lease hook; the hook, the tasks and the Domains go when a test ends, however it ends.
struct Scene([Key; 2]);

impl Scene {
    fn new(hook: cap_store::LeaseHook) -> Self {
        let doms = [domain::create().unwrap(), domain::create().unwrap()];
        for ((tid, slot), dom) in [(TID_A, SLOT_A), (TID_B, SLOT_B)].into_iter().zip(doms) {
            ipc_task_pool::shim_bind(tid, slot);
            cap_store::reset(tid);
            azos_sched::shim_bind_domain(tid, dom);
        }
        RAN.lock().unwrap_or_else(|e| e.into_inner()).clear();
        cap_store::set_lease_hook(hook);
        Scene(doms)
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        cap_store::__clear_lease_hook_for_tests();
        azos_sched::set_current_task_tid(0);
        cap_store::reset(TID_A);
        cap_store::reset(TID_B);
        azos_sched::shim_unbind_domains();
        for &k in self.0.iter().rev() {
            domain::leave(k);
        }
    }
}

fn leased_file(tid: u32, fd: u32, group: u32) -> CapHandle {
    let f = cap_store::grant::<File>(tid, CapPerms::RW_DELEGATE, fd).expect("a free slot").raw();
    cap_store::derive_lease(tid, f, group).expect("a lease");
    f
}

fn held(tid: u32, h: CapHandle) -> bool {
    cap_store::with_table(tid, |t| t.peek_stored(h).is_some()).unwrap()
}

/// The two results: the replacement handle and what is still owed.
fn revoke_as(tid: u32, h: CapHandle) -> (i64, u64) {
    azos_sched::set_current_task_tid(tid);
    let mut out = crate::dispatch::SyscallOut::new();
    (crate::caps::sys_cap_revoke(h.user_word(tid), &mut out), out.regs[0])
}

/// **A confirmed revoke answers the replacement alone**, after the hook ran.
///
/// **Canary.** `memobj-sweep-no-hook-canary` (cap-tests row): no hook runs.
#[test]
fn confirmed_revoke_answers_handle() {
    let _g = serial();
    let _scene = Scene::new(recording);
    let f = leased_file(TID_A, 5, 9);
    let (r, owed) = revoke_as(TID_A, f);
    assert!(r > 0 && owed == 0, "the replacement, nothing owed: {r:#x} {owed}");
    assert!(held(TID_A, table_handle(TID_A, r as u64)), "the replacement is in the table");
    assert!(!held(TID_A, f), "the old word is stale");
    assert_eq!(RAN.lock().unwrap().as_slice(), [(9, cap_store::domain_key_of(TID_A))]);
}

/// **A revoke another hart's unmap holds up answers the replacement and says so.** The revoke
/// stands: the replacement is held, and asking again once the unmap ends confirms.
///
/// **Canary.** `revoke-pending-drops-handle-canary`: the answer is `Busy` and nothing names the replacement.
#[test]
fn pending_revoke_says_so() {
    let _g = serial();
    let _scene = Scene::new(blocking);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *HOLD.lock().unwrap() = Some((entered_tx, release_rx));
    let fa = leased_file(TID_A, 5, 1);
    let fb = leased_file(TID_B, 6, 2);
    let first = std::thread::spawn(move || cap_store::revoke_confirmed(TID_A, fa));
    entered_rx.recv().unwrap();
    let (r, owed) = revoke_as(TID_B, fb);
    assert!(r > 0 && owed == CAP_REVOKE_PENDING, "the replacement, unmaps owed: {r:#x} {owed}");
    // The handle is the answer as it stands: no bit of it says anything else.
    let new = table_handle(TID_B, r as u64);
    assert!(held(TID_B, new), "the revoke stands: the replacement is in the table");
    assert!(!held(TID_B, fb), "the old word is stale");
    release_tx.send(()).unwrap();
    assert!(first.join().unwrap().is_ok(), "the first sweeper confirms once its hook ends");
    let (again, owed) = revoke_as(TID_B, new);
    assert!(again > 0 && owed == 0, "nothing in flight now: {again:#x} {owed}");
}

#[cfg(feature = "ipc-endpoint-canary")]
#[test]
fn phase_w_notifies_borrower() {
    use super::typed_ipc::{become_task, ring3};
    use crate::ipc_handlers::{sys_shm_map_typed, sys_shm_release_typed};
    use azos_abi::syscall_nr::{PORT_EVENT_SOURCE_GONE, PORT_SRC_OBJECT};
    use azos_ipc::{memobj as mo, port};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    host_needs!(azos_limits::USERSPACE_IPCTEST, "CONFIG_USERSPACE_IPCTEST=y");
    host_needs!(azos_limits::IPC_PORT_NOTICES, "CONFIG_IPC_PORT_NOTICES=y");
    host_needs!(mo::WRITE_REVOKE_NOTICE_MS > 0, "CONFIG_MM_WRITE_REVOKE_NOTICE_MS=20");
    let _g = serial();
    let _scene = Scene::new(recording);
    let pt_b = ring3(TID_B, SLOT_B);
    let pt_a = ring3(TID_A, SLOT_A);
    azos_sched::shim_caps_see_domains();
    let topo = azos_topology::default_minimal();
    let azos_topology::RowSched::Apply { class_name, priority, .. } = topo.row_sched(b"IPCTEST.ELF") else {
        panic!("no IPCTEST row");
    };
    let class = crate::sched_class::SchedClass::from_name(class_name.as_bytes()).unwrap();
    azos_sched::shim_set_realtime(TID_A, class.is_realtime() || u32::from(priority) < azos_sched::RT_PRIORITY_THRESHOLD);
    let cap = mo::memobj_create_cap(TID_A, 1, &mo::MemSpec::anon(mo::MemPerms::ReadWrite)).unwrap();
    let mut copy = [azos_abi::cap::CAP_NULL];
    cap_store::move_caps(TID_A, TID_B, &[cap_store::CapXfer::new(cap.raw(), true)], false, &mut copy).unwrap();
    become_task(TID_B, pt_b);
    let borrowed = copy[0].user_word(TID_B);
    assert!(sys_shm_map_typed(borrowed, 0) > 0);
    let watch = port::port_create_cap(TID_B).unwrap();
    let port_ref = cap_store::get(TID_B, watch, CapPerms::READ).unwrap();
    assert_eq!(crate::ipc_handlers::sys_port_bind_typed(watch.raw().user_word(TID_B), PORT_SRC_OBJECT, borrowed, 7, 0), 0);
    let told = Arc::new(AtomicBool::new(false));
    let observed = told.clone();
    super::yield_waits::arm_sleep(move |_| {
        let ev = port::port_poll_ref(port_ref).expect("the notice precedes the sweep");
        assert_eq!((ev.key, ev.source_type, ev.code), (7, PORT_EVENT_SOURCE_GONE, azos_abi::error::Status::Revoked as u16));
        assert!(held(TID_B, copy[0]));
        become_task(TID_B, pt_b);
        assert_eq!(sys_shm_release_typed(borrowed), 0);
        become_task(TID_A, pt_a);
        observed.store(true, Ordering::Relaxed);
    });
    become_task(TID_A, pt_a);
    let (rc, pending) = revoke_as(TID_A, cap.raw());
    azos_sched::shim_set_block_hook(None);
    port::port_destroy_ref(port_ref).unwrap();
    mo::memobj_release_all(TID_B);
    mo::memobj_release_all(TID_A);
    assert!(rc > 0 && pending == 0 && told.load(Ordering::Relaxed));
}
