// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A ring write whose owner ends while the worker serves it: the look-up that finds the file is the owner's last.

use azos_abi::fs::Place;
use azos_ipc::io_ring::{IoRingOps, OpResult, SharedWindow};

/// The owner whose next write ends it at the worker's look-up of its kernel-memory ledger; 0 none.
static END_AT_BOUNCE: AtomicU32 = AtomicU32::new(0);
static ENDED: AtomicBool = AtomicBool::new(false);

fn ending_file_io(owner: u32, cap: u64, place: Place, write: bool, buf: SharedWindow<'_>) -> OpResult {
    if write && owner == END_AT_BOUNCE.load(Ordering::SeqCst) {
        azos_sched::shim_at_domain_lookup(owner, move || {
            ipc_task_pool::shim_kill(owner);
            ENDED.store(true, Ordering::SeqCst);
        });
    }
    let r = (KERNEL_IORING_OPS.file_io)(owner, cap, place, write, buf);
    azos_sched::shim_clear_domain_lookup();
    r
}

static ENDING_OPS: IoRingOps = IoRingOps { file_io: ending_file_io, ..crate::ioring_ops::KERNEL_IORING_OPS_TABLE };

/// The owner ends at the worker's look-up of its ledger: nothing is written for it, and the entry, if answered, is refused.
/// Without the end the same write lands, so the scene can write.
///
/// **Mutant.** In `ioring_ops.rs` `file_io`, take the bounce page after `with_table` again: the owner ends after its file was found
/// and the write reaches the file.
#[test]
fn a_ring_write_whose_owner_ends_at_its_bounce_writes_nothing() {
    use azos_caps::cap::targets::File;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rw = grant::<File>(s.tid, CapPerms::RW, 3);
    azos_ipc::io_ring::io_ring_register_ops(&ENDING_OPS);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 0, 8)) };
    assert_eq!(done(c), (8, CQE_F_QUEUED), "the scene's write did not land");
    assert_eq!(FILE_WRITES.lock().unwrap().len(), 1);
    FILE_WRITES.lock().unwrap().clear();

    ENDED.store(false, Ordering::SeqCst);
    END_AT_BOUNCE.store(s.tid, Ordering::SeqCst);
    let cq = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 0, 8)) };
    let answered = unsafe { (*ring).cq_tail.load(Ordering::Acquire) } != cq;
    END_AT_BOUNCE.store(0, Ordering::SeqCst);
    azos_sched::shim_clear_domain_lookup();
    ipc_task_pool::shim_bind(s.tid, SLOT);
    azos_ipc::io_ring::io_ring_register_ops(&KERNEL_IORING_OPS);

    assert!(ENDED.load(Ordering::SeqCst), "the write looked its owner's ledger up nowhere");
    assert!(FILE_WRITES.lock().unwrap().is_empty(), "a write whose owner ended at its bounce reached the file");
    assert!(!answered || done(c).0 < 0, "the write of an ended owner was answered {:?}", done(c));
}
