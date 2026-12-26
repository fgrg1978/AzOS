// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The boot tests' ring page over rings of the real table: what the owner writes is what a pass runs, and what a pass posts is
// what the owner reads.

use super::harness::serial;
use crate::ioring_ops::KERNEL_IORING_OPS;
use crate::ring_page::RingPage;
use azos_ipc::io_ring::{self as io, CqEntry, IoRing, SqEntry, CQE_F_REFUSED, OP_NOP, RING_CQ_SIZE, RING_DATA_BUF_SIZE, RING_SQ_SIZE};
use azos_rings::region::SharedMap;
use core::mem::offset_of;
use std::sync::atomic::{AtomicU32, Ordering};

const SLOT: usize = 60;
const TID: u32 = 0x7e20_0001;
/// An opcode no kernel runs.
const NO_OP: u16 = 0xfff0;

/// A ring of [`TID`], freed when it drops.
struct Owned {
    r: u32,
    raw: *mut IoRing,
    page: RingPage<'static>,
}

impl Drop for Owned {
    fn drop(&mut self) {
        io::io_ring_release_all(TID);
        azos_caps::cap_store::reset(TID);
    }
}

fn owned() -> Owned {
    ipc_task_pool::shim_bind(TID, SLOT);
    azos_caps::cap_store::reset(TID);
    azos_sched::set_current_task_tid(TID);
    azos_sched::set_current_user_pt(0);
    io::io_ring_register_ops(&KERNEL_IORING_OPS);
    let (r, phys) = io::io_ring_create_ref(TID as usize).expect("a free ring");
    // SAFETY: the page of the ring just made, which `Owned` outlives; a pass reaches it through copies and atomics.
    let (map, short) = unsafe { (SharedMap::from_mapping(phys, RingPage::BYTES), SharedMap::from_mapping(phys, RingPage::BYTES - 64)) };
    assert!(RingPage::over(short.expect("a map")).is_none(), "a map shorter than the page");
    Owned { r, raw: phys as *mut IoRing, page: RingPage::over(map.expect("a map")).expect("a whole page") }
}

impl Owned {
    fn submit(&self) -> Option<u32> {
        io::io_ring_submit_ref(TID, self.r).ok()
    }
}

fn nop(user_data: u64) -> SqEntry {
    SqEntry { opcode: OP_NOP, user_data, ..SqEntry::default() }
}

#[test]
fn owner_entry_lands_whole() {
    let _g = serial();
    let o = owned();
    let e = SqEntry {
        opcode: 0x0102, flags: 0x0304, param0: 0x0506_0708, param1: 0x090a_0b0c, param2: 0x0d0e_0f10,
        addr: 0x1112, reg: 0x1314, param3: 0x1516_1718, user_data: 0x191a_1b1c_1d1e_1f20,
    };
    o.page.publish(nop(1));
    o.page.publish(e);
    // SAFETY: no pass runs on this ring, whose page `o` keeps.
    let (at, tail) = unsafe { ((*o.raw).sq_entries[1], (*o.raw).sq_tail.load(Ordering::Acquire)) };
    assert_eq!((at, tail), (e, 2));
}

#[test]
fn owner_data_lands_in_place() {
    let _g = serial();
    let o = owned();
    assert_eq!(o.page.data.len() * 8, RING_DATA_BUF_SIZE);
    o.page.data[9].store(0x0102_0304_0506_0708, Ordering::Relaxed);
    let mut seen = [0u8; 8];
    // SAFETY: as above.
    unsafe { core::ptr::copy_nonoverlapping(core::ptr::addr_of!((*o.raw).data_buf).cast::<u8>().add(72), seen.as_mut_ptr(), 8) };
    assert_eq!(u64::from_ne_bytes(seen), 0x0102_0304_0506_0708);
}

#[test]
fn owner_reads_posted_completions() {
    let _g = serial();
    let o = owned();
    assert_eq!((o.page.completed(), o.page.completion(0)), (0, None));
    o.page.publish(nop(7));
    o.page.publish(SqEntry { opcode: NO_OP, ..nop(8) });
    assert_eq!(o.submit(), Some(2));
    assert_eq!(o.page.completed(), 2);
    assert_eq!(o.page.completion(0), Some(CqEntry { user_data: 7, result: 0, flags: 0 }));
    let refused = o.page.completion(1).expect("the second completion");
    assert!(refused.user_data == 8 && refused.result < 0 && refused.flags == CQE_F_REFUSED, "{refused:?}");
    assert_eq!(o.page.completion(2), None, "nothing posted it");
}

#[test]
fn owner_ring_wraps_in_order() {
    let _g = serial();
    let o = owned();
    let total = RING_SQ_SIZE.max(RING_CQ_SIZE) as u32 + 2;
    let read = o.page.words.word::<AtomicU32, { offset_of!(IoRing, cq_head) }>();
    for i in 0..total {
        o.page.publish(nop(u64::from(i)));
        assert_eq!(o.submit(), Some(1), "entry {i}");
        assert_eq!(o.page.completion(i).map(|c| c.user_data), Some(u64::from(i)));
        read.store(i + 1, Ordering::Release);
    }
    let oldest = total - RING_CQ_SIZE as u32;
    assert_eq!(o.page.completion(oldest).map(|c| c.user_data), Some(u64::from(oldest)));
    assert_eq!(o.page.completion(oldest - 1), None, "a later completion took its place");
}
