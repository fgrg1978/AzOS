// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// One op table. An op the kernel does not have answers `Unsupported` before any body.

use azos_abi::fs::{DirItem, DirItems, NodeKind, DIR_BUF_MIN, DIR_NAME_MAX};
use super::harness::{serial, UserHandle};
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use azos_abi::cap::{ty, CapHandle, CapKind};
use azos_abi::error::Status;
use azos_abi::invoke::{op, op_class, op_kind, CLASSES, CLASS_NET, INVOKE_REGS, NODE_MMAP, NODE_SETTIMESAT, NODE_STAT, NODE_SUBDIR, NODE_TRUNCATE};
use azos_arch_api::PagePerms;
use azos_devif::fs::{DirIdl, NodeIdl};
use azos_sched::filter::SyscallFilter;
use std::collections::BTreeSet;

const SCRATCH: usize = 0x0077_0000;

/// A stale `ty::FILE` handle, so a served op reaches its capability check.
fn kernel_file_ops() -> BTreeSet<u16> {
    let tid = 0x7c40_0001;
    ipc_task_pool::shim_bind(tid, 62);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    let page = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, page, PagePerms::USER_RW).expect("map");
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    let stale = CapHandle::pack_checked(ty::FILE, 5, 7).expect("handle fields fit").user_word(tid);
    let w = SCRATCH as u64;
    let mut served = BTreeSet::new();
    for class in 0..CLASSES {
        for n in 0..=u8::MAX {
            let o = op(CapKind::Node, class, n);
            let n = azos_abi::syscall_nr::READDIR_NAME_BYTES as u64;
            let read = azos_abi::fs::OpenFlags::READ.bits();
            let rcs = [[w, 0, w, n], [w, w, w, n], [w, read, w, n]].map(|[a, b, c, d]| {
                let mut out = SyscallOut::new();
                let mut w = [a, b, c, d];
                w[azos_abi::invoke::op_words(o).min(4)..].fill(0);
                sys_invoke(stale, INVOKE_REGS | o as u64, w[0], w[1], w[2], w[3], &mut out)
            });
            if rcs.iter().any(|&rc| rc != Status::Unsupported.to_syscall_ret()) {
                served.insert(o);
            }
        }
    }
    azos_sched::set_current_user_pt(0);
    served
}

/// Canary. Delete the `NODE_TRUNCATEAT` arm of `node_op`: the protocol declares an op the kernel no longer serves.
#[test]
fn the_kernel_serves_exactly_the_file_protocols_ops() {
    let _g = serial();
    let idl: BTreeSet<u16> = NodeIdl::OPS.iter().chain(DirIdl::OPS.iter()).map(|r| r.op).collect();
    assert_eq!(idl.len(), NodeIdl::OPS.len() + DirIdl::OPS.len(), "Node and Dir share an op number");
    for o in &idl {
        assert_eq!(op_kind(*o), CapKind::Node as u8, "op {o:#x} is not a Node op");
    }
    #[cfg(feature = "personality-foreign")]
    azos_sched::foreign::shim_set_entry(0x1000);
    let kernel: BTreeSet<u16> =
        kernel_file_ops().into_iter().filter(|&o| op_class(o) != CLASS_NET && o != NODE_MMAP && o != NODE_SUBDIR && !NOT_SERVERS.contains(&o)).collect();
    assert!(!idl.contains(&NODE_MMAP) && !idl.contains(&NODE_SUBDIR) && NOT_SERVERS.iter().all(|o| !idl.contains(o)));
    #[cfg(feature = "personality-foreign")]
    azos_sched::foreign::shim_set_entry(0);
    #[cfg(not(feature = "personality-foreign"))]
    let idl = idl.into_iter().filter(|&op| op != azos_abi::invoke::NODE_SEEK).collect();
    assert_eq!(kernel, idl, "the kernel's file ops and the file protocol's differ");
}

/// A served volume is read-only and is asked by name: its protocol sets no times or size, and stats no open file.
const NOT_SERVERS: [u16; 3] = [NODE_SETTIMESAT, NODE_STAT, NODE_TRUNCATE];

struct Listing;

const LONG: [u8; DIR_NAME_MAX] = [b'L'; DIR_NAME_MAX];
const ENTRIES: [DirItem<'static>; 2] = [
    DirItem { next: 1, size: 7777, kind: NodeKind::Dir, name: b"HELLO" },
    DirItem { next: 2, size: 5 << 32, kind: NodeKind::File, name: &LONG },
];

impl crate::file_ops::FileOps for Listing {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { unreachable!() }
    fn close(&self, _: i32) -> i64 { unreachable!() }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { unreachable!() }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn list(&self, _: &[u8], path: &[u8], cookie: u64, each: &mut dyn FnMut(&azos_abi::fs::DirItem<'_>) -> bool) -> Result<bool, i64> {
        assert_eq!(path, b"/tmp/d");
        for e in &ENTRIES[usize::try_from(cookie).unwrap().min(ENTRIES.len())..] {
            if !each(e) { return Ok(false); }
        }
        Ok(true)
    }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
}

static LISTING: Listing = Listing;
/// A size past 32 bits: the reply word carries it whole.
const WIDE: u64 = 5 << 30 | 7;

struct Uninstall;
impl Drop for Uninstall {
    fn drop(&mut self) {
        crate::file_ops::__file_ops_clear_for_tests();
        azos_sched::set_current_user_pt(0);
    }
}

/// Canary. Swap the bytes and the end in `node_op`'s reply: the first call's `a1` reads 0.
/// Canary. Count an entry that did not fit in `sys_readdirat`: the first call says 2.
#[test]
fn readdir_answers_whole_records() {
    use azos_abi::invoke::NODE_READDIR;
    let _g = serial();
    let _u = Uninstall;
    let tid = 0x7c40_0002;
    ipc_task_pool::shim_bind(tid, 62);
    azos_caps::cap_store::reset(tid);
    azos_caps::file_cap::reset_for_tests();
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    let page = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, page, PagePerms::USER_RW).expect("map");
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    crate::file_ops::set_file_ops(&LISTING);
    let d = azos_caps::file_cap::file_tree_grant_cap(tid, "/tmp", azos_abi::cap::DirRights::VIEW)
        .expect("tree grant")
        .raw()
        .user_word(tid);
    let host = page as *mut u8;
    unsafe {
        core::ptr::write_bytes(host, 0xEE, 4096);
        core::ptr::copy_nonoverlapping(b"d\0".as_ptr(), host, 2);
    }
    let (name, buf) = (SCRATCH as u64, (SCRATCH + 0x100) as u64);
    let call = |cookie: u64, len: usize| {
        let mut out = SyscallOut::new();
        let rc = sys_invoke(d, INVOKE_REGS | NODE_READDIR as u64, name, cookie, buf, len as u64, &mut out);
        (rc, [out.regs[0], out.regs[1]])
    };
    let filled = |n: usize| unsafe { core::slice::from_raw_parts(host.add(0x100), n).to_vec() };
    let (small, long) = (ENTRIES[0].record_len(), ENTRIES[1].record_len());
    assert_eq!((small, long), (32, DIR_BUF_MIN));

    assert_eq!(call(0, DIR_BUF_MIN), (1, [small as u64, 0]), "the long name waits for the call that starts at it");
    assert_eq!(DirItems::new(&filled(small)).collect::<Vec<_>>(), ENTRIES[..1]);
    assert_eq!(filled(small + 1)[small], 0xEE, "wrote past the records");
    assert_eq!(call(1, DIR_BUF_MIN), (1, [long as u64, 1]), "the longest name fits the smallest buffer");
    assert_eq!(DirItems::new(&filled(long)).collect::<Vec<_>>(), ENTRIES[1..]);
    assert_eq!(call(0, 0xF00), (2, [(small + long) as u64, 1]), "one call for a directory that fits");
    assert_eq!(DirItems::new(&filled(small + long)).collect::<Vec<_>>(), ENTRIES);
    assert_eq!(call(2, DIR_BUF_MIN), (0, [0, 1]), "past the last entry");
    assert_eq!(call(0, DIR_BUF_MIN - 1).0, Status::Invalid.to_syscall_ret());
}
