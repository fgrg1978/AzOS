// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The file syscalls against a `FileOps` that records what each handler passed down.

use super::harness::{serial, UserHandle};
use azos_arch_api::PagePerms;
use std::sync::Mutex;

/// Everything the handlers asked the filesystem to do, in order.
#[derive(Debug, PartialEq, Eq)]
enum Call {
    Open  { root: Vec<u8>, path: Vec<u8>, flags: azos_abi::fs::OpenFlags },
    Close { fd: i32 },
    Read  { fd: i32, len: usize },
    Write { fd: i32, bytes: Vec<u8> },
    Dup   { fd: i32 },
    Mkdir { path: Vec<u8> },
    Unlink{ path: Vec<u8> },
    Readdir { path: Vec<u8>, cookie: u64 },
    ReadWhole { path: Vec<u8>, cap: usize },
}

static LOG: Mutex<Vec<Call>> = Mutex::new(Vec::new());

struct Recorder;

impl crate::file_ops::FileOps for Recorder {
    fn open_at(&self, root: &[u8], path: &[u8], flags: azos_abi::fs::OpenFlags) -> i64 {
        LOG.lock().unwrap().push(Call::Open { root: root.to_vec(), path: path.to_vec(), flags });
        7 // a descriptor number nothing else would produce by accident
    }
    fn close(&self, fd: i32) -> i64 {
        LOG.lock().unwrap().push(Call::Close { fd });
        0
    }
    fn read(&self, fd: i32, _: azos_abi::fs::Place, dst: &mut [u8]) -> i64 {
        LOG.lock().unwrap().push(Call::Read { fd, len: dst.len() });
        // Fill with a pattern the caller can check byte-for-byte, so a handler
        // that returned the right COUNT while copying the wrong bytes fails.
        for (i, b) in dst.iter_mut().enumerate() { *b = (i as u8).wrapping_add(0xA0); }
        dst.len() as i64
    }
    fn write(&self, fd: i32, _: azos_abi::fs::Place, src: &[u8]) -> i64 {
        LOG.lock().unwrap().push(Call::Write { fd, bytes: src.to_vec() });
        src.len() as i64
    }
    fn dup(&self, fd: i32) -> i64 {
        LOG.lock().unwrap().push(Call::Dup { fd });
        11
    }
    fn mkdir(&self, _: &[u8], path: &[u8]) -> i64 {
        LOG.lock().unwrap().push(Call::Mkdir { path: path.to_vec() });
        0
    }
    fn unlink(&self, _: &[u8], path: &[u8]) -> i64 {
        LOG.lock().unwrap().push(Call::Unlink { path: path.to_vec() });
        0
    }
    // Lexical names: the root is nothing to this recorder.
    fn list(&self, _: &[u8], path: &[u8], cookie: u64, each: &mut dyn FnMut(&azos_abi::fs::DirItem<'_>) -> bool) -> Result<bool, i64> {
        LOG.lock().unwrap().push(Call::Readdir { path: path.to_vec(), cookie });
        each(&azos_abi::fs::DirItem { next: cookie + 1, size: 1234, kind: azos_abi::fs::NodeKind::Dir, name: b"HELLO" });
        Ok(true)
    }
    fn release_all(&self, _tid: u32) -> usize { 0 }
    fn read_whole(&self, path: &[u8], dst: &mut [u8]) -> usize {
        LOG.lock().unwrap().push(Call::ReadWhole { path: path.to_vec(), cap: dst.len() });
        0
    }
}

static RECORDER: Recorder = Recorder;

fn drain() -> Vec<Call> { std::mem::take(&mut *LOG.lock().unwrap()) }

/// A VA clear of what the other guard files use.
const SCRATCH: usize = 0x0060_0000;

fn fresh_user_pt() -> usize {
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    pt
}

/// Map one arena page at `va`; the "physical" address doubles as a host
/// pointer.
fn map_scratch(pt: usize, va: usize) -> *mut u8 {
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, va, phys, PagePerms::USER_RW).expect("map");
    phys as *mut u8
}

/// One test, holding `serial()` for its whole body, for two reasons. The
/// installed `FileOps` is a process-wide `static`, so the "nothing installed"
/// half can only ever be observed before the first install. And the handlers
/// branch on `current_user_pt()`, which is shared mutable state: the first
/// version of this test asserted nothing about it, passed alone, and failed
/// under the full suite because another test had left a user page table
/// installed. `serial()` resets it to kernel context on entry, and the
/// user-context half below sets it deliberately.
#[test]
fn the_file_syscalls_route_through_the_seam() {
    let _g = serial();

    // ── Nothing installed ──────────────────────────────────────────────────
    //
    // A kernel built without a filesystem must have file syscalls that are
    // genuinely absent, not ones that fall through to something: every one
    // answers `Unsupported`. This is a property of the linked binary rather
    // than of `tcb_check.sh`.
    // The names are beneath a directory handle on `/fat` (a tree with
    // `WRITE`, so it is also the write authority for the changing ops).
    ipc_task_pool::shim_bind(1, 58);
    azos_caps::cap_store::reset(1);
    azos_sched::set_current_task_tid(1);
    let dir = azos_caps::file_cap::file_tree_grant_cap(1, "/fat", azos_abi::cap::DirRights::WORK)
        .expect("tree grant")
        .raw()
        .user_word(1);
    let name = b"CONFIG.INI\0";
    let p = name.as_ptr() as u64;
    let mut buf = [0u8; 32];
    let enosys = azos_abi::error::Status::Unsupported.to_syscall_ret();

    assert_eq!(super::sys_read(3, buf.as_mut_ptr() as u64, 8), enosys, "read answered");
    assert_eq!(super::sys_write(3, buf.as_ptr() as u64, 8), enosys, "write answered");
    assert_eq!(super::sys_mkdirat(dir, p), enosys, "mkdirat answered");
    assert_eq!(super::sys_unlinkat(dir, p, 0), enosys, "unlinkat answered");
    assert!(drain().is_empty(), "something was called with nothing installed");

    // ── Installed ──────────────────────────────────────────────────────────
    crate::file_ops::set_file_ops(&RECORDER);

    // `open` is a ring-3 call through a `Cap<Dir>` (checked in the user
    // context section below); the kernel's own opens do not go through this
    // handler.

    // `read` in kernel context: the seam must be handed a slice of exactly
    // `count` bytes aimed at the caller's buffer. This is the call the move
    // was most able to break — it used to pass a raw pointer and a length,
    // and it now builds the slice at the call site.
    let mut dst = [0u8; 16];
    let n = super::sys_read(7, dst.as_mut_ptr() as u64, 16);
    assert_eq!(n, 16, "read returned {n}, want 16");
    assert_eq!(drain(), vec![Call::Read { fd: 7, len: 16 }]);
    for (i, b) in dst.iter().enumerate() {
        assert_eq!(*b, (i as u8).wrapping_add(0xA0),
            "byte {i} of the read landed wrong: the slice did not point at the caller's buffer");
    }

    // A short read must narrow the slice, not the return value alone: passing
    // the full buffer length would let the filesystem write past what the
    // caller asked for.
    let _ = super::sys_read(7, dst.as_mut_ptr() as u64, 4);
    assert_eq!(drain(), vec![Call::Read { fd: 7, len: 4 }]);

    // `write`: the exact bytes, not a prefix and not the whole buffer.
    let src = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x55];
    assert_eq!(super::sys_write(7, src.as_ptr() as u64, 5), 5);
    assert_eq!(drain(), vec![Call::Write { fd: 7, bytes: src.to_vec() }]);

    // Name-taking calls: the name joined beneath the directory, trimmed at
    // its NUL.
    assert_eq!(super::sys_mkdirat(dir, p), 0);
    assert_eq!(drain(), vec![Call::Mkdir { path: b"/fat/CONFIG.INI".to_vec() }]);

    assert_eq!(super::sys_unlinkat(dir, p, 0), 0);
    assert_eq!(drain(), vec![Call::Unlink { path: b"/fat/CONFIG.INI".to_vec() }]);

    // `readdir` answers whole records, and what they take.
    use azos_abi::fs::{DirItem, DirItems, NodeKind, DIR_BUF_MIN};
    let hello = DirItem { next: 4, size: 1234, kind: NodeKind::Dir, name: b"HELLO" };
    let one = Ok(super::DirRead { count: 1, used: hello.record_len(), end: true });
    let mut recs = [0xFFu8; DIR_BUF_MIN];

    // **The buffer gate**: any entry fits the smallest buffer, so a shorter one
    // is refused, and refused before the filesystem is CALLED.
    let _ = drain();
    for declared in [0u64, 1, 24, 63, DIR_BUF_MIN as u64 - 1] {
        assert_eq!(
            super::sys_readdirat(dir, p, 3, recs.as_mut_ptr() as u64, declared),
            Err(azos_abi::error::Status::Invalid.to_syscall_ret()),
            "a buffer declared {declared} must be refused",
        );
        assert!(drain().is_empty(), "declared {declared}: the refusal still reached the filesystem");
    }
    assert_eq!(super::sys_readdirat(dir, p, 3, recs.as_mut_ptr() as u64, DIR_BUF_MIN as u64), one);
    assert_eq!(drain(), vec![Call::Readdir { path: b"/fat/CONFIG.INI".to_vec(), cookie: 3 }]);
    assert_eq!(DirItems::new(&recs[..hello.record_len()]).collect::<Vec<_>>(), [hello]);
    assert!(recs[hello.record_len()..].iter().all(|&b| b == 0xFF), "wrote past the records");

    // ── User context: the path must be trimmed at its NUL ──────────────────
    //
    // Everything above ran with `user_pt == 0`, where the path comes through
    // `cstr_to_bytes` and is trimmed by construction. The ring-3 branch is the
    // one that copies a fixed 256-byte buffer out of user space and has to
    // trim it itself, and it is the branch a real program takes. Getting it
    // wrong opens a different file — which is exactly what `sys_readdir` used
    // to do before this seam normalised it.
    let pt = fresh_user_pt();
    let up = map_scratch(pt, SCRATCH);
    unsafe {
        core::ptr::write_bytes(up, 0, 4096);
        core::ptr::copy_nonoverlapping(b"CONFIG.INI\0".as_ptr(), up, 11);
    }
    let _ = drain();

    // `open`: the name must arrive joined to the root of the directory
    // capability, trimmed at its NUL, and the flags must arrive unchanged. A
    // handler that passed a whole buffer, or kept the NUL, would open a
    // different file.
    unsafe { core::ptr::copy_nonoverlapping(b"CONFIG.INI\0".as_ptr(), up.add(64), 11); }
    use azos_abi::fs::OpenFlags as F;
    let rewrite = F::WRITE | F::CREATE | F::TRUNCATE;
    let h = super::sys_file_openat_typed(dir, SCRATCH as u64 + 64, rewrite.bits());
    assert!(h >= 0, "open through the directory failed: {h}");
    assert_eq!(
        drain(),
        vec![Call::Open { root: b"/fat".to_vec(), path: b"/fat/CONFIG.INI".to_vec(), flags: rewrite }],
        "the ring-3 open path did not trim its buffer at the NUL"
    );

    assert_eq!(super::sys_mkdirat(dir, SCRATCH as u64), 0);
    assert_eq!(drain(), vec![Call::Mkdir { path: b"/fat/CONFIG.INI".to_vec() }]);

    // Point the name buffer at mapped user memory: this branch writes it
    // with `copy_to_user`, not a raw store.
    let out = map_scratch(pt, SCRATCH + 0x1000);
    assert_eq!(
        super::sys_readdirat(dir, SCRATCH as u64, 3, (SCRATCH + 0x1000) as u64, DIR_BUF_MIN as u64),
        one,
    );
    assert_eq!(
        drain(),
        vec![Call::Readdir { path: b"/fat/CONFIG.INI".to_vec(), cookie: 3 }],
        "the ring-3 readdir path did not trim its buffer at the NUL"
    );
    unsafe {
        assert_eq!(core::slice::from_raw_parts(out.add(azos_abi::fs::DIR_REC_HDR), 5), b"HELLO");
    }
}
