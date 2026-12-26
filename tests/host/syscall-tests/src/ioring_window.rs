// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The ring window is memory ring 3 maps read-write: the consumers of a file entry get a kernel copy of it, never the window.

fn window_seen() -> Vec<(usize, usize)> {
    WINDOW_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn inside_ring(ring: *mut IoRing, (at, len): (usize, usize)) -> bool {
    let (lo, hi) = (ring as usize, ring as usize + core::mem::size_of::<IoRing>());
    at < hi && at + len > lo
}

/// A file write and a file read, from and into an unaligned window.
///
/// **Canaries.** Hand `write` a slice over the window again (`from_raw_parts(buf, len)`): the
/// address is inside the ring page. The same for `read`.
#[test]
fn file_io_uses_kernel_copy() {
    use azos_caps::cap::targets::File;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rw = grant::<File>(s.tid, CapPerms::RW, 3);
    let data = unsafe { &mut (*ring).data_buf };
    for (i, b) in data.iter_mut().enumerate() {
        *b = i as u8;
    }

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 5, 24)) };
    assert_eq!(done(c), (24, CQE_F_QUEUED));
    let wrote = FILE_WRITES.lock().unwrap().clone();
    assert_eq!(wrote, vec![(5..29u8).collect::<Vec<_>>()], "the filesystem saw other bytes than the window held");
    let seen = window_seen();
    assert_eq!(seen.len(), 1);
    assert!(!inside_ring(ring, seen[0]), "write was handed a slice over the ring window");

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_READ, rw, 3, 16)) };
    assert_eq!(done(c), (16, 0));
    let seen = window_seen();
    assert_eq!(seen.len(), 2);
    assert!(!inside_ring(ring, seen[1]), "read was handed a slice over the ring window");
    let data = unsafe { &(*ring).data_buf };
    assert!(data[3..19].iter().all(|&b| b == b'R'), "the read did not land in the window");
    assert_eq!((data[2], data[19]), (2, 19), "the read spilled past its window");
}

/// A registered buffer of three pages: a write of 10000 bytes reaches the file in order and whole,
/// a read of 10000 fills them, whatever the size one call moves.
///
/// **Canaries.** Stop after the first chunk: the write is 4096 bytes and the read fills 4096.
/// Forget the running offset when copying a later chunk: the second chunk repeats the first.
#[test]
fn big_fixed_buffer_moves_whole() {
    host_needs!(azos_limits::IORING_REGBUFS, "CONFIG_IORING_REGBUFS=y");
    use azos_caps::cap::targets::File;
    const LEN: usize = 10_000;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rw = grant::<File>(s.tid, CapPerms::RW, 3);
    let shm = crate::ipc_handlers::sys_shm_create_typed(3, 1, 0);
    assert!(shm > 0, "shm create returned {shm}");
    let map = crate::ipc_handlers::sys_shm_map_typed(shm as u64, 0);
    assert!(map > 0, "map returned {map}");
    let map = map as usize;
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm as u64, 0, 3 * 4096, 0)) };
    assert_eq!(done(c), (0, 0));
    let base = azos_mm::vmm::translate_user(pt, map, true).expect("the owner's mapping") as *mut u8;
    let pattern: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
    unsafe { core::ptr::copy_nonoverlapping(pattern.as_ptr(), base, LEN) };

    let fixed_write = SqEntry { flags: SQE_F_FIXED, reg: 0, ..sqe(OP_FILE_WRITE, rw, 0, LEN as u32) };
    let (_, c) = unsafe { submit(cap, ring, fixed_write) };
    assert_eq!(done(c), (LEN as i32, CQE_F_QUEUED), "the write was cut");
    let wrote: Vec<u8> = FILE_WRITES.lock().unwrap().iter().flatten().copied().collect();
    assert_eq!(wrote, pattern, "the chunks were out of order or repeated");

    unsafe { core::ptr::write_bytes(base, 0, LEN) };
    let fixed_read = SqEntry { flags: SQE_F_FIXED, reg: 0, ..sqe(OP_FILE_READ, rw, 0, LEN as u32) };
    let (_, c) = unsafe { submit(cap, ring, fixed_read) };
    assert_eq!(done(c), (LEN as i32, 0), "the read was cut");
    assert!(unsafe { core::slice::from_raw_parts(base, LEN) }.iter().all(|&b| b == b'R'), "a chunk of the read missed the buffer");
    assert_eq!(unsafe { *base.add(LEN) }, 0, "the read ran past its length");
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    azos_ipc::memobj::memobj_release_all(s.tid);
}

const GUARD: u8 = 0xA5;

/// Every offset and length copies exactly its bytes, both ways: the head bytes up to the first
/// aligned word, the words and the tail bytes all land, and nothing outside the window is read or
/// written (guard bytes on both sides).
///
/// **Canaries.** Drop the tail loop: the lengths that are not a multiple of the word come up short.
/// Start the word loop before the alignment loop ends: an unaligned window overwrites its guard.
#[test]
fn window_copies_are_exact() {
    use azos_ipc::io_ring::SharedWindow;
    for off in 0..16usize {
        for len in 0..40usize {
            let mut shared = [GUARD; 80];
            for (i, b) in shared[8 + off..8 + off + len].iter_mut().enumerate() {
                *b = i as u8;
            }
            let mut out = vec![0u8; len];
            let win = unsafe { SharedWindow::new(shared.as_mut_ptr().add(8 + off), len) };
            assert_eq!(win.copy_out(&mut out), len);
            assert_eq!(out, (0..len as u8).collect::<Vec<_>>(), "read, off {off} len {len}");

            let mut back = [GUARD; 80];
            let src: Vec<u8> = (0..len as u8).map(|i| i.wrapping_add(1)).collect();
            let win = unsafe { SharedWindow::new(back.as_mut_ptr().add(8 + off), len) };
            assert_eq!(win.copy_in(&src), len);
            assert_eq!(&back[8 + off..8 + off + len], &src[..], "write, off {off} len {len}");
            assert!(back[..8 + off].iter().all(|&b| b == GUARD), "a write before the window, off {off} len {len}");
            assert!(back[8 + off + len..].iter().all(|&b| b == GUARD), "a write past the window, off {off} len {len}");
        }
    }
}

/// The kernel has no slice over ring memory in the code that serves a ring entry.
///
/// **Canary.** Put `core::slice::from_raw_parts` back into `ioring_ops.rs`, or `&mut (*ring).data_buf` into `pass.rs`.
#[test]
fn no_slice_over_ring_memory() {
    let ops = include_str!("../../../../crates/core/syscall/src/ioring_ops.rs");
    let block = include_str!("../../../../crates/core/devhost/src/block_host.rs");
    let ring = [
        include_str!("../../../../crates/core/ipc/src/io_ring.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/admit.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/cap.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/claim.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/dispatch.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/ops.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/parked.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/pass.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/regbuf.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/sqpoll.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/state.rs"),
        include_str!("../../../../crates/core/ipc/src/io_ring/worker.rs"),
    ];
    for (i, m) in ring.iter().chain([&ops, &block]).enumerate() {
        assert!(!m.contains("(*ring).sq_head.load"), "source {i} reads the SQ head ring 3 can write");
        assert!(!m.contains("from_raw_parts") && !m.contains("copy_nonoverlapping"), "source {i} reaches window bytes around SharedWindow");
        assert!(!m.contains(".data_buf"), "source {i} names the data buffer: only window.rs does");
    }
}
