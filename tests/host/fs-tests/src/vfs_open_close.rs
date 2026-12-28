// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{crash_log, fat32, image::*, serial, vfs};
use vfs::FileSystem as _;
use fs_test_drivers::{disk_write_fail_after, disk_write_fail_clear};

/// Where the FAT32 volume is mounted, matching `kernel/src/boot/seams.rs`.
const MOUNT: &[u8] = b"/fat";

/// `vfs::init()` and the mount happen ONCE per test binary.
///
/// Both are one-shot by construction: `init()` `.expect()`s on adding
/// the RAM file systems and would panic the second time, and `vfs_mount`
/// appends to the table of `MAX_MOUNTS`. The inode pool is a static, like
/// everything else in this suite, so `serial()` still orders the tests.
pub(super) fn vfs_once() {
    super::vfs_root_once();
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        vfs::vfs_mount(MOUNT, vfs::FS_TYPE_FAT32)
            .expect("the mount table has room for one volume");
    });
}

/// A blank, writable volume with the root cluster terminated.
///
/// Without `set_fat(.., 2, EOC)` the root's own FAT entry reads as free
/// and `fat32_alloc_cluster` hands cluster 2 back out, aliasing a file's
/// data onto the root directory — the fixture bug `write_path` documents.
pub(super) fn fresh_volume() {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    vfs_once();
}

/// What the FILE holds, read through the backend rather than back through
/// the VFS.
///
/// Deliberately an independent oracle: reading through a second
/// `vfs_open` would exercise the same proxy machinery under test, so a
/// bug that lost the file's bytes could hide behind a proxy that still
/// had them. This asks the directory entry for the size and walks the
/// cluster chain.
pub(super) fn on_disk(name: &[u8]) -> Vec<u8> {
    use vfs::FileSystem;
    let key = fat32::FAT32_FS.key_for(name).expect("a legal 8.3 name");
    let st  = fat32::FAT32_FS.stat(&key).ok().expect("the file exists on the volume");
    let mut buf = vec![0u8; (st.size as usize) + 1024];
    let n = fat32::FAT32_FS.read_all(&key, &st, &mut buf).unwrap();
    buf.truncate(n.min(st.size as usize));
    buf
}

/// Open, write one record, close. The flags are the panic handler's.
fn append_record(t: &mut vfs::ScratchFds, path: &[u8], rec: &[u8]) -> i32 {
    let fd = vfs::vfs_open(t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_APPEND);
    assert!(fd >= 0, "the append open must succeed");
    assert_eq!(
        vfs::vfs_write(t, fd, rec.as_ptr(), rec.len()),
        rec.len() as i32,
        "the whole record must be written",
    );
    vfs::vfs_close(t, fd)
}

/// **The bug that matters: a second `O_CREAT|O_APPEND` open must not
/// erase the first panic.**
///
/// `kernel/src/panic.rs` opens `/fat/CRASH.LOG` with exactly these flags
/// on every panic. The file it appends to is the one a field failure is
/// reconstructed from, and the record that explains a cascade is the
/// FIRST one, not the last.
#[test]
fn an_append_open_of_an_existing_file_keeps_what_is_already_there() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    assert_eq!(append_record(&mut t, b"/fat/CRASH.LOG", b"PANIC A\n"), 0);
    assert_eq!(on_disk(b"crash.log"), b"PANIC A\n", "the first record lands");

    assert_eq!(append_record(&mut t, b"/fat/CRASH.LOG", b"PANIC B\n"), 0);
    assert_eq!(
        on_disk(b"crash.log"), b"PANIC A\nPANIC B\n",
        "the second open must APPEND; if it truncates, the panic log only \
         ever holds the most recent panic",
    );
}

/// The same property stated as a length, so a readback that happened to
/// return the right bytes for the wrong reason (a short read, a stale
/// cached sector) still fails.
#[test]
fn the_directory_entry_grows_by_the_appended_length() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();
    use vfs::FileSystem;

    append_record(&mut t, b"/fat/GROW.LOG", b"0123456789");
    let key = fat32::FAT32_FS.key_for(b"grow.log").unwrap();
    assert_eq!(fat32::FAT32_FS.stat(&key).ok().unwrap().size, 10);

    append_record(&mut t, b"/fat/GROW.LOG", b"abcde");
    assert_eq!(
        fat32::FAT32_FS.stat(&key).ok().unwrap().size, 15,
        "the size on disk must be first + second, not just the second",
    );
}

/// `O_CREAT|O_APPEND` on a file that does not exist still CREATES it.
/// The fix must not turn the append open into an open-only.
#[test]
fn an_append_open_still_creates_a_file_that_is_not_there() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    assert_eq!(append_record(&mut t, b"/fat/NEW.LOG", b"first ever\n"), 0);
    assert_eq!(on_disk(b"new.log"), b"first ever\n");
}

/// **A truncating open must keep truncating.**
///
/// `O_WRONLY|O_CREAT|O_TRUNC` is what every other caller in the tree uses
/// (the shell's redirect, `cp`, OTA's image writer). If the
/// append fix leaked into this path, a rewritten file would keep the tail
/// of the longer file it replaced.
#[test]
fn a_truncating_open_still_truncates() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    append_record(&mut t, b"/fat/CFG.INI", b"a-long-previous-content\n");
    assert_eq!(on_disk(b"cfg.ini").len(), 24);

    let fd = vfs::vfs_open(
        &mut t, b"/fat/CFG.INI",
        vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC,
    );
    assert!(fd >= 0);
    assert_eq!(vfs::vfs_write(&mut t, fd, b"short\n".as_ptr(), 6), 6);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);

    assert_eq!(
        on_disk(b"cfg.ini"), b"short\n",
        "O_TRUNC must replace the file, not append to it",
    );
}

/// Bare `O_CREAT` — no `O_APPEND`, no `O_TRUNC` — on a backend path also
/// truncates today, because the create branch is all there is. Nothing in
/// the tree opens a file this way, so the two readings of "a truncating
/// open" are indistinguishable in production; this pins the behaviour
/// that was there before the fix so a later change has to be deliberate.
#[test]
fn a_bare_create_open_writes_in_place() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    append_record(&mut t, b"/fat/BARE.TXT", b"original\n");

    let fd = vfs::vfs_open(&mut t, b"/fat/BARE.TXT", vfs::O_WRONLY | vfs::O_CREAT);
    assert!(fd >= 0);
    assert_eq!(vfs::vfs_write(&mut t, fd, b"new\n".as_ptr(), 4), 4);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);

    // FAT32 writes in place (POSIX): a bare O_CREAT keeps the
    // file and the write overwrites its first four bytes.
    assert_eq!(on_disk(b"bare.txt"), b"new\ninal\n");
}

/// **Round 48: descriptors made by `dup` share one open file
/// description**, so one offset, as in Linux: a write through either one
/// lands after the other's. The file reads `ab`, not `b`.
///
/// **Canary.** `--features fd-private-offset-canary` (a private copy of
/// the offset per descriptor, the old `dup`): the file reads `b`.
#[test]
fn dup_shares_the_offset() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/fat/DUP.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    assert!(fd >= 0);
    let d = vfs::fd_dup(&mut t, fd);
    let d2 = vfs::fd_dup(&mut t, fd);
    assert!(d >= 0 && d2 >= 0 && d != fd && d2 != fd && d != d2);
    assert_eq!(vfs::vfs_write(&mut t, fd, b"a".as_ptr(), 1), 1);
    assert_eq!(vfs::vfs_write(&mut t, d, b"b".as_ptr(), 1), 1);
    assert_eq!(vfs::vfs_write(&mut t, d2, b"c".as_ptr(), 1), 1);
    assert_eq!(t.off(fd), 3, "one offset for the three descriptors");
    // A seek through one is seen by the others.
    assert_eq!(vfs::vfs_lseek(&mut t, d, 1, vfs::SEEK_SET), 1);
    assert_eq!(t.off(d2), 1);
    assert_eq!(vfs::vfs_lseek(&mut t, d2, 0, vfs::SEEK_END), 3);
    for x in [fd, d, d2] {
        assert_eq!(vfs::vfs_close(&mut t, x), 0);
    }
    assert_eq!(on_disk(b"dup.txt"), b"abc");
}

/// The descriptor operations the kernel's
/// shared table runs without its lock. An open in a private table moves
/// into the shared one (`fd_adopt`); a lent copy writes and its offset is
/// published (`fd_lend`/`fd_settle`), but not into a slot closed in
/// between; a close that leaves another descriptor on the inode does not
/// flush, and the last one hands back the flush (`fd_detach`), which
/// writes the bytes.
#[test]
fn descriptor_io_without_the_table_lock() {
    let _g = serial();
    fresh_volume();
    let mut private = vfs::ScratchFds::new();
    let sfd = vfs::vfs_open(&mut private, b"/fat/LEND.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    assert!(sfd >= 0);
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::fd_adopt(&mut t, &mut private, sfd);
    assert_eq!(fd, 0, "adopted into the first free slot");
    assert!(!private.fds[sfd as usize].in_use, "moved, not copied");
    assert_eq!(private.desc_refs(sfd), 0);

    let (mut lone, desc) = vfs::fd_lend(&t, fd).expect("an open descriptor lends");
    assert_eq!(vfs::vfs_write(&mut lone, 0, b"hello".as_ptr(), 5), 5);
    assert_eq!(t.off(fd), 0, "nothing published before the settle");
    vfs::fd_settle(&mut t, fd, desc, &lone);
    vfs::fd_free(&mut lone, 0);
    assert_eq!(t.off(fd), 5);

    // A settle into a descriptor closed in between publishes nothing.
    let d = vfs::fd_dup(&mut t, fd);
    assert!(d >= 0);
    let (mut lone, desc) = vfs::fd_lend(&t, d).unwrap();
    assert_eq!(vfs::vfs_write(&mut lone, 0, b"!".as_ptr(), 1), 1);
    assert!(vfs::fd_detach(&mut t, d).is_none(), "fd still names the inode: no flush");
    vfs::fd_settle(&mut t, d, desc, &lone);
    vfs::fd_free(&mut lone, 0);
    assert_eq!(t.off(fd), 5, "the closed slot's offset went nowhere");
    {
        // FAT32 writes in place, so both writes are in the file
        // already, whichever descriptor closes last.
        use vfs::FileSystem;
        let key = fat32::FAT32_FS.key_for(b"lend.txt").unwrap();
        assert_eq!(fat32::FAT32_FS.stat(&key).ok().map(|st| st.size), Some(6));
    }

    let mut last = vfs::fd_detach(&mut t, fd).expect("the last descriptor hands back the flush");
    assert!(!t.fds[fd as usize].in_use);
    assert_eq!(vfs::vfs_close(&mut last, 0), 0);
    assert_eq!(on_disk(b"lend.txt"), b"hello!");
}

/// Two threads sharing ONE open file description (a dup)
/// read a device-backed streaming file with the table's lock released
/// (`fd_stream_transfer`); the description's position lock (Linux
/// `f_pos_lock`) makes every record come out exactly once — no offset
/// read twice, none skipped.
///
/// **Canary.** `--features fd-pos-lock-canary` (no position lock): both
/// threads lend the same offset and a record repeats.
#[test]
fn shared_description_never_repeats_an_offset() {
    let _g = serial();
    fresh_volume();
    const RECS: u16 = 2048;
    let data: Vec<u8> = (0..RECS).flat_map(|i| i.to_le_bytes()).collect();
    {
        let mut w = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut w, b"/fat/POS.BIN", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut w, fd, data.as_ptr(), data.len()), data.len() as i32);
        assert_eq!(vfs::vfs_close(&mut w, fd), 0);
    }
    let table = std::sync::Mutex::new(vfs::ScratchFds::new());
    let fd = vfs::vfs_open(&mut table.lock().unwrap(), b"/fat/POS.BIN", vfs::O_RDONLY);
    assert!(fd >= 0);
    assert!(vfs::fd_streams(&table.lock().unwrap(), fd), "a read-only FAT32 open streams");
    let d = vfs::fd_dup(&mut table.lock().unwrap(), fd);
    assert!(d >= 0);
    let with = |f: &mut dyn FnMut(&mut vfs::ScratchFds)| f(&mut table.lock().unwrap());
    let wref = &with;
    let mut all: Vec<u16> = std::thread::scope(|s| {
        let hs: Vec<_> = [fd, d].into_iter().map(|x| s.spawn(move || {
            let mut got = Vec::new();
            loop {
                let mut b = [0u8; 2];
                let n = vfs::fd_stream_transfer(wref, || (), x, false, b.as_mut_ptr(), 2);
                if n <= 0 { break; }
                assert_eq!(n, 2);
                got.push(u16::from_le_bytes(b));
            }
            got
        })).collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let n = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), n, "a record was read twice: two transfers at one offset");
    assert_eq!(all, (0..RECS).collect::<Vec<_>>(), "every record exactly once");
    let mut t = table.lock().unwrap();
    assert_eq!(vfs::vfs_close(&mut t, d), 0);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

/// The description is counted: each descriptor holds one reference,
/// a close drops one, the description outlives every close but the last,
/// and the last one frees it for reuse (a new open starts at offset 0).
/// Opening, duplicating and closing in a loop leaks no description.
#[test]
fn an_open_file_description_is_reference_counted() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/fat/REF.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    assert_eq!(t.desc_refs(fd), 1);
    let d = vfs::fd_dup(&mut t, fd);
    assert_eq!((t.desc_refs(fd), t.desc_refs(d)), (2, 2));
    assert_eq!(vfs::vfs_write(&mut t, fd, b"xy".as_ptr(), 2), 2);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    assert_eq!(t.desc_refs(fd), 0, "the closed descriptor names nothing");
    assert_eq!(t.desc_refs(d), 1, "the other keeps the description");
    assert_eq!(t.off(d), 2, "and its offset");
    assert_eq!(vfs::vfs_write(&mut t, d, b"z".as_ptr(), 1), 1);
    assert_eq!(vfs::vfs_close(&mut t, d), 0);
    assert!(t.descs.iter().all(|x| x.refs == 0), "the last close frees it");
    assert_eq!(on_disk(b"ref.txt"), b"xyz");
    for _ in 0..64 {
        let a = vfs::vfs_open(&mut t, b"/fat/REF.TXT", vfs::O_RDONLY);
        let b = vfs::fd_dup(&mut t, a);
        assert!(a >= 0 && b >= 0, "a description leaked");
        assert_eq!(t.off(a), 0, "a reused description starts at offset 0");
        assert_eq!(vfs::vfs_close(&mut t, b), 0);
        assert_eq!(vfs::vfs_close(&mut t, a), 0);
    }
    assert!(t.descs.iter().all(|x| x.refs == 0));
}

/// **A flush that fails must be visible to the caller.**
///
/// `vfs_close` is where a backend-backed inode is written out, and it
/// dropped `write_all`'s `Result` with `let _ =`. A filesystem write that
/// never reached the device was indistinguishable from one that did:
/// `close()` returned 0 either way, so a ring-3 program that wrote a file
/// and closed it cleanly had no way to learn its data was gone.
///
/// `disk_write_fail_after(0)` fails the write at the device, which is the
/// same shape as a dead SD card.
#[test]
fn a_write_whose_device_write_fails_reports_it() {
    let _g = serial();
    let _wt = crate::write_through();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    let fd = vfs::vfs_open(
        &mut t, b"/fat/LOST.BIN",
        vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC,
    );
    assert!(fd >= 0);
    // In place, write-through — the write itself meets the
    // device, so ITS answer reports the failure (a close is no longer a
    // flush; under write-back fsync reports it, `writeback` tests).
    disk_write_fail_after(0);
    let w = vfs::vfs_write(&mut t, fd, b"payload".as_ptr(), 7);
    disk_write_fail_clear();
    let _ = vfs::vfs_close(&mut t, fd);

    assert_eq!(w, -1, "a write that could not reach the device must not report success");
}

/// A failed flush still releases the descriptor. Reporting the error by
/// leaking a slot out of a table of `SCRATCH_FDS` would trade data loss
/// for a denial of service.
#[test]
fn a_failed_flush_still_frees_the_descriptor() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    let fd = vfs::vfs_open(
        &mut t, b"/fat/LOST2.BIN",
        vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC,
    );
    assert!(fd >= 0);
    assert_eq!(vfs::vfs_write(&mut t, fd, b"payload".as_ptr(), 7), 7);

    disk_write_fail_after(0);
    let _ = vfs::vfs_close(&mut t, fd);
    disk_write_fail_clear();

    assert!(vfs::fd_get(&t, fd).is_none(), "the slot must be free again");
    let again = vfs::vfs_open(&mut t, b"/fat/OK.BIN", vfs::O_WRONLY | vfs::O_CREAT);
    assert!(again >= 0, "a later open must still find a descriptor");
    assert_eq!(vfs::vfs_close(&mut t, again), 0);
}

/// **An append open that CANNOT load the existing file must refuse, not replace it.**
///
/// `try_backend_open` answers `NO_IDX` when the file is absent, bigger than
/// `MAX_FAT32_PROXY_BYTES`, or too big for the heap; only the first may fall through to the
/// create path. The first cut fell through on all three, so a crash log grown past the 8 MiB
/// proxy cap was replaced by an empty proxy and written back over.
///
/// A directory entry claiming `MAX_FAT32_PROXY_BYTES + 1` reproduces it without an 8 MiB
/// fixture: the cap is checked against that size before any allocation.
#[test]
fn an_append_open_of_a_large_file_opens_it_in_place_untouched() {
    let _g = serial();
    use vfs::FileSystem;

    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
    set_fat(&mut img, &g, 3, 0x0FFF_FFFF);
    let huge = vfs::MAX_FAT32_PROXY_BYTES as u32 + 1;
    super::vfs_backend::put_dirent(&mut img, &g, 0, b"CRASH   LOG", 3, huge);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    vfs_once();

    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(
        &mut t, b"/fat/CRASH.LOG",
        vfs::O_WRONLY | vfs::O_CREAT | vfs::O_APPEND,
    );
    // No proxy load any more — the file opens in place,
    // whatever its size, and the open itself leaves it untouched.
    assert!(fd >= 0, "an append open of an existing file opens it in place");
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);

    let key = fat32::FAT32_FS.key_for(b"crash.log").unwrap();
    assert_eq!(
        fat32::FAT32_FS.stat(&key).ok().unwrap().size, huge as u64,
        "the directory entry must be untouched by the refused open",
    );
}

/// A close with nothing to flush is still success.
#[test]
fn a_close_with_a_clean_inode_returns_zero() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    append_record(&mut t, b"/fat/READ.ME", b"contents\n");
    let fd = vfs::vfs_open(&mut t, b"/fat/READ.ME", vfs::O_RDONLY);
    assert!(fd >= 0);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

// ── `/fat/CRASH.LOG` rotation (`crates/fs/src/crash_log.rs`) ───────────
//
// The DECISION (`plan_rotation`) is pure and covered first. The MECHANISM
// (`record_entry_with_cap`) runs against the real `vfs`/`fat32`, reusing
// `fresh_volume`/`on_disk`/`serial` above and reading back through the FAT32 backend rather
// than another `vfs_open`, so a bug that lost bytes cannot hide behind the proxy under test.
//
// `record_entry_with_cap` takes the cap as an argument so tests can use a few hundred bytes
// instead of `CRASH_LOG_CAP` (64 KiB); `kernel/src/panic.rs` calls the fixed-cap
// `record_entry`.

/// Pure decision, no fixture: comfortably under the cap.
#[test]
fn plan_below_cap_appends() {
    assert_eq!(crash_log::plan_rotation(50, 10, 100), crash_log::RotationPlan::Append);
}

/// Pure decision, companion to the boundary test below: landing EXACTLY
/// on the cap still fits. Without this, a `>=` vs `>` slip in
/// `plan_rotation` would rotate one entry too early and nothing here
/// would catch it.
#[test]
fn plan_entry_fits_exactly_at_cap_appends() {
    assert_eq!(crash_log::plan_rotation(90, 10, 100), crash_log::RotationPlan::Append);
}

/// Pure decision: the log has ALREADY reached the cap, so even a
/// minimal entry cannot fit — the boundary between "still room" and "no
/// room" tested at the point itself, not comfortably past it.
#[test]
fn plan_already_at_cap_boundary_rotates() {
    assert_eq!(crash_log::plan_rotation(100, 1, 100), crash_log::RotationPlan::Rotate);
}

/// Pure decision: there IS room left, just not enough for this entry —
/// distinct from the boundary case above (`current < cap`, not `==`).
#[test]
fn plan_entry_longer_than_remaining_space_rotates() {
    assert_eq!(crash_log::plan_rotation(95, 10, 100), crash_log::RotationPlan::Rotate);
}

/// Below the cap, `record_entry_with_cap` must not rotate at all: no
/// `/fat/CRASH.OLD` appears, and `/fat/CRASH.LOG` holds both entries in
/// order. The regression guard for everything below it — if this ever
/// rotates on every call, so would the panic handler on every panic.
#[test]
fn record_below_cap_appends_without_rotating() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    let a = crash_log::record_entry_with_cap(&mut t, b"PANIC A\n", 100);
    assert_eq!(a, crash_log::RecordOutcome {
        write: crash_log::WriteResult::Written, rotated: false, old_copy_ok: true,
    });
    let b = crash_log::record_entry_with_cap(&mut t, b"PANIC B\n", 100);
    assert_eq!(b, crash_log::RecordOutcome {
        write: crash_log::WriteResult::Written, rotated: false, old_copy_ok: true,
    });

    assert_eq!(on_disk(b"crash.log"), b"PANIC A\nPANIC B\n");
    assert!(
        fat32::FAT32_FS.key_for(b"crash.old").and_then(|k| fat32::FAT32_FS.stat(&k).ok()).is_none(),
        "no rotation happened, so /fat/CRASH.OLD must not exist",
    );
}

/// Past the cap, `record_entry_with_cap` rotates for real: the OLD
/// content lands whole in `/fat/CRASH.OLD`, and `/fat/CRASH.LOG` ends up
/// holding ONLY the new entry (not old+new — a rotation that forgot to
/// truncate would still "work" by this test's earlier assertions alone).
#[test]
fn record_past_cap_rotates_old_content_into_crash_old() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    // Pre-seed CRASH.LOG directly through the backend — an independent
    // setup path from `record_entry_with_cap` under test, so a bug in
    // ONE cannot make the other look correct by symmetry.
    let old_content = b"OLD ENTRY ONE\nOLD ENTRY TWO\n";
    assert_eq!(
        fat32::FAT32_FS.write_all(
            &fat32::FAT32_FS.key_for(b"crash.log").unwrap(), old_content,
        ),
        Ok(()),
    );

    let new_entry = b"NEW PANIC AFTER ROTATION\n";
    // cap = old_content.len() + 1: the smallest cap that FORCES rotation
    // for any non-empty new entry, without hand-computing an unrelated
    // number.
    let cap = old_content.len() + 1;
    let outcome = crash_log::record_entry_with_cap(&mut t, new_entry, cap);

    assert_eq!(outcome, crash_log::RecordOutcome {
        write: crash_log::WriteResult::Written, rotated: true, old_copy_ok: true,
    });
    assert_eq!(
        on_disk(b"crash.log"), new_entry,
        "CRASH.LOG must hold ONLY the new entry after rotation, not old+new",
    );
    assert_eq!(
        on_disk(b"crash.old"), old_content,
        "CRASH.OLD must hold exactly what CRASH.LOG held before rotation",
    );
    assert!(
        fat32::FAT32_FS.key_for(b"azrepl.tmp").and_then(|k| fat32::FAT32_FS.stat(&k).ok()).is_none(),
        "the rotated log goes through the atomic replace, which leaves no temp file",
    );
}

/// **The ordering property the whole policy exists for.** The root directory is filled AND the
/// volume left with a single free cluster, so creating `/fat/CRASH.OLD` (a NEW name) cannot
/// succeed: its dirent needs a directory extension the volume has no cluster for.
/// `/fat/CRASH.LOG`, an EXISTING entry rewritten in place, needs no free directory slot. A real
/// failure mode (a full volume), not a write-failure injection that would also fail the write
/// this test needs to succeed.
///
/// A full root ALONE is not a failure: the whole-file write extends the root's chain like
/// `dir_insert`. The one free cluster is also what the copy's failed create must hand back: the
/// new entry's own write takes it.
#[test]
fn record_rotation_copy_failure_still_writes_the_new_entry() {
    let _g = serial();
    fresh_volume();
    let mut t = vfs::ScratchFds::new();

    let old_content = b"OLD CONTENT THAT MUST NOT BLOCK THE NEW ENTRY\n";
    assert_eq!(
        fat32::FAT32_FS.write_all(
            &fat32::FAT32_FS.key_for(b"crash.log").unwrap(), old_content,
        ),
        Ok(()),
    );

    // Fill the rest of the (16-entry, 1-cluster) root directory so no
    // slot remains for a brand new name like CRASH.OLD. CRASH.LOG
    // already used one of the 16 above.
    for i in 0..15u8 {
        let name83 = junk_name83(i);
        assert_eq!(
            crate::root_io::write_file(&name83, b""), Ok(()),
            "fixture setup: junk file {} must be creatable", i,
        );
    }
    assert!(
        fat32::FAT32_FS.key_for(b"crash.old").and_then(|k| fat32::FAT32_FS.stat(&k).ok()).is_none(),
        "fixture check: CRASH.OLD must not exist before the call under test",
    );
    // One free cluster left: enough for either file's data, not for the
    // copy's data AND a root extension.
    let mut taken = Vec::new();
    while let Ok(c) = fat32::fat32_alloc_cluster() { taken.push(c); }
    fat32::fat32_free_chain(taken.pop().expect("fixture: the volume had free clusters")).expect("fixture: the free lands");

    let new_entry = b"THE PANIC THAT JUST HAPPENED\n";
    let cap = old_content.len() + 1;
    let outcome = crash_log::record_entry_with_cap(&mut t, new_entry, cap);

    assert_eq!(
        outcome.write, crash_log::WriteResult::Written,
        "the new entry must be written even though the CRASH.OLD copy failed",
    );
    assert!(outcome.rotated, "a cap this small must still choose to rotate");
    assert!(
        !outcome.old_copy_ok,
        "the volume has no room for CRASH.OLD's entry, so the copy must \
         be reported as failed, not silently skipped",
    );
    assert_eq!(
        on_disk(b"crash.log"), new_entry,
        "losing CRASH.OLD must not cost the entry that explains the panic",
    );
}

/// 8.3 name `"JNK{i:02}   TXT"`-shaped, for filling directory slots with
/// files whose content does not matter.
fn junk_name83(i: u8) -> [u8; 11] {
    let mut name = [b' '; 11];
    name[0] = b'J';
    name[1] = b'N';
    name[2] = b'K';
    name[3] = b'0' + (i / 10);
    name[4] = b'0' + (i % 10);
    name[8] = b'T';
    name[9] = b'X';
    name[10] = b'T';
    name
}

// ── `FileSystem::read_at`/`write_at` on the REAL Fat32Fs ──
//
// The property that matters is not "the bytes round-trip" (`read_all`/
// `write_all` already prove that) — it is that `read_at`/`write_at` do
// NOT go through the whole-file proxy at all. These tests exercise
// `fat32::Fat32Fs` directly, the same value `vfs.rs` would hold behind
// `dyn FileSystem`, through the trait so a signature mismatch would be
// a compile error here, not just in `vfs.rs`.

fn created(name: &[u8]) -> vfs::InodeKey {
    use vfs::FileSystem;
    let key = fat32::FAT32_FS.key_for(name).unwrap();
    assert_eq!(fat32::FAT32_FS.create(&key), Ok(()));
    key
}

/// `read_at` reads back
/// exactly what `write_at` wrote — the ordinary case, stated as a baseline
/// before the offset/hole cases below.
#[test]
fn fat32fs_write_read_roundtrip() {
    let _g = serial();
    fresh_volume();
    use vfs::FileSystem;

    let key = fat32::FAT32_FS.key_for(b"stream.txt").unwrap();
    assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"hello world"), Err(vfs::FsErr::Stale));
    let key = created(b"stream.txt");
    assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"hello world"), Ok(11));

    let mut buf = [0u8; 32];
    let n = fat32::FAT32_FS.read_at(&key, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello world");
}

/// `read_at` at a non-zero offset returns the bytes FROM THAT OFFSET,
/// not the first `dst.len()` bytes of the file. A `read_all`-shaped bug
/// (ignoring the offset and always reading from 0) would pass the
/// previous test and fail this one.
#[test]
fn fat32fs_read_at_offset_skips_the_leading_bytes() {
    let _g = serial();
    fresh_volume();
    use vfs::FileSystem;

    let key = created(b"seek.txt");
    assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"0123456789"), Ok(10));

    let mut buf = [0u8; 4];
    let n = fat32::FAT32_FS.read_at(&key, 6, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"6789", "must start at byte 6, not byte 0");
}

/// `write_at` past the current end of file must not require (or
/// silently skip) the file-level API's own hole-zeroing — the same
/// property `write_path::a_seek_past_eof_hole_reads_as_zero_...` proves
/// for `fat32_write` directly, checked again here at the trait seam so
/// a future `read_at`/`write_at` reimplementation cannot regress it by
/// bypassing `fat32_seek`/`fat32_write`.
#[test]
fn fat32fs_write_at_past_eof_leaves_a_zero_hole() {
    let _g = serial();
    fresh_volume();
    use vfs::FileSystem;

    let key = created(b"hole.txt");
    assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"AB"), Ok(2));
    assert_eq!(fat32::FAT32_FS.write_at(&key, 10, b"Z"), Ok(1));

    let mut buf = [0u8; 11];
    let n = fat32::FAT32_FS.read_at(&key, 0, &mut buf).unwrap();
    assert_eq!(n, 11, "size must now be offset(10) + len(1)");
    assert_eq!(&buf[..2], b"AB");
    assert_eq!(&buf[2..10], &[0u8; 8], "the hole must read as zero");
    assert_eq!(&buf[10..11], b"Z");
}

/// `read_at` past the end of file returns 0, not a short read of
/// garbage — the proof that a caller can use it as an EOF test the way
/// it already uses `fat32_read`'s `Ok(0)`.
#[test]
fn fat32fs_read_at_past_eof_returns_zero() {
    let _g = serial();
    fresh_volume();
    use vfs::FileSystem;

    let key = created(b"short.txt");
    assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"hi"), Ok(2));

    let mut buf = [0u8; 8];
    assert_eq!(fat32::FAT32_FS.read_at(&key, 100, &mut buf).unwrap(), 0);
}

/// `write_at` streams: it must not cost a whole-file-sized allocation
/// the way `try_backend_open`/`write_all` do. Not directly measurable
/// from a host test (no heap instrumentation here), so this instead
/// pins the OBSERVABLE consequence — a multi-record append built out of
/// several small `write_at` calls lands the same bytes a single
/// `write_all` of the concatenation would — which is what a caller
/// migrating off `write_all` needs to be true.
#[test]
fn fat32fs_write_at_sequential_appends_match_one_whole_file_write() {
    let _g = serial();
    fresh_volume();
    use vfs::FileSystem;

    let key = created(b"append.txt");
    let mut off = 0u64;
    for chunk in [&b"AAAA"[..], &b"BB"[..], &b"CCCCCC"[..]] {
        let n = fat32::FAT32_FS.write_at(&key, off, chunk).unwrap();
        off += n as u64;
    }

    let mut buf = [0u8; 16];
    let n = fat32::FAT32_FS.read_at(&key, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"AAAABBCCCCCC");
}
