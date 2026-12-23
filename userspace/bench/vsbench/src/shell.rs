// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lanes of the file and shell surface: disk writes, handle lookup and the shell operations.
use crate::bench_core::{batch, Abi, Handles, Shell, N_DUP, N_FILE, N_PIPE, N_PIPE_OPEN, N_SPAWN, PIPE_MSG, N_DISK, DISK_WRITE_BYTES, N_VDSO};
use crate::{put_i, report, fail_line};

pub(crate) fn disk_lanes(abi: &(impl Abi + Shell), floor_ns: u64) {
    // Create/truncate, write 4 KiB, close, on disk (AzOS FAT32 write-back, Linux vfat on the same kind of virtio-blk), with and without an fsync before the close.
    match abi.disk_setup() {
        Err(e) => {
            abi.write(b"[VSBENCH] file-write: FAIL setup rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
        Ok(()) => {
            let data = [0xA5u8; DISK_WRITE_BYTES];
            for (fsync, label) in [(false, &b"file-write 4K"[..]), (true, &b"file-wr+fsync"[..])] {
                let mut err = 0i64;
                let t = batch(N_DISK, || {
                    if err == 0 {
                        if let Err(e) = abi.disk_write_close(&data, fsync) { err = e; }
                    }
                });
                if err != 0 {
                    abi.write(b"[VSBENCH] ");
                    abi.write(label);
                    abi.write(b": FAIL rc=");
                    put_i(abi, err);
                    abi.write(b"\n");
                } else {
                    report(abi, label, t, N_DISK, floor_ns);
                }
            }
        }
    }
}

/// `cap-lookup`: resolve a handle this task holds, [`N_VDSO`] times. AzOS `SYS_CAP_INFO` on the bench endpoint. Linux `fcntl(F_GETFD)` on a held descriptor (`crate::bench_core::Handles`).
/// Under `-icount` the number is the instructions of one lookup, syscall entry included, so read it against `syscall-floor` of the same run.
pub(crate) fn cap_lookup_lane(abi: &(impl Abi + Handles), floor_ns: u64) {
    let h = match abi.handle_setup() {
        Ok(h) => h,
        Err(e) => { fail_line(abi, b"cap-lookup setup", e); return; }
    };
    let mut err = 0i64;
    let t = batch(N_VDSO, || {
        let r = abi.handle_lookup(h);
        if r < 0 { err = r; }
    });
    abi.handle_release(h);
    if err != 0 {
        fail_line(abi, b"cap-lookup", err);
    } else {
        report(abi, b"cap-lookup", t, N_VDSO, floor_ns);
    }
}

pub(crate) fn shell_lanes(abi: &(impl Abi + Shell), floor_ns: u64) {
    let mut err = 0i64;
    let t_spawn = batch(N_SPAWN, || {
        if err == 0 {
            if let Err(e) = abi.spawn_wait() { err = e; }
        }
    });
    if err != 0 {
        abi.write(b"[VSBENCH] spawn+wait: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"spawn+wait  ", t_spawn, N_SPAWN, floor_ns);
    }

    #[cfg(feature = "azos")]
    abi.spawn_variants();

    match abi.pipe_open() {
        Ok((r, w)) => {
            let mut buf = [0x5Au8; PIPE_MSG];
            let mut err = 0i64;
            let t_rw = batch(N_PIPE, || {
                if err == 0 {
                    if let Err(e) = abi.pipe_rw(r, w, &mut buf) { err = e; }
                }
            });
            abi.pipe_close(r, w);
            if err != 0 {
                abi.write(b"[VSBENCH] pipe-rw: FAIL rc=");
                put_i(abi, err);
                abi.write(b"\n");
            } else {
                report(abi, b"pipe-rw 64B ", t_rw, N_PIPE, floor_ns);
            }
        }
        Err(e) => {
            abi.write(b"[VSBENCH] pipe-rw: FAIL rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
    }

    let mut err = 0i64;
    let t_open = batch(N_PIPE_OPEN, || {
        if err == 0 {
            match abi.pipe_open() {
                Ok((r, w)) => abi.pipe_close(r, w),
                Err(e) => err = e,
            }
        }
    });
    if err != 0 {
        abi.write(b"[VSBENCH] pipe+close: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"pipe+close  ", t_open, N_PIPE_OPEN, floor_ns);
    }

    // open + read + close of a file, and `dup` where the kernel offers one.
    let mut buf = [0u8; 64];
    let mut err = 0i64;
    let t_file = batch(N_FILE, || {
        if err == 0 {
            if let Err(e) = abi.file_open_read_close(&mut buf) { err = e; }
        }
    });
    if err != 0 {
        abi.write(b"[VSBENCH] file-ord: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"file-ord 64B", t_file, N_FILE, floor_ns);
    }
    // The same open + read + close on a RAM file on both sides: the open file description, with no disk under it.
    match abi.tmp_setup() {
        Err(e) => {
            abi.write(b"[VSBENCH] tmp-ord: FAIL setup rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
        Ok(()) => {
            let mut err = 0i64;
            let t_tmp = batch(N_FILE, || {
                if err == 0 {
                    if let Err(e) = abi.tmp_open_read_close(&mut buf) { err = e; }
                }
            });
            if err != 0 {
                abi.write(b"[VSBENCH] tmp-ord: FAIL rc=");
                put_i(abi, err);
                abi.write(b"\n");
            } else {
                report(abi, b"tmp-ord 64B ", t_tmp, N_FILE, floor_ns);
            }
        }
    }
    match abi.file_hold() {
        Ok(fd) => {
            let mut err = 0i64;
            let mut offered = true;
            let t_dup = batch(N_DUP, || {
                if err == 0 && offered {
                    match abi.file_dup_close(fd) {
                        None => offered = false,
                        Some(Err(e)) => err = e,
                        Some(Ok(())) => {}
                    }
                }
            });
            abi.file_release(fd);
            if err != 0 {
                abi.write(b"[VSBENCH] file-dup: FAIL rc=");
                put_i(abi, err);
                abi.write(b"\n");
            } else if offered {
                report(abi, b"file-dup    ", t_dup, N_DUP, floor_ns);
            }
        }
        Err(e) => {
            abi.write(b"[VSBENCH] file-dup: FAIL hold rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
    }
}
