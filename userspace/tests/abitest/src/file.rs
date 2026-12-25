// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Files moved in long calls, into and out of memory with pages this program never touched.

use crate::*;

const LEN: usize = 1024 * 1024;
const STEP: usize = 4096;

/// Never 0, which is what an untouched page reads as.
fn pattern(at: usize) -> u8 {
    ((at / STEP + at % 251) % 255 + 1) as u8
}

/// Steps of the source left untouched.
fn skipped(at: usize) -> bool {
    at / STEP % 3 == 1
}

/// Every byte, in legal short counts. `call` takes the offset and answers the bytes moved.
fn whole<E>(mut call: impl FnMut(usize) -> Result<usize, E>) -> bool {
    let mut done = 0;
    while done < LEN {
        match call(done) {
            Ok(n) if n > 0 && n <= LEN - done => done += n,
            _ => return false,
        }
    }
    true
}

/// `None` when the budget has no room for the buffer.
fn with_fresh(f: impl FnOnce(&mut [u8]) -> bool) -> Option<bool> {
    let mem = sys::mem::map_anon(LEN, sys::Prot::READ_WRITE).ok()?;
    // SAFETY: a fresh mapping of LEN bytes, readable and writable, that only `f` names, until the unmap below.
    let ok = f(unsafe { core::slice::from_raw_parts_mut(mem.as_ptr(), LEN) });
    // SAFETY: the temporary buffer borrow ended when f returned.
    Some(unsafe { sys::mem::unmap_anon(mem, LEN) }.is_ok() && ok)
}

/// The file grows from memory with a third of its pages missing, then comes back into memory with none there.
fn run(path: &[u8]) -> Option<bool> {
    let flags = sys::OpenFlags::READ_WRITE.union(sys::OpenFlags::CREATE).union(sys::OpenFlags::TRUNCATE);
    let Ok(file) = sys::fs::open_root(path, flags) else { return Some(false) };
    let wrote = with_fresh(|mem| {
        for at in (0..LEN).filter(|&at| !skipped(at)) {
            mem[at] = pattern(at);
        }
        whole(|at| sys::fs::write_at(file.as_ref(), at as u64, &mem[at..]))
    })?;
    let same = with_fresh(|mem| {
        whole(|at| sys::fs::read_at(file.as_ref(), at as u64, &mut mem[at..]))
            && mem.iter().enumerate().all(|(at, &b)| b == if skipped(at) { 0 } else { pattern(at) })
    })?;
    // Give the bytes back: a later check counts memory.
    drop(file);
    Some(wrote && same && sys::fs::open_root(path, flags).is_ok())
}

/// The program's end of a transfer has holes: the kernel brings each page in and goes on, and no byte is lost, moved or
/// written twice.
///
/// The `mem-quota-canary` rows have no room for a buffer. Any other build has: `report_map_growth` asks for as much and its
/// gate row wants all of it.
pub(crate) fn check_file_runs() {
    let _ = sys::fs::root().and_then(|d| sys::fs::mkdir_at(d, b"tmp/captest.d\0"));
    for (name, path) in [
        (&b"file run: 1 MiB through untouched pages, tmpfs"[..], &b"/tmp/captest.d/IORUN.TST\0"[..]),
        (&b"file run: 1 MiB through untouched pages, FAT"[..], &b"/fat/IORUN.TST\0"[..]),
    ] {
        match run(path) {
            Some(ok) => expect_true(name, ok),
            None => outln(b"[ABITEST] file run: not run, no memory for the buffer"),
        }
    }
}
