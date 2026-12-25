// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A shared writable mapping of a file ends with the revoke of the file capability it was made through.
//! The kernel is the only party that touches the mapped range here (a console write copies it in, a file read copies into it), so the checks need no unsafe: the same copy-in is served while the mapping lives and refused after the revoke. A store of this task would end it with a fault instead.

use azos_abi::invoke::{LOG_CONSOLE_WRITE, NODE_MMAP, NODE_READ};
use azos_abi::mem::{MapFlags, Prot};
use azos_libsys as sys;

use crate::report;

const MAPPED: &[u8] = sys::cstr!(b"/fat/MAPREV.TXT");
const HELLO: &[u8] = sys::cstr!(b"/fat/HELLO.TXT");
/// A line, so the console shows the mapped bytes as one.
const SEED: &[u8; 8] = b"mapseed\n";
/// `HELLO.TXT`: 23 bytes ending in a newline.
const HELLO_LEN: u64 = 23;
/// A revoke that answers pending is repeated until it is done; the copies are already gone either way.
const REVOKE_RETRIES: usize = 8;

pub(crate) fn run() {
    let Ok(root) = sys::fs::root() else {
        report(b"filemap: the row grants a root directory", false, sys::E_INVAL);
        return;
    };
    let name = &MAPPED[1..];
    let seeded = match sys::fs::open_at(root, name, sys::OpenFlags::WRITE | sys::OpenFlags::CREATE) {
        Ok(f) => sys::fs::write_at(f.as_ref(), 0, SEED).map_or(-1, |n| n as isize),
        Err(e) => e.word(),
    };
    report(b"filemap: the scratch file holds its seed", seeded == SEED.len() as isize, seeded);
    let (Ok(mut file), Ok(hello), Ok(console)) = (
        sys::fs::open_at(root, name, sys::OpenFlags::READ_WRITE),
        sys::fs::open_root(HELLO, sys::OpenFlags::READ),
        sys::caps::lookup::<sys::targets::Console>(0).map(|c| c.leak()),
    ) else {
        report(b"filemap: the scratch file, HELLO.TXT and the console open", false, sys::E_INVAL);
        return;
    };
    // SAFETY: the op only reads, and refuses a range this process does not map.
    let takes = |at: u64, len: u64| unsafe { sys::invoke(console.raw(), LOG_CONSOLE_WRITE, [at, len, 0, 0]) }.0;

    let (at, _) = sys::invoke_values::<NODE_MMAP>(file.raw(), [sys::page_size() as u64, 0, Prot::READ_WRITE.bits(), MapFlags::SHARED.bits()]);
    report(b"filemap: a shared writable mapping through the file capability", at > 0, at);
    if at > 0 {
        let at = at as u64;
        let live = takes(at, SEED.len() as u64);
        report(b"filemap: the kernel reads the live mapping", live == SEED.len() as isize, live);
        // SAFETY: the page just mapped, which no reference names.
        let stored = unsafe { sys::invoke(hello.raw(), NODE_READ, [at, HELLO_LEN, 0 /* the file's first byte */, 0]) }.0;
        report(b"filemap: the kernel stores through the mapping", stored == HELLO_LEN as isize, stored);
        let shown = takes(at, HELLO_LEN);
        report(b"filemap: the kernel reads the stored bytes", shown == HELLO_LEN as isize, shown);

        let mut revoked = sys::caps::revoke(&mut file);
        for _ in 0..REVOKE_RETRIES {
            if revoked != Ok(sys::caps::Revoked::Pending) {
                break;
            }
            revoked = sys::caps::revoke(&mut file);
        }
        report(b"filemap: the file capability revokes", revoked.is_ok(), revoked.map_or(-1, |r| r as isize));
        let after = takes(at, SEED.len() as u64);
        report(b"filemap: the revoked mapping is refused to the kernel", after < 0, after);
    }

    let _ = sys::fs::fsync(file.as_ref());
    drop(file);
    let gone = sys::fs::unlink_at(root, name).map_or_else(|e| e.word(), |()| 0);
    report(b"filemap: the scratch file is removed", gone == 0, gone);
}
