// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A name the name gate reserves cannot be written, cut, renamed or removed through the VFS, whoever asks.
//!
//! **Canary.** `--features name-gate-canary` (the gate is never asked): every `*_is_refused` test goes red.

#![cfg(test)]

use super::vfs_open_close::fresh_volume;
use super::{serial, vfs};
use std::sync::Mutex;
use vfs::{FsErr, NameOp};

const FILE: &[u8] = b"/fat/LOG/LOG00007.BIN";
const OTHER: &[u8] = b"/fat/LOG/KLOG0.TXT";

static ASKED: Mutex<Vec<(Vec<u8>, u8)>> = Mutex::new(Vec::new());

/// Reserves `LOG00007.BIN` against every change and the directory `LOG` against a rename or removal.
fn gate(path: &[u8], op: NameOp) -> bool {
    ASKED.lock().unwrap().push((path.to_vec(), op as u8));
    let last = path.split(|&c| c == b'/').rfind(|c| !c.is_empty()).unwrap_or(&[]);
    !(last == b"LOG00007.BIN" || (last == b"LOG" && matches!(op, NameOp::Rename | NameOp::Rmdir)))
}

struct Installed;

impl Installed {
    fn now() -> Installed {
        ASKED.lock().unwrap().clear();
        vfs::set_name_gate(gate);
        Installed
    }
    fn asked(&self) -> Vec<u8> {
        ASKED.lock().unwrap().iter().map(|a| a.1).collect()
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        vfs::clear_name_gate_for_test();
    }
}

fn put(path: &[u8], data: &[u8]) -> bool {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    if fd < 0 {
        return false;
    }
    let wrote = data.is_empty() || vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()) == data.len() as i32;
    vfs::vfs_close(&mut t, fd) == 0 && wrote
}

fn size(path: &[u8]) -> Option<u64> {
    vfs::vfs_stat(path).map(|s| s.size)
}

/// A volume with `/LOG` holding the reserved file and another service's file, before the gate is installed.
fn volume() {
    fresh_volume();
    let _ = vfs::vfs_mkdir(b"/fat/LOG");
    assert!(put(FILE, b"record"));
    assert!(put(OTHER, b"text"));
}

#[test]
fn a_reserved_write_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert!(!put(FILE, b"x"), "open for write");
    assert_eq!(gate.asked(), [NameOp::Write as u8]);
    assert_eq!(size(FILE), Some(6), "the file is as it was");
}

#[test]
fn a_reserved_cut_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert_eq!(vfs::vfs_truncate(FILE, 0), Err(FsErr::Denied));
    assert_eq!(gate.asked(), [NameOp::Truncate as u8]);
    assert_eq!(size(FILE), Some(6));
}

#[test]
fn a_reserved_rename_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert_eq!(vfs::vfs_rename(FILE, b"/fat/LOG/AWAY.BIN"), Err(FsErr::Denied), "from");
    assert_eq!(vfs::vfs_rename(OTHER, FILE), Err(FsErr::Denied), "onto");
    assert_eq!(vfs::vfs_rename(b"/fat/LOG", b"/fat/GONE"), Err(FsErr::Denied), "the directory");
    assert!(gate.asked().iter().all(|&op| op == NameOp::Rename as u8));
    assert_eq!(size(FILE), Some(6));
    assert_eq!(size(OTHER), Some(4), "the other file was not moved over it");
    assert_eq!(size(b"/fat/LOG/AWAY.BIN"), None);
}

#[test]
fn a_reserved_unlink_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert_eq!(vfs::vfs_unlink(FILE), Err(FsErr::Denied));
    assert_eq!(gate.asked(), [NameOp::Unlink as u8]);
    assert_eq!(size(FILE), Some(6));
}

#[test]
fn a_reserved_replace_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert_eq!(vfs::vfs_replace_file(FILE, b"other"), Err(FsErr::Denied));
    assert_eq!(gate.asked(), [NameOp::Write as u8]);
    assert_eq!(size(FILE), Some(6));
}

#[test]
fn a_reserved_rmdir_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert_eq!(vfs::vfs_rmdir(b"/fat/LOG"), Err(FsErr::Denied));
    assert_eq!(gate.asked(), [NameOp::Rmdir as u8]);
    assert_eq!(size(FILE), Some(6));
}

#[test]
fn a_reserved_name_stays_readable() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, FILE, vfs::O_RDONLY);
    assert!(fd >= 0, "open for read");
    let mut buf = [0u8; 8];
    assert_eq!(vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len()), 6);
    assert_eq!(&buf[..6], b"record");
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    assert!(gate.asked().is_empty(), "a read is not asked");
}

#[test]
fn other_names_stay_open() {
    let _g = serial();
    volume();
    let _gate = Installed::now();
    assert!(put(OTHER, b"more text"));
    assert_eq!(vfs::vfs_truncate(OTHER, 2), Ok(()));
    assert_eq!(vfs::vfs_rename(OTHER, b"/fat/LOG/KLOG1.TXT"), Ok(()));
    assert_eq!(vfs::vfs_unlink(b"/fat/LOG/KLOG1.TXT"), Ok(()));
    assert_eq!(size(FILE), Some(6));
}

#[test]
fn no_gate_reserves_nothing() {
    let _g = serial();
    volume();
    assert!(put(FILE, b"free"));
    assert_eq!(vfs::vfs_unlink(FILE), Ok(()));
}

/// FAT opens `LOG.` as `LOG`: the gate is asked with the name the volume resolves, not the text typed.
/// **Mutant** `fs-name-typed`: the gate asked with the typed text, red.
#[test]
fn a_dotted_name_is_refused() {
    let _g = serial();
    volume();
    let _gate = Installed::now();
    assert!(!put(b"/fat/LOG./LOG00007.BIN", b"x"));
    assert_eq!(vfs::vfs_unlink(b"/fat/LOG./LOG00007.BIN"), Err(FsErr::Denied));
    assert_eq!(vfs::vfs_rename(b"/fat/LOG.", b"/fat/GONE"), Err(FsErr::Denied), "the directory under its other spelling");
    assert_eq!(size(FILE), Some(6));
}

/// A directory made under a recorder name would stop the recorder at its next file.
/// **Mutant** `fs-name-mkdir`: the gate not asked for a new directory, red.
#[test]
fn a_reserved_mkdir_is_refused() {
    let _g = serial();
    volume();
    let gate = Installed::now();
    assert_eq!(vfs::vfs_mkdir(b"/fat/LOG/LOG00007.BIN"), Err(FsErr::Denied));
    assert_eq!(gate.asked(), [NameOp::Mkdir as u8]);
}
