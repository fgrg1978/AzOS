// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The file calls of `azos_posix_compat`: the place word each one sends.

use azos_abi::fs::{Place, FILE_CURSOR};
use azos_abi::invoke::{INVOKE_REGS, NODE_READ, NODE_SEEK, NODE_WRITE};
use azos_abi::syscall_nr::SYS_INVOKE;
use azos_rt_core::{calls, kernel};

use crate::posix;

const FILE: usize = 0x42;

fn op(op: u16) -> u64 {
    u64::from(op) | INVOKE_REGS
}

/// A read at an offset names that offset and moves nobody's place.
#[test]
fn read_at_names_its_offset() {
    kernel(&[5]);
    let mut buf = [0u8; 8];
    assert_eq!(posix::file_read_at(FILE, 4096, &mut buf), 5);
    assert_eq!(calls(), vec![(SYS_INVOKE, [FILE as u64, op(NODE_READ), buf.as_ptr() as u64, 8, Place::At(4096).word(), 0])]);
}

/// A write at an offset names that offset.
#[test]
fn write_at_names_its_offset() {
    kernel(&[3]);
    let buf = [1u8, 2, 3];
    assert_eq!(posix::file_write_at(FILE, 12, &buf), 3);
    assert_eq!(calls(), vec![(SYS_INVOKE, [FILE as u64, op(NODE_WRITE), buf.as_ptr() as u64, 3, Place::At(12).word(), 0])]);
}

/// The plain forms are the Linux runtime's: they use the place its programs share.
#[test]
fn plain_forms_use_shared_place() {
    kernel(&[1, 1]);
    let mut buf = [0u8; 1];
    assert_eq!(posix::file_read_typed(FILE, &mut buf), 1);
    assert_eq!(posix::file_write_typed(FILE, &buf), 1);
    let got = calls();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].1[4], FILE_CURSOR);
    assert_eq!(got[1].1[4], FILE_CURSOR);
}

/// An offset no file has never reads as the shared place: the word the call sends is not `FILE_CURSOR`.
#[test]
fn offset_is_never_shared_place() {
    kernel(&[0, 0]);
    let mut buf = [0u8; 1];
    let _ = posix::file_read_at(FILE, u64::MAX, &mut buf);
    let _ = posix::file_write_at(FILE, u64::MAX, &buf);
    for call in calls() {
        assert_ne!(call.1[4], FILE_CURSOR);
        assert_eq!(call.1[4], Place::At(u64::MAX).word());
    }
}

/// The seek moves the shared place: the offset and the origin are the first two words.
#[test]
fn seek_moves_shared_place() {
    kernel(&[100]);
    assert_eq!(posix::file_seek_typed(FILE, -4, 2), 100);
    assert_eq!(calls(), vec![(SYS_INVOKE, [FILE as u64, op(NODE_SEEK), (-4i64) as u64, 2, 0, 0])]);
}
