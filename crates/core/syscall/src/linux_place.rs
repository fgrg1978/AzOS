// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a Linux program reads and writes next in each open file. The native file has no such place, so it is kept here, for the personality and for the ring-3 runtime (`FILE_CURSOR`, `NODE_SEEK`), by the open (`FileOps::open_mode`): a `dup`, a forked child and a program `execve` hands the file to share the one they were made from, and it needs no count, because a later open of the slot is another one.

use crate::file_ops::file_ops;
use azos_abi::error::Status;
use azos_abi::fs::Place;
use azos_abi::fs::Cursor;
use azos_sync::claim::Claim;

struct Seat {
    /// The open the place is of; 0 is none.
    open: u64,
    at: Cursor,
}

static SEATS: [Claim<Seat>; azos_limits::MAX_FDS] = [const { Claim::new(Seat { open: 0, at: Cursor::new(0, false) }) }; azos_limits::MAX_FDS];

/// Run `io` on the place of `open`, held so that two sharers never take the same bytes. `adds`: it was opened to append.
pub(crate) fn with<R>(open: u64, adds: bool, io: impl FnOnce(&mut Cursor) -> R) -> R {
    let mut seat = SEATS[open as u16 as usize % SEATS.len()].acquire();
    if seat.open != open && !cfg!(feature = "linux-place-stays-canary") {
        *seat = Seat { open, at: Cursor::new(0, adds) };
    }
    io(&mut seat.at)
}

/// Run `io` on the place of the open `file` names.
fn of_file<R>(file: u32, io: impl FnOnce(&mut Cursor) -> R) -> Result<R, i64> {
    let (open, adds) = file_ops().ok_or(Status::Unsupported.to_syscall_ret())?
        .open_mode(file as i32).ok_or(Status::CapStale.to_syscall_ret())?;
    Ok(with(open, adds, io))
}

fn status(word: i64) -> Status {
    Status::from_syscall_ret(word).unwrap_or(Status::Io)
}

fn count(word: i64) -> Result<usize, Status> {
    usize::try_from(word).map_err(|_| status(word))
}

fn word(done: Result<Result<usize, Status>, i64>) -> i64 {
    done.map_or_else(|e| e, |r| r.map_or_else(Status::to_syscall_ret, |n| n as i64))
}

fn size_of(file: u32) -> Result<u64, Status> {
    let st = file_ops().ok_or(Status::Unsupported)?.stat_file(file as i32);
    st.map(|st| st.size).map_err(status)
}

/// Read at the shared place, which moves past the bytes `io` answers. Every answer here is a native word.
pub fn read(file: u32, io: impl FnOnce(u64) -> i64) -> i64 {
    word(of_file(file, |c| c.read(|| size_of(file), |at| count(io(at)))))
}

/// Write at the shared place, or at the end through a file opened to append.
pub fn write(file: u32, io: impl FnOnce(Place) -> i64) -> i64 {
    word(of_file(file, |c| c.write(false, || size_of(file), |place| count(io(place)))))
}

pub fn seek(file: u32, offset: i64, whence: u32) -> i64 {
    match of_file(file, |c| c.seek(offset, whence, || size_of(file))) {
        Ok(Ok(at)) => at as i64,
        Ok(Err(e)) => e.to_syscall_ret(),
        Err(e) => e,
    }
}
