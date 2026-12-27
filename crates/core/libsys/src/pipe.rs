// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The byte pipes of a process: the ends it holds over `azos_bytepipe`.
//!
//! A pipe is a `Cap<Shm>` region with a byte ring, mapped by every process that holds an end. A program names an end by a [`PipeEnd`], which is no capability handle. Blocking is the call ([`read`] or [`try_read`]): the pipe keeps no mode, and a C runtime's `O_NONBLOCK` is its own descriptor's flag. The kernel is entered only to create, map, sleep, wake, and drop an end. Reading and writing is a memory copy.
//! Who holds which end is the kernel's record (`MEMOBJ_END_DROP`). A region from a spawn move list or a fork arrives already counted. This module counts nothing. [`adopt`] takes an end the sender already counted. In a lend list, `In` is the read end and any other role is the write end.

use super::{domain::self_label, mem, page_size, Lock};
use azos_abi::invoke::{SHM_END_READ, SHM_END_WRITE};
use azos_rt_core::futex;
pub use azos_bytepipe::End;
pub use azos_rt_core::pipe_end::{PipeEnd, MAX_PIPES};
use azos_bytepipe::{BytePipe, PipeError, SharedMap, Slept, Sys, HEADER_BYTES};
use core::sync::atomic::AtomicU32;

use azos_abi::call_error::{IoError, MemError};
use azos_abi::cap::{targets::Shm, CapError, CapRef};
use azos_abi::error::Status;

/// Data bytes a new pipe aims at. The region is the pages for this plus the header. The ring takes the largest power of two that fits.
const TARGET_DATA: usize = 16384;

/// The end `end` of table entry `i`, which is in the table.
fn end_at(i: usize, end: End) -> Option<PipeEnd> {
    PipeEnd::new(i, matches!(end, End::Write))
}

const fn which(p: PipeEnd) -> End {
    if p.writes() { End::Write } else { End::Read }
}

const fn slot(end: End) -> usize {
    matches!(end, End::Write) as usize
}

struct Bell;

impl Sys for Bell {
    fn wait(&self, word: &AtomicU32, expected: u32) -> Slept {
        match futex::wait(word, expected, futex::BACKSTOP_NS) {
            Err(Status::Interrupted) => Slept::Interrupted,
            _ => Slept::Again,
        }
    }
    fn wake(&self, addr: usize) {
        let _ = futex::wake(addr, u32::MAX);
    }
    fn me(&self) -> u32 {
        my_owner()
    }
}

/// This process as a lock word names it, asked once: the kernel opens the locks a dying process held. [`azos_rt_core::identity::changed`] makes the next call ask again.
fn my_owner() -> u32 {
    azos_rt_core::identity::cached(|| self_label().map_or(0, azos_bytepipe::owner_of))
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rec {
    used: bool,
    /// The `Cap<Shm>` naming the region.
    cap: azos_abi::cap::HandleWord,
    base: usize,
    capacity: u32,
    /// Which ends this process holds (an end is held until it is closed).
    open: [bool; 2],
}

const FREE: Rec = Rec { used: false, cap: 0, base: 0, capacity: 0, open: [false; 2] };

// The symbol's number is this layout: a change here takes the next number, so a std built before it does not link over it.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    const W: usize = size_of::<usize>();
    assert!(size_of::<azos_abi::cap::HandleWord>() == W && align_of::<Rec>() == W);
    assert!(offset_of!(Rec, used) == 0 && offset_of!(Rec, cap) == W && offset_of!(Rec, base) == 2 * W);
    assert!(offset_of!(Rec, capacity) == 3 * W && offset_of!(Rec, open) == 3 * W + 4);
    assert!(size_of::<Rec>() == (3 * W + 6).next_multiple_of(W));
    assert!(size_of::<Lock<[Rec; MAX_PIPES]>>() == W + MAX_PIPES * size_of::<Rec>());
};

#[cfg_attr(feature = "rustc-dep-of-std", linkage = "weak")]
#[export_name = "azos_pipe_table_2"]
static TABLE: Lock<[Rec; MAX_PIPES]> = Lock::new([FREE; MAX_PIPES]);

extern "Rust" {
    #[link_name = "azos_pipe_table_2"]
    static SHARED_TABLE: Lock<[Rec; MAX_PIPES]>;
}

fn with<R>(f: impl FnOnce(&mut [Rec; MAX_PIPES]) -> R) -> R {
    // SAFETY: the two runtime copies use this one lock with the same C layout.
    f(&mut unsafe { &SHARED_TABLE }.lock())
}

fn region_pages() -> usize {
    (TARGET_DATA + HEADER_BYTES).div_ceil(page_size())
}

/// A mapped pipe with this process holding both ends: `[read, write]`. `Cap(NoSpace)` when the process already holds [`MAX_PIPES`].
pub fn create() -> Result<[PipeEnd; 2], MemError> {
    let entry = with(|t| t.iter().position(|r| !r.used).inspect(|&i| t[i].used = true));
    let ends = entry.and_then(|i| Some((i, [end_at(i, End::Read)?, end_at(i, End::Write)?])));
    let Some((i, ends)) = ends else { return Err(MemError::Cap(CapError::NoSpace)) };
    let fail = |e: MemError| {
        with(|t| t[i] = FREE);
        Err(e)
    };
    let made = match mem::mapped(region_pages() * page_size()) {
        Ok(made) => made,
        Err(e) => return fail(e),
    };
    let Ok((kept, map)) = made.leak() else { return fail(MemError::Cap(CapError::NoSpace)) };
    let Some((base, capacity)) = BytePipe::cap_for(map.len()).and_then(|c| BytePipe::init(map, c)).and_then(|p| p.flat_parts()) else {
        let _ = mem::let_go(kept.region().raw());
        return fail(MemError::Invalid);
    };
    with(|t| t[i] = Rec { used: true, cap: kept.region().raw(), base, capacity, open: [true; 2] });
    Ok(ends)
}

/// Map `handle` (`Cap<Shm>`) as `end`. The sender already counted it. The same region and end again answer the same end. `None` if it is not a pipe or the table is full.
pub fn adopt(handle: azos_abi::cap::HandleWord, end: End) -> Option<PipeEnd> {
    let cap = CapRef::<Shm>::from_raw(handle)?;
    if let Some(t) = with(|t| {
        t.iter().position(|r| r.used && r.cap == handle).map(|i| {
            t[i].open[slot(end)] = true;
            end_at(i, end)
        })
    }) {
        return t;
    }
    let i = with(|t| t.iter().position(|r| !r.used).inspect(|&i| t[i].used = true))?;
    if !mem::keep_word(handle) {
        with(|t| t[i] = FREE);
        return None;
    }
    let mapped = mem::acquire(cap).and_then(|region| Ok((region.pages, mem::map(cap)?)));
    let Ok((pages, va)) = mapped else {
        mem::unrecord(handle);
        with(|t| t[i] = FREE);
        return None;
    };
    // SAFETY: `va` is the start of this process's mapping of `pages` pages, which only `let_go` unmaps from now on.
    let Some(pipe) = unsafe { SharedMap::from_mapping(va.as_ptr() as usize, pages * page_size()) }.and_then(BytePipe::open) else {
        let _ = mem::let_go(handle);
        with(|t| t[i] = FREE);
        return None;
    };
    let mut open = [false; 2];
    open[slot(end)] = true;
    let (base, capacity) = pipe.flat_parts().expect("flat pipe");
    with(|t| t[i] = Rec { used: true, cap: cap.raw(), base, capacity, open });
    end_at(i, end)
}

/// [`adopt`] of a region lent as `role`: `In` is a read end, any other role a write end (`Role::reads`). Two roles for one region and end are one end.
pub fn adopt_role(handle: azos_abi::cap::HandleWord, role: azos_abi::ushell::Role) -> Option<PipeEnd> {
    adopt(handle, if role.reads() { End::Read } else { End::Write })
}

fn lookup(p: PipeEnd) -> Option<(BytePipe, End)> {
    let (i, end) = (p.entry(), which(p));
    with(|t| {
        let r = &t[i];
        (r.used && r.open[slot(end)]).then(|| {
            // SAFETY: the entry was created or adopted from a live flat mapping.
            (unsafe { BytePipe::from_flat_parts(r.base, r.capacity) }, end)
        })
    })
}

fn io_error(e: PipeError) -> IoError {
    match e {
        PipeError::WouldBlock => IoError::Again,
        PipeError::Broken => IoError::BrokenPipe,
        PipeError::Interrupted => IoError::Interrupted,
    }
}

fn read_end(p: PipeEnd, buf: &mut [u8], now: bool) -> Result<usize, IoError> {
    match lookup(p) {
        Some((ring, End::Read)) => ring.read(&Bell, buf, now).map_err(io_error),
        _ => Err(IoError::BadHandle),
    }
}

fn write_end(p: PipeEnd, buf: &[u8], now: bool) -> Result<usize, IoError> {
    match lookup(p) {
        Some((ring, End::Write)) => ring.write(&Bell, buf, now).map_err(io_error),
        _ => Err(IoError::BadHandle),
    }
}

/// Bytes read from the read end `p`, waiting for one. 0 at end of file (every write end closed and the pipe empty). `Interrupted` on a stop request, `BadHandle` if this process does not hold `p` as a read end.
#[inline]
pub fn read(p: PipeEnd, buf: &mut [u8]) -> Result<usize, IoError> {
    read_end(p, buf, false)
}

/// [`read`] that does not wait. `Again` while the pipe is empty and a writer remains, or when another holder is in the pipe for longer than one wait.
#[inline]
pub fn try_read(p: PipeEnd, buf: &mut [u8]) -> Result<usize, IoError> {
    read_end(p, buf, true)
}

/// Bytes written to the write end `p`, waiting for room. `BrokenPipe` when no reader remains.
#[inline]
pub fn write(p: PipeEnd, buf: &[u8]) -> Result<usize, IoError> {
    write_end(p, buf, false)
}

/// [`write`] that does not wait: `Again` while the pipe is full, or when another holder is in it for longer than one wait.
#[inline]
pub fn try_write(p: PipeEnd, buf: &[u8]) -> Result<usize, IoError> {
    write_end(p, buf, true)
}

/// The bytes the pipe of `p` can hold, 0 when it names no open end.
pub fn capacity(p: PipeEnd) -> usize {
    lookup(p).and_then(|(ring, _)| ring.flat_parts()).map_or(0, |(_, cap)| cap as usize)
}

/// The bytes in the pipe of `p`, as its index says. Every holder can write the index: this may be more than [`capacity`].
pub fn claimed(p: PipeEnd) -> usize {
    lookup(p).map_or(0, |(ring, _)| ring.len() as usize)
}

/// What a call on `p` would find now. `poll`'s view of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub end: End,
    /// A read end holding bytes; a write end with room for one.
    pub ready: bool,
    /// The other end is gone: end of file for a read end once it is empty, `BrokenPipe` for a write end.
    pub hup: bool,
}

/// The state of `p`, a snapshot with no lock taken. `None` when it names no open end.
pub fn ready(p: PipeEnd) -> Option<Ready> {
    match lookup(p) {
        Some((p, End::Read)) => Some(Ready { end: End::Read, ready: p.len() > 0, hup: p.writers() == 0 }),
        Some((p, End::Write)) => Some(Ready { end: End::Write, ready: p.has_room(), hup: p.readers() == 0 }),
        None => None,
    }
}

/// Give up the end `p` names, the last holder in this process. The kernel wakes peers when it was the last, and the region is released when this process holds neither end. `BadHandle` if this process does not hold it.
pub fn close(p: PipeEnd) -> Result<(), IoError> {
    let (i, end) = (p.entry(), which(p));
    let got = with(|t| {
        let r = &mut t[i];
        if !(r.used && r.open[slot(end)]) {
            return None;
        }
        r.open[slot(end)] = false;
        let gone = !r.open[0] && !r.open[1];
        let cap = r.cap;
        if gone {
            *r = FREE;
        }
        Some((cap, gone))
    });
    let Some((cap, gone)) = got else { return Err(IoError::BadHandle) };
    let cap = CapRef::<Shm>::from_raw(cap).ok_or(IoError::BadHandle)?;
    // The kernel counts the ends: it drops this process's hold on `end` and wakes the peers when it was the last.
    let _ = mem::end_drop(cap, if end == End::Write { SHM_END_WRITE } else { SHM_END_READ });
    if gone {
        let _ = mem::let_go(cap.raw());
    }
    Ok(())
}

/// The region behind `p` and which end it is, for a spawn move list. The kernel copies the capability for the child and counts the end that fd names. This process keeps its own end.
pub fn region_of(p: PipeEnd) -> Result<(azos_abi::cap::HandleWord, End), IoError> {
    let Some((_, end)) = lookup(p) else { return Err(IoError::BadHandle) };
    let cap = CapRef::<Shm>::from_raw(with(|t| t[p.entry()].cap)).ok_or(IoError::BadHandle)?;
    Ok((cap.raw(), end))
}
