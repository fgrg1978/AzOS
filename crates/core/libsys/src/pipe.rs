// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The byte pipes of a process: the ends it holds over `azos_bytepipe`.
//!
//! A pipe is a `Cap<Shm>` region with a byte ring, mapped by every process that holds an end. A token is a `u32` whose kind field is zero, so it is never a capability handle. Blocking is the call ([`read`] or [`try_read`]): the pipe keeps no mode, and a C runtime's `O_NONBLOCK` is its own descriptor's flag. The kernel is entered only to create, map, sleep, wake, and drop an end. Reading and writing is a memory copy.
//! Who holds which end is the kernel's record (`MEMOBJ_END_DROP`). A region from a spawn move list or a fork arrives already counted. This module counts nothing. [`adopt`] takes an end the sender already counted. In a lend list, `In` is the read end and any other role is the write end.

use crate::{
    domain::self_id, futex_wait_addr, futex_wake_addr, invoke_abi::{SHM_END_READ, SHM_END_WRITE}, shm_acquire_typed, shm_create_typed, shm_end_drop_typed,
    shm_map_typed, shm_release_typed, PAGE_SIZE,
    RING_WAIT_NS, SHM_INFO_BYTES, SHM_RW,
};
pub use azos_bytepipe::End;
use azos_bytepipe::{BytePipe, PipeError, Slept, Sys, HEADER_BYTES};
use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::call_error::{IoError, MemError};
use azos_abi::cap::CapError;
use azos_abi::error::Status;

const INTERRUPTED: isize = Status::Interrupted.to_syscall_ret() as isize;
const TIMED_OUT: isize = Status::TimedOut.to_syscall_ret() as isize;

/// Pipes (regions) a process holds at once: the shm mappings a task may have.
pub const MAX_PIPES: usize = 8;

/// Data bytes a new pipe aims at. The region is the pages for this plus the header. The ring takes the largest power of two that fits.
const TARGET_DATA: usize = 16384;

const TOKEN_TAG: u32 = 0x0010_0000;
// A token is never a capability: its kind field is zero, which no minted capability has (kind 0 is the null capability).
const _: () = assert!(azos_abi::cap::CapHandle::from_raw(TOKEN_TAG | 0xF).kind() == 0);
const _: () = assert!(MAX_PIPES <= 8, "a token holds the table index in three bits");

/// Is `h` a pipe token (and not a capability handle)?
#[inline]
pub const fn is_token(h: u32) -> bool {
    h & !0xF == TOKEN_TAG
}

const fn token(idx: usize, end: End) -> u32 {
    TOKEN_TAG | (idx as u32) << 1 | matches!(end, End::Write) as u32
}

const fn parts(t: u32) -> (usize, End) {
    ((t >> 1) as usize & 7, if t & 1 == 1 { End::Write } else { End::Read })
}

const fn slot(end: End) -> usize {
    matches!(end, End::Write) as usize
}

struct Bell;

impl Sys for Bell {
    fn wait(&self, addr: usize, expected: u32) -> Slept {
        // The backstop the rings use: a wake that never comes costs a second.
        match futex_wait_addr(addr, expected, RING_WAIT_NS) {
            INTERRUPTED => Slept::Interrupted,
            TIMED_OUT => Slept::Again,
            _ => Slept::Again,
        }
    }
    fn wake(&self, addr: usize) {
        let _ = futex_wake_addr(addr, u32::MAX);
    }
    fn me(&self) -> u32 {
        my_pid()
    }
}

/// This process's id, asked once. A lock word records its owner so the kernel can open one a dying process held. 0: not asked yet.
static PID: AtomicU32 = AtomicU32::new(0);

fn my_pid() -> u32 {
    let p = PID.load(Ordering::Relaxed);
    if p != 0 {
        return p;
    }
    let p = self_id().map_or(0, |t| t.raw());
    PID.store(p, Ordering::Relaxed);
    p
}

/// The child of a foreign fork holds the parent's id here ([`foreign_fork`](crate::foreign_fork) calls it in the child).
pub(crate) fn forget_owner() {
    PID.store(0, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
struct Rec {
    used: bool,
    /// The `Cap<Shm>` naming the region.
    cap: u32,
    pipe: Option<BytePipe>,
    /// Which ends this process holds (an end is held until its token closes).
    open: [bool; 2],
}

const FREE: Rec = Rec { used: false, cap: 0, pipe: None, open: [false; 2] };

static TABLE: crate::Lock<[Rec; MAX_PIPES]> = crate::Lock::new([FREE; MAX_PIPES]);

fn with<R>(f: impl FnOnce(&mut [Rec; MAX_PIPES]) -> R) -> R {
    f(&mut TABLE.lock())
}

fn region_pages() -> usize {
    (TARGET_DATA + HEADER_BYTES).div_ceil(PAGE_SIZE)
}

/// A mapped pipe with this process holding both ends: `[read, write]` tokens. `Cap(NoSpace)` when the process already holds [`MAX_PIPES`].
pub fn create() -> Result<[u32; 2], MemError> {
    let Some(i) = with(|t| t.iter().position(|r| !r.used).inspect(|&i| t[i].used = true)) else {
        return Err(MemError::Cap(CapError::NoSpace));
    };
    let fail = |e: MemError| {
        with(|t| t[i] = FREE);
        Err(e)
    };
    let pages = region_pages();
    let cap = shm_create_typed(pages as u64, SHM_RW);
    if cap < 0 {
        return fail(MemError::from_word(cap));
    }
    let cap = cap as u32;
    let va = shm_map_typed(cap);
    if va < 0 {
        let _ = shm_release_typed(cap);
        return fail(MemError::from_word(va));
    }
    let Some(ring) = BytePipe::cap_for(pages * PAGE_SIZE) else {
        let _ = shm_release_typed(cap);
        return fail(MemError::Invalid);
    };
    // SAFETY: a fresh region this process just mapped, `pages` pages long, at a page-aligned address. Nobody else holds it yet.
    let Some(pipe) = (unsafe { BytePipe::init(va as usize, ring) }) else {
        let _ = shm_release_typed(cap);
        return fail(MemError::Invalid);
    };
    with(|t| t[i] = Rec { used: true, cap, pipe: Some(pipe), open: [true; 2] });
    Ok([token(i, End::Read), token(i, End::Write)])
}

/// Map `handle` (`Cap<Shm>`) as `end`. The sender already counted it. The same region and end again return the same token. `None` if it is not a pipe or the table is full.
pub fn adopt(handle: u32, end: End) -> Option<u32> {
    if let Some(t) = with(|t| {
        t.iter().position(|r| r.used && r.cap == handle).map(|i| {
            t[i].open[slot(end)] = true;
            token(i, end)
        })
    }) {
        return Some(t);
    }
    let i = with(|t| t.iter().position(|r| !r.used).inspect(|&i| t[i].used = true))?;
    let mut info = [0u8; SHM_INFO_BYTES];
    let undo = |release: bool| {
        if release {
            let _ = shm_release_typed(handle);
        }
        with(|t| t[i] = FREE);
        None
    };
    if shm_acquire_typed(handle, &mut info) < 0 {
        return undo(false);
    }
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    let va = shm_map_typed(handle);
    if va < 0 {
        return undo(false);
    }
    // SAFETY: `va` is the start of this process's mapping of `pages` pages.
    let Some(pipe) = (unsafe { BytePipe::open(va as usize, pages * PAGE_SIZE) }) else {
        return undo(true);
    };
    let mut open = [false; 2];
    open[slot(end)] = true;
    with(|t| t[i] = Rec { used: true, cap: handle, pipe: Some(pipe), open });
    Some(token(i, end))
}

/// Turn `Cap<Shm>` roles into tokens: `In` is a read end, any other role a write end (`Role::reads`). Two roles for one region and end share a token. A region that is not a pipe empties the role. Other entries stay.
pub fn adopt_startup(roles: &mut [azos_abi::ushell::RoleEntry; azos_abi::ushell::STARTUP_ROLES]) {
    use azos_abi::{cap::{ty, CapHandle}, ushell::RoleEntry};
    for r in roles.iter_mut() {
        let Some(role) = r.role() else { continue };
        if CapHandle::from_raw(r.handle).kind() == ty::SHM.raw() {
            match adopt(r.handle, if role.reads() { End::Read } else { End::Write }) {
                Some(t) => r.handle = t,
                None => *r = RoleEntry::default(),
            }
        }
    }
}

fn lookup(tok: u32) -> Option<(BytePipe, End)> {
    if !is_token(tok) {
        return None;
    }
    let (i, end) = parts(tok);
    with(|t| {
        let r = &t[i];
        (r.used && r.open[slot(end)]).then_some((r.pipe, end))
    })
    .and_then(|(p, e)| p.map(|p| (p, e)))
}

fn io_error(e: PipeError) -> IoError {
    match e {
        PipeError::WouldBlock => IoError::Again,
        PipeError::Broken => IoError::BrokenPipe,
        PipeError::Interrupted => IoError::Interrupted,
    }
}

fn read_end(tok: u32, buf: &mut [u8], now: bool) -> Result<usize, IoError> {
    match lookup(tok) {
        Some((p, End::Read)) => p.read(&Bell, buf, now).map_err(io_error),
        _ => Err(IoError::BadHandle),
    }
}

fn write_end(tok: u32, buf: &[u8], now: bool) -> Result<usize, IoError> {
    match lookup(tok) {
        Some((p, End::Write)) => p.write(&Bell, buf, now).map_err(io_error),
        _ => Err(IoError::BadHandle),
    }
}

/// Bytes read from the read end `tok`, waiting for one. 0 at end of file (every write end closed and the pipe empty). `Interrupted` on a stop request, `BadHandle` if this process does not hold `tok` as a read end.
#[inline]
pub fn read(tok: u32, buf: &mut [u8]) -> Result<usize, IoError> {
    read_end(tok, buf, false)
}

/// [`read`] that does not wait. `Again` while the pipe is empty and a writer remains.
#[inline]
pub fn try_read(tok: u32, buf: &mut [u8]) -> Result<usize, IoError> {
    read_end(tok, buf, true)
}

/// Bytes written to the write end `tok`, waiting for room. `BrokenPipe` when no reader remains.
#[inline]
pub fn write(tok: u32, buf: &[u8]) -> Result<usize, IoError> {
    write_end(tok, buf, false)
}

/// [`write`] that does not wait: `Again` while the pipe is full.
#[inline]
pub fn try_write(tok: u32, buf: &[u8]) -> Result<usize, IoError> {
    write_end(tok, buf, true)
}

/// What a call on `tok` would find now. `poll`'s view of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub end: End,
    /// A read end holding bytes; a write end with room for one.
    pub ready: bool,
    /// The other end is gone: end of file for a read end once it is empty, `BrokenPipe` for a write end.
    pub hup: bool,
}

/// The state of `tok`, a snapshot with no lock taken. `None` when it names no open end.
pub fn ready(tok: u32) -> Option<Ready> {
    match lookup(tok) {
        Some((p, End::Read)) => Some(Ready { end: End::Read, ready: p.len() > 0, hup: p.writers() == 0 }),
        Some((p, End::Write)) => Some(Ready { end: End::Write, ready: p.has_room(), hup: p.readers() == 0 }),
        None => None,
    }
}

/// Which end `tok` is.
pub fn end_of(tok: u32) -> Option<End> {
    lookup(tok).map(|(_, e)| e)
}

/// Give up the end `tok` names, the last holder in this process. The kernel wakes peers when it was the last, and the region is released when this process holds neither end. `BadHandle` if this process does not hold it.
pub fn close(tok: u32) -> Result<(), IoError> {
    if !is_token(tok) {
        return Err(IoError::BadHandle);
    }
    let (i, end) = parts(tok);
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
    // The kernel counts the ends: it drops this process's hold on `end` and wakes the peers when it was the last.
    let _ = shm_end_drop_typed(cap, if end == End::Write { SHM_END_WRITE } else { SHM_END_READ });
    if gone {
        let _ = shm_release_typed(cap);
    }
    Ok(())
}

/// The region behind `tok` and which end it is, for a spawn move list. The kernel copies the capability for the child and counts the end that fd names. This process keeps its own end.
pub fn region_of(tok: u32) -> Result<(u32, End), IoError> {
    let Some((_, end)) = lookup(tok) else { return Err(IoError::BadHandle) };
    let (i, _) = parts(tok);
    Ok((with(|t| t[i].cap), end))
}
