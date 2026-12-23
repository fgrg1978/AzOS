// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel calls on a POSIX byte pipe: a `Cap<Shm>` byte ring, run through the direct map. A Linux-personality task has no mapping of it. A ring-3 peer sleeps on the same `Key::Shared` words.
//! The region is the pipe. [`KPipe::open`] needs read-write, because the kernel mutates the ring. A pipe a native parent handed to a Linux child is the same region.

use crate::cap::{targets::Shm, Cap, CapPerms};
use crate::memobj::{
    memobj_create_cap, memobj_frames_pin, memobj_frames_unpin, memobj_release_cap, MemObjError, MemPerms, MemSpec,
};
use azos_bytepipe::{BytePipe, PipeError, Scatter, Slept, Sys, HEADER_BYTES, SCATTER_MAX};
use azos_sched::futex::{self, Key};
use core::sync::atomic::{AtomicU32, Ordering};

/// Data bytes a new pipe aims at. The ring takes the largest power of two that fits beside the header.
const TARGET_DATA: usize = 16384;

/// Longest sleep on a ring word. A wake that never comes costs this, the same backstop ring-3 pipes use.
const RING_WAIT_NS: u64 = 1_000_000_000;

pub const PAGES: usize = (TARGET_DATA + HEADER_BYTES).div_ceil(azos_arch::PAGE_SIZE);

/// A region for `tid`, one reader and one writer, both held by `tid`.
pub fn create(tid: u32) -> Result<Cap<Shm>, MemObjError> {
    const { assert!(PAGES <= SCATTER_MAX) };
    let cap = memobj_create_cap(tid, PAGES, &MemSpec::anon(MemPerms::ReadWrite))?;
    let undo = |e: MemObjError| {
        let _ = crate::cap_store::with_table(tid, |t| memobj_release_cap(tid, t, cap));
        e
    };
    let r = crate::cap_store::get(tid, cap, CapPerms::RW).map_err(|e| undo(e.into()))?;
    let mut frames = [0usize; SCATTER_MAX];
    let n = memobj_frames_pin(r, &mut frames).map_err(undo)?;
    let started = BytePipe::cap_for(n * azos_arch::PAGE_SIZE)
        // SAFETY: the header page of a region created a moment ago. `init` writes the header only, and `memobj_frames_pin` keeps the frames, also if a sibling thread has found the handle and closed it.
        .and_then(|ring| unsafe { BytePipe::init(frames[0], ring) });
    memobj_frames_unpin(r);
    if started.is_none() {
        return Err(undo(MemObjError::BadArg));
    }
    Ok(cap)
}

struct Bell {
    r: u32,
    base: usize,
}

impl Bell {
    fn key(&self, addr: usize) -> Key {
        Key::Shared { obj: self.r, offset: (addr - self.base) as u32 }
    }
}

impl Sys for Bell {
    fn wait(&self, addr: usize, expected: u32) -> Slept {
        // SAFETY: a word of the pinned region, 4-aligned (the header's words).
        let word = unsafe { &*(addr as *const AtomicU32) };
        let deadline = azos_time::now()
            .saturating_add(azos_abi::time::ns_to_ticks_ceil(RING_WAIT_NS, azos_time::TIMER_FREQ));
        let rc = futex::wait(&|| Some((self.key(addr), word.load(Ordering::Acquire))), &|| false, expected, Some(deadline));
        if rc == -futex::INTERRUPTED { Slept::Interrupted } else { Slept::Again }
    }

    fn wake(&self, addr: usize) {
        let _ = futex::wake_key(self.key(addr), u32::MAX);
        crate::port::port_ring_doorbell(self.r, (addr - self.base) as u32);
    }

    fn me(&self) -> u32 {
        azos_bytepipe::owner_of(azos_sched::tid_domain(azos_sched::current_task_tid()).map_or(0, u64::from))
    }

    fn stopping(&self) -> bool {
        azos_sched::scheduler::current_stop_request().is_some()
    }
}

/// A pipe region for the duration of one call. Frames stay pinned while this lives.
pub struct KPipe {
    bell: Bell,
    pipe: BytePipe,
}

impl KPipe {
    /// Region `r`, already resolved with read and write. `BadArg` if it is no pipe, read-only, longer than [`SCATTER_MAX`] pages, or not in the direct map.
    pub fn open(r: u32) -> Result<KPipe, MemObjError> {
        let mut frames = [0usize; SCATTER_MAX];
        let n = memobj_frames_pin(r, &mut frames)?;
        // SAFETY: the frames are the direct-map pages of a live region, kept by the pin until this view drops.
        let pipe = Scatter::new(azos_arch::PAGE_SIZE, &frames[..n]).and_then(|sc| unsafe { BytePipe::open_scattered(sc) });
        match pipe {
            Some(pipe) => Ok(KPipe { bell: Bell { r, base: frames[0] }, pipe }),
            None => {
                memobj_frames_unpin(r);
                Err(MemObjError::BadArg)
            }
        }
    }

    /// Bytes read, 0 at end of file.
    pub fn read(&self, buf: &mut [u8], nonblock: bool) -> Result<usize, PipeError> {
        self.pipe.read(&self.bell, buf, nonblock)
    }

    /// Kconfig CHAOS point `ipc-send` refuses like a full pipe, before anything is written.
    pub fn write(&self, buf: &[u8], nonblock: bool) -> Result<usize, PipeError> {
        if azos_chaos::fire(azos_chaos::Point::IpcSend) {
            return Err(PipeError::WouldBlock);
        }
        self.pipe.write(&self.bell, buf, nonblock)
    }
}

impl Drop for KPipe {
    fn drop(&mut self) {
        memobj_frames_unpin(self.bell.r);
    }
}
