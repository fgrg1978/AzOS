// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The only code in the image that maps a client's memory. A moved tensor is
//! mapped for the run and released after (`SYS_MO_UNMAP` revokes it too).
//!
//! The blob arena is `SHM_ATTR_VOLATILE`: droppable between calls through
//! `memctl`, held while it is read, so reclaim can take it without writing it
//! out. `Service::resume_blobs` loads it again if it is gone.

use crate::bundles;
use azos_abi::syscall_nr::{SHM_ATTR_VOLATILE, SHM_CREATE_ATTR_SHIFT};
use azos_idl::Cap;
use azos_libsys as sys;
use infsrv::config::{BLOB_BYTES, CONTEXTS};
use infsrv::load::Arena;
use infsrv::broker::Broker;
use infsrv::service::{Blobs, LogObject, Platform, TensorError};
use infsrv::verdict;
use sys::dev::{MemCtlCall, MemCtlClient};

use crate::out::Line;

struct BlobMem {
    cap: Option<u32>,
    /// Droppable (`set_volatile`) and not held again yet.
    droppable: bool,
}

pub struct SysPlatform {
    /// Verdict-log memory object and its size, one pair per context.
    pub logs: [Option<(u32, u32)>; CONTEXTS],
    blobs: BlobMem,
    /// Kernel `memctl` endpoint. None if the row grants none; the arena then stays held and is never taken back.
    memctl: Option<u32>,
    /// Pressure port for this Domain, kept for the life of the program. Last level is `level`: 0 normal, 1 warning, 2 critical.
    pressure: Option<sys::Cap<sys::targets::Port>>,
    level: u8,
}

struct Mapped {
    base: *mut u8,
    len: usize,
}

fn map(cap: u32, need_write: bool) -> Result<Mapped, TensorError> {
    let mut info = [0u8; sys::SHM_INFO_BYTES];
    if sys::shm_acquire_typed(cap, &mut info) < 0 {
        return Err(TensorError::Unmappable);
    }
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    if need_write && info[4] == 0 {
        return Err(TensorError::ReadOnly);
    }
    let va = sys::shm_map_typed(cap);
    if va <= 0 {
        return Err(TensorError::Unmappable);
    }
    Ok(Mapped { base: va as *mut u8, len: pages * sys::PAGE_SIZE })
}

impl Platform for SysPlatform {
    fn now_ns(&self) -> u64 {
        sys::vdso_now_ns()
    }

    fn with_tensors(
        &mut self,
        input: u32,
        output: u32,
        f: &mut dyn FnMut(&[u8], &mut [u8], &dyn Fn() -> u64),
    ) -> Result<(), TensorError> {
        let i = map(input, false);
        let o = if i.is_ok() { map(output, true) } else { Err(TensorError::Unmappable) };
        let r = match (&i, &o) {
            (Ok(i), Ok(o)) => {
                // SAFETY: both regions are mapped until the releases below and are two different regions (the second map of one region fails).
                // A peer that still holds the memory may change it under us. That corrupts its own tensor and nothing else.
                let (inp, outp) = unsafe {
                    (core::slice::from_raw_parts(i.base, i.len), core::slice::from_raw_parts_mut(o.base, o.len))
                };
                f(inp, outp, &sys::vdso_now_ns);
                Ok(())
            }
            (Err(e), _) | (_, Err(e)) => Err(*e),
        };
        // Release returns the mapping and revokes the capability. A cap that was never mapped is closed the same way.
        let _ = sys::shm_release_typed(input);
        let _ = sys::shm_release_typed(output);
        r
    }

    fn drop_cap(&mut self, cap: u32) {
        // A memory object is released with its mapping. Any other kind is closed.
        if sys::shm_release_typed(cap) as i64 == azos_abi::error::Status::CapKind.to_syscall_ret() {
            let _ = sys::close_typed(cap);
        }
    }

    fn log_region(&mut self, slot: usize) -> Option<LogObject> {
        if let Some((cap, bytes)) = *self.logs.get(slot)? {
            return Some(LogObject { cap, bytes, fresh: None });
        }
        let pages = verdict::region_bytes().div_ceil(sys::PAGE_SIZE);
        let cap = sys::shm_create_typed(pages as u64, sys::SHM_RW);
        if cap < 0 {
            return None;
        }
        let va = sys::shm_map_typed(cap as u32);
        if va <= 0 {
            let _ = sys::shm_release_typed(cap as u32);
            return None;
        }
        let bytes = (pages * sys::PAGE_SIZE) as u32;
        self.logs[slot] = Some((cap as u32, bytes));
        // Ours alone so far: nothing else holds the capability. Writable, page-aligned, mapped for the life of the program.
        Some(LogObject { cap: cap as u32, bytes, fresh: Some(va as *mut u8) })
    }

    fn blobs_resume(&mut self) -> Blobs {
        let Some(cap) = self.blobs.cap else { return Blobs::Lost };
        if !self.blobs.droppable {
            return Blobs::Kept;
        }
        self.blobs.droppable = false;
        // `true` means purged while droppable. A failed call says nothing about the bytes, so treat it as lost: drop the object and make another.
        if self.memctl_say(false) == Some(false) {
            return Blobs::Kept;
        }
        self.drop_blobs(cap);
        Blobs::Lost
    }

    fn pressure_rose(&mut self) -> bool {
        let Some(port) = &self.pressure else { return false };
        let mut rose = false;
        while let Ok(Some(event)) = sys::port::poll(port.as_ref()) {
            if let Some(level) = sys::port::pressure_level(&event) {
                rose |= level > self.level;
                self.level = level;
            }
        }
        rose
    }

    fn blobs_park(&mut self, give_back: bool) {
        let Some(cap) = self.blobs.cap else { return };
        if give_back {
            sys::println(b"[infsrv] memory pressure: blob arena given back, the next call loads it again");
            self.drop_blobs(cap);
            return;
        }
        if self.blobs.droppable {
            return;
        }
        match self.memctl_say(true) {
            Some(false) => self.blobs.droppable = true,
            Some(true) => self.drop_blobs(cap),
            // No endpoint, no object, or the call failed. The bytes are unknown, so leave it held. `blobs_resume` drops and remakes it if it was lost.
            None => {}
        }
    }

    fn blobs_rebuild(&mut self, broker: &mut Broker, arena: &mut Arena<'_>) {
        match self.make_blobs() {
            Some(buf) => {
                arena.reset(buf);
                bundles::load_all(broker, arena);
                Line::new(b"[infsrv] blob arena rebuilt: ").num((BLOB_BYTES - arena.free()) as u64).push(b" of ")
                    .num(BLOB_BYTES as u64).push(b" bytes used").print();
            }
            None => sys::println(b"[infsrv] blob arena: no memory object, no model until one can be made"),
        }
    }
}

impl SysPlatform {
    /// Ask the kernel to report when this Domain's frame budget runs short (`PORT_SRC_PRESSURE`).
    /// A build without reclaim refuses the bind. The service still runs; only the system's own purge gives the arena back.
    pub fn watch_pressure(&mut self) {
        if let Ok(port) = sys::port::create() {
            if sys::port::bind(port.as_ref(), sys::port::Source::Pressure, 0).is_ok() {
                self.pressure = Some(port);
            }
        }
    }

    /// `set_volatile` or `set_nonvolatile`. `Some` says whether the object was purged.
    /// `None` if there is no endpoint, no object, or the call failed.
    fn memctl_say(&self, volatile: bool) -> Option<bool> {
        let ep = self.memctl?;
        let mem = Cap::<sys::dev::memctl::VolatileMem>::from_raw(self.blobs.cap?);
        let mut c = MemCtlClient::new(sys::dev::Ep(ep));
        sys::dev::value(if volatile { c.set_volatile(mem) } else { c.set_nonvolatile(mem) }).ok()
    }

    /// Give the object back. The mapping goes with it.
    fn drop_blobs(&mut self, cap: u32) {
        let _ = sys::shm_release_typed(cap);
        self.blobs = BlobMem { cap: None, droppable: false };
    }

    /// A new zeroed arena in a volatile memory object, mapped. `None` if the row has no frames for it, or the map fails.
    /// Created held. `blobs_resume` and `blobs_park` mark it droppable after the first call.
    pub fn make_blobs(&mut self) -> Option<&'static mut [u8]> {
        let pages = BLOB_BYTES.div_ceil(sys::PAGE_SIZE);
        let cap = sys::shm_create_typed(pages as u64, sys::SHM_RW | SHM_ATTR_VOLATILE << SHM_CREATE_ATTR_SHIFT);
        if cap < 0 {
            return None;
        }
        let va = sys::shm_map_typed(cap as u32);
        if va <= 0 {
            let _ = sys::shm_release_typed(cap as u32);
            return None;
        }
        self.blobs = BlobMem { cap: Some(cap as u32), droppable: false };
        // SAFETY: `BLOB_BYTES <= pages * PAGE_SIZE` bytes at `va` are mapped writable and are ours alone: nothing else holds the capability.
        // The mapping goes only when `drop_blobs` releases the object, which `Service::resume_blobs` follows with `Arena::reset` before any read of the arena, and a volatile object that reclaim took is unmapped by the kernel the same way: `blobs_resume` finds it out (`true`) before the next call reads the slice.
        Some(unsafe { core::slice::from_raw_parts_mut(va as *mut u8, BLOB_BYTES) })
    }
}

/// No verdict log yet. Each context gets one on its first `log` (`Platform::log_region`).
pub fn platform() -> SysPlatform {
    SysPlatform {
        logs: [None; CONTEXTS],
        blobs: BlobMem { cap: None, droppable: false },
        memctl: sys::dev::lookup(sys::dev::key::MEMCTL, 0),
        pressure: None,
        level: 0,
    }
}
