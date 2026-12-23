// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kconfig `PMM_PAGE_OWNER`: the Domain that allocated a frame (the descriptor's `owner`) and the call site (a `u32` side table after the descriptors). A free leaves both: a free frame's owner is its last one.
//! A site is the hash of its file, line and column, so a record names the same site on every boot; the table that turns a hash back into a location lives only in RAM.

use core::fmt;
use core::panic::Location;

use crate::frame::FrameTable;

/// What a descriptor holds. When `live` is false the frame is free and this is its last owner, not a current one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub site: u32,
    pub domain: u32,
    pub live: bool,
}

impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match resolve(self.site) {
            Some(l) => write!(f, "{}:{}:{}", l.file(), l.line(), l.column())?,
            None => write!(f, "site {:#x}", self.site)?,
        }
        write!(f, " domain {:#x}", self.domain)?;
        if self.live { Ok(()) } else { write!(f, " (freed since)") }
    }
}

/// ` (allocated at <site> domain <key>)` or ` (last allocated at <site> domain <key> (freed since))`, or nothing without an owner.
pub struct AllocatedBy(pub Option<Owner>);

impl fmt::Display for AllocatedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.map_or(Ok(()), |o| write!(f, " ({}allocated at {o})", if o.live { "" } else { "last " }))
    }
}

/// Never 0, which is a free frame.
pub fn site_id(loc: &Location<'_>) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for b in loc.file().bytes().chain(loc.line().to_le_bytes()).chain(loc.column().to_le_bytes()) {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    h.max(1)
}

#[cfg(feature = "page-owner")]
pub use on::*;
#[cfg(not(feature = "page-owner"))]
pub use off::*;

#[cfg(feature = "page-owner")]
mod on {
    use core::ptr::null_mut;
    use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

    use super::*;
    use crate::frame::F_ALLOCATED;

    /// Call sites kept for [`resolve`]; a site past it is still stamped, only unresolvable.
    const SITES: usize = 512;
    const PROBES: usize = 8;

    static LOCS: [AtomicPtr<Location<'static>>; SITES] = [const { AtomicPtr::new(null_mut()) }; SITES];
    static IDS: [AtomicU32; SITES] = [const { AtomicU32::new(0) }; SITES];

    /// One site hash per managed frame, in the descriptor array's allocation (`frame::table_bytes`).
    static TABLE: AtomicPtr<AtomicU32> = AtomicPtr::new(null_mut());
    static FRAMES: AtomicUsize = AtomicUsize::new(0);

    /// The table of `count` frames, zeroed.
    ///
    /// # Safety
    /// `table` points at `count` words of RAM nothing else uses for as long as this table is bound.
    pub(crate) unsafe fn bind(table: *mut u32, count: usize) {
        // SAFETY: the caller's contract.
        unsafe { table.write_bytes(0, count) };
        FRAMES.store(count, Ordering::Relaxed);
        TABLE.store(table.cast(), Ordering::Release);
    }

    pub(crate) fn unbind() {
        TABLE.store(null_mut(), Ordering::Release);
        FRAMES.store(0, Ordering::Relaxed);
    }

    fn site_of(i: usize) -> Option<&'static AtomicU32> {
        let table = TABLE.load(Ordering::Acquire);
        // SAFETY: `bind` published `FRAMES` words at `table` before the pointer, and they stay until the next `unbind`.
        (i < FRAMES.load(Ordering::Relaxed)).then(|| unsafe { &*table.add(i) })
    }

    azos_common::ro_hook! {
        /// The Domain key of the calling task, `0` for none.
        static OWNER_HOOK: fn() -> u32;
    }

    /// Boot, once. Without it every frame's Domain is `0`.
    pub fn set_owner_hook(f: fn() -> u32) {
        OWNER_HOOK.set(f);
    }

    fn intern(loc: &'static Location<'static>) -> u32 {
        let p = loc as *const Location<'static> as *mut Location<'static>;
        let first = ((p as usize) >> 3).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40;
        for probe in 0..PROBES {
            let i = (first + probe) % SITES;
            let at = LOCS[i].load(Ordering::Acquire);
            if at == p {
                match IDS[i].load(Ordering::Acquire) {
                    0 => break,
                    id => return id,
                }
            }
            if at.is_null() && LOCS[i].compare_exchange(null_mut(), p, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                let id = site_id(loc);
                IDS[i].store(id, Ordering::Release);
                return id;
            }
        }
        site_id(loc)
    }

    /// `n` frames from `i0` were just taken, for the caller of the allocator.
    #[track_caller]
    #[inline]
    pub(crate) fn stamp(t: &FrameTable, i0: usize, n: usize) {
        if cfg!(feature = "page-owner-unrecorded-canary") {
            return;
        }
        let site = intern(Location::caller());
        let domain = OWNER_HOOK.get_relaxed().map_or(0, |f| f());
        for i in i0..i0 + n {
            t.at(i).owner.store(domain, Ordering::Relaxed);
            if let Some(s) = site_of(i) {
                s.store(site, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn of(t: &FrameTable, i: usize) -> Option<Owner> {
        let site = site_of(i)?.load(Ordering::Relaxed);
        // Canary `page-owner-live-canary`: a free frame's last owner is reported as its current one.
        let live = t.at(i).state() & F_ALLOCATED != 0 || cfg!(feature = "page-owner-live-canary");
        (site != 0).then(|| Owner { site, domain: t.at(i).owner.load(Ordering::Relaxed), live })
    }

    /// `None` for a site the table never held.
    pub fn resolve(site: u32) -> Option<&'static Location<'static>> {
        (0..SITES).find_map(|i| {
            let p = LOCS[i].load(Ordering::Acquire);
            // SAFETY: a stored pointer came from a `&'static Location` in `intern`.
            let loc = unsafe { p.as_ref()? };
            (IDS[i].load(Ordering::Acquire) == site).then_some(loc)
        })
    }
}

#[cfg(not(feature = "page-owner"))]
mod off {
    use super::*;

    #[inline(always)]
    pub(crate) fn stamp(_: &FrameTable, _: usize, _: usize) {}
    #[inline(always)]
    pub(crate) unsafe fn bind(_: *mut u32, _: usize) {}
    #[inline(always)]
    pub(crate) fn unbind() {}
    #[inline(always)]
    pub(crate) fn of(_: &FrameTable, _: usize) -> Option<Owner> { None }
    pub fn resolve(_: u32) -> Option<&'static Location<'static>> { None }
}
