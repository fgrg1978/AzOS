// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase `lent`: one region mapped by the parent and three children, which count in it. The round then revokes what it
//! lent, or lets go of its own handle first, or tells the children to end.
//!
//! Canary: boot argument `canary=shm-revoke-skip` (the unmap of a revoked share does nothing): a child reads the word the
//! parent writes after the revoke answered.

use super::*;
use azos_abi::exit_note::code::FAULT_ACCESS;
use core::ptr::NonNull;
use sys::caps::Revoked;

const PAGES: u64 = 4;
const KIDS: usize = 3;
/// What word 0 tells the children; nothing while it is 0.
const REVOKED: u32 = 1;
const END: u32 = 2;
/// Counts a child makes when nobody will tell it to end.
const ALONE: u32 = 50_000;
/// A child told to count [`ALONE`] and end.
const F_ALONE: u64 = 1 << 8;

/// The region of [`PAGES`] pages behind `shm`, with its one mapping here.
struct Lent<C> {
    shm: C,
    base: NonNull<u8>,
}

impl<C> Lent<C> {
    /// Word 0 and the count of each child, each in a page of its own.
    fn words(&self) -> (&AtomicU32, [&AtomicU32; KIDS]) {
        let page = sys::page_size();
        // SAFETY: mapped until `shm` is given up, which takes this value. After a revoke a touch ends the process, which is
        // what the parent looks for.
        let map = unsafe { sys::SharedMap::from_mapping(self.base.as_ptr() as usize, PAGES as usize * page) };
        let word = |i: usize| match map.and_then(|m| m.cells::<AtomicU32>(i * page, 1)) {
            Some([word]) => word,
            _ => bad(b"FAIL lent: a page is missing", &[(b"page", i as u64)]),
        };
        (word(0), core::array::from_fn(|i| word(1 + i)))
    }
}

pub fn share(shm: Option<CapRef<'static, Shm>>, how: u64) -> ! {
    let Some(shm) = shm else { bad(b"FAIL lent: no region came", &[]) };
    let lent = match sys::mem::map(shm) {
        Ok(base) => Lent { shm, base },
        Err(e) => bad(b"FAIL lent: no mapping", &[(b"rc", e.code() as u64)]),
    };
    let (tell, counts) = lent.words();
    let count = counts[(how & 0xff) as usize];
    let mut n = 0u32;
    loop {
        match tell.load(Ordering::SeqCst) {
            REVOKED => bad(b"FAIL lent: read after the revoke", &[(b"count", u64::from(n))]),
            END => sys::exit(GOOD),
            _ => {}
        }
        let was = count.load(Ordering::Relaxed);
        if was != n {
            bad(b"FAIL lent: a store was lost", &[(b"got", u64::from(was)), (b"want", u64::from(n))]);
        }
        n += 1;
        count.store(n, Ordering::Release);
        if how & F_ALONE != 0 && n == ALONE {
            sys::exit(GOOD);
        }
    }
}

// covers: SYS_CAP_REVOKE good race
pub fn round(seeds: &mut Rng, _ms: u64) -> bool {
    let Ok(mut lent) = sys::mem::create_mapped(PAGES, sys::SHM_RW).map(|(shm, base)| Lent { shm, base }) else {
        say(b"FAIL lent: no region", &[]);
        return false;
    };
    let way = seeds.below(4);
    let flag = if way == 0 { F_ALONE } else { 0 };
    let kids: [_; KIDS] = core::array::from_fn(|i| start_timed(b"share", i as u64 | flag, 0, Some(&lent.shm)));
    if let Some(e) = kids.iter().find_map(|k| k.as_ref().err()) {
        say(b"FAIL lent: no child", &[(b"rc", e.code() as u64)]);
        lent.words().0.store(END, Ordering::SeqCst);
        return false;
    }
    if way == 0 {
        // The last handles are the children's.
        let mut good = sys::mem::release(lent.shm).is_ok();
        for k in kids.iter().flatten() {
            good &= reap(k, PATIENCE_MS) == Some(GOOD);
        }
        if !good {
            say(b"FAIL lent: a region died before its last holder", &[]);
        }
        return good;
    }
    let running = until(PATIENCE_MS, || lent.words().1.iter().all(|c| c.load(Ordering::Acquire) > 100));
    sys::sleep(seeds.below(3));
    let (mut good, want) = if way == 1 {
        lent.words().0.store(END, Ordering::SeqCst);
        (running, GOOD)
    } else {
        let mut said = sys::caps::revoke(&mut lent.shm);
        let done = until(PATIENCE_MS, || {
            if said == Ok(Revoked::Pending) {
                said = sys::caps::revoke(&mut lent.shm);
            }
            said != Ok(Revoked::Pending)
        }) && said == Ok(Revoked::Done);
        let (tell, counts) = lent.words();
        let seen = counts.map(|c| c.load(Ordering::SeqCst));
        tell.store(REVOKED, Ordering::SeqCst);
        sys::sleep(5);
        let still = counts.map(|c| c.load(Ordering::SeqCst)) == seen;
        if !done || !still {
            say(b"FAIL lent: a store after the revoke", &[(b"revoked", u64::from(done)), (b"still", u64::from(still))]);
        }
        (running && done && still, FAULT_ACCESS)
    };
    for k in kids.iter().flatten() {
        let end = reap(k, PATIENCE_MS);
        if end != Some(want) {
            say(b"FAIL lent: exit", &[(b"got", end.map_or(u64::MAX, |c| c as u32 as u64)), (b"want", want as u32 as u64)]);
            good = false;
        }
    }
    good & sys::mem::release(lent.shm).is_ok()
}
