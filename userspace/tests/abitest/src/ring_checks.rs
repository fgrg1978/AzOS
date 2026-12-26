// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

/// The private gate disk supplies a one-byte file for the ring reads.
pub(super) fn run() -> bool {
    let Ok(file) = sys::fs::open_root(b"/fat/RING.TST\0", sys::OpenFlags::READ) else { return false };
    expect_true(b"worker releases closed ring", (0..16).all(|_| close_busy(file.as_ref())));
    let pid = spawn_child(&[b"sqpoll"]);
    expect_true(b"spawned row starts poller", pid > 0 && reap_by_tid(pid) == (pid, 0));
    expect_true(b"registered buffer reads marker", fixed_read(file.as_ref()));
    true
}

fn fixed_read(file: sys::CapRef<'_, sys::targets::File>) -> bool {
    use sys::ring::{self, Buf};
    let Ok(r) = ring::setup() else { return false };
    let Ok((shm, va)) = sys::mem::create_mapped(1, sys::SHM_RW) else { return false };
    let good = (|| {
        let place = r.put_place(0, azos_abi::fs::Place::At(0))?;
        let dst = Buf::Fixed { slot: 0, off: 1, len: 1 };
        if !(r.register(shm.as_ref(), 0, 3, 0, 1) && r.read(file, place, dst, 2) && r.unregister(0, 3)) {
            return None;
        }
        ring::enter(&r).ok()?;
        let mut deadline = Deadline::in_ms(5_000);
        while r.ready() < 3 {
            if deadline.expired() { return None; }
            sys::yield_now();
        }
        for (tag, count) in [(1, 0), (2, 1), (3, 0)] {
            let c = r.pop()?;
            if c.tag() != tag || c.result() != Ok(count) || c.refused() { return None; }
        }
        // SAFETY: the mapped page is live and the read completed before the unregister.
        let bytes = unsafe { va.as_ptr().cast::<[u8; 3]>().read_volatile() };
        Some(bytes == [0, b'B', 0])
    })();
    drop(r);
    let released = sys::mem::release(shm).is_ok();
    good == Some(true) && released
}

/// The worker publishes each completion while it still owns the batch.
fn close_busy(file: sys::CapRef<'_, sys::targets::File>) -> bool {
    use sys::ring::{self, Buf};
    let Ok(r) = ring::setup() else { return false };
    let Some(place) = r.put_place(0, azos_abi::fs::Place::At(0)) else { return false };
    for _ in 0..r.room() {
        if !r.read(file, place, Buf::Data { off: 8, len: 1 }, 1) { return false; }
    }
    if ring::enter(&r) != Ok(0) { return false; }
    let mut deadline = Deadline::in_ms(5_000);
    while r.ready() == 0 {
        if deadline.expired() { return false; }
        core::hint::spin_loop();
    }
    let read = r.pop().is_some_and(|c| c.tag() == 1 && c.result() == Ok(1));
    read && ring::destroy(r).is_ok()
}
