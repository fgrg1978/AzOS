// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase W: a revoke that takes a write mapping from another process tells it first, and waits a short time for its unmap
//! (Kconfig `MM_WRITE_REVOKE_NOTICE_MS`, crates/core/syscall/src/caps.rs `notice_writers`).
//!
//! Twice, with a borrower that unmaps when told and one that does not. The borrower maps the lent region writable and watches
//! it on a port; the lender revokes, and both say when on the uptime clock. The first borrower unmaps inside the notice, and the
//! revoke returns after that unmap. The second keeps its mapping: the revoke takes the whole notice, then ends the mapping, and a
//! store after it ends the borrower. With the option 0 nobody is told and nobody waits.
//!
//! Canary: boot argument `canary=write-notice-skip` (the revoke tells nobody): the notice checks fail.

use super::*;
use azos_abi::call_error::MemError;
use azos_abi::exit_note::code::FAULT_ACCESS;
use azos_abi::syscall_nr::PORT_EVENT_SOURCE_GONE;
use core::sync::atomic::Ordering;
use sys::caps::Revoked;
use sys::targets::Shm;
use sys::Cap;

const LEND: u64 = 0x0057_0000;
const REVOKED: u64 = 0x0057_0001;
const NOTICE_MS: u32 = azos_limits::MM_WRITE_REVOKE_NOTICE_MS as u32;
const KEY: u64 = 0x57;
const WORD: u32 = 0x5EED_5678;
/// The borrower's bits.
const MAPPED: u32 = 1;
const TOLD: u32 = 2;
const UNMAPPED: u32 = 4;
const DONE: u32 = 8;
/// Exit code of a borrower whose store after the revoke was served.
const SURVIVED: i32 = 9;
const REVOKE_RETRIES: usize = 8;
const TAGS: [u8; 5] = [TAG_W_SRV, TAG_W, TAG_W_UNMAP, TAG_W_START, TAG_W_END];

fn now_ms() -> u32 {
    (sys::uptime() as isize / ticks_per_ms()) as u32
}

fn borrower(keeps: bool) -> ! {
    let _ep = peers::open_server(TAG_W_SRV);
    let Ok(port) = sys::port::create() else { sys::exit(3) };
    let mut seen = 0;
    let mut lent: Option<(Cap<Shm>, Page)> = None;
    revoke::serve_one(1, |req| {
        let Some(shm) = req.caps[0].handle_word().and_then(Cap::<Shm>::from_raw).filter(|_| req.words[0] == LEND && req.n_caps == 1) else { return };
        let Ok(at) = sys::mem::map(&shm) else { return };
        if sys::port::bind(port.as_ref(), sys::port::Source::Object(shm.as_ref()), KEY).is_ok() {
            seen |= MAPPED;
        }
        lent = Some((shm, Page(at.as_ptr() as usize)));
    });
    let deadline = ms_deadline(WAIT_MS / 4);
    while seen & MAPPED != 0 && seen & TOLD == 0 && (sys::uptime() as isize) < deadline {
        match sys::port::poll(port.as_ref()) {
            Ok(Some(ev)) if ev.key == KEY && ev.source_type == PORT_EVENT_SOURCE_GONE && ev.code == sys::Status::Revoked as u16 => seen |= TOLD,
            Ok(Some(_)) => {}
            _ => sys::sleep(1),
        }
    }
    let mut kept = None;
    if let Some((shm, page)) = lent {
        if keeps || seen & TOLD == 0 {
            kept = Some((shm, page));
        } else {
            // The time before the call: the revoke may return as soon as the mapping goes, ahead of the rest of the release,
            // which then finds its handle taken.
            let at = now_ms();
            if matches!(sys::mem::release(shm), Ok(()) | Err(MemError::Cap(CapError::Stale))) {
                seen |= UNMAPPED;
                post(TAG_W_UNMAP, at);
            }
        }
    }
    revoke::serve_one(0, |req| {
        if req.words[0] == REVOKED {
            seen |= DONE;
        }
    });
    post(TAG_W, seen);
    if let Some((_shm, page)) = kept.filter(|_| keeps && seen & DONE != 0) {
        // The fault of this store is what the phase looks for.
        page.word(0).store(0, Ordering::SeqCst);
        sys::exit(if page.word(0).load(Ordering::SeqCst) == 0 { SURVIVED } else { SURVIVED + 1 });
    }
    sys::exit(0)
}

pub(super) fn unmapper() -> ! {
    borrower(false)
}

pub(super) fn keeper() -> ! {
    borrower(true)
}

pub(super) fn lender() -> ! {
    let ep = peer();
    let Ok((mut shm, base)) = sys::mem::create_mapped(1, sys::SHM_RW) else { sys::exit(4) };
    Page(base.as_ptr() as usize).word(0).store(WORD, Ordering::Release);
    if sys::ipc::call_sharing(ep.as_ref(), [LEND, 0, 0, 0], shm.as_ref()).is_err() {
        sys::exit(5);
    }
    let start = now_ms();
    let mut revoked = sys::caps::revoke(&mut shm);
    for _ in 0..REVOKE_RETRIES {
        if revoked != Ok(Revoked::Pending) {
            break;
        }
        revoked = sys::caps::revoke(&mut shm);
    }
    let end = now_ms();
    post(TAG_W_START, start);
    post(TAG_W_END, end);
    let mut msg = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    msg.words[0] = if revoked == Ok(Revoked::Done) { REVOKED } else { 0 };
    let _ = sys::ipc::call_msg(ep.as_ref(), &mut msg);
    sys::exit(0)
}

/// The names of one run's checks: the borrower that unmaps, then the one that keeps its mapping.
struct Names {
    start: &'static [u8],
    lender: &'static [u8],
    told: &'static [u8],
    done: &'static [u8],
    ended: &'static [u8],
    lender_done: &'static [u8],
}

const UNMAPS: Names = Names {
    start: b"W/start the borrower that unmaps",
    lender: b"W/start the lender of the borrower that unmaps",
    told: b"W/the borrower that unmaps is told as the build says",
    done: b"W/the revoke over the unmapped region is done",
    ended: b"W/the borrower that unmapped ends on its own",
    lender_done: b"W/the lender of the borrower that unmaps ends on its own",
};
const KEEPS: Names = Names {
    start: b"W/start the borrower that keeps its mapping",
    lender: b"W/start the lender of the borrower that keeps",
    told: b"W/the borrower that keeps its mapping is told as the build says",
    done: b"W/the revoke over the kept mapping is done",
    ended: b"W/a store after the revoke ends the borrower that kept its mapping [fault]",
    lender_done: b"W/the lender of the borrower that keeps ends on its own",
};

fn run(keeps: bool) {
    let n = if keeps { &KEEPS } else { &UNMAPS };
    for tag in TAGS {
        MSEEN[tag as usize].store(false, Ordering::Relaxed);
    }
    let role = if keeps { ROLE_W_KEEPS } else { ROLE_W_UNMAPS };
    let Some((borrower, call)) = server(n.start, role, TAG_W_SRV) else { return };
    let Some(lender) = client(n.lender, ROLE_W_LENDER, &[], call) else { return };
    let seen = wait_tag(TAG_W, WAIT_MS);
    let ms = |tag| wait_tag(tag, WAIT_MS).map_or(-1, |v| v as isize);
    let (start, end) = (ms(TAG_W_START), ms(TAG_W_END));
    let unmap = if keeps { -1 } else { ms(TAG_W_UNMAP) };
    let rc = seen.map_or(-1, |s| s as isize);
    let mut l = Line::new();
    l.s(b"[IPCTEST] W: revoke from ").i(start).s(b" to ").i(end).s(b" ms, unmap at ").i(unmap).s(b" ms, notice ").i(NOTICE_MS as isize).s(b" ms");
    l.flush();
    let notice = NOTICE_MS != 0;
    expect_true(n.told, seen.is_some_and(|s| s & MAPPED != 0 && (s & TOLD != 0) == notice), rc);
    expect_true(n.done, seen.is_some_and(|s| s & DONE != 0), rc);
    let waited = end - start;
    if !notice {
        expect_true(b"W/with no notice the revoke does not wait for it", start >= 0 && waited < WAIT_MS as isize, waited);
    } else if keeps {
        // The uptime is read in whole milliseconds on both sides of the kernel's wait.
        expect_true(b"W/the revoke waits the whole notice for a mapping that stays", start >= 0 && waited + 1 >= NOTICE_MS as isize, waited);
    } else {
        expect_true(b"W/the borrower unmaps inside the notice", unmap >= start && start >= 0 && unmap - start < NOTICE_MS as isize, unmap - start);
        expect_true(b"W/the revoke goes on after the unmap, before the notice ends", end >= unmap && unmap >= 0 && waited < NOTICE_MS as isize, end - unmap);
    }
    let want = if keeps { FAULT_ACCESS as isize } else { 0 };
    expect_eq(n.ended, borrower.end(WAIT_MS).map_or(-1, |c| c as isize), want);
    lender.expect_done(n.lender_done);
}

// covers: SYS_CAP_REVOKE good
pub(super) fn phase() {
    sys::println(b"[IPCTEST] W: a revoke that takes a write mapping tells its holder and waits for its unmap");
    run(false);
    run(true);
}
