// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `INPUTD.ELF`, the AzOS input server. Ring 3. The topology row is the whole
//! authority: `endpoint.input` with `READ` (this process serves it), the call
//! right and `transfer` (warrants are derived from it), `MemObj input.events`
//! (drivers' region, read-write; the server moves the tail) and `MemObj
//! input.focus` (focus page, read-write, this row's alone). It serves `Input`
//! and delivers the stream only to the focus holder (`focus.rs`).
//!
//! One thread, one port (`azos_srv`). Calls on `endpoint.input` and the stream
//! doorbell share a wait. Before the wait, the stream is drained into the
//! holder's ring. If nothing is queued, a sleep is announced on the consumer
//! flag. A driver's push that finds the flag wakes the head word (kernel futex
//! wake on the region, from the interrupt arm) and rings the port. With no
//! holder the keyboard is the console's: drivers type into it, and the
//! terminal drains the first ring. A holder makes the drivers give the console
//! nothing. This program writes the focus word, never reads console bytes,
//! never claims console input, and does not touch the first ring.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod focus;

use azos_devif::input::{EventRing, InputIdl, TrustedPage, RING_PAGES, RING_SLOTS};
use azos_idl::MsgDesc;
use azos_input_wire::event::{FOCUS_BYTES, FOCUS_OFFSET, REGION_TOTAL, STREAM_CAP, STREAM_DROPS_OFFSET, STREAM_OFFSET};
use azos_libsys as sys;
use azos_rings::region::{RingSleep, RingStep, SpscRing, RING_HEAD};
use azos_srv::sys::Port;
use azos_srv::{Handler, Idle, Server, State};
use core::sync::atomic::{AtomicU32, Ordering};
use focus::{Host, Ring, Service};

/// Warrants are derived from this call right. It can be lent (`DUP` and `TRANSFER`) because `transfer = true`.
const SOURCE_RIGHTS: u8 = azos_abi::cap::CapPerms::WRITE.union(azos_abi::cap::CapPerms::DELEGATE).bits();

struct Sys {
    region: usize,
    /// Focus word's page. This row's alone.
    focus: usize,
    /// Trusted-path page: its capability, and where that page is mapped.
    page: u32,
    page_base: usize,
    /// Call right on this endpoint. Warrants are derived from it.
    source: u32,
}

impl Sys {
    fn stream(&self) -> SpscRing {
        SpscRing { base: self.region + STREAM_OFFSET, cap: STREAM_CAP }
    }

    fn word(base: usize, off: usize) -> &'static AtomicU32 {
        // SAFETY: `open_region` checked each mapping covers its words
        // (`REGION_TOTAL`, `FOCUS_BYTES`). Both stay mapped for the program's life.
        unsafe { &*((base + off) as *const AtomicU32) }
    }
}

impl Host for Sys {
    fn pop(&mut self) -> Option<u64> {
        match self.stream().try_pop() {
            (RingStep::Blocked, _) => None,
            (_, w) => Some(w),
        }
    }

    fn stream_drops(&mut self) -> u32 {
        Self::word(self.region, STREAM_DROPS_OFFSET).load(Ordering::Acquire)
    }

    fn now_ns(&mut self) -> u64 {
        sys::vdso_now_ns()
    }

    fn make_ring(&mut self) -> Option<Ring> {
        let (handle, base) = make_region(RING_PAGES)?;
        SpscRing { base, cap: RING_SLOTS }.init();
        Some(Ring { handle, base })
    }

    fn push(&mut self, ring: &Ring, word: u64) -> bool {
        match (SpscRing { base: ring.base, cap: RING_SLOTS }).try_push(word) {
            RingStep::Blocked => {
                EventRing::drop_one(ring.base);
                false
            }
            // The holder polls and never announces a sleep.
            _ => true,
        }
    }

    fn close_ring(&mut self, ring: &Ring) {
        EventRing::close(ring.base);
    }

    fn revoke_ring(&mut self, ring: &Ring) {
        // Revoke takes the holder's copy with every derived copy, as a warrant's does.
        // While any copy lives the ring stays charged to this Domain, so a kept copy
        // must not outlive the grant. The handle given back is the replacement.
        let left = match sys::Cap::<sys::targets::Shm>::from_raw(ring.handle) {
            Some(mut c) => {
                let _ = sys::caps::revoke(&mut c);
                c.into_raw()
            }
            None => ring.handle,
        };
        let _ = sys::shm_release_typed(left);
    }

    fn derive_warrant(&mut self, generation: u32) -> Option<u32> {
        let h = sys::endpoint_derive(self.source, SOURCE_RIGHTS, azos_devif::input::warrant_badge(generation), 0, &[]);
        (h > 0).then_some(h as u32)
    }

    fn revoke(&mut self, warrant: u32) {
        // Every derived copy is gone, including the holder's. The replacement is dropped, which closes it.
        if let Some(mut w) = sys::Cap::<sys::targets::Endpoint>::from_raw(warrant) {
            let _ = sys::caps::revoke(&mut w);
        }
    }

    fn trusted_page(&mut self) -> Option<u32> {
        Some(self.page)
    }

    fn note_sak(&mut self, now_ns: u64) {
        TrustedPage::record(self.page_base, now_ns);
    }

    fn set_focus(&mut self, generation: u32) {
        Self::word(self.focus, FOCUS_OFFSET).store(generation, Ordering::Release);
    }

    fn log(&mut self, line: &[u8]) {
        let _ = sys::console_write(sys::STDOUT, line);
    }
}

fn make_region(pages: u64) -> Option<(u32, usize)> {
    let cap = sys::shm_create_typed(pages, sys::SHM_RW);
    if cap <= 0 {
        return None;
    }
    let va = sys::shm_map_typed(cap as u32);
    if va <= 0 {
        let _ = sys::shm_release_typed(cap as u32);
        return None;
    }
    Some((cap as u32, va as usize))
}

/// Kernel-owned region granted under `key` (`MemObj input.events` or `MemObj input.focus`).
fn open_region(key: u32, bytes: usize) -> Option<(u32, usize)> {
    let cap = sys::cap_lookup(sys::ty::SHM.raw(), key);
    if cap < 0 {
        return None;
    }
    let mut info = [0u8; sys::SHM_INFO_BYTES];
    if sys::shm_acquire_typed(cap as u32, &mut info) < 0 {
        return None;
    }
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    let va = sys::shm_map_typed(cap as u32);
    (va > 0 && pages * sys::PAGE_SIZE >= bytes).then_some((cap as u32, va as usize))
}

/// This row's endpoint. `READ` is the serving half. A warrant needs the call right and the right to lend it.
fn find_source() -> Option<u32> {
    use azos_abi::cap::CapPerms;
    let want = CapPerms::WRITE.union(CapPerms::DELEGATE).bits();
    // The only endpoint this row holds, at any pool index.
    (0..azos_limits::IPC_ENDPOINTS as u32).find_map(|i| {
        let h = sys::cap_lookup(sys::ty::ENDPOINT.raw(), i);
        if h <= 0 {
            return None;
        }
        let info = sys::cap_info(h as u32).ok()?;
        (info.rights & want == want && info.badge == 0).then_some(h as u32)
    })
}

const CALLS: u64 = 1;
const STREAM: u64 = 2;

struct Input {
    svc: Service<Sys>,
    stream: SpscRing,
}

impl Handler<Port> for Input {
    fn call(&mut self, _port: &mut Port, _handle: u64, req: &MsgDesc, rep: &mut MsgDesc) {
        // Badge of the capability the call came through: the row's, or a warrant's. 0 when the call carried none.
        self.svc.caller = if req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 { req.badge as u32 } else { 0 };
        let _ = InputIdl::dispatch(&mut self.svc, req, rep);
    }

    /// Deliver what the stream holds. If it is empty, announce the sleep the
    /// doorbell ends, taking an event that arrived in between first. The ring
    /// library's backstop bounds a wake that went astray.
    fn idle(&mut self, _port: &mut Port) -> Idle {
        self.stream.consumer_woke();
        if self.svc.pump() {
            // A batch was taken and more may wait. Let a call in, then look again.
            return Idle::Busy;
        }
        match self.stream.consumer_sleep() {
            RingSleep::Wait { .. } => Idle::Until(sys::vdso_now_ns().saturating_add(sys::RING_WAIT_NS)),
            RingSleep::Retry => Idle::Busy,
        }
    }
}

static INPUT: State<Input> = State::new();

fn log(line: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, line);
}

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let Some((events, region)) = open_region(azos_abi::cap::SHM_INPUT_EVENTS, REGION_TOTAL) else {
        log(b"[inputd] no input event region in this row (no keyboard or mouse driver): nothing to serve\n");
        sys::exit(0);
    };
    // No focus word, so the drivers cannot be told who holds the keyboard and the console keeps it. A grant would lend a ring nothing is routed to.
    let Some((_, focus)) = open_region(azos_abi::cap::SHM_INPUT_FOCUS, FOCUS_BYTES) else {
        log(b"[inputd] the row grants no focus word (MemObj input.focus): the console keeps the keyboard\n");
        sys::exit(1);
    };
    let Some(source) = find_source() else {
        log(b"[inputd] the row grants no call right to lend on endpoint.input\n");
        sys::exit(1);
    };
    let Some((page, page_base)) = make_region(1) else {
        log(b"[inputd] no memory object for the trusted-path page\n");
        sys::exit(1);
    };
    let mut svc = Service::new(Sys { region, focus, page, page_base, source }, azos_limits::COMPOSITOR, azos_limits::INPUTD_FOCUS_HOLD_MS as u32);
    svc.attach();
    let Ok(port) = Port::create() else {
        log(b"[inputd] no event port\n");
        sys::exit(1);
    };
    if !sys::CapRef::from_raw(source).is_some_and(|ep| port.bind_calls(ep, CALLS).is_ok()) {
        log(b"[inputd] the calls on endpoint.input reach no port\n");
        sys::exit(1);
    }
    let bell = sys::CapRef::from_raw(events);
    if !bell.is_some_and(|r| port.bind_doorbell(r, (STREAM_OFFSET + RING_HEAD) as u32, STREAM).is_ok()) {
        log(b"[inputd] the stream's doorbell reaches no port: nothing is delivered\n");
        sys::exit(1);
    }
    let stream = SpscRing { base: region + STREAM_OFFSET, cap: STREAM_CAP };
    // SAFETY: once, on the only thread.
    let input = unsafe { INPUT.install(Input { svc, stream }) };
    log(b"[inputd] AzOS input server (Input on endpoint.input)\n");
    Server::new(port).run(input)
}
