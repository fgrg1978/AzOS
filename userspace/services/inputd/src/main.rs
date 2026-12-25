// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `INPUTD.ELF`, the AzOS input server. Ring 3. The topology row is the whole
//! authority: `endpoint.input` with `READ` (this process serves it), the call
//! right and `transfer` (warrants are derived from it) and `MemObj
//! input.focus` (focus page, read-write, this row's alone: the focus word and
//! the drivers' stream ring, which the server drains and the terminal server
//! never maps). It serves `Input` and delivers the stream only to the focus
//! holder (`focus.rs`, `stream.rs`).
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
mod stream;

use azos_devif::input::{EventRing, InputIdl, TrustedHead, TrustedPage, RING_PAGES, RING_SLOTS};
use azos_idl::MsgDesc;
use azos_input_wire::event::{FOCUS_BYTES, FOCUS_OFFSET, STREAM_OFFSET};
use azos_libsys as sys;
use azos_rings::region::{RingSleep, RingStep, SharedMap, SharedWords, SpscRing, RING_HEAD};
use azos_srv::sys::Port;
use azos_srv::{Handler, Idle, Server, State};
use core::sync::atomic::{AtomicU32, Ordering};
use focus::{Host, Ring, Service};
use stream::Stream;

/// Warrants are derived from this call right. It can be lent (`DUP` and `TRANSFER`) because `transfer = true`.
const SOURCE_RIGHTS: azos_abi::cap::CapPerms = azos_abi::cap::CapPerms::WRITE.union(azos_abi::cap::CapPerms::DELEGATE);

struct Sys {
    stream: Stream,
    /// Focus page: the focus word and the stream ring. This row's alone.
    focus: SharedWords<'static, FOCUS_BYTES>,
    /// Trusted-path page: its capability, and its words.
    page: azos_abi::cap::HandleWord,
    page_head: TrustedHead<'static>,
    /// Call right on this endpoint. Warrants are derived from it.
    source: azos_abi::cap::HandleWord,
}

impl Host for Sys {
    fn pop(&mut self) -> Option<u64> {
        self.stream.pop()
    }

    fn stream_drops(&mut self) -> u32 {
        self.stream.drops()
    }

    fn now_ns(&mut self) -> u64 {
        sys::vdso_now_ns()
    }

    fn make_ring(&mut self) -> Option<Ring> {
        let (handle, map) = make_region(RING_PAGES)?;
        let at = SpscRing::new(map, RING_SLOTS)?;
        at.init();
        Some(Ring { handle, at })
    }

    fn push(&mut self, ring: &Ring, word: u64) -> bool {
        match ring.at.try_push(word) {
            RingStep::Blocked => {
                EventRing::drop_one(ring.at.head());
                false
            }
            // The holder polls and never announces a sleep.
            _ => true,
        }
    }

    fn note_loss(&mut self, ring: &Ring) {
        EventRing::drop_one(ring.at.head());
    }

    fn close_ring(&mut self, ring: &Ring) {
        EventRing::close(ring.at.head());
    }

    fn revoke_ring(&mut self, ring: &Ring) {
        // Revoke takes the holder's copy with every derived copy, as a warrant's does.
        // While any copy lives the ring stays charged to this Domain, so a kept copy
        // must not outlive the grant. The handle given back is the replacement.
        if let Some(mut c) = sys::Cap::<sys::targets::Shm>::from_raw(ring.handle) {
            let _ = sys::caps::revoke(&mut c);
            let _ = sys::mem::release(c);
        }
    }

    fn derive_warrant(&mut self, generation: u32) -> Option<azos_abi::cap::HandleWord> {
        sys::caps::derive_with(self.source, SOURCE_RIGHTS, azos_devif::input::warrant_badge(generation), 0, &[]).ok().map(sys::Cap::into_raw)
    }

    fn revoke(&mut self, warrant: azos_abi::cap::HandleWord) {
        // Every derived copy is gone, including the holder's. The replacement is dropped, which closes it.
        if let Some(mut w) = sys::Cap::<sys::targets::Endpoint>::from_raw(warrant) {
            let _ = sys::caps::revoke(&mut w);
        }
    }

    fn trusted_page(&mut self) -> Option<azos_abi::cap::HandleWord> {
        Some(self.page)
    }

    fn note_sak(&mut self, now_ns: u64) {
        TrustedPage::record(self.page_head, now_ns);
    }

    fn set_focus(&mut self, generation: u32) {
        self.focus.word::<AtomicU32, FOCUS_OFFSET>().store(generation, Ordering::Release);
    }

    fn log(&mut self, line: &[u8]) {
        let _ = sys::console_write(sys::STDOUT, line);
    }
}

/// Mapped until the handle is released. A ring's is, once its holder is gone and the service has dropped the ring.
fn make_region(pages: u64) -> Option<(azos_abi::cap::HandleWord, SharedMap<'static>)> {
    let (cap, va) = sys::mem::create_mapped(pages, sys::SHM_RW).ok()?;
    // SAFETY: a new object of `pages` pages, mapped read-write, and nobody touches a ring or a page after its release.
    let map = unsafe { SharedMap::from_mapping(va.as_ptr() as usize, pages as usize * sys::page_size()) }?;
    Some((cap.into_raw(), map))
}

fn open_region(key: u32) -> Option<(azos_abi::cap::HandleWord, SharedMap<'static>)> {
    let cap = sys::caps::find::<sys::targets::Shm>(key).ok()?.raw();
    Some((cap, sys::shared_region(key).ok()?))
}

/// This row's endpoint. `READ` is the serving half. A warrant needs the call right and the right to lend it.
fn find_source() -> Option<azos_abi::cap::HandleWord> {
    use azos_abi::cap::CapPerms;
    let want = CapPerms::WRITE.union(CapPerms::DELEGATE).bits();
    // The only endpoint this row holds, at any pool index.
    (0..azos_limits::IPC_ENDPOINTS as u32).find_map(|i| {
        let h = sys::caps::find::<sys::targets::Endpoint>(i).ok()?;
        let info = sys::caps::info(h).ok()?;
        (info.rights & want == want && info.badge == 0).then_some(h.raw())
    })
}

const CALLS: u64 = 1;
const STREAM: u64 = 2;

struct Input {
    svc: Service<Sys>,
    stream: SpscRing<'static>,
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
    // No focus page: no focus word, so the drivers cannot be told who holds the keyboard and the console keeps it, and no stream. A grant would lend a ring nothing is routed to.
    let page = open_region(azos_abi::cap::SHM_INPUT_FOCUS).and_then(|(cap, map)| Some((cap, map.words()?, Stream::new(map)?)));
    let Some((focus_cap, focus, stream)) = page else {
        log(b"[inputd] the row grants no focus page (MemObj input.focus): the console keeps the keyboard\n");
        sys::exit(1);
    };
    let Some(source) = find_source() else {
        log(b"[inputd] the row grants no call right to lend on endpoint.input\n");
        sys::exit(1);
    };
    let Some((page, page_head)) = make_region(1).and_then(|(cap, map)| Some((cap, map.words()?))) else {
        log(b"[inputd] no memory object for the trusted-path page\n");
        sys::exit(1);
    };
    let bell = stream.ring;
    let mut svc = Service::new(Sys { stream, focus, page, page_head, source }, azos_limits::COMPOSITOR, azos_limits::INPUTD_FOCUS_HOLD_MS as u32);
    svc.attach();
    let Ok(port) = Port::create() else {
        log(b"[inputd] no event port\n");
        sys::exit(1);
    };
    if !sys::CapRef::from_raw(source).is_some_and(|ep| port.bind_calls(ep, CALLS).is_ok()) {
        log(b"[inputd] the calls on endpoint.input reach no port\n");
        sys::exit(1);
    }
    if !sys::CapRef::from_raw(focus_cap).is_some_and(|r| port.bind_doorbell(r, (STREAM_OFFSET + RING_HEAD) as u32, STREAM).is_ok()) {
        log(b"[inputd] the stream's doorbell reaches no port: nothing is delivered\n");
        sys::exit(1);
    }
    // SAFETY: once, on the only thread.
    let input = unsafe { INPUT.install(Input { svc, stream: bell }) };
    log(b"[inputd] AzOS input server (Input on endpoint.input)\n");
    Server::new(port).run(input)
}
