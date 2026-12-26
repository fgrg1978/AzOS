// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `AUDIOD.ELF`, the AzOS audio server. Ring 3. The topology row is the whole
//! authority: `READ` on `endpoint.audio`, `RW` on `sound.0` (the one device
//! stream), `WRITE` on `time` (the warrant for the mixer's deadline).
//!
//! Clients use the same `Sound` interface the kernel serves on `sound.0` and
//! hand over periods of memory. Playback is mixed into that one device
//! stream. Capture is lent, never mixed; the client's microphone effect
//! decides it. `server.rs` and `mixer.rs` hold the decisions. The host test
//! pulls both in with `#[path]` (`tests/host/audiod-tests`). This file is the
//! kernel calls behind [`Env`], and the two threads.
//!
//! A call can land while a period is due, so there are two threads. The main
//! thread serves the calls and hears that a client is gone, asleep on one event
//! port. Its `READ` on the endpoint is stamped on that thread, and so are the
//! endpoints whose send rights the clients hold: it makes and closes them. The pump calls [`Server::tick`] every few milliseconds while a
//! stream runs, and parks on a futex when none does.
//!
//! One priority-inheritance futex guards the state. A spin would be wrong
//! here: the pump is real-time, and it would keep every lower task off that
//! CPU until the budget ran out. A plain futex would let tasks sitting
//! between the two threads delay the holder. The lock covers one mix pass or
//! one kernel control call, never a wait. Periods move in shared-memory
//! queues. Calls only change what a stream may do.
//!
//! The row gives the process no profile, so the main thread is best-effort.
//! The pump asks for a deadline reservation first (`SYS_SCHEDCTL`, class DL,
//! `AUDIOD_PUMP_RUNTIME_US` every `AUDIOD_PUMP_PERIOD_US` at
//! `AUDIOD_PUMP_LEVEL`, on the `time` warrant). That budget is hard; past it
//! the mixer is throttled. The main thread waits for the first answer before
//! it serves a call. While it is `Busy` the pump asks again for a bounded time
//! (`budget.rs`). Until it is admitted a playback `open` returns
//! `UNSUPPORTED`, the pump stays best-effort, and capture, which the kernel
//! moves, is left alone.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod budget;
mod mixer;
mod server;
mod state;

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering};

use azos_devif::sound::{self as snd, Info, Opened, Params, Status};
use azos_devif::{Lent, MsgDesc, SoundIdl};
use azos_libsys as sys;
use azos_rings::region::SpscSlots;
use server::{DevMem, Env, Limits, Mapped, Server};
use state::StateLock;
use azos_srv::sys::Port;
use azos_srv::{Event, Handler, Server as Loop};
use sys::dev::{Ep, SoundCall, SoundClient};
use sys::pi::{PiLock, PiSelf};

#[derive(Clone, Copy)]
struct Region {
    cap: azos_abi::cap::HandleWord,
    va: usize,
}

/// `pages` contiguous pages, read-write, mapped here.
fn make_arena(pages: usize) -> Option<Region> {
    let word = sys::SHM_RW | azos_abi::syscall_nr::SHM_KIND_CONTIG << azos_abi::syscall_nr::SHM_CREATE_KIND_SHIFT;
    let (cap, va) = sys::mem::create_mapped(pages as u64, word).ok()?;
    Some(Region { cap: cap.into_raw(), va: va.as_ptr() as usize })
}

/// The endpoints this Domain has at once: the one it serves, and one for each stream and the capture lease.
const _: () = assert!(azos_limits::AUDIO_MAX_STREAMS as usize + 2 <= azos_limits::IPC_ENDPOINTS_PER_TASK as usize, "AUDIO_MAX_STREAMS + 2 is past IPC_ENDPOINTS_PER_TASK");

struct Kernel {
    snd: SoundClient<Ep>,
    /// The main thread's event port, which is never closed.
    events: sys::CapRef<'static, sys::targets::Port>,
    /// The arena while device playback is open.
    dev: Option<Region>,
    /// Ready and done queue, a page each: made for the first device playback and kept for good.
    queues: Option<[Queue; 2]>,
}

/// A queue page kept for good: its handle and its ring.
type Queue = (azos_abi::cap::HandleWord, SpscSlots<'static, { snd::SLOT_WORDS }>);

fn keep_queue(page: sys::mem::Mapped) -> Option<Queue> {
    let (cap, map) = page.leak();
    Some((cap.raw(), server::queue_in(map)?))
}

impl Kernel {
    fn queues(&mut self) -> Option<[Queue; 2]> {
        if self.queues.is_none() {
            let page = || sys::mem::mapped(sys::page_size()).ok();
            let (ready, done) = (page()?, page()?);
            self.queues = Some([keep_queue(ready)?, keep_queue(done)?]);
        }
        self.queues
    }

    fn code<T>(r: azos_idl::Result<azos_devif::Out<T>>) -> Result<T, u32> {
        sys::dev::value(r)
    }
}

impl Env for Kernel {
    fn now_ns(&mut self) -> u64 {
        sys::vdso_now_ns()
    }

    fn map(&mut self, cap: azos_abi::cap::HandleWord) -> Option<Mapped> {
        let loan = sys::CapRef::from_raw(cap).and_then(|c| sys::mem::borrow(c).ok())?;
        let rw = loan.writable();
        Some(Mapped { map: loan.leak()?, rw })
    }

    fn unmap(&mut self, m: &Mapped) {
        // SAFETY: what `map` leaked; the stream that held it is gone.
        drop(unsafe { sys::mem::Loan::reclaim(m.map) });
    }

    fn release(&mut self, cap: azos_abi::cap::HandleWord) {
        let _ = sys::caps::close(cap);
    }

    fn watch(&mut self, end: azos_abi::cap::HandleWord, id: u64) -> bool {
        sys::CapRef::from_raw(end).is_some_and(|ep| sys::port::bind(self.events, sys::port::Source::Senders(ep), id).is_ok())
    }

    fn wake(&mut self, addr: usize) {
        let _ = sys::futex::wake(addr, 1);
    }

    fn log(&mut self, line: &[u8]) {
        let _ = sys::console_write(sys::STDOUT, line);
    }

    fn dev_info(&mut self) -> Result<Info, u32> {
        Self::code(self.snd.info())
    }

    fn dev_open(&mut self, params: Params) -> Result<DevMem, u32> {
        let geo = params.check()?;
        let arena_pages = (geo.arena_bytes as usize).div_ceil(sys::page_size());
        let [(ready, rq), (done, dq)] = self.queues().ok_or(azos_devif::outcome::NO_RESOURCE)?;
        let arena = make_arena(arena_pages).ok_or(azos_devif::outcome::NO_RESOURCE)?;
        rq.init();
        dq.init();
        let opened = Self::code(self.snd.open(
            params,
            Lent::dup(ready, snd::QUEUE_RIGHTS),
            Lent::dup(done, snd::QUEUE_RIGHTS),
            Lent::dup(arena.cap, snd::arena_rights(params.dir)),
            0,
        ));
        match opened {
            Ok(o) if o.period_bytes == geo.period_bytes => {
                self.dev = Some(arena);
                Ok(DevMem { ready: rq, done: dq, arena: arena.va, geo })
            }
            other => {
                if other.is_ok() {
                    let _ = self.snd.close();
                }
                if let Some(shm) = sys::Cap::from_raw(arena.cap) {
                    let _ = sys::mem::release(shm);
                }
                Err(other.err().unwrap_or(azos_devif::outcome::FAULT))
            }
        }
    }

    fn dev_start(&mut self) -> Result<(), u32> {
        Self::code(self.snd.start())
    }

    fn dev_drain(&mut self) -> Result<(), u32> {
        Self::code(self.snd.drain())
    }

    fn dev_close(&mut self) {
        let _ = self.snd.close();
        if let Some(arena) = self.dev.take() {
            if let Some(shm) = sys::Cap::from_raw(arena.cap) {
                let _ = sys::mem::release(shm);
            }
        }
    }

    fn lease_open(&mut self, params: Params, ready: azos_abi::cap::HandleWord, done: azos_abi::cap::HandleWord, arena: azos_abi::cap::HandleWord, on_behalf: u64) -> Result<Opened, u32> {
        // The client's own copies, still lent. The kernel resolves them in this task's table.
        Self::code(self.snd.open(
            params,
            Lent::dup(ready, snd::QUEUE_RIGHTS),
            Lent::dup(done, snd::QUEUE_RIGHTS),
            Lent::dup(arena, snd::arena_rights(params.dir)),
            on_behalf,
        ))
    }

    fn lease_start(&mut self) -> Result<(), u32> {
        Self::code(self.snd.start())
    }

    fn lease_stop(&mut self) -> Result<(), u32> {
        Self::code(self.snd.stop())
    }

    fn lease_drain(&mut self) -> Result<(), u32> {
        Self::code(self.snd.drain())
    }

    fn lease_close(&mut self) -> Result<(), u32> {
        Self::code(self.snd.close())
    }

    fn lease_status(&mut self) -> Result<Status, u32> {
        Self::code(self.snd.status())
    }
}

struct Shared {
    /// Free, or held by the thread whose name is stored here.
    lock: PiLock,
    /// Stays zeroed until `_start` writes it; `up` says when. `Option<Server>` has a nonzero `None` and would put 37 KiB in the image.
    state: UnsafeCell<MaybeUninit<Server<Kernel>>>,
    up: UnsafeCell<bool>,
}
// SAFETY: `state` is touched only with `lock` held (`with`), and written once before the second thread exists.
unsafe impl Sync for Shared {}

static SHARED: Shared = Shared { lock: PiLock::new(), state: UnsafeCell::new(MaybeUninit::zeroed()), up: UnsafeCell::new(false) };

/// Pump futex. The main thread bumps it when a call may have changed a stream.
static CHANGED: AtomicU32 = AtomicU32::new(0);

/// Run `f` on the server as thread `me`. The lock inherits priority, so a best-effort calls thread that holds it runs at least at the mixer's level. A pump that finds the lock taken is not stuck behind tasks in between.
/// Uncontended, take and drop stay in user space.
fn with<R>(me: PiSelf, f: impl FnOnce(&mut Server<Kernel>) -> R) -> R {
    // SAFETY: the lock is held; `up` is set only after `state` was written.
    let r = state::with(&Mine(me), || unsafe { (*SHARED.up.get()).then(|| f((*SHARED.state.get()).assume_init_mut())) });
    match r {
        Ok(r) => r.expect("audiod: state used before it was set up"),
        Err(state::Lost::HolderDied) => {
            sys::println(b"[audiod] FAILED: a thread ended while it changed the streams; starting again");
            sys::exit(1)
        }
        Err(e) => panic!("audiod: state lock: {e:?}"),
    }
}

/// The state's lock, taken under this thread's name.
struct Mine(PiSelf);

impl StateLock for Mine {
    type Error = azos_abi::error::Status;

    fn lock(&self) -> Result<(), Self::Error> {
        SHARED.lock.lock(self.0)
    }

    fn owner_died(&self) -> bool {
        SHARED.lock.owner_died()
    }

    fn unlock(&self) -> Result<(), Self::Error> {
        SHARED.lock.unlock(self.0)
    }
}

fn pi_self() -> PiSelf {
    match PiSelf::learn() {
        Ok(me) => me,
        Err(e) => panic!("audiod: no PI name: {e:?}"),
    }
}

/// Gap between pump passes while there is work, ns.
const TICK_NS: u64 = 5_000_000;
/// Longest idle park, ns. Caps a lost wake, and how long a stopped client goes unnoticed.
const IDLE_PARK_NS: u64 = 500_000_000;

/// 1 once the first request for the pump's reservation is answered. The main thread sleeps on this word before it serves.
static ANSWERED: AtomicU32 = AtomicU32::new(0);

fn let_calls_in() {
    ANSWERED.store(1, Ordering::Release);
    let _ = sys::futex::wake(&ANSWERED, 1);
}

fn decimal(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &buf[i..];
        }
    }
}

fn say(parts: &[&[u8]]) {
    let (mut line, mut n) = ([0u8; 128], 0);
    for p in parts {
        let k = p.len().min(line.len() - 1 - n);
        line[n..n + k].copy_from_slice(&p[..k]);
        n += k;
    }
    line[n] = b'\n';
    let _ = sys::console_write(sys::STDOUT, &line[..=n]);
}

/// Bind this thread (the pump) to a deadline reservation on the row's `time` warrant, asking again while [`budget::ask_again`] says so. Returns 0, a negative errno, or -1 when the row grants no warrant.
fn reserve_mixer_time() -> i64 {
    let Some(warrant) = sys::dev::lookup(sys::dev::key::TIME, 0).and_then(sys::Cap::<sys::targets::Endpoint>::from_raw)
    else {
        return -1;
    };
    let period_ns = azos_limits::AUDIOD_PUMP_PERIOD_US as u64 * 1_000;
    let mut waited_ns = 0;
    let rc = loop {
        let asked = sys::sched::schedule(sys::sched::Class::Deadline {
            prio: azos_limits::AUDIOD_PUMP_LEVEL as u32,
            runtime_ns: azos_limits::AUDIOD_PUMP_RUNTIME_US as u64 * 1_000,
            period_ns,
            warrant: warrant.as_ref(),
        });
        let Err(refused) = asked else { break 0 };
        let Some(wait_ns) = budget::ask_again(refused, waited_ns, period_ns) else {
            if waited_ns != 0 {
                say(&[b"[audiod] mixer: gave up after ", decimal(waited_ns / 1_000_000, &mut [0; 20]), b" ms"]);
            }
            break -i64::from(refused.code());
        };
        if waited_ns == 0 {
            say(&[b"[audiod] mixer: no room for the deadline reservation yet, asking again"]);
            let_calls_in();
        }
        let _ = sys::time::sleep_for(wait_ns);
        waited_ns += wait_ns;
    };
    // Leave the warrant in the table. The reservation is held under it.
    let _ = warrant.into_raw();
    rc
}

static PUMP_STACK: sys::Claim<sys::thread::Stack<16384>> = sys::Claim::new(sys::thread::Stack::new());

extern "C" fn pump_thread(_: u64, _: u64, _: u64) -> ! {
    let me = pi_self();
    let rc = reserve_mixer_time();
    let admitted = rc == 0;
    with(me, |s| s.set_playback(admitted));
    let (mut a, mut b, mut c) = ([0u8; 20], [0u8; 20], [0u8; 20]);
    if admitted {
        say(&[
            b"[audiod] mixer: deadline reservation of ",
            decimal(azos_limits::AUDIOD_PUMP_RUNTIME_US as u64, &mut a),
            b" us every ",
            decimal(azos_limits::AUDIOD_PUMP_PERIOD_US as u64, &mut b),
            b" us at band level ",
            decimal(azos_limits::AUDIOD_PUMP_LEVEL as u64, &mut c),
        ]);
    } else {
        say(&[b"[audiod] mixer: no deadline reservation (refused: -", decimal(rc.unsigned_abs(), &mut a), b"): no playback"]);
    }
    let_calls_in();
    loop {
        // Sample the word before the streams. A call in between bumps it, so the wait returns at once.
        let seen = CHANGED.load(Ordering::Acquire);
        let busy = with(me, |s| {
            s.tick();
            s.busy()
        });
        if busy {
            let _ = sys::time::sleep_until(sys::vdso_now_ns() + TICK_NS);
        } else {
            let _ = sys::futex::wait(&CHANGED, seen, IDLE_PARK_NS);
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = sys::dev::lookup(sys::dev::key::SOUND, snd::device_badge(0)) else {
        sys::println(b"[audiod] FAILED: the row grants no sound.0");
        sys::exit(1);
    };
    let limits = Limits {
        max_streams: azos_limits::AUDIO_MAX_STREAMS as usize,
        max_periods: azos_limits::AUDIO_MAX_PERIODS as u32,
        arena_bytes_max: azos_limits::AUDIO_ARENA_KB_MAX as u64 * 1024,
        capture: azos_limits::AUDIO_CAPTURE,
    };
    let Some((port, events)) = Port::create().ok().and_then(|p| sys::CapRef::from_raw(p.cap.raw()).map(|events| (p, events))) else {
        sys::println(b"[audiod] FAILED: no event port");
        sys::exit(1);
    };
    // Before this thread makes any other endpoint: the calls it answers come through the one its row names.
    if port.bind_served(CALLS).is_err() {
        sys::println(b"[audiod] FAILED: the calls on endpoint.audio reach no port");
        sys::exit(1);
    }
    // SAFETY: no other thread exists yet.
    unsafe {
        Server::init_in(&mut *SHARED.state.get(), Kernel { snd: SoundClient::new(Ep(ep)), events, dev: None, queues: None }, limits);
        *SHARED.up.get() = true;
    }
    if PUMP_STACK.take().is_none_or(|s| sys::thread::create(pump_thread, s, 0).is_err()) {
        sys::println(b"[audiod] FAILED: no thread for the pump");
        sys::exit(1);
    }
    // Serve no call before the first answer: with room, no client finds playback closed.
    while ANSWERED.load(Ordering::Acquire) == 0 {
        let _ = sys::futex::wait(&ANSWERED, 0, sys::WAIT_FOREVER);
    }
    sys::println(b"[audiod] AzOS audio server (Sound on endpoint.audio, mixing into sound.0)");

    let mut audio = Audio { me: pi_self() };
    audio.settle();
    Loop::new(port).run(&mut audio)
}

/// The key the calls on `endpoint.audio` are bound under.
const CALLS: u64 = 0;

/// Calls on `endpoint.audio`, and the end of the clients that made them. Served on the main thread.
struct Audio {
    me: PiSelf,
}

impl Audio {
    /// Close the endpoints of the streams that ended and have one ready for the next `open`. Not under the lock: a new endpoint
    /// may wait for the place of an old one, and the mixer would wait with it.
    fn settle(&mut self) {
        while let Some(end) = with(self.me, |s| s.take_retired()) {
            let _ = sys::caps::close(end);
        }
        if with(self.me, |s| s.wants_end()) {
            if let Ok(end) = sys::ipc::create_endpoint() {
                with(self.me, |s| s.give_end(end.into_raw()));
            }
        }
    }
}

impl Handler<Port> for Audio {
    const TAKES: u8 = SoundIdl::REQ_CAPS_MAX;

    /// The kernel says a client is gone, under the id its stream was watched with ([`Env::watch`]).
    fn other(&mut self, _k: &mut Port, ev: &Event) {
        if ev.source_type == azos_abi::syscall_nr::PORT_EVENT_NO_SENDERS {
            with(self.me, |s| s.client_gone(ev.key));
            self.settle();
        }
    }

    fn call(&mut self, _k: &mut Port, handle: u64, req: &MsgDesc, rep: &mut MsgDesc) {
        self.settle();
        // Badge of the cap the call arrived on. Unbadged is 0, and that caller is refused.
        let badge = if req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 { req.badge as u32 } else { 0 };
        with(self.me, |s| {
            s.caller = badge;
            // Warrant of this call: the client's authority for a capture open.
            s.call = handle;
            s.prepare();
            if SoundIdl::dispatch(s, req, rep).is_err() {
                // No method took them: a message the interface does not name leaves nothing in the table.
                for c in req.caps.iter().take(req.n_caps as usize) {
                    let _ = sys::caps::close(c.handle_word().unwrap_or(0));
                }
            }
            s.caller = 0;
            s.call = 0;
        });
        // Wake the pump. A stream may have just started.
        CHANGED.fetch_add(1, Ordering::Release);
        let _ = sys::futex::wake(&CHANGED, 1);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(70);
}
