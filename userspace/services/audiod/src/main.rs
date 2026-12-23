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
//! thread only serves calls. Its `READ` on the endpoint is stamped on that
//! thread, it sleeps in `accept`, and the caller's priority arrives with the
//! IPC fast path. The pump calls [`Server::tick`] every few milliseconds while a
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
//! the mixer is throttled. The main thread waits for the answer before it
//! serves a call. If admission refuses (no room, the band cap, no warrant)
//! a playback `open` returns `UNSUPPORTED`, the pump stays best-effort, and
//! capture, which the kernel moves, is left alone.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod mixer;
mod server;

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering};

use azos_devif::sound::{self as snd, Info, Opened, Params, Status};
use azos_devif::{Lent, MsgDesc, SoundIdl};
use azos_libsys as sys;
use azos_rings::region::SpscSlots;
use server::{DevMem, Env, Limits, Mapped, Server};
use azos_srv::sys::Calls;
use azos_srv::{Handler, Server as Loop};
use sys::dev::{Ep, SoundCall, SoundClient};
use sys::pi::{PiLock, PiSelf};

#[derive(Clone, Copy)]
struct Region {
    cap: azos_abi::cap::HandleWord,
    va: usize,
}

/// `pages` pages, read-write, mapped here. `kind` is the creation word's kind (`SHM_KIND_ANON` or `SHM_KIND_CONTIG`).
fn make(pages: usize, kind: u64) -> Option<Region> {
    let word = sys::SHM_RW | kind << azos_abi::syscall_nr::SHM_CREATE_KIND_SHIFT;
    let (cap, va) = sys::mem::create_mapped(pages as u64, word).ok()?;
    Some(Region { cap: cap.into_raw(), va: va.as_ptr() as usize })
}

struct Kernel {
    snd: SoundClient<Ep>,
    /// Ready queue, done queue, and arena while device playback is open.
    dev: Option<[Region; 3]>,
}

impl Kernel {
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
        let (va, bytes) = loan.into_parts();
        Some(Mapped { va, bytes, rw })
    }

    fn unmap(&mut self, m: &Mapped) {
        // SAFETY: the pair `map` took apart; the stream that held it is gone.
        drop(unsafe { sys::mem::Loan::from_parts(m.va, m.bytes) });
    }

    fn release(&mut self, cap: azos_abi::cap::HandleWord) {
        let _ = sys::caps::close(cap);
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
        let slots = server::slots_for(sys::PAGE_SIZE).ok_or(azos_devif::outcome::FAULT)?;
        let arena_pages = (geo.arena_bytes as usize).div_ceil(sys::PAGE_SIZE);
        let (Some(ready), Some(done), Some(arena)) = (
            make(1, azos_abi::syscall_nr::SHM_KIND_ANON),
            make(1, azos_abi::syscall_nr::SHM_KIND_ANON),
            make(arena_pages, azos_abi::syscall_nr::SHM_KIND_CONTIG),
        ) else {
            return Err(azos_devif::outcome::NO_RESOURCE);
        };
        let (rq, dq) = (SpscSlots::<{ snd::SLOT_WORDS }> { base: ready.va, cap: slots }, SpscSlots::<{ snd::SLOT_WORDS }> { base: done.va, cap: slots });
        rq.init();
        dq.init();
        let opened = Self::code(self.snd.open(
            params,
            Lent::dup(ready.cap, snd::QUEUE_RIGHTS),
            Lent::dup(done.cap, snd::QUEUE_RIGHTS),
            Lent::dup(arena.cap, snd::arena_rights(params.dir)),
            0,
        ));
        match opened {
            Ok(o) if o.period_bytes == geo.period_bytes => {
                self.dev = Some([ready, done, arena]);
                Ok(DevMem { ready: rq, done: dq, arena: arena.va, geo })
            }
            other => {
                if other.is_ok() {
                    let _ = self.snd.close();
                }
                for r in [ready, done, arena] {
                    let _ = sys::mem::release(r.cap);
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
        if let Some(rs) = self.dev.take() {
            for r in rs {
                let _ = sys::mem::release(r.cap);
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
    if let Err(e) = SHARED.lock.lock(me) {
        panic!("audiod: state lock: {e:?}");
    }
    // SAFETY: the lock is held; `up` is set only after `state` was written.
    let r = unsafe { (*SHARED.up.get()).then(|| f((*SHARED.state.get()).assume_init_mut())) };
    if let Err(e) = SHARED.lock.unlock(me) {
        panic!("audiod: state unlock: {e:?}");
    }
    r.expect("audiod: state used before it was set up")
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

/// Pump reservation, for the main thread: 0 pending, 1 admitted, 2 refused. The main thread sleeps on this word before it serves.
static MIXER_TIME: AtomicU32 = AtomicU32::new(0);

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

/// Bind this thread (the pump) to a deadline reservation on the row's `time` warrant. Returns 0, a negative errno, or -1 when the row grants no warrant.
fn reserve_mixer_time() -> i64 {
    let Some(warrant) = sys::dev::lookup(sys::dev::key::TIME, 0).and_then(sys::Cap::<sys::targets::Endpoint>::from_raw)
    else {
        return -1;
    };
    let r = sys::sched::schedule(sys::sched::Class::Deadline {
        prio: azos_limits::AUDIOD_PUMP_LEVEL as u32,
        runtime_ns: azos_limits::AUDIOD_PUMP_RUNTIME_US as u64 * 1_000,
        period_ns: azos_limits::AUDIOD_PUMP_PERIOD_US as u64 * 1_000,
        warrant: warrant.as_ref(),
    });
    // Leave the warrant in the table. The reservation is held under it.
    let _ = warrant.into_raw();
    r.map_or_else(|e| -i64::from(e.code()), |()| 0)
}

#[repr(C, align(16))]
struct Stack([u8; 16384]);
static mut PUMP_STACK: Stack = Stack([0; 16384]);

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
    MIXER_TIME.store(if admitted { 1 } else { 2 }, Ordering::Release);
    let _ = sys::futex::wake(&MIXER_TIME, 1);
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
    // SAFETY: no other thread exists yet.
    unsafe {
        Server::init_in(&mut *SHARED.state.get(), Kernel { snd: SoundClient::new(Ep(ep)), dev: None }, limits);
        *SHARED.up.get() = true;
    }
    // The pump thread's stack alone. The top is 16-aligned.
    let top = core::ptr::addr_of_mut!(PUMP_STACK) as usize + core::mem::size_of::<Stack>();
    if sys::thread::create(pump_thread, top, 0, core::ptr::null_mut()).is_err() {
        sys::println(b"[audiod] FAILED: no thread for the pump");
        sys::exit(1);
    }
    // Serve no call until the pump knows whether it may mix.
    while MIXER_TIME.load(Ordering::Acquire) == 0 {
        let _ = sys::futex::wait(&MIXER_TIME, 0, sys::WAIT_FOREVER);
    }
    sys::println(b"[audiod] AzOS audio server (Sound on endpoint.audio, mixing into sound.0)");

    Loop::calls_only(Calls).run(&mut Audio { me: pi_self() })
}

/// Calls on `endpoint.audio`. Served on the main thread.
struct Audio {
    me: PiSelf,
}

impl Handler<Calls> for Audio {
    const TAKES: u8 = SoundIdl::REQ_CAPS_MAX;

    fn call(&mut self, _k: &mut Calls, handle: u64, req: &MsgDesc, rep: &mut MsgDesc) {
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
