// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_accel::class::backend_id;
use azos_accel::job::{code, op, Completion, Job};
use azos_accel::ledger::{reason, Limits};
use azos_accel::serve::{Attach, Server};
use azos_accel::SLOT_WORDS;
use azos_accel_soft::Soft;
use azos_libsys as sys;
use azos_rings::region::{RingSleep, RingStep, SharedMap, SpscSlots};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const CONTEXTS: usize = azos_limits::ACCEL_CONTEXTS;
const SLOTS: u32 = 8;
const ARENA_BYTES: usize = 8192;
const RING_BYTES: usize = SpscSlots::<SLOT_WORDS>::bytes(SLOTS);
const TIMEOUT_NS: u64 = 2_000_000_000;
const CONV_WANT: i32 = -2;

#[repr(C, align(64))]
struct Region<const N: usize>([AtomicU8; N]);

impl<const N: usize> Region<N> {
    const fn new() -> Self {
        Region([const { AtomicU8::new(0) }; N])
    }
}

static CMDS: Region<RING_BYTES> = Region::new();
static DONE: Region<RING_BYTES> = Region::new();
/// The driver thread uses it only while a job is in the ring, and the client only between a completion and its next submit.
static ARENA: Region<ARENA_BYTES> = Region::new();
static mut SERVER: Option<Server<Soft, CONTEXTS>> = None;
static STACK: sys::Claim<sys::thread::Stack<16384>> = sys::Claim::new(sys::thread::Stack::new());
static STOP: AtomicBool = AtomicBool::new(false);

fn say(s: &[u8], nums: &[(&[u8], u64)]) {
    let mut buf = [0u8; 160];
    let mut n = 0;
    let mut put = |b: &[u8]| {
        for &c in b {
            if n < buf.len() {
                buf[n] = c;
                n += 1;
            }
        }
    };
    put(b"[ACCEL] ");
    put(s);
    for (k, v) in nums {
        put(b" ");
        put(k);
        put(b"=");
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut x = *v;
        loop {
            i -= 1;
            d[i] = b'0' + (x % 10) as u8;
            x /= 10;
            if x == 0 {
                break;
            }
        }
        put(&d[i..]);
    }
    sys::println(&buf[..n]);
}

fn fail(what: &[u8]) -> ! {
    say(b"FAIL", &[]);
    sys::println(what);
    sys::exit(1);
}

fn limits() -> Limits {
    Limits {
        device_mem_bytes: azos_limits::ACCEL_DEVICE_KIB as u64 * 1024,
        period_us: azos_limits::ACCEL_PERIOD_US as u32,
        domain_mem_bytes: azos_limits::ACCEL_DOMAIN_KIB as u64 * 1024,
        domain_slice_us: azos_limits::ACCEL_DOMAIN_SLICE_US as u32,
        max_dim: azos_limits::ACCEL_JOB_MAX_DIM as u32,
    }
}

/// The ring over one of the two statics below.
fn ring(at: &'static Region<RING_BYTES>) -> SpscSlots<'static, SLOT_WORDS> {
    // SAFETY: `CMDS` and `DONE` are the only arguments, and only their rings touch them.
    let map = unsafe { SharedMap::from_mapping(at.0.as_ptr() as usize, RING_BYTES) };
    map.and_then(|m| SpscSlots::new(m, SLOTS)).unwrap_or_else(|| fail(b"a ring's memory is too small"))
}

fn wake(addr: usize) {
    if !cfg!(feature = "no-wake-canary") {
        let _ = sys::futex::wake(addr, 1);
    }
}

extern "C" fn driver(_: u64, _: u64, _: u64) -> ! {
    let cmds = ring(&CMDS);
    // SAFETY: the main thread set `SERVER` before it created this thread and
    // never touches it again.
    let server = unsafe { (*core::ptr::addr_of_mut!(SERVER)).as_mut() };
    let Some(server) = server else { sys::exit(2) };
    loop {
        if server.poll(sys::vdso_now_ns, wake) > 0 {
            continue;
        }
        if STOP.load(Ordering::Acquire) {
            sys::thread_exit(0);
        }
        if let RingSleep::Wait { addr, expected } = cmds.consumer_sleep() {
            let _ = sys::futex::wait(addr, expected, sys::WAIT_FOREVER);
        }
        cmds.consumer_woke();
    }
}

struct Client {
    cmds: SpscSlots<'static, SLOT_WORDS>,
    done: SpscSlots<'static, SLOT_WORDS>,
    slept: u64,
}

impl Client {
    fn submit(&self, j: &Job) {
        match self.cmds.try_push(&j.to_slot()) {
            RingStep::DoneWake { addr } => wake(addr),
            RingStep::Done => {}
            RingStep::Blocked => fail(b"command ring full"),
        }
    }

    fn wait(&mut self) -> Completion {
        let start = sys::vdso_now_ns();
        let mut s = [0u64; SLOT_WORDS];
        loop {
            if self.done.try_pop(&mut s) != RingStep::Blocked {
                return Completion::from_slot(&s).unwrap_or_else(|| fail(b"bad completion slot"));
            }
            if sys::vdso_now_ns() - start > TIMEOUT_NS {
                fail(b"no completion");
            }
            if let RingSleep::Wait { addr, expected } = self.done.consumer_sleep() {
                self.slept += 1;
                let slept_from = sys::vdso_now_ns();
                let _ = sys::futex::wait(addr, expected, TIMEOUT_NS);
                if sys::vdso_now_ns() - slept_from >= TIMEOUT_NS {
                    fail(b"the doorbell never rang");
                }
            }
            self.done.consumer_woke();
        }
    }
}

fn byte(i: usize) -> u8 {
    ARENA.0[i].load(Ordering::Relaxed)
}

fn job(op: u32, m: u32, n: u32, k: u32, tag: u64, in_bytes: u64, wcet_us: u32) -> Job {
    Job { tag, op, flags: 0, deadline_ns: 0, in_off: 0, out_off: in_bytes.next_multiple_of(16), m, n, k, wcet_us }
}

fn out_i32(j: &Job, i: usize) -> i32 {
    let o = j.out_off as usize + i * 4;
    i32::from_le_bytes([byte(o), byte(o + 1), byte(o + 2), byte(o + 3)])
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let lim = limits();
    let at = Attach {
        domain: 1,
        mem_bytes: ARENA_BYTES as u64,
        slice_us: azos_limits::ACCEL_DOMAIN_SLICE_US as u32,
        cmds: ring(&CMDS),
        done: ring(&DONE),
        arena: &ARENA.0,
    };
    at.cmds.init();
    at.done.init();
    // SAFETY: one thread exists; the driver thread is created below.
    let server = unsafe { (*core::ptr::addr_of_mut!(SERVER)).insert(Server::new(Soft { mem_bytes: lim.device_mem_bytes }, lim)) };
    say(b"backend soft", &[(b"id", backend_id::SOFT as u64), (b"device_kib", lim.device_mem_bytes / 1024)]);

    let mut seen = 0u64;
    if !cfg!(feature = "no-refusal-canary") {
        let over = Attach { domain: 2, mem_bytes: lim.domain_mem_bytes + 1024, ..at };
        match server.attach(over, |p| seen = p.n[2] >> 32) {
            Err(r) if r.reason == reason::DOMAIN_MEMORY => {
                say(b"refused over the Domain cap", &[(b"reason", r.reason as u64), (b"need", r.need), (b"free", r.free), (b"record_reason", seen)]);
            }
            _ => fail(b"an attach over the cap was not refused"),
        }
    }
    let i = server.attach(at, |_| {}).unwrap_or_else(|_| fail(b"attach refused"));
    say(b"attached", &[(b"mem", ARENA_BYTES as u64), (b"slice_us", at.slice_us as u64)]);
    let mut c = Client { cmds: at.cmds, done: at.done, slept: 0 };

    // Both rings are owned by this thread until the driver starts.
    let queued = job(op::MATMUL_I8, 1, 1, 1, 0, 2, 1);
    for tag in 0..u64::from(SLOTS) {
        c.submit(&Job { tag, ..queued });
    }
    if server.poll(|| 0, wake) != SLOTS as usize || at.done.len() != SLOTS {
        fail(b"completion ring did not fill");
    }
    c.submit(&queued);
    if server.detach(i, wake) != 1 || at.cmds.len() != 0 {
        fail(b"undelivered refusal was not counted");
    }
    for tag in 0..u64::from(SLOTS) {
        if c.wait().tag != tag {
            fail(b"detach overwrote a completion");
        }
    }
    if server.attach(at, |_| {}).is_err() {
        fail(b"detach kept the reservation");
    }
    say(b"detach refusal counted", &[]);

    if STACK.take().is_none_or(|s| sys::thread::create(driver, s, 0).is_err()) {
        fail(b"no thread for the driver");
    }

    let mj = job(op::MATMUL_I8, 4, 4, 4, 1, 32, 2000);
    for (i, b) in ARENA.0[..32].iter().enumerate() {
        b.store((i as i8 % 7 - 3) as u8, Ordering::Relaxed);
    }
    let (mut a, mut b) = ([0i32; 16], [0i32; 16]);
    for i in 0..16 {
        a[i] = byte(i) as i8 as i32;
        b[i] = byte(16 + i) as i8 as i32;
    }
    let t0 = sys::vdso_now_ns();
    c.submit(&mj);
    let d = c.wait();
    let latency_ns = sys::vdso_now_ns() - t0;
    let mut ok = d.code == code::OK && d.tag == 1;
    for i in 0..4 {
        for j in 0..4 {
            let want: i32 = (0..4).map(|p| a[i * 4 + p] * b[p * 4 + j]).sum();
            ok &= out_i32(&mj, i * 4 + j) == want;
        }
    }
    if !ok {
        fail(b"matmul result differs from the reference");
    }
    say(b"matmul ok", &[(b"code", d.code as u64), (b"latency_us", latency_ns / 1000)]);

    let cj = job(op::CONV1D_I8, 8, 1, 3, 2, 11, 2000);
    for (i, b) in ARENA.0[..11].iter().enumerate() {
        b.store(if i < 8 { i as u8 + 1 } else { [1u8, 0, 0xFF][i - 8] }, Ordering::Relaxed);
    }
    c.submit(&cj);
    let d = c.wait();
    let conv_ok = d.code == code::OK && (0..6).all(|i| out_i32(&cj, i) == CONV_WANT);
    if !conv_ok {
        fail(b"conv1d result differs from the reference");
    }
    say(b"conv1d ok", &[(b"code", d.code as u64)]);

    let late = job(op::MATMUL_I8, 4, 4, 4, 3, 32, at.slice_us + 1);
    c.submit(&late);
    let d = c.wait();
    if d.code != code::REFUSED || d.tag != 3 {
        fail(b"a job over the time share was not refused");
    }
    say(b"refused over the time share", &[(b"code", d.code as u64)]);

    let mut total = 0u64;
    let n = 64u64;
    for t in 0..n {
        let t0 = sys::vdso_now_ns();
        c.submit(&job(op::MATMUL_I8, 2, 2, 2, 100 + t, 8, 100));
        let d = c.wait();
        total += sys::vdso_now_ns() - t0;
        if d.code != code::OK {
            fail(b"a small job failed");
        }
    }
    say(b"submit to complete", &[(b"jobs", n), (b"mean_ns", total / n), (b"doorbell_sleeps", c.slept)]);
    STOP.store(true, Ordering::Release);
    say(b"done", &[]);
    sys::exit(0);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
