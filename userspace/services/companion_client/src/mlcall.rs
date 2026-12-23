// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_IPC_CALL` has no timeout, so a helper thread makes the call.
//! The helper owns `endpoint.infer` and the tensor pages. Past the budget the verdict stays missing until the call returns.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_libsys as sys;
use sys::dev::{Cap, Ep};

use crate::behave::Ml;
use crate::ml::{self, Caller, MlOutcome, TensorMem, OUTPUT_BYTES, POISON_BITS};

/// Helper stack: the call descriptor and the frames under it.
const STACK_BYTES: usize = 8 * 1024;

#[repr(C, align(16))]
struct Stack([u8; STACK_BYTES]);
static mut STACK: Stack = Stack([0; STACK_BYTES]);

/// `READINGS` and `DEADLINE_NS` are stored before `REQ` is published. The helper writes `RESULT`, then sets `DONE` to that same `REQ`.
static REQ: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
/// `front_mm | right_mm << 16`.
static READINGS: AtomicU32 = AtomicU32::new(0);
/// Absolute deadline, monotonic nanoseconds.
static DEADLINE_NS: AtomicU64 = AtomicU64::new(0);
static RESULT: AtomicU32 = AtomicU32::new(0);

/// One page this task created and mapped.
struct Page {
    cap: azos_abi::cap::HandleWord,
    base: *mut u32,
}

impl Page {
    fn new() -> Option<Page> {
        let (cap, va) = sys::mem::create_mapped(1, sys::SHM_RW).ok()?;
        Some(Page { cap: cap.into_raw(), base: va.as_ptr().cast() })
    }
}

struct Client {
    ep: azos_abi::cap::HandleWord,
    input: Page,
    output: Page,
}

static mut CLIENT: Option<Client> = None;

/// The service maps these same pages, so every access is volatile.
struct Mem<'a>(&'a Client);

impl TensorMem for Mem<'_> {
    fn prepare(&mut self, input: [u32; 4]) -> bool {
        // SAFETY: each page is one mapped page this task owns until exit; the stores stay inside the first 16 and 12 bytes.
        unsafe {
            for (i, w) in input.iter().enumerate() {
                self.0.input.base.add(i).write_volatile(w.to_le());
            }
            for i in 0..OUTPUT_BYTES / 4 {
                self.0.output.base.add(i).write_volatile(POISON_BITS.to_le());
            }
        }
        true
    }

    fn output(&mut self) -> Option<[u32; 3]> {
        // SAFETY: as in `prepare`.
        Some(unsafe { core::array::from_fn(|i| u32::from_le(self.0.output.base.add(i).read_volatile())) })
    }
}

extern "C" fn helper(_: u64, _: u64, _: u64) -> ! {
    // SAFETY: written once by `start` before this thread exists, never again.
    let c = unsafe { (*core::ptr::addr_of!(CLIENT)).as_ref() }.expect("client set before the helper starts");
    let mut seen = 0u32;
    loop {
        let req = REQ.load(Ordering::Acquire);
        if req == seen {
            let _ = sys::futex::wait(&REQ, seen, sys::WAIT_FOREVER);
            continue;
        }
        seen = req;
        let r = READINGS.load(Ordering::Relaxed);
        let a = ml::infer_once(
            Ep(c.ep),
            &mut Mem(c),
            Cap::<sys::dev::infer::Tensor>::from_raw(c.input.cap),
            Cap::<sys::dev::infer::Tensor>::from_raw(c.output.cap),
            ml::BEHAVIOR_MODEL_REF,
            DEADLINE_NS.load(Ordering::Relaxed),
            r as u16,
            (r >> 16) as u16,
        );
        RESULT.store(a.outcome.to_word(), Ordering::Relaxed);
        DONE.store(req, Ordering::Release);
        let _ = sys::futex::wake(&DONE, 1);
    }
}

struct Helper;

impl Caller for Helper {
    fn busy(&self) -> bool {
        REQ.load(Ordering::Relaxed) != DONE.load(Ordering::Acquire)
    }

    fn call(&mut self, front_mm: u16, right_mm: u16, budget_ns: u64) -> Option<MlOutcome> {
        let deadline = sys::vdso_now_ns().saturating_add(budget_ns);
        READINGS.store(front_mm as u32 | (right_mm as u32) << 16, Ordering::Relaxed);
        DEADLINE_NS.store(deadline, Ordering::Relaxed);
        let seq = REQ.load(Ordering::Relaxed).wrapping_add(1);
        REQ.store(seq, Ordering::Release);
        let _ = sys::futex::wake(&REQ, 1);
        loop {
            let done = DONE.load(Ordering::Acquire);
            match ml::poll(done, seq, deadline.saturating_sub(sys::vdso_now_ns())) {
                ml::Poll::Take => return Some(MlOutcome::from_word(RESULT.load(Ordering::Relaxed))),
                ml::Poll::Late => return None,
                ml::Poll::Wait(left) => {
                    let _ = sys::futex::wait(&DONE, done, left);
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// No inference endpoint, so no model is asked.
    Off,
    /// An endpoint was granted and the client could not be set up. Every verdict is missing.
    Down,
    Up,
}

pub fn start() -> Link {
    let ep = match ml::grant_of(sys::call_error::word_of(sys::caps::lookup_endpoint(ml::INFER_ENDPOINT, sys::CapPerms::WRITE, sys::CapPerms::NONE))) {
        ml::Grant::None => return Link::Off,
        ml::Grant::Unheld => return Link::Down,
        ml::Grant::Held(h) => h as isize,
    };
    let (Some(input), Some(output)) = (Page::new(), Page::new()) else { return Link::Down };
    // SAFETY: single-threaded until the thread below starts; written once.
    unsafe { CLIENT = Some(Client { ep: ep as azos_abi::cap::HandleWord, input, output }) };
    // The stack is the helper's alone and its top is 16-aligned.
    let top = core::ptr::addr_of_mut!(STACK) as usize + core::mem::size_of::<Stack>();
    if sys::thread::create(helper, top, 0, core::ptr::null_mut()).is_err() {
        return Link::Down;
    }
    Link::Up
}

/// This cycle's verdict on the two readings, within `ML_REPLY_TIMEOUT_US`.
pub fn ask(link: Link, front_mm: u16, right_mm: u16) -> (Ml, Option<MlOutcome>) {
    match link {
        Link::Off => (Ml::Off, None),
        Link::Down => (Ml::Missing, Some(MlOutcome::Unavailable)),
        Link::Up => {
            let o = ml::cycle(&mut Helper, front_mm, right_mm, azos_limits::ML_REPLY_TIMEOUT_US * 1_000);
            (ml::verdict_of(o), Some(o))
        }
    }
}
