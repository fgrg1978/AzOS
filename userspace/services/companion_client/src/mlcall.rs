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

static STACK: sys::Claim<sys::thread::Stack<STACK_BYTES>> = sys::Claim::new(sys::thread::Stack::new());

/// `READINGS` and `DEADLINE_NS` are stored before `REQ` is published. The helper writes `RESULT`, then sets `DONE` to that same `REQ`.
static REQ: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
/// `front_mm | right_mm << 16`.
static READINGS: AtomicU32 = AtomicU32::new(0);
/// Absolute deadline, monotonic nanoseconds.
static DEADLINE_NS: AtomicU64 = AtomicU64::new(0);
static RESULT: AtomicU32 = AtomicU32::new(0);

struct Client {
    ep: azos_abi::cap::HandleWord,
    input: sys::mem::Mapped,
    output: sys::mem::Mapped,
}

static CLIENT: sys::Lock<Option<Client>> = sys::Lock::new(None);

struct Mem<'a>(&'a mut Client);

impl TensorMem for Mem<'_> {
    fn prepare(&mut self, input: [u32; 4]) -> bool {
        self.0.input.write_words(&input) && self.0.output.write_words(&[POISON_BITS; OUTPUT_BYTES / 4])
    }

    fn output(&mut self) -> Option<[u32; 3]> {
        let mut words = [0; 3];
        self.0.output.read_words(&mut words).then_some(words)
    }
}

extern "C" fn helper(_: u64, _: u64, _: u64) -> ! {
    let mut c = CLIENT.lock().take().expect("client set before the helper starts");
    let mut seen = 0u32;
    loop {
        let req = REQ.load(Ordering::Acquire);
        if req == seen {
            let _ = sys::futex::wait(&REQ, seen, sys::WAIT_FOREVER);
            continue;
        }
        seen = req;
        let r = READINGS.load(Ordering::Relaxed);
        let input = Cap::<sys::dev::infer::Tensor>::from_raw(c.input.cap().raw());
        let output = Cap::<sys::dev::infer::Tensor>::from_raw(c.output.cap().raw());
        let a = ml::infer_once(
            Ep(c.ep),
            &mut Mem(&mut c),
            input,
            output,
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
    let (Ok(input), Ok(output)) = (sys::mem::mapped(16), sys::mem::mapped(OUTPUT_BYTES)) else { return Link::Down };
    *CLIENT.lock() = Some(Client { ep: ep as azos_abi::cap::HandleWord, input, output });
    if STACK.take().is_none_or(|s| sys::thread::create(helper, s, 0).is_err()) {
        drop(CLIENT.lock().take());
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
