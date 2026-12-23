// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Infer client with no system call, included by path from the host suite. Anything other than a class is a missing verdict, and L1 stops on that.
//! Millimetre readings become `f32` bits with integer arithmetic. The two tensors are lent (`CAP_MODE_DUP`), not moved.

/// First eight bytes of the SHA-256 of `/fat/BEHAVIOR.MBL`'s manifest, little-endian. The build checks this (`make_mbl.py --expect-ref-from`).
pub const BEHAVIOR_MODEL_REF: u64 = 0xb51c47d0518116ac;

pub const INFER_ENDPOINT: &[u8] = b"infer";

pub const CLASS_GO: u8 = 0;
pub const CLASS_TURN: u8 = 1;
pub const CLASS_STOP: u8 = 2;
/// Anything at or above this is malformed.
pub const CLASSES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MlOutcome {
    Verdict(u8),
    /// No reply in the budget, or the signed worst case does not fit the deadline.
    Late,
    /// Nobody serves the endpoint, it holds no such model, or it is not ready or busy.
    Unavailable,
    /// Answered, but not with a class: failed run, other model, non-numeric logits, or a class out of range.
    Malformed,
}

impl MlOutcome {
    /// One word for the helper thread to hand across.
    pub const fn to_word(self) -> u32 {
        match self {
            MlOutcome::Verdict(c) => c as u32,
            MlOutcome::Late => 0x100,
            MlOutcome::Unavailable => 0x101,
            MlOutcome::Malformed => 0x102,
        }
    }

    pub const fn from_word(w: u32) -> MlOutcome {
        match w {
            0..=0xFF => MlOutcome::Verdict(w as u8),
            0x100 => MlOutcome::Late,
            0x101 => MlOutcome::Unavailable,
            _ => MlOutcome::Malformed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// The row grants none: no model is asked.
    None,
    Held(u32),
    /// The row grants it and this task does not hold it: every verdict is missing.
    Unheld,
}

/// Only `NotFound` is "granted none". Every other failure is [`Grant::Unheld`].
pub fn grant_of(ret: isize) -> Grant {
    if ret > 0 {
        Grant::Held(ret as u32)
    } else if ret == Status::NotFound.to_syscall_ret() as isize || cfg!(feature = "ml-grant-canary") {
        Grant::None
    } else {
        Grant::Unheld
    }
}

/// With L1 on, ask only on two fresh distances. Without them the verdict is missing, so the robot stops.
/// A dead rangefinder is where the floor is gone, and the model must not turn itself off there.
pub fn verdict_for(
    avoid: bool,
    front_mm: Option<u16>,
    right_mm: Option<u16>,
    ask: impl FnOnce(u16, u16) -> (crate::behave::Ml, Option<MlOutcome>),
) -> (crate::behave::Ml, Option<MlOutcome>) {
    use crate::behave::Ml;
    if !avoid {
        return (Ml::Off, None);
    }
    match (front_mm, right_mm) {
        (Some(f), Some(r)) => ask(f, r),
        _ if cfg!(feature = "ml-unaskable-canary") => (Ml::Off, None),
        _ => (Ml::Missing, Some(MlOutcome::Unavailable)),
    }
}

/// Non-classes are `Ml::Missing`.
pub fn verdict_of(outcome: MlOutcome) -> crate::behave::Ml {
    use crate::behave::Ml;
    match outcome {
        MlOutcome::Verdict(CLASS_GO) => Ml::Go,
        MlOutcome::Verdict(CLASS_TURN) => Ml::Turn,
        MlOutcome::Verdict(CLASS_STOP) => Ml::Stop,
        MlOutcome::Verdict(_) | MlOutcome::Late | MlOutcome::Unavailable | MlOutcome::Malformed => Ml::Missing,
    }
}

use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::ipc_msg::{CAP_MODE_DUP, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS};
use azos_devif::infer::{Done, Tensor, HINT_NONE};
use azos_devif::{outcome, Cap, IdlError, IdlResult, InferCall, InferClient, MsgDesc, Out, Transport};

/// Three logits as `f32`. The input is [`input_words`]: four words, 16 bytes.
pub const OUTPUT_BYTES: usize = 12;

/// `0.5f32`.
const HALF_BITS: u32 = 0x3F00_0000;
/// `0.9f32`.
const NINE_TENTHS_BITS: u32 = 0x3F66_6666;
/// Quiet NaN written before the call, so an `OK` that wrote nothing is malformed, never a class.
pub const POISON_BITS: u32 = 0x7FC0_0000;

const INPUT_RIGHTS: u16 = CapPerms::READ.union(CapPerms::MAP).bits() as u16;
const OUTPUT_RIGHTS: u16 = CapPerms::RW.union(CapPerms::MAP).bits() as u16;

/// Bit pattern of `n as f32 / 1000.0`, integer only, rounded to nearest even.
pub fn f32_bits_of_milli(n: u16) -> u32 {
    if n == 0 {
        return 0;
    }
    let num = n as u64;
    // Exponent e with 2^e <= n/1000 < 2^(e+1). n is 1..=65535, so e is -10..=6.
    let mut e: i32 = -10;
    while e < 6 {
        let next = e + 1;
        let (lhs, rhs) = if next < 0 { (num << (-next), 1000u64) } else { (num, 1000u64 << next) };
        if lhs >= rhs {
            e = next;
        } else {
            break;
        }
    }
    // The 24-bit significand: round(n * 2^(23 - e) / 1000).
    let shift = (23 - e) as u32;
    let scaled = num << shift;
    let mut q = scaled / 1000;
    let r = scaled % 1000;
    if 2 * r > 1000 || (2 * r == 1000 && q & 1 == 1) {
        q += 1;
    }
    if q == 1 << 24 {
        q >>= 1;
        e += 1;
    }
    (((e + 127) as u32) << 23) | (q as u32 & 0x007F_FFFF)
}

pub fn input_words(front_mm: u16, right_mm: u16) -> [u32; 4] {
    [f32_bits_of_milli(front_mm), f32_bits_of_milli(right_mm), HALF_BITS, NINE_TENTHS_BITS]
}

/// Largest of three `f32` bit patterns. Ties keep the first, as `v[i] > v[best]` does. `None` if a logit is not finite.
pub fn argmax3_bits(l: [u32; 3]) -> Option<u8> {
    // Sign-magnitude to an order-preserving key; -0.0 is +0.0, as in `>`.
    let key = |b: u32| -> Option<u32> {
        if (b >> 23) & 0xFF == 0xFF {
            return None;
        }
        let b = if b == 0x8000_0000 { 0 } else { b };
        Some(if b >> 31 == 1 { !b } else { b | 0x8000_0000 })
    };
    let k = [key(l[0])?, key(l[1])?, key(l[2])?];
    let mut best = 0usize;
    for i in 1..3 {
        if k[i] > k[best] {
            best = i;
        }
    }
    Some(best as u8)
}

/// Duplicates caps requested for transfer, retaining the originals. Entry 0 is the input, entry 1 the output.
pub struct Lending<T>(pub T);

impl<T: Transport> Transport for Lending<T> {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        let n = (msg.n_caps as usize).min(msg.caps.len());
        for (i, c) in msg.caps[..n].iter_mut().enumerate() {
            if c.mode & !CAP_MODE_SAME_RIGHTS == CAP_MODE_MOVE {
                c.mode = CAP_MODE_DUP;
                c.rights = if i == 0 { INPUT_RIGHTS } else { OUTPUT_RIGHTS };
            }
        }
        self.0.call(msg)
    }
}

pub trait TensorMem {
    /// Write the input and poison the output. `false`: the call is not made.
    fn prepare(&mut self, input: [u32; 4]) -> bool;
    /// The three logits the server wrote. `None`: the output cannot be read.
    fn output(&mut self) -> Option<[u32; 3]>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Served,
    /// The service answered with this outcome code (`azos_devif::outcome`).
    Code(u32),
    /// The call did not reach a server, or no answer came back.
    Transport(IdlError),
    /// The memory objects could not be written or read.
    Memory,
    /// `OK`, but the output holds no finite logits.
    BadLogits,
    /// `OK`, but the reply's `model_hash` is not the model asked for.
    WrongModel(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub outcome: MlOutcome,
    pub why: Why,
    /// What the service says ran: meaningful for a verdict, zero otherwise.
    pub done: Done,
    /// The logits' bit patterns: meaningful for a verdict, zero otherwise.
    pub logits: [u32; 3],
}

impl Attempt {
    pub const fn missing(outcome: MlOutcome, why: Why) -> Attempt {
        Attempt { outcome, why, done: Done { model_hash: 0, variant_id: 0, backend: 0, latency_us: 0, energy_uj: 0 }, logits: [0; 3] }
    }
}

/// `REFUSED` (no signed worst case fits the deadline) is `Late`. No model, not ready, busy, or no backend is `Unavailable`. Anything else is `Malformed`.
pub fn outcome_of_code(code: u32) -> MlOutcome {
    // Canary `infer-refusal-canary` (host suite only, never enabled by a build): a refusal passes as a class. The suite must catch it.
    if cfg!(feature = "infer-refusal-canary") {
        return MlOutcome::Verdict(0);
    }
    match code {
        outcome::REFUSED => MlOutcome::Late,
        outcome::NO_RESOURCE | outcome::NOT_READY | outcome::BUSY | outcome::UNSUPPORTED | outcome::NO_SERVER => {
            MlOutcome::Unavailable
        }
        _ => MlOutcome::Malformed,
    }
}

/// A passed deadline is `Late`. No server reached is `Unavailable`. A reply that is not the interface's is `Malformed`.
pub fn outcome_of_error(e: IdlError) -> MlOutcome {
    match e {
        IdlError::DeadlineExpired => MlOutcome::Late,
        IdlError::Transport(code) if code as i64 == Status::Deadline.to_syscall_ret() => MlOutcome::Late,
        IdlError::Transport(_) | IdlError::PeerDied | IdlError::NoConnection | IdlError::Refused | IdlError::Unsupported => {
            MlOutcome::Unavailable
        }
        IdlError::BadInterface | IdlError::BadOp | IdlError::LevelTooNew | IdlError::Malformed => MlOutcome::Malformed,
    }
}

/// One `Infer::infer` before absolute `deadline_ns` (monotonic). The service refuses a call it cannot finish in time.
pub fn infer_once<T: Transport, M: TensorMem>(
    transport: T,
    mem: &mut M,
    input: Cap<Tensor>,
    output: Cap<Tensor>,
    model_ref: u64,
    deadline_ns: u64,
    front_mm: u16,
    right_mm: u16,
) -> Attempt {
    if !mem.prepare(input_words(front_mm, right_mm)) {
        return Attempt::missing(MlOutcome::Unavailable, Why::Memory);
    }
    let mut client = InferClient::new(Lending(transport)).with_deadline(deadline_ns);
    let Out { code, value: done } = match client.infer(model_ref, input, output, HINT_NONE) {
        Ok(out) => out,
        Err(e) => return Attempt::missing(outcome_of_error(e), Why::Transport(e)),
    };
    if code != outcome::OK {
        return Attempt::missing(outcome_of_code(code), Why::Code(code));
    }
    // The model bundle can be replaced while this loop runs.
    // Canary `infer-model-canary` (host suite only) skips the check.
    if done.model_hash != model_ref && !cfg!(feature = "infer-model-canary") {
        return Attempt::missing(MlOutcome::Malformed, Why::WrongModel(done.model_hash));
    }
    let Some(logits) = mem.output() else {
        return Attempt::missing(MlOutcome::Malformed, Why::Memory);
    };
    match argmax3_bits(logits) {
        Some(class) if class < CLASSES => Attempt { outcome: MlOutcome::Verdict(class), why: Why::Served, done, logits },
        _ => Attempt::missing(MlOutcome::Malformed, Why::BadLogits),
    }
}

/// What a waiting call does with the helper's flag and the time left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    Take,
    Late,
    Wait(u64),
}

/// The deadline decides before the flag: a reply seen after it is `Late`, the stop is already chosen and the
/// readings it answers are older than the budget.
pub fn poll(done: u32, seq: u32, left_ns: u64) -> Poll {
    if left_ns == 0 {
        Poll::Late
    } else if done == seq {
        Poll::Take
    } else {
        Poll::Wait(left_ns)
    }
}

/// A blocked call has no timeout of its own, so the caller waits outside it.
pub trait Caller {
    /// An earlier call has not come back: no second one is made behind it.
    fn busy(&self) -> bool;
    /// Wait at most `budget_ns`. `None` if no reply came.
    fn call(&mut self, front_mm: u16, right_mm: u16, budget_ns: u64) -> Option<MlOutcome>;
}

/// A call still out, or one that misses the budget, is `Late`.
pub fn cycle(c: &mut impl Caller, front_mm: u16, right_mm: u16, budget_ns: u64) -> MlOutcome {
    if c.busy() {
        return MlOutcome::Late;
    }
    match c.call(front_mm, right_mm, budget_ns) {
        Some(o) => o,
        // Canary `ml-timeout-canary` (host suite only, never enabled by a build): a timeout passes as a class.
        None if cfg!(feature = "ml-timeout-canary") => MlOutcome::Verdict(CLASS_GO),
        None => MlOutcome::Late,
    }
}
