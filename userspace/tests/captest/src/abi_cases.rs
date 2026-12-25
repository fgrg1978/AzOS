// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Compiled twice, into `captest` and the micro kernel's `CAPTEST.ELF`. It names no kernel and no word width. A kernel that answers differently is the bug.
//! A case that needs a particular grant stays with the kernel that declares it.

use azos_abi::cap::{ty, CapHandle};
use azos_abi::error::Status;

/// ABI operations the cases call. Each one returns the result register.
/// `report` records whether the answer matched.
pub trait Env {
    /// The one refusal this kernel gives a reply to an exchange that never was.
    const NO_EXCHANGE: isize;
    /// `SYS_CAP_CLOSE(handle)`.
    fn close_typed(&mut self, handle: usize) -> isize;
    /// `SYS_CAP_INFO(kind, resource)`.
    fn cap_lookup(&mut self, kind: usize, resource: usize) -> isize;
    /// `SYS_IPC_CALL(endpoint, words)`: 0 when answered, or the error.
    fn fast_call(&mut self, endpoint: usize, words: [usize; 4]) -> isize;
    /// `SYS_IPC_REPLY(handle, words)`.
    fn fast_reply(&mut self, handle: usize, words: [usize; 4]) -> isize;
    /// The monotonic clock, in a word.
    fn uptime(&mut self) -> usize;
    /// Record one result: `ok` is whether the answer matched.
    fn report(&mut self, name: &[u8], ok: bool, rc: isize);
}

fn errno(e: Status) -> isize {
    -(e as isize)
}

/// A handle no table granted. Kind and slot look real; generation 2000
/// does not. Generations start at 1, and a boot grant never gets near 2000.
fn forged() -> usize {
    CapHandle::pack_checked(ty::ENDPOINT, 2000, 5).expect("a slot that fits").to_wire() as usize
}

/// Reads of the clock before it is taken for stopped.
const CLOCK_READS: u32 = 100_000;

/// Run every case; each is reported through `env`.
pub fn run<E: Env>(env: &mut E) {
    // A handle that names no live slot is stale, whatever else it claims.
    // Closing one is checked too.
    let rc = env.close_typed(0);
    env.report(b"abi: close_typed(CAP_NULL) -> -ECAPSTALE", rc == errno(Status::CapStale), rc);
    let rc = env.close_typed(forged());
    env.report(b"abi: close_typed(forged handle) -> -ECAPSTALE", rc == errno(Status::CapStale), rc);

    // Lookup sees only the caller's table. A kind never granted is missing.
    // A kind number the ABI does not define is invalid.
    let rc = env.cap_lookup(ty::TRACE.raw() as usize, 0x0DEA_D000);
    env.report(b"abi: cap_lookup(never granted) -> -ENOENT", rc == errno(Status::NotFound), rc);
    let rc = env.cap_lookup(250, 0);
    env.report(b"abi: cap_lookup(undefined kind) -> -EINVAL", rc == errno(Status::Invalid), rc);

    // A call through a capability that does not resolve reaches nobody.
    // One code covers every reason.
    let rc = env.fast_call(forged(), [1, 2, 3, 4]);
    env.report(b"abi: fast call through a forged endpoint -> -1", rc == -1, rc);
    let rc = env.fast_call(0, [1, 2, 3, 4]);
    env.report(b"abi: fast call through CAP_NULL -> -1", rc == -1, rc);
    // A reply to an exchange that never existed was not delivered: 0 would mean a caller received it.
    let rc = env.fast_reply(0x7f00, [1, 2, 3, 4]);
    env.report(b"abi: reply to no exchange is refused", rc == E::NO_EXCHANGE, rc);

    // Read until it moves. The word may wrap on 32 bits; the step does not. A step back is most of the word, and so is
    // a clock that jumped: between two reads it moves far less than a quarter of one.
    let t0 = env.uptime();
    let mut step = 0;
    for _ in 0..CLOCK_READS {
        step = env.uptime().wrapping_sub(t0);
        if step != 0 {
            break;
        }
    }
    env.report(b"abi: uptime moves, and forward", step != 0 && step <= usize::MAX / 4, step as isize);
}
