// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase V: two threads serve one endpoint (a kernel built with `IPC_GROUP_MAX` above 1; in any other the second is
//! refused and the phase ends there). Two callers are in service at once; then the thread that created the endpoint ends
//! with a call in service, which ends that call alone, and the thread left goes on serving.

use super::*;
use core::sync::atomic::{AtomicIsize, AtomicUsize};

static V_EP: AtomicUsize = AtomicUsize::new(0);
/// The copy of `V_EP` that names the serve class. Open until the phase ends: the group lasts while the process holds one.
static V_SERVE: AtomicUsize = AtomicUsize::new(0);
/// What the join answered: the servers, or an error word.
static V_JOIN: AtomicIsize = AtomicIsize::new(0);
/// Calls taken so far.
static V_TAKEN: AtomicU32 = AtomicU32::new(0);
/// What each caller heard in each round: the thread that served it, plus [`V_TOGETHER`]; or [`V_DIED`].
static V_HEARD: [[AtomicU32; 2]; 2] = [const { [const { AtomicU32::new(0) }; 2] }; 2];
/// Cleared by the kernel as each thread ends.
static V_ALIVE: [AtomicU32; 4] = [const { AtomicU32::new(1) }; 4];

const V_STACK: usize = 16 * 1024;
const V_FOUNDER: u64 = 1;
const V_JOINER: u64 = 2;
const V_TOGETHER: u32 = 0x100;
const V_DIED: u32 = 0x200;
const V_OTHER: u32 = 0x400;
/// Hold the call until `words[1]` calls were taken.
const V_HOLD: u64 = 0x5600_0001;
/// The same, and the founder ends without answering.
const V_HOLD_END: u64 = 0x5600_0002;
const V_ASK: u64 = 0x5600_0003;
/// Answer and end.
const V_END: u64 = 0x5600_0004;

fn v_until(done: impl Fn() -> bool) -> bool {
    let deadline = ms_deadline(5_000);
    while !done() {
        if (sys::uptime() as isize) >= deadline {
            return false;
        }
        sys::sleep(1);
    }
    true
}

/// The creator's handle has no mask, so it names no class of the endpoint's own: a copy does.
fn v_serve_handle(ep: sys::CapRef<'_, sys::targets::Endpoint>) -> Result<sys::Cap<sys::targets::Endpoint>, sys::call_error::TableError> {
    use azos_abi::cap::{caveat, CapPerms};
    use azos_abi::invoke::{CLASS_PER_KIND, CLASS_SERVE};
    let classes = (1u64 << CLASS_PER_KIND) - 1 | 1 << CLASS_SERVE;
    sys::caps::derive_with(ep, CapPerms::READ, 1, 0, &[(caveat::OP_MASK, classes)])
}

extern "C" fn v_server(_: u64, _: u64, me: u64) -> ! {
    if me == V_FOUNDER {
        match sys::ipc::create_endpoint() {
            Ok(ep) => V_EP.store(ep.into_raw(), Ordering::Release),
            Err(_) => sys::thread_exit(1),
        }
    } else {
        v_until(|| V_EP.load(Ordering::Acquire) != 0);
        let Some(ep) = ep_ref(V_EP.load(Ordering::Acquire)) else { sys::thread_exit(1) };
        let joined = match v_serve_handle(ep) {
            Ok(serve) => {
                let joined = answer(&sys::ipc::join(serve.as_ref()), |n| *n as isize);
                V_SERVE.store(serve.into_raw(), Ordering::Release);
                joined
            }
            Err(e) => e.word(),
        };
        V_JOIN.store(joined, Ordering::Release);
        if joined < 0 {
            sys::thread_exit(0);
        }
    }
    loop {
        let Some(req) = sys::ipc::accept() else { continue };
        let op = req.words[0];
        let mut together = false;
        if op == V_HOLD || op == V_HOLD_END {
            V_TAKEN.fetch_add(1, Ordering::AcqRel);
            together = v_until(|| u64::from(V_TAKEN.load(Ordering::Acquire)) >= req.words[1]);
            if op == V_HOLD_END && me == V_FOUNDER {
                sys::thread_exit(0);
            }
        }
        let _ = sys::ipc::reply(req.handle, [me, u64::from(together), 0, 0]);
        if op == V_END {
            sys::thread_exit(0);
        }
    }
}

extern "C" fn v_client(_: u64, _: u64, me: u64) -> ! {
    let Some(ep) = ep_ref(V_EP.load(Ordering::Acquire)) else { sys::thread_exit(1) };
    for (round, op) in [V_HOLD, V_HOLD_END].into_iter().enumerate() {
        let heard = match sys::ipc::call(ep, [op, 2 * (round as u64 + 1), 0, 0]) {
            Ok(w) => w[0] as u32 | if w[1] != 0 { V_TOGETHER } else { 0 },
            Err(sys::call_error::IpcError::PeerDied) => V_DIED,
            Err(_) => V_OTHER,
        };
        V_HEARD[round][me as usize].store(heard, Ordering::Release);
        v_until(|| V_HEARD[round].iter().all(|h| h.load(Ordering::Acquire) != 0));
    }
    sys::thread_exit(0)
}

fn v_thread(stacks: usize, n: usize, entry: sys::ThreadEntry, arg: u64) -> bool {
    // Dropping the handle leaves the thread running.
    // SAFETY: stack `n` of the mapping is this thread's alone, and `phase` unmaps it only after the thread cleared its word, a static.
    unsafe { sys::thread::create_with_tls(entry, stacks + (n + 1) * V_STACK, arg, V_ALIVE[n].as_ptr(), 0) }.is_ok()
}

pub fn phase() {
    sys::println(b"[IPCTEST] V: two threads serve one endpoint");
    let Ok(stacks) = sys::mem::map_anon(4 * V_STACK, sys::mem::Prot::READ_WRITE) else {
        expect_true(b"V/memory for the threads", false, -1);
        return;
    };
    let base = stacks.as_ptr() as usize;
    let mut threads = 2;
    if !v_thread(base, 0, v_server, V_FOUNDER) || !v_thread(base, 1, v_server, V_JOINER) {
        expect_true(b"V/two server threads", false, -1);
        return;
    }
    v_until(|| V_JOIN.load(Ordering::Acquire) != 0);
    let joined = V_JOIN.load(Ordering::Acquire);
    // A kernel built for more servers than one has no reason to refuse the second.
    if joined == -(sys::Status::Quota as isize) && azos_limits::IPC_GROUP_MAX == 1 {
        sys::println(b"[IPCTEST] V: this kernel serves an endpoint with one task");
    } else {
        expect_eq(b"V/two tasks serve", joined, 2);
        threads = 4;
        if !v_thread(base, 2, v_client, 0) || !v_thread(base, 3, v_client, 1) {
            expect_true(b"V/two client threads", false, -1);
            return;
        }
        let heard = |round: usize| {
            v_until(|| V_HEARD[round].iter().all(|h| h.load(Ordering::Acquire) != 0));
            let [a, b] = [0, 1].map(|c: usize| V_HEARD[round][c].load(Ordering::Acquire));
            (a.min(b), a.max(b))
        };
        let (a, b) = heard(0);
        let both = (a, b) == (V_FOUNDER as u32 | V_TOGETHER, V_JOINER as u32 | V_TOGETHER);
        expect_true(b"V/two callers in service at once", both, (a << 12 | b) as isize);
        let (a, b) = heard(1);
        let one = (a, b) == (V_JOINER as u32 | V_TOGETHER, V_DIED);
        expect_true(b"V/the founder's end ends its call alone", one, (a << 12 | b) as isize);
    }
    let ep = ep_ref(V_EP.load(Ordering::Acquire));
    let ask = |op| ep.map_or(-1, |ep| answer(&sys::ipc::call(ep, [op, 0, 0, 0]), |w| w[0] as isize));
    if threads == 4 {
        let left = ask(V_ASK);
        expect_eq(b"V/the server left goes on", left, V_JOINER as isize);
        if left == V_JOINER as isize && RESULTS.failures() == 0 {
            sys::println(b"[IPCTEST] V: PASS the group served and outlived its founder");
        }
    }
    let _ = ask(V_END);
    let ended = v_until(|| V_ALIVE[..threads].iter().all(|t| t.load(Ordering::Acquire) == 0));
    expect_true(b"V/every thread ended", ended, threads as isize);
    if ended {
        // SAFETY: all the threads on these stacks have ended.
        let _ = unsafe { sys::mem::unmap_anon(stacks, 4 * V_STACK) };
    }
    for h in [&V_SERVE, &V_EP] {
        let _ = sys::caps::close(h.load(Ordering::Acquire));
    }
}
