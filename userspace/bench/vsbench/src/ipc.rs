// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IPC lanes: call/reply round trips, port and v2 calls, the SPSC ring and frame streams.
use crate::bench_core::{batch, batch_tail, ticks_to_ns, Abi, Ipc, Role, IPC_RENDEZVOUS_TRIES, IPC_RETRY_BUDGET, IPC_SENTINEL, N_IPC, N_IPC_TOTAL, N_IPC_WARM};
#[cfg(feature = "azos")]
use crate::bench_core::N_VDSO;
use crate::{put_i, put_u, report, report_tail, fail_line, SIDE};

/// One round trip, retried through the spurious-failure budget. Rendezvous, warm-up and the measured batch all use it, so a designed retry is not reported as warm-up failure.
fn rt_retry(abi: &(impl Abi + Ipc), peer: u64, val: u64, spurious: &mut u64) -> Result<(), i64> {
    let mut last = 0i64;
    for _ in 0..IPC_RETRY_BUDGET {
        match abi.round_trip(peer, val) {
            Ok(v) => { core::hint::black_box(v); return Ok(()); }
            Err(code) => { last = code; *spurious += 1; }
        }
    }
    Err(last)
}

/// IPC round trip. A failed trip is never counted (a failure returns faster than a real trip) and suppresses the line.
pub(crate) fn ipc_roundtrip(abi: &(impl Abi + Ipc), floor_ns: u64) -> Option<u64> {
    let peer = match abi.spawn_peer() {
        // Child serves `N_IPC_TOTAL` and exits. Both counts come from that.
        Some(Role::Server) => abi.serve(N_IPC_TOTAL),
        Some(Role::Client(p)) => p,
        None => {
            abi.write(b"[VSBENCH] ipc-roundtrip: fork failed, skipped\n");
            return None;
        }
    };

    // Parent can return from fork before the child is scheduled. The fast call gives up instead of blocking, so yield and retry.
    let mut up = false;
    for _ in 0..IPC_RENDEZVOUS_TRIES {
        if abi.round_trip(peer, 0).is_ok() { up = true; break; }
        abi.yield_now();
    }
    if !up {
        abi.write(b"[VSBENCH] ipc-roundtrip: peer never answered, no number\n");
        return None;
    }

    // Unmeasured. A cold path's first trips are not the steady cost.
    let mut spurious = 0u64;
    for i in 0..N_IPC_WARM {
        if let Err(code) = rt_retry(abi, peer, i, &mut spurious) {
            abi.write(b"[VSBENCH] ipc-roundtrip: warm-up exhausted retries at i=");
            put_u(abi, i);
            abi.write(b" rc=");
            put_i(abi, code);
            abi.write(b", no number reported\n");
            return None;
        }
    }
    // Retries spent warming up are not part of the measured rate.
    spurious = 0;

    // A `-1` is the K-C10 backstop in `dispatch.rs` after `MAX_SPURIOUS_WAKES`, or a slot shortage, not a dead server. Retries count in the cost of N completed trips, and the count is printed.
    let mut gave_up = 0i64;
    // Switches around the batch: a blocking trip should cost two. `switch-loaded` cannot show it (AzOS switched 500 of 500 yields, Linux 0 of 500, because `sched_yield` re-elects the running task when nothing else is runnable). Here both sides block.
    let ipc_sw_before = abi.ctx_switches();
    let ticks = batch(N_IPC, || {
        if let Err(code) = rt_retry(abi, peer, 1, &mut spurious) { gave_up = code; }
    });

    // Tail: a spurious `-1` (~1 call in 30) does not show in the mean.
    let mut tail_spurious = 0u64;
    let tail_rt = batch_tail(N_IPC, || {
        let _ = rt_retry(abi, peer, 1, &mut tail_spurious);
    });
    report_tail(abi, b"ipc-rt ", &tail_rt);

    // Peer stays up for the ring lanes. [`release_peer`] stops it later.

    if gave_up != 0 {
        abi.write(b"[VSBENCH] ipc-roundtrip: retry budget exhausted rc=");
        put_i(abi, gave_up);
        abi.write(b", no number\n");
    } else {
        report(abi, b"ipc-roundtrip", ticks, N_IPC, floor_ns);
        match (ipc_sw_before, abi.ctx_switches()) {
            (Some((v0, i0)), Some((v1, i1))) => {
                let total = (v1 - v0) + (i1 - i0);
                abi.write(b"[VSBENCH] ");
                abi.write(SIDE);
                abi.write(b" ipc-roundtrip switches = ");
                put_u(abi, total);
                abi.write(b" over ");
                put_u(abi, N_IPC);
                abi.write(b" round trips");
                if total > 0 {
                    abi.write(b", ");
                    put_u(abi, ticks_to_ns(ticks) / total);
                    abi.write(b" ns per SWITCH");
                }
                abi.write(b"\n");
            }
            _ => {}
        }
        abi.write(b"[VSBENCH] ipc-retries = ");
        put_u(abi, spurious);
        abi.write(b" spurious failures over ");
        put_u(abi, N_IPC);
        abi.write(b" round trips\n");
    }
    Some(peer)
}

/// `ipc-roundtrip-port`: same trip, server waits on one port (`crate::ipc_proto::port`), same floor as `ipc-roundtrip`.
/// The gap is one wait over every source: AzOS port wake plus a poll accept, no fast-path hand-off. Linux `epoll_wait` then `read`. A failed call suppresses the line.
pub(crate) fn port_roundtrip(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use crate::ipc_proto::port::{PORT_END, PORT_SETUP};
    let mut spurious = 0u64;
    if rt_retry(abi, peer, PORT_SETUP, &mut spurious).is_err() {
        abi.write(b"[VSBENCH] ipc-roundtrip-port: the server took no PORT_SETUP, no number\n");
        return;
    }
    let mut gave_up = 0i64;
    for i in 0..N_IPC_WARM {
        if let Err(code) = rt_retry(abi, peer, i, &mut spurious) { gave_up = code; }
    }
    spurious = 0;
    let ticks = batch(N_IPC, || {
        if let Err(code) = rt_retry(abi, peer, 1, &mut spurious) { gave_up = code; }
    });
    if rt_retry(abi, peer, PORT_END, &mut spurious).is_err() {
        abi.write(b"[VSBENCH] ipc-roundtrip-port: the server never left the port\n");
    }
    if gave_up != 0 {
        abi.write(b"[VSBENCH] ipc-roundtrip-port: retry budget exhausted rc=");
        put_i(abi, gave_up);
        abi.write(b", no number\n");
        return;
    }
    report(abi, b"ipc-roundtrip-port", ticks, N_IPC, floor_ns);
}

/// `ipc-call-v2`: `SYS_IPC_CALL` with a `MsgDesc`, no deadline. `ipc-call-v2-dl`: same call, absolute deadline 1 ms ahead (the server row declares a per-call budget).
/// Both are descriptor accept plus `SYS_IPC_REPLY`, not the register fast path of `ipc-roundtrip`. They price `call_v2` and the deadline's share. A failed call suppresses the line.
#[cfg(feature = "azos")]
pub(crate) fn v2_lanes(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use azos_libsys as sys;
    use crate::ipc_proto::v2::{V2_END, V2_SETUP};
    let mut spurious = 0u64;
    if rt_retry(abi, peer, V2_SETUP, &mut spurious).is_err() {
        abi.write(b"[VSBENCH] ipc-call-v2: the server took no V2_SETUP, no number\n");
        return;
    }
    let Some(ep) = sys::CapRef::<sys::targets::Endpoint>::from_raw(peer as azos_libsys::HandleWord) else {
        abi.write(b"[VSBENCH] ipc-call-v2: no endpoint handle, no number\n");
        return;
    };
    let call = |val: u64, window_ns: u64| -> Result<(), i64> {
        let mut m = sys::MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..sys::MsgDesc::default() };
        m.words[0] = val;
        if window_ns != 0 {
            m.deadline = sys::vdso_now_ns() + window_ns;
        }
        match sys::ipc::call_msg(ep, &mut m) {
            Ok(()) if m.words[0] == val.wrapping_add(1) => Ok(()),
            Ok(()) => Err(-1),
            Err(e) => Err(-i64::from(e.code())),
        }
    };
    for (name, window_ns) in [(&b"ipc-call-v2"[..], 0u64), (&b"ipc-call-v2-dl"[..], 1_000_000u64)] {
        let mut bad = 0i64;
        for i in 0..N_IPC_WARM {
            if let Err(e) = call(i, window_ns) { bad = e; }
        }
        let ticks = batch(N_IPC, || {
            if let Err(e) = call(1, window_ns) { bad = e; }
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] ");
            abi.write(name);
            abi.write(b": a call failed rc=");
            put_i(abi, bad);
            abi.write(b", no number\n");
        } else {
            report(abi, name, ticks, N_IPC, floor_ns);
        }
    }
    if call(V2_END, 0).is_err() {
        abi.write(b"[VSBENCH] ipc-call-v2: the server never left the descriptor loop\n");
    }
    abi.write(b"[VSBENCH] ipc-chain-3: no number on this ABI (the three-server chain needs two more server images); the chain is a ktest and the chaintest demonstrator\n");
}

/// Stop the `ipc-roundtrip` server with the sentinel, retried. A spurious `-1` (K-C10, see [`rt_retry`]) is printed: the server would stay runnable under later lanes.
pub(crate) fn release_peer(abi: &(impl Abi + Ipc), peer: u64) {
    let mut spurious = 0u64;
    if let Err(code) = rt_retry(abi, peer, IPC_SENTINEL, &mut spurious) {
        abi.write(b"[VSBENCH] ipc server NOT released rc=");
        put_i(abi, code);
        abi.write(b": it stays runnable under every later lane\n");
    }
}

// Linux measures the same work where it has it (`abi_linux.rs`): `notify-*` is `futex` on the same word, `ring-*` is the same SPSC core over `MAP_SHARED` and `futex`, `taskinfo [call]` is `getrusage`. `sensor-read-*` and `taskinfo [vdso]` have no Linux object. They print on `azos` only, and `tools/bench/vsbench_compare.sh` justifies each missing number.


/// Round trips in `ring-pingpong`, as `ipc-roundtrip`'s `N_IPC`. Shared with `crate::abi_linux::ring_lanes`, like the counts below.
pub(crate) const N_RING: u64 = 500;
pub(crate) const N_RING_WARM: u64 = 50;
/// Items in `ring-stream`: 32 ring-fulls.
pub(crate) const N_RING_STREAM: u64 = 4096;
/// `ring-stream`'s canary: sharing one hart, both sides together may enter
/// the kernel at most once per this many items. A correct ring enters a few times per ring-full (128). A ring that entered per item fails it 16-fold.
pub(crate) const RING_CANARY_DIVISOR: u64 = 8;

/// SPSC ring in one shared page, against `ipc-roundtrip` with the same peer (`VSSRV.ELF`).
/// `ring-pingpong` is depth-1: both rings are empty when the other side looks, so every trip sleeps and wakes (two waits, two wakes, two switches at `-smp 1`). It prices notify/wait, not the lock-free ring. `ring-stream` pushes `N_RING_STREAM` items one way and prints both sides' kernel entries.
#[cfg(feature = "azos")]
pub(crate) fn ring_lanes(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use crate::ipc_proto::ring::*;
    use azos_libsys as sys;
    let cap = sys::call_error::word_of(sys::mem::create(1, sys::SHM_RW));
    if cap <= 0 { fail_line(abi, b"ring shm_create", cap as i64); return; }
    let va = sys::call_error::word_of(sys::mem::map(cap as azos_libsys::HandleWord));
    if va <= 0 { fail_line(abi, b"ring shm_map", va as i64); return; }
    let req = sys::SpscRing { base: va as usize, cap: RING_CAP };
    let resp = sys::SpscRing { base: va as usize + RING_RESP_OFFSET, cap: RING_CAP };
    req.init();
    resp.init();

    // Empty path, nothing sleeps. A wake with no waiter, and a wait whose word already changed (`Again`). Both resolve (region, offset) from this mapping and take the waiter-table lock: that is their cost over the syscall floor.
    let w0 = req.base;
    let t_wk = batch(N_VDSO, || { core::hint::black_box(sys::call_error::word_of(sys::futex::wake(w0, 1))); });
    let t_wt = batch(N_VDSO, || { core::hint::black_box(sys::call_error::word_of(sys::futex::wait(w0, 1, sys::WAIT_FOREVER))); });
    if sys::call_error::word_of(sys::futex::wake(w0, 1)) != 0 || sys::call_error::word_of(sys::futex::wait(w0, 1, sys::WAIT_FOREVER)) != -(sys::Status::Again as isize) {
        fail_line(abi, b"futex empty-path answers", -1);
    } else {
        report(abi, b"notify-wake-empty", t_wk, N_VDSO, floor_ns);
        report(abi, b"notify-wait-eagain", t_wt, N_VDSO, floor_ns);
    }
    // A word nobody can read (outside every mapping of this task) is refused, never keyed.
    if sys::call_error::word_of(sys::futex::wake(0x1000, 1)) != -(sys::Status::Fault as isize) {
        fail_line(abi, b"notify on an unmapped address", sys::call_error::word_of(sys::futex::wake(0x1000, 1)) as i64);
    }
    // SHARE, not MOVE. A move would drop this side's mapping, and the futex key is resolved from it.
    let (Some(ep), Some(shm)) = (sys::CapRef::<sys::targets::Endpoint>::from_raw(peer as azos_libsys::HandleWord), sys::CapRef::<sys::targets::Shm>::from_raw(cap as azos_libsys::HandleWord)) else {
        fail_line(abi, b"ring setup call", -1);
        return;
    };
    match sys::ipc::call_sharing(ep, [RING_SETUP, 0, 0, 0], shm) {
        Ok(r) if r[0] == RING_SETUP + 1 => {}
        Ok(r) => { fail_line(abi, b"ring setup refused by peer", r[0] as i64); return; }
        Err(e) => { fail_line(abi, b"ring setup call", -(e.code() as i64)); return; }
    }

    let mut st = sys::RingStats::default();
    let mut bad = 0u64;
    for i in 0..N_RING_WARM {
        sys::ring_push(&req, ring_tag(TAG_PING, i), &mut st);
        if sys::ring_pop(&resp, &mut st) != ring_tag(TAG_PING, i) + 1 { bad += 1; }
    }
    let mut st = sys::RingStats::default();
    let sw0 = abi.ctx_switches();
    let mut i = 0u64;
    let t_pp = batch(N_RING, || {
        sys::ring_push(&req, ring_tag(TAG_PING, i), &mut st);
        if sys::ring_pop(&resp, &mut st) != ring_tag(TAG_PING, i) + 1 { bad += 1; }
        i += 1;
    });
    let sw1 = abi.ctx_switches();
    if bad != 0 || st.timeouts != 0 {
        fail_line(abi, b"ring-pingpong wrong answers or lost wakes", -((bad + st.timeouts) as i64));
    } else {
        report(abi, b"ring-pingpong", t_pp, N_RING, floor_ns);
        abi.write(b"[VSBENCH] ring-pingpong client entries: waits=");
        put_u(abi, st.waits);
        abi.write(b" wakes=");
        put_u(abi, st.wakes);
        if let (Some((v0, i0)), Some((v1, i1))) = (sw0, sw1) {
            abi.write(b" switches=");
            put_u(abi, (v1 - v0) + (i1 - i0));
        }
        abi.write(b" over ");
        put_u(abi, N_RING);
        abi.write(b" round trips\n");
    }

    let mut st = sys::RingStats::default();
    let mut peer_entries = 0u64;
    let mut peer_hart = u64::MAX;
    let t_st = batch(1, || {
        for i in 0..N_RING_STREAM {
            sys::ring_push(&req, ring_tag(TAG_STREAM, i), &mut st);
        }
        sys::ring_push(&req, ring_tag(TAG_STREAM_END, 0), &mut st);
        peer_entries = sys::ring_pop(&resp, &mut st);
        peer_hart = sys::ring_pop(&resp, &mut st);
    });
    let (peer_count, peer_ops) = (peer_entries >> 32, peer_entries & 0xFFFF_FFFF);
    let my_hart = abi.current_cpu().unwrap_or(u64::MAX - 1);
    let client_ops = st.waits + st.wakes;
    if peer_count != N_RING_STREAM || st.timeouts != 0 {
        fail_line(abi, b"ring-stream lost items or wakes", -(st.timeouts as i64) - 1);
    } else {
        report(abi, b"ring-stream", t_st, N_RING_STREAM, floor_ns);
    }
    abi.write(b"[VSBENCH] ring-stream kernel entries: client=");
    put_u(abi, client_ops);
    abi.write(b" server=");
    put_u(abi, peer_ops);
    abi.write(b" over ");
    put_u(abi, N_RING_STREAM);
    abi.write(b" items, client hart=");
    put_u(abi, my_hart);
    abi.write(b" server hart=");
    put_u(abi, peer_hart);
    abi.write(b"\n");
    // Checked where it is deterministic: on one hart the sides alternate in whole ring-fulls, so a correct ring enters a few times per `RING_CAP` items. One entry per item fails.
    if my_hart == peer_hart && (client_ops + peer_ops) * RING_CANARY_DIVISOR > N_RING_STREAM {
        fail_line(abi, b"ring-stream entered the kernel while neither empty nor full",
            (client_ops + peer_ops) as i64);
    }

    sys::ring_push(&req, ring_tag(TAG_STOP, 0), &mut st);
    if sys::ring_pop(&resp, &mut st) != RING_STOP_ACK {
        fail_line(abi, b"ring stop", -5);
    }
}

/// Frames in `frame-stream`. Shared with `crate::abi_linux::frame_lanes`.
pub(crate) const N_FRAMES: u64 = 1024;

/// What one `frame-stream` drain saw.
#[derive(Default)]
pub(crate) struct FrameRun {
    /// Frames that were not the one expected (length, pattern, `seq`).
    bad: u64,
    /// This side's sleeps and doorbells.
    waits: u64,
    wakes: u64,
    /// The producer's, from its closing stats frame.
    peer_waits: u64,
    peer_wakes: u64,
    /// Sleeps that ended by timeout (a lost doorbell).
    timeouts: u64,
}

/// Drain `n` frames and the producer's stats frame. `wait(addr, expected) -> timed_out` and `wake(addr)` are the kernel notify (AzOS) or `futex` (Linux).
pub(crate) fn frame_consume(
    r: &azos_libsys::SpscBytes,
    n: u64,
    wait: impl Fn(usize, u32) -> bool,
    wake: impl Fn(usize),
) -> FrameRun {
    use crate::ipc_proto::frame::*;
    use azos_libsys::{RingSleep, RingStep};
    let mut run = FrameRun::default();
    let mut buf = [0u8; FRAME_PAYLOAD_BYTES];
    let mut i = 0u64;
    while i <= n {
        let (step, info) = r.try_pop(&mut buf);
        match step {
            RingStep::Blocked => {
                if let RingSleep::Wait { addr, expected } = r.consumer_sleep() {
                    run.waits += 1;
                    if wait(addr, expected) { run.timeouts += 1; }
                    r.consumer_woke();
                }
                continue;
            }
            RingStep::DoneWake { addr } => {
                run.wakes += 1;
                wake(addr);
            }
            RingStep::Done => {}
        }
        if info.seq as u64 != i { run.bad += 1; }
        if i < n {
            if !frame_ok(&buf, info.len, i) { run.bad += 1; }
        } else if info.len as usize == FRAME_STATS_BYTES {
            let w = |k: usize| u64::from_le_bytes([buf[k], buf[k + 1], buf[k + 2], buf[k + 3],
                                                   buf[k + 4], buf[k + 5], buf[k + 6], buf[k + 7]]);
            run.peer_waits = w(0);
            run.peer_wakes = w(8);
        } else {
            run.bad += 1;
        }
        i += 1;
    }
    run
}

/// The `frame-stream` lane, and the kernel entries both sides made.
pub(crate) fn frame_report(abi: &impl Abi, t: u64, run: &FrameRun, floor_ns: u64) {
    if run.bad != 0 || run.timeouts != 0 {
        fail_line(abi, b"frame-stream wrong frames or lost wakes", -((run.bad + run.timeouts) as i64));
        return;
    }
    report(abi, b"frame-stream", t, N_FRAMES, floor_ns);
    abi.write(b"[VSBENCH] frame-stream entries: consumer=");
    put_u(abi, run.waits);
    abi.write(b"+");
    put_u(abi, run.wakes);
    abi.write(b" producer=");
    put_u(abi, run.peer_waits);
    abi.write(b"+");
    put_u(abi, run.peer_wakes);
    abi.write(b" over ");
    put_u(abi, N_FRAMES);
    abi.write(b" frames of 1440 B\n");
}

/// `frame-stream`: a 1440-byte frame, one way, on the byte-slot ring the kernel's sensor streams use (`SpscBytes` + `BytesProducer`, 16 slots). The consumer drains what is there and sleeps on the doorbell only when the ring is empty.
/// The producer is `VSSRV.ELF` in ring 3 and waits on the tail when the ring is full. The kernel's producer never waits and rings the doorbell by a direct call, not a syscall, so this producer pays two syscalls the kernel's does not. It does not measure a camera or a LiDAR (the QEMU ones are generated), and a kernel stream is off in this image.
#[cfg(feature = "azos")]
pub(crate) fn frame_lanes(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use crate::ipc_proto::frame::*;
    use azos_libsys as sys;
    let pages = FRAME_RING_BYTES.div_ceil(sys::PAGE_SIZE) as u64;
    let cap = sys::call_error::word_of(sys::mem::create(pages, sys::SHM_RW));
    if cap <= 0 { fail_line(abi, b"frame shm_create", cap as i64); return; }
    let va = sys::call_error::word_of(sys::mem::map(cap as azos_libsys::HandleWord));
    if va <= 0 { fail_line(abi, b"frame shm_map", va as i64); return; }
    let r = sys::SpscBytes { base: va as usize, cap: FRAME_RING_SLOTS, slot_bytes: FRAME_SLOT_BYTES };
    let (Some(ep), Some(shm)) = (sys::CapRef::<sys::targets::Endpoint>::from_raw(peer as azos_libsys::HandleWord), sys::CapRef::<sys::targets::Shm>::from_raw(cap as azos_libsys::HandleWord)) else {
        fail_line(abi, b"frame setup call", -1);
        return;
    };
    match sys::ipc::call_sharing(ep, [FRAME_SETUP, N_FRAMES, 0, 0], shm) {
        Ok(w) if w[0] == FRAME_SETUP + 1 => {}
        Ok(w) => { fail_line(abi, b"frame setup refused by peer", w[0] as i64); return; }
        Err(e) => { fail_line(abi, b"frame setup call", -(e.code() as i64)); return; }
    }
    let mut run = FrameRun::default();
    let t = batch(1, || {
        run = frame_consume(&r, N_FRAMES,
            |a, e| sys::futex::wait(a, e, sys::RING_WAIT_NS) == Err(sys::Status::TimedOut),
            |a| { let _ = sys::futex::wake(a, 1); });
    });
    frame_report(abi, t, &run, floor_ns);
}
