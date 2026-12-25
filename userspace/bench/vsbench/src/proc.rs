// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process lanes: spawn, pipes, chains and the loaded task switch.
use crate::bench_core::{batch, ns_per_op, ticks_to_ns, Abi, Proc, Shell, IPC_SENTINEL, N_BRK, N_PROC, N_LOAD_PEERS, N_LOAD_PEER_ITERS, N_LOAD_PEER_STAMPS, N_LOAD_WARMUP, N_LOAD_YIELDS, PAGE};
use crate::{put_i, put_u, report, fail_line, SIDE};

pub(crate) fn proc_lanes(abi: &(impl Abi + Proc), floor_ns: u64) {
    // Heap up one page at a time (Linux `brk`. AzOS has no break and maps a page). Growth only, never touched: both sides measure the reservation. Shrinking and regrowing would time bookkeeping on a kernel that keeps the pages. AzOS reserves the pages and backs each at first touch, as Linux does.
    let mut brk_err = 0i64;
    let t_brk = batch(N_BRK, || {
        if let Err(e) = abi.brk_grow(PAGE) { brk_err = e; }
    });
    if brk_err != 0 {
        abi.write(b"[VSBENCH] brk-grow: FAIL rc=");
        put_i(abi, brk_err);
        abi.write(b"\n");
    } else {
        report(abi, b"brk-grow/pg  ", t_brk, N_BRK, floor_ns);
    }

    // Fork, the child exits, the parent reaps. Reported beside `brk-grow`, not instead of it. Both sides poll with `WNOHANG` and yield. A blocking `wait4` is a different operation (`Proc::fork_exit_wait`).
    // Do not read the gap to `fork+exit` as the reap. Five QEMU runs of one binary: fork+exit 246,450-332,975 ns/op, fork+exit+wait 271,900-372,775, and the sign flipped (+2,550, +102,900, -2,800, -22,625). At N_PROC=40 the reap is inside the noise. The "x floor" figures moved 73x-184x because the floor itself moved.
    let mut wait_err = 0i64;
    let t_life = batch(N_PROC, || {
        if let Err(e) = abi.fork_exit_wait() { wait_err = e; }
    });
    if wait_err != 0 {
        abi.write(b"[VSBENCH] fork+exit+wait: FAIL rc=");
        put_i(abi, wait_err);
        abi.write(b"\n");
    } else {
        report(abi, b"fork+exit+wait", t_life, N_PROC, floor_ns);
    }

    // Child's exit is inside the window (`Proc::fork_exit`): the iteration returns only once that child is reaped, so none is left running after the batch.
    let mut proc_err = 0i64;
    let t_proc = batch(N_PROC, || {
        if let Err(e) = abi.fork_exit() { proc_err = e; }
    });
    if proc_err != 0 {
        abi.write(b"[VSBENCH] fork+exit: FAIL rc=");
        put_i(abi, proc_err);
        abi.write(b"\n");
    } else {
        report(abi, b"fork+exit   ", t_proc, N_PROC, floor_ns);
    }

}

/// `spawn+wait` is start-to-reaped of an exit-at-once program (`crate::bench_core::Shell` says what each side runs). `pipe-rw` is one `PIPE_MSG`-byte write and its read, same task. `pipe+close` creates a pipe and closes both ends. A failure prints `FAIL rc=` and no number.
/// Round trips of `pipe-pingpong`, as `ipc-roundtrip`'s.
const N_PIPE_PP: u64 = 500;
const N_PIPE_PP_WARM: u64 = 50;

/// Send `IPC_SENTINEL` and close both ends, so a child abandoned before the first trip exits.
fn trip_sentinel(abi: &(impl Abi + Shell), w: u64, r: u64) {
    let mut m = [0u8; 8];
    if abi.fd_write(w, &IPC_SENTINEL.to_le_bytes()) == 8 {
        let _ = read_full(abi, r, &mut m);
    }
    abi.fd_close(w);
    abi.fd_close(r);
}

/// `pipe-pingpong`: 8 bytes to a forked child on one pipe, the answer on another, same code on both kernels. This is what Linux's `ipc-roundtrip` does. On AzOS it sits beside the fast call. Parent switches are printed: both sides block, about two per trip at `-smp 1`.
pub(crate) fn pipe_pingpong_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
    pipe_pingpong_with(abi, floor_ns, b"pipe-pingpong", || Ok(()));
}

/// `tp-pingpong`: [`pipe_pingpong_lane`] between two time-protected processes. AzOS: `TIME_PROTECTION` and the `tp-bench` topology. Linux: IBPB and the L1D flush, asked for before the fork so the child inherits them.
pub(crate) fn tp_pingpong_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
    if let Err(e) = abi.time_protect_self(true) {
        fail_line(abi, b"tp-pingpong: time protection refused", e);
        return;
    }
    pipe_pingpong_with(abi, floor_ns, b"tp-pingpong", || Ok(()));
    let _ = abi.time_protect_self(false);
}

/// [`pipe_pingpong_lane`] under `label`. `prep` runs in the parent after the fork: a `SCHED_DEADLINE` task cannot fork. A failed `prep` prints its reason and no number, never a silent zero.
pub(crate) fn pipe_pingpong_with(abi: &(impl Abi + Proc + Shell), floor_ns: u64, label: &[u8], prep: impl FnOnce() -> Result<(), i64>) {
    let (a_r, a_w) = match abi.pipe_open() {
        Ok(p) => p,
        Err(e) => { fail_line(abi, b"pipe-pingpong pipe", e); return; }
    };
    let (b_r, b_w) = match abi.pipe_open() {
        Ok(p) => p,
        Err(e) => { abi.pipe_close(a_r, a_w); fail_line(abi, b"pipe-pingpong pipe", e); return; }
    };
    match abi.spawn_peer_raw() {
        Some(true) => {
            abi.fd_close(a_w);
            abi.fd_close(b_r);
            loop {
                let mut m = [0u8; 8];
                if !read_full(abi, a_r, &mut m) { break; }
                let v = u64::from_le_bytes(m);
                if abi.fd_write(b_w, &v.wrapping_add(1).to_le_bytes()) != 8 { break; }
                if v == IPC_SENTINEL { break; }
            }
            abi.exit_child()
        }
        Some(false) => {}
        None => {
            abi.pipe_close(a_r, a_w);
            abi.pipe_close(b_r, b_w);
            fail_line(abi, b"pipe-pingpong fork", -1);
            return;
        }
    }
    abi.fd_close(a_r);
    abi.fd_close(b_w);
    if let Err(e) = prep() {
        trip_sentinel(abi, a_w, b_r);
        abi.write(b"[VSBENCH] ");
        abi.write(label);
        abi.write(b": could not set the scheduling policy rc=");
        put_i(abi, e);
        abi.write(b", no number\n");
        return;
    }
    let mut bad = 0u64;
    let mut trip = |v: u64| {
        let mut m = [0u8; 8];
        if abi.fd_write(a_w, &v.to_le_bytes()) != 8 || !read_full(abi, b_r, &mut m)
            || u64::from_le_bytes(m) != v.wrapping_add(1)
        {
            bad += 1;
        }
    };
    for i in 0..N_PIPE_PP_WARM { trip(i); }
    let sw0 = abi.ctx_switches();
    let mut i = 0u64;
    let t = batch(N_PIPE_PP, || { trip(i); i += 1; });
    let sw1 = abi.ctx_switches();
    trip(IPC_SENTINEL);
    abi.fd_close(a_w);
    abi.fd_close(b_r);
    if bad != 0 {
        fail_line(abi, b"pipe-pingpong wrong or missing answers", -(bad as i64));
        return;
    }
    report(abi, label, t, N_PIPE_PP, floor_ns);
    if let (Some((v0, i0)), Some((v1, i1))) = (sw0, sw1) {
        abi.write(b"[VSBENCH] ");
        abi.write(SIDE);
        abi.write(b" ");
        abi.write(label);
        abi.write(b" switches = ");
        put_u(abi, (v1 - v0) + (i1 - i0));
        abi.write(b" over ");
        put_u(abi, N_PIPE_PP);
        abi.write(b" round trips\n");
    }
}

/// `pipe-chain-3`: client, stage 1, stage 2, stage 3, each hop a request pipe and a reply pipe. Stage 3 answers `v + 1`. Three forked children, one client trip, three hops, same code on both kernels. Pipe-side pair of a task-served endpoint chain: the caller's deadline reaches every hop on AzOS and none on Linux.
pub(crate) fn pipe_chain_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
    const HOPS: usize = 3;
    let mut rq = [(0u64, 0u64); HOPS];
    let mut rp = [(0u64, 0u64); HOPS];
    for k in 0..HOPS {
        match (abi.pipe_open(), abi.pipe_open()) {
            (Ok(a), Ok(b)) => { rq[k] = a; rp[k] = b; }
            (a, b) => {
                for done in 0..k { abi.pipe_close(rq[done].0, rq[done].1); abi.pipe_close(rp[done].0, rp[done].1); }
                if let Ok(p) = a { abi.pipe_close(p.0, p.1); }
                if let Ok(p) = b { abi.pipe_close(p.0, p.1); }
                fail_line(abi, b"pipe-chain-3 pipe", -1);
                return;
            }
        }
    }
    for k in 0..HOPS {
        match abi.spawn_peer_raw() {
            Some(true) => {
                // Stage `k` reads `rq[k]` and answers on `rp[k]`. All but the last call stage `k + 1` over `rq[k + 1]` and `rp[k + 1]`.
                loop {
                    let mut m = [0u8; 8];
                    if !read_full(abi, rq[k].0, &mut m) { break; }
                    let v = u64::from_le_bytes(m);
                    let mut out = v.wrapping_add(1);
                    if k + 1 < HOPS {
                        let mut a = [0u8; 8];
                        if abi.fd_write(rq[k + 1].1, &v.to_le_bytes()) != 8 || !read_full(abi, rp[k + 1].0, &mut a) { break; }
                        out = u64::from_le_bytes(a);
                    }
                    if abi.fd_write(rp[k].1, &out.to_le_bytes()) != 8 { break; }
                    if v == IPC_SENTINEL { break; }
                }
                abi.exit_child()
            }
            Some(false) => {}
            None => {
                for (r, w) in rq.into_iter().chain(rp) { abi.pipe_close(r, w); }
                fail_line(abi, b"pipe-chain-3 fork", -1);
                return;
            }
        }
    }
    let mut bad = 0u64;
    let mut trip = |v: u64| {
        let mut m = [0u8; 8];
        // Stage 3 adds one and the stages above pass the answer up unchanged.
        if abi.fd_write(rq[0].1, &v.to_le_bytes()) != 8 || !read_full(abi, rp[0].0, &mut m)
            || u64::from_le_bytes(m) != v.wrapping_add(1)
        {
            bad += 1;
        }
    };
    for i in 0..N_PIPE_PP_WARM { trip(i); }
    let mut i = 0u64;
    let t = batch(N_PIPE_PP, || { trip(i); i += 1; });
    trip(IPC_SENTINEL);
    // A process holds a few pipes at most, and the lanes after this one open their own.
    for (r, w) in rq.into_iter().chain(rp) { abi.pipe_close(r, w); }
    if bad != 0 {
        fail_line(abi, b"pipe-chain-3 wrong or missing answers", -(bad as i64));
        return;
    }
    report(abi, b"pipe-chain-3", t, N_PIPE_PP, floor_ns);
}

/// `chain-late` (Linux): the deadline cascade as processes and pipes, with no deadline that travels. A `SCHED_DEADLINE` loop (6 ms of budget in 20 ms) sends one request a period to a `filter` (200 us) that calls an `actuator` (100 us). Both, and a flooder that is never answered, are `SCHED_OTHER`. Late means the answer took more than 1.5 ms.
/// AzOS counterpart is the `ipc_chain_demonstrator` ktest, where the deadline reaches the actuator and nothing is late. This lane has no `ns/op` and is not compared. A refused `SCHED_DEADLINE` prints its reason and no number.
#[cfg(feature = "linux")]
pub(crate) fn chain_late_lane(abi: &(impl Abi + Proc + Shell)) {
    const PERIODS: u64 = 200;
    const PERIOD_NS: u64 = 20_000_000;
    const WINDOW_NS: u64 = 1_500_000;
    const FLOOD: u64 = 1 << 63;
    const WORK_NS: [u64; 2] = [200_000, 100_000];
    let spin = |ns: u64| { let t0 = crate::bench_core::rdtime(); while ticks_to_ns(crate::bench_core::rdtime().wrapping_sub(t0)) < ns {} };
    let Ok(rq) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    let Ok(rp) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    let Ok(aq) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    let Ok(ap) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    for role in 0..3u32 {
        match abi.spawn_peer_raw() {
            Some(true) => {
                // Each stage keeps only the ends it uses, so closing the filter ends the others (a flooder's write then finds no reader).
                let all = [rq.0, rq.1, rp.0, rp.1, aq.0, aq.1, ap.0, ap.1];
                let keep: [u64; 2] = match role { 0 => [aq.0, ap.1], 1 => [rq.0, rp.1], _ => [rq.1, rq.1] };
                let also = if role == 1 { [aq.1, ap.0] } else { keep };
                for fd in all {
                    if !keep.contains(&fd) && !also.contains(&fd) { abi.fd_close(fd); }
                }
                let mut m = [0u8; 8];
                loop {
                    match role {
                        0 => {
                            if !read_full(abi, aq.0, &mut m) { break; }
                            spin(WORK_NS[1]);
                            if abi.fd_write(ap.1, &m) != 8 { break; }
                        }
                        // A flood request is not answered.
                        1 => {
                            if !read_full(abi, rq.0, &mut m) { break; }
                            let v = u64::from_le_bytes(m);
                            spin(WORK_NS[0]);
                            if abi.fd_write(aq.1, &m) != 8 || !read_full(abi, ap.0, &mut m) { break; }
                            if v & FLOOD == 0 && abi.fd_write(rp.1, &m) != 8 { break; }
                            if v == IPC_SENTINEL { break; }
                        }
                        _ => {
                            if abi.fd_write(rq.1, &(FLOOD | 1).to_le_bytes()) != 8 { break; }
                        }
                    }
                }
                abi.exit_child()
            }
            Some(false) => {}
            None => { fail_line(abi, b"chain-late fork", -1); return; }
        }
    }
    for fd in [rq.0, rp.1, aq.0, aq.1, ap.0, ap.1] { abi.fd_close(fd); }
    if let Err(e) = crate::abi_linux::set_deadline(6_000_000, PERIOD_NS, PERIOD_NS) {
        abi.write(b"[VSBENCH] chain-late: could not set the scheduling policy rc=");
        put_i(abi, e);
        abi.write(b", no number\n");
        return;
    }
    let (mut late, mut bad) = (0u64, 0u64);
    let start = crate::bench_core::rdtime();
    for p in 0..PERIODS {
        let release = ticks_to_ns(crate::bench_core::rdtime().wrapping_sub(start));
        let mut m = [0u8; 8];
        if abi.fd_write(rq.1, &p.to_le_bytes()) != 8 || !read_full(abi, rp.0, &mut m) || u64::from_le_bytes(m) != p {
            bad += 1;
            continue;
        }
        let took = ticks_to_ns(crate::bench_core::rdtime().wrapping_sub(start)) - release;
        if took > WINDOW_NS { late += 1; }
        while ticks_to_ns(crate::bench_core::rdtime().wrapping_sub(start)) < (p + 1) * PERIOD_NS { abi.yield_now(); }
    }
    crate::abi_linux::set_other();
    let mut m = [0u8; 8];
    if abi.fd_write(rq.1, &IPC_SENTINEL.to_le_bytes()) == 8 {
        let _ = read_full(abi, rp.0, &mut m);
    }
    abi.fd_close(rq.1);
    abi.fd_close(rp.0);
    if bad != 0 {
        fail_line(abi, b"chain-late wrong or missing answers", -(bad as i64));
        return;
    }
    abi.write(b"[VSBENCH] linux chain-late = ");
    put_u(abi, late);
    abi.write(b" late of ");
    put_u(abi, PERIODS);
    abi.write(b" periods (answer > 1.5 ms)\n");
}

/// `[VSBENCH] azos switch-loaded hart: measurer first=2 last=2`. No `ns/op` and not the `<side> <lane> =` shape, so `tools/bench/vsbench_compare.sh` does not read it as a lane. One buffer, one write: peers print from other harts and split writes interleave. Printed after the batch.
/// Bimodal on AzOS (20 boots, one binary): k is how many peers shared the measurer's hart. k=1 was 31-35 k ns/op (4 boots), k=2 was 48-53 k (16), no overlap. A task that only yields does not change hart, so `first` and `last` differ only if that stops. In all 20 boots they did not.
fn report_hart(abi: &impl Abi, who: &[u8], first: Option<u64>, last: Option<u64>) {
    fn push(buf: &mut [u8], n: &mut usize, bytes: &[u8]) {
        for &b in bytes {
            if *n < buf.len() {
                buf[*n] = b;
                *n += 1;
            }
        }
    }
    fn push_cpu(buf: &mut [u8], n: &mut usize, v: Option<u64>) {
        let Some(mut v) = v else {
            push(buf, n, b"?");
            return;
        };
        let mut digits = [0u8; 20];
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 { break; }
        }
        push(buf, n, &digits[i..]);
    }
    let mut buf = [0u8; 96];
    let mut n = 0usize;
    push(&mut buf, &mut n, b"[VSBENCH] ");
    push(&mut buf, &mut n, SIDE);
    push(&mut buf, &mut n, b" switch-loaded hart: ");
    push(&mut buf, &mut n, who);
    push(&mut buf, &mut n, b" first=");
    push_cpu(&mut buf, &mut n, first);
    push(&mut buf, &mut n, b" last=");
    push_cpu(&mut buf, &mut n, last);
    push(&mut buf, &mut n, b"\n");
    abi.write(&buf[..n]);
}

/// One competitor's timestamps ([`N_LOAD_PEER_STAMPS`]). Each forked competitor has its own copy. The measurer never touches it.
static mut PEER_STAMPS: [u32; N_LOAD_PEER_STAMPS] = [0; N_LOAD_PEER_STAMPS];

/// Window message, measurer to competitor: `t0`, `t1` (`u64` LE) bracketing the batch. `t0 == t1 == 0` means no window: the lane gave up, and the competitor reports zero.
const WIN_MSG: usize = 16;
/// Competitor report: yields inside the window, yields stamped, switches over the stamped yields, and 1 if the stamps ended before the window (a lower bound).
const PEER_MSG: usize = 32;

/// Read exactly `buf.len()` bytes, yielding on a would-block (AzOS answers an empty pipe without blocking). Never inside a measured window. `false` if the descriptor failed or the bound ran out.
pub(crate) fn read_full(abi: &(impl Abi + Shell), fd: u64, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    let mut tries = 0u32;
    while got < buf.len() {
        let n = abi.fd_read(fd, &mut buf[got..]);
        if n > 0 {
            got += n as usize;
            continue;
        }
        tries += 1;
        if n == 0 || tries > 1_000_000 { return false; }
        abi.yield_now();
    }
    true
}

/// Stamp [`N_LOAD_PEER_STAMPS`] yields, learn the window, report, then keep yielding until [`N_LOAD_PEER_ITERS`] so the load outlives the measurer.
fn yield_peer(abi: &(impl Abi + Proc + Shell), win_r: u64, win_w: u64, back_r: u64, back_w: u64) -> ! {
    // Close the ends only the measurer uses, so a gone measurer reads as EOF, not as a wait.
    abi.fd_close(win_w);
    abi.fd_close(back_r);
    if cfg!(feature = "switch-peer-canary") { abi.exit_child() }
    let first = abi.current_cpu();
    // SAFETY: this process's own copy; nothing else in it touches the buffer.
    let stamps = unsafe { &mut *core::ptr::addr_of_mut!(PEER_STAMPS) };
    // Touch every page before the first yield, so its faults are prelude.
    for s in stamps.iter_mut() {
        unsafe { core::ptr::write_volatile(s, 0) };
    }
    let sw0 = abi.ctx_switches();
    let base = crate::bench_core::rdtime();
    let mut i = 0usize;
    while i < N_LOAD_PEER_STAMPS {
        abi.yield_now();
        stamps[i] = crate::bench_core::rdtime().wrapping_sub(base) as u32;
        i += 1;
    }
    let sw1 = abi.ctx_switches();

    let mut win = [0u8; WIN_MSG];
    let ok = read_full(abi, win_r, &mut win);
    let t0 = u64::from_le_bytes(win[0..8].try_into().unwrap());
    let t1 = u64::from_le_bytes(win[8..16].try_into().unwrap());
    let mut inside = 0u64;
    if ok && t1 > t0 {
        for &s in stamps.iter() {
            let t = base.wrapping_add(s as u64);
            if t > t0 && t <= t1 { inside += 1; }
        }
    }
    let last = base.wrapping_add(stamps[N_LOAD_PEER_STAMPS - 1] as u64);
    let truncated = (ok && t1 > t0 && last <= t1) as u64;
    let switches = match (sw0, sw1) {
        (Some((v0, i0)), Some((v1, i1))) => (v1 - v0) + (i1 - i0),
        _ => u64::MAX,
    };
    let mut msg = [0u8; PEER_MSG];
    msg[0..8].copy_from_slice(&inside.to_le_bytes());
    msg[8..16].copy_from_slice(&(N_LOAD_PEER_STAMPS as u64).to_le_bytes());
    msg[16..24].copy_from_slice(&switches.to_le_bytes());
    msg[24..32].copy_from_slice(&truncated.to_le_bytes());
    let _ = abi.fd_write(back_w, &msg);

    let mut j = N_LOAD_PEER_STAMPS as u64;
    while j < N_LOAD_PEER_ITERS {
        abi.yield_now();
        j += 1;
    }
    // The measurer's batch is over by now.
    report_hart(abi, b"peer", first, abi.current_cpu());
    abi.exit_child()
}

/// `sched-yield` is a yield when nobody else is ready. Here [`N_LOAD_PEERS`] tasks are runnable, so a yield is a real switch.
/// `switch-loaded` is the measurer's time per yield, including whatever ran before it was picked again. That work is the scheduler's choice. At `-smp 1` under `-icount`, AzOS ran all four competitors between two measurer yields and Linux about one (0.50 to 0.96), with 323 to 500 of 500 measurer yields switching.
/// `ctxsw-loaded` divides the same window by the switches in it (the measurer's count plus competitor yields that returned inside it), and only when every competitor yield switched. That is the per-switch cost on both kernels.
pub(crate) fn loaded_switch_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64, unloaded_yield_ns: u64) {
    let (win_r, win_w) = match abi.pipe_open() {
        Ok(p) => p,
        Err(_) => {
            abi.write(b"[VSBENCH] switch-loaded: no pipe for the instrument, no number\n");
            return;
        }
    };
    let (back_r, back_w) = match abi.pipe_open() {
        Ok(p) => p,
        Err(_) => {
            abi.pipe_close(win_r, win_w);
            abi.write(b"[VSBENCH] switch-loaded: no pipe for the instrument, no number\n");
            return;
        }
    };
    let mut spawned = 0u64;
    for _ in 0..N_LOAD_PEERS {
        match abi.spawn_peer_raw() {
            Some(true) => yield_peer(abi, win_r, win_w, back_r, back_w),
            Some(false) => spawned += 1,
            None => break,
        }
    }
    // Close the competitors' report-write end so a later read sees EOF. Leave the window's read end open, or a late window write is SIGPIPE.
    abi.fd_close(back_w);
    // Every competitor blocks on a window message. Send one on every path, or it waits out its read bound.
    let send_window = |t0: u64, t1: u64| {
        let mut m = [0u8; WIN_MSG];
        m[0..8].copy_from_slice(&t0.to_le_bytes());
        m[8..16].copy_from_slice(&t1.to_le_bytes());
        for _ in 0..spawned { let _ = abi.fd_write(win_w, &m); }
    };
    if spawned != N_LOAD_PEERS {
        // Fewer than [`N_LOAD_PEERS`] is a different measurement. Do not report it under this label.
        send_window(0, 0);
        abi.pipe_close(win_r, win_w);
        abi.fd_close(back_r);
        abi.write(b"[VSBENCH] switch-loaded: could not spawn the competitors, no number\n");
        return;
    }

    let measurer_first = abi.current_cpu();

    // Warm-up yields, so the competitors are in the ready queue, not freshly created.
    for _ in 0..N_LOAD_WARMUP { abi.yield_now(); }

    let sw_before = abi.ctx_switches();
    let w0 = crate::bench_core::rdtime();
    let t = batch(N_LOAD_YIELDS, || abi.yield_now());
    let w1 = crate::bench_core::rdtime();
    let sw_after = abi.ctx_switches();
    send_window(w0, w1);
    let loaded_ns = ns_per_op(t, N_LOAD_YIELDS);

    // Before the refusal check, so a refused run still reports its placement.
    report_hart(abi, b"measurer", measurer_first, abi.current_cpu());

    // A yield count is a switch count only if each yield switched. AzOS reports that through `DOMAIN_TASKINFO`, Linux through `getrusage`.
    let switches = match (sw_before, sw_after) {
        (Some((v0, i0)), Some((v1, i1))) => Some((v1 - v0, i1 - i0)),
        _ => None,
    };

    // Reports arrive after each competitor has stamped every yield, which is after the window.
    let mut peer_inside = 0u64;
    let mut peer_stamped = 0u64;
    let mut peer_switches = 0u64;
    let mut peer_truncated = 0u64;
    let mut peer_reports = 0u64;
    for _ in 0..spawned {
        let mut m = [0u8; PEER_MSG];
        if !read_full(abi, back_r, &mut m) { break; }
        let g = |i: usize| u64::from_le_bytes(m[i * 8..i * 8 + 8].try_into().unwrap());
        peer_inside += g(0);
        peer_stamped += g(1);
        peer_switches = peer_switches.saturating_add(g(2));
        peer_truncated += g(3);
        peer_reports += 1;
    }
    abi.pipe_close(win_r, win_w);
    abi.fd_close(back_r);

    // The number means a yield against four runnable competitors only if they competed. Nine runs of one binary read 30-60 us eight times and 3.3 us once, and the 3.3 us was reported as a 1.4x win over Linux. Peers that return without yielding reproduce it (3602 against a 3336 unloaded yield). Refused at or below the unloaded yield of the same boot. The ratio is always printed.
    if loaded_ns <= unloaded_yield_ns {
        abi.write(b"[VSBENCH] switch-loaded: REFUSED, ");
        put_u(abi, loaded_ns);
        abi.write(b" ns/op is not above the unloaded yield (");
        put_u(abi, unloaded_yield_ns);
        abi.write(b" ns/op): the competitors were not runnable, so this is ");
        abi.write(b"not a loaded switch. No number.\n");
        return;
    }

    report(abi, b"switch-loaded", t, N_LOAD_YIELDS, floor_ns);
    abi.write(b"[VSBENCH] switch-loaded: with ");
    put_u(abi, N_LOAD_PEERS);
    abi.write(b" runnable competitors, ");
    put_u(abi, loaded_ns / unloaded_yield_ns.max(1));
    abi.write(b"x the unloaded yield\n");

    // Per switch, not per yield. The ns/op above is a switch cost only when this count is non-zero.
    match switches {
        Some((vol, invol)) => {
            abi.write(b"[VSBENCH] ");
            abi.write(SIDE);
            abi.write(b" switch-loaded switches = ");
            put_u(abi, vol);
            abi.write(b" voluntary + ");
            put_u(abi, invol);
            abi.write(b" preempted over ");
            put_u(abi, N_LOAD_YIELDS);
            abi.write(b" yields");
            let total = vol + invol;
            if total > 0 {
                abi.write(b", ");
                put_u(abi, ticks_to_ns(t) / total);
                abi.write(b" ns per SWITCH");
            } else {
                abi.write(b": NONE. This kernel did not switch, so the ");
                abi.write(b"ns/op above is the cost of looking, not switching");
            }
            abi.write(b"\n");
        }
        None => {
            abi.write(b"[VSBENCH] switch-loaded: this kernel cannot report \
switch counts, so ns/op cannot be read as a per-switch cost\n");
        }
    }

    let per_op_x100 = peer_inside * 100 / N_LOAD_YIELDS;
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" switch-loaded competitors: ");
    put_u(abi, peer_inside);
    abi.write(b" competitor yields in the window over ");
    put_u(abi, N_LOAD_YIELDS);
    abi.write(b" measurer yields (");
    put_u(abi, per_op_x100 / 100);
    abi.write(b".");
    if per_op_x100 % 100 < 10 { abi.write(b"0"); }
    put_u(abi, per_op_x100 % 100);
    abi.write(b" per op); ");
    put_u(abi, peer_switches);
    abi.write(b" switches over ");
    put_u(abi, peer_stamped);
    abi.write(b" stamped competitor yields; reports=");
    put_u(abi, peer_reports);
    if peer_truncated > 0 { abi.write(b", TRUNCATED (lower bound)"); }
    abi.write(b"\n");

    // `ctxsw-loaded`: the window divided by switches (measurer's counter plus competitor yields inside the window). Printed only when every stamped competitor yield switched. A measurer yield that did not switch stays in the time.
    let all_reported = peer_reports == N_LOAD_PEERS && peer_truncated == 0;
    let peers_switched = peer_switches != u64::MAX && peer_switches >= peer_stamped;
    let meas_sw = switches.map(|(v, i)| v + i).unwrap_or(0);
    if all_reported && peers_switched && meas_sw + peer_inside > 0 {
        let yields = N_LOAD_YIELDS + peer_inside;
        abi.write(b"[VSBENCH] ");
        abi.write(SIDE);
        abi.write(b" ctxsw-loaded window: ");
        put_u(abi, meas_sw + peer_inside);
        abi.write(b" switches, ");
        put_u(abi, yields);
        abi.write(b" yields, ");
        put_u(abi, ticks_to_ns(w1 - w0) / yields);
        abi.write(b" ns per yield\n");
        report(abi, b"ctxsw-loaded", w1 - w0, meas_sw + peer_inside, floor_ns);
    } else {
        abi.write(b"[VSBENCH] ctxsw-loaded: the competitors' yields are not all \
accounted for and switched, no number\n");
    }
}

/// Fork without reaping until the kernel refuses, so `sys_fork_impl`'s pool-exhausted refusal (`ForkRefusalSite::PoolExhausted`, `crates/core/sched/src/process.rs`) fires on demand in a QEMU boot.
/// Each child spins on `yield_now()` forever and is never reaped, so each fork permanently takes one `MAX_TASKS` slot. Bounded past any plausible slot count so the kernel's refusal ends it. Feature-gated (`fork-bomb`), and not part of the default `run()` that `tools/bench/vsbench_aarch64.sh` or the main gate links.
#[cfg(feature = "fork-bomb")]
pub(crate) fn fork_bomb_probe(abi: &(impl Abi + Proc)) {
    const ATTEMPTS: u32 = 96; // > MAX_TASKS=64 with room for background tasks
    let mut spawned: u32 = 0;
    let mut refused = false;
    for _ in 0..ATTEMPTS {
        match abi.spawn_peer_raw() {
            Some(true) => loop { abi.yield_now(); }, // child: never returns
            Some(false) => spawned += 1,
            None => { refused = true; break; }          // sys_fork_impl's -1
        }
    }
    abi.write(b"[VSBENCH] fork-bomb: spawned=");
    put_u(abi, spawned as u64);
    if refused {
        abi.write(b" refused=yes\n");
    } else {
        abi.write(b" refused=no\n");
    }
}
