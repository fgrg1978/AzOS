// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Loaded calls stay within [`BOUND_NS`] only when the server is seen at the client's priority. Calls use `syscall_dispatch_out`, the same arms ring 3 reaches with `ecall`/`svc`.
//! `pifast-donation-canary` builds the call without the donation: the row must fail.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use alloc::vec::Vec;
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY_ACCEPT};
use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};
use azos_caps::cap::CapPerms;
use azos_sched::{task_block_outcome, BlockOutcome, WaitReason};
use azos_syscall::SyscallOut;

/// All three sit outside the RT band (`RT_PRIORITY_THRESHOLD` = 12), where ring-3 tasks live. 13, not 14: odometry and AHRS run at 14 (`sensor_tasks::SENSING_PRIORITY`) and would time-slice the client on `-smp 1`.
const CLIENT_PRIO: u32 = 13;
const HOG_PRIO: u32 = 18;
const SERVER_PRIO: u32 = 24;
/// Hart 0 is the one every `-smp` configuration has.
const HART: i8 = 0;

const ENDPOINT: &[u8] = b"pifast-smoke";
/// Let the boot reach its steady state (autorun started) before measuring.
const SETTLE_MS: u64 = 1_500;
/// Not a divisor of the hog's cycle, so call instants sweep the whole burst and rest.
const PERIOD_US: u64 = 1_300;
const CALLS_QUIET: usize = 200;
const CALLS_LOADED: usize = 1_000;
const HOG_BURST_US: u64 = 2_000;
const HOG_REST_US: u64 = 1_000;
/// A few microseconds of service, so a hog waking during it can matter too.
const SERVER_WORK: u32 = 400;

/// 100 us of `-icount shift=0` virtual time. A quiet round trip is a few microseconds. An inverted call waits for up to one hog burst ([`HOG_BURST_US`] = 2 ms), twenty times this bound.
const BOUND_NS: u64 = 100_000;

static SERVER_TID: AtomicU32 = AtomicU32::new(0);
static SERVING: AtomicBool = AtomicBool::new(false);
static HOG_ON: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
static HOG_BURSTS: AtomicU32 = AtomicU32::new(0);
static SERVED: AtomicU32 = AtomicU32::new(0);
/// Worst priority the server was seen running at while serving. Shows whether a donation reached it.
static SERVER_BEST_PRIO: AtomicU64 = AtomicU64::new(u64::MAX);

fn isa() -> &'static str {
    crate::boot_hooks::ISA
}

fn us_to_ticks(us: u64) -> u64 {
    TIMER_FREQ.saturating_mul(us) / 1_000_000
}

fn ticks_to_ns(t: u64) -> u64 {
    ((t as u128) * 1_000_000_000u128 / TIMER_FREQ.max(1) as u128) as u64
}

fn block_until(deadline: u64) {
    while now() < deadline {
        if task_block_outcome(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
            while now() < deadline {
                core::hint::spin_loop();
            }
        }
    }
}

fn sleep_us(us: u64) {
    block_until(now().saturating_add(us_to_ticks(us)));
}

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

pub fn spawn() {
    azos_sched::task_create_affinity("pifast-srv", server_task, 0, SERVER_PRIO, HART);
    azos_sched::task_create_affinity("pifast-hog", hog_task, 0, HOG_PRIO, HART);
    azos_sched::task_create_affinity("pifast-cli", client_task, 0, CLIENT_PRIO, HART);
    kprintln!("[PIFAST] created client {} / hog {} / server {} on hart {}",
              CLIENT_PRIO, HOG_PRIO, SERVER_PRIO, HART);
}

fn server_task(_: usize) {
    let me = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, ENDPOINT).is_none() {
        kprintln!("[PIFAST] FAIL setup: the server could not claim the endpoint");
        return;
    }
    SERVER_TID.store(me, Ordering::Release);
    SERVING.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    let mut h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
    let mut x = 0x2545_F491u32;
    loop {
        if h < 0 {
            if DONE.load(Ordering::Acquire) {
                return;
            }
            h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
            continue;
        }
        let w0 = out.regs[1];
        for _ in 0..SERVER_WORK {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
        }
        core::hint::black_box(x);
        if let Some(p) = azos_sched::task_priority(me) {
            SERVER_BEST_PRIO.fetch_min(p as u64, Ordering::Relaxed);
        }
        SERVED.fetch_add(1, Ordering::Relaxed);
        // a0 = handle, a1 unread, a2..a5 = reply words (the arm's convention).
        h = dispatch(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, w0 ^ 0x5A5A, 0, 0, 0], &mut out);
    }
}

fn hog_task(_: usize) {
    let mut x = 0x9E37_79B9u32;
    while !DONE.load(Ordering::Acquire) {
        if !HOG_ON.load(Ordering::Acquire) {
            sleep_us(10_000);
            continue;
        }
        let end = now().saturating_add(us_to_ticks(HOG_BURST_US));
        while now() < end {
            for _ in 0..64 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
            }
            core::hint::black_box(x);
        }
        HOG_BURSTS.fetch_add(1, Ordering::Relaxed);
        sleep_us(HOG_REST_US);
    }
}

fn run_phase(cap: u64, calls: usize, seq0: u64) -> Option<Vec<u64>> {
    let mut out = SyscallOut::new();
    let mut lat = Vec::with_capacity(calls);
    let mut deadline = now();
    for i in 0..calls {
        deadline = deadline.saturating_add(us_to_ticks(PERIOD_US));
        block_until(deadline);
        let seq = seq0 + i as u64;
        let t0 = now();
        // The reply word comes back in the descriptor, or in the first output register.
        let (rc, word) = if cfg!(feature = "pifast-desc-smoke") {
            let mut msg = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
            msg.words[0] = seq;
            let rc = dispatch(SYS_IPC_CALL, [cap, &mut msg as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
            (rc, msg.words[0])
        } else {
            (dispatch(SYS_IPC_CALL, [cap, 0, seq, 0, 0, 0], &mut out), out.regs[0])
        };
        let t1 = now();
        if (rc, word) != (0, seq ^ 0x5A5A) {
            kprintln!("[PIFAST] FAIL reply: call {} ended {} with {} (expected {})", seq, rc, word, seq ^ 0x5A5A);
            return None;
        }
        lat.push(ticks_to_ns(t1.saturating_sub(t0)));
    }
    Some(lat)
}

fn stats(v: &mut Vec<u64>) -> (u64, u64) {
    v.sort_unstable();
    let n = v.len();
    if n == 0 {
        return (0, 0);
    }
    (v[n - 1], v[(n * 99 / 100).min(n - 1)])
}

fn client_task(_: usize) {
    let me = azos_sched::current_task_tid();
    sleep_us(SETTLE_MS * 1_000);
    while !SERVING.load(Ordering::Acquire) {
        sleep_us(10_000);
    }
    let srv = SERVER_TID.load(Ordering::Acquire);
    // Read live, not assumed: the row is about one hart.
    let harts = (
        azos_sched::task_cpu_affinity(me).unwrap_or(-1),
        azos_sched::task_cpu_affinity(srv).unwrap_or(-1),
    );
    if harts.0 != HART || harts.1 != HART {
        kprintln!("[PIFAST] FAIL setup: client on {} server on {}, need both on {}",
                  harts.0, harts.1, HART);
        return;
    }
    let cap = match azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, ENDPOINT) {
        Some(c) => azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), c.raw()),
        None => {
            kprintln!("[PIFAST] FAIL setup: the client got no capability to the endpoint");
            return;
        }
    };

    let Some(mut quiet) = run_phase(cap, CALLS_QUIET, 1) else { DONE.store(true, Ordering::Release); return };
    let (q_max, q_p99) = stats(&mut quiet);
    kprintln!("[PIFAST] isa={} quiet calls={} max_ns={} p99_ns={}", isa(), CALLS_QUIET, q_max, q_p99);

    SERVER_BEST_PRIO.store(u64::MAX, Ordering::Relaxed);
    HOG_ON.store(true, Ordering::Release);
    // Let the hog start its first burst.
    sleep_us(HOG_REST_US);
    let Some(mut loaded) = run_phase(cap, CALLS_LOADED, 1 + CALLS_QUIET as u64) else {
        DONE.store(true, Ordering::Release);
        return;
    };
    HOG_ON.store(false, Ordering::Release);
    DONE.store(true, Ordering::Release);
    let over = loaded.iter().filter(|&&n| n > BOUND_NS).count();
    let worst_at = loaded.iter().enumerate().max_by_key(|&(_, &n)| n).map(|(i, _)| i).unwrap_or(0);
    let (l_max, l_p99) = stats(&mut loaded);
    let n = loaded.len();
    kprintln!("[PIFAST] isa={} loaded worst call={} next_ns={} {} {}", isa(), worst_at,
              loaded[n.saturating_sub(2)], loaded[n.saturating_sub(3)], loaded[n.saturating_sub(4)]);
    let bursts = HOG_BURSTS.load(Ordering::Relaxed);
    let best = SERVER_BEST_PRIO.load(Ordering::Relaxed);
    kprintln!("[PIFAST] isa={} loaded calls={} max_ns={} p99_ns={} over_bound={} hog_bursts={} server_prio_seen={} served={}",
              isa(), CALLS_LOADED, l_max, l_p99, over, bursts, best, SERVED.load(Ordering::Relaxed));
    if bursts == 0 {
        kprintln!("[PIFAST] FAIL hog never ran");
    } else if l_max <= BOUND_NS && best == CLIENT_PRIO as u64 {
        kprintln!("[PIFAST] PASS loaded max_ns={} <= bound_ns={}", l_max, BOUND_NS);
    } else {
        kprintln!("[PIFAST] FAIL loaded max_ns={} bound_ns={} ({} of {} calls over) server_prio_seen={} client_prio={}",
                  l_max, BOUND_NS, over, CALLS_LOADED, best, CLIENT_PRIO);
    }
}
