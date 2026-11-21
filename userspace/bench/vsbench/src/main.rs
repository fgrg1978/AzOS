// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `vsbench` — the same ring-3 workload, measured on Azos and on Linux.
//!
//! Build for Azos:  `cargo build --release --features azos`
//! Build for Linux:   `cargo build --release --features linux
//!                     --target riscv64gc-unknown-linux-gnu` (or musl)
//!
//! Exactly one feature must be on. The two builds share `bench_core.rs`
//! verbatim; only the `Abi` impl differs.
//!
//! # Reading the output
//!
//! Every line reports ns/op **and** a multiple of that run's own syscall
//! floor. Compare the multiples between the two sides. The nanoseconds are
//! only meaningful within one run on one host, because QEMU TCG does not tax
//! all instruction classes equally and the two kernels do not use them in the
//! same mix.

#![cfg_attr(feature = "azos", no_std)]
#![cfg_attr(feature = "azos", no_main)]
#![cfg_attr(feature = "linux", no_std)]
#![cfg_attr(feature = "linux", no_main)]

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("vsbench: riscv64, aarch64 and x86_64 only");

mod bench_core;
/// The wire protocol, shared with `userspace/bench/vssrv` through `#[path]`. The
/// server LOOP is deliberately not declared here — see `ipc_proto.rs`.
mod ipc_proto;
use bench_core::{
    batch, batch_tail, ns_per_op, rel_x100, ticks_to_ns, Abi, Handles, Ipc, Mem, Net, Proc, Role, Shell, Tail,
    Threads, N_THR, Uaccess, N_UA, UA_FILE_BYTES, Scale, rdtime,
    Vdso, N_DUP, N_FILE, N_PIPE, N_PIPE_OPEN, N_SPAWN, PIPE_MSG, N_DISK, DISK_WRITE_BYTES,
    IPC_RENDEZVOUS_TRIES, IPC_RETRY_BUDGET, IPC_SENTINEL, N,
    N_BRK, N_FAULT_PAGES, N_IPC, N_IPC_TOTAL, N_IPC_WARM, N_MEM, N_MEM_ROUNDS, N_PROC,
    N_EGRESS, N_LOAD_PEERS, N_LOAD_PEER_ITERS, N_LOAD_PEER_STAMPS, N_LOAD_WARMUP, N_LOAD_YIELDS, N_NET, N_SLOW, N_VDSO, PAGE,
    TCP_BULK_BYTES, TCP_CHUNK, TCP_CMD_RX, TCP_CMD_TX, TCP_DONE, TCP_STALL_NS,
};

#[cfg(feature = "azos")]
mod abi_azos;
#[cfg(feature = "linux")]
mod abi_linux;

#[cfg(all(feature = "azos", feature = "linux"))]
compile_error!("pick exactly one of `azos` / `linux`: the point is one core, one ABI");
#[cfg(not(any(feature = "azos", feature = "linux")))]
compile_error!("pick one of `azos` / `linux`");

#[cfg(feature = "azos")]
const SIDE: &[u8] = b"azos";
#[cfg(feature = "linux")]
const SIDE: &[u8] = b"linux";

fn put_i(abi: &impl Abi, n: i64) {
    if n < 0 { abi.write(b"-"); put_u(abi, n.unsigned_abs()); } else { put_u(abi, n as u64); }
}

fn put_u(abi: &impl Abi, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if n == 0 { i -= 1; buf[i] = b'0'; }
    while n > 0 { i -= 1; buf[i] = b'0' + (n % 10) as u8; n /= 10; }
    abi.write(&buf[i..]);
}

/// One line: `[VSBENCH] <side> <label> = <ns> ns/op (<x.xx>x floor)`.
///
/// Printed strictly outside every measured batch — a UART write costs ~160 us
/// per 64 bytes under QEMU, which would swamp any batch it landed inside.
fn report(abi: &impl Abi, label: &[u8], ticks: u64, iters: u64, floor_ns: u64) {
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(b" = ");
    put_u(abi, ns_per_op(ticks, iters));
    abi.write(b" ns/op (");
    let r = rel_x100(ticks, iters, floor_ns);
    put_u(abi, r / 100);
    abi.write(b".");
    let frac = r % 100;
    if frac < 10 { abi.write(b"0"); }
    put_u(abi, frac);
    abi.write(b"x floor)\n");
    pmc_line(abi, label, ticks, iters);
}

/// The cycle line that follows a lane's ns/op line when the platform lets
/// ring 3 read its counters and the lane reported its last [`batch`]:
/// `[VSBENCH] <side> <label> pmc = <c> cyc/op <i> instr/op`. No ` ns/op` in it,
/// so the scripts that collect lanes by that word never see it.
fn pmc_line(abi: &impl Abi, label: &[u8], ticks: u64, iters: u64) {
    let Some((cycles, instr)) = bench_core::pmc_take(ticks) else { return };
    let mask = abi.pmc();
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(b" pmc =");
    if mask & bench_core::PMC_CYCLES != 0 {
        abi.write(b" ");
        put_u(abi, bench_core::per_op(cycles, iters));
        abi.write(b" cyc/op");
    }
    if mask & bench_core::PMC_INSTR != 0 {
        abi.write(b" ");
        put_u(abi, bench_core::per_op(instr, iters));
        abi.write(b" instr/op");
    }
    abi.write(b"\n");
}


/// One round trip, retried through the spurious-failure budget.
///
/// Every caller uses this — rendezvous, warm-up and the measured batch — so
/// all three speak the same protocol. Measuring with retries while warming up
/// without them is how a benchmark reports "warm-up FAILED" for a system that
/// works exactly as designed.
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

/// The IPC round trip, and the failure handling that keeps it honest.
///
/// **A failed round trip is never counted.** A call that fails is *fast* —
/// far faster than one that actually reaches a peer and comes back — so
/// absorbing failures into the batch would report a wonderful number for a
/// benchmark that measured nothing. Any failure suppresses the line entirely
/// and says so. No number is much better than a wrong one.
fn ipc_roundtrip(abi: &(impl Abi + Ipc), floor_ns: u64) -> Option<u64> {
    let peer = match abi.spawn_peer() {
        // The child never comes back: it serves exactly the shared count and
        // exits. Client and server counts both come from N_IPC_TOTAL.
        Some(Role::Server) => abi.serve(N_IPC_TOTAL),
        Some(Role::Client(p)) => p,
        None => {
            abi.write(b"[VSBENCH] ipc-roundtrip: fork failed, skipped\n");
            return None;
        }
    };

    // Rendezvous. The parent can return from fork() and reach its first call
    // before the child has been scheduled at all, and the kernel's fast call
    // gives up rather than blocking on a server that is not accepting yet.
    // Retry with a yield until the child answers.
    let mut up = false;
    for _ in 0..IPC_RENDEZVOUS_TRIES {
        if abi.round_trip(peer, 0).is_ok() { up = true; break; }
        abi.yield_now();
    }
    if !up {
        abi.write(b"[VSBENCH] ipc-roundtrip: peer never answered, no number\n");
        return None;
    }

    // Warm-up, unmeasured: warms the icache on a brand-new code path. In every
    // run of this harness the second floor came out below the first, which
    // points at warm-up rather than random noise.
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

    // **Failures here are retried, not fatal, and they are counted.**
    //
    // A `-1` from this kernel's fast call does not mean IPC is unavailable: it
    // is the K-C10 backstop in `dispatch.rs` giving up after
    // `MAX_SPURIOUS_WAKES` turns, or a momentary slot shortage. The server is
    // alive and will answer the next attempt. A caller is expected to retry,
    // so the honest cost of N completed round trips includes those retries —
    // and the count is printed so the reader can see how much of the number is
    // spin rather than work.
    let mut gave_up = 0i64;
    // Switch counts around the timed batch, for the same reason as
    // `switch-loaded`: a round trip through a BLOCKING primitive should cost
    // two context switches, and if a kernel finds a way to serve it without
    // switching then its number is not comparable with one that did.
    //
    // This lane is where the comparison actually lives. `switch-loaded` cannot
    // provide it: measured, AzOS switched on 500 of 500 yields
    // and Linux on 0 of 500, because `sched_yield` re-elects the running task
    // when nothing else is runnable on its CPU. Here both sides must block.
    let ipc_sw_before = abi.ctx_switches();
    let ticks = batch(N_IPC, || {
        if let Err(code) = rt_retry(abi, peer, 1, &mut spurious) { gave_up = code; }
    });

    // The tail of the round trip, which is where this harness has been bitten
    // before: the spurious `-1` was ~1 call in 30 and left no trace in the
    // mean.
    let mut tail_spurious = 0u64;
    let tail_rt = batch_tail(N_IPC, || {
        let _ = rt_retry(abi, peer, 1, &mut tail_spurious);
    });
    report_tail(abi, b"ipc-rt ", &tail_rt);

    // The server is released by the caller ([`release_peer`]) once the ring
    // lanes, which reuse it, are done. Nothing measured moved: both the
    // batches above and the lines below are unchanged.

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

/// `ipc-roundtrip-port`: the same round trip against a server that waits on
/// one port for its calls (`ipc_proto::port`), quoted against the same floor
/// as `ipc-roundtrip`. The difference between the two lanes is what a server
/// pays per lone call for one wait over all its sources: on AzOS the port's
/// wake, a poll accept and no fast-path hand-off; on Linux an `epoll_wait`
/// before each `read`. A failed call suppresses the line, as there.
fn port_roundtrip(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use ipc_proto::port::{PORT_END, PORT_SETUP};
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

/// The descriptor-form lanes, against the same peer as `ipc-roundtrip`
/// (`ipc_proto::v2`): `ipc-call-v2` is a `SYS_IPC_CALL` with a `MsgDesc` and no
/// deadline, `ipc-call-v2-dl` the same call with an absolute deadline one
/// millisecond ahead, which the server's scheduling context is asked to admit
/// (the server's row declares a per-call budget). Both are served by the
/// descriptor accept and `SYS_IPC_REPLY`, so a round trip is the client's call
/// plus the server's reply and its next accept: the figures are not those of
/// `ipc-roundtrip`, which the register form's fast path serves. What they
/// price is the work `call_v2` does on top of the register call, and the
/// deadline's share of it. A failed call suppresses the line.
#[cfg(feature = "azos")]
fn v2_lanes(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use azos_libsys as sys;
    use ipc_proto::v2::{V2_END, V2_SETUP};
    let mut spurious = 0u64;
    if rt_retry(abi, peer, V2_SETUP, &mut spurious).is_err() {
        abi.write(b"[VSBENCH] ipc-call-v2: the server took no V2_SETUP, no number\n");
        return;
    }
    let Some(ep) = sys::CapRef::<sys::targets::Endpoint>::from_raw(peer as u32) else {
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

/// Stop the `ipc-roundtrip` server with the sentinel, so it exits cleanly
/// rather than being left blocked when this process does.
///
/// **Retried, and a failure is printed.** It was one unchecked
/// call, and a spurious `-1` (the K-C10 backstop, see [`rt_retry`]) would
/// have left the server behind without a word. Not what put a sixth task in
/// `switch-loaded`'s window (that was the UDP echo, see
/// [`Net::net_stop_echo`]): a census boot with no release at all shows this
/// server blocked, outside the round-robin.
fn release_peer(abi: &(impl Abi + Ipc), peer: u64) {
    let mut spurious = 0u64;
    if let Err(code) = rt_retry(abi, peer, IPC_SENTINEL, &mut spurious) {
        abi.write(b"[VSBENCH] ipc server NOT released rc=");
        put_i(abi, code);
        abi.write(b": it stays runnable under every later lane\n");
    }
}

/// The two memory lanes: mapping bookkeeping, and the demand-fault path.
fn mem_lanes(abi: &(impl Abi + Mem), floor_ns: u64) {
    // 1. Create and destroy a one-page anonymous mapping. No page is ever
    //    touched, so this is pure kernel bookkeeping -- VMA insertion and
    //    removal, not page allocation.
    let mut failed = false;
    let t_map = batch(N_MEM, || {
        match abi.map(PAGE) {
            Ok(base) => {
                if abi.unmap(base, PAGE).is_err() { failed = true; }
            }
            Err(_) => failed = true,
        }
    });
    if failed {
        abi.write(b"[VSBENCH] mmap+munmap: FAILED, no number\n");
    } else {
        report(abi, b"mmap+munmap  ", t_map, N_MEM, floor_ns);
    }

    // 2. Cost per *usable* page: map a region and write one byte in every
    //    page, both inside the measurement.
    //
    //    **This replaces a page-fault lane that was measuring nothing.** That
    //    lane mapped outside the batch and touched inside it, which assumes
    //    both kernels demand-page anonymous memory. Linux does; this one does
    //    not -- `sys_mmap` in `crates/core/syscall/src/handlers.rs` walks the range
    //    calling `pmm::alloc_page()` and `vmm::map()` with ACCESSED|DIRTY
    //    already set, so every page is resident before ring 3 runs again and
    //    the "faults" were plain stores. It reported 0.14x the syscall floor —
    //    cheaper than a syscall, which is the tell: no trap happened.
    //
    //    Measuring map-and-touch together is fair to both designs: it asks
    //    what it costs to obtain memory you can actually use, and lets each
    //    kernel pay for that wherever it chooses to. Eager population is a
    //    defensible choice for a robot -- it moves the cost out of the control
    //    loop, where an unexpected fault is a missed deadline -- but it is a
    //    different design, not a faster one, and the number has to say so.
    let len = N_FAULT_PAGES * PAGE;
    let mut failed_touch = false;
    let t_ready = batch(N_MEM_ROUNDS, || {
        match abi.map(len) {
            Err(_) => failed_touch = true,
            Ok(base) => {
                let mut page = 0u64;
                while page < N_FAULT_PAGES {
                    // `write_volatile` so the compiler cannot elide the store
                    // that is the entire point of the measurement.
                    unsafe { core::ptr::write_volatile((base + page * PAGE) as *mut u8, 1) };
                    page += 1;
                }
                if abi.unmap(base, len).is_err() { failed_touch = true; }
            }
        }
    });
    if failed_touch {
        abi.write(b"[VSBENCH] map+touch: FAILED, no number\n");
    } else {
        report(abi, b"map+touch/pg ", t_ready, N_MEM_ROUNDS * N_FAULT_PAGES, floor_ns);
    }

    fault_anon_lane(abi, floor_ns);
}

/// `fault-anon`: the first touch of an anonymous page, with the mapping and
/// the unmapping outside the timed span (`map+touch/pg` includes both). Each
/// round maps fresh pages, so every timed store is a first touch.
///
/// A touch that took no fault costs a store, far below one syscall, so a lane
/// under a tenth of the floor per page refuses instead of printing a number.
fn fault_anon_lane(abi: &(impl Abi + Mem), floor_ns: u64) {
    let len = N_FAULT_PAGES * PAGE;
    let mut ticks = 0u64;
    let mut failed = false;
    for _ in 0..N_MEM_ROUNDS {
        let Ok(base) = abi.map(len) else { failed = true; break };
        let t0 = rdtime();
        if !cfg!(feature = "fault-anon-no-touch-canary") {
            let mut page = 0u64;
            while page < N_FAULT_PAGES {
                unsafe { core::ptr::write_volatile((base + page * PAGE) as *mut u8, 1) };
                page += 1;
            }
        }
        ticks += rdtime().wrapping_sub(t0);
        if abi.unmap(base, len).is_err() { failed = true; break; }
    }
    let pages = N_MEM_ROUNDS * N_FAULT_PAGES;
    if failed {
        abi.write(b"[VSBENCH] fault-anon: FAILED, no number\n");
    } else if ns_per_op(ticks, pages) * 10 < floor_ns {
        abi.write(b"[VSBENCH] fault-anon: no fault was taken (cost under a tenth of the floor), no number\n");
    } else {
        report(abi, b"fault-anon   ", ticks, pages, floor_ns);
    }
}

/// One tail line: `p50`, `p99` and the worst single sample.
///
/// The **p99 / p50 ratio** is the number to read. A mechanism whose 99th
/// percentile sits near its median is predictable; one where it sits a decade
/// away will miss deadlines under load no matter how good its average looks.
/// For a control loop that ratio matters more than the mean the lanes above
/// report.
fn report_tail(abi: &impl Abi, label: &[u8], t: &Tail) {
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" tail ");
    abi.write(label);
    abi.write(b" p50=");
    put_u(abi, ticks_to_ns(t.quantile_ticks(500)));
    abi.write(b" p99=");
    put_u(abi, ticks_to_ns(t.quantile_ticks(990)));
    abi.write(b" max=");
    put_u(abi, ticks_to_ns(t.max));
    abi.write(b" ns (n=");
    put_u(abi, t.n);
    abi.write(b")\n");
}

/// Heap growth and process life cycle.
// ── Threads ─────────────────────────────────────────────────────────

#[repr(C, align(16))]
struct ThrStack([u8; 16 * 1024]);
/// Slots 0 and 1 for the thread lanes; the `scale` lanes spawn up to
/// `SC_MAX - 1` = 3 (slots 1..=3).
static mut THR_STACKS: [ThrStack; 4] = [const { ThrStack([0; 16 * 1024]) }; 4];
static THR_CTID: [core::sync::atomic::AtomicU32; 4] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 4];
/// The ping-pong word: the main thread writes odd values, the partner the
/// next even one; `u32::MAX` ends the partner.
static PP_WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn thr_stack_top(i: usize) -> usize {
    unsafe { (core::ptr::addr_of_mut!(THR_STACKS[i]) as usize) + 16 * 1024 }
}

/// A thread that ends at once.
extern "C" fn thr_exit_now<A: Threads>() -> ! {
    A::thread_exit()
}

/// The ping-pong partner: answer every odd value with the next even one.
extern "C" fn thr_partner<A: Threads>() -> ! {
    use core::sync::atomic::Ordering::{Acquire, Release};
    loop {
        let v = PP_WORD.load(Acquire);
        if v == u32::MAX {
            A::thread_exit();
        }
        if v & 1 == 1 {
            PP_WORD.store(v + 1, Release);
            A::futex_wake(&PP_WORD, 1);
        } else {
            A::futex_wait(&PP_WORD, v);
        }
    }
}

/// Join thread slot `i`: wait until its exit cleared the word.
fn thr_join<A: Threads>(i: usize) {
    loop {
        let v = THR_CTID[i].load(core::sync::atomic::Ordering::Acquire);
        if v == 0 {
            return;
        }
        A::join_wait(&THR_CTID[i], v);
    }
}

/// `thread create+join`: a thread that exits at once, joined through its
/// cleared word (what `pthread_create` + `pthread_join` cost without the C
/// library's stack mapping). `futex wake+wait rt`: one round trip between two
/// threads of one process through a futex (wake the partner, wait for its
/// answer): two futex calls and two switches per side.
fn thread_lanes<A: Abi + Threads>(abi: &A, floor_ns: u64) {
    use core::sync::atomic::Ordering::{Acquire, Release};
    let mut err = 0i64;
    let t_cj = batch(N_THR, || {
        let r = A::thread_spawn(thr_exit_now::<A>, thr_stack_top(0), &THR_CTID[0]);
        if r <= 0 { err = r; return; }
        thr_join::<A>(0);
    });
    if err != 0 {
        abi.write(b"[VSBENCH] thread create+join: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"thread create+join", t_cj, N_THR, floor_ns);
    }
    PP_WORD.store(0, Release);
    let r = A::thread_spawn(thr_partner::<A>, thr_stack_top(1), &THR_CTID[1]);
    if r <= 0 {
        abi.write(b"[VSBENCH] futex wake+wait rt: FAIL rc=");
        put_i(abi, r);
        abi.write(b"\n");
        return;
    }
    let mut next = 1u32;
    let t_pp = batch(N_THR, || {
        PP_WORD.store(next, Release);
        A::futex_wake(&PP_WORD, 1);
        loop {
            let v = PP_WORD.load(Acquire);
            if v == next + 1 { break; }
            A::futex_wait(&PP_WORD, v);
        }
        next += 2;
    });
    PP_WORD.store(u32::MAX, Release);
    A::futex_wake(&PP_WORD, 1);
    thr_join::<A>(1);
    report(abi, b"futex wake+wait rt", t_pp, N_THR, floor_ns);
    lock_contended_lane::<A>(abi, floor_ns);
}

// ── N0: a contended lock, both sides ──────────────────────────────

/// The lock word: 0 free, 1 held, 2 held with (possible) waiters — the
/// three-state futex mutex of Drepper's "Futexes Are Tricky", which is what
/// glibc's and musl's `pthread_mutex_lock` reduce to.
static LK_WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// The counter the critical section increments by load, yield, store: lost
/// updates are how a lock that does not exclude shows itself.
static LK_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Futex waits taken inside `lk_lock`, both threads: the contention counter.
static LK_WAITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Futex wakes issued by `lk_unlock`, both threads.
static LK_WAKES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// The partner's start gate: 0 until the main thread opens the window.
static LK_GO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn lk_lock<A: Threads>() {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    if LK_WORD.compare_exchange(0, 1, Acquire, Relaxed).is_ok() { return; }
    let mut c = LK_WORD.swap(2, Acquire);
    while c != 0 {
        A::futex_wait(&LK_WORD, 2);
        // The canary (`lock-canary`): the contention counter is never bumped,
        // so the lane must refuse its number as "never contended".
        #[cfg(not(feature = "lock-canary"))]
        LK_WAITS.fetch_add(1, Relaxed);
        c = LK_WORD.swap(2, Acquire);
    }
}

fn lk_unlock<A: Threads>() {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    if LK_WORD.swap(0, Release) == 2 {
        LK_WAKES.fetch_add(1, Relaxed);
        A::futex_wake(&LK_WORD, 1);
    }
}

/// Each thread's "still has acquisitions to make" flag (0 main, 1 partner).
static LK_ACTIVE: [core::sync::atomic::AtomicU32; 2] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 2];
/// Yields taken while holding the lock, both threads.
static LK_YIELDS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Hold the lock (yielding) until the OTHER thread has found it held and
/// marked it contended (word 2), or has no acquisitions left. This is what
/// makes the lane contended on one hart without depending on how a kernel's
/// `sched_yield` treats a just-created thread: the holder keeps yielding
/// until the other side has actually run into the lock.
fn lk_hold<A: Threads>(me: usize) {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    while LK_WORD.load(Acquire) != 2 && LK_ACTIVE[1 - me].load(Acquire) != 0 {
        LK_YIELDS.fetch_add(1, Relaxed);
        A::thread_yield();
    }
}

/// One thread's share of `lock-contended`: `n` acquisitions, each holding
/// the lock across a load and a store of [`LK_COUNT`] until the other thread
/// is queued on it ([`lk_hold`]).
fn lk_work<A: Threads>(me: usize, n: u64) {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    for _ in 0..n {
        lk_lock::<A>();
        let v = LK_COUNT.load(Relaxed);
        lk_hold::<A>(me);
        LK_COUNT.store(v + 1, Relaxed);
        lk_unlock::<A>();
    }
    LK_ACTIVE[me].store(0, Release);
}

extern "C" fn lk_partner<A: Threads>() -> ! {
    use core::sync::atomic::Ordering::Acquire;
    while LK_GO.load(Acquire) == 0 {
        A::futex_wait(&LK_GO, 0);
    }
    lk_work::<A>(1, N_THR);
    A::thread_exit()
}

/// `lock-contended`: two threads of one process take one futex mutex (the
/// three-state mutex `pthread_mutex_lock` reduces to) [`N_THR`] times each,
/// and a holder keeps the lock until the other thread is queued on it
/// ([`lk_hold`]). At `-smp 1` that gives one contended round per two
/// acquisitions on both kernels (measured: 200 waits, 201 wakes over 399):
/// one thread's fast CAS fails and it sleeps in `futex`, the holder's release
/// wakes it, and the woken thread then takes the freed lock without waiting.
/// The number is the window over all 2 x [`N_THR`] - 1 acquisitions, so it
/// carries the waits, wakes, yields and switches of those rounds.
///
/// The first acquisition is outside the window: the main thread takes the
/// lock and holds it until the new partner has run into it, so how long a
/// kernel takes to first run a just-created thread (Linux CFS places it a
/// slice ahead, and its `sched_yield` does not pick it until the creator has
/// burnt that slice) is not in the number. The window is the other
/// 2 x [`N_THR`] - 1 acquisitions and the join.
///
/// What each scheduler then does is ITS policy and is printed: futex waits
/// (the contention counter), wakes, yields while holding, and the switches.
/// Refused, not printed, when the counter says the lock was never contended
/// or when [`LK_COUNT`] lost an update (the lock did not exclude).
fn lock_contended_lane<A: Abi + Threads>(abi: &A, floor_ns: u64) {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    LK_WORD.store(0, Release);
    LK_COUNT.store(0, Release);
    LK_WAITS.store(0, Release);
    LK_WAKES.store(0, Release);
    LK_YIELDS.store(0, Release);
    LK_GO.store(0, Release);
    LK_ACTIVE[0].store(1, Release);
    LK_ACTIVE[1].store(1, Release);
    let r = A::thread_spawn(lk_partner::<A>, thr_stack_top(1), &THR_CTID[1]);
    if r <= 0 {
        fail_line(abi, b"lock-contended spawn", r);
        return;
    }
    // The first acquisition, outside the window (see above).
    lk_lock::<A>();
    LK_GO.store(1, Release);
    A::futex_wake(&LK_GO, 1);
    lk_hold::<A>(0);
    LK_COUNT.store(LK_COUNT.load(Relaxed) + 1, Relaxed);
    let (w0, k0, y0) = (LK_WAITS.load(Relaxed), LK_WAKES.load(Relaxed), LK_YIELDS.load(Relaxed));
    let sw0 = abi.ctx_switches();
    let t = batch(1, || {
        lk_unlock::<A>();
        lk_work::<A>(0, N_THR - 1);
        thr_join::<A>(1);
    });
    let sw1 = abi.ctx_switches();
    let n = 2 * N_THR - 1;
    let count = LK_COUNT.load(Relaxed);
    let waits = LK_WAITS.load(Relaxed) - w0;
    let wakes = LK_WAKES.load(Relaxed) - k0;
    let yields = LK_YIELDS.load(Relaxed) - y0;
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" lock-contended: waits=");
    put_u(abi, waits as u64);
    abi.write(b" wakes=");
    put_u(abi, wakes as u64);
    abi.write(b" yields=");
    put_u(abi, yields as u64);
    if let (Some((v0, i0)), Some((v1, i1))) = (sw0, sw1) {
        abi.write(b" switches=");
        put_u(abi, (v1 - v0) + (i1 - i0));
    }
    abi.write(b" over ");
    put_u(abi, n);
    abi.write(b" acquisitions (first-run yields outside: ");
    put_u(abi, y0 as u64);
    abi.write(b")\n");
    if count as u64 != 2 * N_THR {
        fail_line(abi, b"lock-contended lost an update (the lock did not exclude)", count as i64);
    } else if waits == 0 {
        fail_line(abi, b"lock-contended was never contended", 0);
    } else {
        report(abi, b"lock-contended", t, n, floor_ns);
    }
}

// ── Front memobj-multihart: futex calls on several harts at once ────────────
//
// The question: does a lock every futex call takes limit how futex calls
// scale across harts? On AzOS a futex wake takes the region table lock
// (`MEMOBJS`, `memobj_resolve_mapped`) and then the futex table lock; a wait
// whose word matches takes the futex table and, inside it, `MEMOBJS`
// (`futex_look`); `SYS_MO_MAP` / `SYS_MO_UNMAP` take `MEMOBJS` too, and a map
// moves the epoch that every cached "no mapping here" answer of
// `memobj_resolve_mapped` depends on. Every other lane runs its threads one
// after the other, so none can see a lock that serialises harts.
//
// # The work
//
// A run is `h` threads of this process, released together by one start gate.
// Each reads its CPU after the gate and after its window (both outside it).
// Each WORKER makes [`SC_ITERS`] iterations of four calls, fixed work
// whatever the others do. The kinds of run:
//
// * `scale futex h=1..4`: four futex calls on the thread's own words: a wake
//   of its private word (no waiter: the empty wake, a key lookup and the
//   table's bucket), a wait on it with a stale value (`Again`), and a wake
//   and a stale wait on its word of one shared page ([`Scale`]: on AzOS a
//   mapped shm region, keyed by the region; on Linux `MAP_SHARED` with the
//   shared futex calls, keyed by the shmem page). The words are the
//   thread's own (one cache line each), so only the kernels' own state
//   couples the threads. The stale wait is what a waiter that lost the race
//   pays; on AzOS it is answered by one user read before any lock
//   (`futex_precheck`), on Linux under the hash bucket's lock: each kernel's
//   own path, measured as it is.
// * `scale futex+map h=2,4`: h - 1 futex workers and one MAPPER, which runs
//   [`Scale::map_cycle`] (create, map, store, unmap a one-page shared
//   object) until the futex workers are done.
// * `scale floor h=1,2,4`: the CONTROL. Four [`Scale::floor_call`]s (the
//   cheapest system call, which takes no lock either kernel shares between
//   threads), so its `x1` is what the emulator and the host let h harts do
//   at once. A futex `x1` is only evidence against a kernel lock where the
//   floor's `x1` at the same h is near 1.
// * `scale map alone`: the map cycle on one thread, the mapper's own cost.
//
// Every configuration runs `SC_REPS` times in one boot, interleaved (rep 0 of
// every configuration, then rep 1, ...), so a slow stretch of the host lands
// on all of them rather than on one. The tail samples one iteration in
// [`SC_TAIL_EVERY`]; a window takes two clock reads.
//
// # What is reported, and why ratios
//
// Per run: the cost of a call on a worker (its window over its calls,
// averaged over the workers), the aggregate (the whole window over every
// call), and `x1`, the cost of a call against the SAME rep's h=1 run of its
// kind: 1.00 is perfect scaling, h is fully serialised. `agg x1` is the
// aggregate against the same rep's h=1 aggregate, over the reps whose threads
// sat on h harts and stayed there (no overlap asked): the number to read
// under -icount (below; a mixed run's window carries the mapper's turns as
// well, so its `agg x1` reads above 1 on any kernel). The mixed runs also
// give their cost against the same rep's pure run with as many futex workers
// (`vs h-1`: what the mapper does to the others) and the mapper's cycle
// against `map alone`. Per configuration, over the valid reps: the median
// rep's cost as the lane's ns/op line (the comparison column), `x1` as
// median, min and max (the spread), `over floor` (the futex `x1` divided by
// the floor's at the same h, same rep), and the tail of the sampled calls.
//
// The ratios are the result, not the nanoseconds. A multi-hart QEMU is not
// deterministic, and its two modes distort different things:
//
// * without `-icount` (MTTCG: one host thread per hart) the harts really run
//   at once and a lock is really contended, but every number moves with the
//   host's load, and the emulator has serialising points of its own (the
//   floor shows them): run it on a quiet host, and read the spread;
// * with `-icount` QEMU runs every hart on ONE host thread in turn, and the
//   guest clock counts the instructions of all of them. Two harts never
//   execute at the same moment: a worker's window spans the others' turns,
//   so a per-worker `x1` of h is the ideal there, and `agg x1` = 1.00 says
//   no hart spent an instruction more per call than alone. A lock is
//   contended only when a hart's turn ends inside a critical section; on
//   riscv64 (rv64imac: no pause hint) its waiters then spin for their whole
//   turn, so every COLLISION on a shared lock costs a turn and shows: `agg x1`
//   far above 1 says the calls collide on a lock, its size says nothing
//   about real hardware. On aarch64 a waiter's spin hands the turn over, so
//   collisions cost little there and the mode is blind to them.
//
// A rep is VALID only when its h threads ran on h distinct harts, none
// changed CPU across its window, and the workers' windows overlapped by at
// least [`SC_MIN_OVERLAP`]% of a window. AzOS cannot pin a thread and places
// a new one by load; the placement is printed (as `switch-loaded` prints its
// k), and a rep that is not valid is left out.
//
// # Decision rule (written before the data, amended by the canary)
//
// A kernel lock limits futex scaling on AzOS when AzOS's futex `over floor`
// at h=4 exceeds Linux's, in the same QEMU mode, by more than the larger of
// the two spreads, on at least two ISAs; the mixed case's `vs h-1`, by the
// same margin, says whether the region table is the lock. A smaller
// difference is no evidence for a narrower lock.
//
// Amendment: a mode counts only where kernel canary `memobj-hold-canary`
// (the futex lookups hold `MEMOBJS` a few thousand spins longer) moves the
// number it is read by. Without -icount on a shared 10-core host it did not:
// `over floor` at h=4 read 1.22 (rv) and 0.90 (arm) with the canary against
// 0.75-0.92 and 0.58-0.63 without, because the floor itself collapsed 2.5-8x
// at h=4 and buried it. So the timing numbers of that mode decide nothing
// here; the collision test (riscv64 -icount `agg x1`, AzOS against Linux,
// and against a kernel with the region table taken out of the futex path)
// is what attributes a lock.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Threads of the widest configuration (the main thread is slot 0).
const SC_MAX: usize = 4;
/// Iterations per worker and run (four calls each).
const SC_ITERS: u64 = 2000;
/// Calls per iteration.
const SC_CALLS: u64 = 4;
/// Repetitions of every configuration in one boot: AzOS places a new
/// thread by load and cannot pin it, so some reps share a hart (left out).
const SC_REPS: usize = 11;
/// The tail samples one iteration in this many (each of its four calls
/// timed): a clock read is an exit into the emulator on some ISAs (QEMU's
/// aarch64 counter is an I/O register), so the windows carry two per worker
/// and the tail one in eight iterations, not one around every call.
const SC_TAIL_EVERY: u64 = 8;
/// Map cycles of the `scale map alone` batch.
const SC_MAP_ALONE: u64 = 200;
/// The least overlap of the workers' windows, in percent of a mean window:
/// at least half of each worker's calls ran while every other worker ran.
/// (Without -icount the host deschedules a vCPU now and then, so a start or
/// an end can lag by milliseconds.)
const SC_MIN_OVERLAP: u64 = 50;

/// What a run's workers do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScKind {
    /// Four [`Scale::floor_call`]s an iteration: the control.
    Floor,
    /// Four futex calls an iteration.
    Futex,
    /// [`ScKind::Futex`] workers and one mapper (the last thread).
    FutexMap,
}

/// The configurations: (kind, threads).
const SC_CONFIGS: [(ScKind, usize); 9] = [
    (ScKind::Floor, 1), (ScKind::Floor, 2), (ScKind::Floor, 4),
    (ScKind::Futex, 1), (ScKind::Futex, 2), (ScKind::Futex, 3), (ScKind::Futex, 4),
    (ScKind::FutexMap, 2), (ScKind::FutexMap, 4),
];

/// The index of configuration `c` in [`SC_CONFIGS`].
fn sc_index(c: (ScKind, usize)) -> usize {
    SC_CONFIGS.iter().position(|&x| x == c).unwrap_or(0)
}

#[repr(C, align(64))]
struct ScWord(AtomicU32);
/// Each thread's private futex word, on its own cache line; always 0.
static SC_PRIV: [ScWord; SC_MAX] = [const { ScWord(AtomicU32::new(0)) }; SC_MAX];
/// The shared page ([`Scale::shared_page`]); slot `i`'s word is at `64 * i`.
static SC_SHARED: AtomicUsize = AtomicUsize::new(0);
/// The run's kind (`ScKind as u32`) and its workers.
static SC_KIND: AtomicU32 = AtomicU32::new(0);
static SC_WORKERS: AtomicU32 = AtomicU32::new(0);
/// The mapper's slot (`usize::MAX`: none).
static SC_MAPPER: AtomicUsize = AtomicUsize::new(usize::MAX);
/// The next slot a spawned thread takes.
static SC_NEXT: AtomicUsize = AtomicUsize::new(1);
/// Spawned threads at the gate, the gate (1 open, 2 abandoned), workers done.
static SC_READY: AtomicU32 = AtomicU32::new(0);
static SC_GO: AtomicU32 = AtomicU32::new(0);
static SC_DONE: AtomicU32 = AtomicU32::new(0);
/// Per slot: the window (ticks) and the CPU before and after it.
static SC_T0: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
static SC_T1: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
static SC_CPU0: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
static SC_CPU1: [AtomicU64; SC_MAX] = [const { AtomicU64::new(0) }; SC_MAX];
/// The first unexpected return of the run (0: none).
static SC_ERR: AtomicI64 = AtomicI64::new(0);
/// Map cycles the mapper completed in its window.
static SC_MAPS: AtomicU64 = AtomicU64::new(0);
/// Per slot: the sampled calls of the run. Each thread writes its own slot
/// only; the main thread reads them after the joins.
static mut SC_TAIL: [Tail; SC_MAX] = [const { Tail::new() }; SC_MAX];
/// Per configuration: the sampled calls of its valid reps.
static mut SC_CFG_TAIL: [Tail; SC_CONFIGS.len()] = [const { Tail::new() }; SC_CONFIGS.len()];

fn sc_err(rc: i64) {
    let _ = SC_ERR.compare_exchange(0, rc, Ordering::AcqRel, Ordering::Relaxed);
}

/// One iteration's four calls on slot `me`'s words (`p` private, `s` on the
/// shared page), timed into `tail` when `timed`. The first unexpected return,
/// or 0.
#[inline(always)]
fn sc_iter<A: Threads + Scale>(floor: bool, p: &AtomicU32, s: &AtomicU32, timed: bool, tail: &mut Tail) -> i64 {
    let mut t = [0u64; 5];
    let mut r = [0i64; 4];
    let want: [i64; 4] = if floor { [0; 4] } else { [0, A::AGAIN, 0, A::AGAIN] };
    for (i, ri) in r.iter_mut().enumerate() {
        if timed { t[i] = rdtime(); }
        *ri = match (floor, i) {
            (true, _) => { A::floor_call(); 0 }
            (false, 0) => A::futex_wake(p, 1),
            (false, 1) => A::futex_wait(p, 1),
            (false, 2) => A::shared_wake(s, 1),
            _ => A::shared_wait(s, 1),
        };
    }
    if timed {
        t[4] = rdtime();
        for i in 0..4 { tail.record(t[i + 1].wrapping_sub(t[i])); }
    }
    // Nobody waits (0 woken); the words hold 0, never 1 (Again).
    for i in 0..4 {
        if r[i] != want[i] { return if r[i] == 0 { i64::MIN } else { r[i] }; }
    }
    0
}

/// A worker's fixed work on slot `me`'s words.
fn sc_work<A: Threads + Scale>(me: usize) {
    let floor = SC_KIND.load(Ordering::Relaxed) == ScKind::Floor as u32;
    let p = &SC_PRIV[me].0;
    // SAFETY: a word inside the shared page (64 * SC_MAX < 4 KiB), mapped for
    // the whole boot.
    let s = unsafe { &*((SC_SHARED.load(Ordering::Relaxed) + 64 * me) as *const AtomicU32) };
    // SAFETY: slot `me` is this thread's alone until the main thread joins it.
    let tail = unsafe { &mut *core::ptr::addr_of_mut!(SC_TAIL[me]) };
    *tail = Tail::new();
    let mut bad = 0i64;
    let t0 = rdtime();
    for i in 0..SC_ITERS {
        let r = sc_iter::<A>(floor, p, s, i % SC_TAIL_EVERY == 0, tail);
        if r != 0 && bad == 0 { bad = r; }
    }
    let t1 = rdtime();
    SC_T0[me].store(t0, Ordering::Relaxed);
    SC_T1[me].store(t1, Ordering::Relaxed);
    if bad != 0 { sc_err(bad); }
    SC_DONE.fetch_add(1, Ordering::Release);
}

/// The mapper's work: map cycles until every worker is done.
fn sc_map_work<A: Scale>(me: usize) {
    let nw = SC_WORKERS.load(Ordering::Relaxed);
    let mut n = 0u64;
    let t0 = rdtime();
    while SC_DONE.load(Ordering::Acquire) < nw {
        let r = A::map_cycle();
        if r < 0 { sc_err(r); break; }
        n += 1;
    }
    let t1 = rdtime();
    SC_T0[me].store(t0, Ordering::Relaxed);
    SC_T1[me].store(t1, Ordering::Relaxed);
    SC_MAPS.store(n, Ordering::Relaxed);
}

/// A run's thread: gate (spawned threads), CPU, work, CPU.
fn sc_body<A: Threads + Scale>(me: usize) {
    if me != 0 {
        SC_READY.fetch_add(1, Ordering::Release);
        while SC_GO.load(Ordering::Acquire) == 0 { A::thread_yield(); }
        if SC_GO.load(Ordering::Acquire) != 1 { return; }
    }
    SC_CPU0[me].store(A::cpu_now().unwrap_or(u64::MAX), Ordering::Relaxed);
    if SC_MAPPER.load(Ordering::Relaxed) == me { sc_map_work::<A>(me) } else { sc_work::<A>(me) }
    SC_CPU1[me].store(A::cpu_now().unwrap_or(u64::MAX), Ordering::Relaxed);
}

extern "C" fn sc_thread<A: Threads + Scale>() -> ! {
    sc_body::<A>(SC_NEXT.fetch_add(1, Ordering::AcqRel));
    A::thread_exit()
}

/// What one run measured.
#[derive(Clone, Copy, Default)]
struct ScRun {
    /// Sum over the workers of their windows, and their calls.
    cost: u64,
    calls: u64,
    /// First worker start to last worker end; latest start to earliest end.
    window: u64,
    overlap: u64,
    /// Distinct CPUs of the run's threads (0: unknown); a thread changed CPU.
    harts: u32,
    moved: bool,
    /// The mapper's cycles and window.
    maps: u64,
    map_ticks: u64,
}

impl ScRun {
    /// A worker's mean window.
    fn per_worker(&self) -> u64 {
        self.cost / (self.calls / (SC_ITERS * SC_CALLS)).max(1)
    }
    /// The overlap of the workers' windows, in percent of a mean window.
    fn overlap_pct(&self) -> u64 {
        self.overlap.saturating_mul(100) / self.per_worker().max(1)
    }
    /// Placed: `h` threads on `h` distinct harts, none moved.
    fn placed(&self, h: usize) -> bool {
        self.harts as usize == h && !self.moved
    }
    /// Valid: placed, and the workers' windows overlapped.
    fn valid(&self, h: usize) -> bool {
        self.placed(h) && (h == 1 || self.overlap_pct() >= SC_MIN_OVERLAP)
    }
}

/// One run of configuration `(kind, h)`.
fn sc_run<A: Threads + Scale>(kind: ScKind, h: usize) -> Result<ScRun, i64> {
    let mapper = kind == ScKind::FutexMap;
    let nw = if mapper { h - 1 } else { h };
    SC_KIND.store(kind as u32, Ordering::Relaxed);
    SC_WORKERS.store(nw as u32, Ordering::Relaxed);
    SC_MAPPER.store(if mapper { h - 1 } else { usize::MAX }, Ordering::Relaxed);
    SC_NEXT.store(1, Ordering::Relaxed);
    SC_READY.store(0, Ordering::Relaxed);
    SC_DONE.store(0, Ordering::Relaxed);
    SC_ERR.store(0, Ordering::Relaxed);
    SC_MAPS.store(0, Ordering::Relaxed);
    SC_GO.store(0, Ordering::Release);
    let mut spawned = 0;
    for i in 1..h {
        let r = A::thread_spawn(sc_thread::<A>, thr_stack_top(i), &THR_CTID[i]);
        if r <= 0 {
            sc_err(if r == 0 { -1 } else { r });
            break;
        }
        spawned += 1;
    }
    if spawned + 1 == h {
        while (SC_READY.load(Ordering::Acquire) as usize) < spawned { A::thread_yield(); }
        SC_GO.store(1, Ordering::Release);
        sc_body::<A>(0);
    } else {
        SC_GO.store(2, Ordering::Release);
    }
    for i in 1..=spawned { thr_join::<A>(i); }
    let err = SC_ERR.load(Ordering::Acquire);
    if err != 0 { return Err(err); }
    let mut r = ScRun { calls: nw as u64 * SC_ITERS * SC_CALLS, ..ScRun::default() };
    let (mut first, mut last, mut late, mut early) = (u64::MAX, 0u64, 0u64, u64::MAX);
    let mut cpus = [u64::MAX; SC_MAX];
    let mut unknown = false;
    for me in 0..h {
        let (t0, t1) = (SC_T0[me].load(Ordering::Relaxed), SC_T1[me].load(Ordering::Relaxed));
        let (c0, c1) = (SC_CPU0[me].load(Ordering::Relaxed), SC_CPU1[me].load(Ordering::Relaxed));
        unknown |= c0 == u64::MAX || c1 == u64::MAX;
        r.moved |= c0 != c1;
        cpus[me] = c0;
        if SC_MAPPER.load(Ordering::Relaxed) == me {
            r.maps = SC_MAPS.load(Ordering::Relaxed);
            r.map_ticks = t1.wrapping_sub(t0);
            continue;
        }
        r.cost += t1.wrapping_sub(t0);
        first = first.min(t0);
        last = last.max(t1);
        late = late.max(t0);
        early = early.min(t1);
    }
    r.window = last.wrapping_sub(first);
    r.overlap = early.saturating_sub(late);
    r.harts = if unknown { 0 } else { (0..h).filter(|&i| !cpus[..i].contains(&cpus[i])).count() as u32 };
    Ok(r)
}

/// `n` hundredths as `<n/100>.<nn>`.
fn put_x100(abi: &impl Abi, n: u64) {
    put_u(abi, n / 100);
    abi.write(if n % 100 < 10 { b".0" as &[u8] } else { b"." });
    put_u(abi, n % 100);
}

/// The cost of a call of `a` against one of `b`, in hundredths.
fn sc_ratio(a: &ScRun, b: &ScRun) -> u64 {
    if a.calls == 0 || b.cost == 0 { return 0; }
    ((a.cost as u128 * b.calls as u128 * 100) / (a.calls as u128 * b.cost as u128)) as u64
}

/// The aggregate of `a` (its whole window over its calls) against `b`'s, in
/// hundredths.
fn sc_agg_ratio(a: &ScRun, b: &ScRun) -> u64 {
    if a.calls == 0 || b.window == 0 { return 0; }
    ((a.window as u128 * b.calls as u128 * 100) / (a.calls as u128 * b.window as u128)) as u64
}

/// The label of configuration `(kind, h)`: `scale <kind> h=<h>`.
fn sc_label(kind: ScKind, h: usize) -> ([u8; 32], usize) {
    let mut buf = [0u8; 32];
    let head: &[u8] = match kind {
        ScKind::Floor => b"scale floor h=",
        ScKind::Futex => b"scale futex h=",
        ScKind::FutexMap => b"scale futex+map h=",
    };
    buf[..head.len()].copy_from_slice(head);
    buf[head.len()] = b'0' + h as u8;
    (buf, head.len() + 1)
}

/// Median, min and max of the first `n` of `v` (sorted in place).
fn sc_spread(v: &mut [u64], n: usize) -> (u64, u64, u64) {
    let v = &mut v[..n];
    v.sort_unstable();
    (v[n / 2], v[0], v[n - 1])
}

fn sc_spread_line(abi: &impl Abi, label: &[u8], what: &[u8], v: &mut [u64], n: usize) {
    let (med, min, max) = sc_spread(v, n);
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(what);
    abi.write(b": median=");
    put_x100(abi, med);
    abi.write(b" min=");
    put_x100(abi, min);
    abi.write(b" max=");
    put_x100(abi, max);
    abi.write(b" over ");
    put_u(abi, n as u64);
    abi.write(b" valid reps\n");
}

/// One rep's line, outside every window.
fn sc_rep_line(abi: &impl Abi, label: &[u8], rep: usize, h: usize, r: &ScRun, base: &ScRun, mapper: bool) {
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(b" rep=");
    put_u(abi, rep as u64);
    abi.write(b": harts=");
    put_u(abi, r.harts as u64);
    abi.write(if r.moved { b" moved" as &[u8] } else { b" stayed" });
    abi.write(b" overlap=");
    put_u(abi, r.overlap_pct());
    abi.write(b"% per-call=");
    put_u(abi, ns_per_op(r.cost, r.calls));
    abi.write(b" ns/call aggregate=");
    put_u(abi, ns_per_op(r.window, r.calls));
    abi.write(b" ns/call x1=");
    put_x100(abi, sc_ratio(r, base));
    if mapper {
        abi.write(b" maps=");
        put_u(abi, r.maps);
        abi.write(b" at ");
        put_u(abi, ns_per_op(r.map_ticks, r.maps.max(1)));
        abi.write(b" ns/cycle");
    }
    abi.write(if r.valid(h) { b" valid\n" as &[u8] } else { b" NOT VALID\n" });
}

/// The `scale` lanes (see the section comment above).
fn scale_lanes<A: Abi + Threads + Scale>(abi: &A, floor_ns: u64) {
    match A::shared_page() {
        Ok(va) => SC_SHARED.store(va, Ordering::Relaxed),
        Err(e) => return fail_line(abi, b"scale shared page", e),
    }
    let mut err = 0i64;
    let t_map = batch(SC_MAP_ALONE, || {
        let r = A::map_cycle();
        if r < 0 && err == 0 { err = r; }
    });
    if err != 0 { return fail_line(abi, b"scale map alone", err); }
    report(abi, b"scale map alone", t_map, SC_MAP_ALONE, floor_ns);
    let map_alone_ns = ns_per_op(t_map, SC_MAP_ALONE);

    const K: usize = SC_CONFIGS.len();
    let mut runs = [[ScRun::default(); SC_REPS]; K];
    // The h=1 run each configuration's `x1` is against.
    let base_of = |kind: ScKind| sc_index((if kind == ScKind::Floor { ScKind::Floor } else { ScKind::Futex }, 1));
    for rep in 0..SC_REPS {
        for (k, &(kind, h)) in SC_CONFIGS.iter().enumerate() {
            let (l, n) = sc_label(kind, h);
            let r = match sc_run::<A>(kind, h) {
                Ok(r) => r,
                Err(e) => return fail_line(abi, &l[..n], e),
            };
            runs[k][rep] = r;
            sc_rep_line(abi, &l[..n], rep, h, &r, &runs[base_of(kind)][rep], kind == ScKind::FutexMap);
            if r.valid(h) {
                // SAFETY: every thread of the run has been joined.
                unsafe {
                    let src = &*core::ptr::addr_of!(SC_TAIL);
                    let dst = &mut *core::ptr::addr_of_mut!(SC_CFG_TAIL[k]);
                    for (me, t) in src.iter().enumerate().take(h) {
                        if SC_MAPPER.load(Ordering::Relaxed) != me { dst.absorb(t); }
                    }
                }
            }
        }
    }

    for (k, &(kind, h)) in SC_CONFIGS.iter().enumerate() {
        let (l, n) = sc_label(kind, h);
        let label = &l[..n];
        let base = base_of(kind);
        // The pure run with as many futex workers (the mixed runs' `vs h-1`)
        // and the floor at the same h (the futex runs' `over floor`).
        let pure = sc_index((ScKind::Futex, if kind == ScKind::FutexMap { h - 1 } else { h }));
        let floor = SC_CONFIGS.iter().position(|&c| c == (ScKind::Floor, h));
        let (mut x1, mut vs, mut over, mut cyc, mut cost) =
            ([0u64; SC_REPS], [0u64; SC_REPS], [0u64; SC_REPS], [0u64; SC_REPS], [0u64; SC_REPS]);
        let (mut agg, mut ma) = ([0u64; SC_REPS], 0);
        for rep in 0..SC_REPS {
            if runs[k][rep].placed(h) && runs[base][rep].placed(1) {
                agg[ma] = sc_agg_ratio(&runs[k][rep], &runs[base][rep]);
                ma += 1;
            }
        }
        if ma > 0 && h > 1 { sc_spread_line(abi, label, b" agg x1", &mut agg, ma); }
        let (mut m, mut mo) = (0, 0);
        for rep in 0..SC_REPS {
            let r = &runs[k][rep];
            if !r.valid(h) || !runs[base][rep].valid(1) { continue; }
            x1[m] = sc_ratio(r, &runs[base][rep]);
            cost[m] = ns_per_op(r.cost, r.calls);
            if kind == ScKind::FutexMap {
                vs[m] = sc_ratio(r, &runs[pure][rep]);
                cyc[m] = ns_per_op(r.map_ticks, r.maps.max(1)) * 100 / map_alone_ns.max(1);
                // Only where the pure run is valid too.
                if !runs[pure][rep].valid(SC_CONFIGS[pure].1) { continue; }
            }
            if let (ScKind::Futex, Some(f)) = (kind, floor) {
                let (fr, fb) = (&runs[f][rep], &runs[sc_index((ScKind::Floor, 1))][rep]);
                if fr.valid(h) && fb.valid(1) {
                    over[mo] = x1[m] * 100 / sc_ratio(fr, fb).max(1);
                    mo += 1;
                }
            }
            m += 1;
        }
        if m == 0 {
            abi.write(b"[VSBENCH] ");
            abi.write(SIDE);
            abi.write(b" ");
            abi.write(label);
            abi.write(b": REFUSED (no valid rep: see the rep lines)\n");
            continue;
        }
        // The lane's number: the median valid rep's cost of a call.
        let med = sc_spread(&mut cost, m).0;
        let pick = (0..SC_REPS)
            .find(|&rep| runs[k][rep].valid(h) && ns_per_op(runs[k][rep].cost, runs[k][rep].calls) == med)
            .unwrap_or(0);
        report(abi, label, runs[k][pick].cost, runs[k][pick].calls, floor_ns);
        sc_spread_line(abi, label, b" x1", &mut x1, m);
        if mo > 0 && h > 1 { sc_spread_line(abi, label, b" over floor", &mut over, mo); }
        if kind == ScKind::FutexMap {
            sc_spread_line(abi, label, b" vs h-1", &mut vs, m);
            sc_spread_line(abi, label, b" mapper vs alone", &mut cyc, m);
        }
        // SAFETY: no thread of this lane is left.
        report_tail(abi, label, unsafe { &*core::ptr::addr_of!(SC_CFG_TAIL[k]) });
    }
}

/// The disk file-write lanes.
fn disk_lanes(abi: &(impl Abi + Shell), floor_ns: u64) {
    // Create/truncate + write 4 KiB + close on the DISK file
    // system (AzOS FAT32 with its write-back cache; Linux vfat on the same
    // kind of virtio-blk disk), without and with an fsync before the close.
    match abi.disk_setup() {
        Err(e) => {
            abi.write(b"[VSBENCH] file-write: FAIL setup rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
        Ok(()) => {
            let data = [0xA5u8; DISK_WRITE_BYTES];
            for (fsync, label) in [(false, &b"file-write 4K"[..]), (true, &b"file-wr+fsync"[..])] {
                let mut err = 0i64;
                let t = batch(N_DISK, || {
                    if err == 0 {
                        if let Err(e) = abi.disk_write_close(&data, fsync) { err = e; }
                    }
                });
                if err != 0 {
                    abi.write(b"[VSBENCH] ");
                    abi.write(label);
                    abi.write(b": FAIL rc=");
                    put_i(abi, err);
                    abi.write(b"\n");
                } else {
                    report(abi, label, t, N_DISK, floor_ns);
                }
            }
        }
    }
}

fn proc_lanes(abi: &(impl Abi + Proc), floor_ns: u64) {
    // 1. The heap upward, one page at a time (Linux: `brk`; AzOS has no break
    //    and maps a page). Growth only: shrinking and
    //    regrowing would measure bookkeeping on a kernel that keeps the pages,
    //    not allocation. AzOS reserves the pages (pages of a mapping) and
    //    backs each at its first touch, as Linux does; this lane
    //    never touches them, so on both sides it is the reservation alone.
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

    // 2. The full life cycle: fork, the child exits, the parent reaps it.
    //    Reported NEXT TO the lane above rather than replacing it, so the
    //    creation-only number stays comparable with the runs already recorded
    //    with it. Both sides poll with WNOHANG and yield; see
    //    `Proc::fork_exit_wait` for why a blocking `wait4` would be a false
    //    comparison.
    //
    //    **Do NOT read the gap between the two lanes as the cost of reaping.**
    //    Measured on QEMU, five runs of the same binary:
    //    fork+exit spanned 246,450-332,975 ns/op and fork+exit+wait
    //    271,900-372,775 — about 35% either way — and the SIGN of the
    //    difference flipped run to run (+2,550, +102,900, -2,800, -22,625).
    //    At N_PROC=40 the reap is inside this instrument's noise. Two numbers
    //    from one run say nothing about it; a claim here needs repeats and the
    //    absolutes, not the ratio (the "x floor" figures moved 73x-184x across
    //    those same runs, because the floor itself oscillates).
    //    **This lane runs BEFORE `fork+exit`.** The order was load-bearing
    //    before `fork+exit` started reaping its own children:
    //    `note_exit`'s table held 32 entries and dropped the OLDEST when full (it no longer does),
    //    and `fork+exit` used to leave N_PROC = 40 children unreaped. Run after
    //    it, this lane's own exit notice could be evicted by a straggler
    //    finishing mid-batch, and `DOMAIN_WAIT` correctly reported that as
    //    `NotChild` — measured as 2 failures in 40 iterations, always
    //    on the first poll. Draining first was not enough: the drain reaped 32
    //    of 40 and the rest had not been scheduled yet.
    //
    //    That is not a defect in `waitpid`; it is the table's drop-oldest
    //    policy becoming observable from ring 3, which `wait` hid by consuming
    //    a straggler's notice as if it were ours. Reordering removes the
    //    coupling instead of tolerating it. Neither lane now
    //    leaves a child behind: each waits for its own.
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

    // 3. fork + the child exiting immediately + its reap, the child's exit
    //    inside the window (see `Proc::fork_exit`): each iteration
    //    returns only once THAT child has been reaped, so no child is left
    //    to run after the batch and nothing needs reaping untimed. Until
    //    It reaped at most one finished child per iteration, and on a
    //    kernel that kept the parent on the hart the children all exited
    //    after the batch: the number was fork alone there (~68k), fork plus
    //    most exits elsewhere. Now the same operation as the lane above.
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

/// Process start by path and the pipe (`bench_core::Shell`, which
/// says what each side runs). `spawn+wait` is start-to-reaped of an
/// exit-at-once program; `pipe-rw` one `PIPE_MSG`-byte write and its read
/// back in the same task; `pipe+close` creating a pipe and closing both
/// ends. A lane that fails prints `FAIL rc=` and no number.
/// Round trips of `pipe-pingpong`, as `ipc-roundtrip`'s.
const N_PIPE_PP: u64 = 500;
const N_PIPE_PP_WARM: u64 = 50;

/// Stop the child of `pipe_pingpong_with` when the lane gives up before its
/// first round trip, and close both ends.
fn trip_sentinel(abi: &(impl Abi + Shell), w: u64, r: u64) {
    let mut m = [0u8; 8];
    if abi.fd_write(w, &IPC_SENTINEL.to_le_bytes()) == 8 {
        let _ = read_full(abi, r, &mut m);
    }
    abi.fd_close(w);
    abi.fd_close(r);
}

/// `pipe-pingpong`: 8 bytes to a FORKED child over one pipe
/// and its answer back over another, the same code on both kernels. It is
/// the cross-address-space ping-pong, and it is
/// exactly what Linux's `ipc-roundtrip` does; on AzOS it puts the pipe path
/// beside the fast call (`ipc-roundtrip`) between the same kind of peers.
/// The parent's context switches over the window are printed: both sides
/// must BLOCK here, so about two per round trip at `-smp 1`.
fn pipe_pingpong_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
    pipe_pingpong_with(abi, floor_ns, b"pipe-pingpong", || Ok(()));
}

/// `tp-pingpong`: [`pipe_pingpong_lane`] between two time-protected
/// processes, so every round trip pays two protected switches; compare it with
/// `pipe-pingpong` of the same run. AzOS: a kernel built with
/// `TIME_PROTECTION` and the `tp-bench` built-in topology (the autorun row
/// opts in; the forked child is a protected Domain of its own). Linux: the
/// parent asks for IBPB and the L1D flush before the fork, the child inherits
/// them, and the parent drops them after; a kernel that refuses the request
/// gets no number.
fn tp_pingpong_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
    if let Err(e) = abi.time_protect_self(true) {
        fail_line(abi, b"tp-pingpong: time protection refused", e);
        return;
    }
    pipe_pingpong_with(abi, floor_ns, b"tp-pingpong", || Ok(()));
    let _ = abi.time_protect_self(false);
}

/// [`pipe_pingpong_lane`] under `label`, with `prep` run in the parent once the
/// child exists (a scheduling policy cannot be set before the fork: a
/// `SCHED_DEADLINE` task cannot fork). A `prep` that fails prints its reason
/// and no number, never a silent zero.
fn pipe_pingpong_with(abi: &(impl Abi + Proc + Shell), floor_ns: u64, label: &[u8], prep: impl FnOnce() -> Result<(), i64>) {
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

/// `pipe-chain-3`: the call chain as processes and pipes. A client calls
/// stage 1 over a request pipe and a reply pipe; stage 1, on each request,
/// calls stage 2 the same way and answers when stage 2 has; stage 2 does the
/// same to stage 3, which answers `v + 1`. Three FORKED children, one round
/// trip of the client crossing three hops, the same code on both kernels. It is
/// the pipe-side counterpart of a call chain of task-served endpoints, in which
/// the first caller's deadline reaches every hop on AzOS and none on Linux.
fn pipe_chain_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64) {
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
                // Stage `k` reads `rq[k]`, answers on `rp[k]`; all but the last
                // call stage `k + 1` over `rq[k + 1]` and `rp[k + 1]`.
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
    if bad != 0 {
        fail_line(abi, b"pipe-chain-3 wrong or missing answers", -(bad as i64));
        return;
    }
    report(abi, b"pipe-chain-3", t, N_PIPE_PP, floor_ns);
}

/// `chain-late` (Linux): the cascade the deadline chain is built for, as
/// processes and pipes, with no deadline that travels. A loop under
/// `SCHED_DEADLINE` (6 ms of budget in 20 ms) sends a request every period to a
/// `filter`, which works 200 us and calls an `actuator` the same way, which works
/// 100 us and answers; both are `SCHED_OTHER`, as is a flooder that writes
/// requests to the filter as fast as it can and is never answered. A period is
/// late when its answer takes more than 1.5 ms. The counterpart on AzOS is the
/// `ipc_chain_demonstrator` ktest, where the loop's deadline reaches the
/// actuator and no answer is late; this prints the number Linux's scheduler gets
/// for the same shape (the lane has no `ns/op` and is not compared). A refused
/// `SCHED_DEADLINE` prints its reason and no number.
#[cfg(feature = "linux")]
fn chain_late_lane(abi: &(impl Abi + Proc + Shell)) {
    const PERIODS: u64 = 200;
    const PERIOD_NS: u64 = 20_000_000;
    const WINDOW_NS: u64 = 1_500_000;
    const FLOOD: u64 = 1 << 63;
    const WORK_NS: [u64; 2] = [200_000, 100_000];
    let spin = |ns: u64| { let t0 = bench_core::rdtime(); while ticks_to_ns(bench_core::rdtime().wrapping_sub(t0)) < ns {} };
    let Ok(rq) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    let Ok(rp) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    let Ok(aq) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    let Ok(ap) = abi.pipe_open() else { fail_line(abi, b"chain-late pipe", -1); return };
    // The actuator, the filter and the flooder, in that order.
    for role in 0..3u32 {
        match abi.spawn_peer_raw() {
            Some(true) => {
                // Every stage keeps only the ends it uses, so that the end of
                // the filter ends the others (a flooder's write finds no reader).
                let all = [rq.0, rq.1, rp.0, rp.1, aq.0, aq.1, ap.0, ap.1];
                let keep: [u64; 2] = match role { 0 => [aq.0, ap.1], 1 => [rq.0, rp.1], _ => [rq.1, rq.1] };
                let also = if role == 1 { [aq.1, ap.0] } else { keep };
                for fd in all {
                    if !keep.contains(&fd) && !also.contains(&fd) { abi.fd_close(fd); }
                }
                let mut m = [0u8; 8];
                loop {
                    match role {
                        // Actuator: work, answer the word it was given.
                        0 => {
                            if !read_full(abi, aq.0, &mut m) { break; }
                            spin(WORK_NS[1]);
                            if abi.fd_write(ap.1, &m) != 8 { break; }
                        }
                        // Filter: work, call the actuator, answer the loop (a flood request is not answered).
                        1 => {
                            if !read_full(abi, rq.0, &mut m) { break; }
                            let v = u64::from_le_bytes(m);
                            spin(WORK_NS[0]);
                            if abi.fd_write(aq.1, &m) != 8 || !read_full(abi, ap.0, &mut m) { break; }
                            if v & FLOOD == 0 && abi.fd_write(rp.1, &m) != 8 { break; }
                            if v == IPC_SENTINEL { break; }
                        }
                        // Flooder: requests, as fast as the pipe takes them.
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
    // The parent keeps the loop's two ends only.
    for fd in [rq.0, rp.1, aq.0, aq.1, ap.0, ap.1] { abi.fd_close(fd); }
    if let Err(e) = abi_linux::set_deadline(6_000_000, PERIOD_NS, PERIOD_NS) {
        abi.write(b"[VSBENCH] chain-late: could not set the scheduling policy rc=");
        put_i(abi, e);
        abi.write(b", no number\n");
        return;
    }
    let (mut late, mut bad) = (0u64, 0u64);
    let start = bench_core::rdtime();
    for p in 0..PERIODS {
        let release = ticks_to_ns(bench_core::rdtime().wrapping_sub(start));
        let mut m = [0u8; 8];
        if abi.fd_write(rq.1, &p.to_le_bytes()) != 8 || !read_full(abi, rp.0, &mut m) || u64::from_le_bytes(m) != p {
            bad += 1;
            continue;
        }
        let took = ticks_to_ns(bench_core::rdtime().wrapping_sub(start)) - release;
        if took > WINDOW_NS { late += 1; }
        while ticks_to_ns(bench_core::rdtime().wrapping_sub(start)) < (p + 1) * PERIOD_NS { abi.yield_now(); }
    }
    abi_linux::set_other();
    // The sentinel ends the filter (and with it the actuator and the flooder).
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

/// `cap-lookup`: resolve a handle this task holds, in its own
/// table, [`N_VDSO`] times — AzOS `SYS_CAP_INFO` on the bench endpoint,
/// Linux `fcntl(F_GETFD)` on a held descriptor (`bench_core::Handles`).
/// Under `-icount` the number is the instructions of one lookup INCLUDING
/// the syscall entry, so read it against `syscall-floor` of the same run.
fn cap_lookup_lane(abi: &(impl Abi + Handles), floor_ns: u64) {
    let h = match abi.handle_setup() {
        Ok(h) => h,
        Err(e) => { fail_line(abi, b"cap-lookup setup", e); return; }
    };
    let mut err = 0i64;
    let t = batch(N_VDSO, || {
        let r = abi.handle_lookup(h);
        if r < 0 { err = r; }
    });
    abi.handle_release(h);
    if err != 0 {
        fail_line(abi, b"cap-lookup", err);
    } else {
        report(abi, b"cap-lookup", t, N_VDSO, floor_ns);
    }
}

fn shell_lanes(abi: &(impl Abi + Shell), floor_ns: u64) {
    let mut err = 0i64;
    let t_spawn = batch(N_SPAWN, || {
        if err == 0 {
            if let Err(e) = abi.spawn_wait() { err = e; }
        }
    });
    if err != 0 {
        abi.write(b"[VSBENCH] spawn+wait: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"spawn+wait  ", t_spawn, N_SPAWN, floor_ns);
    }

    match abi.pipe_open() {
        Ok((r, w)) => {
            let mut buf = [0x5Au8; PIPE_MSG];
            let mut err = 0i64;
            let t_rw = batch(N_PIPE, || {
                if err == 0 {
                    if let Err(e) = abi.pipe_rw(r, w, &mut buf) { err = e; }
                }
            });
            abi.pipe_close(r, w);
            if err != 0 {
                abi.write(b"[VSBENCH] pipe-rw: FAIL rc=");
                put_i(abi, err);
                abi.write(b"\n");
            } else {
                report(abi, b"pipe-rw 64B ", t_rw, N_PIPE, floor_ns);
            }
        }
        Err(e) => {
            abi.write(b"[VSBENCH] pipe-rw: FAIL rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
    }

    let mut err = 0i64;
    let t_open = batch(N_PIPE_OPEN, || {
        if err == 0 {
            match abi.pipe_open() {
                Ok((r, w)) => abi.pipe_close(r, w),
                Err(e) => err = e,
            }
        }
    });
    if err != 0 {
        abi.write(b"[VSBENCH] pipe+close: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"pipe+close  ", t_open, N_PIPE_OPEN, floor_ns);
    }

    // Round 48: the descriptor table's open file description on the file
    // path (open + read + close), and `dup` where the kernel offers one.
    let mut buf = [0u8; 64];
    let mut err = 0i64;
    let t_file = batch(N_FILE, || {
        if err == 0 {
            if let Err(e) = abi.file_open_read_close(&mut buf) { err = e; }
        }
    });
    if err != 0 {
        abi.write(b"[VSBENCH] file-ord: FAIL rc=");
        put_i(abi, err);
        abi.write(b"\n");
    } else {
        report(abi, b"file-ord 64B", t_file, N_FILE, floor_ns);
    }
    // The same open + read + close on a RAM file on both sides —
    // the open file description's cost with no disk under it.
    match abi.tmp_setup() {
        Err(e) => {
            abi.write(b"[VSBENCH] tmp-ord: FAIL setup rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
        Ok(()) => {
            let mut err = 0i64;
            let t_tmp = batch(N_FILE, || {
                if err == 0 {
                    if let Err(e) = abi.tmp_open_read_close(&mut buf) { err = e; }
                }
            });
            if err != 0 {
                abi.write(b"[VSBENCH] tmp-ord: FAIL rc=");
                put_i(abi, err);
                abi.write(b"\n");
            } else {
                report(abi, b"tmp-ord 64B ", t_tmp, N_FILE, floor_ns);
            }
        }
    }
    match abi.file_hold() {
        Ok(fd) => {
            let mut err = 0i64;
            let mut offered = true;
            let t_dup = batch(N_DUP, || {
                if err == 0 && offered {
                    match abi.file_dup_close(fd) {
                        None => offered = false,
                        Some(Err(e)) => err = e,
                        Some(Ok(())) => {}
                    }
                }
            });
            abi.file_release(fd);
            if err != 0 {
                abi.write(b"[VSBENCH] file-dup: FAIL rc=");
                put_i(abi, err);
                abi.write(b"\n");
            } else if offered {
                report(abi, b"file-dup    ", t_dup, N_DUP, floor_ns);
            }
        }
        Err(e) => {
            abi.write(b"[VSBENCH] file-dup: FAIL hold rc=");
            put_i(abi, e);
            abi.write(b"\n");
        }
    }
}

/// The vDSO lanes: **the same operation by both paths**.
///
/// A vDSO number on its own says little. The `vdso / syscall` ratio within one
/// kernel does: it cancels the cost of the trap — which differs per system —
/// and leaves what the mechanism actually buys.
///
/// What is **missing** is reported too. That the Linux vDSO serves `getcpu`
/// and ours does not is a result, not a gap in the harness.
fn vdso_lanes(abi: &(impl Abi + Vdso), floor_ns: u64) {
    if !abi.vdso_ready() {
        // No number, deliberately. The obvious fallback — making the syscall —
        // would measure a trap and label it vDSO.
        abi.write(b"[VSBENCH] vdso: unavailable, no numbers\n");
        return;
    }

    // The third path, and on RISC-V the one that matters: `rdtime` is a user
    // instruction. Both kernels enable `scounteren.TM`, so this number is
    // **the same code on both sides** and serves as the absolute floor the
    // other two are read against.
    let t_r = batch(N_VDSO, || { core::hint::black_box(bench_core::rdtime()); });
    report(abi, b"clock  [rdtm]", t_r, N_VDSO, floor_ns);

    let t_v = batch(N_VDSO, || { core::hint::black_box(abi.clock_vdso()); });
    report(abi, b"clock  [vdso]", t_v, N_VDSO, floor_ns);
    let t_s = batch(N_VDSO, || { core::hint::black_box(abi.clock_syscall()); });
    report(abi, b"clock  [call]", t_s, N_VDSO, floor_ns);

    match (abi.cpu_vdso(), abi.cpu_syscall()) {
        (Some(_), Some(_)) => {
            let c_v = batch(N_VDSO, || { core::hint::black_box(abi.cpu_vdso()); });
            report(abi, b"getcpu [vdso]", c_v, N_VDSO, floor_ns);
            let c_s = batch(N_VDSO, || { core::hint::black_box(abi.cpu_syscall()); });
            report(abi, b"getcpu [call]", c_s, N_VDSO, floor_ns);
        }
        _ => abi.write(b"[VSBENCH] getcpu: this kernel offers it by neither path\n"),
    }
}

// ── The per-task vDSO page and the shm ring ───────────────
//
// The Linux build measures the same work where Linux has the same work
// (`abi_linux.rs`, "Counterparts"): `notify-*` against `futex` on the
// same shared word, `ring-*` against the same SPSC ring core over a
// `MAP_SHARED` page and `futex`, `taskinfo [call]` against `getrusage`.
// `sensor-read-*` and `taskinfo [vdso]` have no Linux object to measure (no
// sensor syscall, no per-task vDSO counters): they print on the `azos` side
// only, and `tools/bench/vsbench_compare.sh` carries a one-line justification for
// each — a missing number, not an invented one.

/// One failure line the gate's `FAIL rc=` grep catches. Printed ONLY on the
/// failure path, so its presence is the canary and its absence is not a
/// reading of this line's own text.
fn fail_line(abi: &impl Abi, what: &[u8], rc: i64) {
    abi.write(b"[VSBENCH] ");
    abi.write(what);
    abi.write(b": FAIL rc=");
    put_i(abi, rc);
    abi.write(b"\n");
}

#[cfg(feature = "azos")]
const SENSOR_ENCODER: u32 = 2;
#[cfg(feature = "azos")]
const SENSOR_ODOM: u32 = 1;
/// Spin bound for one timer-interrupt publication: several tick periods of
/// instructions at 100 Hz under `-icount` (a spin iteration is a handful of
/// instructions), and seconds of wall time on hardware. Reaching it means the
/// publisher is not running.
#[cfg(feature = "azos")]
const VDSO_PUBLISH_SPINS: u64 = 20_000_000;

/// Rung 1: the sensor the task holds a `sensor` endpoint for, read from its
/// own vDSO page against the same sensor through the endpoint's `read`; and
/// its own counters read from the page against `DOMAIN_TASKINFO`.
///
/// Three canaries run before any number is taken, each printing `FAIL rc=`
/// only when its property is broken:
///   * authority — binding through a handle that names no sensor endpoint
///     (the null handle) is refused;
///   * scope — a sensor the task did not bind (odometry, which the interrupt
///     CAN sample) never shows data in the page, before or after another
///     sensor is bound;
///   * publication — the bound sensor's slot is published and the page names
///     this task as its owner.
#[cfg(feature = "azos")]
fn vdso_task_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;
    if let Err(e) = sys::vdso_task_map() { fail_line(abi, b"vdso-task map", -(e.code() as i64)); return; }
    let Some(cap) = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_ENCODER) else {
        fail_line(abi, b"sensor-read-vdso sensor endpoint lookup", -2);
        return;
    };
    let mut buf = [0u8; 32];

    // Canary: authority.
    if sys::dev::sensor_bind_vdso(0).is_ok() {
        fail_line(abi, b"vdso-sensor bind accepted a handle that names no sensor", 0);
    }
    // Canary: scope. Wait for the timer interrupt to publish the page at
    // least once, so an unmasked publisher WOULD have written by now, then
    // require both interrupt-sampled sensors to be absent.
    let publishes = || sys::vdso_task_counters().map(|c| c.publishes).unwrap_or(0);
    let wait_publish = |past: u64| -> bool {
        for _ in 0..VDSO_PUBLISH_SPINS {
            if publishes() > past { return true; }
            core::hint::spin_loop();
        }
        false
    };
    if !wait_publish(0) { fail_line(abi, b"vdso-task page never published", -2); return; }
    if sys::vdso_sensor_read(SENSOR_ENCODER, &mut buf).is_some()
        || sys::vdso_sensor_read(SENSOR_ODOM, &mut buf).is_some()
    {
        fail_line(abi, b"vdso-sensor data visible before any bind", -1);
    }
    if sys::dev::sensor_bind_vdso(cap) != Ok(true) {
        fail_line(abi, b"vdso-sensor bind encoder", -1);
        return;
    }
    // Canary: publication of the bound sensor, and still nothing for the
    // unbound one after a publication that saw the bind.
    let p0 = publishes();
    if !wait_publish(p0) || sys::vdso_sensor_read(SENSOR_ENCODER, &mut buf).is_none() {
        fail_line(abi, b"vdso-sensor encoder never published", -2); return;
    }
    if sys::vdso_sensor_read(SENSOR_ODOM, &mut buf).is_some() {
        fail_line(abi, b"vdso-sensor odometry visible without a bind", -3);
    }
    match sys::vdso_task_counters() {
        Some(c) if sys::domain::self_id().is_ok_and(|t| t.raw() == c.owner_tid) && c.publishes > 0 => {
            abi.write(b"[VSBENCH] vdso-task page: publishes=");
            put_u(abi, c.publishes);
            abi.write(b" cpu_time_ticks=");
            put_u(abi, c.cpu_time);
            abi.write(b" sw_vol=");
            put_u(abi, c.switches_voluntary);
            abi.write(b" sw_pre=");
            put_u(abi, c.switches_preempted);
            abi.write(b" ready_site=");
            put_u(abi, c.last_ready_site as u64);
            abi.write(b"\n");
        }
        Some(c) => fail_line(abi, b"vdso-task page owner/publishes", c.owner_tid as i64),
        None => fail_line(abi, b"vdso-task page unreadable", -4),
    }

    // Canary: the published slot carries its acquisition stamp,
    // on the reader's clock. The interrupt reads the encoder counters itself,
    // so the stamp is that publication's — never 0, never ahead of the
    // reader, and younger than the second this rung has been running.
    match sys::vdso_sensor_read(SENSOR_ENCODER, &mut buf) {
        Some(v) => {
            let now = sys::vdso_now_ns();
            if v.acq_ns == 0 || v.acq_ns > now || now - v.acq_ns >= 1_000_000_000 {
                fail_line(abi, b"vdso-sensor encoder acq_ns", v.acq_ns as i64);
            }
        }
        None => fail_line(abi, b"vdso-sensor encoder unreadable", -5),
    }
    // Canary: the reading carries its acquisition stamp, on the
    // reader's clock, taken by the odometry task no later than the call and
    // within a second before it, and the encoder's 16 bytes.
    let mut tsbuf = [0u8; 64];
    let t0 = sys::vdso_now_ns();
    let r = sys::dev::sensor_read(cap, &mut tsbuf);
    let t1 = sys::vdso_now_ns();
    match r {
        Ok(smp) if smp.len == 16 && smp.acq_ns <= t1 && t0 - smp.acq_ns.min(t0) < 1_000_000_000 && smp.acq_ns != 0 => {}
        Ok(smp) => fail_line(abi, b"sensor-read stamp/length", smp.len as i64),
        Err(c) => fail_line(abi, b"sensor-read", c as i64),
    }

    let t_v = batch(N_VDSO, || { core::hint::black_box(sys::vdso_sensor_read(SENSOR_ENCODER, &mut buf)); });
    report(abi, b"sensor-read-vdso", t_v, N_VDSO, floor_ns);
    let t_s = batch(N_VDSO, || { let _ = core::hint::black_box(sys::dev::sensor_read(cap, &mut buf)); });
    report(abi, b"sensor-read-call", t_s, N_VDSO, floor_ns);
    let t_cv = batch(N_VDSO, || { core::hint::black_box(sys::vdso_task_counters()); });
    report(abi, b"taskinfo [vdso]", t_cv, N_VDSO, floor_ns);
    let t_cs = batch(N_VDSO, || { core::hint::black_box(abi.ctx_switches()); });
    report(abi, b"taskinfo [call]", t_cs, N_VDSO, floor_ns);
}


/// Round trips in `ring-pingpong`, as `ipc-roundtrip`'s `N_IPC`. Shared with
/// the Linux counterpart (`abi_linux::ring_lanes`), like every count below.
const N_RING: u64 = 500;
const N_RING_WARM: u64 = 50;
/// Items in `ring-stream`: 32 ring-fulls.
const N_RING_STREAM: u64 = 4096;
/// `ring-stream`'s canary: sharing one hart, both sides together may enter
/// the kernel at most once per this many items. A correct ring enters a few
/// times per ring-full (128); a ring that entered per item fails it 16-fold.
const RING_CANARY_DIVISOR: u64 = 8;

/// Rung 3: an SPSC ring in one shared page, against `ipc-roundtrip` with the
/// same peer (`VSSRV.ELF`).
///
/// **What each lane measures.** `ring-pingpong` is a depth-1 exchange: the
/// request ring is empty whenever the server looks and the response ring is
/// empty whenever this side looks, so EVERY trip sleeps and wakes on both
/// sides — it prices notify/wait as a rendezvous (two waits, two wakes, two
/// switches at `-smp 1`), not the lock-free ring. `ring-stream` is the ring's
/// actual case: `N_RING_STREAM` items one way, and the kernel entries of both
/// sides are printed next to it, so "no kernel entry while the ring is
/// neither empty nor full" is a printed count, not a claim.
#[cfg(feature = "azos")]
fn ring_lanes(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use ipc_proto::ring::*;
    use azos_libsys as sys;
    let cap = sys::shm_create_typed(1, sys::SHM_RW);
    if cap <= 0 { fail_line(abi, b"ring shm_create", cap as i64); return; }
    let va = sys::shm_map_typed(cap as u32);
    if va <= 0 { fail_line(abi, b"ring shm_map", va as i64); return; }
    let req = sys::SpscRing { base: va as usize, cap: RING_CAP };
    let resp = sys::SpscRing { base: va as usize + RING_RESP_OFFSET, cap: RING_CAP };
    req.init();
    resp.init();

    // Rung 2's own numbers: the two calls on the path where nothing sleeps.
    // A wake that finds no waiter (what a producer pays when its flag read
    // raced a consumer that already woke) and a wait whose word already
    // changed (Again, what a consumer pays when the producer beat it).
    // Both resolve (region, offset) from this task's mapping and take the
    // waiter-table lock, which is their whole cost over the syscall floor.
    let w0 = req.base;
    let t_wk = batch(N_VDSO, || { core::hint::black_box(sys::futex_wake_addr(w0, 1)); });
    let t_wt = batch(N_VDSO, || { core::hint::black_box(sys::futex_wait_addr(w0, 1, 0)); });
    if sys::futex_wake_addr(w0, 1) != 0 || sys::futex_wait_addr(w0, 1, 0) != -(sys::Status::Again as isize) {
        fail_line(abi, b"futex empty-path answers", -1);
    } else {
        report(abi, b"notify-wake-empty", t_wk, N_VDSO, floor_ns);
        report(abi, b"notify-wait-eagain", t_wt, N_VDSO, floor_ns);
    }
    // A word nobody can read (outside every mapping of this task) is refused, never keyed.
    if sys::futex_wake_addr(0x1000, 1) != -(sys::Status::Fault as isize) {
        fail_line(abi, b"notify on an unmapped address", sys::futex_wake_addr(0x1000, 1) as i64);
    }
    // The capability is SHARED with the server in this call (a MOVE would take
    // this side's mapping with it, D4/L6): this side keeps its mapping, which
    // is what the futex key is resolved from.
    let (Some(ep), Some(shm)) = (sys::CapRef::<sys::targets::Endpoint>::from_raw(peer as u32), sys::CapRef::<sys::targets::Shm>::from_raw(cap as u32)) else {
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
    // The property, checked where it is deterministic: sharing one hart the
    // two sides alternate in whole ring-fulls, so a correct ring enters the
    // kernel a few times per `RING_CAP` items. A ring that entered per item
    // (a wake on every push, say) is at or above one per item.
    if my_hart == peer_hart && (client_ops + peer_ops) * RING_CANARY_DIVISOR > N_RING_STREAM {
        fail_line(abi, b"ring-stream entered the kernel while neither empty nor full",
            (client_ops + peer_ops) as i64);
    }

    sys::ring_push(&req, ring_tag(TAG_STOP, 0), &mut st);
    if sys::ring_pop(&resp, &mut st) != RING_STOP_ACK {
        fail_line(abi, b"ring stop", -5);
    }
}

/// Frames in `frame-stream`. Shared with `abi_linux::frame_lanes`.
const N_FRAMES: u64 = 1024;

/// What one `frame-stream` drain saw.
#[derive(Default)]
struct FrameRun {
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

/// Drain `n` frames and the producer's stats frame from `r`: the consumer of
/// a kernel stream, with `wait(addr, expected) -> timed_out` and
/// `wake(addr)` the kernel's notify (AzOS) or `futex` (Linux).
fn frame_consume(
    r: &azos_libsys::SpscBytes,
    n: u64,
    wait: impl Fn(usize, u32) -> bool,
    wake: impl Fn(usize),
) -> FrameRun {
    use ipc_proto::frame::*;
    use azos_libsys::{RingSleep, RingStep};
    let mut run = FrameRun::default();
    let mut buf = [0u8; FRAME_BYTES];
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

/// The `frame-stream` report: the lane, and the entries both sides made.
fn frame_report(abi: &impl Abi, t: u64, run: &FrameRun, floor_ns: u64) {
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

/// `frame-stream`, a LiDAR-scan-sized frame (1440 bytes)
/// streamed one way on the byte-slot ring the kernel's sensor streams use
/// (`SpscBytes` + `BytesProducer`, 16 slots), the consumer draining whatever
/// is there and sleeping on the doorbell only when the ring is empty.
///
/// **What it is, and is not.** The producer here is `VSSRV.ELF` in ring 3,
/// which waits (on the tail) when the ring is full; the kernel's producer
/// never waits and rings the doorbell by a direct call, not a syscall. So
/// this prices the ring's frame path and its entries, with a producer that
/// pays two syscalls the kernel's does not. It does not measure a camera or a
/// LiDAR (the QEMU ones are generated), and a kernel stream is off in the
/// image this runs on.
#[cfg(feature = "azos")]
fn frame_lanes(abi: &(impl Abi + Ipc), peer: u64, floor_ns: u64) {
    use ipc_proto::frame::*;
    use azos_libsys as sys;
    let pages = FRAME_RING_BYTES.div_ceil(sys::PAGE_SIZE) as u64;
    let cap = sys::shm_create_typed(pages, sys::SHM_RW);
    if cap <= 0 { fail_line(abi, b"frame shm_create", cap as i64); return; }
    let va = sys::shm_map_typed(cap as u32);
    if va <= 0 { fail_line(abi, b"frame shm_map", va as i64); return; }
    let r = sys::SpscBytes { base: va as usize, cap: FRAME_RING_SLOTS, slot_bytes: FRAME_SLOT_BYTES };
    let (Some(ep), Some(shm)) = (sys::CapRef::<sys::targets::Endpoint>::from_raw(peer as u32), sys::CapRef::<sys::targets::Shm>::from_raw(cap as u32)) else {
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
            |a, e| sys::futex_wait_addr(a, e, sys::RING_WAIT_NS) == sys::FUTEX_ETIMEDOUT,
            |a| { let _ = sys::futex_wake_addr(a, 1); });
    });
    frame_report(abi, t, &run, floor_ns);
}

/// Where a `switch-loaded` task ran, as one console line:
/// `[VSBENCH] azos switch-loaded hart: measurer first=2 last=2`.
///
/// The lane is bimodal on AzOS, and this line is what attributed it
/// (20 boots of one frozen binary): the mode is k, the number of
/// peers placed on the measurer's hart. k=1 gave 31-35 k ns/op in 4 boots, k=2
/// gave 48-53 k in 16, no overlap — two tasks per round against three, the
/// 1.5x between the modes. A task that only yields never changes hart on
/// AzOS, so `first` and `last` bracket the whole run and differ only if that
/// stops being true; in all 20 boots they did not.
///
/// Never inside a measured batch (the peers print after their own loop), and
/// deliberately without `ns/op` or the `<side> <lane> =` shape, so
/// `tools/bench/vsbench_compare.sh` does not read it as a lane. Built into one buffer
/// and written once: peers print from other harts at the same time, and a line
/// assembled from several writes interleaves.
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

/// One competitor's timestamps (see [`N_LOAD_PEER_STAMPS`]). Each forked
/// competitor has its own copy; the measurer never touches it.
static mut PEER_STAMPS: [u32; N_LOAD_PEER_STAMPS] = [0; N_LOAD_PEER_STAMPS];

/// Bytes of the window message, measurer → competitor: `t0`, `t1` (`u64` LE
/// counter values bracketing the measured batch). `t0 == t1 == 0` means "no
/// window": the lane gave up after forking, and the competitor reports zero.
const WIN_MSG: usize = 16;
/// Bytes of a competitor's report, competitor → measurer: yields that
/// returned inside the window, yields stamped, switches over the stamped
/// yields, and 1 if the stamps ended before the window did (lower bound).
const PEER_MSG: usize = 32;

/// Read exactly `buf.len()` bytes, retrying a would-block answer with a
/// yield (AzOS answers an empty pipe without blocking). Never inside a
/// measured window. `false` if the descriptor failed or the bound ran out.
fn read_full(abi: &(impl Abi + Shell), fd: u64, buf: &mut [u8]) -> bool {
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

/// A competitor of `switch-loaded`: stamp [`N_LOAD_PEER_STAMPS`] yields,
/// learn the measurer's window, report, then keep yielding until
/// [`N_LOAD_PEER_ITERS`] so the load outlives everything after it as before.
fn yield_peer(abi: &(impl Abi + Proc + Shell), win_r: u64, win_w: u64, back_r: u64, back_w: u64) -> ! {
    // Only the measurer writes the window and reads the reports: with these
    // closed, a measurer that is gone reads as EOF, not as a wait.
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
    let base = bench_core::rdtime();
    let mut i = 0usize;
    while i < N_LOAD_PEER_STAMPS {
        abi.yield_now();
        stamps[i] = bench_core::rdtime().wrapping_sub(base) as u32;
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
    // After the loop: by then the measurer's batch is long over.
    report_hart(abi, b"peer", first, abi.current_cpu());
    abi.exit_child()
}

/// Context switching **with real competition** for the CPU.
///
/// `sched-yield` measures yielding when nobody else is ready: the scheduler
/// looks, finds nothing better and returns. Here there are `N_LOAD_PEERS`
/// genuinely runnable tasks, so every yield is a full selection and a real
/// context switch.
///
/// **Two numbers, and only the second compares across kernels.**
/// `switch-loaded` is the measurer's time per yield: one yield of its own
/// plus whatever ran before it was picked again. How much ran is the
/// scheduler's choice, so the op need not be the same amount of work on two
/// kernels: measured at `-smp 1` under `-icount`, AzOS ran all
/// four competitors between two measurer yields and Linux about one (0.50 to
/// 0.96 across runs), with 323 to 500 of the measurer's 500 yields switching. `ctxsw-loaded` divides the
/// same window by the context switches inside it — the measurer's own count
/// plus the competitors' yields that returned inside it (from their stamps),
/// printed only when every competitor yield switched: the cost of one
/// context switch under load, on both kernels.
fn loaded_switch_lane(abi: &(impl Abi + Proc + Shell), floor_ns: u64, unloaded_yield_ns: u64) {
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
    // The competitors' end of the report pipe: once every competitor is
    // gone, the report read below sees EOF instead of waiting out its bound.
    // The window pipe's read end stays open here, so writing a window after
    // the competitors died is never a write without a reader (SIGPIPE).
    abi.fd_close(back_w);
    // Every forked competitor waits for a window message; send one on every
    // path from here on, or it waits until its read bound runs out.
    let send_window = |t0: u64, t1: u64| {
        let mut m = [0u8; WIN_MSG];
        m[0..8].copy_from_slice(&t0.to_le_bytes());
        m[8..16].copy_from_slice(&t1.to_le_bytes());
        for _ in 0..spawned { let _ = abi.fd_write(win_w, &m); }
    };
    if spawned != N_LOAD_PEERS {
        // Without the full load the number does not mean what it says, so it
        // is not reported: two competitors instead of four would be a
        // different measurement under the same label.
        send_window(0, 0);
        abi.pipe_close(win_r, win_w);
        abi.fd_close(back_r);
        abi.write(b"[VSBENCH] switch-loaded: could not spawn the competitors, no number\n");
        return;
    }

    let measurer_first = abi.current_cpu();

    // Yields before measuring, so the competitors have run their prelude and
    // are genuinely in the ready queue rather than freshly created.
    for _ in 0..N_LOAD_WARMUP { abi.yield_now(); }

    let sw_before = abi.ctx_switches();
    let w0 = bench_core::rdtime();
    let t = batch(N_LOAD_YIELDS, || abi.yield_now());
    let w1 = bench_core::rdtime();
    let sw_after = abi.ctx_switches();
    send_window(w0, w1);
    let loaded_ns = ns_per_op(t, N_LOAD_YIELDS);

    // Before the refusal check, so a refused run reports its placement too.
    report_hart(abi, b"measurer", measurer_first, abi.current_cpu());

    // **HOW MANY SWITCHES ACTUALLY HAPPENED.** This lane divides a wall-clock
    // total by a YIELD count and calls the answer the cost of a context
    // switch, which is true only if each yield switched. Both kernels can now
    // say: AzOS through `DOMAIN_TASKINFO`, Linux through `getrusage`.
    let switches = match (sw_before, sw_after) {
        (Some((v0, i0)), Some((v1, i1))) => Some((v1 - v0, i1 - i0)),
        _ => None,
    };

    // The competitors' reports: yields inside the window, and whether each of
    // their stamped yields switched. They arrive once each competitor has
    // stamped all its yields, after the window.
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

    // **THIS LANE'S NUMBER IS CONDITIONAL, AND NOTHING USED TO CHECK THE
    // CONDITION.** It means "a yield against four runnable competitors" only
    // if the competitors are competing. Measured: across nine runs
    // of the same binary it read 30-60 us eight times and 3.3 us once, and the
    // 3.3 us was reported as a 1.4x win over Linux. Reproduced on demand by
    // making the peers return without yielding (3602 against a 3336 unloaded
    // yield). So the number is refused when it is IMPOSSIBLE — at or below the
    // unloaded yield of the same boot — and the ratio to it is always printed.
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

    // Per SWITCH, not per call — the number the label always claimed to mean.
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

    // The instrument line: what one `switch-loaded` op contained.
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

    // `ctxsw-loaded`: the comparable number, per CONTEXT SWITCH in the
    // window — the measurer's switches (its own counter) plus the
    // competitors' yields in the window, each of which switched (their
    // counters over every stamped yield say so; otherwise no number). A
    // measurer yield that did not switch stays in the window's time: it is
    // what that kernel chose to do with the yield.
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

/// NIC egress: datagrams that leave through the network card (the PCI-transport
/// gate — `udp-roundtrip` below is loopback and never reaches a
/// driver). Destination is the limited broadcast, so no ARP and no received
/// frame is needed.
///
/// Each send is timed on its own and only ACCEPTED sends are summed: ns/op
/// is per frame put on the ring. A send the kernel refuses (TX ring full)
/// is counted and excluded — whether QEMU has drained the ring by the next
/// send depends on when its host-side TX work runs, which is not guest
/// work and differs run to run, so a per-attempt average would mix a
/// host-timing artefact into a per-packet cost. The two clock reads per
/// send are in every sample on every kernel alike.
fn nic_egress_lane(abi: &(impl Abi + Net), floor_ns: u64) {
    if !abi.net_ready() {
        abi.write(b"[VSBENCH] nic-egress: no usable network, no number\n");
        return;
    }
    if let Err(code) = abi.egress_setup() {
        abi.write(b"[VSBENCH] nic-egress: setup failed rc=");
        put_i(abi, code);
        abi.write(b"\n");
        return;
    }
    // Warm-up, and the NIC check: with no NIC every send is refused.
    let mut warm = 0u64;
    for _ in 0..16 {
        if abi.egress_send() { warm += 1; }
    }
    if warm == 0 {
        abi.write(b"[VSBENCH] nic-egress: every send refused (no NIC?), no number\n");
        return;
    }
    let mut sent = 0u64;
    let mut ticks = 0u64;
    let mut attempts = 0u64;
    while sent < N_EGRESS && attempts < N_EGRESS * 20 {
        attempts += 1;
        let t0 = bench_core::rdtime();
        let ok = abi.egress_send();
        let t1 = bench_core::rdtime();
        if ok {
            ticks += t1 - t0;
            sent += 1;
        }
    }
    if sent == 0 {
        abi.write(b"[VSBENCH] nic-egress: every timed send refused, no number\n");
        return;
    }
    report(abi, b"nic-egress", ticks, sent, floor_ns);
    abi.write(b"[VSBENCH] nic-egress: sent=");
    put_u(abi, sent);
    abi.write(b" refused=");
    put_u(abi, attempts - sent);
    abi.write(b"\n");
}

/// UDP round trip against a local peer.
///
/// **Blocked until today** by three absences in this kernel: local delivery,
/// `connect` on UDP and `send` on UDP. All three are in place now.
///
/// Both sides **poll with yield**, they do not block. Azos cannot block —
/// its `recv` returns empty — so letting Linux block would compare two
/// different algorithms under one label.
fn net_lane(abi: &(impl Abi + Net + Proc), floor_ns: u64) {
    if !abi.net_ready() {
        abi.write(b"[VSBENCH] udp-rt: no usable network, no number\n");
        return;
    }
    const P_CLIENTE: u16 = 7100;
    const P_ECO: u16 = 7101;

    match abi.spawn_peer_raw() {
        Some(true) => {
            // Child: the echo side. Ports mirrored relative to the client.
            if abi.net_setup(P_ECO, P_CLIENTE).is_ok() {
                // A margin above what is measured: if the echo dies first, the
                // client exhausts its poll budget and the lane reports nothing.
                abi.net_echo(N_NET * 4);
            }
            abi.exit_child();
        }
        Some(false) => {}
        None => {
            abi.write(b"[VSBENCH] udp-rt: could not fork the peer, no number\n");
            return;
        }
    }

    if let Err(code) = abi.net_setup(P_CLIENTE, P_ECO) {
        abi.write(b"[VSBENCH] udp-rt: setup failed rc=");
        put_i(abi, code);
        abi.write(b" (-1 no IP, -2xxx socket, -3xxx bind, -4xxx connect)\n");
        return;
    }

    // Rendezvous: the child may not have reached its bind yet. Whatever
    // establishing it costs is discarded, as in the IPC lane.
    let mut listo = false;
    for _ in 0..8 {
        if abi.net_round_trip().is_some() { listo = true; break; }
    }
    if !listo {
        abi.net_stop_echo();
        abi.write(b"[VSBENCH] udp-rt: the peer never answered, no number\n");
        return;
    }

    let mut fallo = false;
    let t = batch(N_NET, || {
        if abi.net_round_trip().is_none() { fallo = true; }
    });
    // The echo exits on this; it would otherwise poll for the rest of the run.
    if !cfg!(feature = "echo-stop-canary") { abi.net_stop_echo(); }
    if fallo {
        abi.write(b"[VSBENCH] udp-rt: a round trip never came back, no number\n");
    } else {
        report(abi, b"udp-roundtrip", t, N_NET, floor_ns);
    }
}

/// TCP bulk, both directions, against a host peer over QEMU user networking
/// `tcp-bulk-tx` (the guest sends [`TCP_BULK_BYTES`]) and
/// `tcp-bulk-rx` (the guest receives them). One op is one KiB, so ns/op is
/// guest nanoseconds per KiB, and under `-icount shift=0` (the TCP pass of
/// `tools/bench/vsbench_compare.sh` always runs so) instructions per KiB: the
/// whole guest, kernel and application, at one hart.
///
/// **One algorithm on both kernels**, as `udp-roundtrip`: non-blocking calls
/// and a yield when nothing moved. AzOS cannot block in `send` or `recv`, and
/// in a `bench-minimal` boot nothing else runs its network stack: a `recv`
/// is what processes received frames (ACKs included), so a `send` that took
/// nothing is followed by a `recv` on both sides before the yield.
///
/// **What the number holds, and what it cannot.** The clock runs from the
/// request to the last byte (rx) or to the peer's [`TCP_DONE`] after its
/// last read (tx), so it covers the whole transfer. The host side (slirp
/// and the peer) runs on host threads beside the guest: guest instructions
/// spent polling while the host works are counted, and how many depends on
/// the host. Read the spread of several runs before reading a difference.
fn tcp_bulk_lanes(abi: &(impl Abi + Net), floor_ns: u64) {
    let Some(port) = abi.tcp_peer_port() else {
        abi.write(b"[VSBENCH] tcp-bulk: no host peer on this boot (the TCP pass \
of tools/bench/vsbench_compare.sh brings one), no number\n");
        return;
    };
    tcp_bulk_one(abi, port, true, floor_ns);
    tcp_bulk_one(abi, port, false, floor_ns);
}

/// The `uaccess` lanes' read buffer. A static, not a stack array: 64 KiB is
/// more than a ring-3 stack should carry.
struct UaBuf(core::cell::UnsafeCell<[u8; UA_FILE_BYTES]>);
unsafe impl Sync for UaBuf {}
static UA_BUF: UaBuf = UaBuf(core::cell::UnsafeCell::new([0; UA_FILE_BYTES]));

/// `uaccess-cstr-*`: a first component no file system has, then filler.
const UA_CSTR_HEAD: &[u8] = b"/vsbnx";
/// The long path's length, NUL included.
const UA_CSTR_LONG: usize = 256;

/// The kernel's user-memory accesses, the same call on both sides (front
/// uaccess-pin, [`bench_core::Uaccess`]):
///
/// * `uaccess-get-u32`: a futex wait whose word does not match, `Again`:
///   one 4-byte read of user memory and nothing else.
/// * `uaccess-cstr-7` / `-256`: `stat` of a path whose first component does
///   not exist, 7 and 256 bytes with the NUL: the string copy in, then a
///   lookup that stops at once (`NotFound`, required). Their difference is
///   249 bytes of string copy.
/// * `uaccess-read-8` / `-4k` / `-64k`: open + read from the start + close of
///   a RAM file. Their differences are the copy out of 4,088 and 65,528 bytes
///   (on AzOS also the bounce through the kernel's 4 KiB buffer, and from
///   4 KiB on, one call per 4 KiB).
fn uaccess_lanes<U: Abi + Uaccess>(abi: &U, floor_ns: u64) {
    static WORD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let mut rc = 0i64;
    let t = batch(N_UA, || rc = abi.ua_get(&WORD, 1));
    if rc != U::UA_AGAIN {
        fail_line(abi, b"uaccess-get-u32 (expected Again)", rc);
    } else {
        report(abi, b"uaccess-get-u32", t, N_UA, floor_ns);
    }

    let mut long = [b'a'; UA_CSTR_LONG];
    long[..UA_CSTR_HEAD.len()].copy_from_slice(UA_CSTR_HEAD);
    long[UA_CSTR_HEAD.len()] = b'/';
    long[UA_CSTR_LONG - 1] = 0;
    let mut short = [0u8; 7];
    short[..UA_CSTR_HEAD.len()].copy_from_slice(UA_CSTR_HEAD);
    for (path, label) in [(&short[..], &b"uaccess-cstr-7"[..]), (&long[..], &b"uaccess-cstr-256"[..])] {
        let mut rc = 0i64;
        let t = batch(N_UA, || rc = abi.ua_cstr(path));
        // `NotFound` (`-ENOENT` on Linux) is the lookup after the copy; any
        // other answer is a refusal that may have copied nothing.
        if rc != U::UA_NOT_FOUND {
            fail_line(abi, label, rc);
        } else {
            report(abi, label, t, N_UA, floor_ns);
        }
    }

    if let Err(e) = abi.ua_file_setup() {
        fail_line(abi, b"uaccess-read setup", e);
        return;
    }
    // Single-threaded: the only reference to the buffer while this runs.
    let buf = unsafe { &mut *UA_BUF.0.get() };
    for (len, label) in [(8, &b"uaccess-read-8"[..]), (4096, &b"uaccess-read-4k"[..]), (UA_FILE_BYTES, &b"uaccess-read-64k"[..])] {
        let mut err = 0i64;
        let t = batch(N_UA, || {
            if err == 0 {
                if let Err(e) = abi.ua_read(&mut buf[..len]) { err = e; }
            }
        });
        if err != 0 {
            fail_line(abi, label, err);
        } else {
            report(abi, label, t, N_UA, floor_ns);
        }
    }
}

/// The data buffer of the TCP bulk lanes: one chunk, reused. A static, not
/// a stack array: [`TCP_CHUNK`] is more than a ring-3 stack should carry.
struct TcpBuf(core::cell::UnsafeCell<[u8; TCP_CHUNK]>);
unsafe impl Sync for TcpBuf {}
static TCP_BUF: TcpBuf = TcpBuf(core::cell::UnsafeCell::new([0xA5; TCP_CHUNK]));

fn tcp_bulk_one(abi: &(impl Abi + Net), port: u16, tx: bool, floor_ns: u64) {
    let label: &[u8] = if tx { b"tcp-bulk-tx" } else { b"tcp-bulk-rx" };
    if let Err(code) = abi.tcp_open(port) {
        fail_line(abi, label, code);
        return;
    }
    // Single-threaded: the only reference to the buffer while this runs.
    let buf = unsafe { &mut *TCP_BUF.0.get() };
    let total = TCP_BULK_BYTES as usize;
    let n = (total as u32).to_be_bytes();
    let req = [if tx { TCP_CMD_TX } else { TCP_CMD_RX }, n[0], n[1], n[2], n[3]];
    let mut calls = 0u64;      // calls that moved at least one byte
    let mut empty = 0u64;      // polls that moved nothing (each then yields)
    let mut one = [0u8; 1];
    // When a call last moved a byte. Each poll that moved nothing counts
    // and yields; `TCP_STALL_NS` without progress fails the lane (-110).
    let mut stalled_at = bench_core::rdtime();
    let idle = |empty: &mut u64, at: &mut u64, moved: bool| -> Result<(), i64> {
        let now = bench_core::rdtime();
        if moved { *at = now; return Ok(()); }
        *empty += 1;
        if ticks_to_ns(now - *at) > TCP_STALL_NS { return Err(-110); }
        abi.yield_now();
        Ok(())
    };

    let t0 = bench_core::rdtime();
    let res: Result<(), i64> = (|| {
        // The request: five bytes, normally one call.
        let mut off = 0usize;
        while off < req.len() {
            let r = abi.tcp_send(&req[off..]);
            if r < 0 { return Err(-1000 + r as i64); }
            off += r as usize;
            idle(&mut empty, &mut stalled_at, r > 0)?;
        }
        let mut done = 0usize;
        if tx {
            while done < total {
                let len = (total - done).min(TCP_CHUNK);
                let r = abi.tcp_send(&buf[..len]);
                if r < 0 { return Err(-2000 + r as i64); }
                if r > 0 {
                    done += r as usize;
                    calls += 1;
                } else {
                    // Nothing taken: let the stack read its ACKs. The peer
                    // sends nothing before the last byte, so a byte here is
                    // a protocol error.
                    let g = abi.tcp_recv(&mut one);
                    if g != 0 { return Err(-3000 + g as i64); }
                }
                idle(&mut empty, &mut stalled_at, r > 0)?;
            }
            // The peer's answer: every byte reached its `read`.
            loop {
                let g = abi.tcp_recv(&mut one);
                if g < 0 { return Err(-4000 + g as i64); }
                if g > 0 {
                    if one[0] != TCP_DONE { return Err(-4999); }
                    break;
                }
                idle(&mut empty, &mut stalled_at, false)?;
            }
        } else {
            while done < total {
                let len = (total - done).min(TCP_CHUNK);
                let r = abi.tcp_recv(&mut buf[..len]);
                if r < 0 { return Err(-5000 + r as i64); }
                if r > 0 {
                    done += r as usize;
                    calls += 1;
                }
                idle(&mut empty, &mut stalled_at, r > 0)?;
            }
        }
        Ok(())
    })();
    let t1 = bench_core::rdtime();
    abi.tcp_close();
    if let Err(code) = res {
        // -110: no progress for TCP_STALL_NS.
        fail_line(abi, label, code);
        return;
    }
    report(abi, label, t1 - t0, TCP_BULK_BYTES / 1024, floor_ns);
    let ns = ticks_to_ns(t1 - t0).max(1);
    abi.write(b"[VSBENCH] ");
    abi.write(label);
    abi.write(b": ");
    put_u(abi, TCP_BULK_BYTES);
    abi.write(b" bytes, ");
    put_u(abi, (TCP_BULK_BYTES as u128 * 1_000_000_000 / ns as u128) as u64);
    abi.write(b" bytes/s guest clock, ");
    put_u(abi, calls);
    abi.write(if tx { b" sends" } else { b" recvs" });
    abi.write(b" that moved data, ");
    put_u(abi, empty);
    abi.write(b" empty polls, ");
    put_u(abi, abi.tcp_send_refused());
    abi.write(b" sends refused\n");
}

/// Fork without reaping, until the kernel refuses. Exists to make
/// `sys_fork_impl`'s task-pool-exhausted refusal (`ForkRefusalSite::
/// PoolExhausted`, `crates/core/sched/src/process.rs`) fire on demand in a QEMU
/// boot, instead of trusting the fork-bomb guard from reading the source.
///
/// Every child spins on `yield_now()` forever — never exits, never gets
/// reaped — so each successful fork permanently costs the parent one
/// `MAX_TASKS` slot. Bounded well past any plausible slot count so this
/// terminates on the kernel's refusal rather than a guessed trip count.
///
/// Feature-gated (`fork-bomb`) and called only from a `#[cfg]`'d call site
/// below: this is not part of the default `run()` any build under
/// `tools/bench/vsbench_aarch64.sh` or the main gate links.
#[cfg(feature = "fork-bomb")]
fn fork_bomb_probe(abi: &(impl Abi + Proc)) {
    const ATTEMPTS: u32 = 96; // > MAX_TASKS=64 with room for background tasks
    let mut spawned: u32 = 0;
    let mut refused = false;
    for _ in 0..ATTEMPTS {
        match abi.spawn_peer_raw() {
            Some(true) => loop { abi.yield_now(); }, // child: never returns
            Some(false) => spawned += 1,               // parent: keep going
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

/// Ops per ioring lane point: divisible by every batch size below, so each
/// point runs the same number of operations. Shared with the Linux
/// counterpart (`abi_linux::ioring_lanes`), as are the batch sizes and the
/// label builder: the comparison joins the two sides on the label bytes.
const N_IORING_OPS: u64 = 1920;
/// Batch sizes: 1 up to `RING_SQ_SIZE` (32).
const IORING_BATCHES: [u32; 6] = [1, 2, 4, 8, 16, 32];

/// `<prefix><n>` into a fixed buffer, for a lane label.
fn label_n(prefix: &[u8], n: u32) -> ([u8; 32], usize) {
    let mut b = [0u8; 32];
    b[..prefix.len()].copy_from_slice(prefix);
    let mut len = prefix.len();
    let mut digits = [0u8; 10];
    let (mut i, mut v) = (digits.len(), n);
    if v == 0 { i -= 1; digits[i] = b'0'; }
    while v > 0 { i -= 1; digits[i] = b'0' + (v % 10) as u8; v /= 10; }
    for &d in &digits[i..] { b[len] = d; len += 1; }
    while len < 16 { b[len] = b' '; len += 1; }
    (b, len)
}

/// The word a completion carried, for a `FAIL rc=` line: off the timed path.
#[cfg(feature = "azos")]
#[cold]
#[inline(never)]
fn cqe_word(c: &azos_libsys::ring::Cqe) -> i64 {
    c.result().map_or_else(|e| -(e.code() as i64), |v| v as i64)
}

/// The word a refused enter answered, for a `FAIL rc=` line: off the timed path.
#[cfg(feature = "azos")]
#[cold]
#[inline(never)]
fn ring_err_word(e: azos_libsys::call_error::RingError) -> i64 {
    -(e.code() as i64)
}

/// `ioring-batch`: N operations through one `SYS_RING_ENTER` against
/// the same N operations as N syscalls. The Linux side drives real `io_uring`
/// for the same three operations (`abi_linux::ioring_lanes`).
///
/// Two operations, each quoted per operation, ring and syscall (the Linux
/// side also drives a pipe write and read, which this kernel's ring has no
/// entry for):
///  * `nop`  — the mechanism alone: a NOP entry against the null syscall.
///  * `tmr`  — a timer whose deadline has passed (completes 1, parks nothing)
///    against `SYS_SLEEP_UNTIL(0)`.
///
/// Every completion is checked after the batch that produced it — result and
/// refusal flag — and a wrong one prints `FAIL rc=`, which
/// `tools/bench/vsbench_aarch64.sh` refuses. A number from a ring whose entries were
/// refused (a seccomp row without the typed call) would be the cost of a
/// refusal.
///
/// The per-batch CQ drain is inside the measurement: consuming completions is
/// part of what a ring client pays.
#[cfg(feature = "azos")]
fn ioring_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;

    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => {
            abi.write(b"[VSBENCH] ioring-batch: FAIL rc=");
            put_i(abi, -(e.code() as i64));
            abi.write(b" (create)\n");
            return;
        }
    };
    // Drain and check: `want(i)` is the result entry `i` of a batch must carry.
    let drain = |n: u32, want: &dyn Fn(u32) -> u32, bad: &mut u32, last: &mut i64| {
        let mut i = 0;
        while let Some(c) = ring.pop() {
            if c.refused() || c.result() != Ok(want(i)) {
                *bad += 1;
                *last = cqe_word(&c);
            }
            i += 1;
        }
        if i != n { *bad += 1; }
    };
    let fail = |what: &[u8], bad: u32, last: i64| {
        abi.write(b"[VSBENCH] ioring-batch ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, last);
        abi.write(b" in ");
        put_u(abi, bad as u64);
        abi.write(b" batches\n");
    };

    // Syscall twins, per operation.
    let mut twin_bad = 0u32;
    let t_tmr = batch(N_IORING_OPS, || {
        if sys::time::sleep_until(0) != Ok(sys::time::Sleep::Overrun) { twin_bad += 1; }
    });
    if twin_bad != 0 {
        fail(b"twins", twin_bad, -1);
        return;
    }
    report(abi, b"sleep-until0    ", t_tmr, N_IORING_OPS, floor_ns);
    let tmr_call_ns = ns_per_op(t_tmr, N_IORING_OPS);

    // Smallest batch whose per-op cost is at or below the syscall's, 0 if none.
    let mut be = [0u32; 2];
    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        for (k, prefix) in [&b"ioring-nop  x"[..], b"ioring-tmr  x"].iter().enumerate() {
            let (mut bad, mut last) = (0u32, 0i64);
            let t = batch(iters, || {
                for i in 0..n {
                    let ok = match k {
                        0 => ring.nop(i as u64),
                        _ => ring.timer(0, i as u64),
                    };
                    if !ok { bad += 1; }
                }
                match sys::ring::enter(&ring) {
                    Ok(c) if c == n => {}
                    Ok(c) => { bad += 1; last = c as i64; }
                    Err(e) => { bad += 1; last = ring_err_word(e); }
                }
                match k {
                    0 => drain(n, &|_| 0, &mut bad, &mut last),
                    _ => drain(n, &|_| 1, &mut bad, &mut last),
                }
            });
            if bad != 0 {
                fail(prefix, bad, last);
                continue;
            }
            let (label, len) = label_n(prefix, n);
            report(abi, &label[..len], t, iters * n as u64, floor_ns);
            let per_op = ns_per_op(t, iters * n as u64);
            let twin = [floor_ns, tmr_call_ns][k];
            if be[k] == 0 && per_op <= twin { be[k] = n; }
        }
    }
    // Not a lane line (no `ns/op`), so the comparison scripts do not read it.
    abi.write(b"[VSBENCH] ioring-batch break-even N (0 = never): nop=");
    put_u(abi, be[0] as u64);
    abi.write(b" tmr=");
    put_u(abi, be[1] as u64);
    abi.write(b"\n");
}

/// `ioring-idl xN`: N `Sensor::read` calls on the encoder's kernel-hosted
/// endpoint as N `OP_CALL` entries through one `SYS_RING_ENTER`, against the
/// same call as N register-form `SYS_IPC_CALL`s (`sensor-read-call`, the vdso
/// section's lane, timed again here for the break-even). Each entry has its own
/// message window; every completion is checked (served, not refused, the
/// call's outcome) after the batch that produced it, and a wrong one prints
/// `FAIL rc=`.
#[cfg(feature = "azos")]
fn ioring_idl_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;
    use sys::dev::SensorIdl;

    let fail = |what: &[u8], rc: i64| {
        abi.write(b"[VSBENCH] ioring-idl ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, rc);
        abi.write(b"\n");
    };
    let Some(ep) = sys::dev::lookup(sys::dev::key::SENSOR, SENSOR_ENCODER) else {
        return fail(b"(sensor endpoint lookup)", -2);
    };
    let Some(ep_ref) = sys::CapRef::<sys::targets::Endpoint>::from_raw(ep) else {
        return fail(b"(sensor endpoint lookup)", -2);
    };
    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => return fail(b"(ring)", -(e.code() as i64)),
    };

    let mut buf = [0u8; 32];
    let outcome = match sys::dev::sensor_read(ep, &mut buf) {
        Ok(_) => sys::dev::outcome::OK as u64,
        Err(_) => sys::dev::outcome::NOT_READY as u64,
    };
    let t_call = batch(N_IORING_OPS, || { let _ = core::hint::black_box(sys::dev::sensor_read(ep, &mut buf)); });
    let call_ns = ns_per_op(t_call, N_IORING_OPS);

    let hdr = sys::dev::header(SensorIdl::ID, SensorIdl::LEVEL, SensorIdl::OP_READ);
    let win = |i: u32| i * sys::ring::CALL_WINDOW as u32;
    let mut be = 0u32;
    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        let (mut bad, mut last) = (0u32, 0i64);
        let t = batch(iters, || {
            for i in 0..n {
                if !ring.call(ep_ref, win(i), &[hdr], i as u64) { bad += 1; }
            }
            match sys::ring::enter(&ring) {
                Ok(c) if c == n => {}
                Ok(c) => { bad += 1; last = c as i64; }
                Err(e) => { bad += 1; last = ring_err_word(e); }
            }
            let mut got = 0;
            while let Some(c) = ring.pop() {
                if c.result() != Ok(0) || c.refused() || ring.reply(win(c.tag() as u32))[1] != outcome {
                    bad += 1;
                    last = cqe_word(&c);
                }
                got += 1;
            }
            if got != n { bad += 1; }
        });
        let (label, len) = label_n(b"ioring-idl  x", n);
        if bad != 0 {
            fail(&label[..len], last);
            continue;
        }
        report(abi, &label[..len], t, iters * n as u64, floor_ns);
        if be == 0 && ns_per_op(t, iters * n as u64) <= call_ns { be = n; }
    }
    // Not a lane line (no `ns/op`), so the comparison scripts do not read it.
    abi.write(b"[VSBENCH] ioring-idl break-even N against sensor-read-call (0 = never): ");
    put_u(abi, be as u64);
    abi.write(b"\n");
}

/// Bytes one receive of the `ioring-recv` lanes asks for: `companion_client`'s
/// wire buffer (`RECV_RAW_SIZE`), the receive it polls the companion link with.
const RECV_LANE_BYTES: usize = 512;
/// The local port of the lane's quiet socket (nothing ever sends to it).
const RECV_LANE_PORT: u16 = 7110;

/// `ioring-recv`: the poll `companion_client` makes of its link every tick, on a
/// quiet bound datagram socket (nothing queued, so each receive answers `Again`):
///  * `recv-call`      — `NODE_RECV` as a syscall, into a stack buffer;
///  * `ioring-recv xN` — N `OP_NET_RECV` entries through one `SYS_RING_ENTER`,
///    into the ring's data buffer;
///  * `ioring-rfix xN` — the same N entries into a REGISTERED buffer
///    (`SQE_F_FIXED`): no user range validated and no bounce buffer, which is
///    what registering it once paid for. Linux has no registered-buffer
///    receive on a socket, so this lane is AzOS only
///    (`LANES_NOT_COMPARABLE` in `tools/bench/vsbench_compare.sh`).
///
/// `companion_client`'s own change is `recv-call` against `ioring-rfix x1`, one
/// receive per submit; run with the ring pass (`-icount shift=0`) the figures
/// are instructions per receive. Every completion is checked, result and
/// refusal flag, and a wrong one prints `FAIL rc=`, which
/// `tools/bench/vsbench_aarch64.sh` refuses. The Linux twin of the first two is
/// `abi_linux::ioring_recv_lanes`.
#[cfg(feature = "azos")]
fn ioring_recv_lanes(abi: &(impl Abi + Net), floor_ns: u64) {
    use azos_libsys as sys;

    if !abi.net_ready() {
        abi.write(b"[VSBENCH] ioring-recv: no usable network, no number\n");
        return;
    }
    let fail = |what: &[u8], rc: i64| {
        abi.write(b"[VSBENCH] ioring-recv ");
        abi.write(what);
        abi.write(b": FAIL rc=");
        put_i(abi, rc);
        abi.write(b"\n");
    };
    let ip = (sys::net_getip() as u32).to_be_bytes();
    let sock = sys::socket_typed(sys::SocketKind::UDP4, None);
    if sock < 0 {
        return fail(b"(socket)", sock as i64);
    }
    let sock = sock as u32;
    let rb = sys::bind_typed(sock, &sys::SockAddr::v4(ip, RECV_LANE_PORT));
    if rb != 0 {
        sys::close_typed(sock);
        return fail(b"(bind)", rb as i64);
    }
    let Some(sock_ref) = sys::CapRef::<sys::targets::Socket>::from_raw(sock) else {
        sys::close_typed(sock);
        return fail(b"(socket)", -1);
    };
    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => {
            sys::close_typed(sock);
            return fail(b"(ring)", -(e.code() as i64));
        }
    };
    // The registered buffer: one page of a MemObj this task maps, the first
    // `RECV_LANE_BYTES` of it pinned as slot 0.
    let shm = sys::shm_create_typed(1, sys::SHM_RW);
    let va = if shm > 0 { sys::shm_map_typed(shm as u32) } else { shm };
    let registered = va > 0
        && sys::CapRef::<sys::targets::Shm>::from_raw(shm as u32)
            .is_some_and(|s| ring.register(s, 0, RECV_LANE_BYTES as u32, 0, 0xB0F))
        && sys::ring::enter(&ring) == Ok(1)
        && ring.pop().is_some_and(|c| c.tag() == 0xB0F && c.result() == Ok(0) && !c.refused());
    // The ring goes first: it holds a pin on the registered buffer.
    let cleanup = |ring: sys::ring::Ring| {
        drop(ring);
        sys::close_typed(sock);
        if shm > 0 { let _ = sys::shm_release_typed(shm as u32); }
    };
    if !registered {
        cleanup(ring);
        return fail(b"(register)", if va > 0 { -1 } else { va as i64 });
    }

    // The syscall twin.
    let mut buf = [0u8; RECV_LANE_BYTES];
    let mut twin_bad = 0u32;
    let t_call = batch(N_IORING_OPS, || {
        if sys::recv_typed(sock, &mut buf) != -(sys::Status::Again as isize) { twin_bad += 1; }
    });
    if twin_bad != 0 {
        cleanup(ring);
        return fail(b"twin", -1);
    }
    report(abi, b"recv-call       ", t_call, N_IORING_OPS, floor_ns);

    for &n in IORING_BATCHES.iter() {
        let iters = N_IORING_OPS / n as u64;
        for (k, prefix) in [&b"ioring-recv x"[..], b"ioring-rfix x"].iter().enumerate() {
            let (mut bad, mut last) = (0u32, 0i64);
            let t = batch(iters, || {
                for i in 0..n {
                    let ok = match k {
                        0 => ring.recv(sock_ref, sys::ring::Buf::Data { off: 0, len: RECV_LANE_BYTES as u32 }, i as u64),
                        _ => ring.recv(sock_ref, sys::ring::Buf::Fixed { slot: 0, off: 0, len: RECV_LANE_BYTES as u32 }, i as u64),
                    };
                    if !ok { bad += 1; }
                }
                match sys::ring::enter(&ring) {
                    Ok(c) if c == n => {}
                    Ok(c) => { bad += 1; last = c as i64; }
                    Err(e) => { bad += 1; last = ring_err_word(e); }
                }
                let mut got = 0;
                while let Some(c) = ring.pop() {
                    if c.refused() || c.result() != Err(sys::call_error::IoError::Again) {
                        bad += 1;
                        last = cqe_word(&c);
                    }
                    got += 1;
                }
                if got != n { bad += 1; }
            });
            if bad != 0 {
                abi.write(b"[VSBENCH] ");
                abi.write(prefix);
                abi.write(b": FAIL rc=");
                put_i(abi, last);
                abi.write(b" in ");
                put_u(abi, bad as u64);
                abi.write(b" batches\n");
                continue;
            }
            let (label, len) = label_n(prefix, n);
            report(abi, &label[..len], t, iters * n as u64, floor_ns);
        }
    }
    cleanup(ring);
}

/// `sqpoll`: the same NOP entries with an SQ poller consuming the ring —
/// no submit per batch, a wake-up submit only when the poller has parked.
///
/// Runs only when the kernel's topology lets this task start a poller
/// (`sqpoll_idle_ms` on the autorun row, the kernel's `sqpoll-bench`
/// feature); otherwise the START is refused `Refused` and this says so.
///
/// **Read at `-smp 4`, not `-smp 1`.** On one hart the poller and this task
/// share the CPU, so a completion waits for this task to yield: the number is
/// the scheduler's round trip, not the poller's. The waits below yield after
/// a short spin so the lane still completes on one hart; `syscalls/op` says
/// how many kernel entries the lane actually made per operation.
///
/// Also checks, before measuring, that the poller REFUSES what the owner may
/// not do: a forged `Cap<File>` read through the poller completes
/// `CapStale` with the refusal flag, the answer the syscall gives.
#[cfg(feature = "azos")]
fn sqpoll_lanes(abi: &impl Abi, floor_ns: u64) {
    use azos_libsys as sys;

    let ring = match sys::ring::setup() {
        Ok(r) => r,
        Err(e) => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, -(e.code() as i64));
            abi.write(b" (create)\n");
            return;
        }
    };
    // One wake-up submit when the poller has parked (see `sys::ring::Ring::needs_wakeup`).
    let kick = || -> bool {
        if ring.needs_wakeup() {
            let _ = sys::ring::enter(&ring);
            return true;
        }
        false
    };
    let mut syscalls = 0u64;
    // Spin, then yield: see the lane doc for why a wait may yield.
    let wait_one = |syscalls: &mut u64| -> Option<sys::ring::Cqe> {
        let mut spins = 0u32;
        loop {
            if let Some(c) = ring.pop() { return Some(c); }
            spins += 1;
            if spins % 64 == 0 {
                let _ = sys::yield_now();
                *syscalls += 1;
            }
            if spins > 64 * 100_000 { return None; }
        }
    };

    let _ = ring.sqpoll_start(0);
    let rc = sys::ring::enter(&ring);
    match ring.pop() {
        Some(c) if c.result() == Ok(0) && !c.refused() && rc == Ok(1) && ring.polled() => {}
        Some(c) => {
            abi.write(b"[VSBENCH] sqpoll: off, START answered ");
            put_i(abi, cqe_word(&c));
            abi.write(b" (no sqpoll_idle_ms in the topology row, or refused on a one-hart machine)\n");
            return;
        }
        None => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, rc.map_or_else(ring_err_word, |c| c as i64));
            abi.write(b" (START did not complete)\n");
            return;
        }
    }

    // The refusal, through the poller: a read of the word 0, which names no file.
    let _ = ring.push_raw(sys::ring::OP_FILE_READ, 0, [0, 0, 16], 0, 0x0F);
    if kick() { syscalls += 1; }
    match wait_one(&mut syscalls) {
        Some(c) if c.tag() == 0x0F && c.refused() && cqe_word(&c) as isize == sys::posix::file_read_typed(0, &mut [0u8; 16]) => {
            abi.write(b"[VSBENCH] sqpoll: forged Cap<File> read refused by the poller, rc=");
            put_i(abi, cqe_word(&c));
            abi.write(b" (the syscall's answer)\n");
        }
        other => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, other.as_ref().map_or(-1, cqe_word));
            abi.write(b" (the poller did not refuse a forged file read as the syscall does)\n");
            return;
        }
    }

    for &n in [1u32, 32].iter() {
        let iters = N_IORING_OPS / n as u64;
        let (mut bad, mut last) = (0u32, 0i64);
        let before = syscalls;
        let t = batch(iters, || {
            for i in 0..n {
                if !ring.nop(i as u64) { bad += 1; }
            }
            if kick() { syscalls += 1; }
            for _ in 0..n {
                match wait_one(&mut syscalls) {
                    Some(c) if c.result() == Ok(0) && !c.refused() => {}
                    Some(c) => { bad += 1; last = cqe_word(&c); }
                    None => { bad += 1; last = -110; }
                }
            }
        });
        if bad != 0 {
            abi.write(b"[VSBENCH] sqpoll-nop: FAIL rc=");
            put_i(abi, last);
            abi.write(b"\n");
            continue;
        }
        let (label, len) = label_n(b"sqpoll-nop  x", n);
        report(abi, &label[..len], t, iters * n as u64, floor_ns);
        abi.write(b"[VSBENCH] sqpoll x");
        put_u(abi, n as u64);
        abi.write(b": kernel entries per 1000 ops = ");
        put_u(abi, (syscalls - before) * 1000 / (iters * n as u64));
        abi.write(b"\n");
    }

    // Idle: past the 20 ms idle time the poller parks and says so on the page;
    // one kicked entry then costs one wake-up submit.
    let _ = sys::time::sleep_until(sys::vdso_now_ns().saturating_add(60_000_000));
    abi.write(b"[VSBENCH] sqpoll: parked after idle = ");
    abi.write(if ring.needs_wakeup() { b"yes" } else { b"no" });
    let _ = ring.nop(0x77);
    let t0 = bench_core::rdtime();
    let kicked = kick();
    let woke = wait_one(&mut syscalls);
    let dt = bench_core::rdtime().wrapping_sub(t0);
    abi.write(b", wake-up submit = ");
    abi.write(if kicked { b"yes" } else { b"no" });
    abi.write(b", parked-to-completion = ");
    put_u(abi, ticks_to_ns(dt));
    abi.write(if woke.is_some_and(|c| c.tag() == 0x77 && c.result() == Ok(0) && !c.refused()) { b" ns\n" } else { b" ns FAIL rc=-1\n" });

    // The poller may hold the ring mid-pass: a destroy then answers `Closed`
    // and hands the ring back.
    let mut ring = ring;
    for _ in 0..1000 {
        match sys::ring::destroy(ring) {
            Ok(()) => return,
            Err((_, back)) => ring = back,
        }
        let _ = sys::yield_now();
    }
    match sys::ring::destroy(ring) {
        Ok(()) => {}
        Err((e, _)) => {
            abi.write(b"[VSBENCH] sqpoll: FAIL rc=");
            put_i(abi, -(e.code() as i64));
            abi.write(b" (destroy)\n");
        }
    }
}

fn run<A: Abi + Handles + Ipc + Mem + Net + Proc + Shell + Vdso + Threads + Uaccess + Scale>(abi: &A) {
    abi.write(b"[VSBENCH] side=");
    abi.write(SIDE);
    abi.write(b" start\n");
    // `VSBENCH_LANES`: sections not named are skipped; the default runs all.
    let lanes = abi.lanes();
    if !lanes.is_all() {
        abi.write(b"[VSBENCH] lanes filtered: only the named sections run\n");
    }

    // The counters ring 3 may read, once, before any batch: AzOS reads them
    // off the vDSO hwcap word, Linux has none to offer (`Abi::pmc`).
    let pmc = abi.pmc();
    bench_core::pmc_enable(pmc, abi.placement());
    abi.write(b"[VSBENCH] counters: ");
    abi.write(match (pmc & bench_core::PMC_CYCLES != 0, pmc & bench_core::PMC_INSTR != 0) {
        (true, true) => b"cycles, instructions" as &[u8],
        (true, false) => b"cycles",
        (false, true) => b"instructions",
        (false, false) => b"none (cycle lines off)",
    });
    abi.write(b"\n");

    // 1. Syscall floor. Everything else is quoted against this, so it is
    //    measured first and never inside another batch. On AzOS it includes
    //    the branch into the vDSO entry and, with Kconfig SYSCALL_VDSO_ONLY,
    //    the kernel's call-site check: compare a y and an n build.
    let t_floor = batch(N, || abi.null_syscall());
    let floor_ns = ns_per_op(t_floor, N);
    report(abi, b"syscall-floor", t_floor, N, floor_ns);

    // 2. Voluntary yield. On a single runnable task this is the scheduler's
    //    "decide there is nothing better to do" path — the cheapest honest
    //    look at dispatch cost that needs no second process.
    let t_yield = batch(N, || abi.yield_now());
    report(abi, b"sched-yield  ", t_yield, N, floor_ns);
    // Kept for `loaded_switch_lane`: the UNLOADED cost of the same operation,
    // measured in this same boot, is what makes the loaded number falsifiable.
    let unloaded_yield_ns = ns_per_op(t_yield, N);

    // 2b. The same two mechanisms, measured per operation instead of in bulk.
    //     Bracketing every call with `rdtime` costs something, so these are
    //     not comparable with the means above — only with the same lane on
    //     the other kernel.
    let tail_floor = batch_tail(N, || abi.null_syscall());
    report_tail(abi, b"syscall", &tail_floor);
    let tail_yield = batch_tail(N, || abi.yield_now());
    report_tail(abi, b"yield  ", &tail_yield);

    // 3. IPC round trip, between yield and the closing floor so it is quoted
    //    against the same run's floor and still bounded by the same noise
    //    check. A separate binary or a separate run would break the rule that
    //    every lane is quoted against the floor of its own run.
    if !lanes.on(b"ipc") {
    } else if let Some(peer) = ipc_roundtrip(abi, floor_ns) {
        // 3b. Notify/wait and the shm ring, against the same peer.
        #[cfg(feature = "azos")]
        ring_lanes(abi, peer, floor_ns);
        #[cfg(feature = "azos")]
        frame_lanes(abi, peer, floor_ns);
        // Linux: the same ring core over futex, served by its own forked
        // child (the pipe server above cannot receive a mapping).
        #[cfg(feature = "linux")]
        abi_linux::ring_lanes(abi, floor_ns);
        #[cfg(feature = "linux")]
        abi_linux::frame_lanes(abi, floor_ns);
        #[cfg(feature = "azos")]
        v2_lanes(abi, peer, floor_ns);
        port_roundtrip(abi, peer, floor_ns);
        // Linux: the pipe pair of the descriptor-form lanes, one without and
        // one with `SCHED_DEADLINE`.
        #[cfg(feature = "linux")]
        abi_linux::dl_lanes(abi, floor_ns);
        release_peer(abi, peer);
    }

    // 4. Memory: mapping bookkeeping and the demand-fault path.
    if lanes.on(b"mem") { mem_lanes(abi, floor_ns); }

    // 4b. Heap and processes: two operations the harness used without ever
    //     measuring.
    if lanes.on(b"proc") { proc_lanes(abi, floor_ns); }
    if lanes.on(b"disk") { disk_lanes(abi, floor_ns); }
    // 4a''. Front uaccess-pin: the kernel's reads and writes of user memory.
    if lanes.on(b"uaccess") { uaccess_lanes(abi, floor_ns); }
    // 4b'. Threads of one process, both sides.
    if lanes.on(b"thread") { thread_lanes::<A>(abi, floor_ns); }
    // 4b''. Front memobj-multihart: futex calls on several harts at once.
    //      Only when named: it means something only in its own pass at
    //      `-smp 4` (see `scale_lanes`), and an unfiltered boot is the
    //      deterministic `-smp 1` comparison.
    if !lanes.is_all() && lanes.on(b"scale") { scale_lanes::<A>(abi, floor_ns); }

    // 4c. The only lane that measures the cost of NOT entering the kernel.
    if lanes.on(b"vdso") { vdso_lanes(abi, floor_ns); }
    // 4d. The task's own vDSO page — its sensors and counters.
    #[cfg(feature = "azos")]
    if lanes.on(b"vdso") { vdso_task_lanes(abi, floor_ns); }
    // Linux: only `taskinfo [call]` has a counterpart, and it is the very
    // call `ctx_switches` already makes (`getrusage`), in the same batch.
    #[cfg(feature = "linux")]
    if lanes.on(b"vdso") {
        let t_cs = batch(N_VDSO, || { core::hint::black_box(abi.ctx_switches()); });
        report(abi, b"taskinfo [call]", t_cs, N_VDSO, floor_ns);
    }

    // 4d. N operations per trap against N traps (`sqpoll` is AzOS only).
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring_lanes(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"ioring") { abi_linux::ioring_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring_recv_lanes(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"ioring") { abi_linux::ioring_recv_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { sqpoll_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring_idl_lanes(abi, floor_ns); }

    // 4e. The user shell's primitives (`bench_core::Shell`), both
    //     sides. Appended before the closing floor, so no lane above moves.
    if lanes.on(b"shell") { shell_lanes(abi, floor_ns); }
    // the cross-AS pipe ping-pong and the handle lookup, both
    // sides, appended inside `shell` before the closing floor.
    if lanes.on(b"shell") {
        pipe_pingpong_lane(abi, floor_ns);
        cap_lookup_lane(abi, floor_ns);
    }

    // 4e'. The deadline chain's pipe lane, both sides: three forked stages
    //      calling one another over pipes, the pair of the task-served chain.
    //      Appended after the lanes above, so none of them moves.
    if lanes.on(b"chain") { pipe_chain_lane(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"chain") { chain_late_lane(abi); }

    // 4f. RT7: periodic timer wake jitter, both sides. Appended
    //     before the closing floor, so no lane above moves.
    if lanes.on(b"timer") { timer_periodic_lane(abi); }

    // 4g. Time protection, both sides: the pipe ping-pong between two
    //     protected processes. Only when named (it needs its own kernel on
    //     AzOS, and `l1d_flush=on` on Linux). Before the closing floor.
    if !lanes.is_all() && lanes.on(b"tp") { tp_pingpong_lane(abi, floor_ns); }

    // 5. The floor again, at the end. Not redundant: its spread against the
    //    first measurement is this run's noise floor, and any conclusion
    //    smaller than that spread is not a conclusion. Cheap insurance
    //    against reporting host load as a kernel difference.
    let t_floor2 = batch(N, || abi.null_syscall());
    report(abi, b"syscall-floor2", t_floor2, N, floor_ns);

    // 6. Context switching under load. **Deliberately after `syscall-floor2`.**
    //    It leaves four runnable competitors behind, and placing it earlier
    //    would have the noise control measured with that load on top: the
    //    resulting spread would look like host noise when it is declared load.
    //    Last, and the noise floor stays clean.
    if lanes.on(b"net") {
        nic_egress_lane(abi, floor_ns);
        net_lane(abi, floor_ns);
    }
    // 6b. TCP bulk against a host peer. Only a boot with a NIC and
    //     a peer measures it (the TCP pass of tools/bench/vsbench_compare.sh);
    //     every other boot prints one line and moves on.
    if lanes.on(b"tcp") { tcp_bulk_lanes(abi, floor_ns); }

    if lanes.on(b"switch") { loaded_switch_lane(abi, floor_ns, unloaded_yield_ns); }

    // Reserved: socketpair and futex on the Linux side, to bracket the pipe
    // number. One primitive per side is enough for a first honest comparison.
    let _ = N_SLOW;

    // `fork-bomb` only, and strictly LAST: it leaves the task pool full of
    // spinning children on purpose, so nothing timed above it can be
    // perturbed by tasks this lane creates.
    #[cfg(feature = "fork-bomb")]
    fork_bomb_probe(abi);

    abi.write(b"[VSBENCH] side=");
    abi.write(SIDE);
    abi.write(b" done\n");
}

#[cfg(feature = "azos")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // x86_64: the TSC's rate, against this kernel's own ns clock (the
    // vDSO's), before any lane reads it.
    // arch-only: only the TSC's rate is measured (bench_core::TSC_HZ).
    #[cfg(target_arch = "x86_64")]
    if !tsc_calibrate(&abi_azos::AzosAbi, azos_libsys::vdso_now_ns) { azos_libsys::exit(1); }
    run(&abi_azos::AzosAbi);
    azos_libsys::exit(0);
}

/// A naked `_start` **because the original `sp` is required**.
///
/// The kernel hands the process `argc`, `argv`, `envp` and the auxiliary
/// vector on the stack. An ordinary `extern "C"` has already run its prologue
/// by the time the first line of Rust executes, and that prologue moves `sp`:
/// reading it then would give a shifted position and the auxiliary-vector walk
/// would land in garbage. Naked, the first instruction is ours.
#[cfg(feature = "linux")]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn _start() -> ! {
    #[cfg(target_arch = "riscv64")]
    core::arch::naked_asm!("mv a0, sp", "j {0}", sym linux_main);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("mov x0, sp", "b {0}", sym linux_main);
    // x86_64: Linux enters with rsp 16-byte aligned; `call` after the `and`
    // leaves it as System V expects at a function's entry (a `jmp` would not).
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {0}", "ud2", sym linux_main);
}

#[cfg(feature = "linux")]
extern "C" fn linux_main(sp: usize) -> ! {
    // Started by the `spawn+wait` lane as its exit-at-once child.
    if abi_linux::init_args(sp) {
        abi_linux::exit(0);
    }
    // Before measuring anything: resolve the vDSO while the initial stack is
    // still intact.
    abi_linux::vdso_init(sp);
    // x86_64: the TSC's rate, against CLOCK_MONOTONIC through the trap (the
    // AzOS side uses its own ns clock the same way).
    // arch-only: only the TSC's rate is measured (bench_core::TSC_HZ).
    #[cfg(target_arch = "x86_64")]
    if !tsc_calibrate(&abi_linux::LinuxAbi,
                      || <abi_linux::LinuxAbi as Vdso>::clock_syscall(&abi_linux::LinuxAbi)) {
        abi_linux::drain_console();
        abi_linux::exit(1);
    }
    run(&abi_linux::LinuxAbi);
    abi_linux::drain_console();
    abi_linux::exit(0)
}

/// x86_64: calibrate the TSC and say the rate, `[VSBENCH] tsc-hz = N`
/// (about 1,000,000,000 under QEMU `-icount shift=0`: anything else means
/// every lane is on another scale), or refuse the run when the ns clock
/// does not advance.
// arch-only: only the TSC's rate is measured (bench_core::TSC_HZ).
#[cfg(target_arch = "x86_64")]
fn tsc_calibrate(abi: &impl Abi, now_ns: impl Fn() -> u64) -> bool {
    match bench_core::calibrate_tsc(now_ns) {
        Some(hz) => {
            abi.write(b"[VSBENCH] tsc-hz = ");
            put_u(abi, hz);
            abi.write(b"\n");
            true
        }
        None => {
            abi.write(b"[VSBENCH] tsc-calibrate: REFUSED (the ns clock does not advance)\n");
            false
        }
    }
}

#[cfg(any(feature = "azos", feature = "linux"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Wakes measured by `timer-periodic` (after [`TIMER_PERIODIC_WARM`]).
const TIMER_PERIODIC_N: usize = 500;
const TIMER_PERIODIC_WARM: usize = 20;
/// The period: 1 ms, rt-motor's.
const TIMER_PERIODIC_NS: u64 = 1_000_000;

/// `timer-periodic` — a task sleeps to absolute deadlines one
/// period apart and records how late each wake is (`now - deadline`, ns, on
/// the clock the sleep is defined on). AzOS: `SYS_SLEEP_UNTIL` against the
/// vDSO clock; Linux: `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` against
/// the vDSO `clock_gettime(CLOCK_MONOTONIC)`. Not a `ns/op` lane (the
/// period is the op): one line,
/// `[VSBENCH] timer-periodic 1ms: wakes=N late_ns mean=.. p50=.. p99=.. max=.. overruns=..`.
/// A deadline already past when a sleep is entered (the previous wake was
/// later than a period) is an overrun: the next deadline is re-based on the
/// clock, so one stall is not counted again on every later wake.
fn timer_periodic_lane(abi: &(impl Abi + Vdso)) {
    let mut late = [0u64; TIMER_PERIODIC_N];
    let mut overruns = 0u64;
    let mut next = timer_now_ns(abi) + TIMER_PERIODIC_NS;
    for i in 0..TIMER_PERIODIC_WARM + TIMER_PERIODIC_N {
        timer_sleep_until_ns(next);
        let t = timer_now_ns(abi);
        if i >= TIMER_PERIODIC_WARM {
            late[i - TIMER_PERIODIC_WARM] = t.saturating_sub(next);
        }
        next += TIMER_PERIODIC_NS;
        if next <= t {
            overruns += 1;
            next = t + TIMER_PERIODIC_NS;
        }
    }
    late.sort_unstable();
    let sum: u64 = late.iter().sum();
    abi.write(b"[VSBENCH] timer-periodic 1ms: wakes=");
    put_u(abi, TIMER_PERIODIC_N as u64);
    abi.write(b" late_ns mean=");
    put_u(abi, sum / TIMER_PERIODIC_N as u64);
    abi.write(b" p50=");
    put_u(abi, late[TIMER_PERIODIC_N / 2]);
    abi.write(b" p99=");
    put_u(abi, late[TIMER_PERIODIC_N * 99 / 100]);
    abi.write(b" max=");
    put_u(abi, late[TIMER_PERIODIC_N - 1]);
    abi.write(b" overruns=");
    put_u(abi, overruns);
    abi.write(b"\n");
}

#[cfg(feature = "azos")]
fn timer_now_ns(_abi: &impl Vdso) -> u64 {
    azos_libsys::vdso_now_ns()
}
#[cfg(feature = "azos")]
fn timer_sleep_until_ns(deadline: u64) {
    let _ = azos_libsys::time::sleep_until(deadline);
}
#[cfg(feature = "linux")]
fn timer_now_ns(abi: &impl Vdso) -> u64 {
    if abi.vdso_ready() { abi.clock_vdso() } else { abi.clock_syscall() }
}
#[cfg(feature = "linux")]
fn timer_sleep_until_ns(deadline: u64) {
    abi_linux::sleep_until_abs_ns(deadline);
}
