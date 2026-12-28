// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Same ring-3 workload on Azos and on Linux. Exactly one feature. Both builds share `bench_core.rs` verbatim. Only the `Abi` impl differs.
//!
//! Build for Azos:  `cargo build --release --features azos`
//! Build for Linux:   `cargo build --release --features linux
//!                     --target riscv64gc-unknown-linux-gnu` (or musl)
//!
//! Every line reports ns/op and a multiple of that run's own syscall floor. Compare the multiples. Nanoseconds compare only within one run on one host: QEMU TCG does not tax all instruction classes equally, and the two kernels do not use them in the same mix.

#![cfg_attr(feature = "azos", no_std)]
#![cfg_attr(feature = "azos", no_main)]
#![cfg_attr(feature = "linux", no_std)]
#![cfg_attr(feature = "linux", no_main)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("vsbench: riscv64, aarch64 and x86_64 only");

mod bench_core;
/// Wire protocol shared with `userspace/bench/vssrv` via `#[path]`. The server loop stays in `ipc_proto.rs`.
mod ipc_proto;
use bench_core::{batch, batch_tail, ns_per_op, rel_x100, ticks_to_ns, Abi, Handles, Ipc, Mem, Net, Proc, Shell, Tail,
    Threads, Uaccess, Scale, Sched, Vdso, Random, Domains, N, N_SLOW};
#[cfg(feature = "linux")]
use bench_core::N_VDSO;

mod domains;
mod ioring;
mod ipc;
mod mem;
mod fault_cost;
mod net;
mod periodic;
mod proc;
mod scale;
mod sched;
mod sched_stats;
mod shell;
mod threads;
mod vdso;

#[cfg(feature = "azos")]
mod abi_azos;
#[cfg(feature = "linux")]
mod abi_linux;
#[cfg(feature = "linux")]
mod idle;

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

/// `[VSBENCH] <side> <label> = <ns> ns/op (<x.xx>x floor)`. Outside every measured batch: a UART write is ~160 us per 64 bytes under QEMU.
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

/// `[VSBENCH] <side> <label> pmc = <c> cyc/op <i> instr/op` after a lane's ns/op line, when ring 3 can read the counters and the lane reported its last [`batch`]. No ` ns/op`, so collectors keyed on that word skip it.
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


/// Tail line: `p50`, `p99`, max. Read p99/p50. A decade between them misses deadlines whatever the mean says.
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

/// One `FAIL rc=` line the gate greps for. Printed only on the
/// failure path, so its presence is the canary and its absence is not a
/// reading of this line's own text.
fn fail_line(abi: &impl Abi, what: &[u8], rc: i64) {
    abi.write(b"[VSBENCH] ");
    abi.write(what);
    abi.write(b": FAIL rc=");
    put_i(abi, rc);
    abi.write(b"\n");
}

fn run<A: Abi + Handles + Ipc + Mem + Net + Proc + Shell + Vdso + Random + Threads + Uaccess + Scale + Sched + Domains>(abi: &A) {
    abi.write(b"[VSBENCH] side=");
    abi.write(SIDE);
    abi.write(b" start\n");
    // `VSBENCH_LANES`: sections not named are skipped; the default runs all.
    let lanes = abi.lanes();
    if !lanes.is_all() {
        abi.write(b"[VSBENCH] lanes filtered: only the named sections run\n");
    }

    // Counters ring 3 may read, once, before any batch: AzOS from the vDSO hwcap word, Linux none (`Abi::pmc`).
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

    // Syscall floor first, never inside another batch: everything else is quoted against it. On AzOS it includes the vDSO entry and, with Kconfig `SYSCALL_VDSO_ONLY`, the call-site check (compare a y and an n build).
    let t_floor = batch(N, || abi.null_syscall());
    let floor_ns = ns_per_op(t_floor, N);
    report(abi, b"syscall-floor", t_floor, N, floor_ns);

    // On one runnable task, `sched-yield` is the scheduler deciding there is nothing better to run.
    let t_yield = batch(N, || abi.yield_now());
    report(abi, b"sched-yield  ", t_yield, N, floor_ns);
    // Kept for `loaded_switch_lane`: the unloaded cost of the same operation, this boot, is what makes the loaded number falsifiable.
    let unloaded_yield_ns = ns_per_op(t_yield, N);

    // Per operation, not in bulk. Bracketing every call with `rdtime` costs something, so these compare only with the same lane on the other kernel.
    let tail_floor = batch_tail(N, || abi.null_syscall());
    report_tail(abi, b"syscall", &tail_floor);
    let tail_yield = batch_tail(N, || abi.yield_now());
    report_tail(abi, b"yield  ", &tail_yield);

    // IPC between yield and the closing floor: quoted against this run's floor and bounded by the same noise check. A separate run would quote a lane against another run's floor.
    if !lanes.on(b"ipc") {
    } else if let Some(peer) = ipc::ipc_roundtrip(abi, floor_ns) {
        // Notify/wait and the shm ring, against the same peer.
        #[cfg(feature = "azos")]
        ipc::ring_lanes(abi, peer, floor_ns);
        #[cfg(feature = "azos")]
        ipc::frame_lanes(abi, peer, floor_ns);
        // Linux: the same ring core over futex, served by its own forked child (the pipe server cannot receive a mapping).
        #[cfg(feature = "linux")]
        abi_linux::ring_lanes(abi, floor_ns);
        #[cfg(feature = "linux")]
        abi_linux::frame_lanes(abi, floor_ns);
        #[cfg(feature = "azos")]
        ipc::v2_lanes(abi, peer, floor_ns);
        ipc::port_roundtrip(abi, peer, floor_ns);
        // Linux: the pipe pair of the descriptor-form lanes, with and without `SCHED_DEADLINE`.
        #[cfg(feature = "linux")]
        abi_linux::dl_lanes(abi, floor_ns);
        ipc::release_peer(abi, peer);
    }

    if lanes.on(b"mem") { mem::mem_lanes(abi, floor_ns); }

    if lanes.on(b"proc") { proc::proc_lanes(abi, floor_ns); }
    if lanes.on(b"disk") { shell::disk_lanes(abi, floor_ns); }
    if lanes.on(b"uaccess") { mem::uaccess_lanes(abi, floor_ns); }
    if lanes.on(b"thread") { threads::thread_lanes::<A>(abi, floor_ns); }
    // Only when named: meaningful at `-smp 4` (see `scale_lanes`). An unfiltered boot is the deterministic `-smp 1` comparison.
    if !lanes.is_all() && lanes.on(b"scale") { scale::scale_lanes::<A>(abi, floor_ns); }

    // The lane that measures not entering the kernel.
    if lanes.on(b"vdso") { vdso::vdso_lanes(abi, floor_ns); }
    if lanes.on(b"vdso") { vdso::random_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"vdso") { vdso::vdso_task_lanes(abi, floor_ns); }
    // Linux: only `taskinfo [call]` has a counterpart, and it is the `getrusage` `ctx_switches` already makes, in the same batch.
    #[cfg(feature = "linux")]
    if lanes.on(b"vdso") {
        abi_linux::vgetrandom_lanes(abi, floor_ns);
        let t_cs = batch(N_VDSO, || { core::hint::black_box(abi.ctx_switches()); });
        report(abi, b"taskinfo [call]", t_cs, N_VDSO, floor_ns);
    }

    // N operations per trap against N traps. `sqpoll` is AzOS only.
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring::ioring_lanes(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"ioring") { abi_linux::ioring_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring::ioring_deep_lanes(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"ioring") { abi_linux::ioring_deep_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring::ring_setup_lanes(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"ioring") { abi_linux::ring_setup_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring::ioring_recv_lanes(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"ioring") { abi_linux::ioring_recv_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring::sqpoll_lanes(abi, floor_ns); }
    #[cfg(feature = "azos")]
    if lanes.on(b"ioring") { ioring::ioring_idl_lanes(abi, floor_ns); }

    // Shell primitives (`bench_core::Shell`), before the closing floor so no lane above moves.
    if lanes.on(b"shell") { shell::shell_lanes(abi, floor_ns); }
    // The cross-AS pipe ping-pong and the handle lookup, inside `shell`, before the closing floor.
    if lanes.on(b"shell") {
        proc::pipe_pingpong_lane(abi, floor_ns);
        shell::cap_lookup_lane(abi, floor_ns);
    }

    // Deadline chain over pipes: three forked stages, the pair of the task-served chain. After the lanes above, so none of them moves.
    if lanes.on(b"chain") { proc::pipe_chain_lane(abi, floor_ns); }
    #[cfg(feature = "linux")]
    if lanes.on(b"chain") { proc::chain_late_lane(abi); }

    // Periodic timer wake jitter (sleeps to deadlines, then a timer the kernel re-arms), before the closing floor so no lane above moves.
    if lanes.on(b"timer") {
        vdso::timer_periodic_lane(abi);
        periodic::periodic_lane(abi);
    }

    // Wake latency under load and the pipe groups: every thread is joined before the section ends. `cyclic` (real-time threads) runs only when named: AzOS needs the row's `time` endpoint to declare the class.
    if lanes.on(b"sched") { sched::sched_lanes(abi, floor_ns); }
    if !lanes.is_all() && lanes.on(b"cyclic") { sched::cyclic_lane(abi, floor_ns); }

    // Only when named: two time-protected processes (own kernel on AzOS, `l1d_flush=on` on Linux). Before the closing floor.
    if !lanes.is_all() && lanes.on(b"tp") { proc::tp_pingpong_lane(abi, floor_ns); }

    // Only when named: it sleeps for a 30 s window.
    if !lanes.is_all() && lanes.on(b"idle") { vdso::idle_wakeups_lane(abi); }

    // The floor again. Its spread against the first measurement is this run's noise. A difference smaller than that spread is not a conclusion: host load would otherwise read as a kernel difference.
    let t_floor2 = batch(N, || abi.null_syscall());
    report(abi, b"syscall-floor2", t_floor2, N, floor_ns);

    // `switch-loaded` stays after `syscall-floor2`. It leaves four runnable competitors, and an earlier placement would measure the noise floor under that load and report it as host noise.
    if lanes.on(b"net") {
        net::nic_egress_lane(abi, floor_ns);
        net::net_lane(abi, floor_ns);
    }
    // TCP bulk against a host peer. Only a boot with a NIC and a peer measures it (the TCP pass of `tools/bench/vsbench_compare.sh`). Every other boot prints one line and moves on.
    if lanes.on(b"tcp") { net::tcp_bulk_lanes(abi, floor_ns); }

    // Only when named: it needs a second NIC and a frame source on the host (the `nicq` pass of `tools/bench/vsbench_nicq.sh`).
    if !lanes.is_all() && lanes.on(b"nicq") { net::nicq_lanes(abi, floor_ns); }

    if lanes.on(b"switch") { proc::loaded_switch_lane(abi, floor_ns, unloaded_yield_ns); }

    // Only when named: it forks hogs that fill every hart for about a second.
    if !lanes.is_all() && lanes.on(b"domain") { domains::domain_lanes(abi, floor_ns); }

    // Reserved: socketpair and futex on the Linux side, to bracket the pipe number.
    let _ = N_SLOW;

    // `fork-bomb` is strictly last: it fills the task pool with spinning children on purpose, so nothing timed above is perturbed.
    #[cfg(feature = "fork-bomb")]
    proc::fork_bomb_probe(abi);

    abi.write(b"[VSBENCH] side=");
    abi.write(SIDE);
    abi.write(b" done\n");
}

#[cfg(feature = "azos")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // riscv64: the rate the kernel publishes for the `time` CSR. x86_64: the TSC against the vDSO's ns clock, as on Linux.
    // arch-only: aarch64's counter states its own rate (bench_core::counter_hz).
    #[cfg(not(target_arch = "aarch64"))]
    {
        let hz = if bench_core::RATE_PUBLISHED {
            Some(azos_libsys::vdso_counter_hz()).filter(|&hz| hz != 0)
        } else {
            bench_core::calibrate_counter(azos_libsys::vdso_now_ns)
        };
        if !counter_rate(&abi_azos::AzosAbi, hz) { azos_libsys::exit(1); }
    }
    run(&abi_azos::AzosAbi);
    azos_libsys::exit(0);
}

/// Naked `_start` because the original `sp` is required. The kernel passes `argc`, `argv`, `envp` and the auxiliary vector on the stack. An ordinary `extern "C"` prologue moves `sp` before the first Rust line, so the auxiliary-vector walk would read the wrong place.
#[cfg(feature = "linux")]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn _start() -> ! {
    #[cfg(target_arch = "riscv64")]
    core::arch::naked_asm!("mv a0, sp", "j {0}", sym linux_main);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("mov x0, sp", "b {0}", sym linux_main);
    // x86_64: Linux enters with rsp 16-byte aligned. `call` after the `and` leaves it as System V expects at a function's entry (a `jmp` would not).
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {0}", "ud2", sym linux_main);
}

#[cfg(feature = "linux")]
extern "C" fn linux_main(sp: usize) -> ! {
    // Started by the `spawn+wait` lane as its exit-at-once child.
    if abi_linux::init_args(sp) {
        abi_linux::exit(0);
    }
    // Resolve the vDSO before measuring, while the initial stack is still intact.
    abi_linux::vdso_init(sp);
    // The counter against CLOCK_MONOTONIC through the trap: Linux tells a program neither rate.
    // arch-only: aarch64's counter states its own rate (bench_core::counter_hz).
    #[cfg(not(target_arch = "aarch64"))]
    if !counter_rate(&abi_linux::LinuxAbi, bench_core::calibrate_counter(
                     || <abi_linux::LinuxAbi as Vdso>::clock_syscall(&abi_linux::LinuxAbi))) {
        abi_linux::drain_console();
        abi_linux::exit(1);
    }
    run(&abi_linux::LinuxAbi);
    abi_linux::drain_console();
    abi_linux::exit(0)
}

/// `[VSBENCH] counter-hz = N`, the scale of every lane: about 1,000,000,000 on x86_64 under QEMU `-icount shift=0`, the
/// machine's timebase on riscv64. Refuses the run without a rate.
// arch-only: aarch64's counter states its own rate (bench_core::counter_hz).
#[cfg(not(target_arch = "aarch64"))]
fn counter_rate(abi: &impl Abi, hz: Option<u64>) -> bool {
    let Some(hz) = hz else {
        abi.write(b"[VSBENCH] counter-hz: REFUSED (no rate published, or the ns clock does not advance)\n");
        return false;
    };
    bench_core::set_counter_hz(hz);
    abi.write(b"[VSBENCH] counter-hz = ");
    put_u(abi, hz);
    abi.write(b"\n");
    true
}

#[cfg(any(feature = "azos", feature = "linux"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
