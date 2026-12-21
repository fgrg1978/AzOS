// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 syscall latency microbenchmark.
//!
//! Absolute numbers mean little under QEMU TCG; the differences between lanes show where the
//! time goes:
//!
//!   floor        `getpid()`                - trap in, dispatch, trap out; no capability, no copy.
//!   typed-hit    `sensor(IMU)` read        - + the v2 call on the `sensor` endpoint (capability
//!                                            resolved in the task's own table, served in place)
//!                                            + a 24-byte record copied out.
//!   typed-hit    `motor.speed(L,0)`        - + the register-form call on the `motor` endpoint
//!                                            (badge and right resolved, served in place); no copy.
//!   typed-miss   `sensor` read on handle 0 - + a handle naming an empty slot, refused as stale,
//!                                            + the bounded denial-record path.
//!
//! `typed-miss` minus `floor` is what a refused handle costs. Handles are looked up once,
//! before any batch, so no lane pays `cap_lookup`.
//!
//! One call is below the counter's resolution (`rdtime`, 100 ns/tick on QEMU virt), so
//! everything is measured in batches and divided; `scounteren = 0x7` in `trap_init` makes the
//! counter readable from U-mode.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

// The counter is read per ISA (`rdtime`, `scale_ticks`): an ISA with no branch stops the build.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("latbench: no counter for this ISA (riscv64, aarch64, x86_64)");

use azos_libsys as sys;
use sys::dev::{Ep, MotorCall, MotorClient, Regs, SensorCall, SensorClient};

/// Iterations per batch: enough that the 100 ns tick granularity is noise, few enough for TCG.
const N: u64 = 2000;

/// CLINT mtime frequency on QEMU virt (RISC-V); `scale_ticks` covers aarch64 and x86_64.
// arch-only: riscv64's fixed rate; the other ISAs read theirs (`counter_hz`).
#[cfg(target_arch = "riscv64")]
const TIMER_HZ: u64 = 10_000_000;

/// Counter ticks → nanoseconds, integer-only: `ticks * 1e9 / hz / iters`.
///
/// The frequency is per ISA: `TIMER_HZ` on RISC-V, `CNTFRQ_EL0` read at EL0 on aarch64 (1 GHz
/// under QEMU `-cpu max`; RISC-V's 10 MHz made every aarch64 figure 100x too high). x86_64 has
/// no architectural TSC rate ring 3 can read: its ticks are the kernel clock's (see `rdtime`),
/// at the rate the vDSO publishes.
#[inline(always)]
fn scale_ticks(ticks: u64, iters: u64) -> u64 {
    #[cfg(target_arch = "riscv64")]
    { ticks * (1_000_000_000 / TIMER_HZ) / iters }
    // u128: at 1 GHz, `ticks * 1e9` overflows u64 after ~18 s of ticks.
    #[cfg(not(target_arch = "riscv64"))]
    { (ticks as u128 * 1_000_000_000 / counter_hz().max(1) as u128 / iters.max(1) as u128) as u64 }
}

/// The rate of the counter `rdtime` reads.
// arch-only: riscv64 scales by its fixed TIMER_HZ instead.
#[cfg(target_arch = "aarch64")]
fn counter_hz() -> u64 {
    let hz: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack)) };
    hz
}
// arch-only: riscv64 scales by its fixed TIMER_HZ instead.
#[cfg(target_arch = "x86_64")]
fn counter_hz() -> u64 {
    sys::vdso_timebase_hz()
}

#[inline(always)]
fn rdtime() -> u64 {
    let t: u64;
    // aarch64 twin: `cntvct_el0`, the generic timer's virtual counter (see `read_time_csr` in libsys).
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("rdtime {}", out(reg) t, options(nomem, nostack)) };
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) t, options(nomem, nostack)) };
    // x86_64: the TSC converted to the kernel clock's ticks with the conversion the vDSO publishes,
    // which libsys's `uptime` reads in ring 3 (no trap while the counter is native).
    #[cfg(target_arch = "x86_64")]
    { t = sys::uptime() as u64; }
    t
}

fn print_u(mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if n == 0 { i -= 1; buf[i] = b'0'; }
    while n > 0 { i -= 1; buf[i] = b'0' + (n % 10) as u8; n /= 10; }
    sys::print(&buf[i..]);
}

/// Report one batch as nanoseconds per operation.
fn report(label: &[u8], ticks: u64) {
    // Ordered to avoid overflow and keep integer precision (no FPU in this binary).
    let ns_per_op = scale_ticks(ticks, N);
    sys::print(b"[LATBENCH] ");
    sys::print(label);
    sys::print(b" = ");
    print_u(ns_per_op);
    sys::print(b" ns/op  (");
    print_u(ticks);
    sys::print(b" ticks / ");
    print_u(N);
    sys::print(b" ops)\n");
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    sys::println(b"[LATBENCH] Starting - measuring ring-3 syscall latency");

    // The two capabilities the hit lanes resolve; a missing one ends the run before `DONE`.
    let imu_ep = sys::dev::lookup(sys::dev::key::SENSOR, sys::SENSOR_TYPE_IMU as u32);
    let left_ep = sys::dev::lookup(sys::dev::key::MOTOR, 0);
    let (Some(imu_ep), Some(left_ep)) = (imu_ep, left_ep) else {
        sys::println(b"[LATBENCH] FATAL no sensor.0 or motor.0 endpoint to resolve");
        sys::exit(1);
    };
    let imu_rd = SensorClient::new(Ep(imu_ep));
    let null_rd = SensorClient::new(Ep(0));
    let mut left = MotorClient::new(Regs(left_ep));

    // Warm up: first-touch page faults and I-cache misses are nobody's cost.
    for _ in 0..64 { let _ = sys::domain::self_id(); }

    let t0 = rdtime();
    for _ in 0..N { let _ = sys::domain::self_id(); }
    let floor = rdtime() - t0;
    report(b"floor      getpid()        ", floor);

    let mut imu = [0u8; 24];
    let t0 = rdtime();
    for _ in 0..N { if let Ok(o) = imu_rd.read() { o.value.copy_to(&mut imu); } }
    let hit_copy = rdtime() - t0;
    report(b"typed-hit  sensor(IMU)+copy", hit_copy);

    let t0 = rdtime();
    for _ in 0..N { let _ = left.speed(0); }
    let hit_motor = rdtime() - t0;
    report(b"typed-hit  motor(L,0)      ", hit_motor);

    // Handle 0 is `Cap::NULL`: a slot that holds nothing.
    let t0 = rdtime();
    for _ in 0..N { let _ = null_rd.read(); }
    let miss_typed = rdtime() - t0;
    report(b"typed-miss sensor(0)       ", miss_typed);

    // write() to stderr, which takes the same UART path as stdout but keeps the report lines on
    // fd 1 readable. Two sizes, because sys_write zeroes a fixed 4 KiB kernel stack buffer
    // whatever `count` is: if that dominates, 1 and 64 bytes cost about the same. Far fewer
    // iterations than the other batches (every one reaches the console; N=2000 x 64 bytes buried
    // the report under 128 KB), scaled back by `N / WN`.
    const WN: u64 = 100;
    let one = b"x";
    let t0 = rdtime();
    for _ in 0..WN { let _ = sys::console_write(2, one); }
    let w1 = (rdtime() - t0) * N / WN;   // normalise to the N-op scale
    report(b"write(2, 1 byte)           ", w1);

    let sixty4 = &[b'y'; 64];
    let t0 = rdtime();
    for _ in 0..WN { let _ = sys::console_write(2, sixty4); }
    let w64 = (rdtime() - t0) * N / WN;
    sys::print(b"\n");                    // close the filler line
    report(b"write(2, 64 bytes)         ", w64);

    // ── Deltas: the actual result ────────────────────────────────────────
    sys::println(b"[LATBENCH] ---- deltas vs floor ----");
    let d = |x: u64| -> u64 {
        if x > floor { scale_ticks(x - floor, N) } else { 0 }
    };
    sys::print(b"[LATBENCH] typed hit + 24B copy        = +");
    print_u(d(hit_copy));
    sys::print(b" ns\n[LATBENCH] typed hit, no copy          = +");
    print_u(d(hit_motor));
    sys::print(b" ns\n[LATBENCH] typed miss (stale handle)   = +");
    print_u(d(miss_typed));
    sys::println(b" ns");

    sys::print(b"[LATBENCH] write 1B vs floor           = +");
    print_u(d(w1));
    sys::print(b" ns\n[LATBENCH] write 64B vs floor          = +");
    print_u(d(w64));
    sys::println(b" ns");

    sys::println(b"[LATBENCH] DONE");
    sys::exit(0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::println(b"[LATBENCH] PANIC");
    sys::exit(2);
}
