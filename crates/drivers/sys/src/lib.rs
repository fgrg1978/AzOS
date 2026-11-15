// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! System devices every image needs: the console UART (`kprint!`/`kprintln!`,
//! deferred console lines, console input), the monotonic clock and timer
//! programming (`timebase`, `timer_arm`), the hardware watchdog, the WCET
//! instrumentation points, and the kernel-side proxy for ring-3 drivers.
//!
//! The console and the clock are one crate because each calls the other:
//! `uart` reads `timebase::now()` for its deadlines, and `timebase` asks
//! `uart::console_stranded()` before letting an idle hart sleep without a
//! poll timer.

#![no_std]

/// Is this the QEMU machine (Kconfig `BOARD_QEMU`, the `qemu` feature)? The one
/// place a driver may answer from a simulation: a sensor with no hardware
/// behind it reports what a test set, which a real board must never serve as
/// a measurement.
pub const ON_QEMU: bool = cfg!(feature = "qemu");

pub mod uart;

/// The structured kernel log: the ring `uart::kernel_log` pushes into and ring
/// 3 reads (`userspace/services/logd`, the toolbox's `log`).
pub mod klog;

/// Ring-3 console ownership and deferred kernel lines; see
/// `uart::console_write_ring3`.
pub mod console_defer;

// The one owner of console input.
pub mod console_rx;



/// The monotonic clock moved to `azos_time` (rank 1); this module keeps the old
/// path for the call sites not yet migrated, plus the one item that needs the
/// record layer.
pub mod timebase {
    pub use azos_time::*;

    /// The `flags` a record stamped now carries: [`azos_records::FLAG_CLOCK_UNCALIBRATED`]
    /// while [`now`] does not yet run at `TIMER_FREQ` (x86_64 before `timer_probe`).
    #[inline]
    pub fn stamp_flags() -> u8 {
        if azos_time::calibrated() { 0 } else { azos_records::FLAG_CLOCK_UNCALIBRATED }
    }
}

pub use azos_time::timer_arm;

/// `azos_drvkit::Irq` over a message-signalled vector.
pub mod kit_irq;

/// Rate limit for a console report (`printk_ratelimit`'s shape), with no
/// hardware in it (host-tested in `tests/host/drivers-tests`).
pub mod ratelimit;

/// The clock discipline (PLL/FLL on the wall clock's offset), with no hardware
/// in it (host-tested in `tests/host/drivers-tests`).
pub mod clockdisc;

impl ratelimit::RateLimit {
    /// [`check_at`](ratelimit::RateLimit::check_at) now, on this board's
    /// timebase.
    pub fn check(&self) -> Option<u32> {
        self.check_at(timebase::now(), timebase::TIMER_FREQ)
    }
}

// Re-export Uart at crate root: `wcet`'s interrupt-context report writes through
// `crate::Uart`. The kprint!/kprintln! macros go through `uart::kernel_log`.
pub use uart::Uart;

// Hardware watchdog timer (VF2 WDT-L, the SBSA and AMD FCH watchdogs the
// bus finds; the software watchdog alone elsewhere).
pub mod wdt;
// The register logic of the watchdogs `wdt` drives as found backends.
#[cfg(feature = "wdt-sbsa")]
pub mod wdt_sbsa;
#[cfg(feature = "wdt-sp5100")]
pub mod wdt_sp5100;

// F16: WCET (Worst-Case Execution Time) instrumentation — cycle-accurate
// timing using rdcycle CSR + atomic statistics per named measurement point.
pub mod wcet;
