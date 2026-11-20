// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Leveled log macros (`kerr!`, `kwarn!`, `kinfo!` / `kprintln!` / `kprint!`,
//! `kdebug!`), each also a kernel-log record, and `kconsole!` / `kconsoleln!`
//! (shell output and the panic report; always printed). The console defines
//! the entry points. A line below `LOG_LEVEL` is compiled out: arguments are
//! not evaluated, but they still type-check.
//!
//! `kerr!` leaves the system worse. `kwarn!` is a handled refusal or a degraded mode.

use core::fmt;

/// Kernel log levels (Linux numbering).
pub mod level {
    /// `KERN_ERR`.
    pub const ERR: usize = 3;
    /// `KERN_WARNING`.
    pub const WARN: usize = 4;
    /// `KERN_INFO`: what a plain `kprintln!` logs at.
    pub const INFO: usize = 6;
    /// `KERN_DEBUG`.
    pub const DEBUG: usize = 7;
}

/// This build's log level (`CONFIG_LOG_LEVEL`: 3, 4, 6, or 7).
pub const LOG_LEVEL: usize = azos_limits::LOG_LEVEL;

/// Log-line entry: the bytes on the console and one kernel-log record.
pub type LogFn = fn(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool);
/// The console's entry for output that is not a log line.
pub type PrintFn = fn(args: fmt::Arguments<'_>, newline: bool);
/// Entry for a context that must not wait (an interrupt): writes only if the lock is free.
pub type TryPrintFn = fn(args: fmt::Arguments<'_>);
/// Halt path: kernel output bypasses ring-3 ownership. Returns whether deferred lines went out.
pub type BypassFn = fn() -> bool;

// The console checks its definitions against these types (`azos_console::uart`).
extern "Rust" {
    fn azos_console_log(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool);
    fn azos_console_print(args: fmt::Arguments<'_>, newline: bool);
    fn azos_console_try_print(args: fmt::Arguments<'_>);
    fn azos_console_bypass_for_halt() -> bool;
}

/// One log line: what the leveled macros expand to.
#[inline(always)]
pub fn log(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool) {
    // SAFETY: defined once, by `azos_console`, with the `LogFn` signature.
    unsafe { azos_console_log(level, module, args, newline) }
}

/// Output that is not a log line: what `kconsole!` expands to.
#[inline(always)]
pub fn print(args: fmt::Arguments<'_>, newline: bool) {
    // SAFETY: defined once, by `azos_console`, with the `PrintFn` signature.
    unsafe { azos_console_print(args, newline) }
}

/// `args` on the console if its lock is free now, else nothing.
#[inline(always)]
pub fn try_print(args: fmt::Arguments<'_>) {
    // SAFETY: defined once, by `azos_console`, with the `TryPrintFn` signature.
    unsafe { azos_console_try_print(args) }
}

/// A halt path's first call (`[FATAL]` sites, the panic handler).
#[inline(always)]
pub fn bypass_for_halt() -> bool {
    // SAFETY: defined once, by `azos_console`, with the `BypassFn` signature.
    unsafe { azos_console_bypass_for_halt() }
}

/// One kernel log line at `$lvl`, compiled out below the build's level.
#[doc(hidden)]
#[macro_export]
macro_rules! __klog {
    ($lvl:expr, $nl:expr, $($arg:tt)*) => {{
        if const { $crate::log::LOG_LEVEL >= $lvl } {
            $crate::log::log($lvl, module_path!(), format_args!($($arg)*), $nl);
        }
    }};
}

/// One kernel line at info level, no newline.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::INFO, false, $($arg)*) };
}

/// Print formatted output to the console with newline (SMP-safe), at info level.
#[macro_export]
macro_rules! kprintln {
    () => { $crate::__klog!($crate::log::level::INFO, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::INFO, true, $($arg)*) };
}

/// A kernel log line at err level (see the level guide in [`log`](crate::log)).
#[macro_export]
macro_rules! kerr {
    () => { $crate::__klog!($crate::log::level::ERR, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::ERR, true, $($arg)*) };
}

#[macro_export]
macro_rules! kwarn {
    () => { $crate::__klog!($crate::log::level::WARN, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::WARN, true, $($arg)*) };
}

/// A kernel log line at info level (same as `kprintln!`).
#[macro_export]
macro_rules! kinfo {
    () => { $crate::__klog!($crate::log::level::INFO, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::INFO, true, $($arg)*) };
}

#[macro_export]
macro_rules! kdebug {
    () => { $crate::__klog!($crate::log::level::DEBUG, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::DEBUG, true, $($arg)*) };
}

/// Console output that is not a log line, no newline. Printed at every level.
#[macro_export]
macro_rules! kconsole {
    ($($arg:tt)*) => {{
        $crate::log::print(format_args!($($arg)*), false);
    }};
}

#[macro_export]
macro_rules! kconsoleln {
    () => { $crate::kconsole!("\n") };
    ($($arg:tt)*) => {{
        $crate::log::print(format_args!($($arg)*), true);
    }};
}
