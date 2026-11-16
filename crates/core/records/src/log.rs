// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's text output as every layer writes it: `kprintln!`, `kerr!`,
//! `kwarn!`, `kinfo!`, `kdebug!`, `kprint!` (log lines, each also a kernel-log
//! record) and `kconsole!`/`kconsoleln!` (output that is not a log line). A
//! caller names no driver: the console (`azos_console`) defines the four
//! entry points below under their link names, and an image without it does
//! not link. Cost: the level test is a `const`, and a line is one direct call
//! to the console, the call a caller of the console made before; no hook load,
//! no vtable, no lock or copy here.
//!
//! Which macro a line takes:
//! - `kerr!`: something failed or was refused and the system is worse for
//!   it (a fault that kills a task, a boot self-check that failed, a driver
//!   given up on, a halting refusal).
//! - `kwarn!`: a security refusal or a safety event the system handled
//!   (a capability or seccomp denial, a verification failure, an e-stop,
//!   a watchdog stop), or a degraded mode.
//! - `kinfo!` / `kprintln!` / `kprint!`: progress and status.
//! - `kdebug!`: diagnostics for a developer.
//! - `kconsole!` / `kconsoleln!`: not a log line. Output a person asked for
//!   (the shell's commands) and the panic report: always printed.
//!
//! A line below the build's level (Kconfig `LOG_LEVEL`) is compiled out: its
//! code and its call are not in the image and its arguments are not
//! evaluated. The arguments still type-check, so a variable read only by a
//! compiled-out line raises no unused warning at any level.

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

/// This build's log level (`CONFIG_LOG_LEVEL`; `azos_limits`' build script
/// refuses any value but 3, 4, 6 or 7).
pub const LOG_LEVEL: usize = azos_limits::LOG_LEVEL;

/// The console's log-line entry: the line's bytes on the console and one
/// kernel-log record of `level` from `module`.
pub type LogFn = fn(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool);
/// The console's entry for output that is not a log line.
pub type PrintFn = fn(args: fmt::Arguments<'_>, newline: bool);
/// The console's entry for a context that must not wait for the console
/// lock (an interrupt handler): written only if the lock is free now.
pub type TryPrintFn = fn(args: fmt::Arguments<'_>);
/// The console's entry for a halt path: kernel output bypasses ring-3
/// ownership from now on; returns whether the deferred lines went out.
pub type BypassFn = fn() -> bool;

// The console checks its definitions against the types above
// (`azos_console::uart`), so the declarations and the definitions agree.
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

/// A halt path's first call (`[FATAL]` sites, the panic handler, a debug
/// probe about to panic).
#[inline(always)]
pub fn bypass_for_halt() -> bool {
    // SAFETY: defined once, by `azos_console`, with the `BypassFn` signature.
    unsafe { azos_console_bypass_for_halt() }
}

/// One kernel log line at `$lvl`, or nothing when the build's level is
/// below it. Use the named macros.
#[doc(hidden)]
#[macro_export]
macro_rules! __klog {
    ($lvl:expr, $nl:expr, $($arg:tt)*) => {{
        if const { $crate::log::LOG_LEVEL >= $lvl } {
            $crate::log::log($lvl, module_path!(), format_args!($($arg)*), $nl);
        }
    }};
}

/// Print formatted output to the console (SMP-safe), no newline, at info
/// level: one kernel line.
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

/// A kernel log line at warn level.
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

/// A kernel log line at debug level.
#[macro_export]
macro_rules! kdebug {
    () => { $crate::__klog!($crate::log::level::DEBUG, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::DEBUG, true, $($arg)*) };
}

/// Console output that is not a log line, no newline: printed at every
/// level (the shell's command output, the panic report).
#[macro_export]
macro_rules! kconsole {
    ($($arg:tt)*) => {{
        $crate::log::print(format_args!($($arg)*), false);
    }};
}

/// [`kconsole!`] with a newline.
#[macro_export]
macro_rules! kconsoleln {
    () => { $crate::kconsole!("\n") };
    ($($arg:tt)*) => {{
        $crate::log::print(format_args!($($arg)*), true);
    }};
}
