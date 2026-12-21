// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A line below `LOG_LEVEL` is compiled out: arguments are not evaluated, but they still type-check.
//! `kerr!` leaves the system worse. `kwarn!` is a handled refusal or a degraded mode. `kconsole!` is printed at every level.

use core::fmt;

/// Linux `KERN_*` numbers. `kprintln!` logs at [`INFO`](level::INFO).
pub mod level {
    pub const ERR: usize = 3;
    pub const WARN: usize = 4;
    pub const INFO: usize = 6;
    pub const DEBUG: usize = 7;
}

/// `CONFIG_LOG_LEVEL`: 3, 4, 6, or 7.
pub const LOG_LEVEL: usize = azos_limits::LOG_LEVEL;

/// One console line and one kernel-log record.
pub type LogFn = fn(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool);
/// Console output that is not a log line.
pub type PrintFn = fn(args: fmt::Arguments<'_>, newline: bool);
/// Writes only if the lock is free. An interrupt must not wait.
pub type TryPrintFn = fn(args: fmt::Arguments<'_>);
/// Halt path: bypasses ring-3 ownership. Returns whether deferred lines went out.
pub type BypassFn = fn() -> bool;

// The console checks its definitions against these types (`azos_console::uart`).
extern "Rust" {
    fn azos_console_log(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool);
    fn azos_console_print(args: fmt::Arguments<'_>, newline: bool);
    fn azos_console_try_print(args: fmt::Arguments<'_>);
    fn azos_console_bypass_for_halt() -> bool;
}

#[inline(always)]
pub fn log(level: usize, module: &'static str, args: fmt::Arguments<'_>, newline: bool) {
    // SAFETY: defined once, by `azos_console`, with the `LogFn` signature.
    unsafe { azos_console_log(level, module, args, newline) }
}

#[inline(always)]
pub fn print(args: fmt::Arguments<'_>, newline: bool) {
    // SAFETY: defined once, by `azos_console`, with the `PrintFn` signature.
    unsafe { azos_console_print(args, newline) }
}

#[inline(always)]
pub fn try_print(args: fmt::Arguments<'_>) {
    // SAFETY: defined once, by `azos_console`, with the `TryPrintFn` signature.
    unsafe { azos_console_try_print(args) }
}

/// First call on a halt path (`[FATAL]`, the panic handler).
#[inline(always)]
pub fn bypass_for_halt() -> bool {
    // SAFETY: defined once, by `azos_console`, with the `BypassFn` signature.
    unsafe { azos_console_bypass_for_halt() }
}

/// Compiled out when `$lvl` is above this build's [`LOG_LEVEL`].
#[doc(hidden)]
#[macro_export]
macro_rules! __klog {
    ($lvl:expr, $nl:expr, $($arg:tt)*) => {{
        if const { $crate::log::LOG_LEVEL >= $lvl } {
            $crate::log::log($lvl, module_path!(), format_args!($($arg)*), $nl);
        }
    }};
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::INFO, false, $($arg)*) };
}

#[macro_export]
macro_rules! kprintln {
    () => { $crate::__klog!($crate::log::level::INFO, false, "\n") };
    ($($arg:tt)*) => { $crate::__klog!($crate::log::level::INFO, true, $($arg)*) };
}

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
