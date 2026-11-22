// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Structured kernel log. Each `kerr!`, `kwarn!`, `kinfo!`, `kdebug!` and
//! `kprintln!` line is a `{ts, level, module, msg}` record in the
//! `azos_records` kernel-log ring. Ring 3 maps that ring and reads it.
//!
//! [`uart::kernel_log`](crate::uart::kernel_log) pushes the record, then
//! prints the same bytes. A durable sink reads the record instead of the
//! console bytes. `userspace/services/logd` drains this ring, the decision
//! ring and the telemetry ring into a file under its directory grant
//! (Kconfig `LOGD_*`). The toolbox `log` reads the file. Payload and text
//! layout are [`wire`]. The early ring and the boot handover live in
//! `azos_records::attach`.

pub mod wire;

/// True when Kconfig `KLOG` keeps the log.
pub const ENABLED: bool = azos_limits::KLOG;

const _: () = assert!(wire::PAYLOAD_BYTES == azos_records::KLOG_PAYLOAD);

/// Hart id stored on every record. Display only.
#[inline]
pub fn cpu_tag() -> u8 {
    use azos_arch::Cpu;
    // percpu-hint: the cpu tag of a record: display only
    azos_arch::ARCH.hart_id() as u8
}

/// Record one kernel line. `msg` is the formatted line without its newline.
/// `partial` means the line had none (a `kprint!` fragment). `truncated`
/// means formatting stopped at the console's pre-format buffer.
#[inline]
pub fn record(level: usize, module: &'static str, msg: &[u8], partial: bool, truncated: bool) {
    if !ENABLED {
        return;
    }
    let Some(w) = azos_records::writer(azos_records::SOURCE_KLOG) else { return };
    let mut flags = 0;
    if partial {
        flags |= wire::FLAG_PARTIAL;
    }
    if truncated {
        flags |= wire::FLAG_TRUNC;
    }
    let (len, flags) = wire::encoded(msg, flags | stamp_flags());
    let h = azos_records::Head {
        ts: azos_time::now(),
        clock: azos_records::CLOCK_TIMEBASE,
        kind: level as u16,
        len,
        cpu: cpu_tag(),
        flags,
    };
    let fill = |p: &mut azos_records::Payload| {
        wire::encode(module, msg, 0, |off, b| p.bytes(off, b));
    };
    if STALE_CANARY.load(core::sync::atomic::Ordering::Relaxed) {
        STALE_CANARY.store(false, core::sync::atomic::Ordering::Relaxed);
        w.publish_stale(&h, fill);
    } else {
        w.publish(&h, fill);
    }
}

/// Gate canary `canary=record-stale`: the first line after the boot's
/// handover to the shared region is written under a stale sequence, which
/// every reader must drop (and `logd` counts). Armed after the handover, so
/// how many lines the boot printed before it cannot push it out.
static STALE_CANARY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STALE_ASKED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Ask for the `record-stale` canary (the kernel, at boot, from the command line).
pub fn set_stale_canary() {
    STALE_ASKED.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// The handover is done: arm the canary if it was asked for.
pub fn arm_stale_canary() {
    if STALE_ASKED.load(core::sync::atomic::Ordering::Relaxed) {
        STALE_CANARY.store(true, core::sync::atomic::Ordering::Relaxed);
    }
}

/// [`azos_records::FLAG_CLOCK_UNCALIBRATED`] while [`azos_time::now`] is not
/// running at `TIMER_FREQ` (x86_64, before `timer_probe`).
#[inline]
pub fn stamp_flags() -> u8 {
    if azos_time::calibrated() { 0 } else { azos_records::FLAG_CLOCK_UNCALIBRATED }
}
