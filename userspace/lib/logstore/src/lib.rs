// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The files the kernel's record sinks keep, in one place: `logd` (the
//! kernel log, the decisions, the telemetry and the security records, in
//! `KLOGn.TXT`) and the reference auditor (the security records alone, in
//! `SECn.TXT`) write the same lines through the same store, so the
//! forensic verifier (`tools/forensic/seclog_verify`) reads either.
#![no_std]
#![forbid(unsafe_code)]

// The kernel's wire: the line format both ends share; this side writes and
// reads text, so the producer half is unused here.
#[allow(dead_code)]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
pub mod wire;
pub mod stall;
pub mod store;

use azos_rings::region::record::Envelope;

// A security record's line fits a line's room whole.
const _: () = assert!(
    20 + 1 + 20 + 1 + 3 + 1 + 2 + 1 + wire::SECURITY_MODULE.len() + 1 + azos_seclog::text::MSG_MAX + 1 <= wire::LINE_MAX
);

/// The line of security record `env`, `payload` (the timebase at `hz`) into
/// `out`; its length. Longer than a kernel log record's message: rendered
/// whole, never cut.
pub fn security_line(env: &Envelope, payload: &[u8], hz: u64, out: &mut [u8]) -> usize {
    let mut m = [0u8; azos_seclog::text::MSG_MAX];
    let k = azos_seclog::text::render(env, payload, &mut m);
    wire::line_of(env.seq, env.ts, hz, env.cpu, wire::LEVEL_INFO, false, wire::SECURITY_MODULE, &m[..k], out)
}

/// The seam line: a reader of the security ring starts afresh here (a new
/// boot, or files that no longer match the ring), at `seq`, `ts`.
pub fn seam_line(seq: u64, ts: u64, hz: u64, out: &mut [u8]) -> usize {
    let mut m = [0u8; 16];
    let k = azos_seclog::text::render_seam(&mut m);
    let r = wire::Record::make(seq, ts, wire::LEVEL_INFO, 0, 0, store::STORE_MODULE, &m[..k]);
    wire::line(&r, hz, out)
}
