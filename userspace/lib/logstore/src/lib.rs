// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
pub mod wire;
pub mod stall;
pub mod store;

use azos_rings::region::record::Envelope;

const _: () = assert!(
    20 + 1 + 20 + 1 + 3 + 1 + 2 + 1 + wire::SECURITY_MODULE.len() + 1 + azos_seclog::text::MSG_MAX + 1 <= wire::LINE_MAX
);

/// Line of security record `env`, `payload` (timebase `hz`) into `out`; its length. Longer than a kernel log record's message: rendered whole, never cut.
pub fn security_line(env: &Envelope, payload: &[u8], hz: u64, out: &mut [u8]) -> usize {
    let mut m = [0u8; azos_seclog::text::MSG_MAX];
    let k = azos_seclog::text::render(env, payload, &mut m);
    wire::line_of(env.seq, env.ts, hz, env.cpu, wire::LEVEL_INFO, false, wire::SECURITY_MODULE, &m[..k], out)
}

/// Seam line at `seq`, `ts`: a reader of the security ring starts afresh (a new boot, or files that no longer match the ring).
pub fn seam_line(seq: u64, ts: u64, hz: u64, out: &mut [u8]) -> usize {
    let mut m = [0u8; 16];
    let k = azos_seclog::text::render_seam(&mut m);
    let r = wire::Record::make(seq, ts, wire::LEVEL_INFO, 0, 0, store::STORE_MODULE, &m[..k]);
    wire::line(&r, hz, out)
}
