// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! quinn-proto is linked without a crypto feature and its transport types are built here. A handshake needs `quinn_proto::crypto::{ClientConfig, ServerConfig, Session}` and `HmacKey`, which ship only behind the `ring` and `aws-lc-rs` features (this tree does not build them), so the adaptor over rustls' `quic` module and the rustcrypto provider belongs to the QUIC front, not this probe.

pub fn config_summary() -> u64 {
    let mut t = quinn_proto::TransportConfig::default();
    t.max_concurrent_bidi_streams(quinn_proto::VarInt::from_u32(8));
    let cid = quinn_proto::ConnectionId::new(&[0xA2; 8]);
    u64::from(quinn_proto::VarInt::from_u32(8)) + cid.len() as u64
}
