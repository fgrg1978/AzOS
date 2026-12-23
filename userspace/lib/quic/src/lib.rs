// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! QUIC (RFC 9000) in ring 3: vendored quinn-proto (no crypto feature) over `std::net::UdpSocket`, so the parser stays out of the process that holds the lend rights on the exported endpoints.
//! On `*-unknown-azos`, the std programs that link it provide `getrandom`'s entropy hooks. This library defines none.
#![forbid(unsafe_code)]

pub mod crypto;
pub mod identity;
pub mod pump;
pub mod relay;
pub mod suite;

pub use azos_tls::pq;
pub use identity::Identity;
pub use pump::{Event, Pump, Role, Sender, Settings, FRAME_MAX};
