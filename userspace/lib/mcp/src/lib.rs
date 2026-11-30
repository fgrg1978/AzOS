// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! JSON-RPC codec for one message or batch, with no dependency and no downloaded code. Transport, tools and session state belong to the daemon.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod json;
pub mod jsonrpc;
pub mod mcp;
