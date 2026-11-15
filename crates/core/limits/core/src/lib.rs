// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

include!(concat!(env!("OUT_DIR"), "/generated.rs"));

#[path = "../../src/nospec.rs"]
pub mod nospec;
