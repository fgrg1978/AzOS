// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The per-ISA tables of the ring-3 rewrite ([`crate::rewrite_text`]), public
//! so the host tests can check each rule against hand-assembled encodings.

pub mod aarch64;
pub mod riscv64;
