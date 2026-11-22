// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Record-format versions, one rule per surface, from `azos_abi::version`.
//! A reader takes every minor of its own major. An unknown kind or value stays
//! a raw number, and bytes past what the reader knows are skipped. An unknown
//! item that would carry trust or authority is refused: unknown narrows, and
//! never widens. A different major is refused by name.

pub use azos_abi::version::{FormatError, Version};
