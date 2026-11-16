// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The version of a record format and its reader's rule: `azos_abi::version`'s,
//! one for every surface. A reader decodes every minor of its own major, keeps
//! an unknown kind or value as its raw number and skips the bytes past what it
//! knows; an unknown item that would carry trust or authority is refused
//! (unknown narrows, never widens). Another major is refused by name.

pub use azos_abi::version::{FormatError, Version};
