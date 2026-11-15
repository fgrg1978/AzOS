// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The version of a record format, and the one rule every reader of one
//! applies to it: `azos_abi::version`'s, the same for every surface.
//!
//! A reader reads every minor of its own major. A newer minor adds at the
//! end: a field after the known ones, a kind, class or value with the next
//! unused number. The reader decodes what it knows, keeps an unknown kind or
//! value as its raw number, and skips the bytes past the length it knows
//! (reserved bytes are written zero and ignored). An unknown item that would
//! carry trust or authority is refused instead: unknown narrows, never
//! widens. A record of another major is refused before anything in it is
//! decoded, with a [`FormatError`] that names the surface and both versions.

pub use azos_abi::version::{FormatError, Version, ABI_V1};
