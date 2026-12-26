// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a crate without unsafe code cannot ask of `azos_stdrt`; the tests are in `tests/`.
//!
//! A registry writes to the blocks its allocator hands it, so the caller answers for the pair:
//!
//! ```compile_fail,E0133
//! #![forbid(unsafe_code)]
//! let _ = azos_stdrt::tls::Registry::new(|_, _| 8 as *mut u8, |_, _| ());
//! ```
//!
//! The control: the same call, in a crate that may answer for it.
//!
//! ```
//! // SAFETY: no block is ever asked for.
//! let r = unsafe { azos_stdrt::tls::Registry::new(|_, _| core::ptr::null_mut(), |_, _| ()) };
//! assert!(!r.knows(0x1000));
//! ```
#![forbid(unsafe_code)]
