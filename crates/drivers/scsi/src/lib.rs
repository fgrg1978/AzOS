// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SCSI over USB, Bulk-Only and Attached, including initiator and target wire formats.

#![no_std]
#![forbid(unsafe_code)]

pub mod bbb;
pub mod initiator;
pub mod target;
pub mod uas;
