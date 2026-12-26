// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    OutOfMemory,
    /// The Domain's own limit refused the charge. The machine may have memory free.
    Quota,
    /// Another step holds what was asked for. It can be had soon.
    Busy,
    InvalidArg,
    NotAligned,
    AlreadyMapped,
    NotMapped,
    NotFound,
    DoubleFree,
    CapacityFull,
    PermissionDenied,
    IoError,
    EncodeFailed,
}

pub type KResult<T> = Result<T, KernelError>;
