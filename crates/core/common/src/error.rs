// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    OutOfMemory,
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
    QuotaRefused,
}

pub type KResult<T> = Result<T, KernelError>;
