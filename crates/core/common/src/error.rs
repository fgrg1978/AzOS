// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Kernel error. The syscall boundary returns it as a negative errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelError {
    /// No physical page, or no heap block.
    OutOfMemory,
    InvalidArg,
    /// The address is not page-aligned.
    NotAligned,
    AlreadyMapped,
    NotMapped,
    NotFound,
    DoubleFree,
    /// No room left. One case is the page-table metadata array.
    CapacityFull,
    PermissionDenied,
    IoError,
    /// `ArchApi::pte_make_leaf` rejected a PTE the kernel itself built
    /// (`mm::cow::handle_cow_fault` on a COW break). The faulting task did
    /// not cause it, so a log that blames the program for [`InvalidArg`]
    /// must not do that here. It is not [`IoError`] either, because nothing
    /// was I/O.
    EncodeFailed,
    /// The Domain limit refused memory the kernel spent for the task before
    /// the task could be asked (the slot words of an anonymous page's first
    /// touch). The task is at its limit. The pointer was fine.
    QuotaRefused,
}

pub type KResult<T> = Result<T, KernelError>;
