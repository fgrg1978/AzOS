// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 port space: `in` and `out` of 1, 2 or 4 bytes. The caller holds the range's `IoPorts`; a port the kernel did not
//! open faults with #GP, the task's fault.

/// One `in` of 1, 2 or 4 `bytes` (any other size reads 4).
#[inline]
pub(super) fn read(port: u16, bytes: u8) -> Option<u32> {
    let v: u32;
    // SAFETY: a port read; the kernel opened the range or the CPU refuses the port.
    unsafe {
        match bytes {
            1 => {
                let b: u8;
                core::arch::asm!("in al, dx", in("dx") port, out("al") b, options(nomem, nostack, preserves_flags));
                v = u32::from(b);
            }
            2 => core::arch::asm!("in ax, dx", "movzx eax, ax", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)),
            _ => core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)),
        }
    }
    Some(v)
}

/// One `out` of the low `bytes` of `v` (any other size writes 4).
#[inline]
pub(super) fn write(port: u16, bytes: u8, v: u32) {
    // SAFETY: a port write; as `read`.
    unsafe {
        match bytes {
            1 => core::arch::asm!("out dx, al", in("dx") port, in("al") v as u8, options(nomem, nostack, preserves_flags)),
            2 => core::arch::asm!("out dx, ax", in("dx") port, in("ax") v as u16, options(nomem, nostack, preserves_flags)),
            _ => core::arch::asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags)),
        }
    }
}
