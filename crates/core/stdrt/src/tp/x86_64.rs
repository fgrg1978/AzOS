// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The FS base. Reading it takes `rdfsbase` (`HWCAP_X86_FSGSBASE`): without the bit this layer neither writes nor reads it.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicU8, Ordering};

use azos_abi::vdso::{HWCAP_X86_FSGSBASE, VDSO_HWCAP_OFFSET};

use crate::time::page_u32;

fn fsgsbase() -> bool {
    static SEEN: AtomicU8 = AtomicU8::new(0);
    match SEEN.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            // The bit is in the word's low half. The kernel writes the word before any task runs.
            let on = page_u32(0) == crate::pure::VDSO_MAGIC && u64::from(page_u32(VDSO_HWCAP_OFFSET)) & HWCAP_X86_FSGSBASE != 0;
            SEEN.store(if on { 1 } else { 2 }, Ordering::Relaxed);
            on
        }
    }
}

impl super::Tp {
    #[inline(always)]
    pub(crate) fn read() -> Option<usize> {
        if !fsgsbase() {
            return None;
        }
        let v: usize;
        // SAFETY: `rdfsbase rax`, spelled in bytes so the assembler needs no feature; the bit says CR4.FSGSBASE is set.
        unsafe { core::arch::asm!(".byte 0xf3, 0x48, 0x0f, 0xae, 0xc0", out("rax") v, options(nomem, nostack)) };
        Some(v)
    }

    pub(crate) fn write(v: usize) -> bool {
        use azos_abi::invoke::{DOMAIN_SELF, DOMAIN_SET_THREAD_POINTER};
        // SAFETY: a register nothing else in this image uses (no `PT_TLS`).
        fsgsbase() && unsafe { crate::sys::invoke(DOMAIN_SELF.to_word(), DOMAIN_SET_THREAD_POINTER, [v as u64, 0, 0, 0]) }.0 == 0
    }
}
