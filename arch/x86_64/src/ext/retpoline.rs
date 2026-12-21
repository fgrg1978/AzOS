// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Retpoline for `__x86_indirect_thunk_r11`. Patched once to `jmp *%r11` when the CPU has eIBRS or AutoIBRS.
//! A runtime test in front of that `jmp` is what the retpoline exists to stop. The boot map is still RWX there.

use super::mitigations::{thunk_patch, ThunkMode, THUNK_BYTES};

core::arch::global_asm!(
    ".pushsection .text.__x86_indirect_thunk_r11, \"ax\", @progbits",
    ".balign 32",
    ".globl __x86_indirect_thunk_r11",
    ".type __x86_indirect_thunk_r11, @function",
    "__x86_indirect_thunk_r11:",
    "    call 3f",
    "2:  pause",
    "    lfence",
    "    jmp 2b",
    "3:  movq %r11, (%rsp)",
    "    ret",
    // `0xcc` is int3, padded out to THUNK_BYTES so a short patch cannot fall through.
    "    .fill {n} - (. - __x86_indirect_thunk_r11), 1, 0xcc",
    ".size __x86_indirect_thunk_r11, . - __x86_indirect_thunk_r11",
    ".popsection",
    n = const THUNK_BYTES,
    options(att_syntax),
);

unsafe extern "C" {
    static __x86_indirect_thunk_r11: u8;
}

/// Write `mode` over the thunk. True when those bytes read back.
///
/// # Safety
/// Boot CPU, once, before the text is read-only and before any other CPU runs. Interrupts are off, so nothing is inside the thunk.
pub unsafe fn set_mode(mode: ThunkMode) -> bool {
    let Some(new) = thunk_patch(mode) else { return true };
    let at = (&raw const __x86_indirect_thunk_r11) as *mut u8;
    for (i, &b) in new.iter().enumerate() {
        // SAFETY: the thunk's own THUNK_BYTES, writable before W^X (the caller).
        unsafe { at.add(i).write_volatile(b) };
    }
    // Self-modified code: `cpuid` serialises this CPU before the first indirect call.
    let _ = core::arch::x86_64::__cpuid(0);
    // SAFETY: as above.
    new.iter().enumerate().all(|(i, &b)| unsafe { at.add(i).read_volatile() } == b)
}
