// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! CR0.TS stays clear. A first-use #NM leaks the previous task's registers (LazyFP, CVE-2018-3665).
//! State is saved at the switch and restored before ring 3. The kernel is soft-float, so it never touches the registers itself.

use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub const LEGACY_BYTES: usize = 512;
pub const XSAVE_HEADER_BYTES: usize = 64;
const FCW_OFFSET: usize = 0;
const MXCSR_OFFSET: usize = 24;
pub const FCW_INIT: u16 = 0x037F;
/// Reset MXCSR: every SIMD exception masked, round to nearest.
pub const MXCSR_INIT: u32 = 0x1F80;
/// XSAVE wants 64. FXSAVE wants 16.
pub const AREA_ALIGN: usize = 64;
pub const XCR0_X87: u64 = 1 << 0;
pub const XCR0_SSE: u64 = 1 << 1;
pub const XCR0_AVX: u64 = 1 << 2;
/// Opmask, ZMM_Hi256 and Hi16_ZMM, enabled together and only with AVX.
pub const XCR0_AVX512: u64 = (1 << 5) | (1 << 6) | (1 << 7);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SaveMode {
    Fxsave = 0,
    Xsave = 1,
    /// Skips components in their init state, or unmodified since this area's last XRSTOR.
    Xsaveopt = 2,
}

static MODE: AtomicU8 = AtomicU8::new(SaveMode::Fxsave as u8);
static XCR0: AtomicU64 = AtomicU64::new(XCR0_X87 | XCR0_SSE);
static AREA_BYTES: AtomicUsize = AtomicUsize::new(LEGACY_BYTES);

/// What Kconfig lets ring 3 have: `n` for `X86_XSAVE`, `X86_AVX` or `X86_AVX512F` drops that state and all above it. Zero is FXSAVE.
pub const fn allowed_xcr0(xsave: bool, avx: bool, avx512f: bool) -> u64 {
    if !xsave {
        return 0;
    }
    let base = XCR0_X87 | XCR0_SSE;
    match (avx, avx512f) {
        (false, _) => base,
        (true, false) => base | XCR0_AVX,
        (true, true) => base | XCR0_AVX | XCR0_AVX512,
    }
}

pub fn choose_xcr0(supported: u64, max_area: usize, mut size_of: impl FnMut(u64) -> usize) -> Option<(u64, usize)> {
    let base = XCR0_X87 | XCR0_SSE;
    if supported & base != base {
        return None;
    }
    let mut candidates = [base; 3];
    if supported & XCR0_AVX != 0 {
        candidates[1] = base | XCR0_AVX;
        candidates[0] = if supported & XCR0_AVX512 == XCR0_AVX512 {
            base | XCR0_AVX | XCR0_AVX512
        } else {
            candidates[1]
        };
    }
    candidates.into_iter().map(|m| (m, size_of(m))).find(|&(_, size)| size <= max_area)
}

/// A zero header means every component is in its init state.
pub fn init_area(area: &mut [u8]) {
    area.fill(0);
    area[FCW_OFFSET..FCW_OFFSET + 2].copy_from_slice(&FCW_INIT.to_le_bytes());
    area[MXCSR_OFFSET..MXCSR_OFFSET + 4].copy_from_slice(&MXCSR_INIT.to_le_bytes());
}

pub fn mode() -> SaveMode {
    match MODE.load(Ordering::Relaxed) {
        2 => SaveMode::Xsaveopt,
        1 => SaveMode::Xsave,
        _ => SaveMode::Fxsave,
    }
}

pub fn xcr0() -> u64 {
    XCR0.load(Ordering::Relaxed)
}

pub fn area_bytes() -> usize {
    AREA_BYTES.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpuInitError {
    AreaTooSmall { needed: usize, max: usize },
}

#[cfg(target_arch = "x86_64")]
fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    // CPUID is unprivileged and side-effect free (a safe intrinsic).
    let r = core::arch::x86_64::__cpuid_count(leaf, sub);
    (r.eax, r.ebx, r.ecx, r.edx)
}

#[cfg(target_arch = "x86_64")]
fn xsetbv(xcr0: u64) {
    // SAFETY: CPL0 with CR4.OSXSAVE set. `xcr0` passed `choose_xcr0` (x87|SSE always, AVX-512 only with AVX).
    unsafe {
        core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") xcr0 as u32, in("edx") (xcr0 >> 32) as u32,
            options(nomem, nostack, preserves_flags));
    }
}

/// The size of the state this CPU has enabled, which tells the sets of [`choose_xcr0`] apart. What a secondary must share with the boot CPU.
#[cfg(target_arch = "x86_64")]
pub fn enabled_bytes_this_cpu() -> usize {
    const CPUID1_ECX_OSXSAVE: u32 = 1 << 27;
    if cpuid(1, 0).2 & CPUID1_ECX_OSXSAVE == 0 {
        return LEGACY_BYTES;
    }
    cpuid(0xD, 0).1 as usize
}

/// Every CPU runs this and sets its own registers. The choice of the `boot` CPU is the system's: a CPU that differs is refused later and must not have changed it.
/// `allowed` is [`allowed_xcr0`].
#[cfg(target_arch = "x86_64")]
pub fn init_cpu(max_area: usize, allowed: u64, use_xsaveopt: bool, boot: bool) -> Result<SaveMode, FpuInitError> {
    const CR0_MP: u64 = 1 << 1;
    const CR0_EM: u64 = 1 << 2;
    const CR0_TS: u64 = 1 << 3;
    const CR0_NE: u64 = 1 << 5;
    const CR4_OSFXSR: u64 = 1 << 9;
    const CR4_OSXMMEXCPT: u64 = 1 << 10;
    const CR4_OSXSAVE: u64 = 1 << 18;
    const CPUID1_ECX_XSAVE: u32 = 1 << 26;
    const CPUIDD1_EAX_XSAVEOPT: u32 = 1 << 0;

    let needed = LEGACY_BYTES + XSAVE_HEADER_BYTES;
    if max_area < needed {
        return Err(FpuInitError::AreaTooSmall { needed, max: max_area });
    }
    let has_xsave = allowed != 0 && cpuid(1, 0).2 & CPUID1_ECX_XSAVE != 0;
    let publish = |mode: SaveMode, mask: u64, bytes: usize| {
        if boot {
            XCR0.store(mask, Ordering::Relaxed);
            AREA_BYTES.store(bytes, Ordering::Relaxed);
            MODE.store(mode as u8, Ordering::Relaxed);
        }
    };
    // SAFETY: CPL0 updates that only enable FP/SSE for ring 3. The kernel is soft-float and executes neither.
    unsafe {
        let mut cr0: u64;
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 | CR0_MP | CR0_NE) & !(CR0_EM | CR0_TS);
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        // Firmware may leave OSXSAVE set: ring 3 would reach registers FXSAVE does not keep apart.
        cr4 = (cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT) & !CR4_OSXSAVE;
        if has_xsave {
            cr4 |= CR4_OSXSAVE;
        }
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        core::arch::asm!("fninit", options(nomem, nostack));
    }
    if !has_xsave {
        publish(SaveMode::Fxsave, XCR0_X87 | XCR0_SSE, LEGACY_BYTES);
        return Ok(SaveMode::Fxsave);
    }
    let (eax, _, _, edx) = cpuid(0xD, 0);
    let supported = ((edx as u64) << 32) | eax as u64;
    // CPUID.(0xD,0):EBX is the area size for the XCR0 currently set.
    let chosen = choose_xcr0(supported & allowed, max_area, |m| {
        xsetbv(m);
        cpuid(0xD, 0).1 as usize
    });
    let Some((mask, bytes)) = chosen else {
        xsetbv(XCR0_X87 | XCR0_SSE);
        return Err(FpuInitError::AreaTooSmall { needed: cpuid(0xD, 0).1 as usize, max: max_area });
    };
    xsetbv(mask);
    let mode = if use_xsaveopt && cpuid(0xD, 1).0 & CPUIDD1_EAX_XSAVEOPT != 0 {
        SaveMode::Xsaveopt
    } else {
        SaveMode::Xsave
    };
    publish(mode, mask, bytes);
    Ok(mode)
}

/// # Safety
/// `area` must be a 64-byte-aligned area of at least [`area_bytes`] bytes,
/// owned by the caller with interrupts masked.
pub unsafe fn save_eager(area: *mut u8) {
    #[cfg(target_arch = "x86_64")]
    {
        let m = xcr0();
        // SAFETY: per the caller.
        unsafe {
            match mode() {
                SaveMode::Xsaveopt => core::arch::asm!("xsaveopt64 [{}]", in(reg) area,
                    in("eax") m as u32, in("edx") (m >> 32) as u32, options(nostack, preserves_flags)),
                SaveMode::Xsave => core::arch::asm!("xsave64 [{}]", in(reg) area,
                    in("eax") m as u32, in("edx") (m >> 32) as u32, options(nostack, preserves_flags)),
                SaveMode::Fxsave => core::arch::asm!("fxsave64 [{}]", in(reg) area,
                    options(nostack, preserves_flags)),
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = area;
        todo!("x86_64: fp::save_eager: XSAVEOPT / XSAVE / FXSAVE")
    }
}

/// # Safety
/// `area` must hold a state [`save_eager`] wrote, or [`init_area`]'s, with
/// the alignment and size [`save_eager`] requires.
pub unsafe fn restore_eager(area: *const u8) {
    #[cfg(target_arch = "x86_64")]
    {
        let m = xcr0();
        // SAFETY: per the caller.
        unsafe {
            match mode() {
                SaveMode::Xsaveopt | SaveMode::Xsave => core::arch::asm!("xrstor64 [{}]", in(reg) area,
                    in("eax") m as u32, in("edx") (m >> 32) as u32, options(readonly, nostack, preserves_flags)),
                SaveMode::Fxsave => core::arch::asm!("fxrstor64 [{}]", in(reg) area,
                    options(readonly, nostack, preserves_flags)),
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = area;
        todo!("x86_64: fp::restore_eager: XRSTOR / FXRSTOR")
    }
}
