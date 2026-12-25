// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shadow of `a` in the RAM map is `shadow_va + (a - ram_va) / 8`. `0` is fully accessible, `1..=7` the first bytes only, top bit set is poison ([`REDZONE`] `0xfa`, [`FREED`] `0xfd`). Only the linear RAM map is checked. Hooks return until [`init`] has zeroed the shadow.
//! The heap guard poisons red zones while a block is live and the whole block in quarantine. Stacks, globals and frames are not poisoned.
//! A hook calls nothing. `core` is sanitized too, and LLVM will not inline an instrumented function into one with the sanitizer off, so an atomic load or `Ord::min` reenters the hook. State is `static mut`.

#![allow(static_mut_refs, reason = "a hook calls nothing, so its state is a plain static mut")]

pub const REDZONE: u8 = 0xfa;
pub const FREED: u8 = 0xfd;

static mut READY: bool = false;
static mut RAM_VA: usize = 0;
static mut RAM_LEN: usize = 0;
static mut SHADOW_VA: usize = 0;
/// The report's own accesses are not checked.
static mut REPORTING: bool = false;
static mut EXPECTING: usize = 0;
static mut COUNT: usize = 0;
static mut LAST_ADDR: usize = 0;
static mut LAST_SIZE: usize = 0;
static mut LAST_WRITE: bool = false;
static mut LAST_SHADOW: u8 = 0;

pub const fn shadow_bytes(ram_len: usize) -> usize {
    ram_len / 8
}

/// # Safety
/// `[ram_va, ram_va + ram_len)` is the linear map. `shadow_va` covers [`shadow_bytes`] bytes, mapped, writable, and only the sanitizer's.
#[sanitize(address = "off")]
pub unsafe fn init(ram_va: usize, ram_len: usize, shadow_va: usize) {
    unsafe {
        let n = shadow_bytes(ram_len);
        let mut i = 0;
        while i < n {
            *((shadow_va + i) as *mut u8) = 0;
            i += 1;
        }
        RAM_VA = ram_va;
        RAM_LEN = ram_len;
        SHADOW_VA = shadow_va;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        READY = true;
    }
}

/// `None` when no free run is big enough: the kernel then runs unchecked.
pub fn boot() -> Option<usize> {
    let (pa, len) = crate::pmm::managed_range();
    let n = shadow_bytes(len);
    let at = crate::pmm::first_free_run(n)?;
    crate::pmm::reserve_range(at, n);
    crate::vmm::note_kernel_span(at, at + n);
    unsafe { init(crate::addr::phys_to_virt(pa), len, crate::addr::phys_to_virt(at)) };
    Some(n)
}

#[sanitize(address = "off")]
pub fn poison(addr: usize, len: usize, val: u8) {
    unsafe {
        if !READY || addr < RAM_VA || addr - RAM_VA >= RAM_LEN {
            return;
        }
        let mut s = SHADOW_VA + ((addr - RAM_VA) >> 3);
        let end = s + (len >> 3);
        while s < end {
            *(s as *mut u8) = val;
            s += 1;
        }
    }
}

/// A partial last granule keeps its trailing bytes inaccessible. `addr` is 8-aligned.
#[sanitize(address = "off")]
pub fn unpoison(addr: usize, size: usize) {
    unsafe {
        if !READY || addr < RAM_VA || addr - RAM_VA >= RAM_LEN {
            return;
        }
        let mut s = SHADOW_VA + ((addr - RAM_VA) >> 3);
        let end = s + (size >> 3);
        while s < end {
            *(s as *mut u8) = 0;
            s += 1;
        }
        if size & 7 != 0 {
            *(s as *mut u8) = (size & 7) as u8;
        }
    }
}

#[cold]
#[inline(never)]
#[sanitize(address = "off")]
fn report(addr: usize, size: usize, write: bool, shadow: u8) {
    unsafe {
        REPORTING = true;
        if core::ptr::read_volatile(core::ptr::addr_of!(EXPECTING)) != 0 {
            use core::ptr::{addr_of_mut, write_volatile as wr};
            wr(addr_of_mut!(COUNT), COUNT + 1);
            wr(addr_of_mut!(LAST_ADDR), addr);
            wr(addr_of_mut!(LAST_SIZE), size);
            wr(addr_of_mut!(LAST_WRITE), write);
            wr(addr_of_mut!(LAST_SHADOW), shadow);
            REPORTING = false;
            return;
        }
    }
    let what = match shadow {
        FREED => "use after free",
        REDZONE => "heap buffer overflow or underflow (red zone)",
        _ => "out of bounds",
    };
    panic!("KASAN: {} in a {} of size {} at {:#x} (shadow {:#04x})",
        what, if write { "write" } else { "read" }, size, addr, shadow);
}

#[sanitize(address = "off")]
fn check(addr: usize, size: usize, write: bool) {
    unsafe {
        if !READY || REPORTING || addr < RAM_VA || size > RAM_LEN {
            return;
        }
        let ram = RAM_VA;
        let len = RAM_LEN;
        if addr - ram >= len {
            return;
        }
        let end = addr + size;
        let mut g = addr & !7;
        while g < end {
            let off = g - ram;
            if off >= len {
                return;
            }
            let v = *((SHADOW_VA + (off >> 3)) as *const u8);
            if v != 0 {
                let hi = if end < g + 8 { end - g } else { 8 };
                // 1..=7: only the first `v` bytes of the granule may be touched.
                if (v as i8) < 0 || hi > v as usize {
                    report(addr, size, write, v);
                    return;
                }
            }
            g += 8;
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Finding {
    pub count: usize,
    /// Last refusal: address, size, write, shadow byte.
    pub addr: usize,
    pub size: usize,
    pub write: bool,
    pub shadow: u8,
}

/// Counts findings instead of panicking. Writes are volatile: instrumentation runs after the optimizer, which sees no reader and would drop them.
pub fn expect<R>(f: impl FnOnce() -> R) -> (R, Finding) {
    use core::ptr::{addr_of, addr_of_mut, read_volatile as rd, write_volatile as wr};
    unsafe {
        let before = rd(addr_of!(COUNT));
        wr(addr_of_mut!(EXPECTING), rd(addr_of!(EXPECTING)) + 1);
        let r = f();
        wr(addr_of_mut!(EXPECTING), rd(addr_of!(EXPECTING)) - 1);
        let fnd = Finding {
            count: rd(addr_of!(COUNT)) - before,
            addr: rd(addr_of!(LAST_ADDR)),
            size: rd(addr_of!(LAST_SIZE)),
            write: rd(addr_of!(LAST_WRITE)),
            shadow: rd(addr_of!(LAST_SHADOW)),
        };
        (r, fnd)
    }
}

macro_rules! hooks {
    ($($load:ident $store:ident $loadn:ident $storen:ident $n:expr;)*) => {$(
        #[no_mangle]
        #[sanitize(address = "off")]
        pub extern "C" fn $load(addr: usize) { check(addr, $n, false) }
        #[no_mangle]
        #[sanitize(address = "off")]
        pub extern "C" fn $store(addr: usize) { check(addr, $n, true) }
        #[no_mangle]
        #[sanitize(address = "off")]
        pub extern "C" fn $loadn(addr: usize) { check(addr, $n, false) }
        #[no_mangle]
        #[sanitize(address = "off")]
        pub extern "C" fn $storen(addr: usize) { check(addr, $n, true) }
    )*};
}

hooks! {
    __asan_load1 __asan_store1 __asan_load1_noabort __asan_store1_noabort 1;
    __asan_load2 __asan_store2 __asan_load2_noabort __asan_store2_noabort 2;
    __asan_load4 __asan_store4 __asan_load4_noabort __asan_store4_noabort 4;
    __asan_load8 __asan_store8 __asan_load8_noabort __asan_store8_noabort 8;
    __asan_load16 __asan_store16 __asan_load16_noabort __asan_store16_noabort 16;
}

#[no_mangle]
#[sanitize(address = "off")]
pub extern "C" fn __asan_loadN(addr: usize, size: usize) {
    check(addr, size, false)
}
#[no_mangle]
#[sanitize(address = "off")]
pub extern "C" fn __asan_storeN(addr: usize, size: usize) {
    check(addr, size, true)
}
#[no_mangle]
#[sanitize(address = "off")]
pub extern "C" fn __asan_loadN_noabort(addr: usize, size: usize) {
    check(addr, size, false)
}
#[no_mangle]
#[sanitize(address = "off")]
pub extern "C" fn __asan_storeN_noabort(addr: usize, size: usize) {
    check(addr, size, true)
}
#[no_mangle]
#[sanitize(address = "off")]
pub extern "C" fn __asan_handle_no_return() {}
