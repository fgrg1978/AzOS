// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `.az` driver modules loaded into ring 0 (Kconfig `AZ_MODULES_KERNEL`,
//! placement `d`): the kernel's side of `azos_azmod::ring0::Ring0`.
//!
//! The module verifies as in ring 3 (`module_ops::verify_az_kernel`: module
//! key, key role, rollback floor) and a driver a safety decision reads is
//! refused by name. It runs in a slot of the pool `azos_mm::vmm` reserved
//! at boot, written while read-write, then sealed read-execute. Its kit
//! imports become direct branches to the functions below, the kit's kernel
//! backend over the kernel's own drivers: no table, no trait object.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_azmod::binding::SLOTS;
use azos_azmod::ring0::{Kernel, Ring0};
use azos_azmod::{Host, Refusal};
use azos_records::{kprintln, kwarn};
use azos_drvkit::az::{grant, place, Grant};

/// The ISA a module of this kernel is built for: its own images'.
pub(crate) const ISA: azos_azmod::Isa = match azos_azmod::Isa::of_machine(<azos_arch::ArchImpl as azos_arch::ArchPlatform>::ELF_MACHINE) {
    Some(isa) => isa,
    None => panic!("a kernel ISA the module loader does not know"),
};

/// The build defences this kernel was built with, which a ring-0 module
/// must have too: tools/build/kconfig_to_cargo.py's `cfi_rustflags` and
/// `x86_mitigation_rustflags` read the same choices.
const HARDENING: u8 = {
    use azos_arch_api::isa::{aarch64, x86_64, ExtPolicy};
    use azos_drvkit::az::hardening::{INDIRECT_THUNK, LANDING_PADS, RETURN_SIGNED};
    const fn bit(on: bool, b: u8) -> u8 {
        if on { b } else { 0 }
    }
    match ISA {
        azos_azmod::Isa::Aarch64 => bit(aarch64::BTI.allowed(), LANDING_PADS) | bit(aarch64::PAUTH.allowed(), RETURN_SIGNED),
        azos_azmod::Isa::X86_64 => {
            bit(x86_64::CET_IBT.allowed(), LANDING_PADS) | bit(matches!(x86_64::MIT_SPECTRE_V2, ExtPolicy::Probe), INDIRECT_THUNK)
        }
        azos_azmod::Isa::Riscv64 => 0,
    }
};

/// The handle of the one I2C device a ring-0 module is granted.
const I2C_HANDLE: u32 = 1;
/// The granted device `(bus << 8 | address) + 1`, 0 while none is.
static I2C_GRANT: AtomicU32 = AtomicU32::new(0);
/// The clock just after the first register read that succeeded since
/// [`stamp_clear`], ns.
static FIRST_READ_NS: AtomicU64 = AtomicU64::new(0);

/// Reserve the pool: boot, once, before the secondaries.
pub(crate) fn init_pool() {
    match azos_mm::vmm::kmod_pool_init(azos_limits::AZ_KMOD_POOL_KIB * 1024) {
        Some((va, len)) => kprintln!("[AZ] ring-0 module pool {:#x}+{:#x}", va, len),
        None => kwarn!("[AZ] no ring-0 module pool: no module loads into the kernel"),
    }
}

fn clock_ns() -> u64 {
    use azos_time::{now, TIMER_FREQ};
    azos_abi::time::ticks_to_ns(now(), TIMER_FREQ)
}

/// The device of a live I2C grant.
fn granted(dev: u32) -> Option<(u8, u8)> {
    match I2C_GRANT.load(Ordering::Acquire) {
        0 => None,
        g if dev == I2C_HANDLE => Some((((g - 1) >> 8) as u8, (g - 1) as u8)),
        _ => None,
    }
}

extern "C" fn kit_i2c_write(dev: u32, data: *const u8, len: usize) -> bool {
    let Some((bus, addr)) = granted(dev) else { return false };
    // SAFETY: the module passes a live slice of `len` bytes (the kit contract).
    let d = unsafe { core::slice::from_raw_parts(data, len) };
    azos_drv_bus::i2c::i2c_write(bus, addr, d) == 0
}

extern "C" fn kit_i2c_read(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool {
    let Some((bus, addr)) = granted(dev) else { return false };
    // SAFETY: the module passes a live exclusive slice of `len` bytes.
    let b = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let ok = azos_drv_bus::i2c::i2c_read(bus, addr, reg, b) == len as i32;
    if ok {
        let _ = FIRST_READ_NS.compare_exchange(0, clock_ns(), Ordering::Relaxed, Ordering::Relaxed);
    }
    ok
}

extern "C" fn kit_now_us() -> u64 {
    clock_ns() / 1000
}

extern "C" fn kit_log(msg: *const u8, len: usize) {
    // SAFETY: the module passes a live slice of `len` bytes.
    let m = unsafe { core::slice::from_raw_parts(msg, len.min(160)) };
    kprintln!("[AZ] module: {}", core::str::from_utf8(m).unwrap_or("?"));
}

/// The module's panic. Its grant is gone at once; the task that called it
/// ends, and its supervisor's restart finds the pool reset ([`reset`]).
extern "C" fn kit_abort(code: u32) -> ! {
    I2C_GRANT.store(0, Ordering::Release);
    kwarn!("[AZ] ring-0 module aborted ({}): its grant is revoked, its host ends", code);
    azos_sched::task_exit_with_code(10 + (code % 10) as i32)
}

extern "C" {
    fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn memmove(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn memset(d: *mut u8, c: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

/// Forget the first-read stamp before a sample.
pub(crate) fn stamp_clear() {
    FIRST_READ_NS.store(0, Ordering::Relaxed);
}

/// The first-read stamp of the sample just taken (0: no read succeeded).
pub(crate) fn stamp() -> u64 {
    FIRST_READ_NS.load(Ordering::Relaxed)
}

/// Every page of the pool read-write, not executable and zeroed, and no
/// grant live: what a host finds when it starts, also after one that ended
/// inside its module.
pub(crate) fn reset() -> bool {
    I2C_GRANT.store(0, Ordering::Release);
    let Some((va, len)) = azos_mm::vmm::kmod_pool() else { return false };
    if !azos_mm::vmm::kmod_set_exec(va, va + len, false) {
        return false;
    }
    // SAFETY: the whole pool, read-write after the call above; no module of
    // it runs (the one host of the pool is the caller).
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, len) };
    true
}

/// The kernel as a ring-0 module host, for the module granted the I2C
/// device `i2c` (`(bus, address)`).
pub(crate) struct KernelSide {
    i2c: (u8, u8),
    sealed: [Option<(u64, u64)>; SLOTS],
}

impl KernelSide {
    pub(crate) const fn new(i2c: (u8, u8)) -> Self {
        KernelSide { i2c, sealed: [None; SLOTS] }
    }

    fn overlaps_sealed(&self, at: u64, len: u64) -> bool {
        self.sealed.iter().flatten().any(|&(s, n)| at < s + n && s < at + len)
    }
}

fn in_pool(at: u64, len: u64) -> bool {
    azos_mm::vmm::kmod_pool()
        .is_some_and(|(va, n)| at >= va as u64 && at.checked_add(len).is_some_and(|e| e <= (va + n) as u64))
}

impl Kernel for KernelSide {
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Result<u32, Refusal> {
        let epoch = azos_syscall::module_ops::verify_az_kernel(file, name)?;
        // A driver a safety decision reads is linked into the kernel and never
        // loaded, whatever its note says: judged by the signed name, which
        // the verdict made equal to the file's.
        let stem = name.strip_suffix(azos_azmod::SUFFIX).and_then(|s| core::str::from_utf8(s).ok());
        if stem.is_none_or(azos_topology::placement::safety_read) {
            kwarn!("[AZ] ring-0 load REFUSED: {} is read by a safety decision", stem.unwrap_or("?"));
            return Err(Refusal::Placement(azos_drvkit::az::class::SAFETY_READ, place::STATIC));
        }
        Ok(epoch)
    }

    fn raise_floor(&mut self, name: &[u8], epoch: u32) -> bool {
        azos_syscall::module_ops::raise_az_floor(name, epoch)
    }

    fn slot(&mut self, slot: usize) -> Option<(u64, u64)> {
        let (va, len) = azos_mm::vmm::kmod_pool()?;
        let part = (len / SLOTS) & !(azos_arch::PAGE_SIZE - 1);
        (slot < SLOTS && part != 0).then(|| ((va + slot * part) as u64, part as u64))
    }

    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])> {
        let ok = in_pool(text.0, text.1) && in_pool(data.0, data.1) && text.0 + text.1 <= data.0;
        if !ok || self.overlaps_sealed(text.0, data.0 + data.1 - text.0) {
            return None;
        }
        // SAFETY: two disjoint ranges of the pool, read-write and not
        // executable (none overlaps a sealed text), that only this host
        // touches, for as long as the borrow of `self` lasts.
        unsafe {
            Some((
                core::slice::from_raw_parts_mut(text.0 as usize as *mut u8, text.1 as usize),
                core::slice::from_raw_parts_mut(data.0 as usize as *mut u8, data.1 as usize),
            ))
        }
    }

    fn seal(&mut self, at: u64, len: u64) -> bool {
        let Some(free) = self.sealed.iter().position(Option::is_none) else { return false };
        if !azos_mm::vmm::kmod_set_exec(at as usize, (at + len) as usize, true) {
            // A seal that stopped part-way leaves no page executable.
            let _ = azos_mm::vmm::kmod_set_exec(at as usize, (at + len) as usize, false);
            return false;
        }
        self.sealed[free] = Some((at, len));
        kprintln!("[AZ] ring-0 module text sealed RX: {:#x}+{:#x}", at, len);
        true
    }

    fn unseal(&mut self, at: u64, len: u64) {
        if azos_mm::vmm::kmod_set_exec(at as usize, (at + len) as usize, false) {
            if let Some(s) = self.sealed.iter_mut().find(|s| **s == Some((at, len))) {
                *s = None;
            }
        }
    }

    fn clear(&mut self, at: u64, len: u64) {
        if in_pool(at, len) && !self.overlaps_sealed(at, len) {
            // SAFETY: pool pages, read-write and not executable.
            unsafe { core::ptr::write_bytes(at as usize as *mut u8, 0, len as usize) };
        }
    }

    fn kit(&mut self, name: &[u8]) -> Option<u64> {
        let f: usize = match name {
            b"azk_i2c_write" => kit_i2c_write as *const () as usize,
            b"azk_i2c_read" => kit_i2c_read as *const () as usize,
            b"azk_now_us" => kit_now_us as *const () as usize,
            b"azk_log" => kit_log as *const () as usize,
            b"azk_abort" => kit_abort as *const () as usize,
            b"memcpy" => memcpy as *const () as usize,
            b"memmove" => memmove as *const () as usize,
            b"memset" => memset as *const () as usize,
            b"memcmp" => memcmp as *const () as usize,
            _ => return None,
        };
        Some(f as u64)
    }

    fn bind(&mut self, caps: u32, out: &mut [Grant; azos_azmod::GRANTS_MAX]) -> Option<usize> {
        if caps & !grant::I2C != 0 {
            return None;
        }
        I2C_GRANT.store(((self.i2c.0 as u32) << 8 | self.i2c.1 as u32) + 1, Ordering::Release);
        out[0] = Grant { kind: grant::I2C, handle: I2C_HANDLE };
        Some(1)
    }

    fn revoke(&mut self, caps: u32) {
        if caps & grant::I2C != 0 {
            I2C_GRANT.store(0, Ordering::Release);
        }
    }

    fn hardening(&self) -> u8 {
        HARDENING
    }

    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32 {
        // SAFETY: `addr` is the module's entry, a landing pad in text the
        // kernel sealed after it matched its signed record, with the
        // signature the kit documents.
        let entry: unsafe extern "C" fn(*const Grant, usize) -> i32 = unsafe { core::mem::transmute(addr as usize) };
        // SAFETY: the grants live for the call.
        unsafe { entry(grants.as_ptr(), grants.len()) }
    }
}

/// A ring-0 host of one module granted the I2C device `i2c`.
pub(crate) type KernelHost = Host<Ring0<KernelSide>>;

pub(crate) fn host(i2c: (u8, u8)) -> KernelHost {
    Host::new(
        Ring0::new(KernelSide::new(i2c)),
        ISA,
        place::KERNEL,
        grant::I2C,
        azos_syscall::module_window::AZ_WINDOW.base as u64,
        azos_syscall::module_window::AZ_WINDOW.size as u64,
        azos_arch::PAGE_SIZE as u64,
    )
}

/// All of the file at `path`, up to `max` bytes; `None` when absent or larger.
pub(crate) fn read_file(path: &[u8], max: usize) -> Option<alloc::vec::Vec<u8>> {
    let mut fds = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fds, path, azos_fs::O_RDONLY);
    if fd < 0 {
        return None;
    }
    let mut buf = alloc::vec::Vec::new();
    if buf.try_reserve_exact(max + 1).is_err() {
        azos_fs::vfs_close(&mut fds, fd);
        return None;
    }
    buf.resize(max + 1, 0);
    let mut n = 0;
    while n < buf.len() {
        let r = azos_fs::vfs_read(&mut fds, fd, buf[n..].as_mut_ptr(), buf.len() - n);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    azos_fs::vfs_close(&mut fds, fd);
    (n <= max).then(|| {
        buf.truncate(n);
        buf
    })
}

/// What a host is asked to do between two calls into its module.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Request {
    None,
    Replace,
    Unload,
}

static REQUEST: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Ask the ring-0 host to replace its module with the file now on the volume
/// (verified and prepared in the other slot while the old one runs), or to
/// unload it. Taken at the host's next period. Its one caller today is the
/// gate's drivers smoke; an administrator's surface is an IDL op still to add.
#[cfg(feature = "ring3-drv-smoke")]
pub(crate) fn request(r: Request) {
    REQUEST.store(r as u8, Ordering::Release);
}

/// The request pending, taken.
pub(crate) fn take_request() -> Request {
    match REQUEST.swap(0, Ordering::AcqRel) {
        1 => Request::Replace,
        2 => Request::Unload,
        _ => Request::None,
    }
}
