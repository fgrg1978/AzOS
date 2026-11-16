// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The host of `INA219.AZ` (feature `az`, Kconfig
//! `DRV_INA219_PLACEMENT_MODULE`): the chip logic is the signed module, loaded
//! from the boot volume through `azos_azmod::Host`, and [`Chip`] calls its
//! class exports (`azos_devif::powermon::module`) where the linked host calls
//! `Ina219`. The module reaches the chip only through the kit functions
//! below, over the one I2C endpoint this task's row grants.

use crate::CapBus;
use azos_azmod::{Host, Platform, Refusal};
use azos_devif::powermon::{module as class, PowerStats};
use azos_devif::{outcome, Out, Sample};
use azos_drvkit::az::{grant, place, Grant};
use azos_libsys as sys;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::board::POWER_DATA_SIZE;

const PATH: &[u8] = b"/fat/INA219.AZ\0";
const NAME: &[u8] = b"INA219.AZ";
/// The module file buffer: the topology row's budget for it.
const FILE_MAX: usize = 32 * 1024;
const PAGE: u64 = 1 << azos_limits::PAGE_SHIFT;
/// The handle the module's I2C grant carries: this host serves one device.
const I2C_HANDLE: u32 = 1;

// The compile target, not Kconfig: one configuration can build every ISA's images.
#[cfg(target_arch = "riscv64")]
const ISA: azos_lx_loader::Isa = azos_lx_loader::Isa::Riscv64;
#[cfg(target_arch = "aarch64")]
const ISA: azos_lx_loader::Isa = azos_lx_loader::Isa::Aarch64;
#[cfg(target_arch = "x86_64")]
const ISA: azos_lx_loader::Isa = azos_lx_loader::Isa::X86_64;
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("ina_drv: a .az module host needs its ISA's relocation set");

/// The bus a module call is made with: set for the length of one call into
/// the module, which runs on the caller's thread under the caller's lock.
static BUS: AtomicPtr<CapBus> = AtomicPtr::new(core::ptr::null_mut());

fn on_bus<R>(f: impl FnOnce(&mut CapBus) -> R) -> Option<R> {
    let p = BUS.load(Ordering::Acquire);
    // SAFETY: non-null only inside `Chip::call`, which holds the `&mut
    // CapBus` it stored for as long as the module runs.
    (!p.is_null()).then(|| f(unsafe { &mut *p }))
}

#[no_mangle]
extern "C" fn azk_i2c_write(dev: u32, data: *const u8, len: usize) -> bool {
    // SAFETY: the module passes a live slice of `len` bytes.
    let d = unsafe { core::slice::from_raw_parts(data, len) };
    dev == I2C_HANDLE && on_bus(|b| crate::Bus::write(b, d)).unwrap_or(false)
}

#[no_mangle]
extern "C" fn azk_i2c_read(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool {
    // SAFETY: the module passes a live exclusive slice of `len` bytes.
    let b = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    dev == I2C_HANDLE && on_bus(|bus| crate::Bus::read(bus, reg, b)).unwrap_or(false)
}

#[no_mangle]
extern "C" fn azk_now_us() -> u64 {
    sys::vdso_now_ns() / 1000
}

#[no_mangle]
extern "C" fn azk_log(msg: *const u8, len: usize) {
    // SAFETY: the module passes a live slice of `len` bytes.
    sys::println(unsafe { core::slice::from_raw_parts(msg, len) });
}

#[no_mangle]
extern "C" fn azk_abort(code: u32) -> ! {
    sys::println(b"[inadrv] INA219.AZ aborted");
    sys::exit(10 + code as i32 % 10);
}

extern "C" {
    fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn memmove(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn memset(d: *mut u8, c: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

/// This process as the module's host.
pub struct Proc;

impl Platform for Proc {
    fn verify(&mut self, file: &[u8], name: &[u8]) -> Option<u64> {
        let t = sys::module_verify(file, name);
        (t > 0).then_some(t as u64)
    }
    fn map(&mut self, at: u64, len: u64) -> bool {
        NonNull::new(at as usize as *mut u8)
            .is_some_and(|p| sys::mem::map_anon_at(p, len as usize, sys::Prot::READ_WRITE, sys::MapFlags::NONE) == Ok(p))
    }
    fn regions(&mut self, text: (u64, u64), data: (u64, u64)) -> Option<(&mut [u8], &mut [u8])> {
        // SAFETY: both were mapped read-write by `map` at these exact
        // addresses, are disjoint (text below data) and stay mapped until
        // `unmap`; nothing else in this process refers to them.
        unsafe {
            Some((
                core::slice::from_raw_parts_mut(text.0 as usize as *mut u8, text.1 as usize),
                core::slice::from_raw_parts_mut(data.0 as usize as *mut u8, data.1 as usize),
            ))
        }
    }
    fn map_x(&mut self, token: u64, at: u64, len: u64) -> bool {
        sys::module_map_x(token, at, len) == 0
    }
    fn unmap(&mut self, at: u64, len: u64) {
        if let Some(p) = NonNull::new(at as usize as *mut u8) {
            let _ = sys::mem::unmap_anon(p, len as usize);
        }
    }
    fn kit(&mut self, name: &[u8]) -> Option<u64> {
        let f: usize = match name {
            b"azk_i2c_write" => azk_i2c_write as *const () as usize,
            b"azk_i2c_read" => azk_i2c_read as *const () as usize,
            b"azk_now_us" => azk_now_us as *const () as usize,
            b"azk_log" => azk_log as *const () as usize,
            b"azk_abort" => azk_abort as *const () as usize,
            b"memcpy" => memcpy as *const () as usize,
            b"memmove" => memmove as *const () as usize,
            b"memset" => memset as *const () as usize,
            b"memcmp" => memcmp as *const () as usize,
            _ => return None,
        };
        Some(f as u64)
    }
    fn bind(&mut self, caps: u32, out: &mut [Grant; 4]) -> Option<usize> {
        if caps & !grant::I2C != 0 {
            return None;
        }
        out[0] = Grant { kind: grant::I2C, handle: I2C_HANDLE };
        Some(1)
    }
    fn revoke(&mut self, _caps: u32) {
        BUS.store(core::ptr::null_mut(), Ordering::Release);
    }
    fn enter(&mut self, addr: u64, grants: &[Grant]) -> i32 {
        // SAFETY: `addr` is the module's entry, in text the kernel made
        // executable, with the signature the kit's table documents.
        let entry: unsafe extern "C" fn(*const Grant, usize) -> i32 = unsafe { core::mem::transmute(addr as usize) };
        // SAFETY: the grants live for the call.
        unsafe { entry(grants.as_ptr(), grants.len()) }
    }
}

/// The module as the sampling loop and the endpoint thread use the chip.
pub struct Chip {
    host: Host<Proc>,
    stats: [u64; 4],
}

static FILE: crate::Static<[u8; FILE_MAX]> = crate::Static::new([0; FILE_MAX]);

impl Chip {
    /// Load `INA219.AZ` and enter it with the I2C grant over `bus`.
    pub fn load(bus: &mut CapBus) -> Result<Chip, Refusal> {
        // SAFETY: only `load` touches the buffer, once, from the main thread.
        let file = unsafe { &mut *FILE.get() };
        let len = read_file(PATH, file).ok_or(Refusal::Unsigned)?;
        let base = azos_limits::LX_MODULE_WINDOW_BASE as u64;
        let size = azos_limits::LX_MODULE_WINDOW_SIZE as u64;
        let mut chip = Chip { host: Host::new(Proc, ISA, place::RING3, grant::I2C, base, size, PAGE), stats: [0; 4] };
        BUS.store(bus, Ordering::Release);
        let r = chip.host.load(&file[..len], NAME, &class::EXPORTS).map(|_| ());
        BUS.store(core::ptr::null_mut(), Ordering::Release);
        r?;
        chip.refresh();
        Ok(chip)
    }

    fn export(&self, i: usize) -> usize {
        // A loaded module has every class export (the load refused it otherwise).
        self.host.running().and_then(|r| r.export(i)).unwrap_or(0) as usize
    }

    fn call<R>(&mut self, bus: &mut CapBus, f: impl FnOnce(&Self) -> R) -> R {
        BUS.store(bus, Ordering::Release);
        let r = f(self);
        BUS.store(core::ptr::null_mut(), Ordering::Release);
        r
    }

    fn refresh(&mut self) {
        let mut w = [0u64; 4];
        // SAFETY: the class export `azmod_stats` writes four words.
        let stats: unsafe extern "C" fn(*mut u64) = unsafe { core::mem::transmute(self.export(3)) };
        // SAFETY: as above.
        unsafe { stats(w.as_mut_ptr()) };
        self.stats = w;
    }

    pub fn init(&mut self, bus: &mut CapBus) -> bool {
        // SAFETY: the class export `azmod_init`.
        let init: extern "C" fn() -> bool = unsafe { core::mem::transmute(self.export(0)) };
        let ok = self.call(bus, |_| init());
        self.refresh();
        ok
    }

    pub fn poll(&mut self, bus: &mut CapBus, t_us: u64) {
        // SAFETY: the class export `azmod_poll`.
        let poll: extern "C" fn(u64) = unsafe { core::mem::transmute(self.export(1)) };
        self.call(bus, |_| poll(t_us));
        self.refresh();
    }

    pub fn is_initialized(&self) -> bool {
        self.stats[2] != 0
    }

    pub fn sample_count(&self) -> u32 {
        self.stats[0] as u32
    }

    /// `PowerMon::read` of the last sample, stamped `acq_ns`.
    pub fn read(&self, acq_ns: u64) -> Out<Sample> {
        let mut rec = [0u8; POWER_DATA_SIZE];
        // SAFETY: the class export `azmod_read` writes at most `len` bytes.
        let read: unsafe extern "C" fn(*mut u8, usize) -> usize = unsafe { core::mem::transmute(self.export(2)) };
        // SAFETY: as above.
        if unsafe { read(rec.as_mut_ptr(), rec.len()) } != POWER_DATA_SIZE {
            return Out::err(outcome::NOT_READY);
        }
        Out::ok(Sample::new(&rec, 0, acq_ns))
    }

    /// `PowerMon::stats`.
    pub fn power_stats(&self) -> Out<PowerStats> {
        let w = self.stats;
        Out::ok(PowerStats { samples: w[0] as u32, failures: w[1] as u32, configured: w[2] != 0, charge_ma_us: w[3] })
    }
}

fn read_file(path: &[u8], buf: &mut [u8]) -> Option<usize> {
    let file = sys::fs::open_root(path, sys::OpenFlags::READ).ok()?;
    let mut n = 0;
    while n < buf.len() {
        let Ok(r @ 1..) = sys::fs::read(file.as_ref(), &mut buf[n..]) else { break };
        n += r;
    }
    Some(n)
}
