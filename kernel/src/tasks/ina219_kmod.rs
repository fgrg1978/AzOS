// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The INA219 as the signed module `INA219.AZ` loaded into ring 0 (Kconfig
//! `DRV_INA219_PLACEMENT_KMODULE`): the in-kernel host's loop
//! (`ina219_host.rs`) over the module's class exports instead of the linked
//! chip logic. The kernel API reads what it publishes
//! (`azos_drv_sensor::ina219::kernel_host::publish_module`).
//!
//! Between two samples the host takes a request ([`crate::az_ring0::request`]):
//! a replace verifies and prepares the file now on the volume in the other
//! slot while the old module runs, and keeps the old one on any refusal; an
//! unload takes the grant back, makes the text not executable and zeroes the
//! module's slot.

use crate::az_ring0::{self, KernelHost, Request};
use azos_devif::powermon::{module as class, PowerStats, RECORD_BYTES};
use azos_drv_sensor::ina219::kernel_host::{publish_module, ModuleSample, SAMPLE_PERIOD_TICKS};
use azos_drv_sys::{kprintln, kwarn};
use azos_drv_sys::timebase::now;

const PATH: &[u8] = b"/fat/INA219.AZ";
const NAME: &[u8] = b"INA219.AZ";
/// The largest module file the host reads.
const FILE_MAX: usize = 64 * 1024;

fn load(host: &mut KernelHost, replace: bool) -> bool {
    let Some(file) = az_ring0::read_file(PATH, FILE_MAX) else {
        kwarn!("[INA219] ring-0 module: no {} (or larger than {} bytes)", core::str::from_utf8(PATH).unwrap_or("?"), FILE_MAX);
        return false;
    };
    let r = if replace { host.replace(&file, NAME, &class::EXPORTS) } else { host.load(&file, NAME, &class::EXPORTS) };
    match r {
        Ok(m) => {
            kprintln!("[INA219] ring-0 module loaded: slot {} text {:#x}+{:#x}", m.slot, m.text.0, m.text.1);
            true
        }
        Err(e) => {
            kwarn!("[INA219] ring-0 module REFUSED: {:?}", e);
            false
        }
    }
}

/// One sample through the module's exports, published: the chip's
/// configuration first while it has not accepted it, as the linked host does.
fn sample(host: &KernelHost, t: u64, tid: u32) {
    let Some(m) = host.running() else { return };
    let (Some(init), Some(poll), Some(read), Some(stats)) = (m.export(0), m.export(1), m.export(2), m.export(3)) else { return };
    // SAFETY: the class exports of a module the kernel admitted and sealed,
    // each a landing pad with the signature `azos_devif::powermon::module`
    // documents; this task is the module's only caller.
    let (init, poll, read, stats): (extern "C" fn() -> bool, extern "C" fn(u64), unsafe extern "C" fn(*mut u8, usize) -> usize, unsafe extern "C" fn(*mut u64)) = unsafe {
        (core::mem::transmute(init as usize), core::mem::transmute(poll as usize), core::mem::transmute(read as usize), core::mem::transmute(stats as usize))
    };
    let mut w = [0u64; 4];
    // SAFETY: `azmod_stats` writes four words.
    unsafe { stats(w.as_mut_ptr()) };
    if w[2] == 0 {
        init();
    }
    az_ring0::stamp_clear();
    poll(azos_abi::time::ticks_to_ns(t, azos_drv_sys::timebase::TIMER_FREQ) / 1000);
    let mut s = ModuleSample { rec: [0; RECORD_BYTES], len: 0, stats: PowerStats::default(), acq_ns: az_ring0::stamp() };
    // SAFETY: `azmod_read` writes at most `len` bytes, `azmod_stats` four words.
    unsafe {
        s.len = read(s.rec.as_mut_ptr(), s.rec.len());
        stats(w.as_mut_ptr());
    }
    s.stats = PowerStats { samples: w[0] as u32, failures: w[1] as u32, configured: w[2] != 0, charge_ma_us: w[3] };
    publish_module(s, tid);
}

/// The host task: created by `kernel_main` for the KMODULE placement. Never
/// returns; a module that aborts ends it, and the supervisor's restart
/// finds the pool reset.
pub(crate) fn ina219_kmod_host_task(_: usize) {
    let tid = azos_sched::current_task_tid();
    if !az_ring0::reset() {
        kwarn!("[INA219] ring-0 module: no module pool");
    }
    let mut host = az_ring0::host((azos_drv_sensor::ina219::INA219_BUS, azos_drv_sensor::ina219::INA219_ADDR));
    kprintln!("[INA219] ring-0 module host tid={}", tid);
    load(&mut host, false);
    let mut next = now();
    #[cfg(feature = "ring3-drv-smoke")]
    let mut periods = 0u32;
    loop {
        // The gate's drivers smoke, after its readings: a replace while the
        // module runs, an unload, and a load into the idle host.
        #[cfg(feature = "ring3-drv-smoke")]
        {
            periods += 1;
            match periods {
                100 => az_ring0::request(Request::Replace),
                110 => az_ring0::request(Request::Unload),
                120 => az_ring0::request(Request::Replace),
                130 => kprintln!("[INA219] ring-0 replace smoke done"),
                _ => {}
            }
        }
        match az_ring0::take_request() {
            Request::Replace => {
                let running = host.running().is_some();
                load(&mut host, running);
            }
            Request::Unload => {
                if host.unload().is_ok() {
                    kprintln!("[INA219] ring-0 module unloaded: grant revoked, text and data freed");
                }
            }
            Request::None => {}
        }
        let t = now();
        sample(&host, t, tid);
        next += SAMPLE_PERIOD_TICKS;
        if next <= t {
            next = t + SAMPLE_PERIOD_TICKS;
        }
        while now() < next {
            azos_sched::task_block(azos_sched::WaitReason::Timer(next));
        }
    }
}
