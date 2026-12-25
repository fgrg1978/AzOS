// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host for the signed ring-0 module `INA219.AZ`. Calls the module's class exports.
//! A replace checks the new file in the other slot while the old module still runs, and leaves the old one if the new file is refused. Unload takes the grant back, drops execute permission, and zeroes the slot.

use crate::az_ring0::{self, KernelHost, Request};
use azos_devif::powermon::{module as class, PowerStats, RECORD_BYTES};
use azos_drv_sensor::ina219::kernel_host::{publish_module, ModuleSample, SAMPLE_PERIOD_TICKS};
use azos_records::{kprintln, kwarn};
use azos_time::now;

const PATH: &[u8] = b"/fat/INA219.AZ";
const NAME: &[u8] = b"INA219.AZ";
/// Read cap for this host. Not a limit of the chip.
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

/// Configuration goes out first, until the chip accepts it. Same order as the linked host.
fn sample(host: &KernelHost, t: u64, tid: u32) {
    let Some(m) = host.running() else { return };
    let (Some(init), Some(poll), Some(read), Some(stats)) = (m.export(0), m.export(1), m.export(2), m.export(3)) else { return };
    // SAFETY: the class exports of a module the kernel admitted and sealed, each a landing pad with the signature `azos_devif::powermon::module` documents. This task is the module's only caller.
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
    poll(azos_abi::time::ticks_to_ns(t, azos_time::TIMER_FREQ) / 1000);
    let mut s = ModuleSample { rec: [0; RECORD_BYTES], len: 0, stats: PowerStats::default(), acq_ns: az_ring0::stamp() };
    // SAFETY: `azmod_read` writes at most `len` bytes, `azmod_stats` four words.
    unsafe {
        s.len = read(s.rec.as_mut_ptr(), s.rec.len());
        stats(w.as_mut_ptr());
    }
    s.stats = PowerStats { samples: w[0] as u32, failures: w[1] as u32, configured: w[2] != 0, charge_ma_us: w[3] as i64 };
    publish_module(s, tid);
}

/// Runs until the module aborts. The supervisor's restart then sees the pool already reset.
pub(crate) fn ina219_kmod_host_task(_: usize) {
    let tid = azos_sched::current_task_tid();
    if !az_ring0::reset() {
        kwarn!("[INA219] ring-0 module: no module pool");
    }
    let Some((at, _)) = crate::boot::sensors::power_monitor() else {
        kwarn!("[INA219] ring-0 module: no usable [sensor.NAME] row, not loaded");
        return;
    };
    let mut host = az_ring0::host(at);
    kprintln!("[INA219] ring-0 module host tid={}", tid);
    load(&mut host, false);
    let mut next = now();
    #[cfg(feature = "ring3-drv-smoke")]
    let mut periods = 0u32;
    loop {
        // Driver smoke, after a few readings: replace a live module, unload, then load into the idle host.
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
