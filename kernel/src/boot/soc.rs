// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Clock, reset, regulator, power-domain and pad-controller managers of `azos_soc`, built from the device tree at boot (Kconfig `SOC_FRAMEWORKS`).
//! Providers sit in one leaked `azos_soc::boot::Storage`, borrowed for good behind one lock.
//! A window the mapping refused drops that provider, never used. Always-on rails are switched on. Nothing is written at boot: the first consumer touches the registers.
//! [`bind`] applies power domains, `assigned-clock-rates`, clocks, resets, then the `default` pin state, before the driver is asked. [`unbind`] takes that back after it lets go.
//! The hardware bus is the only consumer, and only for a native driver on a tree node. No boot-time pass over the tree. [`with`] is the introspection tree's `soc/`.
//! [`GateSink`] commits each change to the flight recorder before the register write, and refuses one the ring cannot hold unless it moves toward quiescence (Kconfig `EFFECT_WRITE_AHEAD`).
//! The JH7110 controller windows are claimed as the kernel's (`crates/drivers/soc/hwbus.ids`, driver `soc`), so ring 3 is never handed one.

use crate::kprintln;
use alloc::boxed::Box;
use azos_actuation::effect_gate as gate;
use azos_drvkit::Window;
use azos_soc::boot::{Families, Soc, Storage};
use azos_soc::regulator::Io;
use azos_soc::{effect, Effect, EffectSink, Fdt, Refused};

// The numbers the gate reserves are the ones the frameworks put on the wire.
const _: () = {
    assert!(gate::KIND_CLOCK == effect::KIND_CLOCK);
    assert!(gate::KIND_RESET == effect::KIND_RESET);
    assert!(gate::KIND_REGULATOR == effect::KIND_REGULATOR);
    assert!(gate::KIND_PINCTRL == effect::KIND_PINCTRL);
    assert!(gate::KIND_POWER_DOMAIN == effect::KIND_POWER_DOMAIN);
};

/// The largest device tree the kernel reads (`azos_dtb`'s own bound).
const MAX_DTB: usize = 4 * 1024 * 1024;

/// Write-ahead gate for the managers, as the kernel (task 0). Also the K1 rail steps, which run outside the frameworks' lock (`boot::thermal`).
pub(crate) struct GateSink;

impl EffectSink for GateSink {
    fn commit(&mut self, e: &Effect) -> Result<(), Refused> {
        let (kind, subject, a0, a1) = e.wire();
        let class = match e.class {
            effect::Class::Safe => gate::Class::Safe,
            effect::Class::Reversible => gate::Class::Reversible,
        };
        gate::record(&gate::Effect { kind, class, subject, tid: 0, a0, a1 })
            .map_err(|r| Refused { receipt: r.receipt })
    }
}

struct State {
    soc: Soc<'static>,
    blob: &'static [u8],
}

// SAFETY: the providers hold register addresses and plain data, no pointer into a thread; every access to the state is under the lock below.
unsafe impl Send for State {}

static SOC: azos_sync::SpinLock<Option<State>> = azos_sync::SpinLock::new(None);

/// After the hardware bus enumerated the tree (its `soc` ids are bound to the same nodes), before any driver that would ask for a clock.
pub(crate) fn install(dtb_ptr: usize) {
    if dtb_ptr == 0 {
        kprintln!("[SOC] no device tree: no frameworks");
        return;
    }
    let base = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
    // SAFETY: the firmware handed the kernel this pointer and `early_main` already parsed the header; the first eight bytes are the magic and the total size, and the whole blob is bounded by that size below.
    let total = unsafe { core::slice::from_raw_parts(base.add(4), 4) };
    let total = u32::from_be_bytes([total[0], total[1], total[2], total[3]]) as usize;
    if !(40..=MAX_DTB).contains(&total) {
        azos_records::kwarn!("[SOC] the device tree size {} is not readable: no frameworks", total);
        return;
    }
    // SAFETY: `total` bytes from the header's own size field.
    let blob: &'static [u8] = unsafe { core::slice::from_raw_parts(base, total) };
    let Some(fdt) = Fdt::parse(blob) else {
        azos_records::kwarn!("[SOC] the device tree is not readable: no frameworks");
        return;
    };
    let storage: &'static mut Storage<Window> = Box::leak(Box::new(Storage::new()));
    // A provider whose window is not mapped is dropped: reading its registers would be a kernel fault.
    let win = storage.scan(&fdt, Families { jh7110: cfg!(feature = "soc-jh7110"), k1: cfg!(feature = "soc-k1") }, |base, size| {
        crate::boot::map_mmio_region(base as usize, size as usize).then(|| {
            // SAFETY: the block is mapped as device memory, 1:1, just above; the providers keep their offsets inside it, word-aligned.
            unsafe { Window::new(base as usize) }
        })
    });
    if win.failed != 0 {
        azos_records::kwarn!("[SOC] {} register window(s) not mapped: their providers are not used", win.failed);
    }
    // The K1's PMIC rails are on an I2C master that attaches after the frameworks (`install_board_hw`).
    // The transport is given here so the rails are providers (`cpu-supply` resolves, with the rail's constraints).
    // `always-on-pending` leaves them: the pass would read the PMIC under the lock. Other boards have no rail behind a bus.
    #[cfg(all(feature = "spacemit", feature = "soc-k1"))]
    let mut pmic = super::hwbus::PmicI2c::new();
    #[cfg(all(feature = "spacemit", feature = "soc-k1"))]
    let i2c: Option<&mut dyn azos_soc::I2cMasters> = Some(&mut pmic);
    #[cfg(not(all(feature = "spacemit", feature = "soc-k1")))]
    let i2c: Option<&mut dyn azos_soc::I2cMasters> = None;
    let soc = Soc::build(storage, &fdt, &mut Io { i2c }, &mut GateSink);
    let r = soc.report;
    match r.always_on {
        Ok(n) => kprintln!(
            "[SOC] clocks={} resets={} regulators={} domains={} pins={} always-on={} always-on-pending={} windows={} dropped={} no-transport={}",
            r.clocks, r.resets, r.regulators, r.domains, r.pin_controllers, n, r.always_on_pending, win.mapped, r.dropped, r.no_transport),
        Err(e) => azos_records::kwarn!(
            "[SOC] clocks={} resets={} regulators={} domains={} pins={} always-on rail refused: {:?} no-transport={}",
            r.clocks, r.resets, r.regulators, r.domains, r.pin_controllers, e, r.no_transport),
    }
    *SOC.lock() = Some(State { soc, blob });
}

/// Pin the PMIC `regulator-always-on` rails once their I2C master is attached (`install_board_hw`).
/// [`install`] left them `always-on-pending`: the pass reads the PMIC, a transfer is hundreds of microseconds and sleeps between steps, and no spin lock may be held across that.
/// The state is taken out of the lock for the pass and put back. Boot is single-threaded here (no task yet, binds are over), so nothing asks. [`with`] would answer `None`.
#[cfg(all(feature = "spacemit", feature = "soc-k1"))]
pub(crate) fn pin_pmic_always_on() {
    let Some(mut st) = SOC.lock().take() else { return };
    if st.soc.report.always_on_pending != 0 {
        let mut pmic = super::hwbus::PmicI2c::new();
        st.soc.retry_always_on(&mut Io { i2c: Some(&mut pmic) }, &mut GateSink);
        let r = st.soc.report;
        match r.always_on {
            Ok(n) => kprintln!("[SOC] always-on={} always-on-pending={} (PMIC rails pinned)", n, r.always_on_pending),
            Err(e) => azos_records::kwarn!(
                "[SOC] a PMIC always-on rail refused: {:?} (always-on-pending={})", e, r.always_on_pending),
        }
    }
    *SOC.lock() = Some(st);
}

/// Run `f` on the managers, the device tree and the effect sink, under the lock. `None` before [`install`], or when it found no tree.
pub(crate) fn with<R>(
    f: impl FnOnce(&Fdt<'_>, &mut Soc<'static>, &mut dyn EffectSink) -> R,
) -> Option<R> {
    let mut g = SOC.lock();
    let st = g.as_mut()?;
    let fdt = Fdt::parse(st.blob)?;
    Some(f(&fdt, &mut st.soc, &mut GateSink))
}

/// Power domains, clock rates, clocks, resets and the `default` pin state. On an error nothing is left on. Without frameworks (before [`install`], or no tree) there is nothing to give and the device binds as it always did.
pub(crate) fn bind(node: u32) -> Result<azos_soc::bind::Applied, azos_soc::Error> {
    with(|fdt, soc, fx| azos_soc::bind::bind(soc, fdt, fx, azos_soc::NodeId(node)))
        .unwrap_or(Ok(azos_soc::bind::Applied::default()))
}

pub(crate) fn unbind(node: u32) -> Result<(), azos_soc::Error> {
    with(|fdt, soc, fx| azos_soc::bind::unbind(soc, fdt, fx, azos_soc::NodeId(node))).unwrap_or(Ok(()))
}

/// The report's words, in the order of [`report_words`].
#[cfg(feature = "inspect")]
const REPORT: [&str; 9] = [
    "clocks", "resets", "regulators", "domains", "pin_controllers", "dropped", "no_transport", "always_on",
    "always_on_pending",
];

#[cfg(feature = "inspect")]
static TREE: azos_sync::SpinLock<Option<(azos_inspect::NodeId, [azos_inspect::NodeId; REPORT.len()])>> =
    azos_sync::SpinLock::new(None);

#[cfg(feature = "inspect")]
fn report_words() -> Option<[u64; REPORT.len()]> {
    with(|_fdt, soc, _fx| {
        let r = soc.report;
        [
            r.clocks, r.resets, r.regulators, r.domains, r.pin_controllers, r.dropped, r.no_transport,
            r.always_on.unwrap_or(0), r.always_on_pending,
        ]
        .map(|v| v as u64)
    })
}

/// Boot report under `soc/`. `up` is 0 before the boot step ran. Reads the report kept at boot and touches no register.
#[cfg(feature = "inspect")]
pub(crate) fn inspect_build(
    b: &mut azos_inspect::Builder<'_, '_>,
    root: azos_inspect::NodeId,
) -> Result<(), azos_inspect::Error> {
    let d = b.dir(root, "soc")?;
    let up = b.u64(d, "up", 0)?;
    let mut ids = [azos_inspect::NodeId::ROOT; REPORT.len()];
    for (id, name) in ids.iter_mut().zip(REPORT) {
        *id = b.u64(d, name, 0)?;
    }
    *TREE.lock_irqsave() = Some((up, ids));
    Ok(())
}

/// Rewrite the report. The values that were not published.
#[cfg(feature = "inspect")]
pub(crate) fn inspect_refresh(w: &azos_inspect::Writer<'_>) -> u32 {
    let Some((up, ids)) = *TREE.lock_irqsave() else { return 0 };
    let words = report_words();
    let mut bad = w.set_u64(up, words.is_some() as u64).is_err() as u32;
    for (id, v) in ids.iter().zip(words.unwrap_or_default()) {
        bad += w.set_u64(*id, v).is_err() as u32;
    }
    bad
}
