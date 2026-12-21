// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hardware watchdog.
//!
//! QEMU has no watchdog block. The calls write nothing, and the software
//! watchdog is the only one running.
//!
//! VF2 (JH7110) is `starfive,jh7110-wdt`: StarFive WDT-L, not DesignWare.
//! [`wdt_attach`] gets the node's `reg` (`0x1307_0000` on the stock tree).
//! `0x1301_0000` has no watchdog node in mainline `jh7110.dtsi`, and `LOAD`
//! counts ticks rather than a `TOP` exponent. The map matches
//! `starfive-wdt.c` (JH7110 variant). Boot-loop protection in
//! `crates/core/actuation/src/watchdog.rs` treats a kick as proof the
//! watchdog is real, so the kick has to hit this block.
//!
//! K1 (SpacemiT) has no watchdog node in mainline `k1.dtsi`.
//! [`wdt_has_hardware`] stays false. `0xD401_5000` is `syscon_apbc`
//! (`platform.rs`), not a watchdog. Arming a DesignWare sequence there
//! would feed the same boot-loop check a kick that reaches nothing.
//!
//! Arm SBSA/BSA machines have the Generic Watchdog, `arm,sbsa-gwdt`
//! (`WDT_SBSA`). [`sbsa_attach`] takes the node's two `reg` frames. The
//! kick writes `WRR` (`wdt_sbsa`).
//!
//! A Raspberry Pi (BCM2835/6/7) uses the PM block, `brcm,bcm2835-pm` /
//! `brcm,bcm2835-pm-wdt` (`WDT_BCM2835_PM`). [`pm_attach`] takes the node's
//! first `reg`. A kick rewrites `WDOG` and sets `RSTC.WRCFG` to a full
//! reset (`azos_drv_power::bcm2835_pm`). The firmware has no PSCI, so this
//! block is also reset and power-off: [`pm_reset`] is what the kernel
//! installs for the arch layer when the bus binds the node
//! (`kernel/src/boot/hwbus.rs`).
//!
//! AMD Zen (FCH) has the "SP5100 TCO" watchdog, named by SMBus `1022:790b`
//! (`WDT_SP5100_TCO`). [`sp5100_decode`] enables the FCH's own window and
//! [`sp5100_attach`] takes it. The kick sets `CONTROL.trigger`
//! (`wdt_sp5100`).
//!
//! SBSA, the FCH, and the Pi PM block are [`Found`] backends. The bus keeps
//! at most one. Init, kick, and disable drive that backend, plus the VF2
//! path when the VF2 window is bound. No board defconfig picks a backend.
//! The device tree or the PCI bus does.
//!
//! On VF2 the kernel binds `starfive,jh7110-wdt` right after the SoC
//! frameworks, with clocks and reset already on, and long before
//! [`wdt_init`] arms the counter. With no node, the window stays unbound:
//! [`wdt_has_hardware`] is false, nothing is written, and the software
//! watchdog is all that is left.
//!
//! WDT-L registers are 32-bit. The base is the bound node ([`wdt_attach`]).
//!
//! ```text
//! 0x000  LOAD     down-counter reload, ticks = timeout_s * WDT_CLK_HZ
//! 0x004  VALUE    current count, read-only
//! 0x008  CONTROL  bit0 EN, bit1 RST_EN (reset on timeout)
//! 0x00C  INTCLR   write 1: clear the interrupt and reload the counter
//! 0xC00  LOCK     UNLOCK_KEY (0x1ACC_E551) opens one access window;
//!                 !UNLOCK_KEY locks it. LOAD, CONTROL, and INTCLR writes
//!                 belong between the unlock and the lock.
//! ```


#![no_std]
#![cfg_attr(not(feature = "starfive"), expect(dead_code, reason = "the WDT-L register map is used only by the StarFive backend"))]

// Register sequences live in the backend modules. Mapped windows stay here.
#[cfg(feature = "wdt-sbsa")]
pub mod wdt_sbsa;
#[cfg(feature = "wdt-sp5100")]
pub mod wdt_sp5100;

const WDT_LOAD:    usize = 0x000;
const WDT_VALUE:   usize = 0x004;
const WDT_CONTROL: usize = 0x008;
const WDT_INTCLR:  usize = 0x00C;
const WDT_LOCK:    usize = 0xC00;

const WDT_CTRL_EN:      u32 = 1 << 0;
const WDT_CTRL_RST_EN:  u32 = 1 << 1;
const WDT_UNLOCK_KEY:   u32 = 0x1ACC_E551;

/// `starfive-wdt.c` locks with `writel(~unlock_key)`. No other value is
/// documented to close the window, so `WDT_LOCK` only ever stores this word.
#[inline(always)]
const fn wdt_lock_value() -> u32 {
    !WDT_UNLOCK_KEY
}

#[cfg(any(feature = "starfive", feature = "spacemit"))]
use azos_drvkit::Mmio;

#[inline(always)]
#[cfg(any(feature = "starfive", feature = "spacemit"))]
fn regs(base: usize) -> azos_drvkit::Window {
    // SAFETY: `base` is the watchdog window the board maps, and every offset
    // used is one of its word registers.
    unsafe { azos_drvkit::Window::new(base) }
}

#[inline(always)]
#[cfg(any(feature = "starfive", feature = "spacemit"))]
fn rd32(base: usize, off: usize) -> u32 {
    regs(base).read32(off)
}

#[inline(always)]
#[cfg(any(feature = "starfive", feature = "spacemit"))]
fn wr32(base: usize, off: usize, val: u32) {
    regs(base).write32(off, val)
}

#[cfg(feature = "starfive")]
#[inline(always)]
fn wdt_unlock(base: usize) {
    wr32(base, WDT_LOCK, WDT_UNLOCK_KEY);
}

#[cfg(feature = "starfive")]
#[inline(always)]
fn wdt_lock(base: usize) {
    wr32(base, WDT_LOCK, wdt_lock_value());
}

/// `starfive,jh7110-wdt` window from [`wdt_attach`]. Empty means no hardware
/// watchdog.
#[cfg(feature = "starfive")]
static WINDOW: azos_drv_base::window::Window = azos_drv_base::window::Window::new();

/// Record the window the bus bound at `base`. The counter stays as firmware
/// left it until [`wdt_init`] arms it. `Err` if a window is already stored.
#[cfg(feature = "starfive")]
pub fn wdt_attach(base: usize) -> Result<(), azos_drv_base::window::Taken> {
    WINDOW.attach(base)
}

/// Watchdog the bus handed over. [`wdt_init`], [`wdt_kick`], and
/// [`wdt_disable`] all go through it.
pub struct Found {
    /// Name printed in the boot log.
    pub name: &'static str,
    /// Arm for a timeout in ms. Returns the clamped timeout.
    /// Idle keepalive follows that value, not the request.
    arm: fn(u32) -> u32,
    /// Called from the timer interrupt.
    kick: fn(),
    disarm: fn(),
}

/// Backends compiled into this image, fixed order. [`FOUND`] stores
/// `index + 1`, or 0 when the bus found nothing.
static BACKENDS: &[&Found] = &[
    #[cfg(feature = "wdt-sbsa")]
    &sbsa::FOUND,
    #[cfg(feature = "wdt-sp5100")]
    &sp5100::FOUND,
    #[cfg(feature = "wdt-bcm2835-pm")]
    &pm::FOUND,
];

static FOUND: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Backend the bus installed, if any.
#[inline(always)]
pub fn found() -> Option<&'static Found> {
    match FOUND.load(Ordering::Acquire) as usize {
        0 => None,
        i => BACKENDS.get(i - 1).copied(),
    }
}

/// Refused when a watchdog is already installed: the bus found a second.
#[cfg(any(feature = "wdt-sbsa", feature = "wdt-sp5100", feature = "wdt-bcm2835-pm"))]
fn install(w: &'static Found) -> Result<(), azos_drv_base::window::Taken> {
    let i = BACKENDS.iter().position(|b| core::ptr::eq(*b, w)).ok_or(azos_drv_base::window::Taken)? + 1;
    FOUND.compare_exchange(0, i as u8, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ()).map_err(|_| azos_drv_base::window::Taken)
}

#[cfg(feature = "wdt-sbsa")]
mod sbsa {
    use super::Ordering;
    use crate::wdt_sbsa as g;
    use azos_drv_base::window::Window;

    pub(super) static CTRL: Window = Window::new();
    pub(super) static REFRESH: Window = Window::new();

    type Gwdt = g::Frames<azos_drvkit::Window, azos_drvkit::Window>;

    fn at(ctrl: usize, refresh: usize) -> Gwdt {
        // SAFETY: `ctrl` and `refresh` are the control and refresh frames the
        // bus mapped (`sbsa_attach`, at least `SBSA_FRAME_MIN_BYTES` each), and every
        // register `wdt_sbsa` touches lies inside its frame.
        unsafe { g::Frames { ctrl: azos_drvkit::Window::new(ctrl), refresh: azos_drvkit::Window::new(refresh) } }
    }

    fn frames() -> Option<Gwdt> {
        Some(at(CTRL.base()?, REFRESH.base()?))
    }

    /// Architecture version, sampled once at attach and reused from then on.
    pub(super) static VERSION: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    fn arm(ms: u32) -> u32 {
        let Some(f) = frames() else { return 0 };
        let v = VERSION.load(Ordering::Relaxed);
        let (wor, armed) = g::wor_for_ms(ms, azos_time::counter_freq(), v);
        g::arm(&f, wor, v);
        armed
    }

    fn kick() {
        if let Some(f) = frames() {
            g::kick(&f);
        }
    }

    fn disarm() {
        if let Some(f) = frames() {
            g::disarm(&f);
        }
    }

    pub(super) static FOUND: super::Found = super::Found { name: "sbsa-gwdt", arm, kick, disarm };

    pub(super) fn version_of(ctrl: usize, refresh: usize) -> u32 {
        g::version(&at(ctrl, refresh))
    }
}

/// Keep the control and refresh frames the bus mapped. [`wdt_init`] arms
/// them later. `Err` when either base is 0 or a watchdog is already
/// installed. Returns the architecture version for the boot log.
#[cfg(feature = "wdt-sbsa")]
pub fn sbsa_attach(ctrl: usize, refresh: usize) -> Result<u32, azos_drv_base::window::Taken> {
    if ctrl == 0 || refresh == 0 || found().is_some() {
        return Err(azos_drv_base::window::Taken);
    }
    let v = sbsa::version_of(ctrl, refresh);
    sbsa::VERSION.store(v, Ordering::Relaxed);
    sbsa::CTRL.attach(ctrl)?;
    sbsa::REFRESH.attach(refresh)?;
    install(&sbsa::FOUND)?;
    Ok(v)
}

#[cfg(feature = "wdt-sp5100")]
mod sp5100 {
    use crate::wdt_sp5100 as t;
    use azos_drv_base::window::Window;

    pub(super) static WINDOW: Window = Window::new();

    /// Watchdog window from `sp5100_attach`, `WDT_BYTES` long. Both registers
    /// `wdt_sp5100` touches live here.
    pub(super) fn wdt(base: usize) -> azos_drvkit::Window {
        // SAFETY: as the doc says.
        unsafe { azos_drvkit::Window::new(base) }
    }

    /// FCH PM window the kernel mapped, `PM_BYTES` long. The byte registers
    /// `wdt_sp5100` touches live here.
    pub(super) fn pm(base: usize) -> azos_drvkit::Window {
        // SAFETY: as the doc says.
        unsafe { azos_drvkit::Window::new(base) }
    }

    fn arm(ms: u32) -> u32 {
        let Some(b) = WINDOW.base() else { return 0 };
        let (s, armed) = t::seconds_for_ms(ms);
        t::arm(&wdt(b), s);
        armed
    }

    fn kick() {
        if let Some(b) = WINDOW.base() {
            t::kick(&wdt(b));
        }
    }

    fn disarm() {
        if let Some(b) = WINDOW.base() {
            t::disarm(&wdt(b));
        }
    }

    pub(super) static FOUND: super::Found = super::Found { name: "sp5100-tco", arm, kick, disarm };
}

/// Decode the FCH watchdog window through PM registers at `pm` (mapped at
/// `wdt_sp5100::PM_PHYS`, `PM_BYTES`). `Ok` means the kernel can map
/// `wdt_sp5100::WDT_PHYS` and call [`sp5100_attach`].
#[cfg(feature = "wdt-sp5100")]
pub fn sp5100_decode(pm: usize) -> Result<(), crate::wdt_sp5100::Refused> {
    crate::wdt_sp5100::enable_decode(&sp5100::pm(pm))
}

/// Set a 1 s count and a reset, leave the watchdog stopped, and keep it.
/// Both `pm` and `wdt` are mapped. `Ok(fired)` means it caused the last
/// reset. [`wdt_init`] is what starts the count.
#[cfg(feature = "wdt-sp5100")]
pub fn sp5100_attach(pm: usize, wdt: usize) -> Result<bool, crate::wdt_sp5100::Refused> {
    use crate::wdt_sp5100::Refused;
    if wdt == 0 || found().is_some() {
        return Err(Refused::Busy);
    }
    let fired = crate::wdt_sp5100::setup(&sp5100::pm(pm), &sp5100::wdt(wdt))?;
    sp5100::WINDOW.attach(wdt).map_err(|_| Refused::Busy)?;
    install(&sp5100::FOUND).map_err(|_| Refused::Busy)?;
    Ok(fired)
}

/// Pi PM block (`azos_drv_power::bcm2835_pm`): the mapped window, and the
/// tick count [`wdt_init`] stored. Each kick reloads that same count.
#[cfg(feature = "wdt-bcm2835-pm")]
mod pm {
    use super::{AtomicU32, Ordering};
    use azos_drv_base::window::Window;
    use azos_drv_power::bcm2835_pm as pm;

    /// `brcm,bcm2835-pm` window from [`super::pm_attach`]. Empty means no PM
    /// block and no writes.
    pub(super) static WINDOW: Window = Window::new();
    static TICKS: AtomicU32 = AtomicU32::new(0);

    /// Registers of the bound PM block. `pm_attach` mapped this window. The
    /// probe checked that it covers `bcm2835_pm::MIN_WINDOW`.
    pub(super) fn regs(base: usize) -> azos_drvkit::Window {
        // SAFETY: as the doc says; every register the driver touches lies
        // inside `MIN_WINDOW`.
        unsafe { azos_drvkit::Window::new(base) }
    }

    /// Arm for `ms`. The counter holds at most 16 s. Returns the timeout armed.
    fn arm(ms: u32) -> u32 {
        let Some(base) = WINDOW.base() else { return 0 };
        let ms = ms.min(pm::MAX_TIMEOUT_MS);
        let ticks = pm::ticks_for_ms(ms);
        TICKS.store(ticks, Ordering::Relaxed);
        pm::arm(&regs(base), ticks);
        ms
    }

    /// Timer-interrupt path. Returns at once if [`wdt_init`] has not armed.
    fn kick() {
        if let (Some(base), t @ 1..) = (WINDOW.base(), TICKS.load(Ordering::Relaxed)) {
            pm::arm(&regs(base), t);
        }
    }

    fn disarm() {
        if let Some(base) = WINDOW.base() {
            TICKS.store(0, Ordering::Relaxed);
            pm::disarm(&regs(base));
        }
    }

    pub(super) static FOUND: super::Found = super::Found { name: "bcm2835-pm", arm, kick, disarm };
}

/// Record the PM block the bus bound at `base`. Writes nothing. Firmware
/// state stands until [`wdt_init`], and only when `WDT_BCM2835_PM_ARM` is
/// on. `Err` if this block is already stored or another watchdog was found.
#[cfg(feature = "wdt-bcm2835-pm")]
pub fn pm_attach(base: usize) -> Result<(), azos_drv_base::window::Taken> {
    if found().is_some() {
        return Err(azos_drv_base::window::Taken);
    }
    pm::WINDOW.attach(base)?;
    // WDT_BCM2835_PM_ARM off: the block is only the reset handler.
    // QEMU's raspi3b resets on the arming write, so leave the watchdog alone.
    if cfg!(feature = "wdt-bcm2835-pm-arm") {
        install(&pm::FOUND)
    } else {
        Ok(())
    }
}

/// Reset through the PM block. `halt == false` reboots; `true` parks the
/// firmware on boot partition 63, which is how a Pi powers off. No bound
/// block returns immediately. The reset lands about 150 us after the write,
/// so spin a millisecond before returning. If the machine is still up, the
/// caller can try another path.
#[cfg(feature = "wdt-bcm2835-pm")]
pub fn pm_reset(halt: bool) {
    use azos_drv_power::bcm2835_pm as p;
    let Some(base) = pm::WINDOW.base() else { return };
    p::restart(&pm::regs(base), if halt { p::PARTITION_HALT } else { 0 });
    let start = azos_time::now();
    let wait = azos_time::freq() / 1000;
    while azos_time::now().wrapping_sub(start) < wait {
        core::hint::spin_loop();
    }
}

/// Arm the hardware watchdog for `timeout_ms`.
///
/// QEMU and K1 have no block to arm ([`wdt_has_hardware`]), so this writes
/// nothing there. The scheduler's software watchdog covers those machines.
pub fn wdt_init(timeout_ms: u32) {
    #[cfg(feature = "starfive")]
    let starfive_ms = hw_wdt_init(timeout_ms);
    let armed_ms = found().map(|w| (w.arm)(timeout_ms));
    #[cfg(feature = "starfive")]
    let armed_ms = armed_ms.into_iter().chain(starfive_ms).min();
    if let Some(ms) = armed_ms.or_else(|| cfg!(feature = "wdt-sim").then_some(timeout_ms)) {
        azos_time::set_watchdog_armed_ms(ms);
    }
}

/// Armed timeout in ms. Zero while nothing is armed: QEMU, K1, before
/// [`wdt_init`], after [`wdt_disable`]. `azos_time` builds hart 0's idle
/// keepalive from this, so an idle hart 0 takes no periodic interrupt when
/// the value is zero. `wdt-sim` (the gate row) records the timeout on a
/// machine with no watchdog so QEMU can still show that keepalive.
#[inline]
pub fn armed_timeout_ms() -> u32 {
    azos_time::watchdog_armed_ms()
}

/// Reload the counter. The real-time tick needs an interval of
/// `timeout_ms / 2` or shorter.
#[inline(always)]
pub fn wdt_kick() {
    #[cfg(feature = "starfive")]
    hw_wdt_kick();
    if let Some(w) = found() {
        (w.kick)();
    }
}

/// Stop the watchdog. Only on a graceful shutdown.
pub fn wdt_disable() {
    #[cfg(feature = "starfive")]
    hw_wdt_disable();
    if let Some(w) = found() {
        (w.disarm)();
    }
    azos_time::set_watchdog_armed_ms(0);
}

/// A real watchdog can be armed when a `starfive,jh7110-wdt` window is bound
/// ([`wdt_attach`]), or a [`Found`] backend is installed. Otherwise only the
/// software watchdog is running.
///
/// K1 is always false. Mainline `k1.dtsi` has no watchdog node, and
/// `0xD401_5000` (`platform::hw::WDT_BASE` on `feature = "spacemit"`) is
/// `syscon_apbc`. A kick into that space would look like a live watchdog to
/// boot-loop protection (`crates/core/actuation/src/watchdog.rs`).
pub fn wdt_has_hardware() -> bool {
    #[cfg(feature = "starfive")]
    if WINDOW.base().is_some() {
        return true;
    }
    found().is_some()
}

#[cfg(feature = "starfive")]
fn hw_wdt_init(timeout_ms: u32) -> Option<u32> {
    let base = WINDOW.base()?;
    let (count, armed_ms) = jh7110_timeout::program(timeout_ms, azos_limits::WDT_JH7110_CLK_HZ as u64);
    LAST_COUNT.store(count, Ordering::Relaxed);

    wdt_unlock(base);
    // Stop the counter before rewriting LOAD and the reset bit.
    // `starfive_wdt_start` uses the same order.
    let ctrl = rd32(base, WDT_CONTROL) & !WDT_CTRL_EN;
    wr32(base, WDT_CONTROL, ctrl | WDT_CTRL_RST_EN);
    wr32(base, WDT_INTCLR, 1);
    wr32(base, WDT_LOAD, count);
    let ctrl = rd32(base, WDT_CONTROL) | WDT_CTRL_EN;
    wr32(base, WDT_CONTROL, ctrl);
    wdt_lock(base);
    Some(armed_ms)
}

#[cfg(feature = "starfive")]
#[inline(always)]
fn hw_wdt_kick() {
    // Timer interrupt. No bound window means no node, so return without
    // inventing an address.
    let Some(base) = WINDOW.base() else { return };
    let count = LAST_COUNT.load(Ordering::Relaxed);
    wdt_unlock(base);
    // On this IP, INTCLR reloads the down-counter (`starfive_wdt_keepalive`).
    wr32(base, WDT_INTCLR, 1);
    wr32(base, WDT_LOAD, count);
    wdt_lock(base);
}

#[cfg(feature = "starfive")]
fn hw_wdt_disable() {
    let Some(base) = WINDOW.base() else { return };
    wdt_unlock(base);
    let ctrl = rd32(base, WDT_CONTROL) & !WDT_CTRL_EN;
    wr32(base, WDT_CONTROL, ctrl);
    wdt_lock(base);
}

/// Last `LOAD` programmed. Each kick writes this same count back.
#[cfg(feature = "starfive")]
static LAST_COUNT: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "starfive")]
mod jh7110_timeout;

/// Hardware count, or 0 when no WDT-L window is bound. QEMU and K1 never bind one.
#[cfg(feature = "starfive")]
pub fn wdt_counter() -> u32 {
    WINDOW.base().map_or(0, |base| rd32(base, WDT_VALUE))
}

#[cfg(not(feature = "starfive"))]
pub fn wdt_counter() -> u32 { 0 }

// Boots that nobody has marked good. With `panic = "abort"` a reset zeroes
// this `.bss` word. What survives is OTA BOOTMETA `boot_count`
// (`crates/core/ota`), the only unconfirmed-boot counter on the device.
// `ota_boot_validate` reads it and writes it back plus one, because this
// boot is still unconfirmed. `kernel/src/boot/ota.rs` loads that value with
// `crash_counter_set`. After `OTA_BOOT_GOOD_DELAY_S` of uptime,
// `ota_mark_boot_good` writes 0 and calls `crash_counter_reset`. A panic,
// hang, or power loss before that leaves the incremented value for the next
// boot. The panic handler bumps only this memory copy, for its log line,
// and writes nothing.
//
// No FAT32 volume means no durable copy, so the count starts at 0 each boot.

use core::sync::atomic::{AtomicU32, Ordering};

/// Unconfirmed-boot count in memory. Loaded from BOOTMETA `boot_count`,
/// bumped on panic, cleared when OTA marks the boot good.
pub static CRASH_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Unconfirmed boots in a row that mean safe mode.
const CRASH_BOOT_LOOP_THRESHOLD: u32 = 3;

/// Bump the in-memory count. The panic handler calls this.
///
/// Returns the count after the bump. At or above `CRASH_BOOT_LOOP_THRESHOLD`,
/// the caller should enter safe mode.
pub fn crash_counter_increment() -> u32 {
    CRASH_COUNTER.fetch_add(1, Ordering::Relaxed) + 1
}

/// Clear the in-memory count. `ota_mark_boot_good` does this on a clean boot.
pub fn crash_counter_reset() {
    CRASH_COUNTER.store(0, Ordering::Relaxed);
}

/// Store the persisted unconfirmed-boot count. Once per boot, after
/// `ota_boot_validate` has read BOOTMETA.
pub fn crash_counter_set(count: u32) {
    CRASH_COUNTER.store(count, Ordering::Relaxed);
}

/// In-memory unconfirmed-boot count. BOOTMETA holds the durable copy.
pub fn crash_counter_get() -> u32 {
    CRASH_COUNTER.load(Ordering::Relaxed)
}

/// True once unconfirmed boots reach `CRASH_BOOT_LOOP_THRESHOLD`.
pub fn crash_counter_is_boot_loop() -> bool {
    CRASH_COUNTER.load(Ordering::Relaxed) >= CRASH_BOOT_LOOP_THRESHOLD
}
