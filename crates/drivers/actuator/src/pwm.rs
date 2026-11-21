// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// How many channels a backend here will drive.
///
/// The QEMU build keeps them in memory. VF2 is the JH7110 PWM, real MMIO,
/// programmed with the SiFive register layout below. K1 is the SpacemiT
/// `spacemit,k1-pwm` (the PXA PWM), one controller per channel, with the
/// register core in [`crate::pwm_k1`].
pub const PWM_MAX_CHANNELS: usize = 8;

// `pwm_domain` is the ownership shape the capability layer checks ("do you
// hold every channel this write reaches?"). It cannot name the constants
// below. Host tests pull that file in on its own (`tests/host/drivers-tests`),
// so the counts are tied together here. If either one moves, the build fails
// instead of the domain describing a shape the driver no longer has.
const _: () = assert!(
    crate::pwm_domain::PWM_DOMAIN_INDEPENDENT_8.channels as usize == PWM_MAX_CHANNELS,
    "pwm_domain::PWM_DOMAIN_INDEPENDENT_8.channels must equal PWM_MAX_CHANNELS"
);

/// May a duty or configuration write sleep? No backend does. The simulation
/// stores atomics. VF2 and K1 write registers, the K1 under a spinlock. An
/// io_ring pass may serve the `Pwm` interface and the wheels it drives.
pub const fn write_may_sleep() -> bool {
    false
}

#[derive(Clone, Copy)]
pub struct PwmChannel {
    pub enabled:    bool,
    pub period_ns:  u32,
    pub duty_ns:    u32,
}

impl PwmChannel {
    pub const fn new() -> Self {
        PwmChannel { enabled: false, period_ns: 1_000_000, duty_ns: 500_000 }
    }

    pub fn duty_pct(&self) -> u32 {
        if self.period_ns == 0 { return 0; }
        (self.duty_ns as u64 * 100 / self.period_ns as u64) as u32
    }
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
mod sim {
    use super::*;
    use crate::pwm_hold::ChanHold;
    use crate::pwm_range::{duty_fits, period_fits, OUT_OF_RANGE};
    use azos_sync::SpinLock;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    // One atomic triple per channel. A duty write is a single store, so
    // `pwm_set_duty_pct_panic` (panic handler, and the motor safe-state
    // entry) takes no lock and cannot tear another field. The stop holds
    // the channel (`crate::pwm_hold`).
    struct Chan { enabled: AtomicBool, period_ns: AtomicU32, duty_ns: AtomicU32 }

    impl Chan {
        const fn new() -> Chan {
            let d = PwmChannel::new();
            Chan {
                enabled: AtomicBool::new(d.enabled),
                period_ns: AtomicU32::new(d.period_ns),
                duty_ns: AtomicU32::new(d.duty_ns),
            }
        }
    }

    static CHANNELS: [Chan; PWM_MAX_CHANNELS] = [const { Chan::new() }; PWM_MAX_CHANNELS];

    /// Period and duty move under this lock, so a range check never sees the
    /// other field's previous value. The kernel stop does not take it. Its
    /// duty is a percentage of whatever period is already stored.
    static CONFIG_LOCKS: [SpinLock<()>; PWM_MAX_CHANNELS] = [const { SpinLock::new(()) }; PWM_MAX_CHANNELS];

    /// Channels the kernel stop is holding.
    static HOLD: ChanHold = ChanHold::new();

    /// `pct` percent of the channel's period, in nanoseconds.
    fn duty_of(c: &Chan, pct: u32) -> u32 {
        (c.period_ns.load(Ordering::Acquire) as u64 * pct.min(100) as u64 / 100) as u32
    }

    /// Duty percent the stored nanoseconds make.
    fn pct_now(c: &Chan) -> u32 {
        PwmChannel { enabled: true, period_ns: c.period_ns.load(Ordering::Acquire), duty_ns: c.duty_ns.load(Ordering::Acquire) }.duty_pct()
    }

    pub fn pwm_enable(ch: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        CHANNELS[ch as usize].enabled.store(true, Ordering::Release); 0
    }

    pub fn pwm_disable(ch: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        CHANNELS[ch as usize].enabled.store(false, Ordering::Release); 0
    }

    /// [`pwm_disable`] for the panic handler. One atomic store, no lock.
    pub fn pwm_disable_panic(ch: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        #[cfg(feature = "pwm-disable-panic-lock-canary")]
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].enabled.store(false, Ordering::Release);
        0
    }

    #[cfg(test)]
    pub fn config_lock_for_test(ch: u32) -> impl Sized {
        CONFIG_LOCKS[ch as usize].lock()
    }

    /// A held channel keeps its duty percentage across the new period. Any
    /// other period shorter than the current duty is `OUT_OF_RANGE`.
    pub fn pwm_set_period(ch: u32, period_ns: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        let c = &CHANNELS[ch as usize];
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        let duty_ns = if HOLD.held(ch).is_some() { 0 } else { c.duty_ns.load(Ordering::Acquire) };
        if !period_fits(period_ns, duty_ns) { return OUT_OF_RANGE; }
        c.period_ns.store(period_ns, Ordering::Release);
        if let Some(h) = HOLD.held_after(ch) {
            c.duty_ns.store(duty_of(c, h), Ordering::Release);
        }
        0
    }

    /// -1 on a held channel unless this is the duty the stop holds.
    /// `OUT_OF_RANGE` for a duty past the period.
    pub fn pwm_set_duty(ch: u32, duty_ns: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        let c = &CHANNELS[ch as usize];
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        if !duty_fits(duty_ns, c.period_ns.load(Ordering::Acquire)) { return OUT_OF_RANGE; }
        if matches!(HOLD.held(ch), Some(h) if duty_of(c, h) != duty_ns) { return -1; }
        c.duty_ns.store(duty_ns, Ordering::Release);
        match HOLD.held_after(ch) {
            Some(h) => {
                let held = duty_of(c, h);
                c.duty_ns.store(held, Ordering::Release);
                if held == duty_ns { 0 } else { -1 }
            }
            None => 0,
        }
    }

    /// -1 on a held channel too, unless `pct` is the duty the stop holds.
    pub fn pwm_set_duty_pct(ch: u32, pct: u32) -> i32 {
        match write_pct(ch, pct) {
            Some((_, true)) => 0,
            _ => -1,
        }
    }

    /// [`pwm_set_duty_pct`], plus the duty percent this call stored. Not a
    /// later read of the channel. `None` means there is no such channel, so
    /// a caller cannot mistake that for 0%.
    ///
    /// The percent has to be computed in here. `rt_motor_task` drives the
    /// same wheels a syscall commands, and a write followed by a separate
    /// `pwm_get` can observe the other writer. Taking the percent from the
    /// value this call stored closes that window.
    ///
    /// On a channel the kernel stop holds, a duty that would change it is
    /// refused and the number is the held duty.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        write_pct(ch, pct).map(|(applied, _)| applied)
    }

    /// Shared by the two percent writers. The duty the channel holds as of
    /// the store, and whether the hold let the command stand.
    fn write_pct(ch: u32, pct: u32) -> Option<(u32, bool)> {
        if ch as usize >= PWM_MAX_CHANNELS { return None; }
        let c = &CHANNELS[ch as usize];
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        if let Some(h) = HOLD.held(ch).filter(|&h| h != pct.min(100)) { return Some((h, false)); }
        let period_ns = c.period_ns.load(Ordering::Acquire);
        let duty_ns = (period_ns as u64 * pct.min(100) as u64 / 100) as u32;
        c.duty_ns.store(duty_ns, Ordering::Release);
        if let Some(h) = HOLD.held_after(ch) {
            c.duty_ns.store(duty_of(c, h), Ordering::Release);
            return Some((pct_now(c), h == pct.min(100)));
        }
        Some((PwmChannel { enabled: true, period_ns, duty_ns }.duty_pct(), true))
    }

    /// Duty write for the panic handler and the kernel safe-state drive.
    /// One store to this channel's atomic, no lock, so it does not wait on a
    /// stalled writer and does not tear another field. The channel stays at
    /// `pct` until [`pwm_release`].
    pub fn pwm_set_duty_pct_panic(ch: u32, pct: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        let c = &CHANNELS[ch as usize];
        HOLD.hold(ch, pct);
        c.duty_ns.store(duty_of(c, pct), Ordering::Release);
        0
    }

    /// Drop the hold [`pwm_set_duty_pct_panic`] took on `ch`.
    pub fn pwm_release(ch: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        HOLD.release(ch);
        0
    }

    /// Duty percent the stop is holding `ch` at. `None` if the channel is free.
    pub fn pwm_held(ch: u32) -> Option<u32> {
        HOLD.held(ch)
    }

    pub fn pwm_get(ch: u32) -> Option<PwmChannel> {
        if ch as usize >= PWM_MAX_CHANNELS { return None; }
        let c = &CHANNELS[ch as usize];
        Some(PwmChannel {
            enabled: c.enabled.load(Ordering::Acquire),
            period_ns: c.period_ns.load(Ordering::Acquire),
            duty_ns: c.duty_ns.load(Ordering::Acquire),
        })
    }

}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub use sim::*;

// VisionFive 2 / JH7110.
//
// This module programs the SiFive PWM v0 layout (`drivers/pwm/pwm-sifive.c`,
// one shared `PWMCFG` plus a per-channel `PWMCMP`). The JH7110's DT
// compatible is `"starfive,jh7110-pwm", "opencores,pwm-v1"`, an OpenCores
// PTC core with its own `CNTR`/`HRC`/`LRC`/`CTRL` block per channel and no
// shared control register. See `PWM_DOMAIN_INDEPENDENT_8` in `pwm_domain.rs`.
// There is no merged Linux driver for `opencores,pwm-v1` to check the
// registers against. The base `pwm_attach` gets from the `pwm@120d0000`
// node is the right address. The stores below are the SiFive model, and
// they still write a shared `PWMCFG` while that domain says the real part
// has none.
//
//   +0x00        PWMCFG    shared: scale [3:0], sticky (8), zero-cmp (9),
//                          deglitch (10), en-always (12), en-once (13)
//   +0x08        PWMCOUNT  shared free-running counter (unused here)
//   +0x10        PWMS      shared scaled counter, read-only (unused here)
//   +0x20+4*i    PWMCMP(i) per-channel compare, i = 0..3

#[cfg(feature = "starfive")]
pub mod mmio {
    use super::*;
    use crate::pwm_hold::ChanHold;
    use azos_drvkit::Mmio;
    use azos_drv_base::window::{Taken, Window};

    /// The `starfive,jh7110-pwm` window, attached when the hardware bus binds
    /// the node (`pwm_attach`). Unbound, there is no PWM. Every entry point
    /// answers -1 or `None`, and the registers are not touched.
    static WINDOW: Window = Window::new();

    // SiFive PWM v0 map, from Linux `drivers/pwm/pwm-sifive.c`
    // (`PWM_SIFIVE_PWMCFG`, `PWMCOUNT`, `PWMS`, `PWMCMP`, and the
    // `PWM_SIFIVE_PWMCFG_*` bits). `PWMCFG` is one register for all four
    // channels. Scale is a bitfield in that register, not its own
    // `PWMSCALE`. Only `PWMCMP` is per-channel, and only for indices 0..3.
    const PWMCFG:   usize = 0x00; // shared: enable + scale bitfield
    // In the map. Nothing here reads the free-running counter or the scaled view.
    #[allow(dead_code)]
    const PWMCOUNT: usize = 0x08; // shared free-running counter
    #[allow(dead_code)]
    const PWMS:     usize = 0x10; // shared scaled counter, read-only

    #[inline(always)]
    fn pwmcmp_offset(ch: u32) -> usize { 0x20 + 4 * ch as usize }

    // `PWMCFG` bits (`PWM_SIFIVE_PWMCFG_*`).
    const CFG_SCALE_MASK:  u32 = 0x0F;      // bits [3:0], prescaler
    const CFG_ZERO_CMP:    u32 = 1 << 9;    // reset counter on compare match
    const CFG_EN_ALWAYS:   u32 = 1 << 12;   // continuous PWM output

    /// Channels in this model. Only `PWMCMP0`..`3` exist. Separate from
    /// `PWM_MAX_CHANNELS` (8), which the simulation and the K1 share.
    const PWM_MMIO_CHANNELS: usize = 4;

    // The capability layer gates these writes on `pwm_domain::PWM_DOMAIN`,
    // which on `vf2` is `PWM_DOMAIN_VF2_DRIVER`: the SiFive layout this
    // module programs, one `PWMCFG` for the instance. The real part is
    // `PWM_DOMAIN_INDEPENDENT_8` (8 independent channels). The asserts keep
    // the gate on the driver that is compiled, so a holder of some other
    // channel cannot reach the motors through the shared `PWMCFG`.
    const _: () = assert!(
        crate::pwm_domain::PWM_DOMAIN.channels as usize == PWM_MMIO_CHANNELS,
        "pwm_domain::PWM_DOMAIN must describe the channels this driver programs"
    );
    const _: () = assert!(
        crate::pwm_domain::PWM_DOMAIN.shared_control,
        "this driver writes one PWMCFG for the whole instance - the gate's domain must say so"
    );

    // 16-bit compare. The JH7110 counter width is not in a TRM we have.
    const CMP_MAX: u32 = 0xFFFF;

    // The only clock input is "apb" (`JH7110_SYSCLK_PWM_APB` in
    // `clk-starfive-jh7110-sys.c`), gated from `APB_BUS = STG_AXIAHB / 8`.
    // `WDT_CLK_HZ` (`crates/drivers/base/src/platform.rs`) is the 24 MHz
    // crystal with no divider. `STG_AXIAHB` is chosen by boot firmware and
    // has no fixed rate in the Linux clock driver. 24 MHz here is unverified.
    const PWM_CLK_HZ: u64 = 24_000_000;

    /// An unbound read is 0 and an unbound write goes nowhere. The entry
    /// points check `bound()` first and answer "absent".
    #[inline(always)]
    fn regs() -> Option<azos_drvkit::Window> {
        // SAFETY: the base the bus bound and the kernel mapped; every offset
        // used is one of the controller's word registers.
        WINDOW.base().map(|b| unsafe { azos_drvkit::Window::new(b) })
    }

    #[inline(always)]
    fn reg_read(off: usize) -> u32 {
        regs().map_or(0, |r| r.read32(off))
    }

    #[inline(always)]
    fn reg_write(off: usize, val: u32) {
        if let Some(r) = regs() {
            r.write32(off, val)
        }
    }

    #[inline(always)]
    fn bound() -> bool {
        WINDOW.base().is_some()
    }

    /// A controller is attached (the tree had the node and the bus bound it).
    pub fn pwm_has_hardware() -> bool {
        bound()
    }

    /// Bring up the controller the bus bound at `base`, stopped.
    /// `Err` when a controller is already attached.
    pub fn pwm_attach(base: usize) -> Result<(), Taken> {
        WINDOW.attach(base)?;
        // One shared instance, so disable once, not once per channel.
        reg_write(PWMCFG, 0);
        Ok(())
    }

    // Enable and scale live in one `PWMCFG` for all four channels, so
    // `pwm_enable`, `pwm_disable` and `pwm_set_period` are instance-wide
    // whatever channel they name. They do not touch `PWMCMP`, so another
    // channel's last duty is live again the moment the shared bit flips.
    //
    // The `Pwm` interface refuses such a write by its reach, not by the
    // channel the caller named. `pwm_domain` says a write named for any
    // channel reaches all four, and the op is refused when any channel in
    // that reach is a motor's (`pwm_control_reaches_a_motor`). This driver
    // cannot see the caller's capability table, so an in-kernel caller still
    // gets the instance-wide update. The gate matches this SiFive programming
    // (`PWM_DOMAIN_VF2_DRIVER`). The board's OpenCores part does not
    // (`PWM_DOMAIN_INDEPENDENT_8`).
    pub fn pwm_enable(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        // Instance-wide. Read-modify-write so the scale bits survive.
        // `PWMCMP` is per-channel and this store does not touch it.
        let cfg = reg_read(PWMCFG) | CFG_EN_ALWAYS | CFG_ZERO_CMP;
        reg_write(PWMCFG, cfg);
        0
    }

    pub fn pwm_disable(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        // Clears the shared enable, so all four outputs stop. This layout
        // has no way to disable one channel and leave another running.
        let cfg = reg_read(PWMCFG) & !CFG_EN_ALWAYS;
        reg_write(PWMCFG, cfg);
        0
    }

    /// [`pwm_disable`] for the panic handler. Reads `PWMCFG` and writes it
    /// back with the enable bit clear. No lock.
    ///
    /// The enable bit is shared, so a wheel's channel goes off too. That is
    /// acceptable in a panic. The stop already wrote that compare to 0%, and
    /// a disabled output stays stopped.
    ///
    /// A `PWMCFG` writer on another hart can put the enable bit back if it
    /// read before this store and writes after it. The compare registers are
    /// still at 0%.
    pub fn pwm_disable_panic(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        reg_write(PWMCFG, reg_read(PWMCFG) & !CFG_EN_ALWAYS);
        0
    }

    /// Set the shared period, in nanoseconds, by programming `PWMCFG`'s scale
    /// field. `ch` is unused. Every channel on this instance shares one
    /// period. The motor call sites still pass a channel.
    pub fn pwm_set_period(ch: u32, period_ns: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || period_ns == 0 || !bound() { return -1; }
        let period_cycles = PWM_CLK_HZ * period_ns as u64 / 1_000_000_000;
        let mut scale = 0u32;
        let mut counts = period_cycles;
        while counts > CMP_MAX as u64 && scale < 15 {
            scale += 1;
            counts >>= 1;
        }
        let cfg = (reg_read(PWMCFG) & !CFG_SCALE_MASK) | (scale & CFG_SCALE_MASK);
        reg_write(PWMCFG, cfg);
        let _ = counts; // scale is the only period control. Nothing else takes this count.
        0
    }

    /// Always -1. A nanosecond duty needs the shared period to become a
    /// compare count, and this module does not cache that period. Use
    /// `pwm_set_duty_pct`.
    pub fn pwm_set_duty(_ch: u32, _duty_ns: u32) -> i32 {
        -1
    }

    /// Duty as a percentage of `CMP_MAX`, written only to this channel's
    /// `PWMCMP`. -1 when the channel is held and `pct` is not the held duty.
    pub fn pwm_set_duty_pct(ch: u32, pct: u32) -> i32 {
        match write_pct(ch, pct) {
            Some((_, true)) => 0,
            _ => -1,
        }
    }

    /// Channels the kernel stop is holding (`crate::pwm_hold`).
    static HOLD: ChanHold = ChanHold::new();

    /// `PWMCMP` value of `pct` percent.
    fn cmp_of(pct: u32) -> u32 {
        (CMP_MAX as u64 * pct.min(100) as u64 / 100) as u32
    }

    /// `PWMCMP` of `ch`, read back, as a percent.
    fn pct_now(ch: u32) -> u32 {
        let back = reg_read(pwmcmp_offset(ch)).min(CMP_MAX);
        ((back as u64 * 100 + CMP_MAX as u64 / 2) / CMP_MAX as u64) as u32
    }

    /// Shared by `pwm_set_duty_pct` and the reporting form. The readback, and
    /// whether the hold let the command stand (before the store and after).
    fn write_pct(ch: u32, pct: u32) -> Option<(u32, bool)> {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return None; }
        if let Some(h) = HOLD.held(ch).filter(|&h| h != pct.min(100)) { return Some((h, false)); }
        reg_write(pwmcmp_offset(ch), cmp_of(pct));
        let stands = match HOLD.held_after(ch) {
            Some(h) => {
                reg_write(pwmcmp_offset(ch), cmp_of(h));
                h == pct.min(100)
            }
            None => true,
        };
        Some((pct_now(ch), stands))
    }

    /// [`pwm_set_duty_pct`], plus the duty `PWMCMP` holds after the write,
    /// read straight back. `None` means the channel does not exist. On a
    /// channel the kernel stop holds, a duty that would change it is refused
    /// and the readback is the held duty.
    ///
    /// The percent is recovered from the compare value, so it is the
    /// hardware's number rather than the argument echoed back. A scale change
    /// that clamps the compare, or a write that does not land, shows up as a
    /// different percent.
    ///
    /// Not atomic with the write, unlike the simulation. No software lock
    /// covers this MMIO path. Another writer of the same channel can land
    /// between the two register accesses. On a board `PWMCMP` has one owner
    /// per wheel. This is a readback, not a claim that the two accesses
    /// exclude anyone else.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        write_pct(ch, pct).map(|(applied, _)| applied)
    }

    /// Duty write for the panic handler and the kernel safe-state drive.
    /// No software lock on this MMIO path, same as `gpio::gpio_write_panic`,
    /// so the update is one store. The channel stays at `pct` until
    /// [`pwm_release`].
    pub fn pwm_set_duty_pct_panic(ch: u32, pct: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        HOLD.hold(ch, pct);
        reg_write(pwmcmp_offset(ch), cmp_of(pct));
        0
    }

    /// Clear the hold [`pwm_set_duty_pct_panic`] left on `ch`.
    pub fn pwm_release(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS { return -1; }
        HOLD.release(ch);
        0
    }

    /// Held duty of `ch`, in percent. `None` when the stop is not holding it.
    pub fn pwm_held(ch: u32) -> Option<u32> {
        HOLD.held(ch)
    }

    pub fn pwm_get(ch: u32) -> Option<PwmChannel> {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return None; }
        let cfg = reg_read(PWMCFG);
        Some(PwmChannel {
            enabled:   cfg & CFG_EN_ALWAYS != 0,
            period_ns: 0, // recovering ns needs the scale field and the assumed clock
            duty_ns:   0,
        })
    }

}

#[cfg(all(feature = "starfive", not(feature = "spacemit")))]
pub use mmio::*;

// SpacemiT K1, `spacemit,k1-pwm`.
//
// One device-tree node per channel, each a PXA PWM with its own window.
// `pwm_k1.rs` has the registers, the period arithmetic, and the function
// clock, which belongs to the platform. The channel number is the hardware
// PWM number, taken from the node's address (`pwm_k1::channel_of`), so a
// channel keeps its number whichever nodes the tree enables. The motors are
// channels 0 and 1, the gripper is 4, the buzzer is 5 (`pwm0`, `pwm1`,
// `pwm4`, `pwm5`). The kernel drives the first `PWM_MAX_CHANNELS`, the
// contiguous block `pwm0`..`pwm7`. A node outside that block is refused at
// attach.
//
// The channels are independent, and this module programs
// `PWM_DOMAIN_INDEPENDENT_8`. There is no shared control register, so a
// `Pwm` capability for channel `n` reaches channel `n` only. There is no
// enable bit. A channel is enabled when `PWMDCR` holds the duty and disabled
// when it holds 0, which is what Linux `pxa_pwm_apply` does for a disabled
// state, and the output sits inactive. A channel starts disabled at duty 0,
// so `pwm_enable` before any duty leaves it low. Absolute nanosecond duty
// works because the period is cached per channel. The period range is the
// function clock's, 78 ns to 5.12 ms. A longer period, such as a 50 Hz
// servo, is refused with -1. See `pwm_k1.rs`.

#[cfg(feature = "spacemit")]
pub mod k1 {
    use super::*;
    use crate::pwm_k1::{self, ChanState, PxaPwm};
    use azos_drv_base::window::{Taken, Window};
    use azos_sync::SpinLock;

    // The channels this module drives are the contiguous block's.
    const _: () = assert!(PWM_MAX_CHANNELS <= pwm_k1::BLOCK_CHANNELS, "PWM_MAX_CHANNELS exceeds pwm0..pwm7");
    // What the capability layer gates on. Independent channels, unless the
    // JH7110 driver is in the image too, in which case the gate is the
    // stricter shared-control domain.
    #[cfg(not(feature = "starfive"))]
    const _: () = assert!(
        !crate::pwm_domain::PWM_DOMAIN.shared_control
            && crate::pwm_domain::PWM_DOMAIN.channels as usize == PWM_MAX_CHANNELS,
        "pwm_domain::PWM_DOMAIN must describe independent channels: each K1 PWM has its own registers"
    );

    /// Each channel's window, attached when the hardware bus binds the node
    /// (`pwm_attach`). Unbound, the channel is absent. Every entry point
    /// answers -1 or `None`, and no register is touched.
    static WINDOWS: [Window; PWM_MAX_CHANNELS] = [const { Window::new() }; PWM_MAX_CHANNELS];

    /// Last command for each channel (`pwm_k1::ChanState`).
    static CHANNELS: [ChanState; PWM_MAX_CHANNELS] = [const { ChanState::new() }; PWM_MAX_CHANNELS];

    /// Serializes one channel's multi-register configuration. A period change
    /// and a duty change are three stores. The stop path does not take it.
    static CONFIG_LOCKS: [SpinLock<()>; PWM_MAX_CHANNELS] = [const { SpinLock::new(()) }; PWM_MAX_CHANNELS];

    /// The controller whose window the bus bound at `base`.
    #[inline(always)]
    fn at(base: usize) -> PxaPwm<azos_drvkit::Window> {
        // SAFETY: the base the bus bound and the kernel mapped; the driver
        // touches only the block's three registers (below 0x10).
        PxaPwm::new(unsafe { azos_drvkit::Window::new(base) })
    }

    /// Channel `ch`'s controller. `None` when `ch` does not exist or no node
    /// is bound to it.
    #[inline(always)]
    fn controller(ch: u32) -> Option<PxaPwm<azos_drvkit::Window>> {
        WINDOWS.get(ch as usize)?.base().map(at)
    }

    /// Any controller is attached (the tree had a PWM node the bus bound).
    pub fn pwm_has_hardware() -> bool {
        WINDOWS.iter().any(|w| w.base().is_some())
    }

    /// Bring up the controller the bus bound at `base`, stopped (`PWMDCR` 0).
    /// `Err` when `base` is not one of the block's windows, or that channel
    /// is already attached.
    pub fn pwm_attach(base: usize) -> Result<(), Taken> {
        let ch = pwm_k1::channel_of(base).filter(|&c| c < PWM_MAX_CHANNELS).ok_or(Taken)?;
        WINDOWS[ch].attach(base)?;
        at(base).set_duty_reg(0);
        azos_records::kprintln!("[PWM] channel {} on SpacemiT K1 controller @ {:#010x}", ch, base);
        Ok(())
    }

    pub fn pwm_enable(ch: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].enable(&pwm)
    }

    pub fn pwm_disable(ch: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].disable(&pwm)
    }

    /// [`pwm_disable`] for the panic handler. [`ChanState::disable`] without
    /// the configuration lock (one atomic store, one register store).
    /// `stop_to` tolerates a racing disable.
    pub fn pwm_disable_panic(ch: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        CHANNELS[ch as usize].disable(&pwm)
    }

    /// Set this channel's period. -1 when it needs a prescale past the 6-bit
    /// field. At the 12.8 MHz function clock that is outside 78 ns..5.12 ms
    /// (`pwm_k1`).
    pub fn pwm_set_period(ch: u32, period_ns: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].set_period(&pwm, period_ns)
    }

    pub fn pwm_set_duty(ch: u32, duty_ns: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].set_duty(&pwm, duty_ns)
    }

    pub fn pwm_set_duty_pct(ch: u32, pct: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].set_duty_pct(&pwm, pct)
    }

    /// [`pwm_set_duty_pct`], plus the duty percent the registers describe
    /// after the write (`ChanState::set_duty_pct_reporting`). `None` when the
    /// channel does not exist, has no controller, or its period is outside
    /// the clock's range.
    ///
    /// Not atomic with the write. Another writer of the same channel can land
    /// between the two register accesses. The config lock orders the
    /// configuration writers. It does not make this readback exclusive.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        let pwm = controller(ch)?;
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].set_duty_pct_reporting(&pwm, pct)
    }

    /// Duty write for the panic handler and the kernel safe-state drive.
    /// No lock. A stalled writer, or a panic on another hart, would make a
    /// lock wait forever. One register store (`ChanState::stop_to`). The stop
    /// is recorded in the channel first, so a writer inside the locked
    /// `configure` stores it again, and a later `pwm_enable` or
    /// `pwm_set_period` does not put the pre-stop duty back. The channel
    /// stays at the stop duty until [`pwm_release`].
    pub fn pwm_set_duty_pct_panic(ch: u32, pct: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        CHANNELS[ch as usize].stop_to(&pwm, pct);
        0
    }

    /// Release `ch` from the hold [`pwm_set_duty_pct_panic`] installed.
    pub fn pwm_release(ch: u32) -> i32 {
        match CHANNELS.get(ch as usize) {
            Some(c) => { c.release(); 0 }
            None => -1,
        }
    }

    /// Stop duty of `ch`, in percent. `None` when nothing is holding it.
    pub fn pwm_held(ch: u32) -> Option<u32> {
        CHANNELS.get(ch as usize)?.held()
    }

    pub fn pwm_get(ch: u32) -> Option<PwmChannel> {
        controller(ch)?;
        let (enabled, period_ns, duty_ns) = CHANNELS[ch as usize].snapshot();
        Some(PwmChannel { enabled, period_ns, duty_ns })
    }
}

#[cfg(all(feature = "spacemit", not(feature = "starfive")))]
pub use k1::*;

// Both SoC drivers in one image. Same split as `azos_drv_gpio::gpio`. The
// kernel attaches whichever node it has (`jh7110::pwm_attach`,
// `k1::pwm_attach`). Every other entry point uses the JH7110 when that
// controller is attached, and the K1 otherwise.
#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub use mmio as jh7110;
#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub use self::k1 as spacemit_k1;

#[cfg(all(feature = "starfive", feature = "spacemit"))]
mod either {
    use super::{k1 as b, mmio as a, PwmChannel};

    macro_rules! route {
        ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
            #[inline]
            pub fn $name($($arg: $ty),*) -> $ret {
                if a::pwm_has_hardware() { a::$name($($arg),*) } else { b::$name($($arg),*) }
            }
        )*};
    }

    route! {
        pwm_enable(ch: u32) -> i32;
        pwm_disable(ch: u32) -> i32;
        pwm_disable_panic(ch: u32) -> i32;
        pwm_set_period(ch: u32, period_ns: u32) -> i32;
        pwm_set_duty(ch: u32, duty_ns: u32) -> i32;
        pwm_set_duty_pct(ch: u32, pct: u32) -> i32;
        pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32>;
        pwm_set_duty_pct_panic(ch: u32, pct: u32) -> i32;
        pwm_release(ch: u32) -> i32;
        pwm_held(ch: u32) -> Option<u32>;
        pwm_get(ch: u32) -> Option<PwmChannel>;
    }

    pub fn pwm_has_hardware() -> bool {
        a::pwm_has_hardware() || b::pwm_has_hardware()
    }
}

#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub use either::*;
