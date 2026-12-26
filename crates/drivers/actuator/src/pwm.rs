// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Channels a backend here drives. QEMU keeps them in memory. VF2 programs the SiFive layout below. K1 is one PXA controller per channel ([`crate::pwm_k1`]).
pub const PWM_MAX_CHANNELS: usize = 8;

// The capability layer checks `pwm_domain`: every channel a write reaches. It cannot name these constants, so the counts are asserted here. Otherwise the gate can describe a shape this driver no longer has.
const _: () = assert!(
    crate::pwm_domain::PWM_DOMAIN_INDEPENDENT_8.channels as usize == PWM_MAX_CHANNELS,
    "pwm_domain::PWM_DOMAIN_INDEPENDENT_8.channels must equal PWM_MAX_CHANNELS"
);

/// No backend sleeps on a duty or configuration write: the simulation stores atomics, VF2 and K1 write registers (K1 under a spinlock). An io_ring pass may serve `Pwm` and the wheels it drives.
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
    use crate::pwm_range::{duty_fits, period_fits, MOVED, OUT_OF_RANGE};
    use azos_sync::SpinLock;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    // One atomic per field, so `pwm_set_duty_pct_panic` is a single store: no lock, and it cannot tear another field.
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

    /// Period and duty move under this lock, so a range check never sees a stale other field. The stop does not take it: its duty is a percentage of the period already stored.
    static CONFIG_LOCKS: [SpinLock<()>; PWM_MAX_CHANNELS] = [const { SpinLock::new(()) }; PWM_MAX_CHANNELS];

    static HOLD: ChanHold = ChanHold::new();

    fn duty_of(c: &Chan, pct: u32) -> u32 {
        (c.period_ns.load(Ordering::Acquire) as u64 * pct.min(100) as u64 / 100) as u32
    }

    fn pct_now(c: &Chan) -> u32 {
        PwmChannel { enabled: true, period_ns: c.period_ns.load(Ordering::Acquire), duty_ns: c.duty_ns.load(Ordering::Acquire) }.duty_pct()
    }

    pub fn pwm_enable(ch: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        CHANNELS[ch as usize].enabled.store(true, Ordering::Release); 0
    }

    /// [`pwm_enable`] for a caller that looked at the level first: only while the channel stands at it, in one hold with every writer of it. Else `MOVED`.
    pub fn pwm_enable_at(ch: u32, duty_ns: u32, period_ns: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        let c = &CHANNELS[ch as usize];
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        if (c.duty_ns.load(Ordering::Acquire), c.period_ns.load(Ordering::Acquire)) != (duty_ns, period_ns) { return MOVED; }
        c.enabled.store(true, Ordering::Release);
        0
    }

    pub fn pwm_disable(ch: u32) -> i32 {
        if ch as usize >= PWM_MAX_CHANNELS { return -1; }
        CHANNELS[ch as usize].enabled.store(false, Ordering::Release); 0
    }

    /// [`pwm_disable`] for the panic handler: one atomic store, no lock.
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

    /// A held channel keeps its duty percentage across the new period. Any other period shorter than the current duty is `OUT_OF_RANGE`.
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

    /// -1 on a held channel unless this is the duty the stop holds. `OUT_OF_RANGE` for a duty past the period.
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

    /// -1 when the channel is held, unless `pct` is the duty the stop holds.
    pub fn pwm_set_duty_pct(ch: u32, pct: u32) -> i32 {
        match write_pct(ch, pct) {
            Some((_, true)) => 0,
            _ => -1,
        }
    }

    /// [`pwm_set_duty_pct`], plus the percent this call stored, not a later read. `None` means no such channel, so a miss is not reported as 0%.
    /// A later `pwm_get` can see another writer. A held channel refuses a change and reports the held duty.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        write_pct(ch, pct).map(|(applied, _)| applied)
    }

    /// Percent stored, and whether the hold let that command stand.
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

    /// Panic and safe-state duty: one store to this channel's atomic, no lock, so it does not wait on a stalled writer or tear another field.
    /// The channel stays at `pct` until [`pwm_release`].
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

// VisionFive 2 / JH7110. The stores below follow SiFive PWM v0 (`drivers/pwm/pwm-sifive.c`): one shared `PWMCFG`, per-channel `PWMCMP`.
// The DT compatible is `"starfive,jh7110-pwm", "opencores,pwm-v1"`. That part is an OpenCores PTC: its own `CNTR`/`HRC`/`LRC`/`CTRL` per channel, and no shared control register.
// No merged Linux driver for `opencores,pwm-v1` to check against. The `pwm@120d0000` base is right. These stores are still the SiFive model, including a shared `PWMCFG`. `PWM_DOMAIN_INDEPENDENT_8` says the real part has none.
// `PWMCFG` +0x00, shared: scale [3:0], sticky (8), zero-cmp (9), deglitch (10), en-always (12), en-once (13). `PWMCOUNT` +0x08 and `PWMS` +0x10 are shared and unused here. `PWMCMP(i)` is +0x20+4*i, i = 0..3.

#[cfg(feature = "starfive")]
pub mod mmio {
    use super::*;
    use crate::pwm_cfg::{SharedCfg, CFG_EN_ALWAYS, PWMCFG};
    use crate::pwm_hold::ChanHold;
    use azos_drvkit::Mmio;
    use azos_drv_base::window::{Taken, Window};

    /// The `starfive,jh7110-pwm` window. Unbound, every entry point answers -1 or `None` and the registers are not touched.
    static WINDOW: Window = Window::new();

    // `PWMCFG` is one register for all four channels. Scale is a bitfield there, not its own `PWMSCALE`. Only `PWMCMP` is per-channel, indices 0..3.
    #[allow(dead_code, reason = "nothing reads the free-running counter or the scaled view")]
    const PWMCOUNT: usize = 0x08; // shared free-running counter
    #[allow(dead_code, reason = "nothing reads the free-running counter or the scaled view")]
    const PWMS:     usize = 0x10; // shared scaled counter, read-only

    #[inline(always)]
    fn pwmcmp_offset(ch: u32) -> usize { 0x20 + 4 * ch as usize }

    const CFG_SCALE_MASK:  u32 = 0x0F;      // bits [3:0], prescaler
    const CFG_ZERO_CMP:    u32 = 1 << 9;    // reset counter on compare match

    static CFG: SharedCfg = SharedCfg::new();

    /// Only `PWMCMP0`..`3` exist here. Separate from `PWM_MAX_CHANNELS` (8).
    const PWM_MMIO_CHANNELS: usize = 4;

    // The capability gate is `pwm_domain::PWM_DOMAIN` (`PWM_DOMAIN_VF2_DRIVER`: one `PWMCFG`).
    // The real part is `PWM_DOMAIN_INDEPENDENT_8`. The asserts pin the gate to this driver: another channel's holder must not reach the motors through the shared `PWMCFG`.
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

    // The only clock is "apb" (`JH7110_SYSCLK_PWM_APB`), gated from `APB_BUS = STG_AXIAHB / 8`.
    // `WDT_CLK_HZ` is the 24 MHz crystal, undivided. Boot firmware chooses `STG_AXIAHB`, and that rate is not fixed. 24 MHz here is unverified.
    const PWM_CLK_HZ: u64 = 24_000_000;

    /// An unbound read is 0 and an unbound write goes nowhere. Entry points check `bound()` first and answer absent.
    #[inline(always)]
    fn regs() -> Option<azos_drvkit::Window> {
        // SAFETY: the base the bus bound and the kernel mapped; every offset used is one of the controller's word registers.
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

    fn change_cfg(to: impl FnOnce(u32) -> u32) {
        if let Some(r) = regs() {
            CFG.change(&r, to)
        }
    }

    #[inline(always)]
    fn bound() -> bool {
        WINDOW.base().is_some()
    }

    /// A controller is attached (the bus bound the node).
    pub fn pwm_has_hardware() -> bool {
        bound()
    }

    /// Bring up the controller bound at `base`, stopped. `Err` when one is already attached.
    pub fn pwm_attach(base: usize) -> Result<(), Taken> {
        WINDOW.attach(base)?;
        // One shared instance, so disable once, not once per channel.
        change_cfg(|_| 0);
        Ok(())
    }

    // Enable, disable, and period all land in the one `PWMCFG`. The channel argument does not limit the write.
    // `PWMCMP` is left alone, so flipping the shared enable brings the other channels' last duties back.
    // The `Pwm` gate refuses by reach (`pwm_control_reaches_a_motor`) when any reached channel belongs to a motor.
    // This driver cannot see the capability table. An in-kernel caller still updates the whole instance.
    // The gate follows this SiFive programming (`PWM_DOMAIN_VF2_DRIVER`). The board's OpenCores part is `PWM_DOMAIN_INDEPENDENT_8`.
    pub fn pwm_enable(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        // Read-modify-write. A plain store would clear the scale bits.
        change_cfg(|cfg| cfg | CFG_EN_ALWAYS | CFG_ZERO_CMP);
        0
    }

    /// Always `MOVED`: this module keeps no duty and no period to compare (`pwm_get`).
    pub fn pwm_enable_at(ch: u32, _duty_ns: u32, _period_ns: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        crate::pwm_range::MOVED
    }

    pub fn pwm_disable(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        // Clears the shared enable, so all four outputs stop. This layout cannot disable one channel and leave another running.
        change_cfg(|cfg| cfg & !CFG_EN_ALWAYS);
        0
    }

    /// [`pwm_disable`] for the panic handler: clear the shared enable in `PWMCFG`, no lock. Every channel stops, which a panic accepts. The compares stay at the stop's 0%.
    /// A change of `PWMCFG` that read the enable before this store and writes after it clears it again ([`SharedCfg`]).
    pub fn pwm_disable_panic(ch: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || !bound() { return -1; }
        if let Some(r) = regs() {
            CFG.stop(&r);
        }
        0
    }

    /// Shared period, in nanoseconds, via `PWMCFG`'s scale field. `ch` is unused: every channel on this instance shares one period.
    pub fn pwm_set_period(ch: u32, period_ns: u32) -> i32 {
        if ch as usize >= PWM_MMIO_CHANNELS || period_ns == 0 || !bound() { return -1; }
        let period_cycles = PWM_CLK_HZ * period_ns as u64 / 1_000_000_000;
        let mut scale = 0u32;
        let mut counts = period_cycles;
        while counts > CMP_MAX as u64 && scale < 15 {
            scale += 1;
            counts >>= 1;
        }
        change_cfg(|cfg| (cfg & !CFG_SCALE_MASK) | (scale & CFG_SCALE_MASK));
        let _ = counts; // the scale field is the only period control; this count is not programmed
        0
    }

    /// Always -1. A nanosecond duty needs the shared period, which this module does not cache. Use `pwm_set_duty_pct`.
    pub fn pwm_set_duty(_ch: u32, _duty_ns: u32) -> i32 {
        -1
    }

    /// Percent of `CMP_MAX`, written only to this channel's `PWMCMP`. -1 when the channel is held and `pct` is not the held duty.
    pub fn pwm_set_duty_pct(ch: u32, pct: u32) -> i32 {
        match write_pct(ch, pct) {
            Some((_, true)) => 0,
            _ => -1,
        }
    }

    static HOLD: ChanHold = ChanHold::new();

    fn cmp_of(pct: u32) -> u32 {
        (CMP_MAX as u64 * pct.min(100) as u64 / 100) as u32
    }

    fn pct_now(ch: u32) -> u32 {
        let back = reg_read(pwmcmp_offset(ch)).min(CMP_MAX);
        ((back as u64 * 100 + CMP_MAX as u64 / 2) / CMP_MAX as u64) as u32
    }

    /// Readback percent, and whether the hold let the command stand. Checked before the store and again after.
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

    /// [`pwm_set_duty_pct`], plus the duty `PWMCMP` holds after the write. `None` if the channel does not exist.
    /// A held channel refuses a change, and the readback is the held duty.
    /// Decoded from the compare, so a clamp or a dropped write shows up. No software lock on this path: another writer of this channel can land between the store and the read.
    /// On a board, `PWMCMP` has one owner per wheel. The readback does not claim those two accesses exclude anyone else.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        write_pct(ch, pct).map(|(applied, _)| applied)
    }

    /// Panic and safe-state duty. No software lock on this path, so the update is one store. The channel stays at `pct` until [`pwm_release`].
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
            period_ns: 0, // ns needs the scale field and the clock we assumed
            duty_ns:   0,
        })
    }

}

#[cfg(all(feature = "starfive", not(feature = "spacemit")))]
pub use mmio::*;

// SpacemiT K1, `spacemit,k1-pwm`. One device-tree node per channel, each a PXA PWM with its own window.
// The channel number is the hardware PWM number, from the node's address (`pwm_k1::channel_of`), so it stays put whichever nodes the tree enables.
// Motors are 0 and 1, the gripper is 4, the buzzer is 5 (`pwm0`, `pwm1`, `pwm4`, `pwm5`). The kernel drives `pwm0`..`pwm7`. A node outside that block is refused at attach.
// Independent channels (`PWM_DOMAIN_INDEPENDENT_8`): no shared control register, so a `Pwm` capability for `n` reaches only `n`. There is no enable bit.
// Enabled means `PWMDCR` holds the duty. Disabled means it holds 0 and the output sits inactive, same as Linux `pxa_pwm_apply`.
// A channel starts at duty 0, so `pwm_enable` before any duty leaves it low.
// Nanosecond duty works because the period is cached per channel. The function clock allows 78 ns to 5.12 ms. A longer period, such as a 50 Hz servo, is refused with -1.

#[cfg(feature = "spacemit")]
pub mod k1 {
    use super::*;
    use crate::pwm_k1::{self, ChanState, PxaPwm};
    use azos_drv_base::window::{Taken, Window};
    use azos_sync::SpinLock;

    const _: () = assert!(PWM_MAX_CHANNELS <= pwm_k1::BLOCK_CHANNELS, "PWM_MAX_CHANNELS exceeds pwm0..pwm7");
    // Capability gate for this image. Independent channels, or the stricter shared-control domain when the JH7110 driver is linked in too.
    #[cfg(not(feature = "starfive"))]
    const _: () = assert!(
        !crate::pwm_domain::PWM_DOMAIN.shared_control
            && crate::pwm_domain::PWM_DOMAIN.channels as usize == PWM_MAX_CHANNELS,
        "pwm_domain::PWM_DOMAIN must describe independent channels: each K1 PWM has its own registers"
    );

    /// Each channel's window. Unbound, the channel is absent: entry points answer -1 or `None`, and no register is touched.
    static WINDOWS: [Window; PWM_MAX_CHANNELS] = [const { Window::new() }; PWM_MAX_CHANNELS];

    /// Last commanded enable, period, and duty.
    static CHANNELS: [ChanState; PWM_MAX_CHANNELS] = [const { ChanState::new() }; PWM_MAX_CHANNELS];

    /// Serializes one channel's multi-register configuration. A period change and a duty change are three stores. The stop path does not take it.
    static CONFIG_LOCKS: [SpinLock<()>; PWM_MAX_CHANNELS] = [const { SpinLock::new(()) }; PWM_MAX_CHANNELS];

    #[inline(always)]
    fn at(base: usize) -> PxaPwm<azos_drvkit::Window> {
        // SAFETY: the base the bus bound and the kernel mapped; the driver touches only the block's three registers (below 0x10).
        PxaPwm::new(unsafe { azos_drvkit::Window::new(base) })
    }

    /// `None` when `ch` is out of range, or no node is bound to it.
    #[inline(always)]
    fn controller(ch: u32) -> Option<PxaPwm<azos_drvkit::Window>> {
        WINDOWS.get(ch as usize)?.base().map(at)
    }

    /// Any controller is attached (the tree had a PWM node the bus bound).
    pub fn pwm_has_hardware() -> bool {
        WINDOWS.iter().any(|w| w.base().is_some())
    }

    /// Bring up the controller bound at `base`, stopped (`PWMDCR` 0). `Err` when `base` is outside the block, or that channel is already attached.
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

    /// [`ChanState::enable_at`], in one hold with every writer of the level.
    pub fn pwm_enable_at(ch: u32, duty_ns: u32, period_ns: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].enable_at(&pwm, duty_ns, period_ns)
    }

    pub fn pwm_disable(ch: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].disable(&pwm)
    }

    /// [`pwm_disable`] for the panic handler: [`ChanState::disable`] without the configuration lock (one atomic store, one register store). `stop_to` tolerates a racing disable.
    pub fn pwm_disable_panic(ch: u32) -> i32 {
        let Some(pwm) = controller(ch) else { return -1 };
        CHANNELS[ch as usize].disable(&pwm)
    }

    /// -1 when the prescale does not fit the 6-bit field: outside 78 ns..5.12 ms at the 12.8 MHz function clock.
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

    /// [`pwm_set_duty_pct`], plus the percent the registers describe after the write. `None` when the channel is missing, unbound, or its period is outside the clock.
    /// Another writer of the same channel can land between the accesses. The config lock orders configuration writers. It does not make this readback exclusive.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        let pwm = controller(ch)?;
        let _guard = CONFIG_LOCKS[ch as usize].lock();
        CHANNELS[ch as usize].set_duty_pct_reporting(&pwm, pct)
    }

    /// Panic and safe-state duty, no lock. A stalled writer, or a panic on another hart, would wait forever. One register store (`ChanState::stop_to`).
    /// The stop is recorded first, so a writer inside the locked `configure` stores it again, and a later `pwm_enable` or `pwm_set_period` does not put the pre-stop duty back. Stays until [`pwm_release`].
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

// Both SoC drivers in one image. The kernel attaches whichever node it has. Every other entry point uses the JH7110 when that controller is attached, and the K1 otherwise.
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
        pwm_enable_at(ch: u32, duty_ns: u32, period_ns: u32) -> i32;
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
