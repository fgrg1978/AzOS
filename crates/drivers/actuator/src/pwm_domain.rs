// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which PWM channels one control-register write actually reaches.
//!
//! A capability names a channel (`HandleKind::Pwm(ch)`). The JH7110 does not
//! work that way. `PWMCFG` is one register for the whole four-channel
//! instance and holds both the enable bit (`EN_ALWAYS`) and the prescaler
//! (`scale[3:0]`). On `vf2`, `pwm_enable(2)`, `pwm_disable(2)` and
//! `pwm_set_period(2, _)` each also touch channels 0, 1 and 3.
//!
//! The caller has to hold every channel the write will reach, not only the
//! one it named. This file stays out of `pwm.rs` because that file calls
//! `SpinLock::get_mut_unchecked` on its panic path, and the host stand-in in
//! `tests/host/cap-tests/shims/sync` does not provide it. Its note says a
//! faithful version would be UB on the host. `tests/host/drivers-tests` pulls
//! modules with `#[path]`, so a predicate inside `pwm.rs` cannot be linked
//! into a host test. Nothing here touches MMIO.

/// How one PWM instance is owned.
///
/// `shared_control` is the awkward case. Enable and the prescaler then sit in
/// one register for every channel, and a write named for one channel is a
/// write to all of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PwmDomain {
    /// Channels on this instance. A capability may name a different count.
    /// See `PWM_DOMAIN_VF2_DRIVER`.
    pub channels: u32,
    /// Enable and period share one register covering every channel.
    pub shared_control: bool,
}

impl PwmDomain {
    pub const fn new(channels: u32, shared_control: bool) -> Self {
        PwmDomain { channels, shared_control }
    }
}

/// Eight independent channels. A control write named for one channel reaches
/// only that channel.
///
/// The JH7110 PWM is this shape in hardware. The DT compatible is
/// `"starfive,jh7110-pwm", "opencores,pwm-v1"`, an OpenCores PTC core, not a
/// SiFive PWM. See `pwm.rs` and the `pwm@120d0000` node it binds. The PTC
/// core (out-of-tree `pwm-ocores.c`) gives each of 8 channels its own
/// `CNTR`/`HRC`/`LRC`/`CTRL` block and has no instance-wide `PWMCFG`. A `vf2`
/// build does not gate on this constant. See [`PWM_DOMAIN_VF2_DRIVER`].
///
/// `pwm::sim` matches it. Eight `PwmChannel` records, and a write to one
/// reaches only that one. The SpacemiT K1 does too (`pwm::k1`, `pwm_k1.rs`).
/// `pwm0`..`pwm7` of `spacemit,k1-pwm` are PXA PWM blocks
/// (`marvell,pxa910-pwm`), one window per channel, with no register shared
/// between them.
pub const PWM_DOMAIN_INDEPENDENT_8: PwmDomain = PwmDomain::new(8, false);

/// What the `vf2` driver in this tree programs. `pwm.rs` uses the SiFive
/// layout, 4 channels sharing one `PWMCFG`, so enable, disable and set-period
/// named for any channel reach all four. A `vf2` build gates capabilities on
/// this until `pwm.rs` programs the OpenCores PTC layout in
/// [`PWM_DOMAIN_INDEPENDENT_8`]. `pwm.rs` asserts that the gate and the driver
/// agree.
pub const PWM_DOMAIN_VF2_DRIVER: PwmDomain = PwmDomain::new(4, true);

/// Domain this build drives. With the SpacemiT driver in the image as well,
/// still this one. It is the stricter of the two, so a write is taken to
/// reach the whole group and a K1 controller in that image is gated as if its
/// channels shared a control register.
#[cfg(feature = "starfive")]
pub const PWM_DOMAIN: PwmDomain = PWM_DOMAIN_VF2_DRIVER;
/// Each channel has its own registers. This build does not share a `PWMCFG`.
#[cfg(not(feature = "starfive"))]
pub const PWM_DOMAIN: PwmDomain = PWM_DOMAIN_INDEPENDENT_8;

/// Bitmask of channels a control write named for `ch` actually reaches.
///
/// Enable, disable and period. On the JH7110 those live in the shared
/// `PWMCFG`. Duty is not in this mask. `PWMCMP` is per-channel, and
/// `pwm_set_duty_pct` writes only `pwmcmp_offset(ch)`.
///
/// An out-of-range `ch` returns 0. The driver entry points already answer -1
/// for that. An error from here would turn that -1 into `E_PERM`, and the
/// difference would tell a caller which channels exist.
pub fn pwm_control_reach(domain: PwmDomain, ch: u32) -> u32 {
    if ch >= domain.channels {
        return 0;
    }
    if domain.shared_control {
        // `channels` is 4 or 8, so this shift stays inside a `u32`.
        (1u32 << domain.channels) - 1
    } else {
        1u32 << ch
    }
}

/// Whether `holds` covers every channel a control write named for `ch` reaches.
///
/// `holds(c)` means the caller may write channel `c`. On a shared-control
/// instance the write needs the whole instance. On an independent one it
/// needs `ch`.
///
/// An empty reach (out-of-range `ch`) is allowed. Nothing is written, and the
/// driver still returns -1. Same reason as [`pwm_control_reach`].
pub fn pwm_control_allowed<F: Fn(u32) -> bool>(domain: PwmDomain, ch: u32, holds: F) -> bool {
    let reach = pwm_control_reach(domain, ch);
    let mut c = 0u32;
    while c < domain.channels {
        if reach & (1u32 << c) != 0 && !holds(c) {
            return false;
        }
        c += 1;
    }
    true
}
