// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// No MMIO in these predicates. Host tests can call them without the driver.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PwmDomain {
    /// Channels on this instance; a capability may name a different count.
    pub channels: u32,
    /// Enable and period share one register covering every channel.
    pub shared_control: bool,
}

impl PwmDomain {
    pub const fn new(channels: u32, shared_control: bool) -> Self {
        PwmDomain { channels, shared_control }
    }
}

/// K1, the simulator, and the JH7110 OpenCores PTC have per-channel registers.
/// VF2 checks follow the layout its driver programs.
pub const PWM_DOMAIN_INDEPENDENT_8: PwmDomain = PwmDomain::new(8, false);

/// The VF2 driver programs the SiFive layout. Enable, disable, and prescaler writes reach all four channels.
/// That driver asserts this domain matches the registers it writes.
pub const PWM_DOMAIN_VF2_DRIVER: PwmDomain = PwmDomain::new(4, true);

/// The stricter shared domain also gates K1 controllers in the same image.
#[cfg(feature = "starfive")]
pub const PWM_DOMAIN: PwmDomain = PWM_DOMAIN_VF2_DRIVER;
#[cfg(not(feature = "starfive"))]
pub const PWM_DOMAIN: PwmDomain = PWM_DOMAIN_INDEPENDENT_8;

/// On VF2, enable, disable, and period are shared. Duty is a per-channel comparator.
/// An invalid channel returns an empty mask, and the driver reports its usual error for that.
pub fn pwm_control_reach(domain: PwmDomain, ch: u32) -> u32 {
    if ch >= domain.channels {
        return 0;
    }
    if domain.shared_control {
        // Shared domains here have fewer than 32 channels, so the shift stays in range.
        (1u32 << domain.channels) - 1
    } else {
        1u32 << ch
    }
}

/// `holds` has to cover every channel the write reaches.
/// An empty mask passes. The driver still rejects a bad channel on its own.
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
