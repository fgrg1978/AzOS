// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frozen `#[repr(C)]` layouts. Add fields only at the end.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SensorState {
    pub timestamp_us: u64,
    pub battery_mv: u32,
    /// 0..=10000.
    pub battery_soc_centipercent: u16,
    /// Bit `n` set means switch `n` is triggered.
    pub bumpers: u16,
    /// `u32::MAX` means no reading.
    pub range_front_mm: u32,
    /// `u32::MAX` means no reading.
    pub range_rear_mm: u32,
    pub safety_supervisor_tid: u32,
    /// Must be zero.
    pub _reserved: [u32; 4],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct MotorOutput {
    /// Signed, normalised −10000..=10000.
    pub ch0: i16,
    pub ch1: i16,
    pub ch2: i16,
    pub ch3: i16,
    /// Bit `n` means channel `n` is active. Inactive channels ignore `chN`.
    pub active_mask: u8,
    pub _pad: [u8; 3],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct RobotInfo {
    /// 0=wheeled, 1=drone, 2=humanoid, 3=ackermann.
    pub robot_type: u8,
    pub motor_channels: u8,
    pub sensor_channels: u8,
    pub _pad: u8,
    pub abi_version: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SafetyProfile {
    pub max_forward_speed_mmps: u32,
    pub max_rotation_mrad_s: u32,
    pub cliff_cutoff_mm: u32,
    pub battery_low_mv: u32,
    pub geofence_enabled: u8,
    pub estop_latched: u8,
    pub _pad: [u8; 6],
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn sensor_state_size_is_stable() {
        assert_eq!(size_of::<SensorState>(), 48);
    }

    #[test]
    fn motor_output_size_is_stable() {
        assert_eq!(size_of::<MotorOutput>(), 12);
    }

    #[test]
    fn robot_info_size_is_stable() {
        assert_eq!(size_of::<RobotInfo>(), 8);
    }

    #[test]
    fn safety_profile_size_is_stable() {
        assert_eq!(size_of::<SafetyProfile>(), 24);
    }
}
