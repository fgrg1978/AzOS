// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::estop::Held;

pub const RC_CENTER_US: i32 = 1500;
/// Pulse width of a stick at either end, as a deflection from centre.
pub const RC_HALF_TRAVEL_US: i32 = 500;

/// Channels are 1-based as on a transmitter; 0 means none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RcPolicy {
    pub link_timeout_ticks: u64,
    pub ticks_per_ms: u64,
    pub mode_channel: u8,
    pub kill_channel: u8,
    pub switch_high_us: u16,
    pub drive_channel: u8,
    pub steer_channel: u8,
    pub deadband_us: u16,
    pub full_scale_pct: i32,
}

impl RcPolicy {
    /// `timer_freq` is the board timer in Hz.
    pub const fn from_limits(timer_freq: u64) -> Self {
        let ticks_per_ms = if timer_freq / 1000 == 0 { 1 } else { timer_freq / 1000 };
        RcPolicy {
            link_timeout_ticks: azos_limits::RC_LINK_TIMEOUT_MS * ticks_per_ms,
            ticks_per_ms,
            mode_channel: azos_limits::RC_MODE_CHANNEL as u8,
            kill_channel: azos_limits::RC_KILL_CHANNEL as u8,
            switch_high_us: azos_limits::RC_SWITCH_HIGH_US as u16,
            drive_channel: azos_limits::RC_DRIVE_CHANNEL as u8,
            steer_channel: azos_limits::RC_STEER_CHANNEL as u8,
            deadband_us: azos_limits::RC_STICK_DEADBAND_US as u16,
            full_scale_pct: azos_limits::RC_STICK_FULL_SCALE_PCT as i32,
        }
    }
}

/// What the receiver says this tick, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcVerdict {
    /// No frame has arrived this boot.
    NoLink,
    /// The failsafe bit (`age_ms == None`), or no fresh frame for the timeout (`Some(age)`).
    LinkLoss { age_ms: Option<u32> },
    /// Kill switch on. `pulse_us` is that channel's pulse width.
    Kill { pulse_us: u16 },
    /// Link fresh and the mode switch is off.
    Passive,
    /// Link fresh, mode switch on. `(left, right)` are stick percent.
    Manual { left: i32, right: i32 },
}

fn channel(channels: &[u16; 16], ch: u8) -> Option<u16> {
    if ch == 0 { return None; }
    channels.get(ch as usize - 1).copied()
}

pub fn stick_pct(pulse_us: u16, deadband_us: u16, full_scale: i32) -> i32 {
    let d = pulse_us as i32 - RC_CENTER_US;
    if d.abs() <= deadband_us as i32 { return 0; }
    (d * full_scale / RC_HALF_TRAVEL_US).clamp(-full_scale, full_scale)
}

pub fn mix(drive: i32, steer: i32, full_scale: i32) -> (i32, i32) {
    ((drive + steer).clamp(-full_scale, full_scale),
     (drive - steer).clamp(-full_scale, full_scale))
}

/// `frames_seen` is whether a frame has arrived this boot. `last_frame` and `now` are timer ticks.
pub fn rc_evaluate(p: &RcPolicy, frames_seen: bool, read: Option<([u16; 16], bool)>,
                   last_frame: u64, now: u64) -> RcVerdict {
    if !frames_seen { return RcVerdict::NoLink; }
    let Some((channels, failsafe)) = read else {
        // A link existed and the driver stopped handing out data.
        return RcVerdict::LinkLoss { age_ms: None };
    };
    if failsafe { return RcVerdict::LinkLoss { age_ms: None }; }
    let age = now.saturating_sub(last_frame);
    if age > p.link_timeout_ticks {
        let ms = age / p.ticks_per_ms;
        return RcVerdict::LinkLoss { age_ms: Some(ms.min(u32::MAX as u64) as u32) };
    }
    if let Some(k) = channel(&channels, p.kill_channel) {
        if k > p.switch_high_us { return RcVerdict::Kill { pulse_us: k }; }
    }
    match channel(&channels, p.mode_channel) {
        Some(m) if m > p.switch_high_us => {
            let drive = channel(&channels, p.drive_channel)
                .map_or(0, |v| stick_pct(v, p.deadband_us, p.full_scale_pct));
            let steer = channel(&channels, p.steer_channel)
                .map_or(0, |v| stick_pct(v, p.deadband_us, p.full_scale_pct));
            let (left, right) = mix(drive, steer, p.full_scale_pct);
            RcVerdict::Manual { left, right }
        }
        _ => RcVerdict::Passive,
    }
}

/// Record detail: 0 is the failsafe bit, otherwise the frame age in ms (at least 1).
pub const fn link_loss_detail(age_ms: Option<u32>) -> u32 {
    match age_ms {
        None => 0,
        Some(0) => 1,
        Some(ms) => ms,
    }
}

/// The receiver's kill switch: a person's stop, at once and in the air too. The flight loop reads it and so does the enforcement task, so it outlives either one.
/// Both may take the same press: the edge is [`Held`]'s. `Some(pulse)` when this call took the latch, for the caller's record.
pub fn kill_step(verdict: RcVerdict) -> Option<u16> {
    let pulse = match verdict {
        RcVerdict::Kill { pulse_us } => Some(pulse_us),
        _ => None,
    };
    let took = Held::RcKill.stop(pulse.is_some(), pulse.unwrap_or(0) as u32) == Some(true);
    pulse.filter(|_| took)
}
