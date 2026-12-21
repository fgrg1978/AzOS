// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device names its own class, so a flash stick posing as a keyboard types with the user's rights (`usb-authorize`).
//! Class, then the hubs above it, then its other interfaces. `[device.*]` rows cannot name USB yet, so `HWBUS_AUTOBIND_TOPOLOGY` defaults `USB_HID_ADMIT` to n.

use azos_decision::{Rule, Verdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub admit_hid: bool,
    /// 0: only a device on a root port.
    pub max_tier: u8,
    pub refuse_composite: bool,
}

impl Policy {
    pub const BUILD: Policy = Policy {
        admit_hid: azos_limits::USB_HID_ADMIT,
        max_tier: azos_limits::USB_BIND_MAX_TIER as u8,
        refuse_composite: azos_limits::USB_HID_REFUSE_COMPOSITE,
    };
}

/// Third number stored in the authorize record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Authorized = 0,
    NoRow = 1,
    HubNotTrusted = 2,
    CompositeDiffers = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub root_port: u8,
    pub vid_pid: u32,
    pub triple: u32,
    pub tier: u8,
    pub composite_conflict: bool,
}

/// Mass storage, communications and its data class, a wireless controller.
pub const fn conflicting_class(class: u8) -> bool {
    matches!(class, 0x02 | 0x08 | 0x0a | 0xe0)
}

pub fn decide(p: &Policy, f: &Facts) -> Reason {
    if !p.admit_hid {
        return Reason::NoRow;
    }
    if f.tier > p.max_tier {
        return Reason::HubNotTrusted;
    }
    if p.refuse_composite && f.composite_conflict {
        return Reason::CompositeDiffers;
    }
    Reason::Authorized
}

pub fn record(f: &Facts, reason: Reason) {
    let verdict = if reason == Reason::Authorized { Verdict::Admit } else { Verdict::Refuse };
    azos_decision::record(Rule::UsbAuthorize, verdict, f.root_port as u32, [f.vid_pid as u64, f.triple as u64, reason as u64]);
}
