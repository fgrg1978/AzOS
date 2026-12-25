// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Budget classes a signed topology may name, plus the interactive session. Wire `u8`.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SchedClass {
    SafetyCritical = 0,
    HardRT = 1,
    SoftRT = 2,
    BestEffort = 3,
    Idle = 4,
    /// Topology name `session`, reported as `interactive`. Fair-share at the latency QoS tier, and the class with `principal = "user"`. Placed after `Idle` so earlier wire bytes stay put.
    Interactive = 5,
}

impl SchedClass {
    /// Highest urgency first.
    pub const ALL: [Self; 6] = [
        Self::SafetyCritical,
        Self::HardRT,
        Self::SoftRT,
        Self::Interactive,
        Self::BestEffort,
        Self::Idle,
    ];

    /// `None` for an unknown discriminant.
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::SafetyCritical),
            1 => Some(Self::HardRT),
            2 => Some(Self::SoftRT),
            3 => Some(Self::BestEffort),
            4 => Some(Self::Idle),
            5 => Some(Self::Interactive),
            _ => None,
        }
    }

    /// `None` is a class this build does not schedule. The row is refused. The task keeps the priority it was created with.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"safety_critical" => Some(Self::SafetyCritical),
            b"hard_rt" => Some(Self::HardRT),
            b"soft_rt" => Some(Self::SoftRT),
            b"best_effort" => Some(Self::BestEffort),
            b"session" => Some(Self::Interactive),
            b"idle" => Some(Self::Idle),
            _ => None,
        }
    }

    /// Real-time bands. Their tasks' memory stays committed.
    pub const fn is_realtime(self) -> bool {
        matches!(self, Self::SafetyCritical | Self::HardRT | Self::SoftRT)
    }

    /// [`Self::is_realtime`] of a stored discriminant.
    pub fn raw_is_realtime(raw: u8) -> bool {
        Self::from_raw(raw).is_some_and(Self::is_realtime)
    }

    /// Reported name. `Interactive` is `interactive`. The topology declares it `session`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SafetyCritical => "safety_critical",
            Self::HardRT => "hard_rt",
            Self::SoftRT => "soft_rt",
            Self::BestEffort => "best_effort",
            Self::Idle => "idle",
            Self::Interactive => "interactive",
        }
    }

    /// Starting `HINT_QOS`. Interactive is the latency tier. The task may change it later.
    pub const fn qos_hint(self) -> u32 {
        match self {
            Self::Interactive => azos_abi::syscall_nr::QOS_LATENCY,
            _ => azos_abi::syscall_nr::QOS_DEFAULT,
        }
    }
}
