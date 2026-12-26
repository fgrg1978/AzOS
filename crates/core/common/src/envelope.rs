// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ceilings shared by the filesystem, network, config, updater and scheduler. None of those can depend on the effect gate.
//! `cautious` delete keeps a snapshot. `slow` delete is a truncate only. `contained` deletes nothing. Egress narrows to loopback. `rt_time` goes from a whole hart to none.

pub const LEVELS: u8 = 4;

/// The record's op word, in order of how much the op destroys. Truncate keeps the head. A snapshot drop loses a generation of the volume.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DeleteOp {
    Truncate = 1,
    /// A rename whose target name already holds a file.
    Replace = 2,
    Unlink = 3,
    /// Frees blocks that only this snapshot still holds.
    SnapshotDrop = 4,
}

impl DeleteOp {
    pub const fn from_u8(n: u8) -> Option<DeleteOp> {
        match n {
            1 => Some(DeleteOp::Truncate),
            2 => Some(DeleteOp::Replace),
            3 => Some(DeleteOp::Unlink),
            4 => Some(DeleteOp::SnapshotDrop),
            _ => None,
        }
    }

    /// A level above `contained` is treated as `contained`.
    pub const fn permitted(self, level: u8) -> bool {
        let ceiling = match level {
            0 => DeleteOp::SnapshotDrop as u8,
            1 => DeleteOp::Unlink as u8,
            2 => DeleteOp::Truncate as u8,
            _ => 0,
        };
        self as u8 <= ceiling
    }
}

/// Loopback, and one of this node's own addresses, has no class. The packet never leaves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DestClass {
    /// Link-local unicast, link-scoped multicast, and the limited broadcast: no router forwards them.
    Link = 1,
    /// RFC 1918, 100.64.0.0/10, and IPv6 unique-local.
    Private = 2,
    /// Past the private ranges. The packet would leave the site.
    Public = 3,
    /// No unicast host of the link or the site: multicast a router forwards, 240.0.0.0/4, and the unspecified address. Only a `full` envelope reaches it.
    Special = 4,
}

impl DestClass {
    pub const fn from_u8(n: u8) -> Option<DestClass> {
        match n {
            1 => Some(DestClass::Link),
            2 => Some(DestClass::Private),
            3 => Some(DestClass::Public),
            4 => Some(DestClass::Special),
            _ => None,
        }
    }

    pub const fn permitted(self, level: u8) -> bool {
        let reach = match level {
            0 => DestClass::Special as u8,
            1 => DestClass::Private as u8,
            2 => DestClass::Link as u8,
            _ => 0,
        };
        self as u8 <= reach
    }
}

/// `None` for `127.0.0.0/8`. Whether an address is one of the node's own is the network stack's to say.
pub const fn classify_v4(a: [u8; 4]) -> Option<DestClass> {
    if a[0] == 127 {
        return None;
    }
    if a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 {
        return Some(DestClass::Special);
    }
    if a[0] == 255 && a[1] == 255 && a[2] == 255 && a[3] == 255 {
        return Some(DestClass::Link);
    }
    // 224.0.0.0/24 is the local network control block; the rest of 224/4 is forwarded, 240/4 is reserved.
    if a[0] == 224 && a[1] == 0 && a[2] == 0 {
        return Some(DestClass::Link);
    }
    if a[0] >= 224 {
        return Some(DestClass::Special);
    }
    if a[0] == 169 && a[1] == 254 {
        return Some(DestClass::Link);
    }
    if a[0] == 10
        || (a[0] == 172 && a[1] >= 16 && a[1] <= 31)
        || (a[0] == 192 && a[1] == 168)
        || (a[0] == 100 && a[1] >= 64 && a[1] <= 127)
    {
        return Some(DestClass::Private);
    }
    Some(DestClass::Public)
}

/// `None` for `::1`. `::` is [`DestClass::Special`]. An IPv4-mapped address is classed by its IPv4 half.
pub const fn classify_v6(a: [u8; 16]) -> Option<DestClass> {
    let mut i = 0;
    let mut zero_prefix = true;
    while i < 10 {
        if a[i] != 0 {
            zero_prefix = false;
        }
        i += 1;
    }
    if zero_prefix {
        if a[10] == 0xff && a[11] == 0xff {
            return classify_v4([a[12], a[13], a[14], a[15]]);
        }
        if a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0 {
            if a[15] == 1 {
                return None;
            }
            if a[15] == 0 {
                return Some(DestClass::Special);
            }
        }
    }
    // ff00::/8 multicast: only interface-local and link-local scope with no embedded-RP flag stay on the link.
    if a[0] == 0xff {
        let flags = a[1] >> 4;
        let scope = a[1] & 0x0f;
        return Some(if flags < 4 && (scope == 1 || scope == 2) { DestClass::Link } else { DestClass::Special });
    }
    // fe80::/10 link-local.
    if a[0] == 0xfe && a[1] & 0xc0 == 0x80 {
        return Some(DestClass::Link);
    }
    // fc00::/7 unique-local.
    if a[0] & 0xfe == 0xfc {
        return Some(DestClass::Private);
    }
    Some(DestClass::Public)
}

/// The record's op word, ordered by how much the write can hurt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ConfigOp {
    Tune = 1,
    /// The e-stop pin, the watchdog, the panic reboot.
    Arm = 2,
    /// The OTA listener, the bench halt, the autorun image, the companion's address. A signed `CONFIG.INI` protects these first.
    Open = 3,
}

impl ConfigOp {
    pub const fn from_u8(n: u8) -> Option<ConfigOp> {
        match n {
            1 => Some(ConfigOp::Tune),
            2 => Some(ConfigOp::Arm),
            3 => Some(ConfigOp::Open),
            _ => None,
        }
    }

    /// Any other key is [`ConfigOp::Tune`].
    pub fn of_key(key: &[u8]) -> ConfigOp {
        match key {
            b"ota_auto_recv_port" | b"bench_boot" | b"autorun" => ConfigOp::Open,
            // The only peer the containment exemption lets a socket reach.
            b"behavior_server_ip" | b"behavior_server_port"
                if !cfg!(feature = "config-companion-tune-canary") => ConfigOp::Open,
            b"estop_gpio_pin" | b"watchdog_ms" | b"panic_reboot_ms" => ConfigOp::Arm,
            _ => ConfigOp::Tune,
        }
    }

    /// Out-of-range levels behave as `contained`.
    pub const fn permitted(self, level: u8) -> bool {
        let ceiling = match level {
            0 => ConfigOp::Open as u8,
            1 => ConfigOp::Arm as u8,
            2 => ConfigOp::Tune as u8,
            _ => 0,
        };
        self as u8 <= ceiling
    }
}

/// The first eight bytes, little-endian, zero padded. Enough to tell `estop_gpio_pin` from `watchdog_ms` in a dump.
pub fn key_word(key: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let n = key.len().min(8);
    b[..n].copy_from_slice(&key[..n]);
    u64::from_le_bytes(b)
}

/// The record's op word, in the order it destroys the running system's options.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum OtaOp {
    /// The inactive slot. A refusal here has changed nothing.
    Stage = 1,
    /// The boot record names the staged slot.
    Switch = 2,
    /// The boot record names the last good slot again.
    Rollback = 3,
}

impl OtaOp {
    pub const fn from_u8(n: u8) -> Option<OtaOp> {
        match n {
            1 => Some(OtaOp::Stage),
            2 => Some(OtaOp::Switch),
            3 => Some(OtaOp::Rollback),
            _ => None,
        }
    }

    /// `cautious` stages only, so one Domain can prepare an update another switches or rolls back. Higher levels match `contained`.
    pub const fn permitted(self, level: u8) -> bool {
        let ceiling = match level {
            0 => OtaOp::Rollback as u8,
            1 => OtaOp::Stage as u8,
            _ => 0,
        };
        self as u8 <= ceiling
    }
}

/// The row's `ota` ceiling plus one. An unbadged call is 0 and is held back.
pub const fn ota_badge(level: u8) -> u32 {
    level as u32 + 1
}

/// `None` for an unbadged call, or a badge that names no level.
pub const fn ota_badge_level(badge: u64) -> Option<u8> {
    if badge == 0 || badge > u8::MAX as u64 + 1 {
        return None;
    }
    Some((badge - 1) as u8)
}

impl OtaOp {
    /// An invalid badge holds nothing. The installer cannot tell whose row it would stage.
    pub const fn held_by_badge(self, badge: u64) -> bool {
        match ota_badge_level(badge) {
            Some(level) => self.permitted(level),
            None => false,
        }
    }
}

/// Parts per million of a whole hart.
pub const RT_PPM: u32 = 1_000_000;

/// What a Domain may have booked, all its tasks and CPUs together. `full` is not held to its number: the scheduler's own admission is the limit. `cautious` is half, `slow` a tenth, `contained` none.
pub const RT_CEILING_PPM: [u32; LEVELS as usize] = [RT_PPM, RT_PPM / 2, RT_PPM / 10, 0];

/// A level past the last one uses the last entry.
pub const fn rt_ceiling_ppm(level: u8) -> u32 {
    RT_CEILING_PPM[if level < LEVELS { level as usize } else { LEVELS as usize - 1 }]
}

/// May a Domain of `level` have `density_ppm` booked, all its tasks and CPUs together? `full` is held by the scheduler's admission alone.
pub const fn rt_permitted(level: u8, density_ppm: u32) -> bool {
    level == 0 || density_ppm <= rt_ceiling_ppm(level)
}

/// Takes the whole machine down. Nothing tighter than `full` lets one through.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum PowerOp {
    Off = 1,
    Reboot = 2,
    Suspend = 3,
}

/// Config and OTA are the calling task's. The hook finds that task. A reservation names the task it admits, a power op its caller.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    Config { op: ConfigOp, key: u64 },
    Ota { op: OtaOp, slot: u8 },
    RtTime { tid: u32, density_ppm: u32 },
    /// What [`Self::RtTime`] would answer now. Nothing is written.
    RtTimeDry { tid: u32, density_ppm: u32 },
    Power { op: PowerOp, tid: u32 },
}

/// `false` is a refusal the gate has already written down, but for [`Ask::RtTimeDry`].
pub type AskGate = fn(Ask) -> bool;

crate::ro_hook! {
    static ASK_GATE: AskGate;
}

/// With no gate installed, every ask is allowed.
pub fn set_ask_gate(f: AskGate) {
    ASK_GATE.set(f);
}

/// Hooks are process-wide in a host test.
#[cfg(not(any(target_os = "none", target_os = "azos")))]
pub fn clear_ask_gate_for_test() {
    ASK_GATE.clear_for_tests();
}

/// `true` when no gate is installed.
pub fn asked(a: Ask) -> bool {
    match ASK_GATE.get() {
        Some(f) => f(a),
        None => true,
    }
}

pub fn config_write_admitted(key: &[u8]) -> bool {
    asked(Ask::Config { op: ConfigOp::of_key(key), key: key_word(key) })
}

/// A setting a person's stop depends on: the button's line, the road a signed stop comes in by, or the rate its reader wakes at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StopSetting {
    /// The key's [`key_word`].
    Config { key: u64 },
    /// Every key back to its default.
    ConfigDefaults,
    TickRate { hz: u64 },
    /// A network interface handed to a program.
    Nic { ifindex: u8 },
    /// A new network address.
    Address,
}

impl StopSetting {
    /// `(value, op)` of the refusal's `safety-line` record. The ops start above every `Gpio` op.
    pub const fn words(self) -> (u64, u64) {
        match self {
            StopSetting::Config { key } => (key, 0x100),
            StopSetting::ConfigDefaults => (0, 0x101),
            StopSetting::TickRate { hz } => (hz, 0x102),
            StopSetting::Nic { ifindex } => (ifindex as u64, 0x103),
            StopSetting::Address => (0, 0x104),
        }
    }
}

/// Keys that reach a person's stop. The receiver's kill channel and thresholds, and the signed stop's key and transports, are no keys: the build and the boot fix them.
pub fn is_stop_key(key: &[u8]) -> bool {
    matches!(key, b"estop_gpio_pin" | b"net_ip" | b"net_mask" | b"net_gateway" | b"dhcp" | b"sched_hz")
}

crate::ro_hook! {
    /// `true` while the machine is live, and the refusal is recorded.
    static SETTING_HOLD: fn(StopSetting) -> bool;
}

pub fn set_setting_hold(f: fn(StopSetting) -> bool) {
    SETTING_HOLD.set(f);
}

#[cfg(not(any(target_os = "none", target_os = "azos")))]
pub fn clear_setting_hold_for_test() {
    SETTING_HOLD.clear_for_tests();
}

/// Whether `s` may not change now, whatever right the caller has. Nothing is held on an image with no actuation core.
pub fn setting_held(s: StopSetting) -> bool {
    SETTING_HOLD.get().is_some_and(|held| held(s))
}
