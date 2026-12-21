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
    Link = 1,
    /// RFC 1918, 100.64.0.0/10, and IPv6 unique-local.
    Private = 2,
    /// Past the private ranges. The packet would leave the site.
    Public = 3,
}

impl DestClass {
    pub const fn from_u8(n: u8) -> Option<DestClass> {
        match n {
            1 => Some(DestClass::Link),
            2 => Some(DestClass::Private),
            3 => Some(DestClass::Public),
            _ => None,
        }
    }

    pub const fn permitted(self, level: u8) -> bool {
        let reach = match level {
            0 => DestClass::Public as u8,
            1 => DestClass::Private as u8,
            2 => DestClass::Link as u8,
            _ => 0,
        };
        self as u8 <= reach
    }
}

/// `None` for `127.0.0.0/8` and the unspecified address. Whether it is one of the node's own addresses is the network stack's to say.
pub const fn classify_v4(a: [u8; 4]) -> Option<DestClass> {
    if a[0] == 127 || (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0) {
        return None;
    }
    // Link-local, multicast, and the limited broadcast.
    if (a[0] == 169 && a[1] == 254) || (a[0] >= 224) {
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

/// `None` for `::1` and `::`. An IPv4-mapped address is classed by its IPv4 half.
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
        if a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0 && (a[15] == 0 || a[15] == 1) {
            return None;
        }
    }
    // fe80::/10 link-local, ff00::/8 multicast.
    if (a[0] == 0xfe && a[1] & 0xc0 == 0x80) || a[0] == 0xff {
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
}

impl OtaOp {
    pub const fn from_u8(n: u8) -> Option<OtaOp> {
        match n {
            1 => Some(OtaOp::Stage),
            2 => Some(OtaOp::Switch),
            _ => None,
        }
    }

    /// `cautious` stages only, so one Domain can prepare an update another switches. Higher levels match `contained`.
    pub const fn permitted(self, level: u8) -> bool {
        let ceiling = match level {
            0 => OtaOp::Switch as u8,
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

/// `full` is a whole hart, and the scheduler's own admission is the limit. `cautious` is half, `slow` a tenth, `contained` none.
pub const RT_CEILING_PPM: [u32; LEVELS as usize] = [RT_PPM, RT_PPM / 2, RT_PPM / 10, 0];

/// A level past the last one uses the last entry.
pub const fn rt_ceiling_ppm(level: u8) -> u32 {
    RT_CEILING_PPM[if level < LEVELS { level as usize } else { LEVELS as usize - 1 }]
}

pub const fn rt_permitted(level: u8, density_ppm: u32) -> bool {
    density_ppm <= rt_ceiling_ppm(level)
}

/// Config and OTA are the calling task's. The hook finds that task. A reservation names the task it admits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    Config { op: ConfigOp, key: u64 },
    Ota { op: OtaOp, slot: u8 },
    RtTime { tid: u32, density_ppm: u32 },
}

/// `false` is a refusal the gate has already written down.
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
