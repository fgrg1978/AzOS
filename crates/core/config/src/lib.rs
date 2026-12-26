// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]
//! `KEY=VALUE` store for boot configuration.
//!
//! The sizes are [`MAX_ENTRIES`], [`MAX_KEY`], and [`MAX_VAL`]. The numbers
//! stay on the constants. Repeating them here is how this comment still said
//! `MAX_VAL` was 16 for two years after the constant became 48.
//!
//! A repeated key is fatal. [`cfg_load`] returns [`CfgError::DuplicateKey`]
//! and leaves the previous entries alone.
//!
//! A write builds the next table beside the published one and swaps it in; a
//! read never waits for a writer, so a writer preempted half way holds up no
//! reader (`store.rs`). A key or a value leaves the table as a copy
//! ([`CfgKey`], [`CfgVal`]), so a later [`cfg_set`], [`cfg_load`] or
//! [`cfg_defaults`] cannot change what a caller holds. Another task reads the
//! atomics [`cfg_apply`] fills in.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

// Caller checks `CONFIG.SIG` and passes the verdict in. The signature
// work stays in `signed`. This crate never holds a key.
mod known;
mod signed;
mod store;
pub use known::{cfg_unknown_key, cfg_unknown_keys, UnknownKey};
use store::{read, write};
pub use store::{cfg_read_gave_up_count, CfgBytes, CfgKey, CfgVal};
pub use signed::{
    cfg_load_verified, config_after_rejected, config_authority_decision, AuthorityLoss, ConfigDecision,
    ConfigSigCheck, ConfigTrust, DeviceFloor, ESTOP_GPIO_PIN_FAIL_CLOSED,
};

/// Behavior server IP, packed `(a<<24)|(b<<16)|(c<<8)|d`.
pub static BEHAVIOR_SERVER_IP: AtomicU32 = AtomicU32::new(0);

/// Behavior server port. 0 leaves the server off.
pub static BEHAVIOR_SERVER_PORT: AtomicU32 = AtomicU32::new(0);

/// Layer 1: avoid obstacles.
pub static BEHAVIOR_L1_ENABLED: AtomicBool = AtomicBool::new(true);

/// Layer 2: remote VLA.
pub static BEHAVIOR_L2_ENABLED: AtomicBool = AtomicBool::new(true);

/// Layer 3: explore.
pub static BEHAVIOR_L3_ENABLED: AtomicBool = AtomicBool::new(true);

/// Run `bench_synth` once in early boot, then halt. Off unless `bench_boot=1`.
///
/// The window is after subsystem init, before the scheduler, the other harts,
/// and the timer interrupt. One hart is running: nothing else samples
/// `rdcycle`, and the timer cannot preempt the loop. Under QEMU TCG the SMP
/// behavior-task path is too noisy, and a full `-smp 1` boot hangs in flight
/// init. Add `-icount` when two runs have to match. Leave this off on a
/// normal boot.
pub static CFG_BENCH_BOOT: AtomicBool = AtomicBool::new(false);

/// PID proportional gain, ×1000. 1000 is a gain of 1.0.
pub static CFG_PID_KP: AtomicU32 = AtomicU32::new(1);

/// PID integral gain.
pub static CFG_PID_KI: AtomicU32 = AtomicU32::new(0);

/// PID derivative gain.
pub static CFG_PID_KD: AtomicU32 = AtomicU32::new(0);

/// Encoder ticks per metre.
pub static CFG_TICKS_PER_M: AtomicU32 = AtomicU32::new(1000);

/// Wheel base, in millimetres.
pub static CFG_WHEEL_BASE_MM: AtomicU32 = AtomicU32::new(200);

/// 10.0.2.15, the address before CONFIG.INI is read. The CONFIG.INI of a built image repeats it.
pub const NET_IP_BUILT_IN: u32 = 0x0A00_020F;

/// Network IP, packed `(a<<24)|(b<<16)|(c<<8)|d`.
pub static CFG_NET_IP: AtomicU32 = AtomicU32::new(NET_IP_BUILT_IN);

/// Network gateway, same packing as [`CFG_NET_IP`].
pub static CFG_NET_GATEWAY: AtomicU32 = AtomicU32::new(0x0A00_0202); // 10.0.2.2

/// Network mask, same packing as [`CFG_NET_IP`].
pub static CFG_NET_MASK: AtomicU32 = AtomicU32::new(0xFFFF_FF00); // 255.255.255.0

/// DHCP. 1 discovers an address at boot. 0 keeps the static addresses.
pub static CFG_NET_DHCP: AtomicU32 = AtomicU32::new(0);

/// What a CONFIG.INI that does not name `dhcp` means, on a machine nobody gave an address of its own (Kconfig `NET_DHCP_DEFAULT`).
static DHCP_UNSAID: AtomicU32 = AtomicU32::new(0);

/// Set by the kernel before it reads the settings, so that a machine with no CONFIG.INI follows it too.
pub fn cfg_set_dhcp_default(on: bool) {
    DHCP_UNSAID.store(on as u32, Ordering::Release);
    CFG_NET_DHCP.store(on as u32, Ordering::Release);
}

/// `net_ip` is read first: an address somebody chose is kept.
fn dhcp_unsaid() -> u32 {
    if CFG_NET_IP.load(Ordering::Acquire) == NET_IP_BUILT_IN { DHCP_UNSAID.load(Ordering::Acquire) } else { 0 }
}

/// The configured address only stands in for a lease: DHCP is on, and nobody chose an address of this machine's own.
pub fn cfg_net_ip_stands_in() -> bool {
    CFG_NET_DHCP.load(Ordering::Acquire) != 0 && CFG_NET_IP.load(Ordering::Acquire) == NET_IP_BUILT_IN
}

/// Accel X calibration. Signed milli-g, stored as the `u32` bits.
pub static CFG_IMU_OFFSET_AX: AtomicU32 = AtomicU32::new(0);

/// Accel Y calibration. Same units as [`CFG_IMU_OFFSET_AX`].
pub static CFG_IMU_OFFSET_AY: AtomicU32 = AtomicU32::new(0);

/// Accel Z calibration. Same units as [`CFG_IMU_OFFSET_AX`].
pub static CFG_IMU_OFFSET_AZ: AtomicU32 = AtomicU32::new(0);

/// Hardware watchdog timeout, in milliseconds, from [`WATCHDOG_MS_FLOOR`] to [`WATCHDOG_MS_CEILING`].
pub static CFG_WATCHDOG_MS: AtomicU32 = AtomicU32::new(WATCHDOG_MS_DEFAULT);

/// Watchdog timeout when `watchdog_ms` is absent.
pub const WATCHDOG_MS_DEFAULT: u32 = 500;
/// Lowest `watchdog_ms` any source may set: under it the idle keepalive and
/// the tick cannot hold the dog on a loaded machine.
pub const WATCHDOG_MS_FLOOR: u32 = 100;
const _: () = assert!(WATCHDOG_MS_DEFAULT >= WATCHDOG_MS_FLOOR);

/// Highest `watchdog_ms`: a machine that hangs for longer than this has no watchdog.
pub const WATCHDOG_MS_CEILING: u32 = 60_000;

/// Highest GPIO a stop pin can be. [`ESTOP_GPIO_PIN_FAIL_CLOSED`] says that there is none.
pub const ESTOP_GPIO_PIN_MAX: u32 = 63;

/// A setting that a person's stop, or a watcher that stands in for one, depends on.
/// A value that is there and cannot be read, or is out of range, is never taken for the absent one: the value in force stays and the key is reported.
struct Protection {
    key: &'static str,
    /// `None`: the boot reads the key itself.
    to: Option<&'static AtomicU32>,
    /// What an absent key means. `None`: the value in force.
    absent: Option<u32>,
    read: fn(&[u8]) -> Option<u32>,
}

/// The place of a row is its bit in [`cfg_protections_refused`] and in the record of the stop: rows are added at the end.
static PROTECTIONS: [Protection; 7] = [
    Protection { key: "estop_gpio_pin", to: Some(&CFG_ESTOP_GPIO_PIN), absent: Some(ESTOP_GPIO_PIN_FAIL_CLOSED), read: stop_pin },
    Protection { key: "watchdog_ms", to: Some(&CFG_WATCHDOG_MS), absent: Some(WATCHDOG_MS_DEFAULT), read: watchdog },
    Protection { key: "net_ip", to: Some(&CFG_NET_IP), absent: None, read: whole_ip },
    Protection { key: "net_mask", to: Some(&CFG_NET_MASK), absent: None, read: mask },
    Protection { key: "net_gateway", to: Some(&CFG_NET_GATEWAY), absent: None, read: whole_ip },
    Protection { key: "dhcp", to: Some(&CFG_NET_DHCP), absent: None, read: switch },
    // One outside the tick rates of the build runs at the build's (`resolve_sched_hz`).
    Protection { key: "sched_hz", to: None, absent: None, read: whole_u32 },
];

fn stop_pin(val: &[u8]) -> Option<u32> {
    whole_u32(val).filter(|&p| p <= ESTOP_GPIO_PIN_MAX || p == ESTOP_GPIO_PIN_FAIL_CLOSED)
}

fn watchdog(val: &[u8]) -> Option<u32> {
    whole_u32(val).filter(|ms| (WATCHDOG_MS_FLOOR..=WATCHDOG_MS_CEILING).contains(ms))
}

fn switch(val: &[u8]) -> Option<u32> {
    whole_u32(val).filter(|&v| v <= 1)
}

/// Ones, then zeros.
fn mask(val: &[u8]) -> Option<u32> {
    whole_ip(val).filter(|m| m.leading_ones() + m.trailing_zeros() == 32)
}

fn blank(b: &u8) -> bool {
    *b == b' ' || *b == b'\t'
}

/// The one word of `val`, with blanks around it and a `#` comment after it left out. `None` for two words or none.
fn word(val: &[u8]) -> Option<&[u8]> {
    let val = &val[val.iter().position(|b| !blank(b))?..];
    let end = val.iter().position(blank).unwrap_or(val.len());
    let after = val[end..].iter().find(|b| !blank(b));
    after.is_none_or(|b| *b == b'#').then_some(&val[..end])
}

/// A number that is all digits and fits: neither the head of a word nor a saturated one.
fn whole_u32(val: &[u8]) -> Option<u32> {
    word(val)?.iter().try_fold(0u32, |v, b| {
        let digit = b.is_ascii_digit().then(|| (b - b'0') as u32)?;
        v.checked_mul(10)?.checked_add(digit)
    })
}

fn whole_ip(val: &[u8]) -> Option<u32> {
    let word = word(val)?;
    word.iter().all(|b| b.is_ascii_digit() || *b == b'.').then(|| parse_ip_packed(word))?
}

fn protection(key: &[u8]) -> Option<(usize, &'static Protection)> {
    PROTECTIONS.iter().enumerate().find(|(_, p)| p.key.as_bytes() == key)
}

/// The protections whose value is there and was not taken, a bit each: by the last [`cfg_apply`], or with a file refused whole.
static REFUSED: AtomicU32 = AtomicU32::new(0);
/// The ones whose line the last [`cfg_load`] could not store.
static LOST_LINES: AtomicU32 = AtomicU32::new(0);

/// The protections that were set and are not in force as they were set, a bit each. 0 is none.
/// The boot names them ([`cfg_protection_names`]), and starts latched for those of [`cfg_protections_latching`].
pub fn cfg_protections_refused() -> u32 {
    REFUSED.load(Ordering::Acquire)
}

/// The keys that only a stop which comes in by the network depends on.
const BY_NETWORK: [&str; 4] = ["net_ip", "net_mask", "net_gateway", "dhcp"];

/// The part of `refused` that a machine does not start without: the network's keys only where a stop comes in by it.
pub fn cfg_protections_latching(refused: u32, network_stop: bool) -> u32 {
    let spared = |p: &Protection| !network_stop && BY_NETWORK.contains(&p.key);
    PROTECTIONS.iter().enumerate().filter(|(_, p)| !spared(p)).fold(0, |all, (i, _)| all | refused & (1 << i))
}

pub fn cfg_protection_names(refused: u32) -> impl Iterator<Item = &'static str> {
    PROTECTIONS.iter().enumerate().filter(move |(i, _)| refused & (1 << i) != 0).map(|(_, p)| p.key)
}

/// The protections `data` names, whatever it says of them.
fn named_in(data: &[u8]) -> u32 {
    let mut named = 0;
    scan_lines(data, |key, _, _| named |= protection(key).map_or(0, |(i, _)| 1 << i));
    named
}

/// Whether [`cfg_set`] would take `val` for `key`: a protection takes only a value it can carry out. No other key has a rule.
pub fn cfg_value_admitted(key: &[u8], val: &[u8]) -> bool {
    protection(key).is_none_or(|(_, p)| (p.read)(val).is_some())
}

/// Motor speed cap, from 0 to 100.
pub static CFG_MOTOR_MAX_SPEED: AtomicU32 = AtomicU32::new(100);

/// How long to wait after a panic before rebooting, in milliseconds.
/// 0 stays in WFI and does not reboot.
pub static CFG_PANIC_REBOOT_DELAY_MS: AtomicU32 = AtomicU32::new(0);

/// GPIO for the hardware kill switch, up to [`ESTOP_GPIO_PIN_MAX`]. 255 means no switch is configured.
pub static CFG_ESTOP_GPIO_PIN: AtomicU32 = AtomicU32::new(255);

/// Non-zero: listen for OTA on this port from boot, with no shell command.
/// 0 does not listen.
pub static CFG_OTA_AUTO_RECV_PORT: AtomicU32 = AtomicU32::new(0);

// `sched_hz` lives on removable FAT. It may lower the compiled tick, down to
// `SCHED_HZ_FLOOR`, and no further. It must not raise the tick above the
// value this board was built with (`crates/core/sched/Kconfig.sched`).
//
// There is no separate MAX. The ceiling is `SCHED_HZ`, and that already
// changes with the board (100, 250, or 500). A second constant would have
// to be kept in step with it. The floor is the one extra number.

/// How a `sched_hz` request landed against the compiled tick and the floor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SchedHzResolution {
    /// Tick the scheduler will run with.
    pub effective: u32,
    /// What `cfg_get_u32(b"sched_hz", compile_default)` returned. A missing
    /// or non-numeric key is already `compile_default` by then.
    pub requested: u32,
    /// Set when `effective` differs from `requested`. The boot log uses this
    /// to add a clause after `sched_hz=N`.
    pub clamped: bool,
}

/// Clamp `requested` to `[floor, compile_default]`.
///
/// `compile_default` is `azos_limits::SCHED_HZ`. `floor` is
/// `azos_limits::SCHED_HZ_FLOOR`.
///
/// A request above the compiled tick is cut back to `compile_default`.
/// A request below the floor (0, or a typo such as `sched_hz=3`) is not a
/// slow tick. It falls back to `compile_default`, same as a value that was
/// not a number. A request inside the range is kept.
///
/// No atomics and no lock. Boot and `tests/host/config-tests` call this
/// same function.
pub fn resolve_sched_hz(requested: u32, compile_default: u32, floor: u32) -> SchedHzResolution {
    let effective = if requested > compile_default || requested < floor {
        compile_default
    } else {
        requested
    };
    SchedHzResolution {
        effective,
        requested,
        clamped: effective != requested,
    }
}

/// Packed address to `[u8; 4]`, high octet first.
pub fn unpack_ip(packed: u32) -> [u8; 4] {
    [
        (packed >> 24) as u8,
        (packed >> 16) as u8,
        (packed >>  8) as u8,
        packed as u8,
    ]
}

/// [`BEHAVIOR_SERVER_IP`] as four octets.
pub fn behavior_server_ip_bytes() -> [u8; 4] {
    unpack_ip(BEHAVIOR_SERVER_IP.load(Ordering::Relaxed))
}

/// Copy the loaded keys into the atomics.
///
/// Call it after [`cfg_load`], while boot is still one thread. A later call
/// from the shell is all right: every store is `Release`, and the readers
/// load with `Acquire`. A key whose read gave up keeps the value in force: the
/// writer that got in the way applies its own table next.
pub fn cfg_apply() {
    cfg_apply_from(cfg_look_up);
}

/// [`cfg_apply`] over `look_up`.
pub fn cfg_apply_from(look_up: impl Fn(&[u8]) -> Result<Option<CfgVal>, ReadGaveUp>) {
    let number = |to: &AtomicU32, key: &[u8], default: u32| {
        if let Ok(v) = look_up(key) {
            to.store(v.and_then(|v| parse_u32(&v)).unwrap_or(default), Ordering::Release);
        }
    };
    let flag = |to: &AtomicBool, key: &[u8], default: bool| {
        if let Ok(v) = look_up(key) {
            to.store(v.and_then(|v| parse_u32(&v)).map_or(default, |n| n != 0), Ordering::Release);
        }
    };
    let offset = |to: &AtomicU32, key: &[u8]| {
        if let Ok(v) = look_up(key) {
            to.store(v.and_then(|v| parse_i32(&v)).unwrap_or(0) as u32, Ordering::Release);
        }
    };
    let address = |to: &AtomicU32, key: &[u8]| {
        if let Some(ip) = look_up(key).ok().flatten().and_then(|v| parse_ip_packed(&v)) {
            to.store(ip, Ordering::Release);
        }
    };
    number(&BEHAVIOR_SERVER_PORT, b"behavior_server_port", 0);

    address(&BEHAVIOR_SERVER_IP, b"behavior_server_ip");

    flag(&BEHAVIOR_L1_ENABLED, b"behavior_l1_enabled", true);
    flag(&BEHAVIOR_L2_ENABLED, b"behavior_l2_enabled", true);
    flag(&BEHAVIOR_L3_ENABLED, b"behavior_l3_enabled", true);
    flag(&CFG_BENCH_BOOT, b"bench_boot", false);

    number(&CFG_PID_KP, b"pid_kp", 1);
    number(&CFG_PID_KI, b"pid_ki", 0);
    number(&CFG_PID_KD, b"pid_kd", 0);

    number(&CFG_TICKS_PER_M, b"ticks_per_m", 1000);
    number(&CFG_WHEEL_BASE_MM, b"wheel_base_mm", 200);

    let (before, lost) = (REFUSED.load(Ordering::Relaxed), LOST_LINES.load(Ordering::Relaxed));
    let mut refused = 0;
    for (i, p) in PROTECTIONS.iter().enumerate() {
        let bit = 1 << i;
        let taken = match look_up(p.key.as_bytes()) {
            Ok(Some(v)) => match (p.read)(&v) {
                Some(v) => Some(v),
                None => { refused |= bit; None }
            },
            Ok(None) if lost & bit != 0 => { refused |= bit; None }
            Ok(None) if p.key == "dhcp" => Some(dhcp_unsaid()),
            Ok(None) => p.absent,
            Err(ReadGaveUp) => { refused |= before & bit; None }
        };
        if let (Some(to), Some(v)) = (p.to, taken) {
            to.store(v, Ordering::Release);
        }
    }
    REFUSED.store(refused, Ordering::Release);

    // Signed milli-g offsets, stored as the `u32` bit pattern.
    offset(&CFG_IMU_OFFSET_AX, b"imu_offset_ax");
    offset(&CFG_IMU_OFFSET_AY, b"imu_offset_ay");
    offset(&CFG_IMU_OFFSET_AZ, b"imu_offset_az");

    number(&CFG_MOTOR_MAX_SPEED, b"motor_max_speed", 100);

    number(&CFG_PANIC_REBOOT_DELAY_MS, b"panic_reboot_ms", 0);

    number(&CFG_OTA_AUTO_RECV_PORT, b"ota_auto_recv_port", 0);
}

fn parse_ip_packed(s: &[u8]) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut octet  = 0u32;
    let mut idx    = 0usize;
    let mut any    = false;

    for &b in s {
        if b >= b'0' && b <= b'9' {
            octet = octet.saturating_mul(10).saturating_add((b - b'0') as u32);
            if octet > 255 { return None; }
            any = true;
        } else if b == b'.' {
            if !any || idx >= 3 || octet > 255 { return None; }
            octets[idx] = octet as u8;
            idx += 1;
            octet = 0;
            any = false;
        } else {
            break;
        }
    }
    if any && idx == 3 && octet <= 255 {
        octets[3] = octet as u8;
        Some((octets[0] as u32) << 24
           | (octets[1] as u32) << 16
           | (octets[2] as u32) << 8
           |  octets[3] as u32)
    } else {
        None
    }
}

/// Maximum number of configuration entries stored.
pub const MAX_ENTRIES: usize = 32;
/// Maximum key length in bytes.
pub const MAX_KEY: usize = 24;
/// Maximum value length in bytes.
///
/// 16 was exactly `/fat/GPIODRV.ELF` and `/fat/SYSTEST.ELF`. A 17-byte
/// autorun path lost its last byte and later failed as "[AUTORUN] File not
/// found". 48 leaves room for a longer path, and a cut is counted in
/// [`cfg_truncated_count`] instead of passing quietly.
pub const MAX_VAL: usize = 48;

/// Why [`cfg_load`] refused a file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CfgError {
    /// Same key on two lines. One of the two settings would never run, so the
    /// whole file is refused and nothing is stored. `key` holds the first
    /// `len` bytes of that key, at most [`MAX_KEY`].
    DuplicateKey { key: [u8; MAX_KEY], len: u8 },
}

impl CfgError {
    /// The repeated key, cut the way the table stores keys.
    pub fn key(&self) -> &[u8] {
        match self {
            CfgError::DuplicateKey { key, len } => &key[..*len as usize],
        }
    }
}

/// Walk each `KEY=VALUE` line once, for both the duplicate check and the load.
/// One scanner, so the two cannot disagree about what a line is. Blank lines,
/// `#` lines, and lines with no `=` are skipped. One that begins with a protection's key and goes on with anything but `=` is that key with no value. `key` is cut to [`MAX_KEY`]
/// and `value` to [`MAX_VAL`]; `raw_value_len` is the length before that cut.
fn scan_lines<'a, F: FnMut(&'a [u8], &'a [u8], usize)>(data: &'a [u8], mut f: F) {
    // The mark some editors put before the first line would be part of its key.
    let mut i = if data.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 };
    while i < data.len() {
        while i < data.len()
            && (data[i] == b'\r' || data[i] == b'\n'
                || data[i] == b' '  || data[i] == b'\t')
        {
            i += 1;
        }
        if i >= data.len() { break; }

        if data[i] == b'#' {
            while i < data.len() && data[i] != b'\n' { i += 1; }
            continue;
        }

        let key_start = i;
        while i < data.len() && data[i] != b'=' && data[i] != b'\n' { i += 1; }
        let has_value = i < data.len() && data[i] == b'=';
        let key_end = rtrim(data, key_start, i);
        let named = &data[key_start..key_end];
        let first = &named[..named.iter().position(|b| !b.is_ascii_alphanumeric() && *b != b'_').unwrap_or(named.len())];
        // The `=` may be further on, in a comment.
        if protection(first).is_some() && (!has_value || first.len() != named.len()) {
            f(first, b"", 0);
            while i < data.len() && data[i] != b'\n' { i += 1; }
            continue;
        }
        if !has_value { continue; }
        i += 1;

        let val_start = i;
        while i < data.len() && data[i] != b'\n' && data[i] != b'\r' { i += 1; }
        let val_end = rtrim(data, val_start, i);

        let klen = (key_end - key_start).min(MAX_KEY);
        let vlen = (val_end - val_start).min(MAX_VAL);
        if klen == 0 { continue; }
        let raw = &data[val_start..val_end];
        if raw.len() > MAX_VAL && protection(named).is_some() {
            // What is left of a cut number is another number; a long comment cuts none.
            match word(raw).filter(|w| w.len() <= MAX_VAL) {
                Some(w) => f(named, w, w.len()),
                None => f(named, b"", raw.len()),
            }
            continue;
        }
        f(&data[key_start..key_start + klen],
          &data[val_start..val_start + vlen],
          val_end - val_start);
    }
}

fn nth_key(data: &[u8], n: usize) -> Option<&[u8]> {
    let mut idx = 0usize;
    let mut found = None;
    scan_lines(data, |k, _, _| {
        if idx == n { found = Some(k); }
        idx += 1;
    });
    found
}

/// First repeated key, if there is one. Quadratic in the line count. CONFIG.INI
/// is read into 1 KiB, and this runs once per load.
fn find_duplicate_key(data: &[u8]) -> Option<&[u8]> {
    let mut n = 0usize;
    while let Some(k) = nth_key(data, n) {
        let mut m = 0usize;
        while m < n {
            if nth_key(data, m) == Some(k) { return Some(k); }
            m += 1;
        }
        n += 1;
    }
    None
}

/// Replace the stored entries with `data`.
///
/// A key on two lines is [`CfgError::DuplicateKey`]. Nothing from this file
/// is stored, and the previous table stays. A half-loaded store would hide
/// one of the two lines. `#` lines and blank lines are skipped.
pub fn cfg_load(data: &[u8]) -> Result<(), CfgError> {
    if let Some(k) = find_duplicate_key(data) {
        let mut key = [0u8; MAX_KEY];
        key[..k.len()].copy_from_slice(k);
        return Err(CfgError::DuplicateKey { key, len: k.len() as u8 });
    }
    // Both counts belong to this load. A previous parse must not leak into them.
    TRUNCATED_VALUES.store(0, Ordering::Relaxed);
    DROPPED_ENTRIES.store(0, Ordering::Relaxed);
    LOST_LINES.store(0, Ordering::Relaxed);
    write(|t| {
        t.reset();
        scan_lines(data, |key, val, raw_vlen| {
            let bit = protection(key).map_or(0, |(i, _)| 1 << i);
            // A cut value is a string the operator did not write. The failure
            // then shows up somewhere else. Count the cut so boot can report it.
            if raw_vlen > MAX_VAL {
                TRUNCATED_VALUES.fetch_add(1, Ordering::Relaxed);
            }
            // A line past `MAX_ENTRIES` used to vanish. A long preamble can
            // push `autorun` out, and the machine then looks like it has
            // no autorun rather than a file that did not fit. Counted so
            // boot can say the file did not fit.
            if !t.put(key, val) {
                LOST_LINES.fetch_or(bit, Ordering::Relaxed);
                DROPPED_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        });
    });
    Ok(())
}

/// Values longer than [`MAX_VAL`] that were cut. Non-zero means the table
/// is not the file on disk.
static TRUNCATED_VALUES: AtomicU32 = AtomicU32::new(0);

/// How many values were cut. Boot warns when this is not zero
/// (`kernel/src/main.rs`).
pub fn cfg_truncated_count() -> u32 {
    TRUNCATED_VALUES.load(Ordering::Relaxed)
}

/// Lines past [`MAX_ENTRIES`] that were not stored. Non-zero means the
/// table is missing lines that are on disk.
static DROPPED_ENTRIES: AtomicU32 = AtomicU32::new(0);

/// How many entries did not fit. Boot warns when this is not zero
/// (`kernel/src/main.rs`).
pub fn cfg_dropped_count() -> u32 {
    DROPPED_ENTRIES.load(Ordering::Relaxed)
}

/// A read met a writer on every attempt: whether the key is stored is not known.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReadGaveUp;

/// Value for `key`, `Ok(None)` when the key is absent.
pub fn cfg_look_up(key: &[u8]) -> Result<Option<CfgVal>, ReadGaveUp> {
    read(|v| v.find(key).map(|e| CfgVal::copy(e.value()))).ok_or(ReadGaveUp)
}

/// Value for `key`, or `None` when the key is absent or the read gave up.
pub fn cfg_get(key: &[u8]) -> Option<CfgVal> {
    cfg_look_up(key).ok().flatten()
}

/// `u32` for `key`, or `default` when the key is missing or not a number.
pub fn cfg_get_u32(key: &[u8], default: u32) -> u32 {
    match cfg_get(key) {
        None    => default,
        Some(v) => parse_u32(&v).unwrap_or(default),
    }
}

/// `i32` for `key`, or `default` when the key is missing or not a number.
pub fn cfg_get_i32(key: &[u8], default: i32) -> i32 {
    match cfg_get(key) {
        None    => default,
        Some(v) => parse_i32(&v).unwrap_or(default),
    }
}

/// Insert `key`, or replace it when it is already stored.
///
/// `false` when `key` or `val` is longer than the table allows, the table
/// is full and `key` is new, or [`cfg_value_admitted`] refuses the value.
pub fn cfg_set(key: &[u8], val: &[u8]) -> bool {
    if key.len() > MAX_KEY || val.len() > MAX_VAL || !cfg_value_admitted(key, val) { return false; }
    write(|t| t.put(key, val))
}

/// How many entries are stored.
pub fn cfg_count() -> usize {
    read(|v| v.count()).unwrap_or(0)
}

/// Entry `i` as `(key, value)`, or `None` when `i` is past the last entry.
pub fn cfg_iter(i: usize) -> Option<(CfgKey, CfgVal)> {
    read(|v| v.entry(i).map(|e| (CfgKey::copy(e.key()), CfgVal::copy(e.value())))).flatten()
}

/// Write the entries into `buf` as `KEY=VALUE\n`. Returns the byte count.
pub fn cfg_serialize(buf: &mut [u8]) -> usize {
    read(|t| {
        let mut pos = 0usize;
        for e in (0..t.count()).filter_map(|i| t.entry(i)) {
            let (k, v) = (e.key(), e.value());
            if pos + k.len() + 1 + v.len() + 1 > buf.len() { break; }
            buf[pos..pos + k.len()].copy_from_slice(k); pos += k.len();
            buf[pos] = b'=';                            pos += 1;
            buf[pos..pos + v.len()].copy_from_slice(v); pos += v.len();
            buf[pos] = b'\n';                           pos += 1;
        }
        pos
    })
    .unwrap_or(0)
}

/// Factory values, for a missing CONFIG.INI or for `config defaults`.
/// Replaces whatever was stored.
pub fn cfg_defaults() {
    const DEFAULTS: [(&str, &str); 19] = [
        ("sched_hz", "100"),
        ("watchdog_ms", "500"),
        ("motor_max_speed", "100"),
        ("behavior_server_ip", "0.0.0.0"),
        ("behavior_server_port", "0"),
        ("behavior_l1_enabled", "1"),
        ("behavior_l2_enabled", "1"),
        ("behavior_l3_enabled", "1"),
        ("pid_kp", "1"),
        ("pid_ki", "0"),
        ("pid_kd", "0"),
        ("ticks_per_m", "1000"),
        ("wheel_base_mm", "200"),
        ("net_ip", "10.0.2.15"),
        ("net_gateway", "10.0.2.2"),
        ("net_mask", "255.255.255.0"),
        ("imu_offset_ax", "0"),
        ("imu_offset_ay", "0"),
        ("imu_offset_az", "0"),
    ];
    LOST_LINES.store(0, Ordering::Relaxed);
    write(|t| {
        t.reset();
        for (k, v) in DEFAULTS {
            t.put(k.as_bytes(), v.as_bytes());
        }
    });
}

fn rtrim(data: &[u8], start: usize, end: usize) -> usize {
    let mut e = end;
    while e > start && (data[e - 1] == b' ' || data[e - 1] == b'\t') { e -= 1; }
    e
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    let mut v   = 0u32;
    let mut any = false;
    for &b in s.trim_ascii_start() {
        if b < b'0' || b > b'9' { break; }
        v   = v.saturating_mul(10).saturating_add((b - b'0') as u32);
        any = true;
    }
    if any { Some(v) } else { None }
}

fn parse_i32(s: &[u8]) -> Option<i32> {
    if s.is_empty() { return None; }
    let (neg, start) = if s[0] == b'-' { (true, 1) } else { (false, 0) };
    let mut v   = 0i32;
    let mut any = false;
    for &b in &s[start..] {
        if b < b'0' || b > b'9' { break; }
        v   = v.saturating_mul(10).saturating_add((b - b'0') as i32);
        any = true;
    }
    if !any { return None; }
    if neg { Some(-v) } else { Some(v) }
}
