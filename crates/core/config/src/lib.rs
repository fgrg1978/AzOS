// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
//! `KEY=VALUE` store for boot configuration.
//!
//! The sizes are [`MAX_ENTRIES`], [`MAX_KEY`], and [`MAX_VAL`]. The numbers
//! stay on the constants. Repeating them here is how this comment still said
//! `MAX_VAL` was 16 for two years after the constant became 48.
//!
//! A repeated key is fatal. [`cfg_load`] returns [`CfgError::DuplicateKey`]
//! and leaves the previous entries alone.
//!
//! [`cfg_load`] runs once, before any task starts. [`cfg_get`] and [`cfg_set`]
//! have one writer: boot, then the shell. Another task reads the atomics
//! [`cfg_apply`] fills in.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

// Caller checks `CONFIG.SIG` and passes the verdict in. The signature
// work stays in `signed`. This crate never holds a key.
mod signed;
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

/// Network IP, packed `(a<<24)|(b<<16)|(c<<8)|d`.
pub static CFG_NET_IP: AtomicU32 = AtomicU32::new(0x0A00_020F); // 10.0.2.15

/// Network gateway, same packing as [`CFG_NET_IP`].
pub static CFG_NET_GATEWAY: AtomicU32 = AtomicU32::new(0x0A00_0202); // 10.0.2.2

/// Network mask, same packing as [`CFG_NET_IP`].
pub static CFG_NET_MASK: AtomicU32 = AtomicU32::new(0xFFFF_FF00); // 255.255.255.0

/// DHCP. 1 discovers an address at boot. 0 keeps the static addresses.
pub static CFG_NET_DHCP: AtomicU32 = AtomicU32::new(0);

/// Accel X calibration. Signed milli-g, stored as the `u32` bits.
pub static CFG_IMU_OFFSET_AX: AtomicU32 = AtomicU32::new(0);

/// Accel Y calibration. Same units as [`CFG_IMU_OFFSET_AX`].
pub static CFG_IMU_OFFSET_AY: AtomicU32 = AtomicU32::new(0);

/// Accel Z calibration. Same units as [`CFG_IMU_OFFSET_AX`].
pub static CFG_IMU_OFFSET_AZ: AtomicU32 = AtomicU32::new(0);

/// Hardware watchdog timeout, in milliseconds.
pub static CFG_WATCHDOG_MS: AtomicU32 = AtomicU32::new(500);

/// Motor speed cap, from 0 to 100.
pub static CFG_MOTOR_MAX_SPEED: AtomicU32 = AtomicU32::new(100);

/// How long to wait after a panic before rebooting, in milliseconds.
/// 0 stays in WFI and does not reboot.
pub static CFG_PANIC_REBOOT_DELAY_MS: AtomicU32 = AtomicU32::new(0);

/// GPIO for the hardware kill switch. 255 means no switch is configured.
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
/// load with `Acquire`.
pub fn cfg_apply() {
    BEHAVIOR_SERVER_PORT.store(cfg_get_u32(b"behavior_server_port", 0), Ordering::Release);

    if let Some(ip_val) = cfg_get(b"behavior_server_ip") {
        if let Some(packed) = parse_ip_packed(ip_val) {
            BEHAVIOR_SERVER_IP.store(packed, Ordering::Release);
        }
    }

    BEHAVIOR_L1_ENABLED.store(cfg_get_u32(b"behavior_l1_enabled", 1) != 0, Ordering::Release);
    BEHAVIOR_L2_ENABLED.store(cfg_get_u32(b"behavior_l2_enabled", 1) != 0, Ordering::Release);
    BEHAVIOR_L3_ENABLED.store(cfg_get_u32(b"behavior_l3_enabled", 1) != 0, Ordering::Release);
    CFG_BENCH_BOOT.store(cfg_get_u32(b"bench_boot", 0) != 0, Ordering::Release);

    CFG_PID_KP.store(cfg_get_u32(b"pid_kp", 1), Ordering::Release);
    CFG_PID_KI.store(cfg_get_u32(b"pid_ki", 0), Ordering::Release);
    CFG_PID_KD.store(cfg_get_u32(b"pid_kd", 0), Ordering::Release);

    CFG_TICKS_PER_M.store(cfg_get_u32(b"ticks_per_m", 1000), Ordering::Release);
    CFG_WHEEL_BASE_MM.store(cfg_get_u32(b"wheel_base_mm", 200), Ordering::Release);

    if let Some(v) = cfg_get(b"net_ip") {
        if let Some(p) = parse_ip_packed(v) { CFG_NET_IP.store(p, Ordering::Release); }
    }
    if let Some(v) = cfg_get(b"net_gateway") {
        if let Some(p) = parse_ip_packed(v) { CFG_NET_GATEWAY.store(p, Ordering::Release); }
    }
    if let Some(v) = cfg_get(b"net_mask") {
        if let Some(p) = parse_ip_packed(v) { CFG_NET_MASK.store(p, Ordering::Release); }
    }
    CFG_NET_DHCP.store(cfg_get_u32(b"dhcp", 0), Ordering::Release);

    // Signed milli-g offsets, stored as the `u32` bit pattern.
    CFG_IMU_OFFSET_AX.store(cfg_get_i32(b"imu_offset_ax", 0) as u32, Ordering::Release);
    CFG_IMU_OFFSET_AY.store(cfg_get_i32(b"imu_offset_ay", 0) as u32, Ordering::Release);
    CFG_IMU_OFFSET_AZ.store(cfg_get_i32(b"imu_offset_az", 0) as u32, Ordering::Release);

    CFG_WATCHDOG_MS.store(cfg_get_u32(b"watchdog_ms", 500), Ordering::Release);
    CFG_MOTOR_MAX_SPEED.store(cfg_get_u32(b"motor_max_speed", 100), Ordering::Release);

    CFG_PANIC_REBOOT_DELAY_MS.store(cfg_get_u32(b"panic_reboot_ms", 0), Ordering::Release);
    CFG_ESTOP_GPIO_PIN.store(cfg_get_u32(b"estop_gpio_pin", 255), Ordering::Release);

    CFG_OTA_AUTO_RECV_PORT.store(cfg_get_u32(b"ota_auto_recv_port", 0), Ordering::Release);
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

#[derive(Copy, Clone)]
struct Entry {
    key:     [u8; MAX_KEY],
    val:     [u8; MAX_VAL],
    key_len: u8,
    val_len: u8,
    used:    bool,
}

impl Entry {
    const fn new() -> Self {
        Entry {
            key:     [0; MAX_KEY],
            val:     [0; MAX_VAL],
            key_len: 0,
            val_len: 0,
            used:    false,
        }
    }
}

static mut ENTRIES: [Entry; MAX_ENTRIES] = [Entry::new(); MAX_ENTRIES];
static mut COUNT:   usize                = 0;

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
/// `#` lines, and lines with no `=` are skipped. `key` is cut to [`MAX_KEY`]
/// and `value` to [`MAX_VAL`]; `raw_value_len` is the length before that cut.
fn scan_lines<'a, F: FnMut(&'a [u8], &'a [u8], usize)>(data: &'a [u8], mut f: F) {
    let mut i = 0;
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
        if i >= data.len() || data[i] != b'=' { continue; }
        let key_end = rtrim(data, key_start, i);
        i += 1;

        let val_start = i;
        while i < data.len() && data[i] != b'\n' && data[i] != b'\r' { i += 1; }
        let val_end = rtrim(data, val_start, i);

        let klen = (key_end - key_start).min(MAX_KEY);
        let vlen = (val_end - val_start).min(MAX_VAL);
        if klen == 0 { continue; }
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
    // Safety: called once during single-threaded boot.
    unsafe {
        ENTRIES = [Entry::new(); MAX_ENTRIES];
        COUNT   = 0;
    }
    // Both counts belong to this load. A previous parse must not leak into them.
    TRUNCATED_VALUES.store(0, Ordering::Relaxed);
    DROPPED_ENTRIES.store(0, Ordering::Relaxed);
    scan_lines(data, |key, val, raw_vlen| {
        // A cut value is a string the operator did not write. The failure
        // then shows up somewhere else. Count the cut so boot can report it.
        if raw_vlen > MAX_VAL {
            TRUNCATED_VALUES.fetch_add(1, Ordering::Relaxed);
        }
        // Safety: single-threaded boot, COUNT < MAX_ENTRIES checked.
        unsafe {
            if COUNT < MAX_ENTRIES {
                let e = &mut ENTRIES[COUNT];
                e.key[..key.len()].copy_from_slice(key);
                e.key_len = key.len() as u8;
                e.val[..val.len()].copy_from_slice(val);
                e.val_len = val.len() as u8;
                e.used    = true;
                COUNT    += 1;
            } else {
                // A line past `MAX_ENTRIES` used to vanish. A long preamble can
                // push `autorun` out, and the machine then looks like it has
                // no autorun rather than a file that did not fit. Counted so
                // boot can say the file did not fit.
                DROPPED_ENTRIES.fetch_add(1, Ordering::Relaxed);
            }
        }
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

/// Value bytes for `key`, or `None` when the key is absent.
pub fn cfg_get(key: &[u8]) -> Option<&'static [u8]> {
    unsafe {
        for i in 0..COUNT {
            let e = &ENTRIES[i];
            if e.used && &e.key[..e.key_len as usize] == key {
                return Some(&e.val[..e.val_len as usize]);
            }
        }
    }
    None
}

/// `u32` for `key`, or `default` when the key is missing or not a number.
pub fn cfg_get_u32(key: &[u8], default: u32) -> u32 {
    match cfg_get(key) {
        None    => default,
        Some(v) => parse_u32(v).unwrap_or(default),
    }
}

/// `i32` for `key`, or `default` when the key is missing or not a number.
pub fn cfg_get_i32(key: &[u8], default: i32) -> i32 {
    match cfg_get(key) {
        None    => default,
        Some(v) => parse_i32(v).unwrap_or(default),
    }
}

/// Insert `key`, or replace it when it is already stored.
///
/// `false` when `key` or `val` is longer than the table allows, or the table
/// is full and `key` is new.
pub fn cfg_set(key: &[u8], val: &[u8]) -> bool {
    if key.len() > MAX_KEY || val.len() > MAX_VAL { return false; }
    let klen = key.len();
    let vlen = val.len();
    unsafe {
        for i in 0..COUNT {
            let e = &mut ENTRIES[i];
            if e.used && &e.key[..e.key_len as usize] == key {
                e.val = [0; MAX_VAL];
                e.val[..vlen].copy_from_slice(&val[..vlen]);
                e.val_len = vlen as u8;
                return true;
            }
        }
        if COUNT < MAX_ENTRIES {
            let e = &mut ENTRIES[COUNT];
            e.key[..klen].copy_from_slice(&key[..klen]);
            e.key_len = klen as u8;
            e.val[..vlen].copy_from_slice(&val[..vlen]);
            e.val_len = vlen as u8;
            e.used    = true;
            COUNT    += 1;
            return true;
        }
    }
    false
}

/// How many entries are stored.
pub fn cfg_count() -> usize {
    unsafe { COUNT }
}

/// Entry `i` as `(key, value)`, or `None` when `i` is past the last entry.
pub fn cfg_iter(i: usize) -> Option<(&'static [u8], &'static [u8])> {
    unsafe {
        if i >= COUNT { return None; }
        let e = &ENTRIES[i];
        if !e.used { return None; }
        Some((&e.key[..e.key_len as usize], &e.val[..e.val_len as usize]))
    }
}

/// Write the entries into `buf` as `KEY=VALUE\n`. Returns the byte count.
pub fn cfg_serialize(buf: &mut [u8]) -> usize {
    let mut pos = 0usize;
    unsafe {
        for i in 0..COUNT {
            let e = &ENTRIES[i];
            if !e.used { continue; }
            let kl = e.key_len as usize;
            let vl = e.val_len as usize;
            if pos + kl + 1 + vl + 1 > buf.len() { break; }
            buf[pos..pos + kl].copy_from_slice(&e.key[..kl]); pos += kl;
            buf[pos] = b'=';                                    pos += 1;
            buf[pos..pos + vl].copy_from_slice(&e.val[..vl]); pos += vl;
            buf[pos] = b'\n';                                   pos += 1;
        }
    }
    pos
}

/// Factory values, for a missing CONFIG.INI or for `config defaults`.
/// Replaces whatever was stored.
pub fn cfg_defaults() {
    // Safety: called during single-threaded boot or from shell (single writer).
    unsafe {
        ENTRIES = [Entry::new(); MAX_ENTRIES];
        COUNT   = 0;
    }
    cfg_set(b"sched_hz", b"100");
    cfg_set(b"watchdog_ms", b"500");
    cfg_set(b"motor_max_speed", b"100");
    cfg_set(b"behavior_server_ip", b"0.0.0.0");
    cfg_set(b"behavior_server_port", b"0");
    cfg_set(b"behavior_l1_enabled", b"1");
    cfg_set(b"behavior_l2_enabled", b"1");
    cfg_set(b"behavior_l3_enabled", b"1");
    cfg_set(b"pid_kp", b"1");
    cfg_set(b"pid_ki", b"0");
    cfg_set(b"pid_kd", b"0");
    cfg_set(b"ticks_per_m", b"1000");
    cfg_set(b"wheel_base_mm", b"200");
    cfg_set(b"net_ip", b"10.0.2.15");
    cfg_set(b"net_gateway", b"10.0.2.2");
    cfg_set(b"net_mask", b"255.255.255.0");
    cfg_set(b"imu_offset_ax", b"0");
    cfg_set(b"imu_offset_ay", b"0");
    cfg_set(b"imu_offset_az", b"0");
}

fn rtrim(data: &[u8], start: usize, end: usize) -> usize {
    let mut e = end;
    while e > start && (data[e - 1] == b' ' || data[e - 1] == b'\t') { e -= 1; }
    e
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    let mut v   = 0u32;
    let mut any = false;
    for &b in s {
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
