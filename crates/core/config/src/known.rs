// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The keys something reads, and the ones of a file that nothing does.

use crate::{protection, rtrim, scan_lines, PROTECTIONS};

/// With the keys of [`PROTECTIONS`], every key that some build or program reads, whether or not this one does.
const KEYS: [&str; 19] = [
    "autorun",
    "behavior_l1_enabled",
    "behavior_l2_enabled",
    "behavior_l3_enabled",
    "behavior_server_ip",
    "behavior_server_port",
    "bench_boot",
    // companion_client reads it from the file: it is longer than the table keeps.
    "companion_client_rekey_secs",
    "imu_offset_ax",
    "imu_offset_ay",
    "imu_offset_az",
    "motor_max_speed",
    "ota_auto_recv_port",
    "panic_reboot_ms",
    "pid_kd",
    "pid_ki",
    "pid_kp",
    "ticks_per_m",
    "wheel_base_mm",
];

/// Longest key that is named or compared.
const NAME_MAX: usize = 32;

/// A line of the file whose key nothing reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnknownKey<'a> {
    /// From 1.
    pub line: usize,
    /// `None` when it is not made as keys are (lower-case letters, digits and `_`): it may be part of a secret, so it is not shown.
    pub name: Option<&'a str>,
    /// The known key it is most like, if it is like one.
    pub closest: Option<&'static str>,
}

impl<'a> UnknownKey<'a> {
    /// What a message calls it.
    pub fn shown(&self) -> &'a str {
        self.name.unwrap_or("(not shown: not letters, digits and _ in lower case)")
    }
}

fn known() -> impl Iterator<Item = &'static str> {
    PROTECTIONS.iter().map(|p| p.key).chain(KEYS)
}

/// Tell `f` each key of `data` that nothing reads, in the order of the file. A value never leaves here.
pub fn cfg_unknown_keys<'a>(data: &'a [u8], mut f: impl FnMut(UnknownKey<'a>)) {
    scan_lines(data, |key, _, _| {
        // The scanner cuts a key as the table does; what somebody wrote is the whole of it.
        let at = key.as_ptr() as usize - data.as_ptr() as usize;
        let end = data[at..].iter().position(|b| *b == b'=' || *b == b'\n').map_or(data.len(), |n| at + n);
        let whole = &data[at..rtrim(data, at, end)];
        if protection(key).is_some() || known().any(|k| k.as_bytes() == whole) {
            return;
        }
        f(stranger(1 + data[..at].iter().filter(|b| **b == b'\n').count(), whole));
    });
}

/// The same for one key that comes without a file, as line 1. `None` if something reads it.
pub fn cfg_unknown_key(key: &[u8]) -> Option<UnknownKey<'_>> {
    let read = known().any(|k| k.as_bytes() == key);
    (!read).then(|| stranger(1, key))
}

fn stranger(line: usize, whole: &[u8]) -> UnknownKey<'_> {
    let as_keys_are = whole.len() <= NAME_MAX && whole.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    UnknownKey { line, name: core::str::from_utf8(whole).ok().filter(|_| as_keys_are), closest: closest(whole) }
}

/// The known key fewest edits away, if those are no more than a third of `key` and one.
fn closest(key: &[u8]) -> Option<&'static str> {
    if key.len() > NAME_MAX {
        return None;
    }
    known().map(|k| (edits(key, k.as_bytes()), k)).min_by_key(|(n, _)| *n).filter(|(n, _)| *n <= key.len() / 3 + 1).map(|(_, k)| k)
}

/// Letters to add, drop or change to turn `a` into `b`, in either case of letter. `a` is at most [`NAME_MAX`] long.
fn edits(a: &[u8], b: &[u8]) -> usize {
    let mut row = [0usize; NAME_MAX + 1];
    for (i, n) in row.iter_mut().enumerate() {
        *n = i;
    }
    for (j, y) in b.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = j + 1;
        for (i, x) in a.iter().enumerate() {
            let changed = diagonal + usize::from(!x.eq_ignore_ascii_case(y));
            diagonal = row[i + 1];
            row[i + 1] = changed.min(diagonal + 1).min(row[i] + 1);
        }
    }
    row[a.len()]
}
