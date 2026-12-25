// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an installed machine takes over from its medium (`azos_topology::adopted`).

use azos_topology::adopted::{Adopted, AT, LEN};
use azos_topology::first_user;

const KEY: [u8; 32] = [7; 32];
const DEVICE: [u8; 16] = [9; 16];
const INI: &[u8] = b"sched_hz=42\n";
const CAPS: &[u8] = b"format_version = 1\n";

fn sealed() -> [u8; 512] {
    let mut s = [0u8; 512];
    first_user::into_sector(&mut s, &first_user::nobody(&KEY));
    Adopted::of(Some(INI), Some(CAPS)).seal(&mut s, &DEVICE, &KEY);
    s
}

#[test]
fn only_exact_files_known() {
    let held = Adopted::open(&sealed(), &DEVICE, &KEY).unwrap();
    assert!(held.is_config(INI) && held.is_caps(CAPS));
    assert!(!held.is_config(b"sched_hz=43\n") && !held.is_caps(b"format_version = 2\n"));
    assert!(!held.is_config(CAPS) && !held.is_caps(INI), "one file does not stand for the other");
    assert!(!held.is_config(b"") && !held.is_caps(b""));
}

#[test]
fn only_sealer_opens_record() {
    let s = sealed();
    assert_eq!(Adopted::open(&s, &[8; 16], &KEY), None, "another device");
    assert_eq!(Adopted::open(&s, &DEVICE, &[6; 32]), None, "another machine's key");
    assert_eq!(Adopted::open(&[0; 512], &DEVICE, &KEY), None, "a board that took over nothing");
    for at in AT..AT + LEN {
        let mut bad = s;
        bad[at] ^= 1;
        assert_eq!(Adopted::open(&bad, &DEVICE, &KEY), None, "byte {at}");
    }
}

#[test]
fn unsigned_medium_gives_nothing() {
    let mut s = [0u8; 512];
    Adopted::of(None, Some(CAPS)).seal(&mut s, &DEVICE, &KEY);
    let held = Adopted::open(&s, &DEVICE, &KEY).unwrap();
    assert!(held.is_caps(CAPS) && !held.is_config(INI) && !held.is_config(b""));
}

#[test]
fn first_user_beside_kept() {
    assert_eq!(first_user::of_sector(&sealed()), first_user::nobody(&KEY));
}
