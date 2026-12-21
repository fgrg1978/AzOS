// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! P-256 ECDH known answer (RFC 5903 section 8.1) and the refusals of `azos_ecdh::agree`.

mod common;
use azos_ecdh::{agree, Refused};
use common::{hex, unhex};

const I: &str = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
const GIX: &str = "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180";
const GIY: &str = "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
const GRX: &str = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63";
const GRY: &str = "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
const SHARED: &str = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

fn peer(x: &str, y: &str) -> [u8; 65] {
    arr(&["04", x, y].concat())
}

#[test]
fn rfc5903_p256_agreement() {
    let a = agree(&arr(I), &peer(GRX, GRY)).unwrap();
    assert_eq!(hex(&a.public_x), GIX);
    assert_eq!(hex(&a.public_y), GIY);
    assert_eq!(hex(&a.peer_x), GRX);
    assert_eq!(hex(a.shared_x()), SHARED);
}

#[test]
fn scalar_out_of_range_refused() {
    let p = peer(GRX, GRY);
    assert_eq!(agree(&[0; 32], &p).err(), Some(Refused::Scalar));
    assert_eq!(agree(&[0xff; 32], &p).err(), Some(Refused::Scalar));
}

#[test]
fn bad_peer_point_refused() {
    let mut off = peer(GRX, GRY);
    off[64] ^= 1;
    assert_eq!(agree(&arr(I), &off).err(), Some(Refused::Peer));
    let mut tagged = peer(GRX, GRY);
    tagged[0] = 0x02;
    assert_eq!(agree(&arr(I), &tagged).err(), Some(Refused::Peer));
    assert_eq!(agree(&arr(I), &[0; 65]).err(), Some(Refused::Peer));
}
