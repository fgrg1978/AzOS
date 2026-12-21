// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rollback floor, the security-log anchor and its counter under the salted session.

use super::*;
use azos_tpm::tpm::{Adopted, CHAIN_ATTRS, CHAIN_BYTES, CHAIN_INDEX, COUNTER_ATTRS, COUNTER_BYTES, COUNTER_INDEX, FLOOR_ATTRS};

const FLOOR_AUTH: [u8; 32] = [0x11; 32];
const CHAIN_AUTH: [u8; 32] = [0x22; 32];
// The TPM keeps an auth value without its trailing zeros: the HMAC key must agree.
const COUNTER_AUTH: [u8; 32] = { let mut a = [0x33; 32]; a[31] = 0; a };

fn provision(t: &mut Tpm<Socket>) {
    t.nv_adopt(&[], FLOOR_INDEX, FLOOR_ATTRS, FLOOR_BYTES, &FLOOR_AUTH, &[]).unwrap();
    t.nv_adopt(&[], CHAIN_INDEX, CHAIN_ATTRS, CHAIN_BYTES, &CHAIN_AUTH, &[]).unwrap();
    t.nv_adopt(&[], COUNTER_INDEX, COUNTER_ATTRS, COUNTER_BYTES, &COUNTER_AUTH, &[]).unwrap();
}

fn operate(t: &mut Tpm<Socket>) -> Result<(u32, u64, Digest), Error> {
    t.with_nv(&mut seeded(), |s| {
        assert_eq!((s.floor_read(FLOOR_INDEX, &FLOOR_AUTH)?, s.counter_read(COUNTER_INDEX, &COUNTER_AUTH)?), (0, 0));
        assert_eq!(s.chain_read(CHAIN_INDEX, &CHAIN_AUTH)?, [0; 32]);
        assert_eq!(s.floor_raise(FLOOR_INDEX, &FLOOR_AUTH, 3)?, 3);
        assert_eq!(s.floor_raise(FLOOR_INDEX, &FLOOR_AUTH, 2)?, 3);
        assert_eq!(s.floor_raise(FLOOR_INDEX, &FLOOR_AUTH, 5)?, 5);
        let first = s.counter_increment(COUNTER_INDEX, &COUNTER_AUTH)?;
        assert_eq!(s.counter_increment(COUNTER_INDEX, &COUNTER_AUTH)?, first + 1);
        s.chain_extend(CHAIN_INDEX, &CHAIN_AUTH, BUS_MARKER)?;
        Ok((s.floor_read(FLOOR_INDEX, &FLOOR_AUTH)?, first + 1, s.chain_read(CHAIN_INDEX, &CHAIN_AUTH)?))
    }).map(|(values, sealed)| {
        assert!(sealed);
        values
    })
}

#[test]
fn sealed_nv_ops_are_authenticated() {
    let Some(mut sw) = Swtpm::start("nv") else { return };
    let t = &mut sw.tpm;
    provision(t);
    let chain = sha(&[&[0; 32], BUS_MARKER]);
    t.transport().watch = chain.to_vec();
    let (floor, counter, anchor) = operate(t).unwrap();
    assert_eq!((floor, anchor), (5, chain));
    assert_eq!(t.counter_read(COUNTER_INDEX, &COUNTER_AUTH), Ok(counter));
    let tap = t.transport();
    assert!(!tap.saw_plain_write && !tap.saw_watched);
    assert_eq!(t.chain_read(CHAIN_INDEX, &CHAIN_AUTH), Ok(chain));
    assert!(t.transport().saw_watched);
}

#[test]
fn tampered_nv_response_is_refused() {
    let Some(mut sw) = Swtpm::start("nv-flip") else { return };
    let t = &mut sw.tpm;
    provision(t);
    operate(t).unwrap();
    for (to, cc) in (6..).zip([wire::CC_NV_READ, wire::CC_NV_EXTEND, wire::CC_NV_INCREMENT, wire::CC_NV_SET_BITS]) {
        t.transport().fault = Some(Fault::Tamper(cc));
        let result = t.with_nv(&mut seeded(), |s| {
            s.floor_raise(FLOOR_INDEX, &FLOOR_AUTH, to)?;
            s.counter_increment(COUNTER_INDEX, &COUNTER_AUTH)?;
            s.chain_extend(CHAIN_INDEX, &CHAIN_AUTH, BUS_MARKER)?;
            s.floor_read(FLOOR_INDEX, &FLOOR_AUTH)
        });
        assert_eq!(result.map(|_| ()), Err(Error::Integrity), "cc {cc:#x}");
        assert_eq!(t.transport().fault, None, "cc {cc:#x}: fault unused");
    }
}

#[test]
fn unseeded_nv_uses_the_password() {
    let Some(mut sw) = Swtpm::start("nv-plain") else { return };
    let t = &mut sw.tpm;
    provision(t);
    let chain = sha(&[&[0; 32], BUS_MARKER]);
    t.transport().watch = chain.to_vec();
    let result = t.with_nv(&mut |_| false, |s| {
        assert_eq!(s.owner_change_auth(Auth::Password(&[]), &CHAIN_AUTH), Err(Error::NoEntropy));
        s.chain_extend(CHAIN_INDEX, &CHAIN_AUTH, BUS_MARKER)?;
        s.chain_read(CHAIN_INDEX, &CHAIN_AUTH)
    });
    assert_eq!(result, Ok((chain, false)));
    assert!(t.transport().saw_plain_write && t.transport().saw_watched);
}

#[test]
fn read_binds_adopted_definition() {
    let Some(mut sw) = Swtpm::start("nv-adopted") else { return };
    let t = &mut sw.tpm;
    t.nv_define(&[], FLOOR_INDEX, COUNTER_ATTRS, FLOOR_BYTES, &FLOOR_AUTH).unwrap();
    let foreign = t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &FLOOR_AUTH));
    assert_eq!(foreign.map(|_| ()), Err(Error::NvMismatch));
    let Some(mut own) = Swtpm::start("nv-adopted-own") else { return };
    let t = &mut own.tpm;
    provision(t);
    let ours = t.with_nv(&mut seeded(), |s| {
        Ok((
            s.floor_read_adopted(FLOOR_INDEX, &FLOOR_AUTH)?,
            s.chain_read_adopted(CHAIN_INDEX, &CHAIN_AUTH)?,
            s.counter_read_adopted(COUNTER_INDEX, &COUNTER_AUTH)?,
        ))
    });
    assert_eq!(ours.map(|(v, _)| v), Ok(((0, Adopted::Owner), ([0; 32], Adopted::Owner), (0, Adopted::Owner))));
}

#[test]
fn written_index_never_reads_zero() {
    let Some(mut sw) = Swtpm::start("nv-claim") else { return };
    let t = &mut sw.tpm;
    provision(t);
    operate(t).unwrap();
    t.transport().fault = Some(Fault::Unwritten);
    let result = t.with_nv(&mut seeded(), |s| s.floor_read(FLOOR_INDEX, &FLOOR_AUTH));
    assert_eq!(result, Ok((5, true)));
    assert_eq!(t.transport().fault, None);
}
