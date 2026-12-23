// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rollback floor, the security-log anchor and its counter: indexes bound to the board PCRs, driven under the salted session.

use super::*;
use azos_tpm::root::Binding;
use azos_tpm::tpm::{Bound, CHAIN_BYTES, CHAIN_INDEX, COUNTER_BYTES, COUNTER_INDEX, FLOOR_ATTRS};

const LOADER_PCR: u8 = 4;
const MASK: u32 = 1 << LOADER_PCR | 1 << FIRMWARE_PCR;
const KERNEL_STAGES: u32 = 0x700;

fn binding(t: &mut Tpm<Socket>) -> Binding {
    t.pcr_extend(LOADER_PCR, &[0x77; 32]).unwrap();
    let b = Binding::read(t, MASK, KERNEL_STAGES).unwrap();
    assert!(b.admits(true));
    b
}

fn provision(t: &mut Tpm<Socket>, b: &Binding) {
    for (index, kind) in [(FLOOR_INDEX, Bound::Floor), (CHAIN_INDEX, Bound::Chain), (COUNTER_INDEX, Bound::Counter)] {
        assert_eq!(b.provision(t, index, kind), Ok(Adopted::Owner));
    }
}

/// The password the earlier builds derived from public inputs for an index.
fn derived_auth(tag: &[u8], index: u32) -> Digest {
    sha(&[tag, &index.to_be_bytes()])
}

fn operate(t: &mut Tpm<Socket>) -> Result<(u32, u64, Digest), Error> {
    t.with_nv(&mut seeded(), |s| {
        assert_eq!((s.floor_read(FLOOR_INDEX)?, s.counter_read(COUNTER_INDEX)?), (0, 0));
        assert_eq!(s.chain_read(CHAIN_INDEX)?, [0; 32]);
        assert_eq!(s.floor_raise(FLOOR_INDEX, MASK, 3)?, 3);
        assert_eq!(s.floor_raise(FLOOR_INDEX, MASK, 2)?, 3);
        assert_eq!(s.floor_raise(FLOOR_INDEX, MASK, 5)?, 5);
        let first = s.counter_increment(COUNTER_INDEX, MASK)?;
        assert_eq!(s.counter_increment(COUNTER_INDEX, MASK)?, first + 1);
        s.chain_extend(CHAIN_INDEX, MASK, BUS_MARKER)?;
        Ok((s.floor_read(FLOOR_INDEX)?, first + 1, s.chain_read(CHAIN_INDEX)?))
    }).map(|(values, sealed)| {
        assert!(sealed);
        values
    })
}

#[test]
fn sealed_nv_ops_are_authenticated() {
    let Some(mut sw) = Swtpm::start("nv") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    let chain = sha(&[&[0; 32], BUS_MARKER]);
    t.transport().watch = chain.to_vec();
    let (floor, counter, anchor) = operate(t).unwrap();
    assert_eq!((floor, anchor), (5, chain));
    assert_eq!(t.counter_read(COUNTER_INDEX, &[]), Ok(counter));
    let tap = t.transport();
    assert!(!tap.saw_plain_write && !tap.saw_watched);
    assert_eq!(t.chain_read(CHAIN_INDEX, &[]), Ok(chain));
    assert!(t.transport().saw_watched);
}

#[test]
fn old_derived_auth_is_refused() {
    let Some(mut sw) = Swtpm::start("nv-old-auth") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    let floor = derived_auth(b"azos/ota-floor/v1", FLOOR_INDEX);
    let chain = derived_auth(b"azos/seclog/v2", CHAIN_INDEX);
    let counter = derived_auth(b"azos/seclog/v2", COUNTER_INDEX);
    for auth in [&floor[..], &chain[..], &counter[..], &[][..]] {
        assert_eq!(t.nv_set_bits(FLOOR_INDEX, auth, 1 << 63), Err(RC_AUTH_UNAVAILABLE));
        assert_eq!(t.nv_extend(CHAIN_INDEX, auth, BUS_MARKER), Err(RC_AUTH_UNAVAILABLE));
        assert_eq!(t.nv_increment(COUNTER_INDEX, auth), Err(RC_AUTH_UNAVAILABLE));
    }
    assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(0));
    assert_eq!(t.chain_read(CHAIN_INDEX, &[]), Ok([0; 32]));
    assert_eq!(t.counter_read(COUNTER_INDEX, &[]), Ok(0));
    assert_eq!(operate(t).map(|(f, ..)| f), Ok(5));
}

#[test]
fn session_allows_only_its_command() {
    let Some(mut sw) = Swtpm::start("nv-command") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    let session = |t: &mut Tpm<Socket>, cc| {
        let s = t.policy_session().unwrap();
        t.policy_command_code(s, cc).unwrap();
        t.policy_pcr(s, MASK).unwrap();
        s
    };
    let s = session(t, wire::CC_NV_EXTEND);
    assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 1 << 63), Err(RC_POLICY_FAIL));
    t.flush(s).unwrap();
    let s = session(t, wire::CC_NV_SET_BITS);
    assert_eq!(t.nv_set_bits_as(COUNTER_INDEX, Auth::Policy(s), 1), Err(RC_POLICY_FAIL));
    t.flush(s).unwrap();
    let s = session(t, wire::CC_NV_SET_BITS);
    assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 1), Ok(()));
    assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(1));
}

#[test]
fn changed_pcr_freezes_the_indexes() {
    let Some(mut sw) = Swtpm::start("nv-rebound") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    operate(t).unwrap();
    t.pcr_extend(LOADER_PCR, &[0x78; 32]).unwrap();
    let result = t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, MASK, 6));
    assert_eq!(result.map(|_| ()), Err(RC_POLICY_FAIL));
    let result = t.with_nv(&mut seeded(), |s| s.chain_extend(CHAIN_INDEX, MASK, BUS_MARKER));
    assert_eq!(result.map(|_| ()), Err(RC_POLICY_FAIL));
    let moved = Binding::read(t, MASK, KERNEL_STAGES).unwrap();
    for (index, kind) in [(FLOOR_INDEX, Bound::Floor), (CHAIN_INDEX, Bound::Chain), (COUNTER_INDEX, Bound::Counter)] {
        assert_eq!(moved.provision(t, index, kind), Err(Error::NvMismatch));
        assert!(moved.rebound(t, index, kind), "an index of ours, bound to other PCRs, is told apart");
        assert!(!b.rebound(t, index, kind), "the binding it was made at is not a changed one");
    }
    assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(5));
}

#[test]
fn password_indexes_are_not_ours() {
    let Some(mut sw) = Swtpm::start("nv-legacy") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    let auth = derived_auth(b"azos/ota-floor/v1", FLOOR_INDEX);
    t.nv_define(&[], FLOOR_INDEX, FLOOR_ATTRS, FLOOR_BYTES, &auth).unwrap();
    assert_eq!(b.provision(t, FLOOR_INDEX, Bound::Floor), Err(Error::NvMismatch));
    assert!(!b.rebound(t, FLOOR_INDEX, Bound::Floor));
    let read = t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &b));
    assert_eq!(read.map(|_| ()), Err(Error::NvMismatch));
    assert_eq!(t.nv_read_public(FLOOR_INDEX).map(|p| p.attrs & !azos_tpm::tpm::NV_WRITTEN), Ok(FLOOR_ATTRS), "left as it was");
}

#[test]
fn tampered_nv_response_is_refused() {
    let Some(mut sw) = Swtpm::start("nv-flip") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    operate(t).unwrap();
    for (to, cc) in (6..).zip([wire::CC_NV_READ, wire::CC_NV_EXTEND]) {
        t.transport().fault = Some(Fault::Tamper(cc));
        let result = t.with_nv(&mut seeded(), |s| {
            s.floor_raise(FLOOR_INDEX, MASK, to)?;
            s.counter_increment(COUNTER_INDEX, MASK)?;
            s.chain_extend(CHAIN_INDEX, MASK, BUS_MARKER)?;
            s.floor_read(FLOOR_INDEX)
        });
        assert_eq!(result.map(|_| ()), Err(Error::Integrity), "cc {cc:#x}");
        assert_eq!(t.transport().fault, None, "cc {cc:#x}: fault unused");
    }
}

#[test]
fn dropped_write_is_not_taken() {
    let Some(mut sw) = Swtpm::start("nv-drop") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    operate(t).unwrap();
    t.transport().fault = Some(Fault::Drop(wire::CC_NV_SET_BITS));
    let raised = t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, MASK, 6));
    assert_eq!(raised.map(|_| ()), Err(Error::Integrity), "the answer was forged and the floor did not move");
    t.transport().fault = Some(Fault::Drop(wire::CC_NV_INCREMENT));
    let before = t.counter_read(COUNTER_INDEX, &[]).unwrap();
    let counted = t.with_nv(&mut seeded(), |s| s.counter_increment(COUNTER_INDEX, MASK));
    assert_eq!(counted.map(|(v, _)| v), Err(Error::Integrity), "a counter that did not rise is not a success");
    assert_eq!(t.counter_read(COUNTER_INDEX, &[]).unwrap(), before);
}

#[test]
fn unseeded_nv_uses_the_password() {
    let Some(mut sw) = Swtpm::start("nv-plain") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    let chain = sha(&[&[0; 32], BUS_MARKER]);
    t.transport().watch = chain.to_vec();
    let result = t.with_nv(&mut |_| false, |s| {
        assert_eq!(s.owner_change_auth(Auth::Password(&[]), &[0x22; 32]), Err(Error::NoEntropy));
        s.chain_extend(CHAIN_INDEX, MASK, BUS_MARKER)?;
        s.chain_read(CHAIN_INDEX)
    });
    assert_eq!(result, Ok((chain, false)));
    assert!(t.transport().saw_plain_write && t.transport().saw_watched);
}

#[test]
fn read_binds_adopted_definition() {
    let Some(mut sw) = Swtpm::start("nv-adopted") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    t.nv_define(&[], FLOOR_INDEX, azos_tpm::tpm::COUNTER_ATTRS, FLOOR_BYTES, &[0x11; 32]).unwrap();
    let foreign = t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &b));
    assert_eq!(foreign.map(|_| ()), Err(Error::NvMismatch));
    let Some(mut own) = Swtpm::start("nv-adopted-own") else { return };
    let t = &mut own.tpm;
    let b = binding(t);
    provision(t, &b);
    let ours = t.with_nv(&mut seeded(), |s| {
        Ok((
            s.floor_read_adopted(FLOOR_INDEX, &b)?,
            s.chain_read_adopted(CHAIN_INDEX, &b)?,
            s.counter_read_adopted(COUNTER_INDEX, &b)?,
        ))
    });
    assert_eq!(ours.map(|(v, _)| v), Ok(((0, Adopted::Owner), ([0; 32], Adopted::Owner), (0, Adopted::Owner))));
    assert_eq!((CHAIN_BYTES, COUNTER_BYTES), (32, 8));
}

#[test]
fn written_index_never_reads_zero() {
    let Some(mut sw) = Swtpm::start("nv-claim") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    operate(t).unwrap();
    t.transport().fault = Some(Fault::Unwritten);
    let result = t.with_nv(&mut seeded(), |s| s.floor_read(FLOOR_INDEX));
    assert_eq!(result, Ok((5, true)));
    assert_eq!(t.transport().fault, None);
}
