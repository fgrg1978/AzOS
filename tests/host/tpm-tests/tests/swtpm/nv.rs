// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rollback floor, the security-log anchor and its counter: indexes bound to the board PCRs, driven under the salted session.

use super::*;
use azos_tpm::root::Binding;
use azos_tpm::salted::CarriedChain;
use azos_tpm::tpm::{Bound, CHAIN_BYTES, CHAIN_INDEX, COUNTER_BYTES, COUNTER_INDEX, FLOOR_ANCHOR_INDEX, FLOOR_ATTRS, FLOOR_BANKS, FLOOR_MAX, KEY_FLOOR_INDEX, SSH_KEY_COUNTER_INDEX, STOP_ANCHOR_INDEX, floor_bank, floor_spare};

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

fn operate(t: &mut Tpm<Socket>, b: &Binding) -> Result<(u32, u64, Digest), Error> {
    t.with_nv(&mut seeded(), |s| {
        assert_eq!((s.floor_read(FLOOR_INDEX)?, s.counter_read(COUNTER_INDEX)?), (0, 0));
        assert_eq!(s.chain_read(CHAIN_INDEX)?, [0; 32]);
        assert_eq!(s.floor_raise(FLOOR_INDEX, b, 3)?, 3);
        assert_eq!(s.floor_raise(FLOOR_INDEX, b, 2)?, 3);
        assert_eq!(s.floor_raise(FLOOR_INDEX, b, 5)?, 5);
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
    let (floor, counter, anchor) = operate(t, &b).unwrap();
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
    assert_eq!(operate(t, &b).map(|(f, ..)| f), Ok(5));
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
    operate(t, &b).unwrap();
    t.pcr_extend(LOADER_PCR, &[0x78; 32]).unwrap();
    let result = t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 6));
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

/// The OTA floors' anchor is its own index: it starts at zeros, each extend is over what it held, the security log's
/// extends do not move it, and other PCRs freeze it.
#[test]
fn floor_anchor_stands_alone() {
    let Some(mut sw) = Swtpm::start("nv-floor-anchor") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    assert_eq!(b.provision(t, FLOOR_ANCHOR_INDEX, Bound::Chain), Ok(Adopted::Owner));
    let (one, two) = ([0x11; 32], [0x22; 32]);
    let anchors = t.with_nv(&mut seeded(), |s| {
        let (fresh, _) = s.chain_read_adopted(FLOOR_ANCHOR_INDEX, &b)?;
        s.chain_extend(FLOOR_ANCHOR_INDEX, MASK, &one)?;
        s.chain_extend(CHAIN_INDEX, MASK, BUS_MARKER)?;
        s.chain_extend(FLOOR_ANCHOR_INDEX, MASK, &two)?;
        Ok((fresh, s.chain_read(FLOOR_ANCHOR_INDEX)?))
    });
    let after = sha(&[&sha(&[&[0; 32], &one]), &two]);
    assert_eq!(anchors.map(|(v, _)| v), Ok(([0; 32], after)));
    t.pcr_extend(LOADER_PCR, &[0x78; 32]).unwrap();
    let moved = t.with_nv(&mut seeded(), |s| s.chain_extend(FLOOR_ANCHOR_INDEX, MASK, &one));
    assert_eq!(moved.map(|_| ()), Err(RC_POLICY_FAIL));
    assert_eq!(t.chain_read(FLOOR_ANCHOR_INDEX, &[]), Ok(after));
}

/// `TPM2_NV_UndefineSpace` with the owner's empty password: anyone who can send TPM commands can.
fn owner_undefines(t: &mut Tpm<Socket>, index: u32) {
    let cmd = [&[0x80, 2, 0, 0, 0, 31, 0, 0, 1, 0x22, 0x40, 0, 0, 1][..], &index.to_be_bytes(),
        &[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]].concat();
    let mut rsp = [0; 64];
    let n = t.transport().transmit(&cmd, &mut rsp, Duration::Medium).unwrap();
    assert_eq!(rsp[6..10], [0; 4], "undefine {index:#x}: {:x?}", &rsp[..n]);
}

/// A floor goes on past the 64 levels of one index: the next one is defined before the first fills, and the level never
/// goes back. A full index whose continuation somebody undefined, or undefined and defined again exactly as it was, is
/// refused instead of read as the lower floor.
#[test]
fn floor_rises_past_one_index() {
    let Some(mut sw) = Swtpm::start("nv-floor-banks") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    let raise = |t: &mut Tpm<Socket>, to| t.with_nv(&mut seeded(), |s| {
        s.floor_raise(FLOOR_INDEX, &b, to)?;
        s.floor_read_adopted(FLOOR_INDEX, &b)
    }).map(|(v, _)| v);
    assert_eq!(raise(t, 63), Ok((63, Adopted::Owner)));
    let second = floor_bank(FLOOR_INDEX, 1);
    assert!(t.nv_read_public(second).is_err(), "defined only when it is needed");
    let read = |t: &mut Tpm<Socket>| t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &b)).map(|(v, _)| v.0);
    let lost = |t: &mut Tpm<Socket>| {
        owner_undefines(t, second);
        assert_eq!(read(t), Err(Error::Integrity), "undefined");
        assert_eq!(b.provision(t, second, Bound::Floor), Ok(Adopted::Owner));
        assert_eq!(read(t), Err(Error::Integrity), "defined again as it was");
        assert_eq!(raise(t, FLOOR_MAX), Err(Error::Integrity), "and a raise does not heal it");
    };
    for (to, now) in [(64, 64), (65, 65), (10, 65), (126, 126), (127, 127), (128, 128), (200, 200), (FLOOR_MAX, FLOOR_MAX)] {
        assert_eq!(raise(t, to), Ok((now, Adopted::Owner)), "raise to {to}");
    }
    assert_eq!(raise(t, FLOOR_MAX + 1), Err(Error::BadArgument));
    lost(t);
    let Some(mut sw) = Swtpm::start("nv-floor-edge") else { return };
    let t = &mut sw.tpm;
    binding(t);
    provision(t, &b);
    assert_eq!(raise(t, 64), Ok((64, Adopted::Owner)), "exactly full: the next one is open and holds nothing yet");
    lost(t);
}

/// The level a floor index has for the boot that takes it over: `(level, moved, frozen)`.
fn carry(t: &mut Tpm<Socket>, index: u32, b: &Binding) -> Result<Option<(u32, bool, bool)>, Error> {
    t.with_nv(&mut seeded(), |s| s.floor_carry(index, b)).map(|(c, _)| c.map(|c| (c.level(), c.moved, c.frozen)))
}

/// The bound PCRs after an update of the loader or the kernel.
fn updated(t: &mut Tpm<Socket>) -> Binding {
    t.pcr_extend(LOADER_PCR, &[0x78; 32]).unwrap();
    Binding::read(t, MASK, KERNEL_STAGES).unwrap()
}

/// A loader or kernel update moves the bound PCRs: the floor goes over to the new values at the level it held, bit for
/// bit, and rises from there.
/// **Mutant** `tpm-carry-drops-level`: red.
#[test]
fn moved_pcrs_carry_the_floor() {
    let Some(mut sw) = Swtpm::start("nv-carry") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    assert_eq!(carry(t, FLOOR_INDEX, &b), Ok(None), "nothing to take over yet");
    provision(t, &b);
    operate(t, &b).unwrap();
    assert_eq!(carry(t, FLOOR_INDEX, &b), Ok(Some((5, false, false))), "the binding did not change");
    let moved = updated(t);
    assert_eq!(carry(t, FLOOR_INDEX, &moved), Ok(Some((5, true, false))));
    assert_eq!(moved.provision(t, FLOOR_INDEX, Bound::Floor), Ok(Adopted::Owner));
    let again = updated(t);
    let unseeded = t.with_nv(&mut |_| false, |s| s.floor_carry(FLOOR_INDEX, &again));
    assert_eq!(unseeded.map(|_| ()), Err(Error::NoEntropy), "what the bus says without a session is not carried");
    assert_eq!(carry(t, FLOOR_INDEX, &again), Ok(Some((5, true, false))), "and nothing was undefined for it");
    assert!(t.nv_read_public(floor_spare(FLOOR_INDEX)).is_err(), "the spare index is gone");
    let raised = t.with_nv(&mut seeded(), |s| {
        assert_eq!(s.floor_read(FLOOR_INDEX)?, 5);
        s.floor_raise(FLOOR_INDEX, &again, 6)
    });
    assert_eq!(raised.map(|(v, _)| v), Ok(6));
}

/// Power lost after each command that changes an index: whatever kernel starts next, the updated one, the old one or a third,
/// the floor is the level it was, and that boot ends the move.
/// **Mutants** `tpm-carry-undefines-first`, `tpm-carry-spare-ignored`: red.
#[test]
fn a_cut_keeps_the_floor() {
    let mut cuts = 0;
    for next in ["updated", "old", "third"] {
        for cut in 0.. {
            let Some(mut sw) = Swtpm::start("nv-carry-cut") else { return };
            let b = binding(&mut sw.tpm);
            provision(&mut sw.tpm, &b);
            operate(&mut sw.tpm, &b).unwrap();
            let moved = updated(&mut sw.tpm);
            sw.tpm.transport().fault = Some(Fault::CutAfter(cut));
            let _ = carry(&mut sw.tpm, FLOOR_INDEX, &moved);
            let whole = sw.tpm.transport().fault.take() != Some(Fault::Cut);
            sw.reboot();
            let t = &mut sw.tpm;
            let mut now = binding(t);
            for _ in 0..["old", "updated", "third"].iter().position(|n| *n == next).unwrap() {
                now = updated(t);
            }
            let case = format!("{next} kernel after {cut} commands");
            assert_eq!(carry(t, FLOOR_INDEX, &now).unwrap().map(|(level, _, frozen)| (level, frozen)), Some((5, false)), "{case}");
            assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &now)).unwrap().0.0, 5, "{case}");
            assert!(t.nv_read_public(floor_spare(FLOOR_INDEX)).is_err(), "{case}");
            if whole {
                break;
            }
            cuts += 1;
        }
    }
    assert!(cuts >= 3 * 6, "{cuts} cuts");
}

/// A move cut at any command and then a start with no seed: the floor is its level or an error, never a lower number, and
/// the next seeded start has it whole.
/// **Mutants** `tpm-unseeded-spare-unread`, `tpm-unseeded-cut-is-new`: red.
#[test]
fn unseeded_start_sees_a_cut() {
    let (mut refused, mut cut) = (0, 0);
    loop {
        let Some(mut sw) = Swtpm::start("nv-carry-unseeded") else { return };
        let b = binding(&mut sw.tpm);
        provision(&mut sw.tpm, &b);
        operate(&mut sw.tpm, &b).unwrap();
        let moved = updated(&mut sw.tpm);
        sw.tpm.transport().fault = Some(Fault::CutAfter(cut));
        let _ = carry(&mut sw.tpm, FLOOR_INDEX, &moved);
        let whole = sw.tpm.transport().fault.take() != Some(Fault::Cut);
        sw.reboot();
        let t = &mut sw.tpm;
        binding(t);
        let now = updated(t);
        let unseeded = t.with_nv(&mut |_| false, |s| s.floor_carry_banks(FLOOR_INDEX, &now)).map(|(c, _)| c.map(|c| c.level));
        assert!(matches!(unseeded, Ok(Some(5)) | Err(Error::NoEntropy)), "cut after {cut}: {unseeded:?}");
        refused += u32::from(unseeded.is_err());
        assert_eq!(carry(t, FLOOR_INDEX, &now).unwrap().map(|(level, ..)| level), Some(5), "cut after {cut}");
        if whole {
            assert_eq!(unseeded, Ok(Some(5)), "nothing was left behind");
            break;
        }
        cut += 1;
    }
    assert!(refused >= 4, "{refused} of {cut} cuts");
}

/// An index the platform made undeletable, and one whose owner has a password, still say their level: it holds, nothing
/// raises it, and nothing is lost trying.
/// **Mutant** `tpm-carry-fixed-lost`: red.
#[test]
fn fixed_floor_still_holds() {
    for password in [false, true] {
        let Some(mut sw) = Swtpm::start("nv-carry-fixed") else { return };
        let t = &mut sw.tpm;
        let b = binding(t);
        if password {
            provision(t, &b);
        } else {
            let policy = b.nv_policy(Bound::Floor).unwrap();
            assert_eq!(t.nv_create_undeletable(FLOOR_INDEX, Bound::Floor.attrs(), FLOOR_BYTES, &[], &policy), Ok(Adopted::Undeletable));
        }
        t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 5)).unwrap();
        if password {
            t.with_nv(&mut seeded(), |s| s.owner_change_auth(Auth::Password(&[]), &[0x22; 32])).unwrap();
        }
        let moved = updated(t);
        for _ in 0..2 {
            assert_eq!(carry(t, FLOOR_INDEX, &moved), Ok(Some((5, true, true))), "password {password}");
        }
        assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_read(FLOOR_INDEX)).unwrap().0, 5);
        assert!(t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &moved, 6)).is_err());
    }
}

/// A floor of 200 is in four indexes: an update takes them all over, marks included, and power lost anywhere in it leaves a
/// floor of 200 for the boot after.
/// **Mutant** `tpm-carry-first-bank-only`: red.
#[test]
fn every_bank_is_carried() {
    let banks = |t: &mut Tpm<Socket>, b: &Binding| t.with_nv(&mut seeded(), |s| s.floor_carry_banks(FLOOR_INDEX, b)).map(|(c, _)| c);
    for cut in (0..=24).step_by(3) {
        let Some(mut sw) = Swtpm::start("nv-carry-banks") else { return };
        let b = binding(&mut sw.tpm);
        provision(&mut sw.tpm, &b);
        sw.tpm.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 200)).unwrap();
        let moved = updated(&mut sw.tpm);
        sw.tpm.transport().fault = Some(Fault::CutAfter(cut));
        let _ = banks(&mut sw.tpm, &moved);
        let whole = sw.tpm.transport().fault.take() != Some(Fault::Cut);
        assert_eq!(whole, cut == 24, "six commands for each index");
        sw.reboot();
        let t = &mut sw.tpm;
        binding(t);
        let now = updated(t);
        let c = banks(t, &now).unwrap().unwrap();
        assert_eq!((c.level, c.whole, c.frozen), (200, true, false), "cut after {cut}");
        assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &now)).unwrap().0, (200, Adopted::Owner));
        assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &now, 201)).unwrap().0, 201);
    }
}

/// Whichever index of a floor is undefined, the others contradict it and prove a lower bound, and the way back puts the
/// floor in order at that level, from where it rises. A floor in one index has nothing to contradict it.
/// **Mutants** `tpm-floor-bank-late`, `tpm-floor-bank-unread`, `tpm-floor-reopen-unfilled`: red.
#[test]
fn undefined_bank_has_way_back() {
    for (floor, bank, proven) in [(200, 0, 200), (200, 1, 200), (200, 3, 190), (64, 1, 64), (100, 1, 64), (100, 0, 100)] {
        for defined_again in [false, true] {
            let Some(mut sw) = Swtpm::start("nv-floor-back") else { return };
            let t = &mut sw.tpm;
            let b = binding(t);
            provision(t, &b);
            t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, floor)).unwrap();
            owner_undefines(t, floor_bank(FLOOR_INDEX, bank));
            if defined_again || bank == 0 {
                b.provision(t, floor_bank(FLOOR_INDEX, bank), Bound::Floor).unwrap();
            }
            let case = format!("{floor}, bank {bank}, {defined_again}");
            let state = |t: &mut Tpm<Socket>| t.with_nv(&mut seeded(), |s| s.floor_state(FLOOR_INDEX, &b)).unwrap().0;
            assert_eq!((state(t).level, state(t).whole), (proven, false), "{case}");
            assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_reopen(FLOOR_INDEX, &b)).unwrap().0, proven, "{case}");
            assert_eq!((state(t).level, state(t).whole), (proven, true), "{case}");
            assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 201)).unwrap().0, 201, "{case}");
            assert_eq!((state(t).level, state(t).whole), (201, true), "{case}");
        }
    }
    let Some(mut sw) = Swtpm::start("nv-floor-two") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 200)).unwrap();
    owner_undefines(t, FLOOR_INDEX);
    owner_undefines(t, floor_bank(FLOOR_INDEX, 1));
    b.provision(t, FLOOR_INDEX, Bound::Floor).unwrap();
    let state = t.with_nv(&mut seeded(), |s| s.floor_state(FLOOR_INDEX, &b)).unwrap().0;
    assert_eq!((state.level, state.whole), (200, false), "the first is empty, the second missing, the others say it");
    assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_reopen(FLOOR_INDEX, &b)).unwrap().0, 200);
    let Some(mut sw) = Swtpm::start("nv-floor-one") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 40)).unwrap();
    owner_undefines(t, FLOOR_INDEX);
    b.provision(t, FLOOR_INDEX, Bound::Floor).unwrap();
    assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &b)).unwrap().0.0, 0, "advisory");
}

/// A raise that opened the bank after and was cut leaves a floor that is whole at the old level.
#[test]
fn opened_bank_alone_is_whole() {
    let Some(mut sw) = Swtpm::start("nv-floor-cut") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 40)).unwrap();
    b.provision(t, floor_bank(FLOOR_INDEX, 1), Bound::Floor).unwrap();
    for marked in [false, true] {
        if marked {
            t.with_nv(&mut seeded(), |s| s.floor_raise(floor_bank(FLOOR_INDEX, 1), &b, 1)).unwrap();
        }
        assert_eq!(t.with_nv(&mut seeded(), |s| s.floor_read_adopted(FLOOR_INDEX, &b)).unwrap().0.0, 40, "marked {marked}");
    }
}

#[test]
fn floor_banks_are_all_different() {
    let floors = [&[FLOOR_INDEX][..], &KEY_FLOOR_INDEX].concat();
    let mut all: Vec<u32> = floors.iter().flat_map(|&i| (0..FLOOR_BANKS).map(move |n| floor_bank(i, n))).collect();
    all.extend([SECRET_INDEX, CHAIN_INDEX, COUNTER_INDEX, FLOOR_ANCHOR_INDEX, SSH_KEY_COUNTER_INDEX, STOP_ANCHOR_INDEX]);
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), count);
    assert!(all.iter().all(|i| (0x0100_0000..0x01c0_0000).contains(i)), "the owner range");
}

/// The count of the SSH key's changes is no board's and no build's: other PCR values raise it, and one that somebody
/// undefined comes back above every number it gave.
///
/// Mutant `tpm-open-counter-any-value`.
#[test]
fn open_counter_never_goes_back() {
    let Some(mut sw) = Swtpm::start("nv-open-counter") else { return };
    let t = &mut sw.tpm;
    let next = |t: &mut Tpm<Socket>| t.with_nv(&mut seeded(), |s| s.open_counter_increment(SSH_KEY_COUNTER_INDEX));
    assert_eq!(t.counter_provision(&[], SSH_KEY_COUNTER_INDEX, &[]), Ok(Adopted::Owner));
    assert_eq!(t.with_nv(&mut seeded(), |s| s.counter_read(SSH_KEY_COUNTER_INDEX)), Ok((0, true)));
    let (first, sealed) = next(t).unwrap();
    assert!(first > 0 && sealed);
    assert_eq!(next(t), Ok((first + 1, true)));
    assert_eq!(t.counter_provision(&[], SSH_KEY_COUNTER_INDEX, &[]), Ok(Adopted::Owner), "adopted at the next boot");
    assert_eq!(t.with_nv(&mut seeded(), |s| s.counter_read(SSH_KEY_COUNTER_INDEX)), Ok((first + 1, true)));
    owner_undefines(t, SSH_KEY_COUNTER_INDEX);
    t.counter_provision(&[], SSH_KEY_COUNTER_INDEX, &[]).unwrap();
    assert!(next(t).unwrap().0 > first + 1);
}

/// An index that vouches for something is defined again empty: what it held under the other PCR values says nothing now.
/// **Mutant** `tpm-renew-keeps`: the old index is not deleted, red.
#[test]
fn renewed_chain_starts_empty() {
    let Some(mut sw) = Swtpm::start("nv-renew") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    provision(t, &b);
    operate(t, &b).unwrap();
    assert_eq!(b.renew(t, CHAIN_INDEX, Bound::Chain), Ok(Adopted::Owner));
    let read = |t: &mut Tpm<Socket>, b: &Binding| t.with_nv(&mut seeded(), |s| s.chain_read_adopted(CHAIN_INDEX, b)).unwrap().0.0;
    assert_ne!(read(t, &b), [0; 32], "still ours: kept");
    let moved = updated(t);
    assert_eq!(moved.renew(t, CHAIN_INDEX, Bound::Chain), Ok(Adopted::Owner));
    assert_eq!(read(t, &moved), [0; 32]);
    t.with_nv(&mut seeded(), |s| s.chain_extend(CHAIN_INDEX, MASK, BUS_MARKER)).unwrap();
    assert_ne!(read(t, &moved), [0; 32]);
}

fn carried(t: &mut Tpm<Socket>, b: &Binding) -> Result<Option<CarriedChain>, Error> {
    t.with_nv(&mut seeded(), |s| s.chain_carried(FLOOR_ANCHOR_INDEX, b)).map(|(c, _)| c)
}

fn rebindable(t: &mut Tpm<Socket>, b: &Binding) -> Result<(), Error> {
    t.with_nv(&mut seeded(), |s| s.chain_rebindable(FLOOR_ANCHOR_INDEX, b)).map(|(v, _)| v)
}

fn rebind(t: &mut Tpm<Socket>, b: &Binding, data: &Digest) -> Result<(), Error> {
    t.with_nv(&mut seeded(), |s| s.chain_rebind(FLOOR_ANCHOR_INDEX, b, data)).map(|(v, _)| v)
}

/// An index of `b` extended once by `data`, and its value.
fn anchor(t: &mut Tpm<Socket>, b: &Binding, data: &Digest) -> Digest {
    assert_eq!(b.provision(t, FLOOR_ANCHOR_INDEX, Bound::Chain), Ok(Adopted::Owner));
    t.with_nv(&mut seeded(), |s| s.chain_extend(FLOOR_ANCHOR_INDEX, MASK, data)).unwrap();
    sha(&[&[0; 32], data])
}

/// After an update the index still says what it holds, nothing extends it, and it is bound again to that boot only when asked.
/// **Mutant** `tpm-chain-unsealed-move`: red.
#[test]
fn moved_chain_reads_until_rebound() {
    let Some(mut sw) = Swtpm::start("nv-chain-move") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    assert_eq!(carried(t, &b), Ok(None));
    let value = anchor(t, &b, &[0x11; 32]);
    assert_eq!(carried(t, &b), Ok(Some(CarriedChain { value, moved: false, fixed: false })));
    let now = updated(t);
    let before = CarriedChain { value, moved: true, fixed: false };
    let unseeded = t.with_nv(&mut |_| false, |s| s.chain_carried(FLOOR_ANCHOR_INDEX, &now));
    assert_eq!(unseeded.map(|(c, _)| c), Err(Error::NoEntropy), "what the bus says without a session is not believed");
    assert!(t.with_nv(&mut seeded(), |s| s.chain_extend(FLOOR_ANCHOR_INDEX, MASK, &[0x22; 32])).is_err());
    assert_eq!(rebindable(t, &now), Ok(()));
    assert_eq!(carried(t, &now), Ok(Some(before)), "asking changes nothing");
    assert_eq!(rebind(t, &now, &[0x22; 32]), Ok(()));
    let after = CarriedChain { value: sha(&[&[0; 32], &[0x22; 32]]), moved: false, fixed: false };
    assert_eq!(carried(t, &now), Ok(Some(after)));
    assert!(t.nv_read_public(floor_spare(FLOOR_ANCHOR_INDEX)).is_err(), "the spare index is gone");
}

/// Power lost after each command that changes an index: whatever kernel starts next finds the old value or the new one, never
/// an index that says it was never extended, and ends the move.
/// **Mutants** `tpm-chain-spare-skipped`, `tpm-chain-spare-unread`: red.
#[test]
fn a_cut_keeps_the_chain() {
    let (old, new) = ([0x11; 32], [0x22; 32]);
    let mut cuts = 0;
    for updates in 0..3 {
        for cut in 0.. {
            let Some(mut sw) = Swtpm::start("nv-chain-cut") else { return };
            let b = binding(&mut sw.tpm);
            let value = anchor(&mut sw.tpm, &b, &old);
            let moved = updated(&mut sw.tpm);
            sw.tpm.transport().fault = Some(Fault::CutAfter(cut));
            let _ = rebind(&mut sw.tpm, &moved, &new);
            let whole = sw.tpm.transport().fault.take() != Some(Fault::Cut);
            sw.reboot();
            let t = &mut sw.tpm;
            let mut now = binding(t);
            for _ in 0..updates {
                now = updated(t);
            }
            let case = format!("{updates} updates later, after {cut} commands");
            let wanted = sha(&[&[0; 32], &new]);
            let found = carried(t, &now).unwrap().expect(&case).value;
            assert!(found == value || found == wanted, "{case}");
            assert_eq!(rebind(t, &now, &new), Ok(()), "{case}");
            assert_eq!(carried(t, &now), Ok(Some(CarriedChain { value: wanted, moved: false, fixed: false })), "{case}");
            assert!(t.nv_read_public(floor_spare(FLOOR_ANCHOR_INDEX)).is_err(), "{case}");
            if whole {
                break;
            }
            cuts += 1;
        }
    }
    assert_eq!(cuts, 3 * 6, "each command was cut");
}

/// An index that cannot be deleted, or whose owner has a password, keeps its value, says so when asked, and nothing is lost
/// trying to bind it. **Mutants** `tpm-chain-fixed-tried`, `tpm-chain-fixed-unsaid`, `tpm-chain-password-unsaid`: red.
#[test]
fn fixed_chain_keeps_its_value() {
    for password in [false, true] {
        let Some(mut sw) = Swtpm::start("nv-chain-fixed") else { return };
        let t = &mut sw.tpm;
        let b = binding(t);
        if !password {
            let policy = b.nv_policy(Bound::Chain).unwrap();
            let made = t.nv_create_undeletable(FLOOR_ANCHOR_INDEX, Bound::Chain.attrs(), CHAIN_BYTES, &[], &policy);
            assert_eq!(made, Ok(Adopted::Undeletable));
        } else {
            assert_eq!(b.provision(t, FLOOR_ANCHOR_INDEX, Bound::Chain), Ok(Adopted::Owner));
        }
        t.with_nv(&mut seeded(), |s| s.chain_extend(FLOOR_ANCHOR_INDEX, MASK, &[0x11; 32])).unwrap();
        if password {
            t.with_nv(&mut seeded(), |s| s.owner_change_auth(Auth::Password(&[]), &[0x22; 32])).unwrap();
        }
        let now = updated(t);
        for _ in 0..2 {
            let kept = CarriedChain { value: sha(&[&[0; 32], &[0x11; 32]]), moved: true, fixed: !password };
            assert_eq!(carried(t, &now), Ok(Some(kept)), "password {password}");
            let refusal = if password { Error::Tpm(azos_tpm::wire::RC_BAD_AUTH_1) } else { Error::NvMismatch };
            assert_eq!(rebindable(t, &now), Err(refusal), "password {password}");
            assert_eq!(rebind(t, &now, &[0x33; 32]), Err(refusal), "password {password}: the refusal foretold");
            assert!(t.nv_read_public(floor_spare(FLOOR_ANCHOR_INDEX)).is_err(), "password {password}: no spare index is left");
        }
    }
}

#[test]
fn foreign_chain_is_not_carried() {
    let Some(mut sw) = Swtpm::start("nv-chain-foreign") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    t.nv_define(&[], FLOOR_ANCHOR_INDEX, FLOOR_ATTRS, FLOOR_BYTES, &[]).unwrap();
    assert_eq!(carried(t, &b), Err(Error::NvMismatch));
    assert_eq!(rebind(t, &b, &[0x11; 32]), Err(Error::NvMismatch));
    assert_eq!(t.nv_read_public(FLOOR_ANCHOR_INDEX).map(|p| p.attrs), Ok(FLOOR_ATTRS), "left as it was");
}

/// **Mutant** `tpm-carry-any-index`: the shape is not asked, red.
#[test]
fn foreign_floor_is_not_carried() {
    let Some(mut sw) = Swtpm::start("nv-carry-foreign") else { return };
    let t = &mut sw.tpm;
    let b = binding(t);
    t.nv_define(&[], FLOOR_INDEX, FLOOR_ATTRS, FLOOR_BYTES, &[]).unwrap();
    assert_eq!(carry(t, FLOOR_INDEX, &b), Err(Error::NvMismatch), "a password index is not ours to undefine");
    assert_eq!(t.nv_read_public(FLOOR_INDEX).map(|p| p.attrs), Ok(FLOOR_ATTRS), "left as it was");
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
    operate(t, &b).unwrap();
    for (to, cc) in (6..).zip([wire::CC_NV_READ, wire::CC_NV_EXTEND]) {
        t.transport().fault = Some(Fault::Tamper(cc));
        let result = t.with_nv(&mut seeded(), |s| {
            s.floor_raise(FLOOR_INDEX, &b, to)?;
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
    operate(t, &b).unwrap();
    t.transport().fault = Some(Fault::Drop(wire::CC_NV_SET_BITS));
    let raised = t.with_nv(&mut seeded(), |s| s.floor_raise(FLOOR_INDEX, &b, 6));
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
    operate(t, &b).unwrap();
    t.transport().fault = Some(Fault::Unwritten);
    let result = t.with_nv(&mut seeded(), |s| s.floor_read(FLOOR_INDEX));
    assert_eq!(result, Ok((5, true)));
    assert_eq!(t.transport().fault, None);
}
