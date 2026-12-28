// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::model::{cfb, h256, kdfa, NvIdx, Sim, SHA1, SHA256, SHA384};
use crate::{fake::h, rig, Kind};
use azos_tpm::approval::{Approval, BOOT_CODE_MAX, BOOT_CODE_REF, HEAD_BYTES, MAX_BYTES, NO_EPOCH};
use azos_tpm::{policy, tpm, Error};
use std::cell::RefCell;
use std::rc::Rc;

fn device() -> (Rc<RefCell<Sim>>, impl FnMut(&[u8]) -> Vec<u8>) {
    let sim = Rc::new(RefCell::new(Sim::new()));
    let device = Rc::clone(&sim);
    (sim, move |cmd| device.borrow_mut().respond(cmd))
}

#[test]
fn signed_stage_matches_kernel_pcr() {
    let image = [0xa1; 32];
    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    assert_eq!(driver.pcr_image_id(8, &image).unwrap(), image);

    let sim = sim.borrow();
    for alg in [SHA1, SHA256, SHA384] {
        assert!(sim.pcr(alg, 7).iter().all(|b| *b == 0));
        let digest = if alg == SHA256 { image.to_vec() } else { crate::model::hash(alg, &image) };
        let reset = vec![0; digest.len()];
        assert_eq!(sim.pcr(alg, 8), crate::model::hash(alg, &[reset, digest].concat()));
    }
    let measured = h256(&[sim.pcr(SHA256, 8)]);
    let select_8 = [0, 0, 0, 1, 0, 11, 3, 0, 1, 0];
    let stage = h256(&[&[0; 32], &0x17fu32.to_be_bytes(), &select_8, &measured]);
    assert_eq!(policy::approved(8, &image, None, &[0; 34]), Ok(stage));
    assert_ne!(policy::approved(8, &[0xa2; 32], None, &[0; 34]), Ok(stage));
    rig.assert_clean();
}

#[test]
fn rejected_event_keeps_pcr_banks() {
    let mut sim = Sim::new();
    let event = h("80 02 00 00 00 20 00 00 01 3c 00 00 00 08
                   00 00 00 09 40 00 00 09 00 00 00 00 00 00 03 61 62 63");
    let ok = sim.respond(&event);
    assert_eq!(&ok[6..10], &[0; 4]);
    let banks = [SHA1, SHA256, SHA384];
    let measured = banks.map(|alg| sim.pcr(alg, 8).to_vec());
    for (offset, value, rc) in [(5, 31, 0x095u32), (24, 0x20, 0x084), (28, 4, 0x09a)] {
        let mut bad = event.clone();
        bad[offset] = value;
        assert_eq!(sim.respond(&bad), [&[0x80, 1, 0, 0, 0, 10][..], &rc.to_be_bytes()].concat());
        assert_eq!(banks.map(|alg| sim.pcr(alg, 8).to_vec()), measured);
    }
    assert_eq!(sim.respond(&event), ok);
    for (alg, previous) in banks.into_iter().zip(measured) {
        let digest = crate::model::hash(alg, b"abc");
        assert_eq!(sim.pcr(alg, 8), crate::model::hash(alg, &[previous, digest].concat()));
    }
}

#[test]
fn authorized_root_keeps_firmware_binding() {
    let signer_name = [0x73; 34];
    let firmware = [0x32; 32];
    let authorized = h256(&[&[0; 32], &0x16au32.to_be_bytes(), &signer_name]);
    let authorized = h256(&[&authorized, b"azos/keystore-root/v1\0"]);
    let select_7 = [0, 0, 0, 1, 0, 11, 3, 0x80, 0, 0];
    let root = h256(&[&authorized, &0x17fu32.to_be_bytes(), &select_7, &h256(&[&firmware])]);
    assert_eq!(policy::root(Some(&signer_name), 1 << 7, &[firmware]), Ok(root));
    for values in [[[0; 32], [0; 32]], [[0xff; 32], [0xff; 32]], [[0; 32], [0xff; 32]]] {
        assert_eq!(policy::root(Some(&signer_name), 0x180, &values), Err(Error::BadArgument));
    }
    assert!(policy::root(Some(&signer_name), 0x180, &[[0; 32], firmware]).is_ok());
}

/// Digests of `PolicyCommandCode(cc)` then `PolicyPCR(0x90, SHA-256("bound policy test values"))`, computed outside the driver.
#[test]
fn bound_policy_vectors() {
    let values = azos_crypto::sha256::sha256(b"bound policy test values");
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for (kind, want) in [
        (tpm::Bound::Floor, "374c56e91f55f334aa5e0547c2663591212d2b4ea1f34873384dbabebda74b06"),
        (tpm::Bound::Chain, "da09191cf24d97e267c7c3f2d07a2f546d0e0412ca53fc2c52b0fc02420fd83e"),
        (tpm::Bound::Counter, "5e2c0d2bdeee259db667dd6e167477a97958705028bbdbc46f90d6f61c0dd47e"),
    ] {
        assert_eq!(hex(policy::bound(kind.command(), 0x90, &values).unwrap()), want, "{kind:?}");
    }
    assert_eq!(policy::bound(tpm::Bound::Floor.command(), 0, &values), Err(Error::BadArgument));
}

#[test]
fn floor_names_match_nv_area() {
    let name = [0x53; 34];
    let authorized = policy::authorize(&name);
    let handle = 0x0150_0001;
    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    for written in [false, true] {
        for (extra, expected) in [0u32, 0x4000_0400].into_iter().zip(policy::floor_names(&name, written)) {
            let attrs = 0x0204_0028 | extra | if written { 1 << 29 } else { 0 };
            let nv = NvIdx { attrs, policy: authorized.to_vec(), size: 8, data: vec![0; 8] };
            assert_eq!(expected.as_slice(), nv.name(handle));
            sim.borrow_mut().nv.insert(handle, nv);
            let public = driver.nv_read_public(handle).unwrap();
            assert_eq!((public.name_alg, public.attrs, public.size), (SHA256, attrs, 8));
            assert_eq!((public.policy_len, public.policy), (32, authorized));
        }
    }
    rig.assert_clean();
}

#[test]
fn approval_needs_framing_and_floor() {
    let loader = h256(&[b"loader"]);
    let mut approval = Approval::new(tpm::FLOOR_BITS, [0xa1; 32], &[loader]).unwrap();
    approval.signature = [0x58; 64];
    approval.boot_code_signature = [0x59; 64];
    let full = approval.to_bytes();
    let bytes = &full[..approval.wire_len()];
    assert_eq!(bytes.len(), HEAD_BYTES + 32);
    assert_eq!(&bytes[..12], b"TPOL\x02\x00\x01\x00\x40\x00\x00\x00");
    assert_eq!(&bytes[12..44], &approval.image_id);
    assert_eq!(&bytes[44..108], &approval.signature);
    assert_eq!(&bytes[108..172], &approval.boot_code_signature);
    assert_eq!(&bytes[172..], &loader);
    assert_eq!(Approval::parse(bytes), Ok(approval));
    assert_eq!(approval.floor_epoch(), Some(64));
    let mut without_floor = approval;
    without_floor.epoch = NO_EPOCH;
    assert_eq!(Approval::parse(&without_floor.to_bytes()[..without_floor.wire_len()]).unwrap().floor_epoch(), None);
    for offset in [0, 4, 6, 7] {
        let mut bad = bytes.to_vec();
        bad[offset] ^= 1;
        assert_eq!(Approval::parse(&bad), Err(Error::Malformed), "offset {offset}");
    }
    assert_eq!(Approval::parse(&bytes[..bytes.len() - 1]), Err(Error::Malformed));
    assert_eq!(Approval::parse(&[bytes, &[0]].concat()), Err(Error::Malformed));
    let mut invalid = approval;
    invalid.epoch = tpm::FLOOR_BITS + 1;
    assert_eq!(Approval::parse(&invalid.to_bytes()[..invalid.wire_len()]), Err(Error::BadApproval));
    assert_eq!(policy::approved(8, &invalid.image_id, invalid.floor_epoch(), &[0; 34]), Err(Error::BadApproval));
    assert_eq!(Approval::new(NO_EPOCH, [0; 32], &[]), Err(Error::BadArgument));
    assert_eq!(Approval::new(NO_EPOCH, [0; 32], &[loader; BOOT_CODE_MAX + 1]), Err(Error::BadArgument));
    let most = Approval::new(NO_EPOCH, [0; 32], &[loader; BOOT_CODE_MAX]).unwrap();
    assert_eq!(most.wire_len(), MAX_BYTES);
    assert_eq!(Approval::parse(&most.to_bytes()), Ok(most));
}

/// A v1 record (fixed 108 bytes, no loader list) is refused, also when padded to a v2 length.
#[test]
fn approval_v1_is_refused() {
    let mut v1 = [0u8; 108];
    v1[..8].copy_from_slice(b"TPOL\x01\x00\x00\x00");
    v1[8..12].copy_from_slice(&NO_EPOCH.to_le_bytes());
    assert_eq!(Approval::parse(&v1), Err(Error::Malformed));
    let mut padded = [0u8; HEAD_BYTES + 32];
    padded[..8].copy_from_slice(b"TPOL\x01\x00\x01\x00");
    assert_eq!(Approval::parse(&padded), Err(Error::Malformed));
}

#[test]
fn boot_code_needs_every_digest_signed() {
    use azos_tpm::eventlog::boot_code_markers;
    let (shim, grub, hostile) = (h256(&[b"shim"]), h256(&[b"grub"]), h256(&[b"hostile"]));
    let a = Approval::new(NO_EPOCH, [0xa1; 32], &[shim, grub]).unwrap();
    let [calling, returning, separator, seabios] = boot_code_markers();
    assert_eq!(separator, h256(&[&[0; 4]]));
    assert_eq!(seabios, h256(&[&[0xff; 4]]));
    assert_eq!(calling, h256(&[b"Calling EFI Application from Boot Option"]));
    assert!(a.admits_boot_code(&[calling, separator, shim, grub, returning]));
    assert!(a.admits_boot_code(&[seabios, grub]));
    assert!(!a.admits_boot_code(&[]), "an empty PCR 4 names no signed loader");
    assert!(!a.admits_boot_code(&[calling, separator]), "markers alone name no loader");
    assert!(!a.admits_boot_code(&[calling, hostile, shim]), "a loader that extends the signed digest after its own");
    assert!(!a.admits_boot_code(&[shim, hostile]), "an unknown digest after the signed one");
}

/// The list's signature covers the epoch and the image: the same list under another release signs other bytes.
#[test]
fn boot_code_message_binds_release() {
    let loader = h256(&[b"loader"]);
    let a = Approval::new(3, [0xa1; 32], &[loader]).unwrap();
    let (m, n) = a.boot_code_message();
    let parts: [&[u8]; 5] = [BOOT_CODE_REF, &3u32.to_le_bytes(), &[0xa1; 32], &1u16.to_le_bytes(), &loader];
    let expect = parts.concat();
    assert_eq!(&m[..n], &expect[..]);
    assert_eq!(a.boot_code_digest(), h256(&[&expect]));
    for other in [Approval::new(4, [0xa1; 32], &[loader]), Approval::new(3, [0xa2; 32], &[loader]),
                  Approval::new(3, [0xa1; 32], &[loader, loader])] {
        assert_ne!(other.unwrap().boot_code_digest(), a.boot_code_digest());
    }
    let mut unsigned = a;
    unsigned.signature = [1; 64];
    unsigned.boot_code_signature = [2; 64];
    assert_eq!(unsigned.boot_code_digest(), a.boot_code_digest(), "the signatures are not signed");
}

#[test]
fn session_kdf_cfb_match_reference() {
    let derive = |label, size| kdfa(b"fixture", label, b"new nonce", b"old nonce", size);
    let expected = h("ab b5 05 72 50 0e 72 31 3f 2b 18 9f c4 67 2b 57
                      98 6e 1b 5c e0 93 1b 18 e1 cb 00 cb 69 ed 21 20 42 1f 38 08 51 f4 1f");
    assert_eq!(derive("ATH", 39), expected);
    let key_iv = derive("CFB", 32).try_into().unwrap();
    let plain: Vec<u8> = (0..37).collect();
    let mut payload = plain.clone();
    cfb(&key_iv, &mut payload, true);
    assert_eq!(payload, h("4d 4f 17 51 1d ce 34 9d 91 8c 06 4a 04 df 3c 82
                           6b 48 10 d8 20 ed 13 44 9f 25 18 ef 14 79 06 a9 ab c1 2a 1a 45"));
    cfb(&key_iv, &mut payload, false);
    assert_eq!(payload, plain);
}

#[test]
fn incomplete_pcr_event_leaves_reset() {
    let mut sim = Sim::new();
    let mut frame = h("80 02 00 00 00 20 00 00 01 3c 00 00 00 08
                       00 00 00 09 40 00 00 09 00 00 01 00 00 00 04 61 62 63");
    let reset = sim.pcr(SHA256, 8).to_vec();
    assert_eq!(&sim.respond(&frame)[6..], &0x09au32.to_be_bytes());
    assert_eq!(sim.pcr(SHA256, 8), reset);
    frame[28] = 2;
    assert_eq!(&sim.respond(&frame)[6..], &0x095u32.to_be_bytes());
    assert_eq!(sim.pcr(SHA256, 8), reset);
    frame[28] = 3;
    assert_eq!(&sim.respond(&frame)[6..10], &[0; 4]);
    assert_ne!(sim.pcr(SHA256, 8), reset);
}

#[test]
fn nv_lock_requires_live_policy() {
    use azos_tpm::{tpm::Auth, wire::CC_NV_READ_LOCK};
    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    driver.pcr_event(7, b"firmware").unwrap();
    let value = sim.borrow().pcr(SHA256, 7).try_into().unwrap();
    let digest = policy::root(None, 1 << 7, &[value]).unwrap();
    let index = tpm::SECRET_INDEX;
    let attrs = tpm::NV_POLICYREAD | tpm::NV_READ_STCLEAR;
    sim.borrow_mut().nv.insert(index, NvIdx { attrs, policy: digest.to_vec(), size: tpm::SECRET_BYTES, data: vec![0; 32] });
    let stale = driver.policy_session().unwrap();
    driver.policy_pcr(stale, 1 << 7).unwrap();
    driver.pcr_event(8, b"kernel").unwrap();
    assert_eq!(driver.nv_lock(CC_NV_READ_LOCK, index, Auth::Policy(stale)), Err(Error::Tpm(0x128)));
    driver.flush(stale).unwrap();

    let s = driver.policy_session().unwrap();
    assert_eq!(driver.nv_lock(CC_NV_READ_LOCK, index, Auth::Policy(s)), Err(Error::Tpm(0x99d)));
    assert_eq!(driver.nv_read_public(index).unwrap().attrs, attrs);
    driver.policy_pcr(s, 1 << 7).unwrap();
    driver.nv_lock(CC_NV_READ_LOCK, index, Auth::Policy(s)).unwrap();
    assert_eq!(driver.nv_read_public(index).unwrap().attrs, attrs | (1 << 28));
    assert_eq!(driver.flush(s), Err(Error::Tpm(0x18b)));
    rig.assert_clean();
}

const ROOT_RIGHTS: u32 = tpm::NV_POLICYWRITE | tpm::NV_POLICYREAD | tpm::NV_WRITE_STCLEAR | tpm::NV_READ_STCLEAR;
const INDEX: u32 = tpm::SECRET_INDEX;

fn local_session<T: azos_tpm::Transport>(driver: &mut tpm::Tpm<T>) -> u32 {
    let session = driver.policy_session().unwrap();
    driver.policy_pcr(session, 1 << 7).unwrap();
    session
}

fn transfer<T: azos_tpm::Transport>(
    driver: &mut tpm::Tpm<T>, session: u32, write: Option<&[u8; 32]>,
) -> Result<Vec<u8>, Error> {
    use azos_tpm::{tis::Duration, wire};
    let cc = if write.is_some() { wire::CC_NV_WRITE } else { wire::CC_NV_READ };
    let mut cmd = wire::Cmd::new(wire::ST_SESSIONS, cc);
    cmd.u32(INDEX);
    cmd.u32(INDEX);
    cmd.u32(9);
    cmd.policy_entry(session);
    match write {
        Some(data) => cmd.tpm2b(data),
        None => cmd.u16(tpm::SECRET_BYTES),
    }
    cmd.u16(0);
    let mut response = [0; 128];
    let len = driver.transport().transmit(cmd.finish()?.bytes_out(), &mut response, Duration::Medium)?;
    let params = wire::session_params(wire::parse_response(&response[..len], wire::ST_SESSIONS)?)?;
    let mut r = wire::Reader::new(params);
    let data = if write.is_some() { Vec::new() } else { r.tpm2b()?.to_vec() };
    assert_eq!(r.remaining(), 0);
    Ok(data)
}

#[test]
fn policy_index_survives_reset_locks() {
    use azos_tpm::wire::{CC_NV_READ_LOCK, CC_NV_WRITE_LOCK, RC_NV_LOCKED, RC_NV_UNINITIALIZED};
    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    driver.pcr_event(7, b"firmware").unwrap();
    let measured = driver.pcr_read(7).unwrap();
    let policy = policy::root(None, 1 << 7, &[measured]).unwrap();
    driver.nv_adopt(&[], INDEX, ROOT_RIGHTS, 32, &[], &policy).unwrap();
    let s = local_session(&mut driver);
    assert_eq!(transfer(&mut driver, s, None), Err(Error::Tpm(RC_NV_UNINITIALIZED)));
    let data = [0x5c; 32];
    transfer(&mut driver, s, Some(&data)).unwrap();
    let s = local_session(&mut driver);
    assert_eq!(transfer(&mut driver, s, None).unwrap(), data);
    for cc in [CC_NV_WRITE_LOCK, CC_NV_READ_LOCK] {
        let s = local_session(&mut driver);
        driver.nv_lock(cc, INDEX, tpm::Auth::Policy(s)).unwrap();
    }
    let s = local_session(&mut driver);
    assert_eq!(transfer(&mut driver, s, None), Err(Error::Tpm(RC_NV_LOCKED)));
    assert_eq!(transfer(&mut driver, s, Some(&[0x99; 32])), Err(Error::Tpm(RC_NV_LOCKED)));
    sim.borrow_mut().reset();
    assert_eq!(driver.pcr_read(7).unwrap(), [0; 32]);
    driver.pcr_event(7, b"other firmware").unwrap();
    let s = local_session(&mut driver);
    assert_eq!(transfer(&mut driver, s, None), Err(Error::Tpm(0x99d)));
    sim.borrow_mut().reset();
    driver.pcr_event(7, b"firmware").unwrap();
    driver.nv_adopt(&[], INDEX, ROOT_RIGHTS, 32, &[], &policy).unwrap();
    assert_eq!(driver.nv_read_public(INDEX).unwrap().attrs, 0xa008_4008);
    let s = local_session(&mut driver);
    assert_eq!(transfer(&mut driver, s, None).unwrap(), data);
    rig.assert_clean();
}

#[test]
fn adoption_rejects_password_or_da() {
    let (_, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    driver.pcr_event(7, b"firmware").unwrap();
    let measured = driver.pcr_read(7).unwrap();
    let policy = policy::root(None, 1 << 7, &[measured]).unwrap();
    for (offset, extra) in [0, 1 << 18, 1 << 2, 1 << 25].into_iter().enumerate() {
        let index = INDEX + offset as u32;
        let attrs = ROOT_RIGHTS | extra;
        driver.nv_adopt(&[], index, attrs, 32, &[], &policy).unwrap();
        let adopted = driver.nv_adopt(&[], index, ROOT_RIGHTS, 32, &[], &policy);
        if extra != 0 {
            assert_eq!(adopted, Err(Error::NvMismatch));
        } else {
            adopted.unwrap();
            let mut out = [0x77; 32];
            assert_eq!(driver.nv_read(index, &[], 0, &mut out), Err(Error::Tpm(0x12f)));
            assert_eq!(out, [0x77; 32]);
        }
    }
    rig.assert_clean();
}

#[test]
fn firmware_session_unapproved_cannot_read() {
    let (_, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    driver.pcr_event(7, b"firmware").unwrap();
    let value = driver.pcr_read(7).unwrap();
    let policy = policy::root(Some(&[0x53; 34]), 1 << 7, &[value]).unwrap();
    driver.nv_adopt(&[], INDEX, ROOT_RIGHTS, 32, &[], &policy).unwrap();
    let session = local_session(&mut driver);
    assert_eq!(transfer(&mut driver, session, None), Err(Error::Tpm(0x99d)));
    driver.flush(session).unwrap();
    rig.assert_clean();
}

#[test]
fn root_checks_size_and_policy() {
    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    let expected = policy::root(Some(&[0x53; 34]), 1 << 7, &[[0x32; 32]]).unwrap();
    let mut other = expected;
    other[31] ^= 1;
    for (hierarchy, adopted) in [(0, tpm::Adopted::Owner), (tpm::UNDELETABLE_ATTRS, tpm::Adopted::Undeletable)] {
        for (size, digest, valid) in [(16, &expected, false), (64, &expected, false), (32, &other, false), (32, &expected, true)] {
            let attrs = ROOT_RIGHTS | hierarchy | (1 << 29);
            let data = vec![0x77; usize::from(size)];
            sim.borrow_mut().nv.insert(INDEX, NvIdx { attrs, policy: digest.to_vec(), size, data: data.clone() });
            let result = driver.nv_adopt(&[], INDEX, ROOT_RIGHTS, tpm::SECRET_BYTES, &[], &expected);
            assert_eq!(result, if valid { Ok(adopted) } else { Err(Error::NvMismatch) });
            let state = sim.borrow();
            let nv = &state.nv[&INDEX];
            assert_eq!((nv.attrs, nv.data.as_slice()), (attrs, data.as_slice()));
        }
    }
    rig.assert_clean();
}

#[test]
fn release_floor_boundary() {
    use azos_tpm::wire::{EO_UNSIGNED_LE, RC_NV_UNINITIALIZED};

    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    let signer = [0x53; 34];
    let image = [0xa1; 32];
    driver.pcr_image_id(8, &image).unwrap();
    let stage = policy::stage(8, &image).unwrap();

    for (branch, hierarchy) in [0, tpm::UNDELETABLE_ATTRS].into_iter().enumerate() {
        let floor = NvIdx { attrs: tpm::FLOOR_POLICY_ATTRS | hierarchy, policy: policy::authorize(&signer).to_vec(),
            size: tpm::FLOOR_BYTES, data: vec![0; 8] };
        sim.borrow_mut().nv.insert(tpm::FLOOR_INDEX, floor);
        let s = driver.policy_session().unwrap();
        assert_eq!(driver.policy_nv(s, tpm::FLOOR_INDEX, &[], &[0; 8], 0, EO_UNSIGNED_LE), Err(Error::Tpm(RC_NV_UNINITIALIZED)));
        driver.flush(s).unwrap();

        for epoch in [0, 1, 5, 63, 64] {
            let digest = policy::floor_branches(&stage, epoch, &signer)[branch];
            let payload = [0x5c; 32];
            sim.borrow_mut().nv.insert(INDEX, NvIdx { attrs: ROOT_RIGHTS | (1 << 29), policy: digest.to_vec(),
                size: tpm::SECRET_BYTES, data: payload.to_vec() });
            // All lower epoch bits may already be set after sequential updates.
            let boundary = ((1u128 << epoch) - 1) as u64;
            for bits in [Some(0), Some(boundary), boundary.checked_add(1)].into_iter().flatten() {
                {
                    let mut state = sim.borrow_mut();
                    let nv = state.nv.get_mut(&tpm::FLOOR_INDEX).unwrap();
                    nv.attrs |= 1 << 29;
                    nv.data.copy_from_slice(&bits.to_be_bytes());
                }
                let s = driver.policy_session().unwrap();
                driver.policy_pcr(s, 1 << 8).unwrap();
                let check = driver.policy_nv(s, tpm::FLOOR_INDEX, &[], &policy::floor_operand(epoch), 0, EO_UNSIGNED_LE);
                if bits <= boundary {
                    check.unwrap();
                    assert_eq!(transfer(&mut driver, s, None).unwrap(), payload);
                } else {
                    assert_eq!(check, Err(Error::Tpm(0x126)));
                    assert_eq!(transfer(&mut driver, s, None), Err(Error::Tpm(0x99d)));
                    driver.flush(s).unwrap();
                }
            }
        }
    }
    rig.assert_clean();
}

#[test]
fn firmware_policy_requires_measurement() {
    let (_, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    let signer = [0x53; 34];
    let mask = (1 << 7) | (1 << 17);
    let read = |driver: &mut tpm::Tpm<_>| [7, 17].map(|pcr| driver.pcr_read(pcr).unwrap());
    let reset = read(&mut driver);
    assert_eq!(reset, [[0; 32], [0xff; 32]]);
    for key in [None, Some(&signer)] {
        assert_eq!(policy::root(key, mask, &reset), Err(Error::BadArgument));
    }
    driver.pcr_event(7, b"firmware").unwrap();
    let measured = read(&mut driver);
    let policy = policy::root(None, mask, &measured).unwrap();
    driver.nv_adopt(&[], INDEX, ROOT_RIGHTS, tpm::SECRET_BYTES, &[], &policy).unwrap();
    let session = driver.policy_session().unwrap();
    driver.policy_pcr(session, mask).unwrap();
    driver.nv_lock(azos_tpm::wire::CC_NV_READ_LOCK, INDEX, tpm::Auth::Policy(session)).unwrap();
    rig.assert_clean();
}

#[test]
fn strict_root_gate_verdicts() {
    use azos_tpm::gate::{root_gate, Gate};
    use azos_tpm::root::Binding;
    let (_, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    let own = 0b111 << 8;
    let (firmware, loader) = (own | 1 << 7, own | 1 << 7 | 1 << 4);
    let unmeasured = Binding::read(&mut driver, loader, own).unwrap();
    assert_eq!(root_gate(&unmeasured, false, true), Gate::Advisory);
    assert_eq!(root_gate(&unmeasured, true, true), Gate::Unmeasured);
    for pcr in [7, 9] {
        driver.pcr_event(pcr, b"firmware or kernel").unwrap();
    }
    let pcr7 = Binding::read(&mut driver, firmware, own).unwrap();
    assert_eq!(root_gate(&pcr7, false, false), Gate::Admit);
    assert_eq!(root_gate(&pcr7, true, true), Gate::Unmeasured, "PCR 7 and the kernel's PCR 9 are no loader measurement");
    driver.pcr_event(4, b"BOOTX64.EFI").unwrap();
    let pcr4 = Binding::read(&mut driver, loader, own).unwrap();
    assert_eq!(root_gate(&pcr4, true, true), Gate::Admit);
    assert_eq!(root_gate(&pcr4, true, false), Gate::Unchained);
    assert_eq!(root_gate(&Binding::read(&mut driver, firmware, own).unwrap(), true, true), Gate::Unmeasured,
        "an extended PCR 4 outside the mask is not bound");
    rig.assert_clean();
}

/// An answer that was cut, or that says "not now", is asked for again, three times in all; what the TPM says of an index, and a
/// boot with no seed, at once.
/// **Mutants** `tpm-lost-answer-final`, `tpm-floor-tried-twice`: red.
#[test]
fn lost_answer_is_read_again() {
    use azos_tpm::gate::tried_again;
    use azos_tpm::wire::{RC_BAD_AUTH_1, RC_HANDLE_1, RC_NV_LOCKED, RC_RETRY, RC_TESTING};
    let read = |answers: &[Option<Result<u32, Error>>]| {
        let (mut asked, mut pauses) = (0, 0);
        let last = tried_again(|| { asked += 1; answers[(asked - 1).min(answers.len() - 1)] }, || pauses += 1);
        assert_eq!(pauses + 1, asked, "a pause between two tries");
        (last, asked)
    };
    for lost in [Error::Bus, Error::Timeout(azos_tpm::Wait::DataAvail), Error::Truncated, Error::Integrity, Error::Tpm(RC_RETRY), Error::Tpm(RC_TESTING)] {
        assert_eq!(read(&[Some(Err(lost)), Some(Ok(7))]), (Some(Ok(7)), 2), "{lost:?}");
        assert_eq!(read(&[Some(Err(lost))]), (Some(Err(lost)), 3), "{lost:?}");
        assert_eq!(read(&[Some(Err(lost)), None]), (Some(Err(lost)), 2), "{lost:?}: the device went away");
    }
    for told in [Error::NvMismatch, Error::NoEntropy, Error::BadApproval, Error::Fatal, Error::Tpm(RC_BAD_AUTH_1), Error::Tpm(RC_HANDLE_1), Error::Tpm(RC_NV_LOCKED)] {
        assert_eq!(read(&[Some(Err(told)), Some(Ok(7))]), (Some(Err(told)), 1), "{told:?}");
    }
    assert_eq!((read(&[Some(Ok(7))]), read(&[None])), ((Some(Ok(7)), 1), (None, 1)));
}

#[test]
fn floor_gate_verdicts() {
    use azos_tpm::gate::{floor_gate, Gate};
    use azos_tpm::root::Binding;
    let (_, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    let own = 0b111 << 8;
    let loader = own | 1 << 7 | 1 << 4;
    assert_eq!(floor_gate(&Binding::read(&mut driver, loader, own).unwrap(), true), Gate::Unmeasured);
    driver.pcr_event(7, b"firmware").unwrap();
    assert_eq!(floor_gate(&Binding::read(&mut driver, loader, own).unwrap(), true), Gate::Unmeasured, "PCR 7 is no loader");
    driver.pcr_event(4, b"BOOTX64.EFI").unwrap();
    let pcr4 = Binding::read(&mut driver, loader, own).unwrap();
    assert_eq!(floor_gate(&pcr4, true), Gate::Admit);
    assert_eq!(floor_gate(&pcr4, false), Gate::Unchained);
    rig.assert_clean();
}

#[test]
fn seclog_reason_mapping() {
    use azos_tpm::gate::{seclog_why, Why};
    for rebound in [false, true] {
        assert_eq!(seclog_why(&Error::BadApproval, rebound), Why::Unmeasured);
    }
    assert_eq!(seclog_why(&Error::NvMismatch, true), Why::BindingChanged);
    assert_eq!(seclog_why(&Error::NvMismatch, false), Why::IndexUnusable);
    assert_eq!(seclog_why(&Error::Tpm(0x98e), false), Why::IndexUnusable);
    assert_eq!(seclog_why(&Error::Tpm(0x98e), true), Why::BindingChanged);
    assert_eq!(seclog_why(&Error::Integrity, false), Why::ReadFailed);
    assert_eq!(seclog_why(&Error::Tpm(0x922), false), Why::ReadFailed);
    assert_eq!(seclog_why(&Error::Integrity, true), Why::BindingChanged);
}

#[test]
fn protected_owner_creates_survives_reset() {
    let (sim, respond) = device();
    let (mut driver, rig) = rig(Kind::Direct, 0);
    rig.dev.borrow_mut().responder = Some(Box::new(respond));
    let owner = b"model owner";
    sim.borrow_mut().owner_auth = owner.to_vec();
    let signer = [0x53; 34];
    let root = policy::root(Some(&signer), 1 << 7, &[h256(&[b"firmware"])]).unwrap();
    let floor = policy::authorize(&signer);
    let indices = [(INDEX, ROOT_RIGHTS, tpm::SECRET_BYTES, root),
                   (tpm::FLOOR_INDEX, tpm::FLOOR_POLICY_ATTRS, tpm::FLOOR_BYTES, floor)];
    for (index, attrs, size, digest) in indices {
        assert_eq!(driver.nv_adopt(&[], index, attrs, size, &[], &digest), Err(Error::Tpm(0x9a2)));
        assert!(!sim.borrow().nv.contains_key(&index));
        assert_eq!(driver.nv_adopt(owner, index, attrs, size, &[], &digest), Ok(tpm::Adopted::Owner));
    }
    sim.borrow_mut().reset();
    for (index, attrs, size, digest) in indices {
        assert_eq!(driver.nv_adopt(&[], index, attrs, size, &[], &digest), Ok(tpm::Adopted::Owner));
        assert_eq!(driver.nv_adopt(&[], index, attrs, size, &[], &[0; 32]), Err(Error::NvMismatch));
    }
    assert_eq!(driver.nv_adopt(&[], INDEX + 1, ROOT_RIGHTS, tpm::SECRET_BYTES, &[], &root), Err(Error::Tpm(0x9a2)));
    rig.assert_clean();
}

/// Only a build that asks for it and declares a measured chain has an index for the stop state.
/// **Mutant** `stop-anchor-option-ignored`: red.
// covers: CONFIG_STOP_STATE_TPM test
#[test]
fn stop_anchor_needs_its_option() {
    use azos_tpm::gate::stop_anchor_kept as kept;
    assert_eq!([kept(true, true), kept(true, false), kept(false, true), kept(false, false)], [true, false, false, false]);
    let kernel = include_str!("../../../../kernel/src/boot/tpm.rs");
    assert!(kernel.contains("if !gate::stop_anchor_kept(azos_limits::STOP_STATE_TPM, azos_limits::KEYSTORE_TPM_CHAIN) {"));
}
