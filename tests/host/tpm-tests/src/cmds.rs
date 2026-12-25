// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Command encodings against hand-built vectors, response decoding, and the rollback floor. Every command runs over every transport.

use crate::*;
use azos_tpm::tpm::{
    Adopted, StartupType, CHAIN_ATTRS, CHAIN_BYTES, CHAIN_INDEX, COUNTER_ATTRS, COUNTER_BYTES, COUNTER_INDEX, FLOOR_ATTRS, FLOOR_INDEX,
    FLOOR_BITS, ORDINARY_ATTRS, SECRET_ATTRS, SECRET_BYTES, SECRET_INDEX, UNDELETABLE_ATTRS,
};
use azos_tpm::Error;
use crate::fake::Dyn;

const AUTH_AREA_EMPTY: &str = "00 00 00 09 40 00 00 09 00 00 01 00 00";
const SESSION_RSP_TAIL: &str = "00 00 00 00 00 00 01 00 00";

fn digest_hex() -> String {
    (0..32).map(|i| format!("{i:02X}")).collect::<Vec<_>>().join(" ")
}

#[test]
fn startup_state_encodes_su_state() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(
            "80 01 00 00 00 0C 00 00 01 44 00 01",
            "80 01 00 00 00 0A 00 00 00 00",
        );
        t.startup(StartupType::State).unwrap();
        r.assert_clean();
    }
}

/// Orderly power-off: `TPM2_Shutdown` (0x145) with `TPM_SU_STATE`, so the next boot's Startup does not count an unorderly shutdown. A failure code reaches the caller (the kernel says it and powers off anyway).
/// **Canary.** `CC_SHUTDOWN` as 0x144 (Startup), or `shutdown` sending
/// `TPM_SU_CLEAR`: the expected bytes differ and this row goes red.
#[test]
fn shutdown_state_encodes_su_state() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(
            "80 01 00 00 00 0C 00 00 01 45 00 01",
            "80 01 00 00 00 0A 00 00 00 00",
        );
        t.shutdown(StartupType::State).unwrap();
        r.assert_clean();

        // TPM_RC_FAILURE (0x101): reported, not swallowed.
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(
            "80 01 00 00 00 0C 00 00 01 45 00 01",
            "80 01 00 00 00 0A 00 00 01 01",
        );
        assert_eq!(t.shutdown(StartupType::State), Err(Error::Tpm(0x101)));
        r.assert_clean();
    }
}

#[test]
fn get_random_small_and_chunked() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(
            "80 01 00 00 00 0C 00 00 01 7B 00 08",
            "80 01 00 00 00 14 00 00 00 00 00 08 01 02 03 04 05 06 07 08",
        );
        let mut a = [0u8; 8];
        t.get_random(&mut a).unwrap();
        assert_eq!(a, [1, 2, 3, 4, 5, 6, 7, 8]);
        r.assert_clean();

        // 40 bytes: 32 then 8.
        let (mut t, r) = rig(k, 0);
        let first: String = (0..32).map(|i| format!("{:02X}", 0x40 + i)).collect::<Vec<_>>().join(" ");
        r.dev.borrow_mut().expect(
            "80 01 00 00 00 0C 00 00 01 7B 00 20",
            &format!("80 01 00 00 00 2C 00 00 00 00 00 20 {first}"),
        );
        r.dev.borrow_mut().expect(
            "80 01 00 00 00 0C 00 00 01 7B 00 08",
            "80 01 00 00 00 14 00 00 00 00 00 08 A1 A2 A3 A4 A5 A6 A7 A8",
        );
        let mut b = [0u8; 40];
        t.get_random(&mut b).unwrap();
        assert_eq!(b[0], 0x40);
        assert_eq!(b[31], 0x5F);
        assert_eq!(&b[32..], &[0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8]);
        r.assert_clean();
    }
}

#[test]
fn get_random_refuses_lies() {
    // The TPM may return fewer bytes than asked: ask again for the rest.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 0C 00 00 01 7B 00 04",
        "80 01 00 00 00 0E 00 00 00 00 00 02 AA BB",
    );
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 0C 00 00 01 7B 00 02",
        "80 01 00 00 00 0E 00 00 00 00 00 02 CC DD",
    );
    let mut a = [0u8; 4];
    t.get_random(&mut a).unwrap();
    assert_eq!(a, [0xAA, 0xBB, 0xCC, 0xDD]);
    // Zero bytes: an endless loop if believed.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 0C 00 00 01 7B 00 04",
        "80 01 00 00 00 0C 00 00 00 00 00 00",
    );
    assert_eq!(t.get_random(&mut a), Err(Error::Malformed));
    // More than asked.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 0C 00 00 01 7B 00 04",
        "80 01 00 00 00 11 00 00 00 00 00 05 01 02 03 04 05",
    );
    assert_eq!(t.get_random(&mut a), Err(Error::Malformed));
    // A TPM2B whose length runs past the response.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 0C 00 00 01 7B 00 04",
        "80 01 00 00 00 0E 00 00 00 00 FF FF AA BB",
    );
    assert_eq!(t.get_random(&mut a), Err(Error::Malformed));
}

#[test]
fn pcr_extend_vector() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        let cmd = format!(
            "80 02 00 00 00 41 00 00 01 82 00 00 00 08 {AUTH_AREA_EMPTY} 00 00 00 01 00 0B {}",
            digest_hex()
        );
        r.dev.borrow_mut().expect(&cmd, &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = i as u8;
        }
        t.pcr_extend(8, &d).unwrap();
        r.assert_clean();
    }
}

#[test]
fn pcr_extend_response_no_params() {
    let (mut t, r) = rig(Kind::Direct, 0);
    let mut device = crate::model::Sim::new();
    r.dev.borrow_mut().responder = Some(Box::new(move |cmd| {
        let mut rsp = device.respond(cmd);
        if rsp.len() == 19 {
            rsp.splice(10..14, [0, 0, 0, 1]);
            rsp.insert(14, 0xaa);
            let len = rsp.len() as u32;
            rsp[2..6].copy_from_slice(&len.to_be_bytes());
        }
        rsp
    }));
    assert_eq!(t.pcr_extend(8, &[7; 32]), Err(Error::Malformed));
}

#[test]
fn bad_pcr_extend_skips_bus() {
    let (mut t, r) = rig(Kind::Direct, 0);
    assert_eq!(t.pcr_extend(24, &[0; 32]), Err(Error::BadArgument));
    assert_eq!(t.pcr_read(24), Err(Error::BadArgument));
    assert_eq!(r.dev.borrow().cmd_ready_writes, 0);
}

fn pcr_read_rsp(sel: &str, count: &str, size: &str) -> String {
    format!(
        "80 01 00 00 00 3E 00 00 00 00 00 00 00 05 {sel} {count} {size} {}",
        (0..32).map(|i| format!("{:02X}", 0xF0u8.wrapping_add(i))).collect::<Vec<_>>().join(" ")
    )
}

const PCR_READ10: &str = "80 01 00 00 00 14 00 00 01 7E 00 00 00 01 00 0B 03 00 04 00";

#[test]
fn pcr_read_vector_and_selection() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(PCR_READ10, &pcr_read_rsp("00 00 00 01 00 0B 03 00 04 00", "00 00 00 01", "00 20"));
        let d = t.pcr_read(10).unwrap();
        assert_eq!(d[0], 0xF0);
        assert_eq!(d[31], 0x0F);
        r.assert_clean();
    }
    // The TPM selected a different PCR than we asked for.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(PCR_READ10, &pcr_read_rsp("00 00 00 01 00 0B 03 01 00 00", "00 00 00 01", "00 20"));
    assert_eq!(t.pcr_read(10), Err(Error::Malformed));
    // PCR not in the bank: no digest.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        PCR_READ10,
        "80 01 00 00 00 20 00 00 00 00 00 00 00 05 00 00 00 01 00 0B 03 00 00 00 00 00 00 00",
    );
    assert_eq!(t.pcr_read(10), Err(Error::Malformed));
    // Digest of the wrong size.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(PCR_READ10, &pcr_read_rsp("00 00 00 01 00 0B 03 00 04 00", "00 00 00 01", "00 21"));
    assert!(t.pcr_read(10).is_err());
}

#[test]
fn pcr_read_mask_bytes() {
    // PCR 23 is bit 7 of byte 2; PCR 0 bit 0 of byte 0.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 14 00 00 01 7E 00 00 00 01 00 0B 03 00 00 80",
        &pcr_read_rsp("00 00 00 01 00 0B 03 00 00 80", "00 00 00 01", "00 20"),
    );
    t.pcr_read(23).unwrap();
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        "80 01 00 00 00 14 00 00 01 7E 00 00 00 01 00 0B 03 01 00 00",
        &pcr_read_rsp("00 00 00 01 00 0B 03 01 00 00", "00 00 00 01", "00 20"),
    );
    t.pcr_read(0).unwrap();
}

#[test]
fn nv_define_vector() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        assert_eq!(FLOOR_ATTRS, 0x0204_0024);
        r.dev.borrow_mut().expect(
            &format!(
                "80 02 00 00 00 2F 00 00 01 2A 40 00 00 01 {AUTH_AREA_EMPTY} 00 02 AA BB 00 0E 01 50 00 01 00 0B 02 04 00 24 00 00 00 08"
            ),
            &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"),
        );
        t.nv_define(&[], FLOOR_INDEX, FLOOR_ATTRS, 8, &[0xAA, 0xBB]).unwrap();
        r.assert_clean();
    }
}

const NV_DEFINE_FLOOR: &str = "80 02 00 00 00 2F 00 00 01 2A 40 00 00 01 00 00 00 09 40 00 00 09 00 00 01 00 00 00 02 AA BB 00 0E 01 50 00 01 00 0B 02 04 00 24 00 00 00 08";
/// `TPM_RC_HANDLE` on handle 1: no such index.
const NV_ABSENT_RSP: &str = "80 01 00 00 00 0A 00 00 01 8B";
const NV_READ_PUBLIC: &str = "80 01 00 00 00 0E 00 00 01 69 01 50 00 01";

/// An `NV_ReadPublic` reply for `FLOOR_INDEX` with the given fields. The name is 34 bytes (alg + SHA-256 digest). Its content is not examined.
fn nv_public_rsp(name_alg: &str, attrs: &str, policy: &str, size: &str) -> String {
    let policy_len = policy.split_whitespace().count();
    let area = 4 + 2 + 4 + 2 + policy_len + 2;
    let name: String = (0..34).map(|i| format!("{i:02X}")).collect::<Vec<_>>().join(" ");
    let total = 10 + 2 + area + 2 + 34;
    format!(
        "80 01 00 00 00 {total:02X} 00 00 00 00 00 {area:02X} 01 50 00 01 {name_alg} {attrs} 00 {policy_len:02X} {policy} {size} 00 22 {name}"
    )
}

fn provision_against(public: &str) -> Result<Adopted, Error> {
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ_PUBLIC, public);
    let res = t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]);
    r.assert_clean();
    res
}

#[test]
fn floor_provision_adopts_only_ours() {
    // Fresh TPM: the public area is not there, one define.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ_PUBLIC, NV_ABSENT_RSP);
    r.dev.borrow_mut().expect(NV_DEFINE_FLOOR, "80 02 00 00 00 13 00 00 00 00 00 00 00 00 00 00 01 00 00");
    t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]).unwrap();
    r.assert_clean();
    // Already defined by us, never written, then written.
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 24", "", "00 08")), Ok(Adopted::Owner));
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "22 04 00 24", "", "00 08")), Ok(Adopted::Owner));
    // The undeletable variant the platform hierarchy defined: the same rights plus PLATFORMCREATE | POLICY_DELETE, and the driver's policy.
    let ours: String = azos_tpm::tpm::UNDELETABLE_POLICY.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "42 04 04 24", &ours, "00 08")), Ok(Adopted::Undeletable));
    // A 32-byte policy of another value is one somebody may satisfy.
    let policy: String = (0..32).map(|i| format!("{i:02X}")).collect::<Vec<_>>().join(" ");
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "42 04 04 24", &policy, "00 08")), Err(Error::NvMismatch));
    // Those attributes with no policy, or the policy without them: not ours.
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "42 04 04 24", "", "00 08")), Err(Error::NvMismatch));
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 24", &policy, "00 08")), Err(Error::NvMismatch));
    assert_eq!(UNDELETABLE_ATTRS, 0x4000_0400);
    // An error from the define passes through, the owner's refusal of the password too.
    for rc in ["09 21", "09 A2"] {
        let (mut t, r) = rig(Kind::Direct, 0);
        r.dev.borrow_mut().expect(NV_READ_PUBLIC, NV_ABSENT_RSP);
        r.dev.borrow_mut().expect(NV_DEFINE_FLOOR, &format!("80 01 00 00 00 0A 00 00 {rc}"));
        let want = u32::from_str_radix(&rc.replace(' ', ""), 16).unwrap();
        assert_eq!(t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]), Err(Error::Tpm(want)));
    }
}

#[test]
fn floor_provision_rechecks_definition() {
    for (attrs, expected) in [("02 04 00 26", Err(Error::NvMismatch)), ("02 04 00 24", Ok(Adopted::Owner))] {
        let (mut t, r) = rig(Kind::Direct, 0);
        r.dev.borrow_mut().expect(NV_READ_PUBLIC, NV_ABSENT_RSP);
        r.dev.borrow_mut().expect(NV_DEFINE_FLOOR, "80 01 00 00 00 0A 00 00 01 4C");
        r.dev.borrow_mut().expect(NV_READ_PUBLIC, &nv_public_rsp("00 0B", attrs, "", "00 08"));
        assert_eq!(t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]), expected);
        r.assert_clean();
    }
}

#[test]
fn floor_provision_refuses_squatted() {
    // A previous owner defined the index with weaker rights. Every property the floor relies on is checked, each on its own.
    // Plain owner write added (the owner can lower the floor without the auth).
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 26", "", "00 04")), Err(Error::NvMismatch));
    // Policy write instead of password write.
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 28", "", "00 04")), Err(Error::NvMismatch));
    // Subject to the dictionary-attack lockout (NO_DA clear).
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "00 04 00 24", "", "00 04")), Err(Error::NvMismatch));
    // Platform-created.
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "42 04 00 24", "", "00 04")), Err(Error::NvMismatch));
    // Write-locked (state the definition did not ask for).
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 08 24", "", "00 04")), Err(Error::NvMismatch));
    // A counter, not a bit field.
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 14", "", "00 08")), Err(Error::NvMismatch));
    // Wrong size, wrong name algorithm, a policy attached.
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 04", "", "00 08")), Err(Error::NvMismatch));
    assert_eq!(provision_against(&nv_public_rsp("00 04", "02 04 00 24", "", "00 08")), Err(Error::NvMismatch));
    let digest: String = (0..32).map(|i| format!("{i:02X}")).collect::<Vec<_>>().join(" ");
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 04", &digest, "00 08")), Err(Error::NvMismatch));
}

/// Ordinary index (type 0), 4 bytes, otherwise the same rights. Its holder can `NV_Write` any value, so the TPM would not keep the floor monotonic: refused, not adopted.
/// **Canary.** With `FLOOR_ATTRS` ordinary and `FLOOR_BYTES` 4 (the earlier
/// build's definition) the first two cases are adopted and this goes red; the
/// last two keep the type and the size each refused on its own.
#[test]
fn floor_provision_refuses_old_ordinary() {
    assert_eq!(FLOOR_ATTRS & 0xF0, 0x20, "TPM_NT_BITS");
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 04", "", "00 04")), Err(Error::NvMismatch));
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "22 04 00 04", "", "00 04")), Err(Error::NvMismatch));
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 04", "", "00 08")), Err(Error::NvMismatch));
    assert_eq!(provision_against(&nv_public_rsp("00 0B", "02 04 00 24", "", "00 04")), Err(Error::NvMismatch));
}

#[test]
fn nv_read_public_bounds_checked() {
    // The reply names another index.
    let mut other = nv_public_rsp("00 0B", "02 04 00 24", "", "00 08");
    other = other.replacen("01 50 00 01", "01 50 00 02", 1);
    assert_eq!(provision_against(&other), Err(Error::Malformed));
    // The area is shorter than its fields.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        NV_READ_PUBLIC,
        "80 01 00 00 00 12 00 00 00 00 00 04 01 50 00 01 00 00",
    );
    assert_eq!(t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]), Err(Error::Malformed));
    // The area's declared size runs past the response.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ_PUBLIC, "80 01 00 00 00 0E 00 00 00 00 FF FF 00 00");
    assert_eq!(t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]), Err(Error::Malformed));
    // Bytes left after the name.
    let mut extra = nv_public_rsp("00 0B", "02 04 00 24", "", "00 08");
    extra = extra.replacen("00 00 00 3E", "00 00 00 3F", 1) + " 00";
    assert_eq!(provision_against(&extra), Err(Error::Malformed));
    // The TPM refuses the read for another reason: the error passes through, nothing defined.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ_PUBLIC, "80 01 00 00 00 0A 00 00 01 01");
    assert_eq!(t.floor_provision(&[], FLOOR_INDEX, &[0xAA, 0xBB]), Err(Error::Tpm(0x101)));
}

const NV_READ4: &str = "80 02 00 00 00 25 00 00 01 4E 01 50 00 01 01 50 00 01 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB 00 04 00 00";

fn nv_read_rsp(value: &str) -> String {
    format!("80 02 00 00 00 19 00 00 00 00 00 00 00 06 00 04 {value} 00 00 01 00 00")
}

#[test]
fn nv_read_vector_and_bounds() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(NV_READ4, &nv_read_rsp("00 00 00 2A"));
        let mut b = [0u8; 4];
        t.nv_read(FLOOR_INDEX, &[0xAA, 0xBB], 0, &mut b).unwrap();
        assert_eq!(b, [0, 0, 0, 0x2A]);
        r.assert_clean();
    }
    // The TPM returns fewer bytes than asked.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        NV_READ4,
        "80 02 00 00 00 17 00 00 00 00 00 00 00 04 00 02 AA BB 00 00 01 00 00",
    );
    let mut b = [0u8; 4];
    assert_eq!(t.nv_read(FLOOR_INDEX, &[0xAA, 0xBB], 0, &mut b), Err(Error::Malformed));
    // parameterSize runs past the response.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(
        NV_READ4,
        "80 02 00 00 00 19 00 00 00 00 00 00 FF FF 00 04 00 00 00 2A 00 00 01 00 00",
    );
    assert_eq!(t.nv_read(FLOOR_INDEX, &[0xAA, 0xBB], 0, &mut b), Err(Error::Malformed));
    // Bad arguments never reach the bus.
    let (mut t, r) = rig(Kind::Direct, 0);
    assert_eq!(t.nv_read(FLOOR_INDEX, &[0; 33], 0, &mut b), Err(Error::BadArgument));
    assert_eq!(t.nv_read(FLOOR_INDEX, &[], 0, &mut []), Err(Error::BadArgument));
    assert_eq!(t.nv_read(FLOOR_INDEX, &[], 0, &mut [0u8; 129]), Err(Error::BadArgument));
    assert_eq!(t.nv_write(FLOOR_INDEX, &[], 0, &[]), Err(Error::BadArgument));
    assert_eq!(r.dev.borrow().cmd_ready_writes, 0);
}

#[test]
fn chip_limits_bound_wire_nv() {
    let (mut t, r) = rig(Kind::Direct, 0);
    let response = LIMITS_RSP.replace("00 00 10 00", "00 00 00 30").replace("00 00 04 00", "00 00 00 08");
    r.dev.borrow_mut().expect(LIMITS_CMD, &response);
    assert_eq!(t.limits().unwrap(), azos_tpm::tpm::Limits { command: 48, response: 48, nv: 8 });
    let event = [1; 32];
    assert_eq!(t.pcr_event(8, &event), Err(Error::BadCommand));
    assert_eq!(t.nv_extend(CHAIN_INDEX, &[], &[0; 9]), Err(Error::BadArgument));
    assert_eq!(t.nv_write(SECRET_INDEX, &[], 0, &[0; 9]), Err(Error::BadArgument));
    assert_eq!(t.nv_read(SECRET_INDEX, &[], 0, &mut [0; 9]), Err(Error::BadArgument));
    assert_eq!(r.dev.borrow().seen.len(), 1);
    // PCR_Read fits the command limit, but its SHA-256 reply exceeds the response limit.
    r.dev.borrow_mut().expect(PCR_READ10, &pcr_read_rsp("00 00 00 01 00 0B 03 00 04 00", "00 00 00 01", "00 20"));
    assert_eq!(t.pcr_read(10), Err(Error::BadResponseSize));
    r.assert_clean();
}

#[test]
fn limits_all_properties_retry_failure() {
    let (mut t, r) = rig(Kind::Direct, 0);
    let first = "80 01 00 00 00 23 00 00 00 00 00 00 00 00 06 00 00 00 02 00 00 01 1E 00 00 10 00 00 00 01 1F 00 00 10 00";
    r.dev.borrow_mut().expect(LIMITS_CMD, first);
    assert_eq!(t.limits(), Err(Error::Malformed));
    r.dev.borrow_mut().expect(LIMITS_CMD, &first.replacen("23 00 00 00 00 00", "23 00 00 00 00 01", 1));
    r.dev.borrow_mut().expect(
        &LIMITS_CMD.replace("01 1E 00 00 00 0F", "01 20 00 00 00 0D"),
        "80 01 00 00 00 1B 00 00 00 00 00 00 00 00 06 00 00 00 01 00 00 01 2C 00 00 04 00",
    );
    let limits = t.limits().unwrap();
    assert_eq!(limits.command, azos_tpm::tis::CMD_MAX);
    assert_eq!(limits.response, azos_tpm::tis::RESP_MAX);
    assert_eq!(limits.nv, azos_tpm::tis::CMD_MAX / 2);
    assert_eq!(t.limits(), Ok(limits));
    assert_eq!(r.dev.borrow().seen.len(), 3);
    r.assert_clean();
}

#[test]
fn pcr_event_needs_matching_digest() {
    let (mut t, r) = rig(Kind::Direct, 0);
    let event = [7; 32];
    assert_eq!(t.pcr_event(24, &event), Err(Error::BadArgument));
    for reply in [crate::wire::event_rsp(&[0; 32]), crate::wire::event_rsp(&event).replace("00 0B", "00 12")] {
        r.dev.borrow_mut().expect(&crate::wire::event_cmd(8, &event), &reply);
        assert_eq!(t.pcr_event(8, &event), Err(Error::Malformed));
    }
    r.assert_clean();
}

const NV_WRITE4: &str = "80 02 00 00 00 29 00 00 01 37 01 50 00 01 01 50 00 01 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB 00 04 00 00 00 2B 00 00";

#[test]
fn nv_write_vector() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(NV_WRITE4, &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
        t.nv_write(FLOOR_INDEX, &[0xAA, 0xBB], 0, &[0, 0, 0, 0x2B]).unwrap();
        r.assert_clean();
    }
}

const NV_READ8: &str = "80 02 00 00 00 25 00 00 01 4E 01 50 00 01 01 50 00 01 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB 00 08 00 00";

fn nv_set_bits_cmd(n: u32) -> String {
    let bits: String = (1u64 << (n - 1)).to_be_bytes().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
    format!("80 02 00 00 00 29 00 00 01 35 01 50 00 01 01 50 00 01 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB {bits}")
}

/// The `NV_Read` reply of a bit field with `bits` set.
fn nv_read8_rsp(bits: u64) -> String {
    let b: String = bits.to_be_bytes().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
    format!("80 02 00 00 00 1D 00 00 00 00 00 00 00 0A 00 08 {b} 00 00 01 00 00")
}

#[test]
fn floor_read_unset_is_zero() {
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ8, "80 01 00 00 00 0A 00 00 01 4A");
    assert_eq!(t.floor_read(FLOOR_INDEX, &[0xAA, 0xBB]), Ok(0));
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ8, "80 01 00 00 00 0A 00 00 01 4B");
    assert_eq!(t.floor_read(FLOOR_INDEX, &[0xAA, 0xBB]), Err(Error::Tpm(0x14B)));
}

#[test]
fn floor_is_highest_set_bit() {
    let (mut t, r) = rig(Kind::Direct, 0);
    let a = &[0xAA, 0xBB];
    // Bits 0 and 41 set: floor 42, the low bit is noise.
    r.dev.borrow_mut().expect(NV_READ8, &nv_read8_rsp(1 | 1 << 41));
    assert_eq!(t.floor_read(FLOOR_INDEX, a), Ok(42));
    r.dev.borrow_mut().expect(NV_READ8, &nv_read8_rsp(1 << 63));
    assert_eq!(t.floor_read(FLOOR_INDEX, a), Ok(64));
    r.assert_clean();
}

#[test]
fn floor_only_goes_up() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        let a = &[0xAA, 0xBB];
        // Stored floor 0x2A. Raising to 0x2B reads then sets bit 0x2A.
        r.dev.borrow_mut().expect(NV_READ8, &nv_read8_rsp(1 << 0x29));
        r.dev.borrow_mut().expect(&nv_set_bits_cmd(0x2B), &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
        assert_eq!(t.floor_raise(FLOOR_INDEX, a, 0x2B), Ok(0x2B));
        // Equal, lower and zero: one read each, nothing sent.
        for to in [0x2A, 1, 0] {
            r.dev.borrow_mut().expect(NV_READ8, &nv_read8_rsp(1 << 0x29));
            assert_eq!(t.floor_raise(FLOOR_INDEX, a, to), Ok(0x2A));
        }
        r.assert_clean();
    }
}

#[test]
fn floor_raise_unwritten_and_overflow() {
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ8, "80 01 00 00 00 0A 00 00 01 4A");
    r.dev.borrow_mut().expect(&nv_set_bits_cmd(0x2B), &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
    assert_eq!(t.floor_raise(FLOOR_INDEX, &[0xAA, 0xBB], 0x2B), Ok(0x2B));
    // The last bit of the index. The next has none, and nothing reaches the wire.
    r.dev.borrow_mut().expect(NV_READ8, "80 01 00 00 00 0A 00 00 01 4A");
    r.dev.borrow_mut().expect(&nv_set_bits_cmd(FLOOR_BITS), &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
    assert_eq!(t.floor_raise(FLOOR_INDEX, &[0xAA, 0xBB], FLOOR_BITS), Ok(FLOOR_BITS));
    assert_eq!(t.floor_raise(FLOOR_INDEX, &[0xAA, 0xBB], FLOOR_BITS + 1), Err(Error::BadArgument));
    r.assert_clean();
}

const NT_ORDINARY: u32 = 0;
const NT_BITS: u32 = 2;
const NT_EXTEND: u32 = 4;

/// TPM 2.0 type rules: `NV_SetBits` ORs into a bit field and is refused on any other type. `NV_Write` is refused on a bit field. `NV_Read` of a never-set index is `TPM_RC_NV_UNINITIALIZED`. Authorization is not modelled (the password holder is the attacker).
/// `NV_Write` on a bit field is `TPM_RC_ATTRIBUTES` (0x82). swtpm answers that, and the driver passes any code through.
struct NvIndex {
    nt: u32,
    value: u64,
    digest: [u8; 32],
    written: bool,
}

fn rc(code: u32) -> Vec<u8> {
    let mut v = vec![0x80, 0x01, 0, 0, 0, 0x0A];
    v.extend_from_slice(&code.to_be_bytes());
    v
}

fn ok(params: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x02];
    v.extend_from_slice(&((10 + 4 + params.len() + 5) as u32).to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&(params.len() as u32).to_be_bytes());
    v.extend_from_slice(params);
    v.extend_from_slice(&[0, 0, 1, 0, 0]);
    v
}

impl NvIndex {
    fn answer(&mut self, cmd: &[u8]) -> Vec<u8> {
        let cc = u32::from_be_bytes(cmd[6..10].try_into().unwrap());
        let auth = u32::from_be_bytes(cmd[18..22].try_into().unwrap()) as usize;
        let p = &cmd[22 + auth..];
        match cc {
            0x135 if self.nt == NT_BITS => {
                self.value |= u64::from_be_bytes(p[..8].try_into().unwrap());
                self.written = true;
                ok(&[])
            }
            0x136 if self.nt == NT_EXTEND => {
                let data = &p[2..2 + u16::from_be_bytes([p[0], p[1]]) as usize];
                let mut m = self.digest.to_vec();
                m.extend_from_slice(data);
                self.digest = azos_crypto::sha256::sha256(&m);
                self.written = true;
                ok(&[])
            }
            0x135 | 0x136 | 0x137 if self.nt != NT_ORDINARY || cc != 0x137 => rc(0x82),
            0x137 => {
                let data = &p[2..2 + u16::from_be_bytes([p[0], p[1]]) as usize];
                let mut b = [0u8; 8];
                b[8 - data.len()..].copy_from_slice(data);
                self.value = u64::from_be_bytes(b);
                self.written = true;
                ok(&[])
            }
            0x14E if !self.written => rc(0x14A),
            0x14E if self.nt == NT_EXTEND => {
                let mut params = vec![0, 32];
                params.extend_from_slice(&self.digest);
                ok(&params)
            }
            0x14E => {
                let mut params = vec![0, 8];
                params.extend_from_slice(&self.value.to_be_bytes());
                ok(&params)
            }
            _ => rc(0x143),
        }
    }
}

fn model_rig(nt: u32) -> (azos_tpm::tpm::Tpm<azos_tpm::tis::Tis<Dyn, FakeClock>>, Rig, std::rc::Rc<std::cell::RefCell<NvIndex>>) {
    let (t, r) = rig(Kind::Direct, 0);
    let nv = std::rc::Rc::new(std::cell::RefCell::new(NvIndex { nt, value: 0, digest: [0; 32], written: false }));
    let m = nv.clone();
    r.dev.borrow_mut().responder = Some(Box::new(move |c| m.borrow_mut().answer(c)));
    (t, r, nv)
}

/// Whoever holds the index password can raise the floor and cannot lower it. The TPM refuses `NV_Write` on the bit field, and a lower `NV_SetBits` leaves the highest bit where it was.
#[test]
fn tpm_refuses_lowering_floor() {
    let (mut t, r, nv) = model_rig(NT_BITS);
    let a = &[0xAA, 0xBB];
    assert_eq!(t.floor_read(FLOOR_INDEX, a), Ok(0));
    assert_eq!(t.floor_raise(FLOOR_INDEX, a, 5), Ok(5));
    assert_eq!(t.floor_raise(FLOOR_INDEX, a, 3), Ok(5));
    // A jump is one command, whatever its size.
    let n = r.dev.borrow().seen.len();
    assert_eq!(t.floor_raise(FLOOR_INDEX, a, 60), Ok(60));
    assert_eq!(r.dev.borrow().seen.len() - n, 2, "a read and one NV_SetBits");
    // The attacker's moves: overwrite with zero, or set a lower bit.
    assert_eq!(t.nv_write(FLOOR_INDEX, a, 0, &[0; 8]), Err(Error::Tpm(0x82)));
    t.nv_set_bits(FLOOR_INDEX, a, 1).unwrap();
    assert_eq!(nv.borrow().value, 1 << 59 | 1 << 4 | 1);
    assert_eq!(t.floor_read(FLOOR_INDEX, a), Ok(60));
    r.assert_clean();
}

/// **Canary.** The same moves against an ordinary index, the earlier build's definition: `NV_Write` of zero lowers the floor to 0. This is what the bit-field type rules out, and why `floor_provision` refuses such an index.
#[test]
fn ordinary_index_allows_lowering() {
    let (mut t, r, _) = model_rig(NT_ORDINARY);
    let a = &[0xAA, 0xBB];
    t.nv_write(FLOOR_INDEX, a, 0, &(1u64 << 59).to_be_bytes()).unwrap();
    assert_eq!(t.floor_read(FLOOR_INDEX, a), Ok(60));
    t.nv_write(FLOOR_INDEX, a, 0, &[0; 8]).unwrap();
    assert_eq!(t.floor_read(FLOOR_INDEX, a), Ok(0));
    r.assert_clean();
}

const AUTH: &[u8] = &[0xAA, 0xBB];
const PASSWORD_ATTRS: u32 = ORDINARY_ATTRS | 1 << 31 | 1 << 14;
const NV_DEFINE_SECRET: &str = "80 02 00 00 00 2F 00 00 01 2A 40 00 00 01 00 00 00 09 40 00 00 09 00 00 01 00 00 00 02 AA BB 00 0E 01 50 00 02 00 0B 82 04 40 04 00 00 00 20";
const NV_READ32: &str = "80 02 00 00 00 25 00 00 01 4E 01 50 00 02 01 50 00 02 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB 00 20 00 00";

fn secret_hex(first: u8) -> String {
    (0..32).map(|i| format!("{:02X}", first.wrapping_add(i))).collect::<Vec<_>>().join(" ")
}

fn secret_bytes(first: u8) -> [u8; 32] {
    core::array::from_fn(|i| first.wrapping_add(i as u8))
}

fn nv_read32_rsp(first: u8) -> String {
    format!("80 02 00 00 00 35 00 00 00 00 00 00 00 22 00 20 {} 00 00 01 00 00", secret_hex(first))
}

fn nv_write32(first: u8) -> String {
    format!("80 02 00 00 00 45 00 00 01 37 01 50 00 02 01 50 00 02 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB 00 20 {} 00 00", secret_hex(first))
}

const NV_READ_PUBLIC_SECRET: &str = "80 01 00 00 00 0E 00 00 01 69 01 50 00 02";

/// The old password index remains a wire-format fixture.
#[test]
fn secret_index_session_lockable() {
    assert_eq!(SECRET_BYTES, 32);
    assert_eq!(SECRET_ATTRS, 0x8008_4008);
    assert_ne!(SECRET_INDEX, FLOOR_INDEX);
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(NV_READ_PUBLIC_SECRET, NV_ABSENT_RSP);
        r.dev.borrow_mut().expect(NV_DEFINE_SECRET, "80 02 00 00 00 13 00 00 00 00 00 00 00 00 00 00 01 00 00");
        t.nv_adopt(&[], SECRET_INDEX, PASSWORD_ATTRS, SECRET_BYTES, AUTH, &[]).map(|_| ()).unwrap();
        r.assert_clean();
    }
}

/// An index defined by someone else, with other rights, is not the keystore's, whichever field differs. The shape that is ours is adopted.
/// **Mutant.** `tpm-nvsquat` makes `nv_adopt` adopt anything: every refusal below goes green.
#[test]
fn secret_index_adopted_if_ours() {
    let public = |attrs: &str, size: &str| {
        let name: String = (0..34).map(|i| format!("{i:02X}")).collect::<Vec<_>>().join(" ");
        format!("80 01 00 00 00 4C 00 00 00 00 00 0E 01 50 00 02 00 0B {attrs} 00 00 {size} 00 22 {name}").replace("00 4C", &format!("00 {:02X}", 10 + 2 + 14 + 2 + 34))
    };
    let against = |public: &str| {
        let (mut t, r) = rig(Kind::Direct, 0);
        r.dev.borrow_mut().expect(NV_READ_PUBLIC_SECRET, public);
        t.nv_adopt(&[], SECRET_INDEX, PASSWORD_ATTRS, SECRET_BYTES, AUTH, &[]).map(|_| ())
    };
    assert_eq!(against(&public("82 04 40 04", "00 20")), Ok(()), "ours, never written");
    assert_eq!(against(&public("A2 04 40 04", "00 20")), Ok(()), "ours, written");
    assert_eq!(against(&public("B2 04 48 04", "00 20")), Ok(()), "ours, written and locked (state bits)");
    assert_eq!(against(&public("82 04 40 06", "00 20")), Err(Error::NvMismatch), "the owner may also write");
    assert_eq!(against(&public("82 04 40 04", "00 04")), Err(Error::NvMismatch), "the floor's size");
    assert_eq!(against(&public("80 04 40 04", "00 20")), Err(Error::NvMismatch), "the lockout applies");
    assert_eq!(against(&public("02 04 00 04", "00 20")), Err(Error::NvMismatch), "no session lock (an older build's)");
}

/// A first boot writes the secret the caller drew and reads it back. Every later boot reads what is stored and writes nothing.
/// **Canary.** Write `fresh` without reading first: the second half's script
/// has no write for it and the rig fails.
#[test]
fn secret_created_once_read_after() {
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ32, "80 01 00 00 00 0A 00 00 01 4A");
    r.dev.borrow_mut().expect(&nv_write32(0x10), &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
    r.dev.borrow_mut().expect(NV_READ32, &nv_read32_rsp(0x10));
    assert_eq!(t.secret_load_or_create(SECRET_INDEX, AUTH, &secret_bytes(0x10)), Ok(secret_bytes(0x10)));
    r.assert_clean();

    // The next boot draws other bytes and is handed the stored ones.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ32, &nv_read32_rsp(0x10));
    assert_eq!(t.secret_load_or_create(SECRET_INDEX, AUTH, &secret_bytes(0x90)), Ok(secret_bytes(0x10)));
    r.assert_clean();
}

fn nv_lock_cmd(cc: &str) -> String {
    format!("80 02 00 00 00 21 00 00 {cc} 01 50 00 02 01 50 00 02 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB")
}

/// `secret_lock`: `NV_WriteLock` then `NV_ReadLock` (CC 0x138, 0x14F) of the secret's index under its own password. Both are asked for even when the first is refused, so a refused write lock never leaves the read open.
/// **Canary.** Drop the `NV_ReadLock` from `secret_lock`: the script is not
/// consumed (and the second case sees no second command).
#[test]
fn secret_index_write_read_locked() {
    let ok = format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}");
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(&nv_lock_cmd("01 38"), &ok);
    r.dev.borrow_mut().expect(&nv_lock_cmd("01 4F"), &ok);
    assert_eq!(t.secret_lock(SECRET_INDEX, AUTH), Ok(()));
    r.assert_clean();
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(&nv_lock_cmd("01 38"), "80 01 00 00 00 0A 00 00 01 48");
    r.dev.borrow_mut().expect(&nv_lock_cmd("01 4F"), &ok);
    assert_eq!(t.secret_lock(SECRET_INDEX, AUTH), Err(Error::Tpm(0x148)));
    r.assert_clean();
}

#[test]
fn unwritable_secret_is_error() {
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ32, "80 01 00 00 00 0A 00 00 01 4A");
    r.dev.borrow_mut().expect(&nv_write32(0x10), "80 01 00 00 00 0A 00 00 09 21");
    assert_eq!(t.secret_load_or_create(SECRET_INDEX, AUTH, &secret_bytes(0x10)), Err(Error::Tpm(0x921)));
    // A write that took but reads back as unwritten is not a secret.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ32, "80 01 00 00 00 0A 00 00 01 4A");
    r.dev.borrow_mut().expect(&nv_write32(0x10), &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"));
    r.dev.borrow_mut().expect(NV_READ32, "80 01 00 00 00 0A 00 00 01 4A");
    assert_eq!(t.secret_load_or_create(SECRET_INDEX, AUTH, &secret_bytes(0x10)), Err(Error::Malformed));
    // Any other read error passes through, and nothing is written over it.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(NV_READ32, "80 01 00 00 00 0A 00 00 01 4B");
    assert_eq!(t.secret_load_or_create(SECRET_INDEX, AUTH, &secret_bytes(0x10)), Err(Error::Tpm(0x14B)));
    r.assert_clean();
}

#[test]
fn nv_extend_vector() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        let d = [0x5Au8; 32];
        let hex: String = d.iter().map(|b| format!(" {b:02X}")).collect();
        r.dev.borrow_mut().expect(
            &format!("80 02 00 00 00 43 00 00 01 36 01 50 00 03 01 50 00 03 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB 00 20{hex}"),
            &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"),
        );
        t.nv_extend(CHAIN_INDEX, &[0xAA, 0xBB], &d).unwrap();
        r.assert_clean();
    }
    assert_eq!((CHAIN_ATTRS & 0xF0, CHAIN_BYTES), (0x40, 32), "TPM_NT_EXTEND, one SHA-256 digest");
}

/// The security log's anchor: zeros before the first seal, then the fold `azos_seclog::chain::extend` computes, and nothing but an extend moves it.
#[test]
fn chain_index_extends_like_verifier() {
    let (mut t, r, nv) = model_rig(NT_EXTEND);
    let a = &[0xAA, 0xBB];
    assert_eq!(t.chain_read(CHAIN_INDEX, a), Ok([0; 32]));
    let (h1, h2) = ([1u8; 32], [2u8; 32]);
    t.nv_extend(CHAIN_INDEX, a, &h1).unwrap();
    t.nv_extend(CHAIN_INDEX, a, &h2).unwrap();
    let want = azos_seclog::chain::extend(&azos_seclog::chain::extend(&[0; 32], &h1), &h2);
    assert_eq!(t.chain_read(CHAIN_INDEX, a), Ok(want));
    // The attacker's moves: overwrite it, or set bits in it.
    assert_eq!(t.nv_write(CHAIN_INDEX, a, 0, &[0; 32]), Err(Error::Tpm(0x82)));
    assert_eq!(t.nv_set_bits(CHAIN_INDEX, a, 1), Err(Error::Tpm(0x82)));
    assert_eq!(nv.borrow().digest, want);
    r.assert_clean();
}

#[test]
fn nv_increment_vector() {
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        r.dev.borrow_mut().expect(
            "80 02 00 00 00 21 00 00 01 34 01 50 00 04 01 50 00 04 00 00 00 0B 40 00 00 09 00 00 01 00 02 AA BB",
            &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"),
        );
        t.nv_increment(COUNTER_INDEX, &[0xAA, 0xBB]).unwrap();
        r.assert_clean();
    }
    assert_eq!((COUNTER_ATTRS & 0xF0, COUNTER_BYTES), (0x10, 8), "TPM_NT_COUNTER, one u64");
}

/// Several NV indexes, as TPM 2.0 Part 1 and Part 3 describe them. An index is defined (`NV_DefineSpace` under the owner) and undefined (`NV_UndefineSpace`). An extend index starts at zero. A counter's first `NV_Increment` is one more than the highest value any counter on the TPM has held (`maxCounter`: an undefine raises it and nothing lowers it). Authorization is not modelled: the attacker holds the owner's empty password and the indexes' public ones.
#[derive(Default)]
struct Nv {
    idx: std::collections::HashMap<u32, NvIndex>,
    /// The indexes the platform hierarchy defined.
    platform: std::collections::HashSet<u32>,
    max_counter: u64,
    /// The firmware disabled the platform hierarchy.
    ph_disabled: bool,
}

const NT_COUNTER: u32 = 1;

impl Nv {
    /// `TPM2_NV_UndefineSpace(TPM_RH_OWNER, index)` with the owner's empty password: what anyone who can send TPM commands can do. The driver has no such command. The attacker's tools do.
    fn undefine(&mut self, index: u32) {
        // A platform index is not the owner's to undefine (TPM 2.0 Part 3, NV_UndefineSpace: TPM_RC_NV_AUTHORIZATION).
        if self.platform.contains(&index) {
            return;
        }
        let i = self.idx.remove(&index).expect("defined");
        if i.nt == NT_COUNTER {
            self.max_counter = self.max_counter.max(i.value);
        }
    }

    fn answer(&mut self, cmd: &[u8]) -> Vec<u8> {
        let be32 = |a: usize| u32::from_be_bytes(cmd[a..a + 4].try_into().unwrap());
        let cc = be32(6);
        match cc {
            // NV_DefineSpace: one handle, the auth area, TPM2B auth, TPM2B_NV_PUBLIC.
            0x12A => {
                let auth = be32(14) as usize;
                let mut at = 18 + auth;
                at += 2 + u16::from_be_bytes([cmd[at], cmd[at + 1]]) as usize;
                let index = be32(at + 2);
                let attrs = be32(at + 8);
                let platform = be32(10) == 0x4000_000C;
                if platform && self.ph_disabled {
                    return rc(0x085);
                }
                if self.idx.contains_key(&index) {
                    return rc(0x14C);
                }
                self.idx.insert(index, NvIndex { nt: (attrs >> 4) & 0xF, value: 0, digest: [0; 32], written: false });
                if platform {
                    self.platform.insert(index);
                }
                ok(&[])
            }

            0x134 => match self.idx.get_mut(&be32(10)) {
                Some(i) if i.nt == NT_COUNTER => {
                    if !i.written {
                        i.value = self.max_counter;
                    }
                    i.value += 1;
                    i.written = true;
                    self.max_counter = self.max_counter.max(i.value);
                    ok(&[])
                }
                Some(_) => rc(0x82),
                None => rc(0x18B),
            },
            _ => match self.idx.get_mut(&be32(10)) {
                Some(i) => i.answer(cmd),
                None => rc(0x18B),
            },
        }
    }
}

fn nv_rig() -> (azos_tpm::tpm::Tpm<azos_tpm::tis::Tis<Dyn, FakeClock>>, Rig, std::rc::Rc<std::cell::RefCell<Nv>>) {
    let (t, r) = rig(Kind::Direct, 0);
    let nv = std::rc::Rc::new(std::cell::RefCell::new(Nv::default()));
    let m = nv.clone();
    r.dev.borrow_mut().responder = Some(Box::new(move |c| m.borrow_mut().answer(c)));
    (t, r, nv)
}

/// What the kernel does per seal: increment the counter, extend the anchor with the seal's data (`azos_seclog::chain::seal_data`), read both back.
fn seal(t: &mut azos_tpm::tpm::Tpm<azos_tpm::tis::Tis<Dyn, FakeClock>>, k: u32) -> ([u8; 32], u64, [u8; 32]) {
    let a = &[0xAA, 0xBB];
    let counter = t.counter_increment(COUNTER_INDEX, a).unwrap();
    let n = azos_seclog::chain::SealNumbers { count: k, counter, through: 10 * k as u64, ..Default::default() };
    let data = azos_seclog::chain::seal_data(&[0; 32], 7, &n, &[k as u8; 32]);
    t.nv_extend(CHAIN_INDEX, a, &data).unwrap();
    (data, counter, t.chain_read(CHAIN_INDEX, a).unwrap())
}

/// Whoever can send owner commands undefines the anchor, defines it again, and replays the seals' public data up to seal 2: the anchor is seal 2's again, so an export cut after it matches the live anchor. The counter cannot follow. Undefined and defined again, it starts above every value it held, so the live counter refutes the cut.
/// The same replay with forged data and the counters the seals had is consistent with the live anchor. On an owner index the counter shows a removed seal, not a rewrite.
#[test]
fn owner_index_replayable_counter_not() {
    let (mut t, r, nv) = nv_rig();
    let a = &[0xAA, 0xBB];
    assert_eq!(t.chain_provision(&[], CHAIN_INDEX, a), Ok(Adopted::Owner));
    assert_eq!(t.counter_provision(&[], COUNTER_INDEX, a), Ok(Adopted::Owner));
    let seals: Vec<_> = (1..=4).map(|k| seal(&mut t, k)).collect();
    assert_eq!(seals.iter().map(|s| s.1).collect::<Vec<_>>(), vec![1, 2, 3, 4]);
    // The reset and the replay.
    nv.borrow_mut().undefine(CHAIN_INDEX);
    assert_eq!(t.chain_provision(&[], CHAIN_INDEX, a), Ok(Adopted::Owner), "nv_adopt cannot tell it apart");
    assert_eq!(t.chain_read(CHAIN_INDEX, a), Ok([0; 32]));
    for s in &seals[..2] {
        t.nv_extend(CHAIN_INDEX, a, &s.0).unwrap();
    }
    assert_eq!(t.chain_read(CHAIN_INDEX, a), Ok(seals[1].2), "the anchor is seal 2's again");
    // The counter kept going; reset too, it comes back above every value.
    assert_eq!(t.counter_read(COUNTER_INDEX, a), Ok(4));
    nv.borrow_mut().undefine(COUNTER_INDEX);
    t.counter_provision(&[], COUNTER_INDEX, a).unwrap();
    assert_eq!(t.counter_read(COUNTER_INDEX, a), Ok(0), "defined, not yet incremented");
    assert_eq!(t.counter_increment(COUNTER_INDEX, a), Ok(5));
    assert!(nv.borrow().max_counter >= 4);
    // A rewrite with the same counters is consistent with the live anchor.
    nv.borrow_mut().undefine(CHAIN_INDEX);
    t.chain_provision(&[], CHAIN_INDEX, a).unwrap();
    let n = azos_seclog::chain::SealNumbers { count: 1, counter: 1, through: 10, ..Default::default() };
    let forged = azos_seclog::chain::seal_data(&[0; 32], 7, &n, &[0xEE; 32]);
    t.nv_extend(CHAIN_INDEX, a, &forged).unwrap();
    assert_eq!(t.chain_read(CHAIN_INDEX, a), Ok(azos_seclog::chain::extend(&[0; 32], &forged)));
    r.assert_clean();
}

/// A development or QEMU kernel creates the undeletable index itself when the platform hierarchy is open. The owner's undefine no longer reaches it, so that replay cannot start. Where the firmware closed the hierarchy, the TPM refuses and the owner's index is defined instead.
#[test]
fn undeletable_index_if_platform_open() {
    let (mut t, r, nv) = nv_rig();
    let a = &[0xAA, 0xBB];
    assert_eq!(t.nv_create_undeletable(CHAIN_INDEX, CHAIN_ATTRS, CHAIN_BYTES, a, &[]), Ok(Adopted::Undeletable));
    let data = [3u8; 32];
    t.nv_extend(CHAIN_INDEX, a, &data).unwrap();
    nv.borrow_mut().undefine(CHAIN_INDEX);
    assert_eq!(t.chain_read(CHAIN_INDEX, a), Ok(azos_seclog::chain::extend(&[0; 32], &data)), "still there");
    nv.borrow_mut().ph_disabled = true;
    assert_eq!(t.nv_create_undeletable(COUNTER_INDEX, COUNTER_ATTRS, COUNTER_BYTES, a, &[]), Err(Error::Tpm(0x085)));
    assert_eq!(t.counter_provision(&[], COUNTER_INDEX, a), Ok(Adopted::Owner));
    r.assert_clean();
}

#[test]
fn nv_create_undeletable_vector() {
    let (mut t, r) = rig(Kind::Direct, 0);
    let policy: String = azos_tpm::tpm::UNDELETABLE_POLICY.iter().map(|b| format!(" {b:02X}")).collect();
    // DefineSpace under TPM_RH_PLATFORM, empty password. The index's auth is AA BB. Attributes AUTHWRITE | TPM_NT_EXTEND | POLICY_DELETE | AUTHREAD | NO_DA | PLATFORMCREATE. The 32-byte policy. 32 bytes.
    r.dev.borrow_mut().expect(
        &format!("80 02 00 00 00 4F 00 00 01 2A 40 00 00 0C {AUTH_AREA_EMPTY} 00 02 AA BB 00 2E 01 50 00 03 00 0B 42 04 04 44 00 20{policy} 00 20"),
        &format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}"),
    );
    assert_eq!(t.nv_create_undeletable(CHAIN_INDEX, CHAIN_ATTRS, CHAIN_BYTES, &[0xAA, 0xBB], &[]), Ok(Adopted::Undeletable));
    r.assert_clean();
    // A password the TPM refused, format one: AUTH_FAIL, BAD_AUTH.
    assert!(azos_tpm::tpm::rc_is_auth_refused(0x98E) && azos_tpm::tpm::rc_is_auth_refused(0x9A2));
    assert!(azos_tpm::tpm::rc_is_auth_refused(0x08E) && !azos_tpm::tpm::rc_is_auth_refused(0x14C) && !azos_tpm::tpm::rc_is_auth_refused(0x18B));
}

#[test]
fn release_policy_both_hierarchies() {
    use azos_tpm::tpm::FLOOR_POLICY_ATTRS;
    let (mut t, r) = rig(Kind::Direct, 0);
    let policy = [0x58; 32];
    for (attrs, kind) in [("02 04 00 28", Adopted::Owner), ("42 04 04 28", Adopted::Undeletable)] {
        for (byte, want) in [("58 ", Ok(kind)), ("59 ", Err(Error::NvMismatch))] {
            r.dev.borrow_mut().expect(NV_READ_PUBLIC, &nv_public_rsp("00 0B", attrs, &byte.repeat(32), "00 08"));
            assert_eq!(t.nv_adopt(&[], FLOOR_INDEX, FLOOR_POLICY_ATTRS, 8, &[], &policy), want);
        }
    }
    r.assert_clean();
}

#[test]
fn salted_transcript_checks_before_release() {
    use azos_tpm::tpm::{Auth, NvPublic, NV_WRITTEN};
    let bytes = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect::<Vec<_>>();
    let vectors: Vec<_> = include_str!("salted.vec").lines().filter(|s| !s.starts_with('#')).map(bytes).collect();
    for tamper in [false, true] {
        let (mut t, rig) = rig(Kind::Direct, 0);
        for (i, pair) in vectors.chunks_exact(2).enumerate() {
            if tamper && i == 5 { continue; } // Failed read skips the owner command.
            let mut rsp = pair[1].clone();
            if tamper && i == 4 { rsp[16] ^= 1; }
            rig.dev.borrow_mut().script.push_back((pair[0].clone(), rsp));
        }
        let mut draw = 0;
        let mut out = [0xaa; 32];
        let result = t.with_salted(&mut |b| { draw += 1; b.fill(draw); true }, |s| {
            let mut p = NvPublic { index: SECRET_INDEX, attrs: PASSWORD_ATTRS, size: 32, name_alg: 11,
                policy_len: 0, policy: [0; 32] };
            let large = NvPublic { size: 257, ..p };
            assert_eq!(s.nv_write(large, Auth::Session(b"auth"), 0, &[0; 257]), Err(Error::BadArgument));
            s.nv_write(p, Auth::Session(b"auth\0"), 0, &secret_bytes(0))?;
            p.attrs |= NV_WRITTEN;
            s.nv_read(&p, Auth::Policy(0x0300_0000), 0, &mut out)?;
            s.owner_change_auth(Auth::Password(&[]), b"new owner")
        });
        assert_eq!(result, if tamper { Err(Error::Integrity) } else { Ok(()) });
        assert_eq!(out, if tamper { [0; 32] } else { secret_bytes(0) });
        rig.assert_clean();
    }
}

/// The x coordinate the scalar `01..01` and the primary of salted.vec agree on.
static SALT_SHARED_X: [u8; 32] = [
    0x55, 0x0f, 0x47, 0x10, 0x03, 0xf3, 0xdf, 0x97, 0xc3, 0xdf, 0x50, 0x6a, 0xc7, 0x97, 0xf6, 0x72,
    0x1f, 0xb1, 0xa1, 0xfb, 0x7b, 0x8f, 0x6f, 0x83, 0xd2, 0x24, 0x49, 0x8a, 0x65, 0xc8, 0x8e, 0x24,
];

/// Whether 8 bytes in a row of `secret` lie on the stack between this call and `above`, an address in a caller's frame.
#[inline(never)]
fn on_stack(secret: &[u8; 32], above: usize) -> bool {
    let here = 0u8;
    let low = core::ptr::from_ref(std::hint::black_box(&here)) as usize;
    // SAFETY: from a live local of this thread up to another: its own stack mapping.
    let at = |a: usize| unsafe { (a as *const u8).read_volatile() };
    (low..above - 8).any(|a| secret.chunks_exact(8).any(|c| c.iter().enumerate().all(|(i, b)| at(a + i) == *b)))
}

/// Out of line, so the session's frames lie below the caller's.
#[inline(never)]
fn shared_x_seen_in_session<T: azos_tpm::Transport>(t: &mut Tpm<T>, above: usize) -> Result<bool, Error> {
    let mut draw = 0;
    t.with_salted(&mut |b| { draw += 1; b.fill(draw); true }, |_| Ok(on_stack(&SALT_SHARED_X, above)))
}

/// While a session runs, the agreement that salted it is gone from the frame that made it.
///
/// **Mutant** `tpm-agreement-outlives-salt`.
#[test]
#[cfg_attr(debug_assertions, ignore = "an unoptimised build's frames are not the kernel's; the gate runs --release")]
fn shared_secret_gone_in_session() {
    let (mut t, rig) = rig(Kind::Direct, 0);
    for (command, response) in salted_pairs().iter().take(3) {
        rig.dev.borrow_mut().script.push_back((command.clone(), response.clone()));
    }
    let flush = salted_pairs().swap_remove(6);
    rig.dev.borrow_mut().script.push_back(flush);
    let above = 0u8;
    let above = core::ptr::from_ref(std::hint::black_box(&above)) as usize;
    assert_eq!(shared_x_seen_in_session(&mut t, above), Ok(false), "the shared x is on the stack during the session");
    rig.assert_clean();
}

const BASE_Y: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
fn salted_pairs() -> Vec<(Vec<u8>, Vec<u8>)> {
    let bytes = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect::<Vec<_>>();
    let lines: Vec<_> = include_str!("salted.vec").lines().filter(|s| !s.starts_with('#')).map(bytes).collect();
    lines.chunks_exact(2).map(|p| (p[0].clone(), p[1].clone())).collect()
}

// The CreatePrimary response of another null primary: the P-256 base point, named by its hash.
fn other_primary(rsp: &[u8], y: &str) -> Vec<u8> {
    let hex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<_>>();
    let name = |public: &[u8]| [&[0, 0x0b][..], &azos_crypto::sha256::sha256(public)].concat();
    let (public, point) = (20, 20 + 90 - 68);
    let old = name(&rsp[public..public + 90]);
    let mut out = rsp.to_vec();
    out[point + 2..point + 34].copy_from_slice(&hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"));
    out[point + 36..point + 68].copy_from_slice(&hex(y));
    let at = out.windows(34).position(|w| w == old).unwrap();
    let new = name(&out[public..public + 90]);
    out[at..at + 34].copy_from_slice(&new);
    out
}

#[test]
fn salted_primary_pinned_until_startup() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ");
    let pairs = salted_pairs();
    let other = other_primary(&pairs[0].1, BASE_Y);
    let (mut t, rig) = rig(Kind::Direct, 0);
    let seed = || { let mut draw = 0; move |b: &mut [u8]| { draw += 1; b.fill(draw); true } };
    let script = |items: &[(&[u8], &[u8])]| {
        for (c, r) in items {
            rig.dev.borrow_mut().expect(&hex(c), &hex(r));
        }
    };
    let p = |i: usize| (&pairs[i].0[..], &pairs[i].1[..]);
    script(&[p(0), p(1), p(2), p(6)]);
    assert_eq!(t.with_salted(&mut seed(), |_| Ok(())), Ok(()));
    script(&[(&pairs[0].0, &other), p(2)]);
    assert_eq!(t.with_salted(&mut seed(), |_| Ok(())), Err(Error::Integrity));
    script(&[(&[0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0], &[0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0]), (&pairs[0].0, &other), p(1), p(2), p(6)]);
    t.startup(StartupType::Clear).unwrap();
    assert_eq!(t.with_salted(&mut seed(), |_| Ok(())), Ok(()));
    rig.assert_clean();
}

#[test]
fn salted_off_curve_primary_refused() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ");
    let pairs = salted_pairs();
    let off_curve = other_primary(&pairs[0].1, &format!("{}f4", &BASE_Y[..62]));
    let (mut t, rig) = rig(Kind::Direct, 0);
    let seed = || { let mut draw = 0; move |b: &mut [u8]| { draw += 1; b.fill(draw); true } };
    let script = |items: &[(&[u8], &[u8])]| {
        for (c, r) in items {
            rig.dev.borrow_mut().expect(&hex(c), &hex(r));
        }
    };
    let p = |i: usize| (&pairs[i].0[..], &pairs[i].1[..]);
    script(&[(&pairs[0].0, &off_curve), p(2)]);
    assert_eq!(t.with_salted(&mut seed(), |_| Ok(())), Err(Error::Malformed));
    script(&[p(0), p(1), p(2), p(6)]);
    assert_eq!(t.with_salted(&mut seed(), |_| Ok(())), Ok(()));
    rig.assert_clean();
}
#[test]
fn unseeded_salted_sends_nothing() {
    let (mut t, rig) = rig(Kind::Direct, 0);
    assert_eq!(t.with_salted(&mut |_| false, |_| Ok(())), Err(Error::NoEntropy));
    assert!(rig.dev.borrow().seen.is_empty());
}
