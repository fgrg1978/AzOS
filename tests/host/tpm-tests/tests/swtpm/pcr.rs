// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot measurements under the salted session: the TPM's answer proves it extended.

use super::*;

const MARK: Digest = [0x5c; 32];

fn extended(old: &[u8], digest: &[u8]) -> Digest {
    sha(&[old, digest])
}

pub(super) fn measure(t: &mut Tpm<Socket>, rng: &mut dyn FnMut(&mut [u8]) -> bool) -> Result<((), bool), Error> {
    t.with_nv(rng, |s| {
        assert_eq!(s.pcr_event(FIRMWARE_PCR, b"firmware")?, sha(&[b"firmware"]));
        assert_eq!(s.pcr_image_id(KERNEL_PCR, &IMAGE)?, IMAGE);
        s.pcr_extend(9, &MARK)
    })
}

pub(super) fn assert_measured(t: &mut Tpm<Socket>) {
    assert_eq!(t.pcr_read(FIRMWARE_PCR).unwrap(), extended(&[0; 32], &sha(&[b"firmware"])));
    assert_eq!(t.pcr_read(KERNEL_PCR).unwrap(), extended(&[0; 32], &IMAGE));
    assert_eq!(t.pcr_read(9).unwrap(), extended(&[0; 32], &MARK));
}

#[test]
fn sealed_pcr_ops_use_session() {
    let Some(mut sw) = Swtpm::start("pcr") else { return };
    let t = &mut sw.tpm;
    assert_eq!(measure(t, &mut seeded()), Ok(((), true)));
    assert_measured(t);
    assert_eq!(t.transport().password_pcr, 0);
}

#[test]
fn unseeded_pcr_ops_use_password() {
    let Some(mut sw) = Swtpm::start("pcr-plain") else { return };
    let t = &mut sw.tpm;
    assert_eq!(measure(t, &mut |_| false), Ok(((), false)));
    assert_measured(t);
    assert_eq!(t.transport().password_pcr, 4);
}

#[test]
fn tampered_pcr_response_is_refused() {
    let Some(mut sw) = Swtpm::start("pcr-flip") else { return };
    let t = &mut sw.tpm;
    for cc in [wire::CC_PCR_EVENT, wire::CC_PCR_EXTEND] {
        t.transport().fault = Some(Fault::Tamper(cc));
        assert_eq!(measure(t, &mut seeded()), Err(Error::Integrity), "cc {cc:#x}");
        assert_eq!(t.transport().fault, None, "cc {cc:#x}: fault unused");
    }
}

#[test]
fn dropped_extend_seen_in_session() {
    let Some(mut sw) = Swtpm::start("pcr-drop") else { return };
    let t = &mut sw.tpm;
    t.transport().fault = Some(Fault::Drop(wire::CC_PCR_EXTEND));
    let sealed = t.with_nv(&mut seeded(), |s| s.pcr_extend(9, &MARK));
    assert_eq!(sealed, Err(Error::Integrity));
    assert_eq!(t.pcr_read(9).unwrap(), [0; 32]);
    t.transport().fault = Some(Fault::Drop(wire::CC_PCR_EXTEND));
    assert_eq!(t.with_nv(&mut |_| false, |s| s.pcr_extend(9, &MARK)), Ok(((), false)));
    assert_eq!(t.pcr_read(9).unwrap(), [0; 32]);
}
