// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sessions salted to a pinned endorsement key.

use super::*;
use super::pcr::{assert_measured, measure};

#[test]
fn pinned_ek_salts_the_session() {
    let Some(mut sw) = Swtpm::start("ek") else { return };
    let t = &mut sw.tpm;
    let name = t.ek_name().unwrap();
    assert_eq!(t.ek_name(), Ok(name));
    t.pin_salt_ek(name);
    assert_eq!(measure(t, &mut seeded()), Ok(((), true)));
    assert_measured(t);
    assert_eq!(t.transport().password_pcr, 0);
}

#[test]
fn another_ek_gets_no_session() {
    let Some(mut sw) = Swtpm::start("ek-other") else { return };
    let t = &mut sw.tpm;
    let mut name = t.ek_name().unwrap();
    name[5] ^= 1;
    t.pin_salt_ek(name);
    let mut ran = false;
    let result = t.with_nv(&mut seeded(), |_| {
        ran = true;
        Ok(())
    });
    assert_eq!(result, Err(Error::Integrity));
    assert!(!ran);
    assert_eq!(t.pcr_read(KERNEL_PCR).unwrap(), [0; 32]);
}

#[test]
fn substituted_ek_gets_no_session() {
    let Some(mut sw) = Swtpm::start("ek-swap") else { return };
    let t = &mut sw.tpm;
    let name = t.ek_name().unwrap();
    t.pin_salt_ek(name);
    t.transport().fault = Some(Fault::SwapEk);
    assert_eq!(measure(t, &mut seeded()), Err(Error::Integrity));
    assert_eq!(t.transport().fault, None);
    assert_eq!(measure(t, &mut seeded()), Ok(((), true)));
}

#[test]
fn pinned_ek_refuses_password_fallback() {
    let Some(mut sw) = Swtpm::start("ek-unseeded") else { return };
    let t = &mut sw.tpm;
    let name = t.ek_name().unwrap();
    t.pin_salt_ek(name);
    let mut ran = false;
    let result = t.with_nv(&mut |_| false, |_| {
        ran = true;
        Ok(())
    });
    assert_eq!(result, Err(Error::NoEntropy));
    assert!(!ran);
    assert_eq!(t.transport().password_pcr, 0);
}
