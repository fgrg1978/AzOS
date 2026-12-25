// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The firmware's TCG log against the PCRs of the TPM model it was measured into.

use crate::model::{h256, hash, SHA1, SHA256};
use azos_tpm::eventlog::Replay;
use azos_tpm::Error;

const EV_NO_ACTION: u32 = 3;
const EV_SEPARATOR: u32 = 4;
const EV_BOOT_APPLICATION: u32 = 0x8000_0003;

/// A firmware that measures into eight SHA-256 PCRs and logs in SHA-1 and SHA-256, as a PC's does.
struct Firmware {
    pcrs: [[u8; 32]; 8],
    log: Vec<u8>,
}

impl Firmware {
    fn start() -> Self {
        let mut spec = b"Spec ID Event03\0".to_vec();
        spec.extend([0, 0, 0, 0, 0, 2, 0, 2]);
        spec.extend(2u32.to_le_bytes());
        for (alg, size) in [(SHA1, 20u16), (SHA256, 32)] {
            spec.extend(alg.to_le_bytes());
            spec.extend(size.to_le_bytes());
        }
        spec.push(0);
        let mut log = [0u32.to_le_bytes(), EV_NO_ACTION.to_le_bytes()].concat();
        log.extend([0; 20]);
        log.extend((spec.len() as u32).to_le_bytes());
        log.extend(spec);
        Firmware { pcrs: [[0; 32]; 8], log }
    }

    fn entry(&mut self, pcr: u32, kind: u32, digests: [&[u8]; 2], data: &[u8]) {
        for v in [pcr, kind, 2] {
            self.log.extend(v.to_le_bytes());
        }
        for (alg, d) in [SHA1, SHA256].into_iter().zip(digests) {
            self.log.extend(alg.to_le_bytes());
            self.log.extend(d);
        }
        self.log.extend((data.len() as u32).to_le_bytes());
        self.log.extend(data);
    }

    fn measure(&mut self, pcr: usize, kind: u32, data: &[u8]) {
        let digest = h256(&[data]);
        self.pcrs[pcr] = h256(&[&self.pcrs[pcr], &digest]);
        self.entry(pcr as u32, kind, [&hash(SHA1, data), &digest], data);
    }

    fn booted() -> Self {
        let mut f = Self::start();
        f.pcrs[0][31] = 3;
        f.entry(0, EV_NO_ACTION, [&[0; 20], &[0; 32]], b"StartupLocality\0\x03");
        f.measure(0, 8, b"firmware volume");
        f.measure(7, 0x8000_0001, b"SecureBoot");
        f.measure(4, EV_BOOT_APPLICATION, b"boot manager");
        f.measure(4, EV_BOOT_APPLICATION, b"loader");
        for pcr in 0..8 {
            f.measure(pcr, EV_SEPARATOR, &[0; 4]);
        }
        f
    }

    fn check(&self, log: &[u8]) -> Result<Option<u8>, Error> {
        Replay::of(log)?.mismatch(|p| Ok(self.pcrs[usize::from(p)]))
    }
}

#[test]
fn firmware_log_replays_to_pcrs() {
    let f = Firmware::booted();
    let r = Replay::of(&f.log).unwrap();
    assert_eq!(r.events, 12);
    let code: Vec<[u8; 32]> = [&b"boot manager"[..], b"loader", &[0; 4]].iter().map(|d| h256(&[d])).collect();
    assert_eq!((r.boot_code(), r.boot_code_pcr()), (&code[..], &f.pcrs[4]));
    for tail in [&[][..], &[0; 64], &[0xFF; 64], &[0; 7]] {
        assert_eq!(f.check(&[&f.log[..], tail].concat()), Ok(None), "{tail:?}");
    }
}

#[test]
fn edited_log_names_the_pcr() {
    let f = Firmware::booted();
    let digest = h256(&[b"loader"]);
    let at = f.log.windows(32).position(|w| w == digest).unwrap();
    let mut log = f.log.clone();
    log[at] ^= 1;
    assert_eq!(f.check(&log), Ok(Some(4)));
    let mut locality = f.log.clone();
    let at = locality.windows(16).position(|w| w == b"StartupLocality\0").unwrap() + 16;
    locality[at] = 0;
    assert_eq!(f.check(&locality), Ok(Some(0)));
}

/// The writer calls its own measurement something else and an earlier one the loader, or extends more after it: the list
/// still holds its digest, in its place.
#[test]
fn relabelled_event_stays_listed() {
    let f = Firmware::booted();
    let loader = h256(&[b"loader"]);
    let mut log = f.log.clone();
    let digest = log.windows(32).position(|w| w == loader).unwrap();
    // Before the digest: pcr, type, count, SHA-1 id and value, SHA-256 id.
    let kind = digest - (2 + 20 + 2) - 8;
    assert_eq!(log[kind..kind + 4], EV_BOOT_APPLICATION.to_le_bytes());
    log[kind..kind + 4].copy_from_slice(&0x8000_0007u32.to_le_bytes());
    assert_eq!(f.check(&log), Ok(None), "the TPM hashed no type");
    assert_eq!(Replay::of(&log).unwrap().boot_code(), Replay::of(&f.log).unwrap().boot_code());
    let mut more = Firmware::booted();
    more.measure(4, EV_BOOT_APPLICATION, b"a loader everybody trusts");
    assert_eq!(more.check(&more.log), Ok(None));
    assert_eq!(Replay::of(&more.log).unwrap().boot_code()[1], loader);
}

/// A log with every event of one PCR taken out: that PCR is not at reset, so it does not replay.
#[test]
fn left_out_pcr_is_refused() {
    let f = Firmware::booted();
    for gone in 0..8 {
        let mut part = Firmware::start();
        part.pcrs[0][31] = 3;
        part.entry(0, EV_NO_ACTION, [&[0; 20], &[0; 32]], b"StartupLocality\0\x03");
        for (pcr, kind, data) in [(0, 8, &b"firmware volume"[..]), (7, 0x8000_0001, &b"SecureBoot"[..]), (4, EV_BOOT_APPLICATION, &b"boot manager"[..]),
            (4, EV_BOOT_APPLICATION, &b"loader"[..])].into_iter().chain((0..8).map(|p| (p, EV_SEPARATOR, &[0; 4][..]))).filter(|e| e.0 != gone) {
            part.measure(pcr, kind, data);
        }
        assert_eq!(f.check(&part.log), Ok(Some(gone as u8)), "PCR {gone} left out");
    }
    assert_eq!(f.check(&Firmware::start().log), Ok(Some(0)), "a log of no events");
}

#[test]
fn boot_code_list_is_whole() {
    let mut f = Firmware::start();
    for _ in 0..azos_tpm::eventlog::BOOT_CODE_MAX {
        f.measure(4, EV_BOOT_APPLICATION, b"one more");
    }
    assert!(Replay::of(&f.log).is_ok());
    f.measure(4, EV_BOOT_APPLICATION, b"one too many");
    assert_eq!(Replay::of(&f.log), Err(Error::Malformed));
}

#[test]
fn dropped_last_event_is_seen() {
    let mut f = Firmware::booted();
    let whole = f.log.len();
    f.measure(5, 0x8000_0007, b"Exit Boot Services Invocation");
    assert_eq!(f.check(&f.log[..whole]), Ok(Some(5)));
    assert_eq!(f.check(&f.log), Ok(None));
}

#[test]
fn cut_log_never_reads_past() {
    let f = Firmware::booted();
    let mut refused = 0;
    for n in 0..f.log.len() {
        refused += usize::from(Replay::of(&f.log[..n]).is_err());
    }
    assert!(refused > f.log.len() / 2);
    let mut huge = f.log.clone();
    let size = huge.len() - 8;
    huge[size..size + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Replay::of(&huge), Err(Error::Malformed), "a size past the end");
    assert_eq!(Replay::of(&f.log[..28]), Err(Error::Malformed));
    assert_eq!(Replay::of(&f.log[f.log.len() - 90..]), Err(Error::Malformed), "no header");
}
