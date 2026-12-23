// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The dispatcher (`sync.rs`): which handler a trap reaches, what a monitor call takes and hands back, and which registers it leaves alone.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::ops::{self, ITS, RAM, RD, RD_STRIDE, SMMU};
use monitor::ptcheck::pte_fmt::{PXN, UXN};
use monitor::sysreg::Reg;
use monitor::{s2, sync};

const HVC: u64 = 0x16 << 26;
const SMC: u64 = 0x17 << 26;
const PSCI_VERSION: u64 = 0x8400_0000;
const PE: u32 = 3;
const PAGE: u64 = RAM + 0x1_0000;
const REQ: u64 = RAM + 0x8000;

/// An exception with `x` in EL1's first registers. The kernel's calls declare x0..x5 and no more.
fn trap(esr: u64, x: &[u64]) -> [u64; 31] {
    let mut r: [u64; 31] = std::array::from_fn(|i| 0x5afe_0000 + i as u64);
    r[..x.len()].copy_from_slice(x);
    let before = r;
    ops::with(|m| m.esr = esr);
    sync::handle(r.as_mut_ptr());
    assert_eq!(r[6..], before[6..], "call {:#x}", before[0]);
    r
}

/// The status, and x1..x5.
fn call(x: &[u64]) -> (i64, [u64; 5]) {
    let r = trap(HVC, x);
    (r[0] as i64, r[1..6].try_into().unwrap())
}

fn status(x: &[u64]) -> i64 {
    call(x).0
}

fn last() -> Violation {
    *violations().last().unwrap()
}

/// Every call that can be refused, while there is nothing to serve it with: the record names the call and what it asked.
fn refusals() {
    let asked: [(&[u64], u64, u64); 12] = [
        (&[CALL_TEXT_PATCH, TEXT[0], 7], TEXT[0], 7),
        (&[CALL_KEY_ROOT_SET, 1, PAGE], 1, PAGE),
        (&[CALL_KEY_DERIVE, 1, REQ], 1, REQ),
        (&[CALL_SMMU_INIT, HOLE[0], 0x2_0000], HOLE[0], 0x2_0000),
        (&[CALL_SMMU_ATTACH, 3, PAGE], 3, PAGE),
        (&[CALL_SMMU_FLUSH, 3, 9], 3, 0),
        (&[CALL_ITS_INIT, HOLE[0], RD, RD_STRIDE], HOLE[0], RD),
        (&[CALL_ITS_MAP_DEVICE, 8, 9], 8, 0),
        (&[CALL_ITS_MAP_VECTOR, 1, 8200], 1, 8200),
        (&[CALL_PIN, 5, 6], 0, 0),
        (&[CALL_PT_LOCK_POOL, TABLES, 1, TABLES], TABLES, 1),
        (&[CALL_PT_SET, slot(8), 1, 2, 0], slot(8), 2),
    ];
    for (x, addr, aux) in asked {
        assert!(status(x) < 0, "call {:#x}", x[0]);
        assert_eq!(last(), Violation { kind: Kind::CallRefused as u32, pe: PE, syndrome: x[0], addr, aux });
    }
    assert_eq!(status(&[CALL_GUARD_PAGES, HOLE[0], 1]), INVALID);
    assert_eq!((last().syndrome, last().addr, last().aux), (CALL_GUARD_PAGES, HOLE[0], 1));

    // The ring as the kernel reads it.
    let (mut at, mut read) = (0, Vec::new());
    loop {
        let (r, x) = call(&[CALL_VIOLATION_READ, at]);
        if r == EMPTY {
            break;
        }
        assert_eq!(r, OK);
        at = x[0];
        read.push(Violation::from_words(x[1], x[2], x[3], x[4]));
    }
    assert_eq!((read.len(), read), (asked.len() + 1, violations()));
}

/// The traps that are not monitor calls.
fn other_traps() {
    ops::with(|m| m.smc_answers.extend([0x1_0001, 0x1_0002]));
    let elr = ops::elr();
    assert_eq!(trap(HVC, &[PSCI_VERSION])[0], 0x1_0001);
    assert_eq!(ops::elr(), elr, "an HVC returns past itself");
    assert_eq!(trap(SMC, &[PSCI_VERSION])[0], 0x1_0002);
    assert_eq!(ops::elr(), elr + 4);

    trap(0x18 << 26 | 1 << 25 | 3 << 20 | 2 << 10 | 1 << 5, &[0, 0x66]);
    assert_eq!(ops::with(|m| m.el1_writes.clone()), [(Reg::Ttbr0, 0x66)]);

    // Permission faults on the image, from EL1h and from EL0.
    let (far, ipa) = (0xffff_ff80_0000_0123, TEXT[0] | 0x123);
    ops::with(|m| (m.far, m.hpfar, m.spsr) = (far, TEXT[0] >> 12 << 4, 5));
    let data = 0x24 << 26 | 0x0f;
    trap(data, &[]);
    assert_eq!(last(), Violation { kind: Kind::Stage2Fault as u32, pe: PE, syndrome: data, addr: ipa, aux: ops::elr() });
    ops::with(|m| m.spsr = 0);
    trap(0x20 << 26 | 0x0f, &[]);
    assert_eq!(ops::with(|m| m.reflected.clone()), [(0x200, 0x25 << 26 | 0x0f, far), (0x400, 0x20 << 26 | 0x0f, far)]);

    let unknown = 0x07 << 26;
    trap(unknown, &[]);
    assert_eq!(last(), Violation { kind: Kind::UnexpectedTrap as u32, pe: PE, syndrome: unknown, addr: ops::elr(), aux: 0 });
}

#[test]
fn each_trap_reaches_its_handler() {
    ops::with(|m| m.mpidr = 0x8000_0000 | u64::from(PE));
    start();
    let (r, x) = call(&[CALL_PROBE]);
    assert_eq!((r, x[0], x[1], x[2]), (OK, ABI_VERSION, INV_EL2_MMU | INV_HOST_S2 | INV_PSCI, 1));
    assert_eq!(status(&[CALL_VIOLATION_READ, 0]), EMPTY);
    assert_eq!(status(&[CALL_BASE + 0xff]), INVALID);
    refusals();

    // The devices.
    let (r, x) = call(&[CALL_SMMU_INIT, SMMU, 255 << 32 | 0x2_0000]);
    assert_eq!((r, x[0]), (OK, 5), "the output size comes back");
    assert_eq!(status(&[CALL_SMMU_ATTACH, SMMU_S2_ONLY << 32 | 3, 0]), OK);
    assert_eq!(stream_root(3), s2::host_s2().unwrap().1);
    assert_eq!(status(&[CALL_SMMU_FLUSH, 3]), OK);
    assert_eq!(status(&[CALL_SMMU_EVENT]), EMPTY);
    ops::dma_fault([3 << 32 | 0xab10, 1, 0xdead_0000, 0]);
    let (r, x) = call(&[CALL_SMMU_EVENT]);
    assert_eq!((r, x[0], x[1]), (OK, 3 << 32 | 0xab10, 0xdead_0000));
    assert_eq!(last(), Violation { kind: Kind::DmaFault as u32, pe: PE, syndrome: 0, addr: 0xdead_0000, aux: 3 << 32 | 0x10 });
    assert_eq!(status(&[CALL_ITS_INIT, ITS, RD, 2 << 32 | RD_STRIDE]), OK);
    for slot in 0..2 {
        let (r, x) = call(&[CALL_ITS_MAP_DEVICE, 8 + slot]);
        assert_eq!((r, x[0]), (OK, slot));
    }
    assert_eq!(status(&[CALL_ITS_MAP_VECTOR, 3 << 32 | 1, 8200]), OK);

    // A key.
    ops::poke(PAGE, 0x5a5a);
    ask(REQ, b"salt", b"info");
    assert_eq!(status(&[CALL_GUARD_PAGES, PAGE, 1]), OK);
    assert_eq!(status(&[CALL_KEY_ROOT_SET, 1, PAGE]), OK);
    let (mut root, mut key) = ([0; KEY_LEN], [0; KEY_LEN]);
    root[..2].fill(0x5a);
    assert!(azos_crypto::hkdf::hkdf(b"salt", &root, b"info", &mut key));
    let (r, x) = call(&[CALL_KEY_DERIVE, 1, REQ]);
    assert_eq!((r, words_to_out(x[..4].try_into().unwrap())), (OK, key));

    // The locks.
    let sites = [TextSite { pa: TEXT[0] + 8, off: 0x11, on: 0x22 }];
    let d = lock_desc(&sites);
    assert_eq!(status(&[CALL_LOCK_KERNEL_IMAGE, &raw const d as u64]), OK);
    assert_eq!(status(&[CALL_LOCK_RO_DATA]), OK);
    assert!(holds(INV_IMAGE_RO | INV_RO_DATA));
    assert_eq!(status(&[CALL_TEXT_PATCH, sites[0].pa, 0x22]), OK);
    assert_eq!(ops::read32(sites[0].pa), 0x22);
    assert_eq!(status(&[CALL_TEXT_PATCH, sites[0].pa, 0x33]), DENIED, "neither form of the site");
    assert_eq!(ops::read32(sites[0].pa), 0x22);
    build_tables();
    let (r, x) = call(&[CALL_PIN]);
    assert_eq!((r, x[0], x[1]), (OK, PIN_FGT, 1));
    assert_eq!(status(&[CALL_PT_LOCK_POOL, TABLES, 12 << 32 | TABLE_PAGES, TABLES]), OK);
    let (data, seen) = (leaf(0x4300_0000, PXN | UXN), violations().len());
    for want in [(OK, 0), (RACED, data)] {
        let (r, x) = call(&[CALL_PT_SET, slot(8), 0, data, 0]);
        assert_eq!((r, x[0]), want);
    }
    assert_eq!(violations().len(), seen, "losing a race breaks no rule");

    assert_eq!(status(&[CALL_NOTE_DEGRADED, 0x44]), OK);
    assert!(holds(INV_DEGRADED));
    assert_eq!(last(), Violation { kind: Kind::SetupFailed as u32, pe: PE, syndrome: cause::KERNEL_DEGRADED, addr: 0, aux: 0x44 });
    other_traps();
}
