// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ITS and the redistributors (`its.rs`): what reaches the unit, and what the kernel can no longer aim.

mod monitor;
use monitor::{record, state, PES_UP};

use azos_hyp_api::*;
use monitor::boot::*;
use monitor::its;
use monitor::ops::{self, ITS, RD, RD_STRIDE};

const MAPD: u64 = 0x08;
const MAPC: u64 = 0x09;
const MAPTI: u64 = 0x0a;
const INV: u64 = 0x0c;
const INVALL: u64 = 0x0d;
const SYNC: u64 = 0x05;

/// The commands the unit took since the last look.
fn taken() -> Vec<[u64; 4]> {
    ops::with(|m| std::mem::take(&mut m.its_cmds))
}

fn opcodes(cmds: &[[u64; 4]]) -> Vec<u64> {
    cmds.iter().map(|c| c[0] & 0xff).collect()
}

/// A trapped store of `size_log2` from x1 at `ipa`: a permission fault with a valid syndrome.
fn kernel_store(ipa: u64, size_log2: u64, v: u64) -> bool {
    let esr = 1 << 24 | size_log2 << 22 | 1 << 16 | 1 << 6 | 0x0c;
    its::rd_write(regs(&[0, v]).as_mut_ptr(), esr, ipa)
}

/// **Canary** `hyp-its-skip-mapti-canary`: the event is never bound to its interrupt.
#[test]
fn its_serves_and_stays_confined() {
    start();
    assert_eq!(its::map_device(8), Err(DENIED), "no unit yet");
    assert_eq!(its::init(ITS, RD, RD_STRIDE | 2 << 32), OK);
    assert_eq!(opcodes(&taken()), [MAPC, INVALL, SYNC]);
    assert_eq!(its::init(ITS, RD, RD_STRIDE | 2 << 32), DENIED, "once");

    assert_eq!(its::map_device(8), Ok(0));
    assert_eq!(opcodes(&taken()), [MAPD, SYNC]);
    assert_eq!(its::map_vector(3 << 32, 8200), OK);
    let cmds = taken();
    assert_eq!(opcodes(&cmds), [MAPTI, INV, SYNC]);
    assert_eq!((cmds[0][0] >> 32, cmds[0][1]), (8, 8200 << 32 | 3), "device 8, event 3, LPI 8200");
    assert_eq!(its::map_vector(1, 8200), INVALID, "no such device");
    ops::stick(true);
    assert_eq!(its::map_vector(4 << 32, 8201), DENIED, "a unit that takes nothing has mapped nothing");
    ops::stick(false);

    assert_eq!(lock_image(), OK);
    assert!(holds(INV_ITS));
    assert_eq!(host_map(ITS), None);
    for cpu in 0..2 {
        assert!(host_map(RD + cpu * RD_STRIDE).is_some() && !host_writes(RD + cpu * RD_STRIDE));
        assert!(host_writes(RD + cpu * RD_STRIDE + 0x1_0000), "the frame the kernel masks interrupts in");
    }

    let before = violations().len();
    assert!(kernel_store(RD + 0x14, 2, 0));
    assert!(kernel_store(RD + 0x70, 3, 0x4300_0000), "handled: refused");
    assert_eq!(ops::with(|m| (m.stores.clone(), m.elr)), (vec![(RD + 0x14, 4, 0)], 8), "one carried out, both stepped over");
    let seen = violations();
    assert_eq!(seen.len(), before + 1);
    let last = seen.last().unwrap();
    assert_eq!((last.kind, last.addr, last.aux), (Kind::MmioRefused as u32, RD + 0x70, 0x4300_0000));
    assert!(!kernel_store(RD + 0x1_0000, 2, 0), "not a frame of the monitor's");
}
