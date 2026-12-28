// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_arch_api::boot_table`: one token at a time, and a write through it is what the raw address reads.
//! The token is process-wide, so one test holds every case. Mutants `boot-token-shared`, `boot-token-kept`, `boot-pair-same`.

use azos_arch_api::{BootTable, BootToken};

#[repr(C, align(4096))]
struct Table([u64; 512]);

static ROOT: BootTable<Table> = BootTable::new(Table([0; 512]));
static LEAF: BootTable<Table> = BootTable::new(Table([0; 512]));

#[test]
fn one_token_writes_the_tables_assembly_reads() {
    assert_eq!(core::mem::align_of::<BootTable<Table>>(), 4096);
    assert_eq!(core::mem::size_of::<BootTable<Table>>(), 4096);
    let mut held = BootToken::take().expect("no token is out yet");
    assert!(BootToken::take().is_none(), "a second token while the first lives");

    ROOT.get_mut(&mut held).0[3] = 0xA5;
    // SAFETY: the static is 4096 bytes and no `&mut` into it is alive.
    assert_eq!(unsafe { (*ROOT.as_ptr()).0[3] }, 0xA5);

    let leaf_pa = LEAF.as_ptr() as u64;
    let (root, leaf) = held.pair(&ROOT, &LEAF).expect("two tables");
    root.0[0] = leaf_pa | 1;
    leaf.0[0] = 7;
    // SAFETY: as above.
    assert_eq!(unsafe { ((*ROOT.as_ptr()).0[0], (*LEAF.as_ptr()).0[0]) }, (leaf_pa | 1, 7));
    assert!(held.pair(&ROOT, &ROOT).is_none(), "one table handed out twice");

    drop(held);
    let again = BootToken::take().expect("the token comes back when its holder drops it");
    core::mem::forget(again);
    assert!(BootToken::take().is_none(), "a forgotten token keeps the tables closed");
}
