// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Observe erasure while the buffers are live, including scratch copies of the leaf and CDI.

use azos_crypto::{board_seed, hkdf};

#[path = "../../../../crates/core/crypto/src/dice.rs"]
#[allow(dead_code, reason = "the file's whole surface; this test drives the secret-holding parts")]
mod dice;

mod ct {
    use std::cell::RefCell;

    thread_local! {
        pub(super) static ERASED: RefCell<Vec<[u8; 32]>> = const { RefCell::new(Vec::new()) };
    }

    pub fn secure_zero(buf: &mut [u8]) {
        ERASED.with_borrow_mut(|seen| seen.push((&*buf).try_into().unwrap()));
        azos_crypto::ct::secure_zero(buf);
        assert!(buf.iter().all(|&b| b == 0));
    }
}

#[test]
fn dropping_layers_erases_each_secret() {
    let seed = [0x11; 32];
    let event = dice::MeasureEvent { stage: 1, digest: [0xa0; 32], how: 0 };
    let dice_key = board_seed::derive(&seed, board_seed::Use::Dice).unwrap();
    let chain_root = *dice::Cdi::chain_root(&seed).unwrap().as_bytes();
    ct::ERASED.with_borrow_mut(Vec::clear);
    let cdi = dice::chain_replay(&[event], &seed).unwrap();
    let next = *cdi.as_bytes();
    let image = b"SVC.ELF".as_slice();
    let leaf = cdi.key_for(dice::ChainRole::Attestation, image).unwrap();
    drop(cdi);
    ct::ERASED.with_borrow(|seen| assert_eq!(seen.as_slice(), [dice_key, chain_root, next, leaf, next]));

    ct::ERASED.with_borrow_mut(Vec::clear);
    let leaf = dice::node_static_key(&dice_key, image).unwrap();
    ct::ERASED.with_borrow(|seen| assert_eq!(seen.as_slice(), [leaf, dice_key]));

    ct::ERASED.with_borrow_mut(Vec::clear);
    let identity = dice::LinkIdentity::from_board_seed(&seed).unwrap();
    let leaf = identity.node_static_key(image).unwrap();
    drop(identity);
    ct::ERASED.with_borrow(|seen| assert_eq!(seen.as_slice(), [dice_key, leaf, dice_key]));
}
