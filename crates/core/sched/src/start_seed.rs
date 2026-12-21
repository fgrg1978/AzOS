// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub(crate) const START_SEED_VA: usize = super::USER_STACK_TOP - azos_abi::ushell::START_SEED_BYTES;

pub(crate) fn write_start_seed(user_pt: usize) -> Option<u64> {
    use azos_abi::ushell::{START_SEED_BYTES, START_SEED_STRONG};

    let mut bytes = [0; START_SEED_BYTES];
    let strong = azos_crypto::entropy::fill_any(&mut bytes);
    let copied = azos_mm::uaccess::copy_out(user_pt, START_SEED_VA, bytes.as_ptr(), bytes.len());
    azos_crypto::ct::secure_zero(&mut bytes);
    copied.then_some((START_SEED_VA | if strong { START_SEED_STRONG } else { 0 }) as u64)
}
