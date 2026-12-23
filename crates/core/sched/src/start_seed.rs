// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// The seed slot of a stack that ends at `top`.
pub(crate) const fn seed_va(top: usize) -> usize {
    top - azos_abi::ushell::START_SEED_BYTES
}

pub(crate) fn write_start_seed(user_pt: usize, top: usize) -> Option<u64> {
    use azos_abi::ushell::{START_SEED_BYTES, START_SEED_STRONG};

    let mut bytes = [0; START_SEED_BYTES];
    let strong = azos_crypto::entropy::fill_any(&mut bytes);
    let copied = azos_mm::uaccess::copy_out(user_pt, seed_va(top), bytes.as_ptr(), bytes.len());
    azos_crypto::ct::secure_zero(&mut bytes);
    copied.then_some((seed_va(top) | if strong { START_SEED_STRONG } else { 0 }) as u64)
}
