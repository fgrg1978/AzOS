// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// No inner attributes or kernel-only paths: a host test include!s this file with a stand-in pool and clock.

use azos_seclog::chain::{boot_anchor, Sealer};
use azos_seclog::{Anchor, Backend, Hash, Reason};

/// The anchor record this boot publishes and the sealer that starts from its nonce.
pub(super) fn begin(backend: Backend, flags: u8, reason: Reason, counter: u64, value: Hash) -> (Anchor, Sealer) {
    let mut pool = [0u8; 16];
    azos_crypto::rng::fill_any(&mut pool);
    let anchor = boot_anchor(backend, flags, reason, counter, value, &pool, azos_time::now());
    azos_crypto::ct::secure_zero(&mut pool);
    let nonce = anchor.nonce;
    (anchor, Sealer::new(backend, value, nonce))
}
