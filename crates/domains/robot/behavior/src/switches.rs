// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, Ordering};
use crate::types::NUM_LAYERS;

static LAYER_ENABLED: [AtomicBool; NUM_LAYERS] = [const { AtomicBool::new(true) }; NUM_LAYERS];

pub fn layer_set_enabled(layer: usize, enabled: bool) {
    if layer == 0 || layer >= NUM_LAYERS {
        return;
    }
    LAYER_ENABLED[layer].store(enabled, Ordering::Relaxed);
}

pub fn layer_mask() -> u64 {
    (0..NUM_LAYERS).filter(|&i| LAYER_ENABLED[i].load(Ordering::Relaxed)).fold(0, |m, i| m | 1 << i)
}
