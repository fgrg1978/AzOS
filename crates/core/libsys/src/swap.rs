// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::call_error::{is_error_word, SwapError};
use azos_abi::cap::{targets::Swap, Cap};
use azos_abi::invoke::{NODE_SWAP_OFF, NODE_SWAP_ON};

use super::invoke_values;

/// Swap on the area of the row `cap` names (`caps::swap`): the number of slots it holds. `Busy` while another call runs or an area is attached, `NotFound` when the topology no longer has the row, `Refused` when its volume gives no fixed extents, `Unsupported` in a kernel built without swap on extents.
#[inline(always)]
pub fn on(cap: &Cap<Swap>) -> Result<usize, SwapError> {
    let r = invoke_values::<NODE_SWAP_ON>(cap.raw(), [0; 4]).0;
    if is_error_word(r) {
        Err(swap_error(r))
    } else {
        Ok(r as usize)
    }
}

/// Give the area of the row `cap` names back. `Invalid` when that row has none attached, `Again` while a page still lives on it: swap stays attached, ask again.
#[inline(always)]
pub fn off(cap: &Cap<Swap>) -> Result<(), SwapError> {
    let r = invoke_values::<NODE_SWAP_OFF>(cap.raw(), [0; 4]).0;
    if r == 0 {
        Ok(())
    } else {
        Err(swap_error(r))
    }
}

#[cold]
#[inline(never)]
fn swap_error(w: isize) -> SwapError {
    SwapError::from_word(w)
}
