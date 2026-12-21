// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub(super) fn window_ok(base: u64, size: u64, min_size: u64, page_size: u64) -> bool {
    base % 4 == 0 && size >= min_size
        && base.checked_add(size).and_then(|end| end.checked_add(page_size)).is_some()
}
