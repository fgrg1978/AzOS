// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub(super) fn restore_mask(current: u32, installed: u32, restore: impl FnOnce()) {
    if current == installed {
        restore();
    }
}

pub(super) fn unprinted(popped: &[usize], emitted: &[usize]) -> u64 {
    popped.iter().zip(emitted).map(|(&p, &e)| (p - e) as u64).sum()
}

pub(super) fn write_file(mut data: &[u8], mut write: impl FnMut(&[u8]) -> Result<usize, isize>) -> Result<(), isize> {
    while !data.is_empty() {
        let n = write(data)?;
        if n == 0 {
            return Err(-(azos_abi::error::Status::Io as isize));
        }
        data = &data[n..];
    }
    Ok(())
}

pub(super) fn output_exit(result: Result<(), isize>, report_error: impl FnOnce(isize) -> i32) -> i32 {
    result.map_or_else(report_error, |()| 0)
}
