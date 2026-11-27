// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub(crate) fn attach(base: usize) -> Result<(), azos_drv_base::window::Taken> {
    azos_wdt::pm_attach(base)?;
    azos_arch::firmware::set_platform_reset(azos_wdt::pm_reset);
    Ok(())
}
