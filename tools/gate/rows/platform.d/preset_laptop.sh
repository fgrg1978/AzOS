# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 687
gate_rows_preset_laptop() {
# covers: CONFIG_PRESET_LAPTOP test
host_job tools_test_row "presets: PRESET_LAPTOP is the desktop on a battery" test_preset_decisions.py
# covers: CONFIG_PRESET_LAPTOP red
host_job mutant_row "presets: PRESET_LAPTOP keeps USB awake canary" laptop-usb-never-sleeps
} # gate rows
