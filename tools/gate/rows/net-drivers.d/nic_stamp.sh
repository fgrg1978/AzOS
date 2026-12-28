# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: iommu_net_row_aarch64 90
gate_rows_nic_stamp_option_off() {
    # The igb of `nicq: ptpd measures on an igb queue (aarch64)` with the option off: every stamp must be the kernel's.
    # covers: CONFIG_NET_HW_TIMESTAMP red
    par "nicq: ptpd, NIC stamps off canary (aarch64)" nicq_ptp_row "nicq: ptpd, NIC stamps off canary (aarch64)" aarch64 OFF
} # gate rows
