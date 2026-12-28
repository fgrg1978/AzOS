# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: iommu_net_row_aarch64 91
gate_rows_virtio_iommu_fails_open() {
    # `aarch64 iommu: virtio-iommu confines` with the refusal gone: the card past the pool must be seen to go unconfined.
    # covers: CONFIG_IOMMU_VIRTIO red
    par "aarch64 iommu: virtio-iommu fail open canary" iommu_pool_row_aarch64 "aarch64 iommu: virtio-iommu fail open canary" CANARY virtio
} # gate rows
