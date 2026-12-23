# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# The verdict of an `iommu:` row (the IOMMU confines the NIC, tools/gate/rows/*.tsv)
# on its boot log. PASS: the unit came up, the NIC got its own translating
# domain, the DHCP lease came through the translation and nothing faulted.
# CANARY (`iommu-tx-canary`, TX staging buffers unmapped): the unit refused
# the device's read of an unmapped page and the fault task logged it, and no
# lease came through. <trap ERE>: the ISA's kernel-fault line.
iommu_net_verdict() { # iommu_net_verdict <log> <flavour> <PASS|CANARY> <trap ERE>
    local log="$1" flavour="$2" expect="$3" why=""
    if grep -aqE "$4" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    grep -aqF "[IOMMU] $flavour at " "$log" || why="no '[IOMMU] $flavour at' line: the unit was not found or not brought up"
    [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: translating' "$log" \
        && why="the NIC got no translating domain"
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        grep -aqE 'IOMMU\] fault: device 0x[0-9a-f]+ addr 0x[0-9a-f]+ UnmappedIova' "$log" \
            || why="canary did not bite: no UnmappedIova fault from the unmapped TX buffers"
        [ -z "$why" ] && grep -aqF '[DHCPSMOKE] PASS' "$log" && why="canary did not bite: a lease came through unmapped buffers"
    elif [ -z "$why" ]; then
        # The kernel is a General one: an IOMMU makes every posture fail closed (`canary=iommu-fail-open` on the bail rows undoes it).
        grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: domain ready, DMA blocked until its driver enables it' "$log" \
            || why="the NIC did not start blocked: $(grep -aE 'virtio-net-pci: domain ready' "$log" | sed -n 1p)"
        [ -z "$why" ] && ! grep -aqF '[DHCPSMOKE] PASS' "$log" && why="no DHCP lease through the translating domain"
        [ -z "$why" ] && grep -aqF '[IOMMU] fault' "$log" && why="the unit refused a DMA: $(grep -aF '[IOMMU] fault' "$log" | sed -n 1p)"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}
