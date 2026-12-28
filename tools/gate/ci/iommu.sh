# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh: function definitions only.

# IOMMU_DOMAINS=1, two NICs and a kernel that fails closed (DEVICE_FAIL_CLOSED):
# the second function finds no domain left, so its DMA is blocked and its
# driver is not probed, while the first translates and leases. The canary
# (`canary=iommu-fail-open`) leaves it in pass-through and says why.
iommu_pool_verdict() { # iommu_pool_verdict <log> <flavour> <PASS|CANARY> <trap ERE>
    local log="$1" flavour="$2" expect="$3" why="" bdf own
    if grep -aqE "$4" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    grep -aqF "[IOMMU] $flavour at " "$log" || why="no '[IOMMU] $flavour at' line: the unit was not found or not brought up"
    [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: translating' "$log" \
        && why="the first NIC does not translate"
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: DMA NOT translated \(pass-through\): no translating domain left \(IOMMU_DOMAINS\)' "$log" \
            || why="canary did not bite: the NIC past the pool was not left in pass-through"
        [ -z "$why" ] && grep -aqF 'DMA blocked: no translating domain left' "$log" && why="canary did not bite: a function past the pool was blocked"
    elif [ -z "$why" ]; then
        bdf="$(grep -aE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: DMA blocked: no translating domain left \(IOMMU_DOMAINS\)' "$log" \
            | sed -n 's/.*IOMMU\] \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
        [ -z "$bdf" ] && why="the NIC past the pool was not blocked"
        [ -z "$why" ] && ! grep -aqF "[PCI] $bdf not probed: the IOMMU blocks its DMA" "$log" && why="the blocked NIC $bdf was probed"
        # The unit's own PCI function (riscv-iommu-pci, amd-iommu) is the one pass-through allowed.
        own="$(grep -acF 'DMA NOT translated (pass-through): the IOMMU itself' "$log")"
        [ -z "$why" ] && ! grep -aqE "IOMMU\] 1 function\(s\) translating, $own in pass-through" "$log" \
            && why="the summary is not 1 translating, $own in pass-through: $(grep -aF 'function(s) translating' "$log" | sed -n 1p)"
        [ -z "$why" ] && ! grep -aqF '[DHCPSMOKE] PASS' "$log" && why="no DHCP lease through the first NIC"
        [ -z "$why" ] && grep -aqF '[IOMMU] fault' "$log" && why="the unit refused a DMA: $(grep -aF '[IOMMU] fault' "$log" | sed -n 1p)"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}
# Two NICs past the pool, blocked in the bring-up; the signed topology names the one at 00:03.0.
device_allow_verdict() { # device_allow_verdict <log> <PASS|CANARY>
    local log="$1" expect="$2" why="" f
    grep -aqE 'KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled' "$log" && why="the kernel stopped"
    [ -z "$why" ] && ! grep -aqF '[TOPO] source: signed /fat/CAPS.TOM' "$log" && why="the signed topology was not installed"
    for f in 00:02.0 00:03.0; do
        [ -z "$why" ] && ! grep -aqF "[PCI] $f not probed: the IOMMU blocks its DMA" "$log" && why="$f was not blocked in the bring-up"
    done
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        grep -aqF '[IOMMU] 00:02.0: signed allowance: let through' "$log" || why="canary did not bite: the NIC no row names was not let through"
    elif [ -z "$why" ]; then
        grep -aqF '[IOMMU] 00:03.0: signed allowance: let through' "$log" || why="the named NIC was not let through"
        [ -z "$why" ] && ! grep -aqE 'HWBUS\] .*pci:1af4:1041 .*bound virtio-net-pci' "$log" && why="its driver did not take it"
        [ -z "$why" ] && ! grep -aqF '[NET] Stack ready' "$log" && why="the network has no interface from it"
        [ -z "$why" ] && grep -aqF '[IOMMU] 00:02.0: signed allowance' "$log" && why="the row reached the NIC it does not name"
    fi
    if [ -z "$why" ]; then ok; rm -f "${log:?}"; return; fi
    bad; echo "      $why — log kept: $log"
}
# Two NVMe controllers behind the unit: the driver takes the first, which
# translates and serves the FAT32 volume; the second has no place
# (NVME_CONTROLLERS=1: `not used: NotBootDisk`), is not touched, and settle blocks it. The canary
# (`canary=iommu-fail-open`) leaves it in pass-through.
iommu_nvme2_verdict() { # iommu_nvme2_verdict <log> <flavour> <PASS|CANARY> <trap ERE>
    local log="$1" flavour="$2" expect="$3" why="" bdf
    if grep -aqE "$4" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    grep -aqF "[IOMMU] $flavour at " "$log" || why="no '[IOMMU] $flavour at' line: the unit was not found or not brought up"
    bdf="$(grep -aE 'NVME\] controller [0-9a-f:.]+ not used: NotBootDisk' "$log" | sed -n 's/.*controller \([0-9a-f:.]*\) .*/\1/p' | sed -n 1p)"
    [ -z "$why" ] && [ -z "$bdf" ] && why="the second controller's driver did not give up (NotBootDisk)"
    [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+ nvme: translating' "$log" && why="the first controller does not translate"
    [ -z "$why" ] && ! grep -aqF "[NVME] DMA translated by $flavour:" "$log" && why="the driver did not say its DMA is translated by $flavour"
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        grep -aqF "[IOMMU] $bdf nvme: its driver did not enable its domain: DMA NOT translated (pass-through)" "$log" \
            || why="canary did not bite: the unbound controller $bdf was not left in pass-through"
        [ -z "$why" ] && grep -aqF "[IOMMU] $bdf: DMA blocked" "$log" && why="canary did not bite: the unbound controller $bdf was blocked"
    elif [ -z "$why" ]; then
        grep -aqF "[IOMMU] $bdf: DMA blocked (its driver did not bind)" "$log" || why="the unbound controller $bdf was not blocked"
        [ -z "$why" ] && ! grep -aqF '[FS] FAT32 mounted at /fat' "$log" && why="no FAT32 mount through the translating controller"
        [ -z "$why" ] && grep -aqF '[IOMMU] fault' "$log" && why="the unit refused a DMA: $(grep -aF '[IOMMU] fault' "$log" | sed -n 1p)"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}
# A kernel that fails closed (DEVICE_FAIL_CLOSED) attaches the NIC Block at
# iommu_init and Translate once its driver enables its domain: no pass-through
# window at boot, and the lease still comes through. The canary
# (`azos_iommu/translate-starts-open-canary`) starts it in pass-through.
iommu_boot_verdict() { # iommu_boot_verdict <log> <flavour> <PASS|CANARY> <trap ERE>
    local log="$1" flavour="$2" expect="$3" why=""
    if grep -aqE "$4" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    grep -aqF "[IOMMU] $flavour at " "$log" || why="no '[IOMMU] $flavour at' line: the unit was not found or not brought up"
    [ -z "$why" ] && ! grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: translating' "$log" && why="the NIC does not translate"
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: domain ready, pass-through until its driver enables it' "$log" \
            || why="canary did not bite: the NIC did not start in pass-through"
        [ -z "$why" ] && grep -aqF 'DMA blocked until its driver enables it' "$log" && why="canary did not bite: a function started blocked"
    elif [ -z "$why" ]; then
        grep -aqE 'IOMMU\] [0-9a-f:.]+ virtio-net-pci: domain ready, DMA blocked until its driver enables it' "$log" \
            || why="the NIC did not start blocked: $(grep -aE 'virtio-net-pci: domain ready' "$log" | sed -n 1p)"
        [ -z "$why" ] && grep -aqF 'pass-through until its driver enables it' "$log" \
            && why="a function started in pass-through: $(grep -aF 'pass-through until its driver enables it' "$log" | sed -n 1p)"
        [ -z "$why" ] && [ "$flavour" = amd-vi ] && ! grep -aqF 'DMA NOT translated (pass-through): the IOMMU itself' "$log" \
            && why="the unit's own PCI function was not exempted"
        [ -z "$why" ] && ! grep -aqF '[DMA] hole: ' "$log" && why="the boot did not say which bus masters stand outside an IOMMU"
        [ -z "$why" ] && ! grep -aqF '[DHCPSMOKE] PASS' "$log" && why="no DHCP lease through the NIC"
        [ -z "$why" ] && grep -aqF '[IOMMU] fault' "$log" && why="the unit refused a DMA: $(grep -aF '[IOMMU] fault' "$log" | sed -n 1p)"
        # The MSI-X boot self-test (BOOT_SELFTESTS) drives the same NIC through its domain.
        [ -z "$why" ] && grep -aqE 'PCI\] msix .*(delivery FAILED|selftest error)' "$log" \
            && why="the MSI-X boot self-test failed: $(grep -aE 'PCI\] msix .*(delivery FAILED|selftest error)' "$log" | sed -n 1p)"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}
# Bus mastering under DEVICE_FAIL_CLOSED: an endpoint left mastering (by the
# firmware or a boot self-test) is turned off before the drivers bind and not
# found mastering after them, and the NIC, whose driver turns it back on, still
# leases. <bdf> is that endpoint, <why> the reason its line gives. The canary
# (`canary=iommu-fail-open`) turns nothing off.
master_verdict() { # master_verdict <log> <bdf> <why> <PASS|CANARY> <trap ERE>
    local log="$1" bdf="$2" reason="$3" expect="$4" why=""
    if grep -aqE "$5" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    [ -z "$bdf" ] && why="the function with no kernel driver was not enumerated"
    [ -z "$why" ] && ! grep -aqF '[DHCPSMOKE] PASS' "$log" && why="no DHCP lease through the NIC"
    if [ -z "$why" ] && [ "$expect" = CANARY ]; then
        grep -aqF 'bus master off' "$log" && why="canary did not bite: $(grep -aF 'bus master off' "$log" | sed -n 1p)"
    elif [ -z "$why" ]; then
        grep -aqF "[PCI] $bdf bus master off (Before: $reason)" "$log" \
            || why="$bdf was not turned off before the drivers bound ($reason)"
        [ -z "$why" ] && grep -aqF "[PCI] $bdf bus master off (After" "$log" \
            && why="$bdf was mastering again after the drivers bound"
        [ -z "$why" ] && ! grep -aqE 'PCI\] bus mastering cleared on [1-9][0-9]* function\(s\) \(Before\)' "$log" \
            && why="no Before summary line"
    fi
    if [ -z "$why" ]; then ok; rm -f "$log"; return; fi
    bad; echo "      $why — log kept: $log"
}
# A copy of the gate's expanded riscv64 or aarch64 configuration with more
# lines, each read back after olddefconfig: echoes its path.
gate_config_plus() { # gate_config_plus <rv|a64> <name> <CONFIG_ line>...
    local base="$PRIMARY_CONFIG" cfg l
    [ "$1" = a64 ] && base="$GATE_AARCH64_CONFIG"
    cfg="$(cd "$CI_LOG_DIR" && pwd)/$2.config"; shift 2
    { cat "$base"; printf '%s\n' "$@"; } >"$cfg"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) || return 1
    for l in "$@"; do grep -qxF "$l" "$cfg" || return 1; done
    echo "$cfg"
}
# Both functions of the slot the row's QEMU line builds without ACS (00:06.0 and 00:06.1) say they share a group.
iommu_groups_verdict() { # iommu_groups_verdict <log> <trap ERE>
    local log="$1" why="" f
    if grep -aqE "$2" "$log" 2>/dev/null; then
        bad; echo "      the kernel took an exception — log kept: $log"; return
    fi
    for f in 06.0 06.1; do
        grep -aqE "PCI\] 00:$f shares isolation group 00:06\.0" "$log" || why="00:$f did not say it shares group 00:06.0"
    done
    if [ -z "$why" ]; then ok; rm -f "${log:?}"; return; fi
    bad; echo "      $why — log kept: $log"
}
