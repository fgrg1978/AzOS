# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 110
# The MMIO accessor lint (tools/lint/mmio_accessors.py), as the gate's row does.
if lint "mmio accessors lint"; then
    printf "  %-26s" "mmio accessors lint..."
    if out="$(python3 tools/lint/mmio_accessors.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/mmio_accessors.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: api_surface_lint 170
# The boot sequence lint (tools/lint/boot_seq_lint.py), as the gate's row does.
if lint "boot seq lint"; then
    printf "  %-26s" "boot seq lint..."
    if out="$(python3 tools/lint/boot_seq_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/boot_seq_lint.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: facade_bypass 10
# Facade bypass ratchet (tools/lint/arch_cfg_lint.py --facade): shared code may not
# reach ISA-specific azos_arch modules (csr, sbi, sysregs, irq::<chip>, ...);
# per-file counts in the [facade] section of tools/lint/arch_cfg_lint.baseline; the same row ratchets every
# target_arch site of shared code ([sites]) and the ceiling the facade doc states.
if lint "facade bypass"; then
    printf "  %-26s" "facade bypass..."
    if out="$(python3 tools/lint/arch_cfg_lint.py --self-test 2>&1)" \
       && out="$(python3 tools/lint/arch_cfg_lint.py --facade $strict 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: facade_bypass 90
# The trap layer is written once (tools/lint/trap_lint.py): no dispatch logic in entry/<isa>/, a case for every syscall number.
lint "trap layer lint" && { printf "  %-26s" "trap layer lint..."; if out="$(python3 tools/lint/trap_lint.py --self-test 2>&1 && python3 tools/lint/trap_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 110
# The three ISAs share one file layout (tools/lint/arch_layout_lint.py): same module set, ISA-only code under ext/.
lint "arch layout lint" && { printf "  %-26s" "arch layout lint..."; if out="$(python3 tools/lint/arch_layout_lint.py --self-test 2>&1 && python3 tools/lint/arch_layout_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

# gate-slot: facade_bypass 120
# One CPU ceiling (tools/lint/cpu_ceiling_lint.py): a per-CPU table is sized from azos_limits::NR_CPUS, never from a literal.
lint "cpu ceiling lint" && { printf "  %-26s" "cpu ceiling lint..."; if out="$(python3 tools/lint/cpu_ceiling_lint.py --self-test 2>&1 && python3 tools/lint/cpu_ceiling_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
