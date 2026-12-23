# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: x86_64_make_check 60
gate_rows_userspace_programs_compile() {
# Every ring-3 program the Makefile builds on the three ISAs, type-checked with its own rule's cargo
# line, the build variants its Cargo metadata names, and the C test programs compiled
# (tools/build/userspace_check.sh): no kernel cell and no host suite reaches them, and only an option
# builds most of them.
userspace_programs_compile_group() {
    local out
    printf "  %-26s" "userspace: every program compiles..."
    if out="$(bash "${REPO_ROOT}/tools/build/userspace_check.sh" riscv64 aarch64 x86_64 2>&1)"; then
        ok
    else
        bad; printf '%s\n' "$out" | grep -E -B1 '^ +error|^ +\*\*\*|^userspace check|^optional programs' | sed -n 1,40p | sed 's/^/      /'
    fi
}
par "userspace: every program compiles" userspace_programs_compile_group
} # gate rows
