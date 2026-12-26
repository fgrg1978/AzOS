# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 370
# The gate scripts parse: a broken continuation makes every row unrunnable,
# and nothing else in n0 runs them.
lint "gate scripts parse" && { printf "  %-26s" "gate scripts parse..."; if out="$(for f in tools/gate/*.sh; do bash -n "$f" 2>&1 || echo "  in $f"; done)" && [ -z "$out" ]; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 480
# The board image's ELF list (tools/image/test_board_manifest.py): an orphan service (declared, not built
# or not shipped) and an orphan ELF (on the disk, not declared); "board: volume = topology" boots only the good case.
lint "board manifest" && { printf "  %-26s" "board manifest..."; if out="$(python3 tools/image/test_board_manifest.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -E '^(FAIL|ERROR)|Error' | red_head; fi; }

# gate-slot: unsafe_budget 80
# Every preset expands on every ISA (tools/lint/check_presets.py, about 3 s).
if lint "presets"; then
    printf "  %-26s" "presets..."
    if out="$(python3 tools/lint/check_presets.py 2>&1 && python3 tests/host/gate-tools-tests/test_preset_decisions.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 120
# The committed defconfigs are what their fragments assemble, and each keeps
# the axes its name gives (tools/build/gen_defconfigs.py; `make defconfigs` rewrites them).
if lint "defconfigs from fragments"; then
    printf "  %-26s" "defconfigs from fragments..."
    if out="$(python3 tools/build/gen_defconfigs.py --self-test 2>&1 && python3 tools/build/gen_defconfigs.py --check 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | red_head
    fi
fi

# gate-slot: unsafe_budget 130
# `make defconfig`'s menu assembles every preset on every ISA, and the recovery
# console's prompt is the preset's, matched by the gate's RECOVERY_PROMPT_RE.
if lint "defconfig menu, prompt"; then
    printf "  %-26s" "defconfig menu, prompt..."
    if out="$(python3 tools/build/defconfig_menu.py --self-test 2>&1 && python3 tools/build/test_preset_prompt.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | grep -E 'FAIL|Error' | red_head
    fi
fi

