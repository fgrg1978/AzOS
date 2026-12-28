# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: api_surface_lint 100
# The ring-3 image cache of a rows run (tools/gate/ci_cargo.py): every input, edited, rebuilds.
lint "gate image cache" && { printf "  %-26s" "gate image cache..."; if out="$(python3 tools/gate/ci_cargo.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# The nightly random configuration run: seed, routing of a red to its guardian, the STOP-LAUNCH file.
lint "randconfig nightly" && { printf "  %-26s" "randconfig nightly..."; if out="$(python3 tools/gate/test_randconfig_nightly.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 390
# The gate's row manifest (tools/gate/gate_rows.py --check: every row listed, its deps cover what it
# reads) and the diff-to-rows map that reads it (tools/gate/rows_for_diff.py), after their canaries.
# The same check enforces private artifact paths for par rows.
lint "gate rows manifest" && { printf "  %-26s" "gate rows manifest..."; if out="$(python3 tools/gate/rows_for_diff.py --self-test 2>&1 && python3 tools/gate/gate_rows.py --self-test 2>&1 && python3 -B tests/host/gate-tools-tests/test_row_dir.py 2>&1 && python3 -B tests/host/gate-tools-tests/test_rtc3_config.py 2>&1 && python3 tools/gate/gate_rows.py --check 2>&1 && python3 tools/lint/test_topology_split_deps.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -v ': ok' | sed 's/^/      /'; fi; }
# gate-slot: facade_bypass 400
# The gate script is generated (tools/gate/gen_driver.py): its generator's self-test, and the file equals what the generator writes.
lint "gate driver generated" && { printf "  %-26s" "gate driver generated..."; if out="$(python3 tools/gate/gen_driver.py --self-test 2>&1 && python3 tools/gate/driver_equiv.py --self-test 2>&1 && python3 tools/gate/gen_driver.py --check 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -v ': ok' | sed 's/^/      /'; fi; }

# gate-slot: facade_bypass 410
# The clean-console judge (tools/gate/console_judge.py: its classes and allowlist, tools/gate/console_allow.tsv: every
# row-specific entry names a row of the manifest) and the `make defconfig` menu with its green cells
# (tools/build/defconfig_menu.py: each names a gate row that exists).
lint "console judge lint" && { printf "  %-26s" "console judge lint..."; if out="$(python3 tools/gate/console_judge.py --self-test 2>&1 && python3 tools/gate/console_judge.py check 2>&1 && python3 tools/build/defconfig_menu.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 420
lint "skip allowlist lint" && { printf "  %-26s" "skip allowlist lint..."; if out="$(python3 tools/gate/skip_allow.py --self-test 2>&1 && python3 tools/gate/skip_allow.py lint 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 430
lint "executed-rows ledger lint" && { printf "  %-26s" "executed-rows ledger lint..."; if out="$(python3 tools/gate/ledger_check.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 440
# A gate pattern for a passing ktest ends in `$`, so `ok N - name # SKIP why` does not satisfy it.
lint "ok anchor lint" && { printf "  %-26s" "ok anchor lint..."; if out="$(python3 tools/gate/ok_anchor_lint.py --self-test 2>&1 && python3 tools/gate/ok_anchor_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 450
# A riscv64 boot leaves the Zkr hart only with `--no-zkr`, and each such place is listed with its reason.
lint "zkr opt-out lint" && { printf "  %-26s" "zkr opt-out lint..."; if out="$(python3 tools/gate/zkr_optout_lint.py --self-test 2>&1 && python3 tools/gate/zkr_optout_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# A row that types at a preset's locked console types only what a person there may do.
lint "locked console lint" && { printf "  %-26s" "locked console lint..."; if out="$(python3 -B tests/host/gate-tools-tests/test_locked_console.py 2>&1 && python3 tools/gate/locked_console_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# Each `par -s` row says why it runs alone; the ones that need only a directory or a port join the lanes.
lint "serial rows lint" && { printf "  %-26s" "serial rows lint..."; if out="$(python3 -B tests/host/gate-tools-tests/test_serial_rows.py 2>&1 && python3 tools/gate/serial_rows.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# A ring-3 program with std is built by a rule that runs sdk_cargo.py, which is where its type-check reads how.
lint "std programs lint" && { printf "  %-26s" "std programs lint..."; if out="$(python3 -B tests/host/gate-tools-tests/test_std_programs.py 2>&1 && python3 tools/build/std_programs.py --list 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 460
# The core tier: each topic has its row on each ISA or a reason, and so has each feature a preset turns on by default.
lint "core tier rows" && { printf "  %-26s" "core tier rows..."; if out="$(python3 tools/gate/core_rows.py --self-test 2>&1 && python3 tools/gate/core_rows.py check 2>&1 && python3 -B tests/host/gate-tools-tests/test_core_tier.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# A rows run without the robot boot rows: every row that boots a robot kernel under a robot name or area is decided.
lint "robot rows decided" && { printf "  %-26s" "robot rows decided..."; if out="$(python3 -B tools/gate/close_rows.py --self-test 2>&1 && python3 -B tools/gate/close_rows.py --check 2>&1 && python3 -B tests/host/gate-tools-tests/test_close_rows.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# CI_FAST: a fast repeat boots what a full run boots, and nothing takes its green for evidence.
lint "fast repeat" && { printf "  %-26s" "fast repeat..."; if out="$(python3 -B tests/host/gate-tools-tests/test_fast_repeat.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# A row reaches a volume or a kernel another row also builds only through the helper that owns it, and the three ISAs' cells
# enable the same programs.
lint "gate texts" && { printf "  %-26s" "gate texts..."; if out="$(python3 -B tools/lint/gate_text_lint.py --self-test 2>&1 && python3 -B tools/lint/gate_text_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
lint "gate shared outputs" && { printf "  %-26s" "gate shared outputs..."; if out="$(python3 -B tools/lint/gate_shared_lint.py --self-test 2>&1 && python3 -B tools/lint/gate_shared_lint.py 2>&1 && python3 -B tests/host/gate-tools-tests/test_cell_programs.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# A host test that returns early says what it needs (host_needs!, host_lacks_tool! or a cfg of its feature).
lint "host silent return lint" && { printf "  %-26s" "host silent return lint..."; if out="$(python3 -B tools/lint/host_silent_return_lint.py --self-test 2>&1 && python3 -B tools/lint/host_silent_return_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
lint "gate row variables" && { printf "  %-26s" "gate row variables..."; if out="$(python3 -B tests/host/gate-tools-tests/test_row_vars_lint.py 2>&1 && python3 -B tools/gate/row_vars_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
lint "mutant row coverage" && { printf "  %-26s" "mutant row coverage..."; if out="$(python3 -B tests/host/gate-tools-tests/test_mutant_rows_lint.py 2>&1 && python3 -B tools/gate/mutant_rows_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
