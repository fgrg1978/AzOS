# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh before anything reads the tier.

# CI_TIER=core: a rows run of what people use on one ISA (CI_CORE_ISA; the rows are tools/gate/core_rows.tsv),
# in which a listed row that did not run is a failure: an opt-in variable does not keep it out, and at the end
# each must have printed its verdict (core_rows.py ran).
CI_CORE=""
if [ "${CI_TIER:-full}" = core ]; then
    CI_CORE="${CI_CORE_ISA:-}"
    [ "${CI_SKIP_QEMU:-0}" != 1 ] || { echo "ci_check: CI_TIER=core boots its rows; CI_SKIP_QEMU=1 leaves nothing of it"; exit 2; }
    CI_ROWS="$(python3 "$REPO_ROOT/tools/gate/core_rows.py" rows "$CI_CORE")" || { printf '%s\n' "$CI_ROWS"; exit 2; }
    CI_ROWS_FILE=""; CI_TIER=rows
fi
