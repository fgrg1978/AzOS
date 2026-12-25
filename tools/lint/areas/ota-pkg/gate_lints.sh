# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 350
# The OTA sender (tools/dev/ota_send.py) against a localhost receiver: one robot, a fleet, a sick canary.
lint "ota sender self-test" && { printf "  %-26s" "ota sender self-test..."; if out="$(python3 tools/dev/ota_send.py --self-test 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 500
# The TPM floor holds epochs up to FLOOR_MAX: the signing tool refuses a bundle above it (tools/sign/test_sign_ota_epoch.py); the canary signs one.
lint "ota epoch cap" && { printf "  %-26s" "ota epoch cap..."; if out="$(python3 tools/sign/test_sign_ota_epoch.py 2>&1 && python3 tools/sign/test_sign_ota_epoch.py --canary 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 505
# A topology file over the limit of its image's .config is not signed (tools/sign/test_sign_topology_size.py); the canary signs one.
lint "topology sign size" && { printf "  %-26s" "topology sign size..."; if out="$(python3 tools/sign/test_sign_topology_size.py 2>&1 && python3 tools/sign/test_sign_topology_size.py --canary 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 510
# The installer's features are its kernel's: every one the signed-file parser reads is forwarded (the gate row also runs the recipes).
lint "pkgd recipe" && { printf "  %-26s" "pkgd recipe..."; if out="$(python3 tools/lint/pkgd_recipe_lint.py --self-test 2>&1 && python3 tools/lint/pkgd_recipe_lint.py --lists 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }

