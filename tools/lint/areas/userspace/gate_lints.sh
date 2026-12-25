# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# gate-slot: facade_bypass 200
# One shared entry script per ISA in sdk/targets, no per-program linker script or cargo config.
lint "user image layout lint" && { printf "  %-26s" "user image layout lint..."; if out="$(python3 tools/lint/user_entry_lint.py --self-test 2>&1 && python3 tools/lint/user_entry_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 210
# The kernel delivers a row's calls to the thread the program started as: no thread it creates accepts them.
lint "accept thread lint" && { printf "  %-26s" "accept thread lint..."; if out="$(python3 tools/lint/accept_thread_lint.py --self-test 2>&1 && python3 tools/lint/accept_thread_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# Ring 3 takes the page size from the running kernel (tools/lint/user_page_size_lint.py): one image runs on every granule.
lint "user page size lint" && { printf "  %-26s" "user page size lint..."; if out="$(python3 tools/lint/user_page_size_lint.py --self-test 2>&1 && python3 tools/lint/user_page_size_lint.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | red_head; fi; }
# gate-slot: facade_bypass 490
# The ring-3 images follow the .config (tools/image/test_user_images.py): an image off in it is on no digest table and no system volume.
lint "user images" && { printf "  %-26s" "user images..."; if out="$(python3 tools/image/test_user_images.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -E '^FAIL' | red_head; fi; }

# gate-slot: facade_bypass 510
# The SDK is keyed by what changes its bytes (tools/build/test_sdk_build.py; --build builds it and is run by hand).
lint "sdk keys" && { printf "  %-26s" "sdk keys..."; if out="$(python3 tools/build/test_sdk_build.py 2>&1)"; then echo ok; else echo FAIL; fail=1; printf '%s\n' "$out" | grep -E '^FAIL' | red_head; fi; }

# gate-slot: unsafe_budget 140
# A ring-3 image takes its codegen flags from a configuration of its own ISA, whatever ISA
# .config selects and whatever an earlier make left in the output directory.
if lint "user image ISA"; then
    printf "  %-26s" "user image ISA..."
    if out="$(python3 tools/build/test_user_isa.py 2>&1 \
        && python3 tests/host/gate-tools-tests/test_configured_build.py 2>&1)"; then
        echo ok
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | grep FAIL | red_head
    fi
fi

