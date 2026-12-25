# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# A make and a gate never write one $(AZOS_OUT) at once (tools/gate/gate_out.py). A make takes the directory shared, for
# as long as it runs: two makes go on together, a gate or a short tier waits or is refused, and refuses them. A make a
# gate, a tier or another make starts finds it held (AZOS_OUT_HELD).

# These write no output, or start the script that takes the directory for itself.
UNLOCKED_GOALS := $(SPACE_SAFE_GOALS) print-% ci ci-full check0 check0-nocompanion check1 check-compile check-contracts \
                  check-fast lint lint-touched host-baseline regen
ifneq ($(filter-out $(UNLOCKED_GOALS),$(or $(MAKECMDGOALS),all)),)
ifeq ($(findstring n,$(firstword -$(MAKEFLAGS))),)
ifeq ($(filter %:$(AZOS_OUT),$(AZOS_OUT_HELD)),)
AZOS_OUT_HELD := $(shell AZOS_OUT="$(AZOS_OUT)" python3 "$(dir $(lastword $(MAKEFILE_LIST)))../tools/gate/gate_out.py" hold $$PPID shared >&2 && echo "shared:$$PPID:$(AZOS_OUT)")
ifeq ($(AZOS_OUT_HELD),)
$(error $(AZOS_OUT) is in use)
endif
export AZOS_OUT_HELD
endif
endif
endif
