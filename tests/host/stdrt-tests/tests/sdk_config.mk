# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
include mk/vars.mk
include mk/userspace.mk

probe: $(SDK_KEY_x86_64)

# The SDK's own prerequisites, without its build.
$(SDK_KEY_x86_64):
	@touch $@
	@echo rebuilt

$(SYSIMG_MODE):
	@mkdir -p $(@D)
	@[ -f $@ ] || touch $@
