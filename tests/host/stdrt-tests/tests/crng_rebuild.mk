# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
include mk/vars.mk
include mk/userspace.mk

images := $(sort $(RV_USER_ELFS) $(AARCH64_USER_ELFS) $(IMAGE_ELF_PATHS_X86_64) \
                 $(LXRT_ELF) $(LXRT_ELF_AARCH64) $(LXRT_ELF_X86_64) \
                 $(TLSPROBE_ELF) $(TLSPROBE_ELF_AARCH64) $(TLSPROBE_ELF_X86_64))
probe: $(images)

# Keep the real prerequisites and replace only the expensive link and SDK recipes.
$(images) $(SDK_KEY_riscv64) $(SDK_KEY_aarch64) $(SDK_KEY_x86_64):
	@mkdir -p $(@D)
	@touch $@
	@echo rebuilt $(patsubst $(AZOS_OUT)/%,%,$@)

# The key and configuration stamps keep their prerequisites; no key is chosen here.
$(foreach e,$(PKGD_ELF) $(PKGD_ELF_AARCH64) $(PKGD_ELF_X86_64) $(PKGD_ELF_BOARD) $(MLSRV_ELF) $(MLSRV_ELF_AARCH64) \
            $(MLSRV_ELF_X86_64) $(MLSRV_ELF_BOARD),$(e).choice) $(BOARD_KCONFIG) \
$(SDK_INPUTS_riscv64) $(SDK_INPUTS_aarch64) $(SDK_INPUTS_x86_64):
	@mkdir -p $(@D)
	@[ -f $@ ] || touch $@

$(SYSIMG_MODE):
	@mkdir -p $(@D)
	@touch $@
