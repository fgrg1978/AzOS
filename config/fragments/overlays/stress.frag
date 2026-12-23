# config/fragments/overlays/stress.frag — Races on every CPU (the gate's `stress:` rows)
# STRESS.ELF started at boot on four CPUs, with memory for 16 of it at once.
CONFIG_LOG_LEVEL_DEBUG=y
CONFIG_RAM_SIZE=512
CONFIG_QEMU_SMP=4
CONFIG_USERSPACE_STRESS=y
CONFIG_STRESS_RUN=y
CONFIG_MAX_TASKS=128
