# config/fragments/overlays/native.frag — The native userland the gate tests, no Linux personality
# The native console and tools are the USERLAND_NATIVE default. The foreign-ABI family
# (a ring-3 runtime hosts another system's calls; abitest probes it on every gate kernel)
# is not a part of the Linux personality: Kconfig turns it on by default only with it.
CONFIG_PERSONALITY_FOREIGN=y
