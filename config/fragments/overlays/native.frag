# config/fragments/overlays/native.frag — The native userland the gate tests, no Linux personality
# The native console and tools are the USERLAND_NATIVE default. The foreign-ABI family
# (a ring-3 runtime hosts another system's calls; abitest probes it on every gate kernel)
# and the C library are not parts of the Linux personality: Kconfig turns the first on by
# default only with it, and the C library is off by default.
CONFIG_PERSONALITY_FOREIGN=y
CONFIG_RELIBC=y
