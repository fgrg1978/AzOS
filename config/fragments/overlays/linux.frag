# config/fragments/overlays/linux.frag — The Linux personality, on so the gate tests it
# Linux personality: off by default everywhere; on here so the gate tests it.
# The native console stays (the gate's sh rows need it) and the personality is beside it.
CONFIG_USERLAND_BOTH=y
CONFIG_PERSONALITY_LINUX=y
