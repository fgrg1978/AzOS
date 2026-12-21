# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# The block's words reach the stack only when the optimiser does not keep them in registers: the micro
# profile (opt-level s) does not, and opt-level 2 is the kernel's release profile, so these rows build at
# them (crypto-tests tests/crng_stack.rs). The block scrubs its own stack, so its wipe canary also turns
# the scrub off. Each level has its own target dir: a level change rebuilds every crate under it.
at_opt_level() { # <opt-level> <row function> <label> <suite> [args...]
    local -x CARGO_PROFILE_RELEASE_OPT_LEVEL="$1"
    local HOST_ROW_TARGET="$AZOS_OUT/target/host-canary/$4-opt-$1"
    shift; "$@"
}
