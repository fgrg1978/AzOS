// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Exercise module verification, token-gated executable mapping and relocations with a Linux-shaped ET_REL fixture.
// The server independently recomputes the init result to catch relocations to incorrect addresses.

typedef unsigned long u64;
typedef unsigned int u32;

// These imports must resolve through the server's exported-symbol table.
extern void lx_test_log(const char *msg);
extern u64 lx_test_mix(u64 acc, u64 v);

#define MODINFO(tag, val) \
    static const char __modinfo_##tag[] \
    __attribute__((section(".modinfo"), used, aligned(1))) = #tag "=" val

MODINFO(license, "Dual Apache/GPL");
MODINFO(vermagic, "azos-lx0");
MODINFO(name, "lxtest");

static const char banner[] = "lxtest: init running";

static u64 counter = 7;
u64 lxtest_scratch[4];                  // .bss (global: kept, and visible to the loader's symbol table)
static u64 step(u64 x);
// Keep these tables mutable so the compiler retains absolute relocations in .data.
// They exercise R_RISCV_64 or R_AARCH64_ABS64 references to .rodata and .text.
static const char *strings[] = { banner, "lxtest: second string" };
static u64 (*steps[])(u64) = { step };
static volatile u32 pick;              // .bss, read at run time: defeats folding

static __attribute__((noinline)) u64 step(u64 x)
{
    // Exercise in-function branches (B/BEQ/CBZ, R_RISCV_BRANCH when not resolved by the assembler).
    u64 acc = x;
    for (u32 i = 0; i < 5; i++) {
        if (acc & 1)
            acc = acc * 3 + 1;
        else
            acc >>= 1;
    }
    return acc;
}

u64 lxtest_init(void)
{
    lx_test_log(strings[pick]);
    u64 acc = 0x4c58;                   // "LX"
    acc = lx_test_mix(acc, counter);
    counter += 1;
    for (u32 i = 0; i < 4; i++) {
        lxtest_scratch[i] = steps[pick](acc + i);
        acc = lx_test_mix(acc, lxtest_scratch[i]);
    }
    acc = lx_test_mix(acc, (u64)strings[1][0]);
    acc = lx_test_mix(acc, counter);
    lx_test_log(strings[1]);
    return acc;
}
