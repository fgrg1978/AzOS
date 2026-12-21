/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
#include <stdio.h>

// Exercise relibc startup end to end, including entry, TLS, allocation and console stdio.
int main(int argc, char **argv)
{
    printf("Hello from C on AzOS (relibc), argc=%d\n", argc);
    for (int i = 0; i < argc; i++)
        printf("  argv[%d] = %s\n", i, argv[i]);
    return 0;
}
