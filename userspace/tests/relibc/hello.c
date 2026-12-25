/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
#include <limits.h>
#include <stdio.h>
#include <unistd.h>

#if defined(PAGE_SIZE) || defined(PAGESIZE)
#error "limits.h names a page size: it varies with the kernel, sysconf has it"
#endif

// Exercise relibc startup end to end, including entry, TLS, allocation and console stdio.
int main(int argc, char **argv)
{
    printf("Hello from C on AzOS (relibc), argc=%d\n", argc);
    for (int i = 0; i < argc; i++)
        printf("  argv[%d] = %s\n", i, argv[i]);
    printf("  page size: sysconf %ld, getpagesize %d\n", sysconf(_SC_PAGE_SIZE), getpagesize());
    return 0;
}
