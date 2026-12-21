// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static int do_random(void)
{
    unsigned char first[32] = {0}, second[32] = {0};
    ssize_t n = getrandom(first, sizeof first, 0);
    if (n < 0) { perror("random: getrandom"); return 1; }
    if (n != (ssize_t)sizeof first) { fprintf(stderr, "random: short read (%zd)\n", n); return 1; }
    if (getentropy(second, sizeof second) < 0) { perror("random: getentropy"); return 1; }
    if (memcmp(first, second, sizeof first) == 0) { fputs("random: repeated draw\n", stderr); return 1; }
    if (getrandom(NULL, 0, GRND_NONBLOCK) != 0) { perror("random: empty probe"); return 1; }
    errno = 0;
    if (getrandom(first, 1, GRND_RANDOM | GRND_INSECURE) != -1 || errno != EINVAL) {
        fputs("random: invalid flags must set EINVAL\n", stderr);
        return 1;
    }
    puts("random: getrandom, getentropy and EINVAL ok");
    return 0;
}
