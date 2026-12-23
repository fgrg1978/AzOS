/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Fernando Rodriguez */
#include <stdio.h>

#ifndef AZOS_USER_STACK_BYTES
#error "AZOS_USER_STACK_BYTES: the stack size the build gives main (tools/build/relibc_build.sh cc)"
#endif

#define FRAME 1024
#define PAGE 4096
#ifndef DESCENT
#define DESCENT (AZOS_USER_STACK_BYTES + PAGE)
#endif

// A frame of FRAME bytes per call, and the call cannot be turned into a loop: the result needs it.
static int descend(int left)
{
    volatile char frame[FRAME];
    frame[0] = (char)left;
    frame[FRAME - 1] = (char)left;
    if (left == 0)
        return frame[0];
    return descend(left - 1) + frame[FRAME - 1];
}

// Main's stack is the size the image asked for and nothing is mapped below it: the
// first store past its end kills the task. Reaching one page past the end and
// coming back means the stack ran into another mapping.
int main(void)
{
    printf("stackguard: descending %d bytes\n", DESCENT);
    fflush(stdout);
    int r = descend(DESCENT / FRAME);
    printf("stackguard: NO FAULT (%d)\n", r);
    return 1;
}
