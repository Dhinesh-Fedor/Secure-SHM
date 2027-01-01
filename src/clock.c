/* Deadlines on the monotonic clock, and waiting until one. */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <time.h>

#define NS_PER_MS INT64_C(1000000)
#define NS_PER_SECOND INT64_C(1000000000)

static int64_t now_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * NS_PER_SECOND + now.tv_nsec;
}

int64_t deadline_after(int timeout_ms)
{
    if (timeout_ms < 0)
        return DEADLINE_NEVER;
    if (timeout_ms == 0)
        return 0;
    return now_ns() + timeout_ms * NS_PER_MS;
}

/* Milliseconds left, rounded up so that we never wake early and spin. */
static int remaining_ms(int64_t deadline)
{
    if (deadline == DEADLINE_NEVER)
        return -1;
    if (deadline == 0)
        return 0;
    int64_t left = deadline - now_ns();
    if (left <= 0)
        return 0;
    int64_t ms = (left + NS_PER_MS - 1) / NS_PER_MS;
    return ms > INT_MAX ? INT_MAX : (int)ms;
}

bool deadline_passed(int64_t deadline)
{
    return remaining_ms(deadline) == 0;
}

/* Returns 1 if fd is readable or hung up, 0 if the deadline passed. */
int wait_readable(int fd, int64_t deadline)
{
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int n = poll(&pfd, 1, remaining_ms(deadline));
    return n < 0 ? -errno : n;
}
