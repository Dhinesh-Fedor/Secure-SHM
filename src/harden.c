/* Keeping messages out of swap, crash dumps and other programs' reach. */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>

/* Programs of the same user can no longer debug this process, read its memory or
 * take its descriptors, and the kernel writes no crash dump for it. */
int harden_process(void)
{
    return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 ? 0 : -errno;
}

/* Keep a region in RAM, and out of crash dumps should the program allow them
 * again. Returns -ENOMEM or -EPERM if the locked memory limit is too low. */
int harden_region(const struct region *region, uint64_t capacity)
{
    size_t size = REGION_HEADER_SIZE + (size_t)capacity;
    if (madvise((void *)region, size, MADV_DONTDUMP) != 0 || mlock(region, size) != 0)
        return -errno;
    return 0;
}
