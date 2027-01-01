/* Creating our own shared region and safely mapping the peer's. */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

/*
 * With these seals nobody can resize the memory, punch holes in it, or create
 * another writable mapping. The mapping made before sealing stays writable.
 */
#define REQUIRED_SEALS (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE)

static size_t region_size(uint64_t capacity)
{
    return REGION_HEADER_SIZE + (size_t)capacity;
}

bool capacity_is_valid(uint64_t capacity)
{
    return capacity >= SSHM_MIN_CAPACITY && capacity <= SSHM_MAX_CAPACITY &&
           (capacity & (capacity - 1)) == 0;
}

static int create_memfd(void)
{
    int fd = memfd_create("sshm", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    if (fd < 0 && errno == EINVAL) /* before Linux 6.3 */
        fd = memfd_create("sshm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    return fd < 0 ? -errno : fd;
}

int region_create(uint64_t capacity, struct region **out, int *out_fd)
{
    size_t size = region_size(capacity);
    int fd = create_memfd();
    if (fd < 0)
        return fd;

    /* Allocate up front: running out of memory must fail here, not as a
     * SIGBUS in the middle of a send. */
    int failed;
    do {
        failed = fallocate(fd, 0, 0, (off_t)size);
    } while (failed && errno == EINTR);
    if (failed) {
        int error = -errno;
        close(fd);
        return error;
    }

    void *memory = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (memory == MAP_FAILED) {
        int error = -errno;
        close(fd);
        return error;
    }

    if (fcntl(fd, F_ADD_SEALS, REQUIRED_SEALS) != 0) {
        /* EINVAL means the kernel does not know F_SEAL_FUTURE_WRITE. */
        int error = errno == EINVAL ? -ENOSYS : -errno;
        munmap(memory, size);
        close(fd);
        return error;
    }

    *out = memory;
    *out_fd = fd;
    return 0;
}

/*
 * Check that reading this descriptor's memory can never fault. The seals come
 * first, because only they make the later answers permanent.
 */
static bool peer_memory_is_safe(int fd, size_t size)
{
    int seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0 || (seals & REQUIRED_SEALS) != REQUIRED_SEALS)
        return false;

    /* Excludes huge pages, which can fault when their pool runs out. */
    struct statfs fs;
    if (fstatfs(fd, &fs) != 0 || fs.f_type != TMPFS_MAGIC)
        return false;

    /* Every page must already be allocated. st_blocks counts 512-byte units. */
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_size == (off_t)size && (uint64_t)st.st_blocks * 512 >= size;
}

int region_map_peer(int fd, uint64_t capacity, const struct region **out)
{
    if (!capacity_is_valid(capacity))
        return -EPROTO;
    size_t size = region_size(capacity);
    if (!peer_memory_is_safe(fd, size))
        return -EPROTO;

    void *memory = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    if (memory == MAP_FAILED)
        return -errno;
    *out = memory;
    return 0;
}

void region_unmap(const struct region *region, uint64_t capacity)
{
    if (region)
        munmap((void *)region, region_size(capacity));
}
