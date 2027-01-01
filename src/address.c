/* Turning a user-supplied address into a socket path. */
#include "internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int address_resolve(const char *address, char *path, size_t size)
{
    if (!address || !address[0])
        return -EINVAL;

    int length;
    if (strchr(address, '/')) {
        length = snprintf(path, size, "%s", address);
    } else {
        const char *directory = getenv("XDG_RUNTIME_DIR");
        if (!directory || directory[0] != '/')
            return -ENOTDIR;
        length = snprintf(path, size, "%s/%s.sshm", directory, address);
    }
    return length < 0 || (size_t)length >= size ? -ENAMETOOLONG : 0;
}
