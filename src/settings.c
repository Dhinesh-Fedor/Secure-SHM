/* Applying the caller's options, and deciding who may be on the other end. */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* The kernel reports every user it cannot map into our user namespace as this
 * ID, so it does not identify anyone and is never accepted. */
#define OVERFLOW_UID ((uid_t)65534)

static int copy_allowed_uids(struct settings *settings, const sshm_options *options)
{
    uid_t self = geteuid();
    const uid_t *uids = &self;
    size_t count = 1;
    if (options->allow_uid_count > 0) {
        if (!options->allow_uids)
            return -EINVAL;
        uids = options->allow_uids;
        count = options->allow_uid_count;
    }

    settings->uids = calloc(count, sizeof(*uids));
    if (!settings->uids)
        return -ENOMEM;
    memcpy(settings->uids, uids, count * sizeof(*uids));
    settings->uid_count = count;
    return 0;
}

int settings_init(struct settings *settings, const sshm_options *options)
{
    static const sshm_options defaults;
    if (!options)
        options = &defaults;
    *settings = (struct settings){.capacity = SSHM_MIN_CAPACITY, .hardened = options->hardened};

    size_t wanted = options->capacity ? options->capacity : SSHM_DEFAULT_CAPACITY;
    if (wanted > SSHM_MAX_CAPACITY)
        return -EINVAL;
    while (settings->capacity < wanted)
        settings->capacity *= 2;

    int error = copy_allowed_uids(settings, options);
    if (!error && settings->hardened)
        error = harden_process();
    if (error)
        settings_free(settings);
    return error;
}

void settings_free(struct settings *settings)
{
    free(settings->uids);
    settings->uids = NULL;
    settings->uid_count = 0;
}

int settings_check_peer(const struct settings *settings, int fd, sshm_peer_info *info)
{
    struct ucred cred;
    socklen_t size = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &size) != 0)
        return -errno;

    *info = (sshm_peer_info){.pid = cred.pid, .uid = cred.uid, .gid = cred.gid};
    if (cred.uid == OVERFLOW_UID)
        return -EACCES;
    for (size_t i = 0; i < settings->uid_count; i++) {
        if (settings->uids[i] == cred.uid)
            return 0;
    }
    return -EACCES;
}
