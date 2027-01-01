/* Listening on, and connecting to, a socket in the filesystem. */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HANDSHAKE_TIMEOUT_MS 1000
#define BACKLOG 64
#define LOCK_SUFFIX ".lock"

struct sshm_listener {
    int fd;
    int lock_fd;
    pid_t owner; /* only the process that created the socket removes it */
    struct settings settings;
    struct sockaddr_un address;
    char lock_path[sizeof(((struct sockaddr_un *)0)->sun_path) + sizeof(LOCK_SUFFIX)];
};

static int open_socket(const char *address, struct sockaddr_un *out, int *fd)
{
    *out = (struct sockaddr_un){.sun_family = AF_UNIX};
    int error = address_resolve(address, out->sun_path, sizeof(out->sun_path));
    if (error)
        return error;
    *fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return *fd < 0 ? -errno : 0;
}

/*
 * Hold a lock next to the socket for as long as we listen. Whoever has it knows
 * that an existing socket is stale. Another listener may delete the lock file
 * as it exits, so make sure that the file we locked is still the one in place.
 */
static int take_lock(const char *path)
{
    for (;;) {
        int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
        if (fd < 0)
            return -errno;
        struct stat locked, current;
        int error = 0;
        if (fstat(fd, &locked) != 0)
            error = -errno;
        else if (!S_ISREG(locked.st_mode) || locked.st_uid != geteuid())
            error = -EADDRINUSE;
        else if (flock(fd, LOCK_EX | LOCK_NB) != 0)
            error = errno == EWOULDBLOCK ? -EADDRINUSE : -errno;
        if (!error && lstat(path, &current) == 0 && current.st_dev == locked.st_dev &&
            current.st_ino == locked.st_ino)
            return fd;
        close(fd);
        if (error)
            return error;
    }
}

static int remove_stale_socket(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return errno == ENOENT ? 0 : -errno;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid())
        return -EADDRINUSE;
    return unlink(path) == 0 || errno == ENOENT ? 0 : -errno;
}

static bool allows_others(const struct settings *settings)
{
    for (size_t i = 0; i < settings->uid_count; i++) {
        if (settings->uids[i] != geteuid())
            return true;
    }
    return false;
}

static int bind_and_listen(sshm_listener *listener)
{
    const char *path = listener->address.sun_path;
    int error = remove_stale_socket(path);
    if (error)
        return error;

    /* On Linux bind() gives the file the mode of the socket, so it is never
     * open to others, not even for a moment. */
    if (fchmod(listener->fd, 0600) != 0)
        return -errno;
    if (bind(listener->fd, (struct sockaddr *)&listener->address, sizeof(listener->address)) != 0)
        return -errno;

    /* Other users need write permission to connect. The check of the
     * connection itself is what decides who gets in. */
    if ((allows_others(&listener->settings) && chmod(path, 0666) != 0) ||
        listen(listener->fd, BACKLOG) != 0) {
        error = -errno;
        unlink(path);
        return error;
    }
    return 0;
}

SSHM_API int sshm_listen(sshm_listener **out, const char *address, const sshm_options *options)
{
    if (!out)
        return -EINVAL;
    sshm_listener *listener = calloc(1, sizeof(*listener));
    if (!listener)
        return -ENOMEM;
    listener->fd = -1;
    listener->lock_fd = -1;
    listener->owner = getpid();

    int error = settings_init(&listener->settings, options);
    if (!error)
        error = open_socket(address, &listener->address, &listener->fd);
    if (!error) {
        snprintf(listener->lock_path, sizeof(listener->lock_path), "%s" LOCK_SUFFIX,
                 listener->address.sun_path);
        listener->lock_fd = take_lock(listener->lock_path);
        error = listener->lock_fd < 0 ? listener->lock_fd : 0;
    }
    if (!error) {
        error = bind_and_listen(listener);
        if (error)
            unlink(listener->lock_path);
    }
    if (error) {
        if (listener->lock_fd >= 0)
            close(listener->lock_fd);
        if (listener->fd >= 0)
            close(listener->fd);
        settings_free(&listener->settings);
        free(listener);
        return error;
    }
    *out = listener;
    return 0;
}

static int accept_connection(sshm_listener *listener, int64_t deadline)
{
    for (;;) {
        int fd = accept4(listener->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd >= 0)
            return fd;
        if (errno == ECONNABORTED)
            continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            return -errno;
        int ready = wait_readable(listener->fd, deadline);
        if (ready <= 0)
            return ready < 0 ? ready : -ETIMEDOUT;
    }
}

SSHM_API int sshm_accept(sshm_listener *listener, sshm_channel **out, int timeout_ms)
{
    if (!listener || !out)
        return -EINVAL;
    int fd = accept_connection(listener, deadline_after(timeout_ms));
    if (fd < 0)
        return fd;
    int error = channel_open(out, fd, &listener->settings, deadline_after(HANDSHAKE_TIMEOUT_MS));
    /* -ETIMEDOUT is reserved for "nobody connected". */
    return error == -ETIMEDOUT || error == -ECONNREFUSED ? -EPROTO : error;
}

SSHM_API int sshm_listener_fd(const sshm_listener *listener)
{
    return listener ? listener->fd : -EINVAL;
}

SSHM_API void sshm_listener_close(sshm_listener *listener)
{
    if (!listener)
        return;
    if (listener->owner == getpid()) {
        unlink(listener->address.sun_path);
        unlink(listener->lock_path); /* after the socket, while still locked */
    }
    close(listener->fd);
    close(listener->lock_fd);
    settings_free(&listener->settings);
    free(listener);
}

/* A non-blocking connect() fails with EAGAIN while the backlog is full, and
 * there is nothing to poll for, so retry. */
static int connect_socket(int fd, const struct sockaddr_un *address, int64_t deadline)
{
    const struct timespec pause = {.tv_nsec = 2000000};
    while (connect(fd, (const struct sockaddr *)address, sizeof(*address)) != 0) {
        if (errno != EAGAIN)
            return -errno;
        if (deadline == 0 || deadline_after(1) >= deadline)
            return -ETIMEDOUT;
        if (nanosleep(&pause, NULL) != 0)
            return -errno;
    }
    return 0;
}

SSHM_API int sshm_connect(sshm_channel **out, const char *address, const sshm_options *options,
                          int timeout_ms)
{
    int64_t deadline = deadline_after(timeout_ms);
    struct settings settings;
    struct sockaddr_un target;
    int fd;

    if (!out)
        return -EINVAL;
    int error = settings_init(&settings, options);
    if (error)
        return error;
    error = open_socket(address, &target, &fd);
    if (!error) {
        error = connect_socket(fd, &target, deadline);
        if (error)
            close(fd);
        else
            error = channel_open(out, fd, &settings, deadline);
    }
    settings_free(&settings);
    return error;
}
