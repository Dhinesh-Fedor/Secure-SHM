/*
 * Opening a channel: check who the peer is, swap regions, and accept the
 * peer's region only if it is safe to read.
 */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int send_hello(int fd, uint64_t capacity, int region_fd)
{
    struct hello hello = {HELLO_MAGIC, HELLO_VERSION, capacity};
    struct iovec iov = {&hello, sizeof(hello)};
    union {
        struct cmsghdr align;
        char bytes[CMSG_SPACE(sizeof(int))];
    } control;
    memset(&control, 0, sizeof(control));
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = control.bytes,
        .msg_controllen = sizeof(control.bytes),
    };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &region_fd, sizeof(int));

    if (sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT) >= 0)
        return 0;
    return errno == EPIPE || errno == ECONNRESET ? -ECONNREFUSED : -errno;
}

/* Return the only descriptor in the message. If there are several, close them all
 * and return -1: an honest peer sends exactly one. The control buffer has room for
 * a single header, so there is no second one to look at. */
static int take_single_fd(struct msghdr *msg)
{
    const struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS)
        return -1;

    size_t count = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    int fd = -1;
    for (size_t i = 0; i < count; i++) {
        memcpy(&fd, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
        if (count > 1)
            close(fd);
    }
    return count == 1 ? fd : -1;
}

static int receive_hello(int fd, int64_t deadline, struct hello *hello, int *region_fd)
{
    struct iovec iov = {hello, sizeof(*hello)};
    union {
        struct cmsghdr align;
        char bytes[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = control.bytes,
        .msg_controllen = sizeof(control.bytes),
    };

    int ready = wait_readable(fd, deadline);
    if (ready <= 0)
        return ready < 0 ? ready : -ETIMEDOUT;

    ssize_t size = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (size < 0)
        return errno == ECONNRESET ? -ECONNREFUSED : -errno;

    *region_fd = take_single_fd(&msg);
    bool valid = size == sizeof(*hello) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
                 *region_fd >= 0 && hello->magic == HELLO_MAGIC && hello->version == HELLO_VERSION;
    if (valid)
        return 0;

    if (*region_fd >= 0)
        close(*region_fd);
    return size == 0 ? -ECONNREFUSED : -EPROTO;
}

static int exchange_regions(sshm_channel *ch, bool hardened, int64_t deadline)
{
    int own_fd;
    int error = region_create(ch->own_capacity, &ch->own, &own_fd);
    if (error)
        return error;
    if (hardened)
        error = harden_region(ch->own, ch->own_capacity);
    if (error == -ENOMEM)
        error = -EPERM; /* tell "over the limit" from "out of memory" */
    if (!error)
        error = send_hello(ch->fd, ch->own_capacity, own_fd);
    close(own_fd);
    if (error)
        return error;

    struct hello hello;
    int peer_fd = -1;
    error = receive_hello(ch->fd, deadline, &hello, &peer_fd);
    if (error)
        return error;
    error = region_map_peer(peer_fd, hello.capacity, &ch->peer);
    close(peer_fd);
    if (error)
        return error;
    ch->peer_capacity = hello.capacity;

    /* The peer chose this size, so failing is about this peer only. */
    return hardened && harden_region(ch->peer, ch->peer_capacity) != 0 ? -ENOBUFS : 0;
}

/* Takes ownership of fd, even on failure. */
int channel_open(sshm_channel **out, int fd, const struct settings *settings, int64_t deadline)
{
    sshm_channel *ch = calloc(1, sizeof(*ch));
    if (!ch) {
        close(fd);
        return -ENOMEM;
    }
    ch->fd = fd;
    ch->own_capacity = settings->capacity;

    int error = settings_check_peer(settings, fd, &ch->info);
    if (!error)
        error = exchange_regions(ch, settings->hardened, deadline);
    if (error) {
        region_unmap(ch->own, ch->own_capacity);
        region_unmap(ch->peer, ch->peer_capacity);
        close(fd);
        free(ch);
        return error;
    }
    *out = ch;
    return 0;
}

static int check_socket_type(int fd)
{
    int domain, type;
    socklen_t size = sizeof(int);
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) != 0)
        return -errno;
    size = sizeof(int);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0)
        return -errno;
    return domain == AF_UNIX && type == SOCK_SEQPACKET ? 0 : -EINVAL;
}

SSHM_API int sshm_attach(sshm_channel **out, int fd, const sshm_options *options, int timeout_ms)
{
    int64_t deadline = deadline_after(timeout_ms);
    struct settings settings;

    if (fd < 0)
        return -EBADF;
    int error = out ? check_socket_type(fd) : -EINVAL;
    if (!error)
        error = settings_init(&settings, options);
    if (error) {
        close(fd);
        return error;
    }
    error = channel_open(out, fd, &settings, deadline);
    settings_free(&settings);
    return error;
}
