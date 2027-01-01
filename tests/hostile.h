/* A peer that speaks the protocol by hand, and can therefore break it. */
#ifndef SSHM_TEST_HOSTILE_H
#define SSHM_TEST_HOSTILE_H

#include "../src/internal.h"
#include "support.h"

#include <fcntl.h>
#include <sys/mman.h>

#define HOSTILE_CAPACITY SSHM_MIN_CAPACITY

static inline void send_raw(int socket_fd, const void *data, size_t size, const int *fds,
                            size_t fd_count)
{
    struct iovec iov = {(void *)data, size};
    union {
        struct cmsghdr align;
        char bytes[CMSG_SPACE(8 * sizeof(int))];
    } control = {0};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (fd_count > 0) {
        msg.msg_control = control.bytes;
        msg.msg_controllen = (socklen_t)CMSG_SPACE(fd_count * sizeof(int));
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = (socklen_t)CMSG_LEN(fd_count * sizeof(int));
        memcpy(CMSG_DATA(cmsg), fds, fd_count * sizeof(int));
    }
    CHECK_EQ(sendmsg(socket_fd, &msg, MSG_NOSIGNAL), size);
}

static inline struct hello valid_hello(void)
{
    return (struct hello){HELLO_MAGIC, HELLO_VERSION, HOSTILE_CAPACITY};
}

/* Open a channel whose peer is `*region`, which the test controls directly. */
static inline sshm_channel *open_against(struct region **region, int *peer_socket)
{
    int pair[2], fd;
    struct hello hello = valid_hello();
    sshm_options options = {.capacity = HOSTILE_CAPACITY};
    sshm_channel *ch;
    make_socketpair(pair);
    CHECK_EQ(region_create(HOSTILE_CAPACITY, region, &fd), 0);
    send_raw(pair[1], &hello, sizeof(hello), &fd, 1);
    close(fd);
    CHECK_EQ(sshm_attach(&ch, pair[0], &options, 1000), 0);
    *peer_socket = pair[1];
    return ch;
}

#endif
