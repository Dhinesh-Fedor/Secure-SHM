/*
 * sshm check - attack the shared memory of a real channel and make sure that
 * the kernel stops every attempt.
 */
#define _GNU_SOURCE
#include "cli.h"
#include "sshm.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static bool report(const char *what, bool passed)
{
    printf("  %-4s  %s\n", passed ? "ok" : "FAIL", what);
    return passed;
}

static bool cannot_map_writable(int fd)
{
    void *memory = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (memory == MAP_FAILED)
        return true;
    munmap(memory, 4096);
    return false;
}

static bool cannot_upgrade_mapping(int fd)
{
    void *memory = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    if (memory == MAP_FAILED)
        return false;
    bool refused = mprotect(memory, 4096, PROT_READ | PROT_WRITE) != 0;
    munmap(memory, 4096);
    return refused;
}

static bool cannot_reopen_writable(int fd)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    int reopened = open(path, O_RDWR | O_CLOEXEC);
    if (reopened < 0)
        return true;
    bool refused = pwrite(reopened, "x", 1, 0) < 0 && cannot_map_writable(reopened);
    close(reopened);
    return refused;
}

/* Receive the memory of the channel on the other end, as its peer would. */
static int receive_memory(int socket_fd)
{
    char hello[64];
    struct iovec iov = {hello, sizeof(hello)};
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
    if (recvmsg(socket_fd, &msg, MSG_CMSG_CLOEXEC) <= 0)
        return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS)
        return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
    return fd;
}

static bool check_protections(void)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
        return report("create a channel", false);

    /* The handshake times out because nobody answers, but by then the library
     * has sent us its memory, which is what we want to attack. */
    sshm_channel *channel;
    int error = sshm_attach(&channel, pair[0], NULL, 0);
    int fd = error == -ETIMEDOUT ? receive_memory(pair[1]) : -1;
    close(pair[1]);
    if (fd < 0) {
        printf("  FAIL  create a channel: %s\n", sshm_strerror(error));
        return false;
    }

    struct stat st;
    off_t size = fstat(fd, &st) == 0 ? st.st_size : 0;
    bool ok = true;
    ok &= report("peer cannot map the memory writable", cannot_map_writable(fd));
    ok &= report("peer cannot make its mapping writable", cannot_upgrade_mapping(fd));
    ok &= report("peer cannot write through the descriptor", pwrite(fd, "x", 1, 0) < 0);
    ok &= report("peer cannot reopen the memory for writing", cannot_reopen_writable(fd));
    ok &= report("peer cannot shrink the memory", ftruncate(fd, 0) != 0);
    ok &= report("peer cannot grow the memory", ftruncate(fd, size + 4096) != 0);
    ok &= report("peer cannot punch holes in the memory",
                 fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096) != 0);
    ok &= report("peer cannot change the seals", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) != 0);
    close(fd);
    return ok;
}

static bool check_message(void)
{
    static const char text[] = "hello";
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
        return false;
    fflush(stdout);
    pid_t child = fork();
    if (child < 0)
        return false;

    sshm_channel *channel;
    if (child == 0) {
        close(pair[0]);
        int error = sshm_attach(&channel, pair[1], NULL, 1000);
        if (!error)
            error = sshm_send(channel, text, sizeof(text), 1000);
        if (!error)
            sshm_close(channel);
        _exit(error ? 1 : 0);
    }
    close(pair[1]);

    char buffer[sizeof(text)] = "";
    size_t length = 0;
    int error = sshm_attach(&channel, pair[0], NULL, 1000);
    if (!error) {
        error = sshm_recv(channel, buffer, sizeof(buffer), &length, 1000);
        sshm_close(channel);
    }
    int status = -1;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR)
        ;
    return !error && status == 0 && length == sizeof(text) && memcmp(buffer, text, length) == 0;
}

/* A hardened child holds a secret, and we try to read it. Parents may normally
 * debug their children, so this is the easiest case for an attacker. */
static bool check_hardening(void)
{
    static const char what[] = "hardened process hides its memory";
    static char secret[] = "secret";
    int pair[2];
    if (geteuid() == 0) {
        printf("  skip  %s: root can read everything\n", what);
        return true;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
        return report(what, false);
    fflush(stdout);
    pid_t child = fork();
    if (child < 0)
        return report(what, false);

    sshm_channel *channel;
    char byte;
    size_t length;
    if (child == 0) {
        sshm_options options = {.capacity = SSHM_MIN_CAPACITY, .hardened = 1};
        close(pair[0]);
        int error = sshm_attach(&channel, pair[1], &options, 1000);
        if (!error)
            error = sshm_send(channel, "", 0, 1000);
        if (!error)
            sshm_recv(channel, &byte, 1, &length, 5000); /* until the parent is done */
        _exit(error ? 1 : 0);
    }
    close(pair[1]);

    sshm_options options = {.capacity = SSHM_MIN_CAPACITY};
    int error = sshm_attach(&channel, pair[0], &options, 1000);
    bool hidden = false;
    if (!error) {
        char stolen[sizeof(secret)];
        struct iovec local = {stolen, sizeof(stolen)}, remote = {secret, sizeof(secret)};
        error = sshm_recv(channel, &byte, 1, &length, 1000);
        hidden = process_vm_readv(child, &local, 1, &remote, 1, 0) < 0 && errno == EPERM;
        sshm_close(channel);
    }
    int status = -1;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR)
        ;
    return report(what, !error && hidden && status == 0);
}

int run_check(void)
{
    puts("Checking that this system can run sshm safely:");
    bool ok = check_protections();
    ok &= report("two processes can exchange a message", check_message());
    ok &= check_hardening();
    puts(ok ? "All checks passed." : "Some checks FAILED. Do not rely on sshm on this system.");
    return ok ? EXIT_OK : EXIT_FAILED;
}
