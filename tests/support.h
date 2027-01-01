/* Helpers shared by the test programs. */
#ifndef SSHM_TEST_SUPPORT_H
#define SSHM_TEST_SUPPORT_H

#include "test.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

_Noreturn static inline void test_fail(const char *file, int line, const char *what)
{
    fprintf(stderr, "    %s:%d: %s\n", file, line, what);
    _exit(1);
}

static inline void test_check_equal(const char *file, int line, const char *what, long long actual,
                                    long long expected)
{
    if (actual == expected)
        return;
    fprintf(stderr, "    %s:%d: %s is %lld, expected %lld\n", file, line, what, actual, expected);
    _exit(1);
}

static inline int run_tests(const struct test *tests, size_t count)
{
    int failures = 0;
    for (size_t i = 0; i < count; i++) {
        fflush(NULL);
        pid_t pid = fork();
        if (pid == 0) {
            const char *limit = getenv("TEST_TIMEOUT");
            alarm(limit ? (unsigned)atoi(limit) : 60);
            tests[i].run();
            exit(0); /* lets the leak checker run */
        }
        int status = -1;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
            ;
        if (status != 0)
            failures++;
        printf("  %-4s  %s", status == 0 ? "ok" : "FAIL", tests[i].name);
        if (status != 0 && WIFSIGNALED(status))
            printf(" (signal %d)", WTERMSIG(status));
        putchar('\n');
    }
    return failures ? 1 : 0;
}

static inline void make_socketpair(int pair[2])
{
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
}

/* The address sanitizer turns mlock() into a no-op. */
#if defined(__SANITIZE_ADDRESS__)
#define MLOCK_WORKS 0
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define MLOCK_WORKS 0
#endif
#endif
#ifndef MLOCK_WORKS
#define MLOCK_WORKS 1
#endif

struct attach_job {
    int fd;
    const sshm_options *options;
    sshm_channel *channel;
    int error;
};

static inline void *attach_thread(void *argument)
{
    struct attach_job *job = argument;
    job->error = sshm_attach(&job->channel, job->fd, job->options, 5000);
    return NULL;
}

/* Open both ends of a channel inside this process. */
static inline void open_pair(sshm_channel **a, sshm_channel **b, size_t capacity)
{
    sshm_options options = {.capacity = capacity};
    int pair[2];
    make_socketpair(pair);
    struct attach_job job = {.fd = pair[1], .options = &options};
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, attach_thread, &job) == 0);
    CHECK_EQ(sshm_attach(a, pair[0], &options, 5000), 0);
    pthread_join(thread, NULL);
    CHECK_EQ(job.error, 0);
    *b = job.channel;
}

static inline long elapsed_ms(const struct timespec *since)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - since->tv_sec) * 1000 + (now.tv_nsec - since->tv_nsec) / 1000000;
}

static inline void wait_for_exit(pid_t pid, int expected_status)
{
    int status = -1;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK_EQ(status, expected_status);
}

static inline int count_open_fds(void)
{
    int count = 0;
    for (int fd = 0; fd < 1024; fd++) {
        int copy = dup(fd);
        if (copy >= 0) {
            close(copy);
            count++;
        }
    }
    return count;
}

#endif
