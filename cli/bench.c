/*
 * sshm bench - throughput and round-trip time between two processes, compared
 * with a UNIX socket and a pipe carrying the same messages.
 */
#define _GNU_SOURCE
#include "cli.h"
#include "sshm.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CAPACITY ((size_t)1 << 20)
#define STREAM_BYTES ((size_t)512 << 20)
#define MAX_MESSAGES ((size_t)1000000)
#define ROUND_TRIPS 20000
#define LARGEST ((size_t)64 << 10)

/* One end of a transport under test. */
struct link {
    sshm_channel *channel; /* NULL for sockets and pipes */
    int read_fd;
    int write_fd;
};

enum transport { SSHM, SOCKET, PIPE, TRANSPORTS };
static const char *const names[TRANSPORTS] = {"sshm", "socket", "pipe"};

static char buffer[1 << 20];

static void die(const char *what)
{
    fprintf(stderr, "sshm: benchmark failed: %s\n", what);
    _exit(EXIT_FAILED);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void put(struct link *link, size_t size)
{
    if (link->channel) {
        int error = sshm_send(link->channel, buffer, size, SSHM_FOREVER);
        if (error)
            die(sshm_strerror(error));
        return;
    }
    for (size_t done = 0; done < size;) {
        ssize_t n = write(link->write_fd, buffer + done, size - done);
        if (n <= 0)
            die("write");
        done += (size_t)n;
    }
}

static void get(struct link *link, size_t size)
{
    if (link->channel) {
        size_t length;
        int error = sshm_recv(link->channel, buffer, sizeof(buffer), &length, SSHM_FOREVER);
        if (error || length != size)
            die(sshm_strerror(error));
        return;
    }
    for (size_t done = 0; done < size;) {
        ssize_t n = read(link->read_fd, buffer + done, size - done);
        if (n <= 0)
            die("read");
        done += (size_t)n;
    }
}

static void create_ends(enum transport transport, struct link ends[2])
{
    int a[2], b[2];
    if (transport == PIPE) {
        if (pipe(a) != 0 || pipe(b) != 0)
            die("pipe");
        ends[0] = (struct link){NULL, a[0], b[1]};
        ends[1] = (struct link){NULL, b[0], a[1]};
    } else {
        if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, a) != 0)
            die("socketpair");
        ends[0] = (struct link){NULL, a[0], a[0]};
        ends[1] = (struct link){NULL, a[1], a[1]};
    }
}

static void activate(enum transport transport, struct link ends[2], int mine)
{
    close(ends[!mine].read_fd);
    if (ends[!mine].write_fd != ends[!mine].read_fd)
        close(ends[!mine].write_fd);
    if (transport != SSHM)
        return;
    sshm_options options = {.capacity = CAPACITY};
    int error = sshm_attach(&ends[mine].channel, ends[mine].read_fd, &options, 1000);
    if (error)
        die(sshm_strerror(error));
}

static void deactivate(struct link *link)
{
    if (link->channel) {
        sshm_close(link->channel);
        return;
    }
    close(link->read_fd);
    if (link->write_fd != link->read_fd)
        close(link->write_fd);
}

static size_t stream_count(size_t size)
{
    size_t count = STREAM_BYTES / size;
    return count > MAX_MESSAGES ? MAX_MESSAGES : count;
}

/* The child streams to the parent, then echoes what the parent sends. */
static void run_child(struct link *link, size_t size)
{
    size_t count = stream_count(size);
    get(link, 1);
    for (size_t i = 0; i < count; i++)
        put(link, size);
    for (int i = 0; i < ROUND_TRIPS; i++) {
        get(link, size);
        put(link, size);
    }
}

static int compare_doubles(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void measure(enum transport transport, size_t size)
{
    static double times[ROUND_TRIPS];
    struct link ends[2];
    create_ends(transport, ends);
    fflush(stdout);
    pid_t child = fork();
    if (child < 0)
        die("fork");
    if (child == 0) {
        activate(transport, ends, 1);
        run_child(&ends[1], size);
        deactivate(&ends[1]);
        _exit(EXIT_OK);
    }
    activate(transport, ends, 0);

    size_t count = stream_count(size);
    double start = now();
    put(&ends[0], 1);
    for (size_t i = 0; i < count; i++)
        get(&ends[0], size);
    double elapsed = now() - start;

    for (int i = 0; i < ROUND_TRIPS; i++) {
        double sent = now();
        put(&ends[0], size);
        get(&ends[0], size);
        times[i] = (now() - sent) * 1e6;
    }
    qsort(times, ROUND_TRIPS, sizeof(times[0]), compare_doubles);

    int status = -1;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR)
        ;
    deactivate(&ends[0]);
    if (status != 0)
        die("child process failed");

    printf("%8zu  %-7s %12.0f %10.0f %10.1f %10.1f\n", size, names[transport],
           (double)count / elapsed, (double)(count * size) / elapsed / 1e6, times[ROUND_TRIPS / 2],
           times[ROUND_TRIPS * 99 / 100]);
}

int run_bench(void)
{
    static const size_t sizes[] = {64, 1024, 16384, LARGEST};
    memset(buffer, 'x', sizeof(buffer));
    printf("%8s  %-7s %12s %10s %10s %10s\n", "bytes", "via", "messages/s", "MB/s", "p50 us",
           "p99 us");
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        for (int transport = 0; transport < TRANSPORTS; transport++)
            measure((enum transport)transport, sizes[i]);
    }
    puts("\nmessages/s and MB/s: one-way stream. p50 and p99: round trip, one at a time.");
    return EXIT_OK;
}
