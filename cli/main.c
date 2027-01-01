/*
 * sshm - stream data between processes over a shared memory channel.
 *
 * Stream format: each message is a chunk of data, and an empty message marks
 * the end. The receiver closes the channel once everything is written, which
 * is how the sender knows that the transfer succeeded.
 */
#define _GNU_SOURCE
#include "cli.h"
#include "sshm.h"

#include <errno.h>
#include <getopt.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define CHUNK_SIZE ((size_t)64 << 10)
#define MAX_USERS 64

static const char usage_text[] =
    "Usage:\n"
    "  sshm recv [options] ADDRESS   wait for a sender, write its data to stdout\n"
    "  sshm send [options] ADDRESS   send stdin to a waiting receiver\n"
    "  sshm check                    test that this kernel enforces the protections\n"
    "  sshm bench                    compare speed with sockets and pipes\n"
    "\n"
    "ADDRESS is a name such as 'backup', or a socket path containing '/'.\n"
    "\n"
    "Options:\n"
    "  -u, --user USER        accept a peer running as USER (name or ID) instead\n"
    "                         of yourself; repeat to accept several\n"
    "  -w, --wait SECONDS     how long to wait for the peer (recv: forever,\n"
    "                         send: 0)\n"
    "  -H, --hardened         keep the data out of swap, crash dumps and reach of\n"
    "                         your other programs; each side chooses for itself\n"
    "  -h, --help             show this help\n"
    "  -V, --version          show the version\n";

struct arguments {
    const char *address;
    uid_t users[MAX_USERS];
    size_t user_count;
    int wait_ms; /* -1 if not given */
    bool hardened;
};

static void complain(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    fputs("sshm: ", stderr);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
}

static int usage_error(void)
{
    fputs("Try 'sshm --help'.\n", stderr);
    return EXIT_USAGE;
}

static bool parse_number(const char *text, unsigned long max, unsigned long *out)
{
    if (text[0] < '0' || text[0] > '9')
        return false;
    char *end;
    errno = 0;
    *out = strtoul(text, &end, 10);
    return errno == 0 && *end == '\0' && *out <= max;
}

static bool parse_user(const char *text, uid_t *out)
{
    const struct passwd *entry = getpwnam(text);
    unsigned long id;
    if (entry)
        *out = entry->pw_uid;
    else if (parse_number(text, (uid_t)-2, &id))
        *out = (uid_t)id;
    else
        return false;
    return true;
}

static int parse_arguments(int argc, char **argv, struct arguments *args)
{
    static const struct option options[] = {
        {"user", required_argument, NULL, 'u'},
        {"wait", required_argument, NULL, 'w'},
        {"hardened", no_argument, NULL, 'H'},
        {NULL, 0, NULL, 0},
    };
    *args = (struct arguments){.wait_ms = -1};

    int option;
    while ((option = getopt_long(argc, argv, "u:w:H", options, NULL)) != -1) {
        unsigned long seconds;
        switch (option) {
        case 'u':
            if (args->user_count == MAX_USERS) {
                complain("at most %d users are supported", MAX_USERS);
                return usage_error();
            }
            if (!parse_user(optarg, &args->users[args->user_count])) {
                complain("unknown user '%s'", optarg);
                return usage_error();
            }
            args->user_count++;
            break;
        case 'w':
            if (!parse_number(optarg, 1000000, &seconds)) {
                complain("invalid number of seconds '%s'", optarg);
                return usage_error();
            }
            args->wait_ms = (int)seconds * 1000;
            break;
        case 'H': args->hardened = true; break;
        default: return usage_error();
        }
    }
    if (argc - optind != 1) {
        complain("expected exactly one address");
        return usage_error();
    }
    args->address = argv[optind];
    return EXIT_OK;
}

static sshm_options channel_options(const struct arguments *args)
{
    return (sshm_options){
        .capacity = 4 * CHUNK_SIZE,
        .allow_uids = args->users,
        .allow_uid_count = args->user_count,
        .hardened = args->hardened,
    };
}

static int64_t now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static bool write_all(int fd, const char *data, size_t size)
{
    while (size > 0) {
        ssize_t n = write(fd, data, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return false;
        data += n;
        size -= (size_t)n;
    }
    return true;
}

/* Wait for the first peer that is allowed in and speaks the protocol. */
static int accept_sender(sshm_listener *listener, int wait_ms, sshm_channel **channel)
{
    int64_t end = now_ms() + wait_ms;
    for (;;) {
        int64_t left = wait_ms < 0 ? SSHM_FOREVER : end - now_ms();
        int error = sshm_accept(listener, channel, wait_ms >= 0 && left < 0 ? 0 : (int)left);
        if (error != -EACCES && error != -EPROTO && error != -ENOBUFS)
            return error;
        complain("turned a peer away: %s", sshm_strerror(error));
    }
}

/* The library guards its own memory, but not the copy we work on. */
static bool lock_buffer(const void *buffer, size_t size)
{
    if (mlock(buffer, size) == 0)
        return true;
    complain("cannot lock memory: raise the limit (ulimit -l)");
    return false;
}

static int receive_stream(sshm_channel *channel, bool hardened)
{
    size_t size = sshm_max_incoming(channel);
    char *buffer = malloc(size);
    if (!buffer) {
        complain("out of memory");
        return EXIT_FAILED;
    }
    if (hardened && !lock_buffer(buffer, size)) {
        free(buffer);
        return EXIT_FAILED;
    }

    int status = EXIT_FAILED;
    for (;;) {
        size_t length;
        int error = sshm_recv(channel, buffer, size, &length, SSHM_FOREVER);
        if (error == -EINTR)
            continue;
        if (error && error != -EPIPE) {
            complain("transfer incomplete: %s", sshm_strerror(error));
            break;
        }
        if (error == -EPIPE || length == 0) {
            /* Closing stdout reports errors that writing may have missed. */
            if (close(STDOUT_FILENO) == 0)
                status = EXIT_OK;
            else
                complain("cannot write output: %s", strerror(errno));
            break;
        }
        if (!write_all(STDOUT_FILENO, buffer, length)) {
            complain("cannot write output: %s", strerror(errno));
            break;
        }
    }
    free(buffer);
    return status;
}

static int run_recv(const struct arguments *args)
{
    sshm_options options = channel_options(args);
    sshm_listener *listener;
    int error = sshm_listen(&listener, args->address, &options);
    if (error) {
        complain("cannot listen on '%s': %s", args->address, sshm_strerror(error));
        return EXIT_FAILED;
    }

    sshm_channel *channel;
    do {
        error = accept_sender(listener, args->wait_ms, &channel);
    } while (error == -EINTR);
    sshm_listener_close(listener);
    if (error) {
        complain("no sender on '%s': %s", args->address, sshm_strerror(error));
        return EXIT_FAILED;
    }

    int status = receive_stream(channel, args->hardened);
    /* On failure, exit without closing, so that the sender fails as well. */
    if (status == EXIT_OK)
        sshm_close(channel);
    return status;
}

/* Returns 0 once the receiver has confirmed the whole stream. */
static int send_stream(sshm_channel *channel, bool hardened)
{
    static char buffer[CHUNK_SIZE];
    if (hardened && !lock_buffer(buffer, sizeof(buffer)))
        return EXIT_FAILED;
    for (;;) {
        ssize_t n = read(STDIN_FILENO, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            complain("cannot read input: %s", strerror(errno));
            return EXIT_FAILED;
        }
        int error;
        do {
            error = sshm_send(channel, buffer, (size_t)n, SSHM_FOREVER);
        } while (error == -EINTR);
        if (error) {
            complain("transfer incomplete: %s", sshm_strerror(error));
            return EXIT_FAILED;
        }
        if (n == 0)
            break;
    }

    size_t length;
    int error;
    do {
        error = sshm_recv(channel, NULL, 0, &length, SSHM_FOREVER);
    } while (error == -EINTR);
    if (error != -EPIPE) {
        complain("transfer not confirmed: %s", sshm_strerror(error ? error : -EPROTO));
        return EXIT_FAILED;
    }
    return EXIT_OK;
}

static int run_send(const struct arguments *args)
{
    const struct timespec pause = {.tv_nsec = 20000000};
    sshm_options options = channel_options(args);
    sshm_channel *channel;
    int64_t end = now_ms() + (args->wait_ms > 0 ? args->wait_ms : 0);

    int error;
    for (;;) {
        /* The receiver answers at once unless it is busy with another peer. */
        error = sshm_connect(&channel, args->address, &options, 5000);
        bool may_appear = error == -ENOENT || error == -ECONNREFUSED || error == -EINTR;
        if (!may_appear || now_ms() >= end)
            break;
        nanosleep(&pause, NULL);
    }
    if (error) {
        complain("cannot connect to '%s': %s", args->address, sshm_strerror(error));
        return EXIT_FAILED;
    }

    int status = send_stream(channel, args->hardened);
    if (status == EXIT_OK)
        sshm_close(channel);
    return status;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fputs(usage_text, stderr);
        return EXIT_USAGE;
    }
    for (int i = 1; i < argc && strcmp(argv[i], "--") != 0; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fputs(usage_text, stdout);
            return EXIT_OK;
        }
        if (strcmp(argv[i], "-V") == 0 || strcmp(argv[i], "--version") == 0) {
            puts("sshm " SSHM_VERSION);
            return EXIT_OK;
        }
    }

    const char *command = argv[1];
    bool is_recv = strcmp(command, "recv") == 0;
    if (is_recv || strcmp(command, "send") == 0) {
        struct arguments args;
        int status = parse_arguments(argc - 1, argv + 1, &args);
        if (status != EXIT_OK)
            return status;
        return is_recv ? run_recv(&args) : run_send(&args);
    }

    bool is_check = strcmp(command, "check") == 0;
    if (is_check || strcmp(command, "bench") == 0) {
        if (argc > 2) {
            complain("'%s' takes no arguments", command);
            return usage_error();
        }
        return is_check ? run_check() : run_bench();
    }
    complain("unknown command '%s'", command);
    return usage_error();
}
