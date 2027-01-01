/* Behaviour between two honest peers. */
#define _GNU_SOURCE
#include "support.h"

#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/uio.h>

static unsigned char pattern(uint32_t message, size_t index)
{
    return (unsigned char)(message * 31 + index * 7 + (index >> 8));
}

static void fill(unsigned char *data, size_t size, uint32_t message)
{
    for (size_t i = 0; i < size; i++)
        data[i] = pattern(message, i);
}

static void check_filled(const unsigned char *data, size_t size, uint32_t message)
{
    for (size_t i = 0; i < size; i++) {
        if (data[i] != pattern(message, i))
            test_fail(__FILE__, __LINE__, "message content differs");
    }
}

/* Every size, at ever-changing offsets, so that every way to wrap is covered. */
static void every_size_round_trips(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, SSHM_MIN_CAPACITY);
    size_t max = sshm_max_message(a);
    CHECK_EQ(max, SSHM_MIN_CAPACITY / 2 - 4);
    CHECK_EQ(sshm_max_incoming(b), max);

    unsigned char sent[SSHM_MIN_CAPACITY], received[SSHM_MIN_CAPACITY];
    for (size_t size = 0; size <= max; size++) {
        /* Exact-size heap buffers let the sanitizer catch any overrun. */
        unsigned char *exact = malloc(size ? size : 1);
        size_t length = 999;
        fill(sent, size, (uint32_t)size);
        CHECK_EQ(sshm_send(a, sent, size, 0), 0);
        CHECK_EQ(sshm_recv(b, exact, size, &length, 0), 0);
        CHECK_EQ(length, size);
        check_filled(exact, size, (uint32_t)size);
        free(exact);

        CHECK_EQ(sshm_send(b, sent, size, 0), 0);
        CHECK_EQ(sshm_recv(a, received, sizeof(received), &length, 0), 0);
        CHECK_EQ(length, size);
    }
    sshm_close(a);
    sshm_close(b);
}

static void oversized_message_is_refused(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, SSHM_MIN_CAPACITY);
    unsigned char data[SSHM_MIN_CAPACITY] = {0};
    size_t length;
    CHECK_EQ(sshm_send(a, data, sshm_max_message(a) + 1, 0), -EMSGSIZE);
    CHECK_EQ(sshm_send(a, data, SIZE_MAX, 0), -EMSGSIZE);
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, 0), -ETIMEDOUT);
    sshm_close(a);
    sshm_close(b);
}

static void small_buffer_keeps_message(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, 0);
    unsigned char sent[100], received[100];
    memset(received, 0xee, sizeof(received));
    size_t length;
    fill(sent, sizeof(sent), 1);
    CHECK_EQ(sshm_send(a, sent, sizeof(sent), 0), 0);
    CHECK_EQ(sshm_recv(b, received, 99, &length, 0), -EMSGSIZE);
    CHECK_EQ(length, 100);
    CHECK_EQ(received[0], 0xee);
    CHECK_EQ(sshm_recv(b, NULL, 0, &length, 0), -EMSGSIZE);
    CHECK_EQ(sshm_recv(b, received, 100, &length, 0), 0);
    check_filled(received, 100, 1);
    sshm_close(a);
    sshm_close(b);
}

static void full_buffer_times_out_and_recovers(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, SSHM_MIN_CAPACITY);
    unsigned char data[60] = {0};
    size_t length;
    int sent = 0, received = 0;
    while (sshm_send(a, data, sizeof(data), 0) == 0)
        sent++;
    CHECK_EQ(sent, SSHM_MIN_CAPACITY / 64);

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    CHECK_EQ(sshm_send(a, data, sizeof(data), 50), -ETIMEDOUT);
    CHECK(elapsed_ms(&start) >= 49);
    CHECK_EQ(sshm_poll(a, SSHM_WRITABLE, 0), 0);

    while (sshm_recv(b, data, sizeof(data), &length, 0) == 0)
        received++;
    CHECK_EQ(received, sent);
    CHECK_EQ(sshm_poll(a, SSHM_READABLE | SSHM_WRITABLE, 0), SSHM_WRITABLE);
    CHECK_EQ(sshm_send(a, data, sizeof(data), 0), 0);
    sshm_close(a);
    sshm_close(b);
}

static void close_delivers_queued_messages(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, 0);
    char data[8];
    size_t length;
    CHECK_EQ(sshm_send(a, "one", 3, 0), 0);
    CHECK_EQ(sshm_send(a, "two", 3, 0), 0);
    sshm_close(a);
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, SSHM_FOREVER), 0);
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, SSHM_FOREVER), 0);
    CHECK(memcmp(data, "two", 3) == 0);
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, SSHM_FOREVER), -EPIPE);
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, 0), -EPIPE);
    CHECK_EQ(sshm_send(b, "x", 1, 0), -EPIPE);
    CHECK_EQ(sshm_poll(b, SSHM_READABLE | SSHM_WRITABLE, SSHM_FOREVER),
             SSHM_READABLE | SSHM_WRITABLE);
    sshm_close(b);
}

static void crash_is_told_apart_from_close(void)
{
    int pair[2];
    make_socketpair(pair);
    pid_t child = fork();
    sshm_channel *ch;
    if (child == 0) {
        close(pair[0]);
        CHECK_EQ(sshm_attach(&ch, pair[1], NULL, 5000), 0);
        CHECK_EQ(sshm_send(ch, "last words", 10, 0), 0);
        kill(getpid(), SIGKILL);
    }
    close(pair[1]);
    CHECK_EQ(sshm_attach(&ch, pair[0], NULL, 5000), 0);
    char data[16];
    size_t length;
    CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, SSHM_FOREVER), 0);
    CHECK_EQ(length, 10);
    CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, SSHM_FOREVER), -ECONNRESET);
    CHECK_EQ(sshm_send(ch, "x", 1, 0), -ECONNRESET);
    sshm_close(ch);
    wait_for_exit(child, SIGKILL);
}

/* A writer blocked on a full buffer must notice that its reader died. */
static void blocked_sender_notices_crash(void)
{
    int pair[2];
    make_socketpair(pair);
    pid_t child = fork();
    sshm_channel *ch;
    if (child == 0) {
        close(pair[0]);
        CHECK_EQ(sshm_attach(&ch, pair[1], NULL, 5000), 0);
        usleep(100000);
        kill(getpid(), SIGKILL);
    }
    close(pair[1]);
    CHECK_EQ(sshm_attach(&ch, pair[0], NULL, 5000), 0);
    char data[4096] = {0};
    int error;
    while ((error = sshm_send(ch, data, sizeof(data), SSHM_FOREVER)) == 0)
        ;
    CHECK_EQ(error, -ECONNRESET);
    sshm_close(ch);
    wait_for_exit(child, SIGKILL);
}

static void on_signal(int number)
{
    (void)number;
}

static void signal_interrupts_wait(void)
{
    struct sigaction action = {.sa_handler = on_signal};
    sigaction(SIGUSR1, &action, NULL);
    sshm_channel *a, *b;
    open_pair(&a, &b, 0);
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0) {
        for (int i = 0; i < 20; i++) {
            usleep(20000);
            kill(parent, SIGUSR1);
        }
        _exit(0);
    }
    char data[4];
    size_t length;
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, SSHM_FOREVER), -EINTR);
    signal(SIGUSR1, SIG_IGN);
    CHECK_EQ(sshm_send(a, "ok", 2, 0), 0);
    CHECK_EQ(sshm_recv(b, data, sizeof(data), &length, 1000), 0);
    sshm_close(a);
    sshm_close(b);
    wait_for_exit(child, 0);
}

/* Blocking in both directions at once: this hangs if a wakeup is ever lost. */
#define PING_PONGS 50000

static void *echo_thread(void *argument)
{
    sshm_channel *ch = argument;
    unsigned char data[SSHM_MIN_CAPACITY];
    size_t length;
    int error;
    while ((error = sshm_recv(ch, data, sizeof(data), &length, SSHM_FOREVER)) == 0)
        CHECK_EQ(sshm_send(ch, data, length, SSHM_FOREVER), 0);
    CHECK_EQ(error, -EPIPE);
    sshm_close(ch);
    return NULL;
}

static void no_wakeup_is_lost_in_ping_pong(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, SSHM_MIN_CAPACITY);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, echo_thread, b) == 0);
    for (uint32_t i = 0; i < PING_PONGS; i++) {
        uint32_t reply = 0;
        size_t length;
        CHECK_EQ(sshm_send(a, &i, sizeof(i), SSHM_FOREVER), 0);
        CHECK_EQ(sshm_recv(a, &reply, sizeof(reply), &length, SSHM_FOREVER), 0);
        CHECK_EQ(reply, i);
    }
    sshm_close(a);
    pthread_join(thread, NULL);
}

/*
 * The echo thread never sleeps, so its replies land right when the other side is
 * about to. Varying delays move the reply across that window.
 */
static void *busy_echo_thread(void *argument)
{
    sshm_channel *ch = argument;
    uint32_t value;
    size_t length;
    int error;
    do {
        error = sshm_recv(ch, &value, sizeof(value), &length, 0);
        if (error == 0) {
            for (volatile uint32_t spin = 0; spin < value % 512; spin++)
                ;
            CHECK_EQ(sshm_send(ch, &value, sizeof(value), SSHM_FOREVER), 0);
        }
    } while (error == 0 || error == -ETIMEDOUT);
    CHECK_EQ(error, -EPIPE);
    sshm_close(ch);
    return NULL;
}

static void no_wakeup_is_lost_while_falling_asleep(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, SSHM_MIN_CAPACITY);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, busy_echo_thread, b) == 0);
    for (uint32_t i = 0; i < 200000; i++) {
        uint32_t reply;
        size_t length;
        CHECK_EQ(sshm_send(a, &i, sizeof(i), SSHM_FOREVER), 0);
        CHECK_EQ(sshm_recv(a, &reply, sizeof(reply), &length, 5000), 0);
        CHECK_EQ(reply, i);
    }
    sshm_close(a);
    pthread_join(thread, NULL);
}

/*
 * Both processes send and receive at full speed through tiny buffers, sleeping
 * on the descriptor as an event loop would.
 */
#define DUPLEX_MESSAGES 200000

static void run_duplex(sshm_channel *ch)
{
    unsigned char data[SSHM_MIN_CAPACITY];
    uint32_t sent = 0, received = 0;
    while (sent < DUPLEX_MESSAGES || received < DUPLEX_MESSAGES) {
        size_t length, size = (size_t)(sent * 37u) % (sshm_max_message(ch) + 1);
        int error = 0;
        fill(data, size, sent);
        while (sent < DUPLEX_MESSAGES && (error = sshm_send(ch, data, size, 0)) == 0) {
            sent++;
            size = (size_t)(sent * 37u) % (sshm_max_message(ch) + 1);
            fill(data, size, sent);
        }
        CHECK(error == 0 || error == -ETIMEDOUT);
        error = 0;
        while (received < DUPLEX_MESSAGES &&
               (error = sshm_recv(ch, data, sizeof(data), &length, 0)) == 0) {
            CHECK_EQ(length, (received * 37u) % (sshm_max_incoming(ch) + 1));
            check_filled(data, length, received);
            received++;
        }
        CHECK(error == 0 || error == -ETIMEDOUT);

        int events = (sent < DUPLEX_MESSAGES ? SSHM_WRITABLE : 0) |
                     (received < DUPLEX_MESSAGES ? SSHM_READABLE : 0);
        if (events && sshm_poll(ch, events, 0) == 0) {
            struct pollfd pfd = {.fd = sshm_fd(ch), .events = POLLIN};
            CHECK_EQ(poll(&pfd, 1, 10000), 1);
        }
    }
    sshm_close(ch);
}

static void event_loops_exchange_everything(void)
{
    sshm_options options = {.capacity = SSHM_MIN_CAPACITY};
    int pair[2];
    make_socketpair(pair);
    pid_t child = fork();
    int mine = child == 0;
    close(pair[!mine]);
    sshm_channel *ch;
    CHECK_EQ(sshm_attach(&ch, pair[mine], &options, 5000), 0);
    run_duplex(ch);
    if (child == 0)
        _exit(0);
    wait_for_exit(child, 0);
}

static void capacities_may_differ(void)
{
    sshm_options small = {.capacity = 1}, large = {.capacity = SSHM_MAX_CAPACITY};
    int pair[2];
    make_socketpair(pair);
    struct attach_job job = {.fd = pair[1], .options = &large};
    pthread_t thread;
    sshm_channel *a;
    CHECK(pthread_create(&thread, NULL, attach_thread, &job) == 0);
    CHECK_EQ(sshm_attach(&a, pair[0], &small, 5000), 0);
    pthread_join(thread, NULL);
    CHECK_EQ(job.error, 0);
    CHECK_EQ(sshm_max_message(a), SSHM_MIN_CAPACITY / 2 - 4);
    CHECK_EQ(sshm_max_incoming(a), SSHM_MAX_CAPACITY / 2 - 4);

    size_t size = sshm_max_incoming(a), length;
    unsigned char *data = malloc(size);
    fill(data, size, 3);
    CHECK_EQ(sshm_send(job.channel, data, size, 0), 0);
    memset(data, 0, size);
    CHECK_EQ(sshm_recv(a, data, size, &length, 0), 0);
    CHECK_EQ(length, size);
    check_filled(data, size, 3);
    free(data);
    sshm_close(a);
    sshm_close(job.channel);
}

static void invalid_arguments_are_refused(void)
{
    sshm_channel *a, *b, *unused;
    sshm_options huge = {.capacity = SSHM_MAX_CAPACITY + 1};
    sshm_options no_list = {.allow_uid_count = 1};
    size_t length;
    char byte;
    int pair[2];

    CHECK_EQ(sshm_attach(&unused, -1, NULL, 0), -EBADF);
    CHECK_EQ(sshm_attach(&unused, open("/dev/null", O_RDONLY), NULL, 0), -ENOTSOCK);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK_EQ(sshm_attach(&unused, pair[0], NULL, 0), -EINVAL);
    close(pair[1]);
    make_socketpair(pair);
    CHECK_EQ(sshm_attach(&unused, pair[0], &huge, 0), -EINVAL);
    CHECK_EQ(sshm_attach(&unused, pair[1], &no_list, 0), -EINVAL);

    open_pair(&a, &b, 0);
    CHECK_EQ(sshm_send(NULL, "x", 1, 0), -EINVAL);
    CHECK_EQ(sshm_send(a, NULL, 1, 0), -EINVAL);
    CHECK_EQ(sshm_recv(a, NULL, 1, &length, 0), -EINVAL);
    CHECK_EQ(sshm_recv(a, &byte, 1, NULL, 0), -EINVAL);
    CHECK_EQ(sshm_poll(a, 0, 0), -EINVAL);
    CHECK_EQ(sshm_poll(a, 4, 0), -EINVAL);
    CHECK_EQ(sshm_send(a, NULL, 0, 0), 0);
    CHECK_EQ(sshm_peer(a).uid, geteuid());
    sshm_close(a);
    sshm_close(b);
    sshm_close(NULL);
    sshm_listener_close(NULL);
}

static void nothing_is_leaked(void)
{
    sshm_channel *a, *b;
    open_pair(&a, &b, 0);
    sshm_close(a);
    sshm_close(b);
    int before = count_open_fds();
    for (int i = 0; i < 50; i++) {
        open_pair(&a, &b, 0);
        sshm_close(a);
        sshm_close(b);
    }
    CHECK_EQ(count_open_fds(), before);
}

/* How many of our shared memory mappings have both of these /proc flags. */
static int count_regions_with(const char *flag_a, const char *flag_b)
{
    FILE *maps = fopen("/proc/self/smaps", "r");
    CHECK(maps != NULL);
    char line[512];
    bool ours = false;
    int count = 0;
    while (fgets(line, sizeof(line), maps)) {
        if (strstr(line, "/memfd:sshm"))
            ours = true;
        if (strncmp(line, "VmFlags:", 8) == 0) {
            count += ours && strstr(line, flag_a) && strstr(line, flag_b);
            ours = false;
        }
    }
    fclose(maps);
    return count;
}

static void hardening_guards_memory(void)
{
    static char secret[] = "secret";
    for (int hardened = 0; hardened <= 1; hardened++) {
        sshm_options options = {.capacity = SSHM_MIN_CAPACITY, .hardened = hardened};
        int pair[2];
        make_socketpair(pair);
        pid_t child = fork();
        sshm_channel *ch;
        char byte;
        size_t length;
        if (child == 0) {
            close(pair[0]);
            CHECK_EQ(sshm_attach(&ch, pair[1], &options, 5000), 0);
            CHECK_EQ(prctl(PR_GET_DUMPABLE), !hardened);
            CHECK_EQ(count_regions_with("", ""), 2);
            CHECK_EQ(count_regions_with(MLOCK_WORKS ? " lo" : "", " dd"), hardened ? 2 : 0);
            CHECK_EQ(sshm_send(ch, "", 0, 0), 0);
            CHECK_EQ(sshm_recv(ch, &byte, 1, &length, 5000), -EPIPE);
            _exit(0);
        }
        close(pair[1]);
        CHECK_EQ(sshm_attach(&ch, pair[0], NULL, 5000), 0);
        CHECK_EQ(sshm_recv(ch, &byte, 1, &length, 5000), 0);
        char stolen[sizeof(secret)];
        struct iovec local = {stolen, sizeof(stolen)}, remote = {secret, sizeof(secret)};
        bool readable = process_vm_readv(child, &local, 1, &remote, 1, 0) > 0;
        if (geteuid() != 0) /* root may read everything */
            CHECK_EQ(readable, !hardened);
        sshm_close(ch);
        wait_for_exit(child, 0);
    }
}

/* If the memory cannot be locked, we must be told, not silently left exposed. */
static void hardening_fails_loudly(void)
{
    if (geteuid() == 0 || !MLOCK_WORKS) {
        fprintf(stderr, "    skipped: no memory limit for root or under the sanitizer\n");
        return;
    }
    static const struct {
        rlim_t limit;
        int expected;
    } cases[] = {{0, -EPERM}, {4096, -EPERM}, {16384, -ENOBUFS}, {1 << 20, 0}};
    sshm_options hardened = {.capacity = SSHM_MIN_CAPACITY, .hardened = 1};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int before = count_open_fds(), pair[2];
        make_socketpair(pair);
        struct attach_job job = {.fd = pair[1]};
        pthread_t thread;
        sshm_channel *ch;
        struct rlimit limit = {cases[i].limit, 1 << 20};
        CHECK(setrlimit(RLIMIT_MEMLOCK, &limit) == 0);
        CHECK(pthread_create(&thread, NULL, attach_thread, &job) == 0);
        CHECK_EQ(sshm_attach(&ch, pair[0], &hardened, 5000), cases[i].expected);
        pthread_join(thread, NULL);
        if (!cases[i].expected)
            sshm_close(ch);
        if (!job.error)
            sshm_close(job.channel);
        CHECK_EQ(count_open_fds(), before);
    }
    CHECK_EQ(count_regions_with("", ""), 0);
    prctl(PR_SET_DUMPABLE, 1); /* the leak checker needs to inspect us */
}

int main(void)
{
    static const struct test tests[] = {
        TEST(every_size_round_trips),          TEST(oversized_message_is_refused),
        TEST(small_buffer_keeps_message),      TEST(full_buffer_times_out_and_recovers),
        TEST(close_delivers_queued_messages),  TEST(crash_is_told_apart_from_close),
        TEST(blocked_sender_notices_crash),    TEST(signal_interrupts_wait),
        TEST(no_wakeup_is_lost_in_ping_pong),  TEST(no_wakeup_is_lost_while_falling_asleep),
        TEST(event_loops_exchange_everything), TEST(capacities_may_differ),
        TEST(invalid_arguments_are_refused),   TEST(nothing_is_leaked),
        TEST(hardening_guards_memory),         TEST(hardening_fails_loudly),
    };
    return RUN_TESTS(tests);
}
