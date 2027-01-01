/* A malicious peer must never crash, hang or fool us. */
#define _GNU_SOURCE
#include "hostile.h"

#include <stdint.h>

#define ALL_SEALS (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | 0x0010 /* FUTURE_WRITE */)
#define REGION_SIZE (REGION_HEADER_SIZE + HOSTILE_CAPACITY)

static int make_memory(size_t size, bool allocate, int seals)
{
    int fd = memfd_create("hostile", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(fd >= 0);
    CHECK((allocate ? fallocate(fd, 0, 0, (off_t)size) : ftruncate(fd, (off_t)size)) == 0);
    CHECK(fcntl(fd, F_ADD_SEALS, seals) == 0);
    return fd;
}

/* Returns what sshm_attach() makes of this greeting. Closes fds. */
static int greet(const void *data, size_t size, int *fds, size_t fd_count)
{
    int pair[2];
    make_socketpair(pair);
    send_raw(pair[1], data, size, fds, fd_count);
    for (size_t i = 0; i < fd_count; i++)
        close(fds[i]);
    sshm_channel *ch;
    int error = sshm_attach(&ch, pair[0], NULL, 200);
    close(pair[1]);
    if (!error)
        sshm_close(ch);
    return error;
}

static int greet_with(int fd)
{
    struct hello hello = valid_hello();
    return greet(&hello, sizeof(hello), &fd, 1);
}

static void bad_greetings_are_refused(void)
{
    int before = count_open_fds();
    CHECK_EQ(greet_with(make_memory(REGION_SIZE, true, ALL_SEALS)), 0);

    struct hello hello = valid_hello();
    int fd = make_memory(REGION_SIZE, true, ALL_SEALS);
    hello.magic++;
    CHECK_EQ(greet(&hello, sizeof(hello), &fd, 1), -EPROTO);

    hello = valid_hello();
    hello.version++;
    fd = make_memory(REGION_SIZE, true, ALL_SEALS);
    CHECK_EQ(greet(&hello, sizeof(hello), &fd, 1), -EPROTO);

    hello = valid_hello();
    CHECK_EQ(greet(&hello, sizeof(hello), NULL, 0), -EPROTO);
    fd = make_memory(REGION_SIZE, true, ALL_SEALS);
    CHECK_EQ(greet(&hello, sizeof(hello) - 1, &fd, 1), -EPROTO);
    CHECK_EQ(greet("", 0, NULL, 0), -ECONNREFUSED);

    char oversized[sizeof(hello) + 1] = {0};
    memcpy(oversized, &hello, sizeof(hello));
    fd = make_memory(REGION_SIZE, true, ALL_SEALS);
    CHECK_EQ(greet(oversized, sizeof(oversized), &fd, 1), -EPROTO);

    for (size_t count = 2; count <= 8; count++) {
        int fds[8];
        for (size_t i = 0; i < count; i++)
            fds[i] = make_memory(REGION_SIZE, true, ALL_SEALS);
        CHECK_EQ(greet(&hello, sizeof(hello), fds, count), -EPROTO);
    }
    CHECK_EQ(count_open_fds(), before);
}

static void bad_capacities_are_refused(void)
{
    static const uint64_t capacities[] = {
        0,
        1,
        4095,
        4097,
        2048,
        12288,
        SSHM_MAX_CAPACITY * 2,
        UINT64_C(1) << 63,
        UINT64_MAX,
        UINT64_MAX - REGION_HEADER_SIZE + 1,
    };
    for (size_t i = 0; i < sizeof(capacities) / sizeof(capacities[0]); i++) {
        struct hello hello = valid_hello();
        hello.capacity = capacities[i];
        int fd = make_memory(REGION_SIZE, true, ALL_SEALS);
        CHECK_EQ(greet(&hello, sizeof(hello), &fd, 1), -EPROTO);
    }
}

static void unsafe_memory_is_refused(void)
{
    static const int seals[] = {F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, 0x0010};
    for (size_t i = 0; i < sizeof(seals) / sizeof(seals[0]); i++)
        CHECK_EQ(greet_with(make_memory(REGION_SIZE, true, ALL_SEALS & ~seals[i])), -EPROTO);

    CHECK_EQ(greet_with(make_memory(REGION_SIZE - 1, true, ALL_SEALS)), -EPROTO);
    CHECK_EQ(greet_with(make_memory(REGION_SIZE + 1, true, ALL_SEALS)), -EPROTO);
    CHECK_EQ(greet_with(make_memory(REGION_SIZE, false, ALL_SEALS)), -EPROTO);

    /* Things that are not sealable memory at all. */
    char path[] = "/tmp/sshm-test-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && ftruncate(fd, (off_t)REGION_SIZE) == 0);
    unlink(path);
    CHECK_EQ(greet_with(fd), -EPROTO);
    CHECK_EQ(greet_with(open("/dev/zero", O_RDWR)), -EPROTO);
    CHECK_EQ(greet_with(open("/", O_RDONLY | O_DIRECTORY)), -EPROTO);
    int pipe_fds[2];
    CHECK(pipe(pipe_fds) == 0);
    CHECK_EQ(greet_with(pipe_fds[0]), -EPROTO);
    close(pipe_fds[1]);
}

static void silent_peer_times_out(void)
{
    int pair[2];
    sshm_channel *ch;
    struct timespec start;
    make_socketpair(pair);
    clock_gettime(CLOCK_MONOTONIC, &start);
    CHECK_EQ(sshm_attach(&ch, pair[0], NULL, 100), -ETIMEDOUT);
    CHECK(elapsed_ms(&start) >= 99 && elapsed_ms(&start) < 5000);
    close(pair[1]);

    make_socketpair(pair);
    close(pair[1]);
    CHECK_EQ(sshm_attach(&ch, pair[0], NULL, 100), -ECONNREFUSED);
}

static int receive_with_tail(uint64_t tail, uint32_t length_field)
{
    struct region *region;
    int peer;
    sshm_channel *ch = open_against(&region, &peer);
    char data[HOSTILE_CAPACITY];
    size_t length;
    memcpy(region->data, &length_field, sizeof(length_field));
    atomic_store(&region->tail, tail);
    int error = sshm_recv(ch, data, sizeof(data), &length, 0);
    if (error == -EPROTO) { /* the verdict must be final */
        atomic_store(&region->tail, 0);
        CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, 0), -EPROTO);
        CHECK_EQ(sshm_send(ch, "x", 1, 0), -EPROTO);
        CHECK_EQ(sshm_poll(ch, SSHM_READABLE, 0), -EPROTO);
    }
    sshm_close(ch);
    region_unmap(region, HOSTILE_CAPACITY);
    close(peer);
    return error;
}

static void bad_tails_and_lengths_are_refused(void)
{
    CHECK_EQ(receive_with_tail(8, 4), 0);
    CHECK_EQ(receive_with_tail(HOSTILE_CAPACITY, HOSTILE_CAPACITY / 2 - 4), 0);

    CHECK_EQ(receive_with_tail(1, 0), -EPROTO);
    CHECK_EQ(receive_with_tail(4, 0), -EPROTO);
    CHECK_EQ(receive_with_tail(HOSTILE_CAPACITY + 8, 4), -EPROTO);
    CHECK_EQ(receive_with_tail(UINT64_MAX - 7, 4), -EPROTO);
    CHECK_EQ(receive_with_tail(UINT64_C(1) << 63, 4), -EPROTO);

    CHECK_EQ(receive_with_tail(8, 5), -EPROTO);
    CHECK_EQ(receive_with_tail(HOSTILE_CAPACITY, HOSTILE_CAPACITY / 2 - 3), -EPROTO);
    CHECK_EQ(receive_with_tail(HOSTILE_CAPACITY, UINT32_MAX), -EPROTO);
    CHECK_EQ(receive_with_tail(HOSTILE_CAPACITY, UINT32_MAX - 3), -EPROTO);
    CHECK_EQ(receive_with_tail(HOSTILE_CAPACITY, UINT32_C(1) << 31), -EPROTO);
}

static void tail_cannot_move_backwards(void)
{
    struct region *region;
    int peer;
    sshm_channel *ch = open_against(&region, &peer);
    char data[16];
    size_t length;
    atomic_store(&region->tail, 16); /* two empty messages */
    CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, 0), 0);
    atomic_store(&region->tail, 8);
    CHECK_EQ(sshm_poll(ch, SSHM_READABLE, 0), -EPROTO);
    sshm_close(ch);
    region_unmap(region, HOSTILE_CAPACITY);
    close(peer);
}

static void bad_acknowledgements_are_refused(void)
{
    static const uint64_t acks[] = {4, 72, 1 << 20, UINT64_MAX - 7};
    for (size_t i = 0; i < sizeof(acks) / sizeof(acks[0]); i++) {
        struct region *region;
        int peer;
        sshm_channel *ch = open_against(&region, &peer);
        char data[60] = {0};
        CHECK_EQ(sshm_send(ch, data, sizeof(data), 0), 0);
        atomic_store(&region->ack, acks[i]);
        CHECK_EQ(sshm_poll(ch, SSHM_WRITABLE, 0), -EPROTO);
        CHECK_EQ(sshm_send(ch, data, sizeof(data), 0), -EPROTO);
        sshm_close(ch);
        region_unmap(region, HOSTILE_CAPACITY);
        close(peer);
    }
}

/*
 * Another thread rewrites the cursors and every length field while we read. The
 * buffers are exactly as large as we claim, so the sanitizer sees any overrun.
 */
struct scribbler {
    struct region *region;
    _Atomic bool stop;
};

static void *scribble(void *argument)
{
    struct scribbler *job = argument;
    uint32_t random = 12345;
    while (!atomic_load(&job->stop)) {
        for (size_t i = 0; i < HOSTILE_CAPACITY; i += 8) {
            random = random * 1103515245u + 12345u;
            uint32_t value = random >> 16;
            if (value % 16 == 0)
                value = UINT32_MAX - value;
            atomic_store_explicit((_Atomic uint32_t *)(void *)(job->region->data + i), value % 64,
                                  memory_order_relaxed);
            atomic_store_explicit((_Atomic uint32_t *)(void *)(job->region->data + i), value,
                                  memory_order_relaxed);
        }
    }
    return NULL;
}

static void data_changing_during_reads_is_harmless(void)
{
    for (int round = 0; round < 300; round++) {
        struct scribbler job = {0};
        int peer;
        sshm_channel *ch = open_against(&job.region, &peer);
        pthread_t thread;
        CHECK(pthread_create(&thread, NULL, scribble, &job) == 0);
        int error = 0;
        for (int i = 0; i < 2000 && (error == 0 || error == -EMSGSIZE); i++) {
            size_t length, size = (size_t)(i % 100);
            unsigned char *exact = malloc(size + 1);
            uint64_t ack = ch->head;
            atomic_store(&job.region->tail, (ack + HOSTILE_CAPACITY) & ~UINT64_C(7));
            error = sshm_recv(ch, exact, size, &length, 0);
            if (error == 0)
                CHECK(length <= size);
            free(exact);
        }
        CHECK(error == 0 || error == -EMSGSIZE || error == -EPROTO);
        atomic_store(&job.stop, true);
        pthread_join(thread, NULL);
        sshm_close(ch);
        region_unmap(job.region, HOSTILE_CAPACITY);
        close(peer);
    }
}

static void *flood(void *argument)
{
    int fd = *(int *)argument;
    while (send(fd, "", 1, MSG_NOSIGNAL) >= 0)
        ;
    return NULL;
}

static void wakeup_flood_cannot_defeat_timeout(void)
{
    struct region *region;
    int peer;
    sshm_channel *ch = open_against(&region, &peer);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, flood, &peer) == 0);
    struct timespec start;
    char data[4];
    size_t length;
    clock_gettime(CLOCK_MONOTONIC, &start);
    CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, 200), -ETIMEDOUT);
    CHECK(elapsed_ms(&start) >= 199 && elapsed_ms(&start) < 5000);
    CHECK_EQ(sshm_poll(ch, SSHM_READABLE, 0), 0);
    sshm_close(ch);
    pthread_join(thread, NULL);
    region_unmap(region, HOSTILE_CAPACITY);
    close(peer);
}

/* A peer that never reads its socket must not block us when we wake it. */
static void unread_wakeups_do_not_block(void)
{
    struct region *region;
    int peer;
    sshm_channel *ch = open_against(&region, &peer);
    uint64_t sent = 0;
    for (uint64_t i = 1; i <= 20000; i++) {
        atomic_store(&region->rx_wait, i);
        CHECK_EQ(sshm_send(ch, "", 0, 0), 0);
        sent += 8;
        atomic_store(&region->ack, sent);
    }
    sshm_close(ch);
    region_unmap(region, HOSTILE_CAPACITY);
    close(peer);
}

static void descriptors_in_wakeups_are_discarded(void)
{
    struct region *region;
    int peer;
    sshm_channel *ch = open_against(&region, &peer);
    int before = count_open_fds();
    for (int i = 0; i < 50; i++) {
        int fds[] = {0, 1, 2};
        send_raw(peer, "", 1, fds, 3);
    }
    CHECK_EQ(sshm_poll(ch, SSHM_READABLE, 0), 0);
    CHECK_EQ(count_open_fds(), before);
    sshm_close(ch);
    region_unmap(region, HOSTILE_CAPACITY);
    close(peer);
}

int main(void)
{
    static const struct test tests[] = {
        TEST(bad_greetings_are_refused),
        TEST(bad_capacities_are_refused),
        TEST(unsafe_memory_is_refused),
        TEST(silent_peer_times_out),
        TEST(bad_tails_and_lengths_are_refused),
        TEST(tail_cannot_move_backwards),
        TEST(bad_acknowledgements_are_refused),
        TEST(data_changing_during_reads_is_harmless),
        TEST(wakeup_flood_cannot_defeat_timeout),
        TEST(unread_wakeups_do_not_block),
        TEST(descriptors_in_wakeups_are_discarded),
    };
    return RUN_TESTS(tests);
}
