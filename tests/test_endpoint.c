/* Listening, connecting, and who is let in. */
#define _GNU_SOURCE
#include "support.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/un.h>

static char directory[] = "/tmp/sshm-test-XXXXXX";
static char path[64];
static char lock_path[80];

static void set_up(void)
{
    strcpy(directory, "/tmp/sshm-test-XXXXXX");
    CHECK(mkdtemp(directory) != NULL);
    snprintf(path, sizeof(path), "%s/s", directory);
    snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
}

static void tear_down(void)
{
    /* Fails if a test left anything behind. */
    CHECK(rmdir(directory) == 0);
}

static pid_t spawn_client(const sshm_options *options, int expected)
{
    pid_t child = fork();
    if (child != 0)
        return child;
    sshm_channel *ch;
    CHECK_EQ(sshm_connect(&ch, path, options, 5000), expected);
    if (!expected) {
        CHECK_EQ(sshm_send(ch, "hi", 2, 0), 0);
        sshm_close(ch);
    }
    _exit(0);
}

static void expect_greeting(sshm_listener *listener)
{
    sshm_channel *ch;
    char data[4];
    size_t length;
    CHECK_EQ(sshm_accept(listener, &ch, 5000), 0);
    CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, 5000), 0);
    CHECK_EQ(length, 2);
    sshm_close(ch);
}

static void clients_connect_one_after_another(void)
{
    set_up();
    sshm_listener *listener;
    CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK_EQ(st.st_mode & 0777, 0600);
    for (int i = 0; i < 3; i++) {
        pid_t child = spawn_client(NULL, 0);
        expect_greeting(listener);
        wait_for_exit(child, 0);
    }
    sshm_channel *ch;
    CHECK_EQ(sshm_accept(listener, &ch, 0), -ETIMEDOUT);
    CHECK_EQ(sshm_accept(listener, &ch, 30), -ETIMEDOUT);
    sshm_listener_close(listener);
    tear_down();
}

static void names_use_the_runtime_directory(void)
{
    set_up();
    setenv("XDG_RUNTIME_DIR", directory, 1);
    sshm_listener *listener;
    CHECK_EQ(sshm_listen(&listener, "demo", NULL), 0);
    char expected[80];
    snprintf(expected, sizeof(expected), "%s/demo.sshm", directory);
    CHECK(access(expected, F_OK) == 0);
    sshm_listener_close(listener);

    sshm_channel *ch;
    unsetenv("XDG_RUNTIME_DIR");
    CHECK_EQ(sshm_listen(&listener, "demo", NULL), -ENOTDIR);
    setenv("XDG_RUNTIME_DIR", "relative", 1);
    CHECK_EQ(sshm_connect(&ch, "demo", NULL, 0), -ENOTDIR);
    CHECK_EQ(sshm_connect(&ch, "", NULL, 0), -EINVAL);
    CHECK_EQ(sshm_connect(&ch, NULL, NULL, 0), -EINVAL);

    char longest[200] = "/tmp/";
    memset(longest + 5, 'a', 103); /* one byte too long for sun_path */
    CHECK_EQ(sshm_listen(&listener, longest, NULL), -ENAMETOOLONG);
    tear_down();
}

static void missing_listener_is_reported(void)
{
    set_up();
    sshm_channel *ch;
    sshm_listener *listener;
    CHECK_EQ(sshm_connect(&ch, path, NULL, 100), -ENOENT);
    CHECK_EQ(sshm_listen(&listener, "/nonexistent/s", NULL), -ENOENT);
    tear_down();
}

static void stale_socket_is_replaced(void)
{
    set_up();
    pid_t child = fork();
    sshm_listener *listener;
    if (child == 0) {
        CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
        kill(getpid(), SIGKILL);
    }
    wait_for_exit(child, SIGKILL);
    sshm_channel *ch;
    CHECK(access(path, F_OK) == 0);
    CHECK_EQ(sshm_connect(&ch, path, NULL, 100), -ECONNREFUSED);

    CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
    child = spawn_client(NULL, 0);
    expect_greeting(listener);
    wait_for_exit(child, 0);
    sshm_listener_close(listener);
    tear_down();
}

static void address_in_use_is_reported(void)
{
    set_up();
    sshm_listener *first, *second;
    CHECK_EQ(sshm_listen(&first, path, NULL), 0);
    CHECK_EQ(sshm_listen(&second, path, NULL), -EADDRINUSE);
    pid_t child = spawn_client(NULL, 0);
    expect_greeting(first); /* the failed attempt did no damage */
    wait_for_exit(child, 0);
    sshm_listener_close(first);
    tear_down();
}

static void other_files_are_never_deleted(void)
{
    set_up();
    sshm_listener *listener;
    close(open(path, O_CREAT | O_WRONLY, 0600));
    CHECK_EQ(sshm_listen(&listener, path, NULL), -EADDRINUSE);
    CHECK(unlink(path) == 0);

    CHECK(symlink("/tmp/sshm-no-such-target", path) == 0);
    CHECK_EQ(sshm_listen(&listener, path, NULL), -EADDRINUSE);
    CHECK(unlink(path) == 0);

    CHECK(symlink("/tmp/sshm-no-such-target", lock_path) == 0);
    CHECK_EQ(sshm_listen(&listener, path, NULL), -ELOOP);
    CHECK(access("/tmp/sshm-no-such-target", F_OK) != 0);
    CHECK(unlink(lock_path) == 0);

    CHECK(mkfifo(lock_path, 0600) == 0);
    CHECK_EQ(sshm_listen(&listener, path, NULL), -EADDRINUSE);
    CHECK(unlink(lock_path) == 0);
    tear_down();
}

/* Many processes fight over one address, which starts out stale each time. */
static void only_one_listener_wins(void)
{
    set_up();
    for (int round = 0; round < 50; round++) {
        int results[2], start[2];
        CHECK(pipe(results) == 0 && pipe(start) == 0);
        pid_t children[8];
        for (size_t i = 0; i < 8; i++) {
            children[i] = fork();
            if (children[i] == 0) {
                char byte;
                close(start[1]);
                CHECK(read(start[0], &byte, 1) == 0);
                sshm_listener *listener;
                int error = sshm_listen(&listener, path, NULL);
                CHECK(error == 0 || error == -EADDRINUSE);
                CHECK(write(results[1], error ? "n" : "y", 1) == 1);
                pause();
            }
        }
        close(start[0]);
        close(start[1]);
        int winners = 0;
        for (int i = 0; i < 8; i++) {
            char result;
            CHECK(read(results[0], &result, 1) == 1);
            winners += result == 'y';
        }
        CHECK_EQ(winners, 1);
        for (size_t i = 0; i < 8; i++) {
            kill(children[i], SIGKILL);
            wait_for_exit(children[i], SIGKILL);
        }
        close(results[0]);
        close(results[1]);
    }
    unlink(path);
    unlink(lock_path);
    tear_down();
}

/* Listeners come and go at full speed, and there must never be two at once. */
static void listeners_never_overlap(void)
{
    set_up();
    char marker[80];
    snprintf(marker, sizeof(marker), "%s/marker", directory);
    pid_t children[6];
    for (size_t i = 0; i < 6; i++) {
        children[i] = fork();
        if (children[i] != 0)
            continue;
        for (int round = 0; round < 5000; round++) {
            sshm_listener *listener;
            int error = sshm_listen(&listener, path, NULL);
            CHECK(error == 0 || error == -EADDRINUSE);
            if (error)
                continue;
            int fd = open(marker, O_CREAT | O_EXCL | O_WRONLY, 0600);
            CHECK(fd >= 0);
            close(fd);
            CHECK(access(path, F_OK) == 0);
            CHECK(unlink(marker) == 0);
            sshm_listener_close(listener);
        }
        _exit(0);
    }
    for (size_t i = 0; i < 6; i++)
        wait_for_exit(children[i], 0);
    tear_down();
}

static void forked_child_does_not_remove_socket(void)
{
    set_up();
    sshm_listener *listener;
    CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
    pid_t child = fork();
    if (child == 0) {
        sshm_listener_close(listener);
        _exit(0);
    }
    wait_for_exit(child, 0);
    CHECK(access(path, F_OK) == 0);
    sshm_listener_close(listener);
    tear_down();
}

static void disallowed_users_are_turned_away(void)
{
    set_up();
    uid_t other = geteuid() + 1;
    sshm_options others_only = {.allow_uids = &other, .allow_uid_count = 1};
    sshm_listener *listener;
    sshm_channel *ch;

    CHECK_EQ(sshm_listen(&listener, path, &others_only), 0);
    pid_t child = spawn_client(NULL, -ECONNREFUSED);
    CHECK_EQ(sshm_accept(listener, &ch, 5000), -EACCES);
    wait_for_exit(child, 0);
    sshm_listener_close(listener);

    /* The client is equally careful about who it talks to. */
    CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
    child = spawn_client(&others_only, -EACCES);
    CHECK_EQ(sshm_accept(listener, &ch, 5000), -EPROTO);
    wait_for_exit(child, 0);
    sshm_listener_close(listener);
    tear_down();
}

static void silent_client_delays_only_briefly(void)
{
    set_up();
    sshm_listener *listener;
    sshm_channel *ch;
    CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, path);
    int silent = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(connect(silent, (struct sockaddr *)&address, sizeof(address)) == 0);
    pid_t child = spawn_client(NULL, 0);

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    CHECK_EQ(sshm_accept(listener, &ch, SSHM_FOREVER), -EPROTO);
    CHECK(elapsed_ms(&start) < 3000);
    expect_greeting(listener);
    wait_for_exit(child, 0);
    close(silent);
    sshm_listener_close(listener);
    tear_down();
}

static void full_backlog_times_out(void)
{
    set_up();
    sshm_listener *listener;
    CHECK_EQ(sshm_listen(&listener, path, NULL), 0);
    sshm_channel *ch;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    strcpy(address.sun_path, path);
    int fds[200];
    for (int i = 0; i < 200; i++) {
        fds[i] = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        (void)!connect(fds[i], (struct sockaddr *)&address, sizeof(address));
    }
    CHECK_EQ(sshm_connect(&ch, path, NULL, 50), -ETIMEDOUT);
    for (int i = 0; i < 200; i++)
        close(fds[i]);
    sshm_listener_close(listener);
    tear_down();
}

/* Needs root, because it talks to a process that really is another user. */
#define OTHER_USER 12345

static void other_user_connects_only_if_allowed(void)
{
    if (geteuid() != 0) {
        fprintf(stderr, "    skipped: needs root\n");
        return;
    }
    set_up();
    CHECK(chmod(directory, 0755) == 0);
    uid_t root = 0, other = OTHER_USER;
    sshm_options trust_root = {.allow_uids = &root, .allow_uid_count = 1};
    sshm_options trust_other = {.allow_uids = &other, .allow_uid_count = 1};

    for (int allowed = 0; allowed <= 1; allowed++) {
        sshm_listener *listener;
        sshm_channel *ch;
        CHECK_EQ(sshm_listen(&listener, path, allowed ? &trust_other : NULL), 0);
        pid_t child = fork();
        if (child == 0) {
            CHECK(setgid(OTHER_USER) == 0 && setuid(OTHER_USER) == 0);
            CHECK_EQ(sshm_connect(&ch, path, &trust_root, 5000), allowed ? 0 : -EACCES);
            if (allowed)
                CHECK_EQ(sshm_send(ch, "hi", 2, 0), 0);
            _exit(0);
        }
        if (allowed) {
            CHECK_EQ(sshm_accept(listener, &ch, 5000), 0);
            CHECK_EQ(sshm_peer(ch).uid, OTHER_USER);
            CHECK_EQ(sshm_peer(ch).pid, child);
            char data[4];
            size_t length;
            CHECK_EQ(sshm_recv(ch, data, sizeof(data), &length, 5000), 0);
            sshm_close(ch);
        }
        wait_for_exit(child, 0);
        sshm_listener_close(listener);
    }
    tear_down();
}

int main(void)
{
    static const struct test tests[] = {
        TEST(clients_connect_one_after_another),
        TEST(names_use_the_runtime_directory),
        TEST(missing_listener_is_reported),
        TEST(stale_socket_is_replaced),
        TEST(address_in_use_is_reported),
        TEST(other_files_are_never_deleted),
        TEST(only_one_listener_wins),
        TEST(listeners_never_overlap),
        TEST(forked_child_does_not_remove_socket),
        TEST(disallowed_users_are_turned_away),
        TEST(silent_client_delays_only_briefly),
        TEST(full_backlog_times_out),
        TEST(other_user_connects_only_if_allowed),
    };
    return RUN_TESTS(tests);
}
