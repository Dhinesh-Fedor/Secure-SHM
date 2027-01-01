/*
 * Serves many clients at once with epoll: every message comes back in capitals.
 *
 *   build/examples/server demo &
 *   build/examples/client demo "hello there"
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <sshm.h>
#include <stdio.h>
#include <sys/epoll.h>

#define REPLY_TIMEOUT_MS 100

static volatile sig_atomic_t stop;

static void on_signal(int number)
{
    (void)number;
    stop = 1;
}

/* Answer everything that is queued. Returns an error once the client is done. */
static int serve(sshm_channel *client)
{
    static char message[SSHM_DEFAULT_CAPACITY / 2];
    do {
        size_t length;
        int error;
        while ((error = sshm_recv(client, message, sizeof(message), &length, 0)) == 0) {
            for (size_t i = 0; i < length; i++)
                message[i] = (char)toupper((unsigned char)message[i]);
            /* Drop clients that do not read their replies. */
            error = sshm_send(client, message, length, REPLY_TIMEOUT_MS);
            if (error)
                return error;
        }
        if (error != -ETIMEDOUT)
            return error;
        /* Nothing queued. Only sleep once sshm_poll() agrees. */
    } while (sshm_poll(client, SSHM_READABLE, 0) != 0);
    return 0;
}

static void accept_client(sshm_listener *listener, int epoll_fd)
{
    sshm_channel *client;
    int error = sshm_accept(listener, &client, 0);
    if (error) {
        fprintf(stderr, "client turned away: %s\n", sshm_strerror(error));
        return;
    }
    struct epoll_event event = {.events = EPOLLIN, .data.ptr = client};
    if (serve(client) != 0 || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sshm_fd(client), &event) != 0)
        sshm_close(client);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s ADDRESS\n", argv[0]);
        return 2;
    }
    struct sigaction action = {.sa_handler = on_signal};
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);

    sshm_listener *listener;
    int error = sshm_listen(&listener, argv[1], NULL);
    if (error) {
        fprintf(stderr, "cannot listen: %s\n", sshm_strerror(error));
        return 1;
    }
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event event = {.events = EPOLLIN, .data.ptr = NULL};
    if (epoll_fd < 0 || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sshm_listener_fd(listener), &event)) {
        perror("epoll");
        sshm_listener_close(listener);
        return 1;
    }

    while (!stop) {
        if (epoll_wait(epoll_fd, &event, 1, -1) != 1)
            continue;
        sshm_channel *client = event.data.ptr;
        if (!client)
            accept_client(listener, epoll_fd);
        else if (serve(client) != 0)
            sshm_close(client); /* also removes it from epoll */
    }
    sshm_listener_close(listener);
    return 0;
}
