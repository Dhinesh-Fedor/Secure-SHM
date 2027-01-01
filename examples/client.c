/* Sends one message and prints the reply. See server.c. */
#include <sshm.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s ADDRESS MESSAGE\n", argv[0]);
        return 2;
    }

    sshm_channel *channel;
    int error = sshm_connect(&channel, argv[1], NULL, 1000);
    if (error) {
        fprintf(stderr, "cannot connect: %s\n", sshm_strerror(error));
        return 1;
    }

    char reply[1024];
    size_t length;
    error = sshm_send(channel, argv[2], strlen(argv[2]), 1000);
    if (!error)
        error = sshm_recv(channel, reply, sizeof(reply), &length, 1000);
    sshm_close(channel);
    if (error) {
        fprintf(stderr, "no reply: %s\n", sshm_strerror(error));
        return 1;
    }
    printf("%.*s\n", (int)length, reply);
    return 0;
}
