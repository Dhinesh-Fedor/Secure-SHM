/*
 * Fuzz target: the input is a script of what a hostile peer does to its memory
 * and socket, mixed with the calls that our side makes.
 */
#define _GNU_SOURCE
#include "hostile.h"

#include <stdint.h>

struct input {
    const uint8_t *data;
    size_t size;
};

static uint64_t take(struct input *in, size_t bytes)
{
    uint64_t value = 0;
    for (size_t i = 0; i < bytes && in->size > 0; i++) {
        value = value << 8 | *in->data++;
        in->size--;
    }
    return value;
}

/* Mostly plausible cursors, since random ones are refused at once. */
static uint64_t take_cursor(struct input *in, uint64_t base)
{
    uint64_t value = take(in, 2);
    return value & 0x8000 ? take(in, 8) : base + (value & 0x1fff) * 8 % (HOSTILE_CAPACITY + 16);
}

static void step(struct input *in, sshm_channel *ch, struct region *region, int peer)
{
    unsigned char *exact;
    size_t size, length = 0;
    uint64_t offset;
    uint32_t word;

    switch (take(in, 1) % 10) {
    case 0: atomic_store(&region->tail, take_cursor(in, ch->head)); break;
    case 1: atomic_store(&region->ack, take_cursor(in, ch->peer_ack)); break;
    case 2: atomic_store(&region->rx_wait, take(in, 1)); break;
    case 3: atomic_store(&region->tx_wait, take(in, 1)); break;
    case 4: atomic_store(&region->closed, (uint32_t)take(in, 1)); break;
    case 5:
        offset = take(in, 2) % (HOSTILE_CAPACITY / 8) * 8;
        word = (uint32_t)(take(in, 1) % 4 ? take(in, 2) % 2100 : take(in, 4));
        memcpy(region->data + offset, &word, sizeof(word));
        break;
    case 6: (void)!send(peer, "", take(in, 1) % 2, MSG_DONTWAIT | MSG_NOSIGNAL); break;
    case 7:
        size = take(in, 2) % 2100;
        exact = calloc(1, size + 1);
        sshm_send(ch, exact, size, 0);
        free(exact);
        break;
    case 8:
        size = take(in, 2) % 2100;
        exact = malloc(size ? size : 1);
        if (sshm_recv(ch, exact, size, &length, 0) == 0 && length > size)
            abort();
        free(exact);
        break;
    case 9: sshm_poll(ch, 1 + (int)(take(in, 1) % 3), 0); break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct input in = {data, size};
    struct region *region;
    int peer;
    sshm_channel *ch = open_against(&region, &peer);
    while (in.size > 0)
        step(&in, ch, region, peer);
    sshm_close(ch);
    region_unmap(region, HOSTILE_CAPACITY);
    close(peer);
    return 0;
}
