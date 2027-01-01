/* Private definitions shared by the library sources. See docs/design.md. */
#ifndef SSHM_INTERNAL_H
#define SSHM_INTERNAL_H

#include "sshm.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#define SSHM_API __attribute__((visibility("default")))

_Static_assert(sizeof(void *) == 8 && ATOMIC_LLONG_LOCK_FREE == 2,
               "sshm needs a 64-bit platform with lock-free 64-bit atomics");

#define REGION_HEADER_SIZE 4096
#define FRAME_ALIGN 8
#define FRAME_HEADER_SIZE sizeof(uint32_t)

/*
 * The memory one peer shares with the other. Only its owner can write to it.
 * Cursors count bytes since the channel was opened and never wrap in practice.
 */
struct region {
    _Alignas(64) _Atomic uint64_t tail;    /* bytes the owner has sent */
    _Alignas(64) _Atomic uint64_t ack;     /* bytes the owner has received */
    _Alignas(64) _Atomic uint64_t rx_wait; /* nonzero: owner sleeps until data arrives */
    _Atomic uint64_t tx_wait;              /* nonzero: owner sleeps until space frees up */
    _Atomic uint32_t closed;               /* owner closed the channel properly */
    _Alignas(REGION_HEADER_SIZE) unsigned char data[];
};

_Static_assert(sizeof(struct region) == REGION_HEADER_SIZE, "unexpected region layout");

/* First and only message each peer sends, together with its region's fd. */
struct hello {
    uint32_t magic;
    uint32_t version;
    uint64_t capacity;
};

#define HELLO_MAGIC 0x4d485353u /* "SSHM" in little-endian memory order */
#define HELLO_VERSION 2u

struct sshm_channel {
    int fd;
    struct region *own;
    const struct region *peer;
    uint64_t own_capacity;
    uint64_t peer_capacity;

    /* Trusted private state. The peer's cursors are validated copies. */
    uint64_t tail;
    uint64_t peer_ack;
    uint64_t head;
    uint64_t peer_tail;

    uint64_t wait_token; /* last token we published in rx_wait or tx_wait */
    uint64_t woken_rx;   /* last peer tokens we have answered */
    uint64_t woken_tx;
    bool peer_gone; /* the socket reached end of file */
    bool broken;    /* the peer violated the protocol */
    sshm_peer_info info;
};

/* The caller's options, checked and with defaults filled in. Owns its list. */
struct settings {
    uint64_t capacity;
    bool hardened;
    uid_t *uids; /* who may be on the other end */
    size_t uid_count;
};

/* region.c */
int region_create(uint64_t capacity, struct region **out, int *out_fd);
int region_map_peer(int fd, uint64_t capacity, const struct region **out);
void region_unmap(const struct region *region, uint64_t capacity);
bool capacity_is_valid(uint64_t capacity);

/* harden.c */
int harden_process(void);
int harden_region(const struct region *region, uint64_t capacity);

/* settings.c */
int settings_init(struct settings *settings, const sshm_options *options);
void settings_free(struct settings *settings);
int settings_check_peer(const struct settings *settings, int fd, sshm_peer_info *info);

/* handshake.c */
int channel_open(sshm_channel **out, int fd, const struct settings *settings, int64_t deadline);

/* address.c */
int address_resolve(const char *address, char *path, size_t size);

/* clock.c */
#define DEADLINE_NEVER INT64_MAX
int64_t deadline_after(int timeout_ms);
bool deadline_passed(int64_t deadline);
int wait_readable(int fd, int64_t deadline);

#endif
