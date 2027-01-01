/*
 * Sending, receiving and waiting.
 *
 * Everything in ch->peer can change at any moment and may be hostile. Each
 * value is loaded exactly once, checked, and then used only from the copy.
 */
#define _GNU_SOURCE
#include "internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Wakeups read per call, so that a peer flooding us cannot trap us in a loop. */
#define MAX_DRAIN 64

static uint64_t frame_size(uint64_t length)
{
    return (FRAME_HEADER_SIZE + length + FRAME_ALIGN - 1) & ~(uint64_t)(FRAME_ALIGN - 1);
}

/* A frame may use at most half of the buffer. */
static size_t max_message(uint64_t capacity)
{
    return (size_t)(capacity / 2 - FRAME_HEADER_SIZE);
}

static void copy_in(struct region *region, uint64_t capacity, uint64_t cursor, const void *data,
                    size_t length)
{
    if (length == 0)
        return;
    size_t offset = (size_t)(cursor & (capacity - 1));
    size_t first = (size_t)capacity - offset;
    if (first > length)
        first = length;
    memcpy(region->data + offset, data, first);
    memcpy(region->data, (const unsigned char *)data + first, length - first);
}

static void copy_out(const struct region *region, uint64_t capacity, uint64_t cursor, void *data,
                     size_t length)
{
    if (length == 0)
        return;
    size_t offset = (size_t)(cursor & (capacity - 1));
    size_t first = (size_t)capacity - offset;
    if (first > length)
        first = length;
    memcpy(data, region->data + offset, first);
    memcpy((unsigned char *)data + first, region->data, length - first);
}

/* An atomic load, because the compiler may repeat a plain one, and the peer could
 * change the length in between. Frames are aligned, so a header never wraps. */
static uint32_t load_frame_header(const sshm_channel *ch)
{
    const unsigned char *frame = ch->peer->data + (ch->head & (ch->peer_capacity - 1));
    return atomic_load_explicit((const _Atomic uint32_t *)(const void *)frame,
                                memory_order_relaxed);
}

/* The channel is unusable from now on. Hang up so that the peer notices. */
static int mark_broken(sshm_channel *ch)
{
    ch->broken = true;
    shutdown(ch->fd, SHUT_RDWR);
    return -EPROTO;
}

static int hangup_reason(const sshm_channel *ch)
{
    return atomic_load(&ch->peer->closed) ? -EPIPE : -ECONNRESET;
}

/* Learn how much the peer has read. It can only move forward, up to our tail. */
static int refresh_ack(sshm_channel *ch)
{
    uint64_t ack = atomic_load(&ch->peer->ack);
    if (ack - ch->peer_ack > ch->tail - ch->peer_ack || ack % FRAME_ALIGN != 0)
        return mark_broken(ch);
    ch->peer_ack = ack;
    return 0;
}

/* Learn how much the peer has sent. It can only move forward, and never by more
 * than its buffer holds. */
static int refresh_tail(sshm_channel *ch)
{
    uint64_t tail = atomic_load(&ch->peer->tail);
    uint64_t unread = tail - ch->head;
    if (unread > ch->peer_capacity || unread < ch->peer_tail - ch->head || tail % FRAME_ALIGN != 0)
        return mark_broken(ch);
    ch->peer_tail = tail;
    return 0;
}

static uint64_t free_space(const sshm_channel *ch)
{
    return ch->own_capacity - (ch->tail - ch->peer_ack);
}

/*
 * Wake the peer if it sleeps. Each token is answered once, which saves system
 * calls while the peer is still waking up. A full socket buffer is fine: it
 * means that wakeups are already pending.
 */
static void wake_peer(sshm_channel *ch, uint64_t token, uint64_t *answered)
{
    if (token == 0 || token == *answered)
        return;
    *answered = token;
    if (send(ch->fd, "", 1, MSG_DONTWAIT | MSG_NOSIGNAL) < 0 &&
        (errno == EPIPE || errno == ECONNRESET))
        ch->peer_gone = true;
}

static void wake_reader(sshm_channel *ch)
{
    wake_peer(ch, atomic_load(&ch->peer->rx_wait), &ch->woken_rx);
}

/* A waiting writer needs half of its buffer free: see SSHM_WRITABLE. */
static void wake_writer(sshm_channel *ch)
{
    uint64_t token = atomic_load(&ch->peer->tx_wait);
    if (token && atomic_load(&ch->peer->tail) - ch->head <= ch->peer_capacity / 2)
        wake_peer(ch, token, &ch->woken_tx);
}

/* Returns -EAGAIN if the message does not fit yet. */
static int try_send(sshm_channel *ch, const void *data, size_t length)
{
    if (ch->broken)
        return -EPROTO;
    if (ch->peer_gone || atomic_load_explicit(&ch->peer->closed, memory_order_relaxed))
        return hangup_reason(ch);

    uint64_t frame = frame_size(length);
    if (free_space(ch) < frame) {
        int error = refresh_ack(ch);
        if (error)
            return error;
        if (free_space(ch) < frame)
            return -EAGAIN;
    }

    uint32_t header = (uint32_t)length;
    copy_in(ch->own, ch->own_capacity, ch->tail, &header, sizeof(header));
    copy_in(ch->own, ch->own_capacity, ch->tail + sizeof(header), data, length);
    ch->tail += frame;
    atomic_store(&ch->own->tail, ch->tail);
    wake_reader(ch);
    return 0;
}

/* Returns -EAGAIN if no message is queued. */
static int try_recv(sshm_channel *ch, void *buffer, size_t size, size_t *length)
{
    if (ch->broken)
        return -EPROTO;
    if (ch->head == ch->peer_tail) {
        /* The peer was gone before this load, so the tail we get is final. */
        int error = refresh_tail(ch);
        if (error)
            return error;
        if (ch->head == ch->peer_tail)
            return ch->peer_gone ? hangup_reason(ch) : -EAGAIN;
    }

    uint32_t header = load_frame_header(ch);
    if (header > max_message(ch->peer_capacity) || frame_size(header) > ch->peer_tail - ch->head)
        return mark_broken(ch);

    *length = header;
    if (header > size)
        return -EMSGSIZE;
    copy_out(ch->peer, ch->peer_capacity, ch->head + sizeof(header), buffer, header);
    ch->head += frame_size(header);
    atomic_store(&ch->own->ack, ch->head);
    wake_writer(ch);
    return 0;
}

/* Discard wakeups and notice if the peer hung up. */
static void drain_wakeups(sshm_channel *ch)
{
    for (int i = 0; i < MAX_DRAIN && !ch->peer_gone; i++) {
        char byte;
        ssize_t n = recv(ch->fd, &byte, sizeof(byte), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n <= 0)
            ch->peer_gone = true;
    }
}

static int ready_events(sshm_channel *ch, int events)
{
    if (ch->peer_gone)
        return events;
    int error = refresh_tail(ch);
    if (!error)
        error = refresh_ack(ch);
    if (error)
        return error;

    int ready = 0;
    if ((events & SSHM_READABLE) && ch->head != ch->peer_tail)
        ready |= SSHM_READABLE;
    if ((events & SSHM_WRITABLE) && free_space(ch) >= ch->own_capacity / 2)
        ready |= SSHM_WRITABLE;
    return ready;
}

static void publish_wait(sshm_channel *ch, int events)
{
    uint64_t token = events ? ++ch->wait_token : 0;
    atomic_store(&ch->own->rx_wait, events & SSHM_READABLE ? token : 0);
    atomic_store(&ch->own->tx_wait, events & SSHM_WRITABLE ? token : 0);
}

/*
 * We announce that we sleep and then check again; the peer publishes its cursor
 * and then checks whether we sleep. All four steps are sequentially consistent,
 * so at least one side sees the other and no wakeup is lost.
 */
static int wait_for(sshm_channel *ch, int events, int64_t deadline)
{
    if (ch->broken)
        return -EPROTO;
    for (;;) {
        drain_wakeups(ch);
        publish_wait(ch, events);
        int ready = ready_events(ch, events);
        if (ready != 0) {
            publish_wait(ch, 0);
            return ready;
        }
        /* Stay announced: the caller may go on to sleep on sshm_fd(). Check the
         * clock ourselves, since a flood of wakeups keeps the socket readable. */
        if (deadline_passed(deadline))
            return 0;
        int error = wait_readable(ch->fd, deadline);
        if (error < 0)
            return error;
    }
}

SSHM_API int sshm_poll(sshm_channel *ch, int events, int timeout_ms)
{
    if (!ch || events == 0 || (events & ~(SSHM_READABLE | SSHM_WRITABLE)))
        return -EINVAL;
    return wait_for(ch, events, deadline_after(timeout_ms));
}

SSHM_API int sshm_send(sshm_channel *ch, const void *data, size_t length, int timeout_ms)
{
    if (!ch || (!data && length > 0))
        return -EINVAL;
    if (length > max_message(ch->own_capacity))
        return -EMSGSIZE;

    int result = try_send(ch, data, length);
    if (result != -EAGAIN)
        return result;
    int64_t deadline = deadline_after(timeout_ms);
    do {
        int ready = wait_for(ch, SSHM_WRITABLE, deadline);
        if (ready <= 0)
            return ready < 0 ? ready : -ETIMEDOUT;
        result = try_send(ch, data, length);
    } while (result == -EAGAIN);
    return result;
}

SSHM_API int sshm_recv(sshm_channel *ch, void *buffer, size_t size, size_t *length, int timeout_ms)
{
    if (!ch || !length || (!buffer && size > 0))
        return -EINVAL;
    *length = 0;

    int result = try_recv(ch, buffer, size, length);
    if (result != -EAGAIN)
        return result;
    int64_t deadline = deadline_after(timeout_ms);
    do {
        int ready = wait_for(ch, SSHM_READABLE, deadline);
        if (ready <= 0)
            return ready < 0 ? ready : -ETIMEDOUT;
        result = try_recv(ch, buffer, size, length);
    } while (result == -EAGAIN);
    return result;
}

SSHM_API int sshm_fd(const sshm_channel *ch)
{
    return ch ? ch->fd : -EINVAL;
}

SSHM_API size_t sshm_max_message(const sshm_channel *ch)
{
    return ch ? max_message(ch->own_capacity) : 0;
}

SSHM_API size_t sshm_max_incoming(const sshm_channel *ch)
{
    return ch ? max_message(ch->peer_capacity) : 0;
}

SSHM_API sshm_peer_info sshm_peer(const sshm_channel *ch)
{
    return ch ? ch->info : (sshm_peer_info){.pid = -1, .uid = (uid_t)-1, .gid = (gid_t)-1};
}

SSHM_API void sshm_close(sshm_channel *ch)
{
    if (!ch)
        return;
    if (!ch->broken)
        atomic_store(&ch->own->closed, 1);
    close(ch->fd);
    region_unmap(ch->own, ch->own_capacity);
    region_unmap(ch->peer, ch->peer_capacity);
    free(ch);
}

SSHM_API const char *sshm_strerror(int error)
{
    switch (error < 0 ? -error : error) {
    case 0: return "success";
    case EPIPE: return "the peer closed the channel";
    case ECONNRESET: return "the peer exited without closing the channel";
    case EPROTO: return "the peer violated the protocol";
    case EACCES: return "access denied";
    case ETIMEDOUT: return "timed out";
    case EMSGSIZE: return "message too large";
    case EADDRINUSE: return "address already in use";
    case ENOENT: return "the address does not exist";
    case ECONNREFUSED: return "nobody is listening, or the listener refused the connection";
    case ENAMETOOLONG: return "address too long";
    case ENOTDIR: return "no usable directory: set XDG_RUNTIME_DIR or use a full path";
    case EPERM: return "not permitted: if hardened, raise the locked memory limit (ulimit -l)";
    case ENOBUFS: return "the peer's buffer exceeds the locked memory limit (ulimit -l)";
    case ENOSYS: return "this kernel is too old: Linux 5.1 or newer is required";
    default: return strerror(error < 0 ? -error : error);
    }
}
