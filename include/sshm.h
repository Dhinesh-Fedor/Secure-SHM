/*
 * sshm - message channels over shared memory for processes that do not
 * trust each other.
 *
 * Unless stated otherwise, functions return 0 (or a positive value) on success
 * and a negative errno value on failure. sshm_strerror() describes it.
 *
 * A channel or listener may be used by only one thread at a time. Different
 * channels are independent. Do not use a channel on both sides of a fork().
 */
#ifndef SSHM_H
#define SSHM_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SSHM_VERSION "2.0.0"

#define SSHM_MIN_CAPACITY ((size_t)4096)
#define SSHM_MAX_CAPACITY ((size_t)64 << 20)
#define SSHM_DEFAULT_CAPACITY ((size_t)256 << 10)

/* Timeouts are in milliseconds. 0 never waits; SSHM_FOREVER never gives up. */
#define SSHM_FOREVER (-1)

/* Events for sshm_poll(). */
#define SSHM_READABLE 1
#define SSHM_WRITABLE 2

typedef struct sshm_channel sshm_channel;
typedef struct sshm_listener sshm_listener;

/* Zero-initialise, then set what you need. NULL means all defaults. */
typedef struct sshm_options {
    /* Outgoing buffer size in bytes, rounded up to a power of two.
     * 0 means SSHM_DEFAULT_CAPACITY. */
    size_t capacity;
    /* User IDs the peer may run as. If empty, only the caller's own effective
     * user ID is accepted. A non-empty list replaces that default. */
    const uid_t *allow_uids;
    size_t allow_uid_count;
    /* Nonzero also guards messages against swap, crash dumps and other programs
     * of the same user. This makes the WHOLE PROCESS undebuggable, and both
     * buffers count towards its locked memory limit (ulimit -l). */
    int hardened;
} sshm_options;

/* Identity of the peer, as reported by the kernel. The process may have exited
 * since and its PID been reused, so never base a security decision on pid. */
typedef struct sshm_peer_info {
    pid_t pid;
    uid_t uid;
    gid_t gid;
} sshm_peer_info;

/*
 * Start listening. `address` is a socket path if it contains '/', otherwise a
 * name that maps to $XDG_RUNTIME_DIR/<name>.sshm.
 *
 * A socket left by a crashed listener is replaced. Fails with -EADDRINUSE if
 * the address is in use, or is taken by something that is not our socket.
 */
int sshm_listen(sshm_listener **out, const char *address, const sshm_options *options);

/*
 * Wait for a peer and set up a channel with it.
 *
 * -ETIMEDOUT  nobody connected in time
 * -EACCES     a peer with a user ID that is not allowed was turned away
 * -EPROTO     a peer connected but did not complete a valid handshake
 * -ENOBUFS    hardened only: the peer's buffer exceeds our locked memory limit
 *
 * After any of these the listener is still usable: call sshm_accept() again.
 * A silent peer that is allowed to connect can delay this call by one second.
 */
int sshm_accept(sshm_listener *listener, sshm_channel **out, int timeout_ms);

/* Descriptor that polls readable when sshm_accept() has a peer to handle. */
int sshm_listener_fd(const sshm_listener *listener);

/* Stop listening and remove the socket. Open channels are unaffected. */
void sshm_listener_close(sshm_listener *listener);

/*
 * Connect to a listener. The listener's user ID is checked too, so another
 * user cannot impersonate it.
 *
 * -ENOENT, -ECONNREFUSED  nobody is listening, or the listener refused us
 * -EACCES                 the listener runs as a user that is not allowed,
 *                         or its socket is not accessible
 * -EPERM, -ENOBUFS        hardened only: our own or the listener's buffer
 *                         exceeds the locked memory limit
 */
int sshm_connect(sshm_channel **out, const char *address, const sshm_options *options,
                 int timeout_ms);

/*
 * Set up a channel over a connected AF_UNIX SOCK_SEQPACKET socket, such as one
 * end of a socketpair(). Both peers must call this at the same time. Takes
 * ownership of `fd`, even on failure.
 */
int sshm_attach(sshm_channel **out, int fd, const sshm_options *options, int timeout_ms);

/*
 * Queue one message. It is sent whole or not at all. Success means the message
 * is queued, not that the peer has read it.
 *
 * -ETIMEDOUT   the buffer stayed full
 * -EMSGSIZE    larger than sshm_max_message()
 * -EPIPE       the peer closed the channel
 * -ECONNRESET  the peer died without closing the channel
 * -EPROTO      the peer corrupted its side of the channel
 * -EINTR       a signal arrived while waiting
 */
int sshm_send(sshm_channel *channel, const void *data, size_t length, int timeout_ms);

/*
 * Receive one message into `buffer` and store its size in `length`.
 *
 * Messages queued before the peer closed or died are still delivered. After
 * that the result is -EPIPE or -ECONNRESET. If the message does not fit, the
 * result is -EMSGSIZE, `length` holds the size needed, and the message stays
 * queued. Other errors are as for sshm_send().
 */
int sshm_recv(sshm_channel *channel, void *buffer, size_t size, size_t *length, int timeout_ms);

/*
 * Wait until any of `events` is ready. Returns the ready events, or 0 on
 * timeout. SSHM_WRITABLE means a message of any allowed size will fit. A closed
 * or dead peer counts as ready, so that the next send or receive reports it.
 *
 * To use an event loop, watch sshm_fd() for input (even to learn when sending
 * is possible). Before going back to sleep, call this with a timeout of 0 and
 * every event you care about, and sleep only if it returns 0.
 */
int sshm_poll(sshm_channel *channel, int events, int timeout_ms);

/* Descriptor for event loops. Only poll it: never read, write or close it. */
int sshm_fd(const sshm_channel *channel);

/* Largest message that sshm_send() accepts on this channel. */
size_t sshm_max_message(const sshm_channel *channel);

/* Largest message the peer can send on this channel. */
size_t sshm_max_incoming(const sshm_channel *channel);

sshm_peer_info sshm_peer(const sshm_channel *channel);

/* Close the channel. The peer can still read what was queued. NULL is allowed. */
void sshm_close(sshm_channel *channel);

/* Describe a negative result. The string is static. */
const char *sshm_strerror(int error);

#ifdef __cplusplus
}
#endif

#endif
