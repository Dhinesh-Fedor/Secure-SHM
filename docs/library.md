# Library guide

[`sshm.h`](../include/sshm.h) is the full reference. This guide explains how the
parts fit together.

## Addresses

An address containing `/` is a socket path. Anything else is a name: `demo` means
`$XDG_RUNTIME_DIR/demo.sshm`, in a directory that only your user can enter.

A listener also creates `<socket>.lock`, so that two listeners never claim the
same address. Both files go away when it closes. After a crash they stay behind,
and the next listener replaces them. If your program changes its working
directory, use an absolute path.

To use a socket you already have, such as one from `socketpair()`, pass it to
`sshm_attach()` on both sides at the same time.

## Messages

Messages arrive whole, in order, and exactly once. Empty messages are allowed.

The largest message is just under half of the sender's buffer, and
`sshm_max_message()` gives the exact limit. Set the buffer size with
`sshm_options.capacity`: the default is 256 KiB and the maximum 64 MiB. Each side
chooses its own, and allocates it fully when the channel opens.

A successful `sshm_send()` means that the message is queued, not that the peer
has read it. If you need to know, have the peer reply.

## Errors

| Result | Meaning | What to do |
|---|---|---|
| `-ETIMEDOUT` | Not ready in time | Try again later |
| `-EINTR` | A signal arrived | Check your stop flag, then try again |
| `-EMSGSIZE` | Message too large, or your buffer too small | Use another size |
| `-EPIPE` | The peer closed the channel | Close it: this is the normal end |
| `-ECONNRESET` | The peer died | Close it: the last message may be missing |
| `-EPERM`, `-ENOBUFS` | A hardened channel exceeds `ulimit -l` | Raise the limit, or use smaller buffers |
| `-EPROTO` | The peer broke the rules | Close it, and do not trust that peer |

`sshm_recv()` delivers everything that was queued before it reports `-EPIPE` or
`-ECONNRESET`.

## Event loops

`sshm_fd()` works with `poll`, `epoll` and similar. Watch it for **input only**,
even when you are waiting to send. The one rule:

> Sleep on the descriptor only after `sshm_poll()` with a timeout of 0 returned 0
> for everything you are waiting for.

```c
for (;;) {
    while (sshm_recv(channel, message, sizeof(message), &length, 0) == 0)
        handle(message, length);
    if (sshm_poll(channel, SSHM_READABLE, 0) == 0)
        epoll_wait(...);
}
```

`sshm_poll()` tells the peer that you are about to sleep. Without it, the peer
does not know that it has to wake you. [`examples/server.c`](../examples/server.c)
is a complete program, including error handling.

## Talking to another user

By default both sides accept only their own user. To allow others, list them:

```c
uid_t allowed[] = {1001};
sshm_options options = {.allow_uids = allowed, .allow_uid_count = 1};
sshm_listen(&listener, "/run/myapp/socket", &options);
```

The list replaces the default, so add your own user ID if you still need it. The
client must list the server's user in the same way, which stops someone else from
posing as the server.

Put the socket in a directory that the other user can enter but not write to.
`/tmp` works, but any user can take the name there before you do. They cannot
pose as you, but they can keep you from listening.

## Sensitive data

Set `options.hardened = 1` to keep messages out of swap, crash dumps and the reach
of your other programs. It affects the whole process, so read
[what it does](../SECURITY.md#the-hardened-option) first.

## Threads and fork

Use a channel or listener from one thread at a time. To send and receive in
parallel, use one event loop, two channels, or a lock. A lock must not be held
while waiting, or one direction blocks the other.

Do not use a channel in both parent and child after `fork()`. Open it in the
process that will use it. If a child inherits one it does not need, it should not
call `sshm_close()`, which would end the channel for both, but leave it alone and
finish with `exec` or `_exit()`. Until then the peer cannot notice that the other
process died.
