# Design

sshm is built on one rule: **a process writes only to its own memory, and treats
the other side's memory as untrusted input.** The kernel enforces the first half.
Careful reading takes care of the second.

## Overview

```
      process A                                     process B
  +----------------+     read-only mapping      +----------------+
  |  A's region    | <------------------------- |                |
  |  (A writes)    |                            |                |
  |                |     read-only mapping      |  B's region    |
  |                | -------------------------> |  (B writes)    |
  +----------------+                            +----------------+
          |                                              |
          +------- UNIX socket (SOCK_SEQPACKET) ---------+
              identity, setup, wakeups, crash detection
```

There is no broker process. Data never passes through the socket.

| File | Responsibility |
|---|---|
| `src/endpoint.c` | Listening, connecting, stale sockets |
| `src/settings.c` | Options, and which users are allowed |
| `src/handshake.c` | Exchanging regions |
| `src/region.c` | Creating, sealing and checking shared memory |
| `src/harden.c` | The `hardened` option |
| `src/channel.c` | Sending, receiving, waiting |
| `src/address.c`, `src/clock.c` | Small helpers |

## Opening a channel

1. Each side asks the kernel who the peer is (`SO_PEERCRED`) and hangs up if that
   user is not allowed.
2. Each side creates a region with `memfd_create()`, allocates all of it, maps it
   writable, and then seals it with `F_SEAL_FUTURE_WRITE`, `F_SEAL_SHRINK`,
   `F_SEAL_GROW` and `F_SEAL_SEAL`. From then on nobody can create another
   writable mapping, resize the memory or punch holes in it. The mapping made
   before sealing keeps working.
3. Each side sends one packet: a greeting plus the region's file descriptor.
4. Each side checks what it received before mapping it read-only.

| Greeting field | Type | Value |
|---|---|---|
| `magic` | `uint32_t` | `0x4d485353` |
| `version` | `uint32_t` | `2` |
| `capacity` | `uint64_t` | Data size: a power of two from 4 KiB to 64 MiB |

The check requires exactly one descriptor, all four seals, ordinary (not huge)
pages, the exact size, and that every page is allocated. Together these mean that
reading the memory cannot raise `SIGBUS`.

## Region layout

A 4096-byte header is followed by `capacity` bytes of ring buffer.

| Offset | Field | Meaning |
|---:|---|---|
| 0 | `tail` | Bytes the owner has sent |
| 64 | `ack` | Bytes the owner has received |
| 128 | `rx_wait` | Nonzero if the owner sleeps until data arrives |
| 136 | `tx_wait` | Nonzero if the owner sleeps until space is free |
| 144 | `closed` | The owner closed the channel properly |
| 4096 | `data` | Ring buffer |

Acknowledgements live in the *reader's* region, so that the reader needs no write
access to the sender's. Cursors only grow. The position in the buffer is the
cursor modulo the capacity.

A message is a 4-byte length followed by the data, padded to 8 bytes. All
integers use the machine's byte order, as both sides are on the same machine.

## Reading untrusted memory

The peer can change its memory at any time, even between two of our
instructions. So every value is loaded once, atomically, into private memory, and
only that copy is checked and used:

- `tail` may only move forward, and never more than one buffer ahead of what we
  have read.
- `ack` may only move forward, and never past what was sent.
- A length must fit in the data that `tail` announced.

Any violation breaks the channel for good (`-EPROTO`). Message contents are copied
out before the caller sees them, so they cannot change after they were checked.
What they say is still up to the peer.

## Sleeping and waking

While both sides are busy they make no system calls. A side that wants to sleep
publishes a new number in `rx_wait` or `tx_wait`, checks once more, and then polls
the socket. The other side updates its cursor, then looks at that field, and sends
one byte if it holds a number it has not answered yet.

These steps are sequentially consistent, so at least one side always sees the
other, and no wakeup is lost. Sockets are used instead of `eventfd` because a
non-blocking `send()` cannot be made to block by the peer, and because a dead
peer shows up as end of file.

## Decisions

**No encryption.** Both processes would hold the key, so anyone able to read the
messages there could read the key too. What encryption might still have covered,
swap and crash dumps, is handled by `hardened` instead.

**Copying instead of zero-copy.** Handing out pointers into the peer's memory
would let the peer change data after the caller checked it. Copying rules that
out.

**User IDs, not process IDs.** A process ID can be reused after its process
exits, so it is reported for information only.

**One sender and one receiver for each region.** More would need shared writable
state, which is what this design avoids.
