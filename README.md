# sshm

[![CI](https://github.com/Dhinesh-Fedor/Secure-SHM/actions/workflows/ci.yml/badge.svg)](https://github.com/Dhinesh-Fedor/Secure-SHM/actions/workflows/ci.yml)

Secure shared memory for Linux: fast messages between processes that do not trust
each other.

Shared memory is the fastest way to move data between processes, but normally
either side can corrupt, crash or hang the other. sshm keeps most of the speed
and lets the kernel enforce the boundary: each process can write only to its own
memory, and everything the other side says is checked before it is used.

## What it protects you from

| Threat | Protection |
|---|---|
| The peer changes your data, or its own after you checked it | It has read-only access, enforced by the kernel, and messages are copied before use |
| The peer sends corrupt positions or lengths | Every one is checked before use |
| The peer resizes its memory to crash you | The memory is sealed, which is checked first |
| The peer hangs, dies or floods you | No shared locks, timeouts that hold, and crash detection |
| Another user connects, listens in or poses as your server | Both sides check the user ID that the kernel reports, and the memory has no name to open |
| Messages end up in swap or a crash dump | `hardened` option |
| Your other programs read this one's memory | `hardened` option |

**Not protected:** root, the kernel, and a program running as your user that
connects as you or changes your files. Messages are not encrypted: both processes
would need the key, so whoever can read the messages there could read the key
too. [SECURITY.md](SECURITY.md) has the full threat model.

`sshm check` attacks a real channel on your machine and shows that the kernel
blocks it:

![Output of sshm check, with every attack blocked](docs/images/check.png)

The code has not had an independent security audit.

## Features

- **Small.** A C library and one command. No daemon, no root, no dependencies.
- **Closed by default.** Only your own user gets in, unless you list others.
- **Notices crashes.** A peer that died is reported differently from one that
  finished.

## Try it

You need 64-bit Linux 5.1 or newer, a C compiler and `make`.

```sh
git clone https://github.com/Dhinesh-Fedor/Secure-SHM.git
cd Secure-SHM
make
build/sshm check     # tests that your kernel enforces the protections
```

Then copy something from one terminal to another:

```sh
build/sshm recv demo > copy.txt      # terminal 1
build/sshm send demo < README.md     # terminal 2
```

## Install

```sh
sudo make install                    # into /usr/local
sudo make uninstall                  # removes it again
```

Use `make install PREFIX="$HOME/.local"` to install without root.

## The command

`sshm` works like a pipe between unrelated processes, except that each side
finds out if the other one failed:

```sh
sshm recv backup | tar x             # waits for a sender
tar c photos | sshm send backup      # succeeds only once all data was received
```

If a sender dies halfway, the receiver says so instead of passing off a partial
file as complete:

![A receiver reporting that the sender exited without closing the channel](docs/images/crash.png)

To accept data from another user, name that user and use a path both can reach:

```sh
sshm recv --user alice /tmp/inbox    # run by bob
sshm send --user bob /tmp/inbox      # run by alice
```

Add `--hardened` on both sides for sensitive data.

See `man sshm` or `sshm --help` for all options.

## The library

```c
#include <sshm.h>

/* Server */
sshm_listener *listener;
sshm_channel *channel;
sshm_listen(&listener, "demo", NULL);
sshm_accept(listener, &channel, SSHM_FOREVER);

char message[1024];
size_t length;
sshm_recv(channel, message, sizeof(message), &length, SSHM_FOREVER);

/* Client */
sshm_channel *channel;
sshm_connect(&channel, "demo", NULL, 1000);
sshm_send(channel, "hello", 5, 1000);
sshm_close(channel);
```

Every call returns 0 or a negative error code, left out here for brevity. Build
with:

```sh
cc app.c $(pkg-config --cflags --libs sshm)
```

If the program cannot find `libsshm.so`, run `sudo ldconfig`, and check that
`/usr/local/lib` is listed in `/etc/ld.so.conf` or a file it includes.

[examples/](examples) has a complete client and an epoll server for many clients.
The [library guide](docs/library.md) covers event loops, other users and errors.

## When to use it

| Situation | Use |
|---|---|
| Streaming a lot of data, or many messages per second | sshm |
| The two processes should be protected from each other | sshm |
| One small request at a time | A UNIX socket: simpler, and a little faster |
| Between machines, or on anything but Linux | A network protocol |
| One sender, many receivers | Not supported: open one channel for each |

Measured with `sshm bench` on a laptop (Intel i5-11400H, Linux 7.3). Your numbers
will differ, so run it yourself.

| Message | sshm | UNIX socket | Pipe | sshm round trip | Socket round trip |
|---:|---:|---:|---:|---:|---:|
| 64 B | 2,642 MB/s | 151 MB/s | 297 MB/s | 4.8 µs | 4.6 µs |
| 1 KB | 24,300 MB/s | 1,940 MB/s | 2,163 MB/s | 5.1 µs | 5.5 µs |
| 16 KB | 23,975 MB/s | 9,613 MB/s | 7,606 MB/s | 8.7 µs | 9.3 µs |
| 64 KB | 19,915 MB/s | 12,384 MB/s | 7,912 MB/s | 16.5 µs | 19.1 µs |

Small round trips gain nothing, because the time goes into waking the other
process. In other runs the socket was up to 1 µs faster at 64 B and 1 KB.

## Documentation

- [Library guide](docs/library.md)
- [Design and protocol](docs/design.md)
- [Security](SECURITY.md)
- [Contributing and testing](CONTRIBUTING.md)
- [Changes](CHANGELOG.md), including moving from version 1

## License

[MIT](LICENSE)
