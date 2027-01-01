# Security

## Reporting a problem

Please do not open a public issue. Use **Report a vulnerability** on the
[Security tab](https://github.com/Dhinesh-Fedor/Secure-SHM/security), and include
steps to reproduce. Only the latest version gets fixes.

## What sshm protects against

| Attacker | What they try | What stops them |
|---|---|---|
| The peer | Change data you sent, or its own after you checked it | Read-only mappings enforced by the kernel; messages are copied before use |
| The peer | Crash you by resizing its memory | Seals, checked before mapping |
| The peer | Make you read or write out of bounds | Every cursor and length is checked |
| The peer | Hang you by stopping, crashing or flooding you | No shared locks; timeouts hold; crashes are detected |
| The peer | Use up your file descriptors | Unexpected descriptors are closed |
| Another local user | Connect, or pose as your server | Both sides check the user ID reported by the kernel |
| Another local user | Read messages | The memory has no name and is given only to the peer |
| Another program of your user | Read or debug your process | `hardened` only: the kernel refuses |
| Whoever gets your disk | Find messages in swap or crash dumps | `hardened` only: memory is locked in RAM, and the process is not dumped |

`sshm check` tests the kernel's part of this on your machine.

## What it does not protect against

- **Root and the kernel.** They can read and change everything.
- **Other programs running as your user.** `hardened` stops them from reading the
  process, but they can still connect as you, change your files, or start your
  program in an environment they control. To keep them out, use separate users,
  containers or SELinux/AppArmor.
- **What a message says.** sshm delivers the peer's bytes intact. Whether to
  believe them is up to your program.
- **A peer that is allowed in and wastes your time.** It can stop reading, send
  nonsense, or connect and stay silent, which delays `sshm_accept()` by up to one
  second each time.
- **Timing and other side channels.** The peer can tell when you read.
- **Swap and crash dumps, unless hardened.** Messages can end up in both.
- **Hibernation.** It writes all of RAM to disk, including locked memory.

## The hardened option

Set `sshm_options.hardened`, or pass `--hardened` to the command. Each side
decides for itself, so use it on both. It:

- locks both buffers of the channel in RAM, so that they are never swapped out;
- leaves them out of crash dumps;
- makes the **whole process** undebuggable by your user's other programs, and
  turns off its crash dumps. This starts when you listen, connect or attach, and
  also stops `gdb -p` and `strace -p` from working for you.

It does not lock the copies that your program makes of a message. Use `mlock()` on
your own buffers, as the `sshm` command does.

If the memory cannot be locked, opening the channel fails instead of going on
unprotected. A channel with default buffers needs about 520 KiB of the limit that
`ulimit -l` shows.

## Worth knowing

- A connection proves which user *opened* it. That process can pass the socket on
  to another.
- User ID 65534 (`nobody`) is always refused. The kernel reports it for every user
  it cannot identify, for example from another container.
- A listener that allows other users makes its socket accessible to everyone, and
  turns away those who are not on the list.

## Status

The library is tested against a deliberately hostile peer, fuzzed, and run under
memory and undefined behaviour checkers. It has not had an independent audit.
