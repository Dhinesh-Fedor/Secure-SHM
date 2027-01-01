# Changes

## 2.0.0 (unreleased)

A complete rewrite. It shares no code, API or data format with version 1.

### Why

Version 1 kept data in named shared memory that both sides could write to, and
fetched encryption keys from a daemon. Any process of the same user could get the
key, so encryption protected little. Reads could overflow the caller's buffer,
forged data was accepted, and any local user could stop the daemon.

### New

- Each process writes only to its own memory, enforced by the kernel.
- Both sides check the other's user ID.
- Peers that crash, stall or misbehave are detected and reported.
- A `hardened` option against swap, crash dumps and same-user snooping.
- Messages with timeouts, and event loop support.
- The `sshm` command: `send`, `recv`, `check` and `bench`.

### Removed

- The `sshmd` daemon, its systemd service, and `sshmctl`.
- Encryption, and with it the libsodium dependency.
- Named segments that outlive the processes using them.

### Moving from version 1

Uninstall version 1 from a checkout of its last commit, `d4f13f1`:

```sh
bash scripts/uninstall.sh --systemd
```

That leaves the `sshm` user and the logs in `/var/log/sshm`. Delete them yourself
if you no longer need them. Programs must be ported to the
[new API](docs/library.md).
