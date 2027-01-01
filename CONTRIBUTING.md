# Contributing

Bug reports and pull requests are welcome. For security problems, see
[SECURITY.md](SECURITY.md).

## Layout

```
include/sshm.h   public API and its reference documentation
src/             the library
cli/             the sshm command
tests/           tests and the fuzzer
examples/        small programs that use the library
docs/, man/      documentation
```

## Testing

| Command | What it does | Needs |
|---|---|---|
| `make check` | All tests, in about 20 seconds | |
| `make check-sanitize` | The same, looking for memory errors, leaks and undefined behaviour | |
| `make check-valgrind` | Library tests under Valgrind | `valgrind` |
| `make fuzz` | Random attacks for 60 seconds, or `FUZZ_SECONDS=600` | `clang` |

One test needs root because it switches to another user. Without root it says that
it was skipped. To run it:

```sh
make check && sudo build/tests/test_endpoint
```

If Valgrind refuses to start and mentions `ld-linux`, install the debug symbols of
your C library (`libc6-dbg` on Debian and Ubuntu, `glibc-debuginfo` on Fedora).

Tests live in three programs: `test_channel.c` for honest peers, `test_hostile.c`
for malicious ones, and `test_endpoint.c` for connecting.

## Changing the code

- Add a test that fails without your change.
- Run `make check-sanitize`, and `make fuzz` if you touched `src/`.
- Code that reads `ch->peer` must load each value once and check it before use.
  See [docs/design.md](docs/design.md).
- Format C code with `clang-format -i`. The settings are in the repository.
- Changing the region layout or greeting means raising `HELLO_VERSION`.
