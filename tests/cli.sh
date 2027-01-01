#!/bin/sh
# Tests of the sshm command and the examples. Run with 'make check'.
set -u

build=$(cd "${BUILD:-build}" && pwd) || exit 1
sshm=$build/sshm
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
export XDG_RUNTIME_DIR="$tmp"
failures=0

# expect NAME WANTED ACTUAL
expect() {
    if [ "$2" = "$3" ]; then
        echo "  ok    $1"
    else
        echo "  FAIL  $1: expected '$2', got '$3'"
        failures=$((failures + 1))
    fi
}

# transfer FILE [OPTION]: send a file through a channel and compare the result.
transfer() {
    "$sshm" recv ${2-} -w 20 t >"$tmp/out" 2>"$tmp/recv.err" &
    "$sshm" send ${2-} -w 20 t <"$1" 2>"$tmp/send.err"
    sent=$?
    wait $!
    received=$?
    cmp -s "$1" "$tmp/out"
    echo "$sent $received $?"
}

: >"$tmp/empty"
printf 'hello' >"$tmp/small"
head -c 50000000 /dev/urandom >"$tmp/large"
expect "empty input" "0 0 0" "$(transfer "$tmp/empty")"
expect "small input" "0 0 0" "$(transfer "$tmp/small")"
expect "50 MB input" "0 0 0" "$(transfer "$tmp/large")"

# The leak checker cannot inspect a hardened process.
ASAN_OPTIONS=detect_leaks=0
export ASAN_OPTIONS
expect "50 MB input, hardened" "0 0 0" "$(transfer "$tmp/large" --hardened)"
# There is no limit for root, and the sanitizer turns mlock() into a no-op.
if [ "$(id -u)" -ne 0 ] && ! grep -q __asan_init "$sshm"; then
    (ulimit -l 0 && exec "$sshm" recv --hardened -w 20 t) >/dev/null 2>"$tmp/recv.err" &
    "$sshm" send -w 20 t <"$tmp/small" 2>/dev/null
    expect "sender fails if the receiver cannot lock memory" 1 $?
    wait $!
    expect "receiver fails if it cannot lock memory" 1 $?
    expect "the limit to raise is named" 1 "$(grep -c 'ulimit -l' "$tmp/recv.err")"
fi
unset ASAN_OPTIONS

# Either side dying must make the other one fail.
"$sshm" recv -w 20 t >"$tmp/out" 2>/dev/null &
receiver=$!
{ cat "$tmp/small"; exec sleep 20; } | "$sshm" send -w 20 t 2>/dev/null &
sender=$!
while ! [ -s "$tmp/out" ]; do sleep 0.05; done
kill -9 "$sender"
wait "$sender" 2>/dev/null
wait "$receiver"
expect "receiver fails if the sender is killed" 1 $?

"$sshm" recv -w 20 t 2>/dev/null | head -c 10 >/dev/null &
"$sshm" send -w 20 t <"$tmp/large" 2>/dev/null
expect "sender fails if the receiver stops early" 1 $?
wait

"$sshm" recv -w 20 t >/dev/full 2>/dev/null &
"$sshm" send -w 20 t <"$tmp/small" 2>/dev/null
expect "sender fails if the output cannot be written" 1 $?
wait $!
expect "receiver fails if the output cannot be written" 1 $?

"$sshm" send t </dev/null 2>/dev/null
expect "send without a receiver" 1 $?
"$sshm" recv -w 0 t 2>/dev/null
expect "recv times out" 1 $?
expect "no files are left behind" "empty large out recv.err send.err small" \
    "$(ls "$tmp" | xargs)"

# A peer that is not on the list.
"$sshm" recv -u 54321 -w 2 t >/dev/null 2>"$tmp/recv.err" &
"$sshm" send -w 1 t </dev/null 2>/dev/null
expect "sender is refused" 1 $?
wait $!
expect "receiver keeps waiting for the right user" 1 $?
expect "refusal is reported" 1 "$(grep -c 'turned a peer away' "$tmp/recv.err" | sed 's/[1-9].*/1/')"

for arguments in "" "bogus" "recv" "recv a b" "send -w x t" "send -w -1 t" \
    "send -u no-such-user-x t" "recv --bogus t" "check extra"; do
    # shellcheck disable=SC2086 # the arguments are meant to be split
    "$sshm" $arguments </dev/null >/dev/null 2>&1
    expect "usage error: sshm $arguments" 2 $?
done
"$sshm" --help >/dev/null
expect "help" 0 $?
expect "version" "sshm $(sed -n 's/^#define SSHM_VERSION "\(.*\)"/\1/p' include/sshm.h)" \
    "$("$sshm" --version)"
"$sshm" check >/dev/null
expect "check" 0 $?

"$build/examples/server" example >"$tmp/server.out" 2>&1 &
server=$!
tries=0
until [ -S "$tmp/example.sshm" ] || [ $tries -ge 100 ]; do
    sleep 0.05
    tries=$((tries + 1))
done
expect "example client gets its reply" "HELLO THERE" \
    "$("$build/examples/client" example "hello there" 2>&1)"
expect "example server serves a second client" "AGAIN" \
    "$("$build/examples/client" example "again" 2>&1)"
kill "$server"
wait "$server"
expect "example server stops cleanly" 0 $?

[ $failures -eq 0 ]
