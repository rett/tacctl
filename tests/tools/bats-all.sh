#!/usr/bin/env bash
# bats-all.sh [-o <log>] [-t <timeout>] [-h]
#
# Runs the whole black-box bats suite (every tests/integration/*.bats) against
# dist/tacctl and ends with ONE verdict line, on standard output and as the
# last line of the log:
#
#   BATS-ALL PASS ok=<n> skip=<n> log=<path>
#   BATS-ALL FAIL ok=<n> notok=<n> skip=<n> log=<path>
#
# ok counts the passed tests, skip the skipped ones ('ok N name # skip ...' of
# the TAP), notok the failed ones. A FAIL verdict is preceded, last of the
# lines above it, by the failing tests, at most ten, one 'NOT OK: <number>
# <name>' line each, in the order of the TAP; the whole TAP is in the log (with
# the output of each failing test, bats --print-output-on-failure). A run is a
# PASS only when bats exited 0, no test failed and at least one test ran: a run
# that was killed, timed out, found no bats or lost its TAP is a FAIL, so "no
# verdict line" is never read as a pass. A FAIL whose notok is 0 comes with a
# 'bats-all: ...' line above it that says why (the exit status of bats, the
# timeout, the signal).
#
# It builds nothing: run 'make build' first (or 'make bats-all', which does).
# It refuses to run as root: the suite runs as an ordinary user, neither root
# nor one inside a sudo session (tests/README.md). SUDO_USER, SUDO_UID,
# SUDO_GID and SUDO_COMMAND are unset for bats. A test that needs zsh or fish
# fails with 'zsh is not installed' when it is missing: that is an
# environment-only failure, and it is shown, not hidden.
#
# The files run in parallel (bats --jobs, one file per job, the tests of a file
# in order) when GNU parallel is installed, BATS_JOBS jobs (default: the CPU
# count; BATS_JOBS=1 runs serially). Environment:
#   BATS_FILES  a space-separated list of files to run instead of all of
#               tests/integration/*.bats
#   BATS_JOBS   the number of jobs
#   BATS_FLAGS  flags for bats (default --print-output-on-failure)
# Standard input is /dev/null and bats runs under setsid. The default log is a
# new file under $TMPDIR (the tests' own sandboxes are there too: TMPDIR on
# /dev/shm is a third of the time, the fsync calls cost nothing there).
# -t is the timeout of the whole run (default 40m, timeout(1) syntax).
# Start it in the foreground of a tool that tracks its exit status (for an
# agent: the Bash tool with run_in_background), never with a trailing '&'
# inside another command, and never wait for it with pgrep -f.
# Exit status: 0 PASS, 1 FAIL, 2 usage or an unmet precondition.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2

bats=tests/bats/bats-core/bin/bats
log="" timeout="40m"
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) log="${2:-}"; shift 2 || exit 2 ;;
        -t) timeout="${2:-}"; shift 2 || exit 2 ;;
        -h | --help) sed -n '2,/^set -/p' "$0" | sed '$d;s/^# \{0,1\}//'; exit 0 ;;
        *) echo "bats-all: unknown argument $1" >&2; exit 2 ;;
    esac
done

if [[ "$(id -u)" -eq 0 ]]; then
    echo "bats-all: refusing to run as root: run it as an ordinary user (tests/README.md)" >&2
    exit 2
fi
if [[ ! -x dist/tacctl ]]; then
    echo "bats-all: dist/tacctl is missing: run 'make build' first (or 'make bats-all')" >&2
    exit 2
fi
if [[ ! -x $bats ]]; then
    echo "bats-all: $bats is missing: run 'make bootstrap' (it pulls the bats submodules)" >&2
    exit 2
fi

files=()
if [[ -n "${BATS_FILES:-}" ]]; then
    read -r -a files <<<"$BATS_FILES"
else
    files=(tests/integration/*.bats)
fi
for f in "${files[@]}"; do
    if [[ ! -f $f ]]; then
        echo "bats-all: no such file: $f" >&2
        exit 2
    fi
done
if [[ ${#files[@]} -eq 0 ]]; then
    echo "bats-all: no bats files to run" >&2
    exit 2
fi

jobs="${BATS_JOBS:-$(nproc 2>/dev/null || echo 1)}"
jobflags=()
if [[ "$jobs" != 1 ]]; then
    if command -v parallel >/dev/null 2>&1; then
        jobflags=(--jobs "$jobs" --no-parallelize-within-files)
    else
        echo "bats-all: GNU parallel not found, running bats serially (BATS_JOBS=1 silences this)" >&2
    fi
fi
read -r -a flags <<<"${BATS_FLAGS---print-output-on-failure}"

[[ -n "$log" ]] || log="$(mktemp "${TMPDIR:-/tmp}/tacctl-bats-all.XXXXXX.log")" || exit 2
: >"$log" || { echo "bats-all: cannot write $log" >&2; exit 2; }

child=""

# verdict <rc> <note>: count the TAP of the log, print the failing tests and
# the verdict line.
verdict() {
    local rc=$1 note=${2:-} ok notok skip v=FAIL
    skip=$(grep -cE '^ok [0-9]+ .*# skip' "$log")
    ok=$(grep -cE '^ok [0-9]+ ' "$log")
    ok=$((ok - skip))
    notok=$(grep -cE '^not ok [0-9]+ ' "$log")
    if [[ "$rc" -eq 0 && "$notok" -eq 0 && $((ok + skip)) -gt 0 && -z "$note" ]]; then
        v=PASS
    fi
    if [[ "$v" = FAIL ]]; then
        if [[ "$notok" -eq 0 ]]; then
            echo "bats-all: bats rc=$rc${note:+ ($note)}, no failing test in the TAP: see the log" | tee -a "$log"
        fi
        sed -n 's/^not ok \([0-9][0-9]*\) \(.*\)$/NOT OK: \1 \2/p' "$log" | head -n 10 | tee -a "$log"
        echo "BATS-ALL FAIL ok=$ok notok=$notok skip=$skip log=$log" | tee -a "$log"
        return 1
    fi
    echo "BATS-ALL PASS ok=$ok skip=$skip log=$log" | tee -a "$log"
}

# shellcheck disable=SC2317,SC2329  # called through the trap
interrupted() {
    if [[ -n "$child" ]]; then
        kill -TERM -- "-$child" 2>/dev/null || kill -TERM "$child" 2>/dev/null
        wait "$child" 2>/dev/null
    fi
    verdict 130 interrupted
    exit 1
}
trap interrupted TERM INT HUP

# The TAP goes to the log only: the log is the verdict's input.
setsid env -u SUDO_USER -u SUDO_UID -u SUDO_GID -u SUDO_COMMAND \
    timeout --kill-after=30 "$timeout" \
    "$bats" --tap "${flags[@]}" "${jobflags[@]}" "${files[@]}" </dev/null >>"$log" 2>&1 &
child=$!
wait "$child"
rc=$?
trap - TERM INT HUP
note=""
[[ "$rc" -ne 124 ]] || note="timed out after $timeout"
verdict "$rc" "$note"
exit $?
