# tacctl tests

tacctl is a Go program (`cmd/tacctl`, `internal/...`) with a bash bootstrap
shim (`bin/tacctl.sh`). Its tests come in layers:

| Layer | Tool | What it proves | Where |
|---|---|---|---|
| Go unit tests | `go test -race ./...` with the fake runner, temp dirs and the test knobs | every package on its own: the PyYAML-compatible reader and writer, the store, the model, the renderers, the backend contract (with a stand-in backend), the lifecycle phases, the CLI's argument handling, exit codes and usage blocks | `internal/*/..._test.go` |
| Goldens | Go tests and bats `golden_diff` over `tests/fixtures/golden/*`, `tests/fixtures/store.*.yaml`, `tests/fixtures/model/*.json` | rendered artifacts byte for byte | both layers |
| Black-box bats | bats-core against `dist/tacctl` | the command line: output, exit codes, prompts, files and modes, the system commands run (PATH stubs) | `tests/integration`, `tests/e2e` |
| Differential | `tests/diff/run.sh` | the binary against a release tag (default the last bash release, `0.1.18`; `--against 0.2.0` for the last Go release) on the same inputs, success and error paths | on demand |
| Containers | rootless podman | real FreeRADIUS, real PAM logins on enrolled hosts, the cross-over from the bash release, a fresh install on a server without Go | on demand, never by `make test` |

## Running

```sh
make bootstrap       # first time: pull the bats submodules
make test            # make test-go, then the bats suite against dist/tacctl
make test-go         # go test -race ./..., with and without -tags testknobs
make test-bats       # make build, then the bats suite (integration, then e2e)
make test-integration
make test-e2e
make bats-all        # make build, then tests/tools/bats-all.sh: tests/integration as one run with a BATS-ALL verdict line
make build           # dist/tacctl: bin/tacctl.sh --build with the test knobs compiled in
make coverage        # go test -coverprofile; coverage/go.out, coverage/index.html and the total
make lint            # shellcheck (bin/tacctl.sh, config/linux, tests/helpers, tests/tools, tests/diff and its stubs,
                     #   tests/containers/{crossover,fresh}), gofmt, go vet, golangci-lint (pinned; prints how
                     #   to install it when missing), the manual page (make lint-man: the Man tests of
                     #   internal/cli and groff -k -ww), tests/tools/no-private.sh,
                     #   tests/tools/no-os-tempdir.sh (no read of the process's temporary directory),
                     #   tests/tools/no-shared-proc.sh (no pgrep -f, pkill -f or killall, and no /tmp
                     #   or /dev/shm path, in a test), no-logger.sh, no-short-yes.sh and doc-width.sh
make man             # rewrite the generated blocks of man/tacctl.1 from the code (below)
make test-pyyaml     # the yamlpy and conf PyYAML corpora regenerated with PyYAML and compared
make test-diff CORPUS=users   # the differential runner on one corpus
```

`newSandbox` starts every sandbox with a `state/tacctl.yaml` that holds
`bcrypt.cost: 10`, the lowest cost the configuration allows (the default is 12,
about four times the work, and bcrypt is most of the CPU of the tests that
add a user or change a password). A test that asserts the default cost, or that
`tacctl.yaml` is absent or holds only what it wrote, calls
`sb.defaultBcryptCost()` first, which removes the file and fails if it holds
anything else; `TestHashFamily` and `TestConfigGetAndTunables` keep the
default under test that way. A fixture that builds its own configuration
(`newSwEnv`, `newHarness`) does not hash a password and is not changed.

The tests of `internal/cli` run in parallel inside one process: the
sandbox helpers (`newSandbox`, `newHarness`, `newSwEnv`) and the helpers that
start a process on a pseudo-terminal (`startConsole`, `startCLIShell`,
`bashKeySession`: each is a process of its own, in a directory of its own) call
`parallel(t)`, and everything a test replaces (a dial, a prompt, a terminal check) is a
field of the `hooks` value of its invocation, not a package variable. A test
that cannot share the process calls `serial(t)` as its first statement
(Go runs every serial test before the first parallel one): those that set the
process environment, signal the process, or write a package-level registry
(`withFakeBackend`, `withPasswd`). The package runs with `-parallel 16`
(`go-test-shard.sh`, so `make gate-ci` and CI; `gate-go.sh` for the whole run):
its parallel tests mostly wait on timers and pseudo-terminals, so more of them
than the cores shorten the run. The whole package takes about six minutes
(about 24 serially). CI (`.github/workflows/test.yml`) runs it in two shards,
`tests/tools/go-test-shard.sh <index> <count>` (the top-level tests dealt
longest first by the durations in `tests/tools/cli-durations.txt`, each to the
shard with the least planned time, a serial test counting four times a
parallel one so the shards take about the same time; a test the file lacks
counts a short parallel one; `--check <count>` fails unless every test is in
exactly one shard, `--plan <count>` prints each shard's tests and planned
seconds, and `--regen <log>` rewrites the durations file from the log of a
`make gate-ci` or `make gate-go` run, the file's header says how: it only
balances the shards, never changes which tests run, and
`tests/integration/go_test_shard.bats` pins it), the ones without tags with the race detector, beside one job for
every other package, a static job (gofmt, `go vet`) and a lint job (`make
lint`, below). Every job keeps the Go build and module caches between runs
(`actions/cache`, one key per job and mode, with the Go version and the hash
of `go.sum`). `TestPropertyFuzz` (`internal/devconf/plan`, pure CPU on one
goroutine) runs 10 mutated devices per fixture under `-race` and 45 without
it (`race_on_test.go`, `race_off_test.go`): every fixture is covered either
way, and `make gate-go`, which has no `-race`, runs the 45. The test jobs install the tools that tests skip
without (`shellcheck`, `groff`, `less` and `man-db` for the completion block
and the man page's search and pager tests of `internal/cli`; `openssh-server`
and `openssh-client` for the `sshd -T` tests of `internal/console`): a skip is
silent in a green run, so a tool a test starts to need is added to the job's
`apt-get` step. Both tag sets run,
as `make test-go` does; `make gate-go` (`tests/tools/gate-go.sh`, which
`tests/integration/gate_go.bats` pins) runs the packages as one tracked run
that ends with a single `GATE-GO PASS|FAIL` line, a FAIL for a run that was
killed or lost a package, and whose `skipped=<n>` field counts the `--- SKIP`
lines of the log (the tests run with `-v`, the only way `go test` reports a
skip) with the names of the skipped tests, at most 20, listed above the line: a
test that skips for a missing tool passes silently, and an unexpected skip
count is how a green run shows it did not test what it should; the ten
slowest top-level tests of the run (`gate-go: slowest: TestX 47.1s`) follow
the skipped names, still above the verdict line. A FAIL verdict is preceded,
last of the lines above it, by the failing tests, at most ten `FAIL: <name>`
lines (from the `--- FAIL:` lines of the log, or, when no test failed, the
package of a `FAIL <package>` line), which `qargi feature verify` reads to name the failing
test. A run of the whole suite
(no package listed, no `--tags`) first runs `make lint-go` (gofmt, `go vet`
and golangci-lint in both tag sets, the Go half of the lint job of CI), so a
finding fails the run before any test runs (`lint-failed` in the verdict line,
the findings in the log; `--no-lint` leaves it out). Start it with a tool that notices the process
ending (an agent: Bash `run_in_background`), never with a trailing `&` and
never wait for it with `pgrep -f`; `GATE_TMPFS=1 make gate-go` keeps the tests' sandboxes on `/dev/shm` (the fsync calls cost nothing there: the run takes about a third of the time; the log and `GOCACHE` stay on disk); the bats suite has a run of its own, `make bats-all` (below), and the diff corpus and the container
matrix stay on the maintainer's machine.
`make gate-go` runs neither the race detector nor the test knobs, which CI
does (a data race, or a test that exists only with `-tags testknobs`, passes
it and fails the pull request): `make gate-ci` (`tests/tools/gate-ci.sh`,
which `tests/integration/gate_ci.bats` pins) runs what the workflow runs,
starting with its `lint` job (`make lint`, named `lint:<file:line>` in the
`failed=` list; a missing golangci-lint fails it, it is never skipped),
as one tracked run. It checks the shards first (`go-test-shard.sh --check
2`), then, for each tag set, every package but `internal/cli` with `-race`
and the two shards of `internal/cli` (the run without tags with `-race`, the
one with the test knobs without it, as the workflow has them; the script
stops with status 2 when the workflow's shard or tag matrix changes). Every
job runs, and the run ends with a single `GATE-CI PASS rc=0 jobs=7/7 ...`
line, or `GATE-CI FAIL ...` with `failed=<job>:<test>,...` naming each
failing test (a package when no test failed) and `races=` counting the data
races (`skipped=` counts the skips of all the jobs, a test that runs in
several jobs once for each, and the names are listed above the line as
`gate-go` does, followed by the ten slowest tests with their job,
`gate-ci: slowest: TestX 83.0s (cli0)`); it needs cgo, takes several times as long as `gate-go`, and is
started, read and sped up (`GATE_TMPFS=1`) like it.

The `lint` job of the workflow runs `make lint` on Ubuntu 24.04, with that
release's shellcheck and groff 1.23 and the golangci-lint the Makefile pins.
A development machine may have newer tools (groff 1.24 and shellcheck 0.11
have been seen), and `make lint` and the man search tests (`make lint-man`,
which runs `go test ./internal/cli` with `-run` set to `MAN_TESTS` in the
Makefile: the `TestMan<Word>` and `TestPty*Man` tests, not the `TestManaged*`
ones) must pass on both: a fix for a newer tool must keep the older one
passing. The page sets its own body margin (`.nr BP 7n`)
because groff 1.24 narrowed the default from 7n to 5n, and the pager search
of `tacctl man` assumes 7 (`TestManPageSetsTheBodyMargin`). `make hooks`
installs a pre-push hook that runs `no-private.sh`, `no-short-yes.sh`,
`no-os-tempdir.sh` and `no-shared-proc.sh` before a push, the lints that
need no tool and take well under a second.

A test stays inside its own sandbox so that runs can share a machine:
`t.TempDir()`, `BATS_TEST_TMPDIR` or the `TMPDIR` of its environment, never
`/tmp` or `/dev/shm` itself, and no `pgrep -f`, `pkill` or `killall` (they
match the processes of every other run; keep the pid; looking for or signalling
the children of a pid, `pgrep -P` and `pkill -P`, is fine). The lint
`tests/tools/no-shared-proc.sh` (`make lint-shared-proc`, part of `make lint`)
holds this: `-f` or `--full` after any options, `pkill` by name, the same
commands run through Go's `os/exec`, and a `/tmp` named by `mktemp`, `cd`, a
redirection, a `TMPDIR` assignment or a Go string literal. A line that must
name a shared path, such as the fallback for a `TMPDIR` too long for a socket
path, says `shared-proc-ok: <reason>` in a comment (a reason is required; the
comment never excuses a process-wide command), and no file is excused whole.

The temporary directory is
`Paths.TempDir`, the `TMPDIR` of the environment a test gives the
invocation, and the code never reads the process's
(`tests/tools/no-os-tempdir.sh`, part of `make lint`).

The bats files run in parallel (`bats --jobs`, one file per job, the tests of
a file in order) when GNU `parallel` is installed: `BATS_JOBS` sets the number
of jobs (default: the CPU count), `BATS_JOBS=1` runs serially. `BATS_FLAGS`
is passed to bats (default `--print-output-on-failure`).

The bats suite runs as an ordinary user: any account that is not root and is
not inside a `sudo` session, and no particular account name is needed. The
helper (`tests/helpers/tmpenv.bash`) sets `TACCTL_SKIP_SUDO=1`, so tacctl does
not re-execute itself through `sudo`, and unsets `SUDO_UID`; a test that
needs a calling user sets `SUDO_USER` itself (`as_user` in
`tests/integration/tiers.bats`) and one that needs none runs the binary with
`env -u SUDO_USER`, so start the suite from a normal login shell, not from
`sudo`. The callers the tests name (`tester` in the stubbed `id` of
`tests/integration/shell.bats`) are made up, not accounts of the machine.

`make bats-all` (`tests/tools/bats-all.sh`) runs every
`tests/integration/*.bats` as one tracked run and ends with one verdict line,
`BATS-ALL PASS ok=<n> skip=<n> log=<path>` or `BATS-ALL FAIL ok=<n> notok=<n>
skip=<n> log=<path>`, preceded on a failure by up to ten `NOT OK: <number>
<name>` lines; the whole TAP, with the output of each failing test, is in the
log (`LOG=<file>` or `-o <file>` names it; the default is a new file under
`$TMPDIR`). The script builds nothing (it says so when `dist/tacctl` is
missing; the make target runs `make build` first), refuses to run as root, and
unsets `SUDO_USER`, `SUDO_UID`, `SUDO_GID` and `SUDO_COMMAND` for bats. It runs
the files in parallel (`--jobs`) when GNU `parallel` is installed (`BATS_JOBS`
and `BATS_FLAGS` as above), and
`BATS_FILES="tests/integration/a.bats tests/integration/b.bats"` runs those
files instead of all of them. A test that needs a tool the machine lacks (zsh,
fish) fails with `... is not installed`: that failure is shown, not hidden. Only
its final `BATS-ALL PASS` line counts as a pass. The time depends on
the number of jobs (the slowest file bounds a parallel run, the sum of all of
them a serial one); two small files take about 20 seconds. Start it with a tool that notices the process ending
(an agent: Bash `run_in_background`), never with a trailing `&`, and never wait
for it with `pgrep -f`.

Run a single file or test (after `make build`):

```sh
tests/bats/bats-core/bin/bats tests/integration/user_crud.bats
tests/bats/bats-core/bin/bats --filter 'user add' tests/integration/user_crud.bats
go test -run TestStoreApply ./internal/backend
```

Test-time tools: bash, GNU coreutils, `parallel` (optional), `zsh` and `fish`
(`tests/integration/completion_shells.bats` runs the generated completion
scripts in the real shells and fails, naming `apt install zsh fish`, when one
is missing), `ssh-keygen` (the release-binary tests sign with a key made at
test time), `script` (util-linux: it gives `tacctl ssh` the terminal it
requires), and `python3` for a few bats assertions that read JSON and for the
generators below. The binary itself runs no python3.

## Layout

```
tests/
├── bats/                # vendored bats-core + helpers (git submodules)
├── helpers/             # setup.bash, tmpenv.bash, mocks.bash, fixtures.bash, fakedev.bash (the fake network device, below)
├── fixtures/
│   ├── tacquito.*.yaml  # tacquito.yaml fixtures (every one must import into the store without --force)
│   ├── legacy.*.yaml    # tacquito.yaml inputs for the importer and the upgrade gate (edge cases, unrepresentable content, the old installer's output)
│   ├── store.*.yaml     # store.yaml fixtures; store.X.yaml is exactly what importing tacquito.X.yaml writes
│   ├── model/           # golden model JSON (what 'store show --json' prints for a fixture)
│   ├── systemd/         # unit files of earlier releases
│   ├── devconf/         # device configuration reads: captures and reference texts per vendor, and the fake device's transcripts (below)
│   └── golden/          # expected rendered output: device configs, tacquito.X.rendered.yaml,
│                        #   radius.<family>.*, drop-ins, rendered.json, the templates manifest,
│                        #   the Linux installer headers, tacctl.overrides.yaml,
│                        #   managed.<template>.<scope>.txt (what `devices.Managed` renders)
├── integration/         # the command line against real files in the test's tmpdir
├── e2e/                 # whole command flows with stubbed system commands
├── diff/                # the differential runner, its corpora, stubs and state roots
├── tools/               # no-private.sh, no-os-tempdir.sh, no-shared-proc.sh and no-short-yes.sh (lint), gate-go.sh and gate-ci.sh (the Go tests as one run with a verdict line, the second as CI runs them), bats-all.sh (the bats suite of tests/integration as one run with a verdict line), pyyaml-corpus.py, usage-goldens.sh, permcheck.py and permcheck-baseline.txt (the lab permission check, below), pre-push, release-preflight.sh, release-stamps.sh and release-reproduce.sh (the release checks, docs/releasing.md)
├── containers/radius/   # real FreeRADIUS in podman
├── containers/hosts/    # 'host enroll|sync|unenroll' for real, server and client containers
├── containers/crossover/ # the upgrade from the bash release to the Go binary, and back
└── containers/fresh/    # a fresh install with the README one-liner on a server without Go
internal/testpty/        # a pseudo-terminal harness for Go tests (below)
```

Go tests live beside their packages; their own inputs are in each package's
`testdata/`.

No private key is kept in the repository, not even a test one: the release
binary tests of `tests/integration/shim.bats` generate an ed25519 key pair
and its `allowed_signers` line in `setup_file`, under the file's tmpdir, and
sign their release assets with it at test time.

## The 0.2.1 test files

The device registry, `tacctl ssh`, the shell and the completion scripts have
their own bats files beside the older ones; each stubs every program it would
reach (`ssh`, `ssh-keyscan`, `sudo`, `journalctl`, `logger`) and records the
argv, so nothing leaves the machine and no secret may appear in one.

| File | What it covers |
|---|---|
| `integration/device_cli.bats` | `tacctl device`: the registry file (`devices.yaml`, 0600, snapshot on every write, `backup restore` and `backup diff` including it), add/remove/rename and the field setters, CSV/YAML import and export, generic and duplicate names, the namespace shared with enrolled hosts, host-key pinning (`add`, `--host-key`, `--no-host-key`, `hostkey show\|accept\|set`) and the generated `known_hosts` |
| `integration/config_snmp.bats` | `config snmp` (the default) and `scope snmp` (a scope's settings, its credentials file `snmp/<scope>.yaml` 0600 in a 0700 directory, the default beneath it and the label of each value, the allowed clients in order, the contact, `clear`, a rename and a removal, the lookup with the credentials of the device's scope) against the stub agent `tacctl _snmp-agent`; a `tacctl.yaml` and a `devices.yaml` without the new keys stay byte-identical |
| `integration/device_snmp.bats` | the SNMP name hint of `device add` and the `SNMP name` row of `device check` (and `--json`), and the vendor the device names (`device add`, the `Vendor` row, `device vendor --from-device`), against the stub agent `tacctl _snmp-agent` on 127.0.0.1 |
| `integration/device_snmp_override.bats` | a device's own SNMP settings (D72): `device snmp <name>` (the `snmp:` map of `devices.yaml`, written only when set and byte for byte what it was after `clear`; the credentials file `snmp/devices/<name>.yaml`, 0600 in a 0700 directory, never printed but by `show --reveal`), the order device, scope, default, built-in and its labels in `device show`, `scope snmp show` and `device config show`, rename and remove carrying the file and a leftover refused, the `device check` lookup against the stub agent with the device's own community and port, a snapshot and its restore (also a restore of a snapshot made before the credentials, which leaves no device file), a credentials file that cannot be parsed (`clear` removes it unread, `community` replaces it), the SNMPv3 user's name shown to the engineer tier and above only, and the engineer's reads (logged `secret-read kind=snmp-device`) and refusals |
| `integration/config_templates.bats` | extended with the SNMP and NETCONF steps of the walkthroughs (not configured, v2c, the client order, the unfilled line, `--name`, `--server`, `--source`, the Cisco superuser-only NETCONF step) and the goldens `golden/snmp/cli-<vendor>-lab.conf`; the WTI IP Tables step (D42): the caution kept as the introduction, the scope's list, the global fallback, a scope with no list (the commented DROP), an IPv6 permit skipped, `--source` in the rules, and the golden `golden/iptables/cli-wti-lab.conf` (`config_radius.bats` has the RADIUS one, `golden/iptables/cli-wti-radius-lab.conf`) |
| `integration/device_scan.bats` | `device scan`, `discover`, `check`, `list --scan\|--probe`: `journalctl` answers with the made-up records of `tests/fixtures/sightings/`, the RADIUS auth log is a fixture file, `ssh-keyscan` answers with keys generated for the tests; the seen cache (`$TACCTL_VAR_LIB/devices-seen.json`), resumption after the cursor, the scan-time notices and the `Device notices` section of `status`; the clock is `TACCTL_TEST_NOW`, the zone UTC |
| `integration/ssh_cli.bats` | `tacctl ssh` and `device client-config`: a `sudo` stub records the drop to the invoking user and an `ssh` stub records its argv (the options of each vendor profile, the pin, the login, no agent and no identity), who is admitted and the logged refusals, `-l` refused, the key-mismatch text, the Include fragment; `script` provides the terminal |
| `integration/shell.bats` | `tacctl shell -c` and batch input through a `sudo` stub, exit statuses, the history file and its redaction, the lists a tier is shown (a disabled account is listed no command; an answer without a tier is the read-only list). The interactive mode is the Go pty tests'; the background lookup of the tier (a slow or failing root side never holds the editor up, a retry after 30 s) is `internal/cli/shell_view_fixes_test.go`. |
| `integration/completion_shells.bats` | `tacctl completion zsh\|fish` in a real zsh (`compinit`, `compadd` captured) and a real fish: the scripts parse and answer with the words `tacctl __complete` gives |
| `integration/tiers.bats` | extended with `host provisioner` refused to the engineer, operator and read-only tiers (as are the rest of the host deployment verbs to an engineer), and with the `ssh` and `device` rows per tier, the `env_keep` line (no other environment is let through) and the refusal of a `SUDO_USER` that is not the account of `SUDO_UID`; also the groups that lost their tier setting: a custom or built-in group (`operator`) at priv-lvl 15 with no setting holds its members at the operator tier, and a sync gives them the operator tier and prints the repair instead of refusing; `device config apply` and `shapes` the superuser's alone (no sudoers row for a lower tier, the engineer included; the cache's alias names `apply`, not `shapes`) |
| `integration/host_provisioner.bats` | `tacctl host provisioner <name> rotate`: an `ssh` stub keeps each script copied to the host (numbered, in order), answers the proof with the id and the host keys it is told to (`PROOF_UID`, `PROOF_KEYS`, `PROOF_FAILS`) and fails a create or remove run on request (`FAIL_CREATE`, `FAIL_REMOVE`); keys are real ones made by `ssh-keygen` in the test directory. The order of the steps (create over the login in use, proof in a new connection with its options, registry, audit line, then the removal over the new account), a failed proof that removes the account and leaves the registry, one that never deletes an adopted account (only the line it added), a second run while the host's lock is held, the proof's ssh with the pinned-keys known_hosts options, a failed creation or removal, the refusals, `--dry-run`, and with `script` as the terminal that a typed `--password` reaches no call, script, state file or log |
| `integration/scope_breakglass.bats` | `tacctl scope breakglass` (D55): add/list/remove and the default role, `tacctl.yaml` holding names and roles only (written only when set, byte-identical after the last removal), the refused names (shape, reserved, the Junos `remote`, a tacctl user of the scope, a template-user or class name, a name differing only in case), the user verbs refusing a break-glass name (`user add`, `user scope add\|replace`, `user rename`), per-scope isolation, rename and remove, the `scope show` line, the one-line `config validate` warning, and the placeholder (`secret 9 <TYPE9-HASH>`, never `algorithm-type scrypt secret`) and `Unfilled` line in `config cisco\|juniper\|wti` |
| `integration/breakglass.bats` | `tacctl breakglass hold\|release\|list` (D121-D126), `hold` under `script` as the terminal: `--reason` and the terminal required, the name typed back (a wrong one changes nothing), one restart at the hold and one at the release, the carved `tacquito.yaml` (the /16 gone, a comment naming the device, never the reason, `store.yaml` unchanged), the original bytes after the release, `list` and `--json`, the rows of `device show\|list`, `status` and `scope lookup`, `device address\|remove` refused while held and `rename` following, the refusals (unknown device, loopback, no scope covers it), `device config pull` refused and `plan` marking the cover page, and `rollback` refused in the dry run and with `--apply` while a hold stands |
| `integration/server.bats` | `tacctl server addresses` (0.2.21) with the real binary: the usage, `add` setting the one address and saying what is left to do, the refusals of the one-address limit (`add` while one is set, `remove` of the only one, a list of more than one, a host name, loopback, unspecified and link-local addresses), an entry that is at the address already (the move of the login runs the client script here, so the Go tests have it), the walkthroughs and `config linux script` taking the recorded address with `--server` winning, the audit lines, and no tier row (the tiers sudoers text is as 0.2.20 wrote it) |
| `integration/group_reset.bats` | `tacctl group reset` (D51): the diff of each built-in (default and `--preset`) and of `engineer`, `already canonical` without a prompt, `--dry-run` writing nothing (the store and `tacctl.yaml` byte-identical), the refusals (a custom group, no terminal without `--yes`), `--only`, `--yes`, the prompt answered `y` and `n` with `script` as the terminal, the audit line (`logger` stub), the sibling catchall of the lockout guard, and that a lower tier, the engineer included, is refused by the gate; the Go tests (`internal/cli/group_reset_test.go`, `internal/policy/canonical_test.go`) hold the golden diffs in `internal/cli/testdata/reset/` (`go test ./internal/cli -run TestGroupResetGoldenDiffs -update-reset` rewrites them) |
| `integration/group_privilege_reset.bats` | `tacctl group privilege reset <group> [--dry-run] [--yes]` (WP10.5h): `already canonical` without a prompt, `--dry-run` writing nothing (the store and `tacctl.yaml` byte-identical, no audit line), the diff with the `no privilege exec level N ...` lines for the entries removed, the refusal without a terminal and without `--yes`, `--yes` with the audit line and a second run changing nothing, the prompt answered `y` and `n` with `script` as the terminal, the empty list an old `clear` stored shown as a change to the shipped default, a custom group's override removed (nothing stored empty), the same diff and result as `group reset --only privileges`, and the removed `clear` answering as an unknown subcommand; the Go tests (`internal/cli/group_section_reset_test.go`) hold the golden diffs in `internal/cli/testdata/reset/` (`privilege_*.golden`) |
| `integration/group_commands_reset.bats` | `tacctl group commands reset <group> [--dry-run] [--yes]` (WP10.5h): the same cases for the command rules (the diff of rules and the default action, a custom group's override removed with the warning for a group left without rules, the sibling catchall of the lockout guard as in `group reset`, the same diff and result as `group reset --only commands`, the removed `clear`); the Go tests hold `commands_*.golden` and that no tier below the superuser, the engineer included, may run either reset |
| `integration/rollback.bats` | `tacctl rollback <version> [--apply] [--yes] [--hosts]` (D73): a 0.2.5 state is built with the verbs that write the formats a 0.2.3 binary does not read (a device's own SNMP settings and credentials, the `device.config` keys, the password cache's tiers, the records of a pull, the tiers sudoers drop-in as 0.2.5 writes it); the refusal of `0.2.2`, `0.2.1`, `0.2.4` and unknown words; the dry run lists every step and warning and leaves every state file byte for byte (and takes no snapshot); `--apply` refuses without `--yes` while a setting is dropped and needs none without one; the snapshot (taken first, holding the 0.2.4 form and the devices' credentials), the three converted files and the rewritten tiers drop-in, `store.yaml` byte-identical, `snmp/devices/` and the records left, `device list` and `config validate` still working, and a second `--apply` changing nothing; the gate (engineer, operator and readonly refused, a superuser allowed); `--hosts` accepted and touching no host; `rollback 0.2.9` (0.2.10 plan): the dry run lists every step and writes nothing, `--apply --yes` removes `device.apply.transport`, the `netconf_scope` keys and the devices' `netconf:` maps and leaves the drop-ins and the records byte for byte, a state without them has nothing to convert, `0.2.8` is refused the one-release-at-a-time way, a pending or unknown apply stops both targets (the dry run too), and the superuser's alone |
| `integration/shim.bats` | extended with the release-binary tests (below) |
| `integration/console_cli.bats` | `tacctl console`: `console.yaml` (0600, snapshots, `backup diff`/`restore`, the stored tier and user switches of older files ignored and kept), the settings, `console system-shell` per tier and per user (superuser-only setters, readable by operators), `console show` with a stubbed `sshd -T` (the red warning when sshd does not force the console, still forwards or allows key logins), `console install\|remove\|check` |
| `integration/console.bats` | the login console run as `tacctl-console` (a symlink to `dist/tacctl`): `-c` and its guard, sshd's `ForceCommand` form with `SSH_ORIGINAL_COMMAND`, batches, the per-line `sudo [-n] TACCTL_CONSOLE=<session>` argv, the session log lines, `system-shell`'s refusals. The terminal side is `internal/cli/console_pty_test.go` |
| `integration/console_passcache.bats` | the password cache (D70): `console password-cache tiers\|idle\|max`, the user's own `on\|off` (written only when set, refusals write nothing, `console show`), `console forget`, the `_console-policy` fields for a tier that has the cache, and the console and `tacctl shell --password-cache` on a pseudo-terminal (`script(1)`) with a `sudo` stub that saves the environment it was given: `TACCTL_ASKPASS` reaches the lines that use the cache (`ssh`, `device config pull`) in that environment and never in sudo's arguments, not the others, and the socket is gone with the session; the `_askpass` helper answers nothing without a cache. The agent, the socket checks and the lifetimes are `internal/askpass`'s Go tests; the root side of a pull and of `tacctl ssh` against a real agent, and the console on a pty with a store from outside, are `internal/cli/password_cache_test.go` and `console_pty_test.go`. |
| `integration/config_devices.bats` | `tacctl config devices` (D68): the six defaults and where each stands, each setter writing `tacctl.yaml` and passing `config validate`, the apply keys (`apply-confirm-timeout`, `apply-pause`) written only when set and refused by `validate` out of range, the refusals (out of range, an unknown word) writing nothing, and the usage |
| `integration/timeout_scale.bats` | The timing scale (0.2.22): `config devices timeout-scale`, `scope timeout-scale` and `device timeout-scale` and their order (device, scope, server, 1), `device show`, `device list --json` and `scope show` naming a scale above 1 and nothing at 1, a value outside 1 to 10 refused, `config validate` on a hand-edited key, and `rollback 0.2.21|0.2.9` taking the keys out of `tacctl.yaml` and `devices.yaml` (the dry run writes nothing, a second run has nothing to convert) |
| `integration/device_config_pull.bats` | `tacctl device config pull` against the fake device (`tacctl _fake-device` with `TACCTL_TEST_DEVICE_DIAL`): one Junos device over NETCONF recorded, audited and shown by `device list` and `device show`, `--all` with three devices and `--json`, a wrong password stopping the batch, no pinned key, a different key and the invoking user checked first, `--concurrency` never above `device.config.max_concurrency`, a Cisco device over the ssh command line, NETCONF off falling back under `auto` and not under `netconf`, and differences with no secret value printed or kept |
| `integration/device_config_diff.bats` | `tacctl device config diff`: a device that agrees is ok in every section (exit 0 even with `--exit-code`), `-` and `+` lines with `--exit-code` 2 and no secret value shown, a device never pulled named with the command that reads it, `--pull` with the pull's exit status, the usage and the options that need `--pull` |
| `integration/device_config_plan.bats` | `tacctl device config plan` against the fake device: a device that agrees is consistent with no region, the report with one region, the check and the follow-up as a comment (nothing after the region is a line to type) and no secret value, `--plain` and the wrong arguments (exit 2), `--json`, `--backout`, `--out` at 0600 refused over a file unless `--force`, `--out-dir` with the cover and each back-out, `--converge` and `--from`, a device never pulled or stale or whose pull failed (exit 1), a statement a group supplies refused from the plain view, a Cisco device in the dialect its image says (the ssh flag decides nothing, a record without the image needs a pull), and the confirm timeout |
| `integration/device_config_list.bats` | `tacctl device config list` and `forget`, and the CONFIG column of `device list`: `never` for devices not pulled and `-` for a WTI unit or a device in no scope, `ok`, `differs` (after a change of the store, with no new pull) and `failed`, `forget` of one, many and `--all` (superuser only, the sections file goes with the record), `device import --replace` dropping the record, `--json` and the filters validated |
| `integration/device_reports.bats` | `device reports generate --format pdf --stdout` with `TACCTL_TEST_PDF_TOOL` naming a stub (`%PDF-1.7`, then its standard input): the escaped report document the tool is given, the arguments and the environment it is run with, every type, a missing tool refused first with the fix, a tool that fails or makes no PDF writing nothing, and the format in the usage. The stored reports need a Linux account for the user, so `internal/cli/device_reports_pdf_test.go` carries storing and the rest of the verbs |
| `integration/device_apply.bats` | `tacctl device config apply` and `device config shapes` against the fake device with a configure model (`fake/junos-apply`): the superuser's only and before any login; `--check` (the device's own check, nothing committed, the shape and the record kept, `--json`, `--exit-code`); the review typed back, then the commit, the proof and the confirm; a wrong answer changing nothing; no terminal needing `--confirmed --yes`; an unknown shape skipped and a seeded one applied; a refused fresh login rolled back; a dropped session left `pending` and settled by the next run; another editor's change and a held exclusive session refused; a statement the device refuses; `--hold`, `--max`, `--section`; Cisco, WTI and a break-glass hold refused before any login; `shapes list`, `--show`, `--json`, `seed`; the setters' line and `--apply` |
| `integration/device_onboard.bats` | `tacctl device onboard` against `fake/junos-blank`: the superuser's only, before anything is sent; no terminal needing `--host-key` and then only `--check`; the registration and the read as the local account; the trust question, the review, the two passwords and the TACACS+ sessions after the commit; a refused or wrong fresh login rolled back with the local account untouched; a declined question; a device that has a server refused; `--login root` through the csh wrapper; a break-glass account and a held address |
| `integration/device_config_login.bats` | `--login <local-user>` on `device config pull`, `diff --pull` and `plan --pull`: the tier denial, one device by name only, the record and the log line saying `local:<account>` and never the user's password, no terminal and no password, `root` only on a device never read as the user, a held device refused |
| `integration/device_collect.bats` | `tacctl device collect`: the superuser's only, before anything is sent; no terminal needing `--host-key`, one address and `--yes`; one table and nothing kept; `--json`; `--register --yes` through `device add` with the key pinned and the first record kept; `--login` with a one-shot password; a declined question, a refused password and a key that is not the trusted one; a registered, unanswered or held address refused before anything is sent; a host that is not Junos; `--discovered` |
| `integration/device_enroll.bats` | `tacctl device enroll`: without a terminal `--host-key` for one address and nothing scanned otherwise; `--host-key --vendor --name` registered, pulled, renamed to the device's own name and planned with one snapshot; the name typed on a pty, the vendor asked, a refusal mid-list leaving the first device registered and its key in `known_hosts`; the audit lines |
| `integration/device_sync.bats` | `tacctl device sync`: the superuser's only; the preview writing nothing and logging in to nothing; `--apply` needing `--yes` without a terminal and writing once, audited; a set field kept and `--overwrite` showing the old value; a host name that does not resolve to the address only (`TACCTL_TEST_RESOLVE`); a value the registry would not accept; `--json`, a device with no record and the selectors |
| `integration/config_linux.bats` | extended with the server's own accounts: the fourth `TAC_USERS` field (`useradd -s`, `usermod -s`, `tac-console` following the shell, the summary's `console:` count) and the remove script giving `/bin/bash` back |

**Terminal tests.** `internal/testpty` runs a program on a pseudo-terminal
(no cgo, no new module: `golang.org/x/sys/unix`): the program gets a new
session with the pty as its controlling terminal, so Ctrl-C, Ctrl-Z and
Ctrl-\ typed on the master reach its foreground process group as on an ssh
login. Every session has a hard deadline (10 s in `internal/shell`'s tests),
after which the whole process group is killed and every later `Expect` fails,
so a test never hangs. `internal/shell/pty_test.go` starts the test binary
again in a helper mode and drives the real shell with it: the prompt, Tab
completion, history search, the paste rule, Ctrl-C at the prompt and during a
running command (the child reports its own state), Ctrl-Z ignored.

**Release-asset tests** (`integration/shim.bats`): `setup_file` makes an
ed25519 key and its `allowed_signers` line (no key is kept in the repository);
the tests build a release directory (`SHA256SUMS` signed with
`ssh-keygen -Y sign`, a stand-in binary built from the tree's commit), put a
`wget` stub in front that serves `TACCTL_RELEASE_BASE_URL` as a directory, and
run the shim in a tree checked out at a tag. They prove the download is used
only at an exact tag, that a bad signature, a checksum mismatch, a binary of
another commit, a missing key or a missing `ssh-keygen` falls back to
building with the one-line reason, that a branch never downloads, and that arm64 hosts get the arm64 Go tarball and release asset.
`TACCTL_RELEASE_BASE_URL` (the base of the release URLs, default the GitHub
release download URL) is read by the shim only, for these tests;
`make release-verify` and `bin/tacctl.sh --verify-release` check real assets
(`ALLOWED_SIGNERS=<file>` for a trial key, see `docs/releasing.md`).

**`TACCTL_SSHD_DROPIN`** (sshd's drop-in for the console,
`/etc/ssh/sshd_config.d/tacctl-console.conf`; the `Include` check reads
`sshd_config` beside its directory; the engineer tier's drop-in,
`00-tacctl-engineer.conf`, is written beside it; the earlier `tacctl-engineer.conf` is
removed), **`TACCTL_SSH_DIR`**
(`/etc/ssh`, where this machine's `ssh_host_*_key.pub` are read),
**`TACCTL_CLIENT_PAM_DIR`** (`/etc/pam.d`, where the client script writes
tacctl's PAM files, which `install` and `upgrade` look for to tell whether this
machine's own login is set up; the variable the script reads) and
**`TACCTL_SHELLS_FILE`** (`/etc/shells`) are pointed into the test's tmpdir by `tmpenv.bash`, the Go
sandboxes and the lifecycle tests alike; `sshd` and `systemctl` are always
stubs. The console's own path (`/usr/local/bin/tacctl-console`) moves only
with `TACCTL_TEST_ROOT`.

**`TACCTL_VAR_LIB`** is the root of tacctl's variable data (`/var/lib/tacctl`:
`ssh/known_hosts`, `devices-seen.json`, `tier-pinned`, `operator-policy-noted`, `linux/`); `tmpenv.bash` points it
into the test's tmpdir and `internal/cli/sandbox_paths_test.go` guards that no
lifecycle test touches the host's.

### Rollback against the real 0.2.3

`internal/cli/rollback_test.go` `TestRollbackRealOldBinary` builds the 0.2.3 release from an archive of its tag (`go build -tags testknobs`, the vendored modules; about 15 seconds) into a temp directory and runs its `config validate`, `console show` and `device list` (and, after, `device show`, `scope snmp show` and a `device location` write) against the same sandbox state before and after `tacctl rollback 0.2.3 --apply --yes`: before, each refuses the 0.2.5 form with the message that motivated the step (`unknown config key`, `unknown key 'password_cache'`, `unknown key 'snmp'`); after, each accepts it and 0.2.3's `config validate` says the configuration is valid. It is skipped, with the reason, when `git`, `tar`, `go` or the tag is missing, or the build fails; `-short` skips it, and `-args -old-bin=<binary built that way>` skips the build. The sandbox variables are the same as the bats suite's (`tests/helpers/tmpenv.bash`); 0.2.3 reads them like this release. `internal/conf/rollback_test.go` also reads the schema of the 0.2.2 and 0.2.3 tags and holds `Known022` (0.2.2) and `Known022` with `Added023` (0.2.3) to them, and fails when `schema.go` gains a key family that is in no table; `internal/tier/rollback_test.go` holds the frozen text of 0.2.3's sudoers drop-in to the golden file of the tag; `internal/console` (`accepts023`) and `internal/lifecycle` carry fixtures of 0.2.3's `console.yaml` and `devices.yaml` parsers.

`TestRollbackRealOldBinary029` does the same with the 0.2.9 tag against a 0.2.10 state (the transport setting, a scope's and a device's NETCONF service setting, an apply record with a `via` field): its `config validate` and `device list` refuse the state before the rollback and read it after, and `device config list` reads the records. It is skipped, with the reason, as the 0.2.3 test is, and `-args -old-bin-029=<binary>` skips the build.

## The 0.2.3 Go test files

Beside the bats files above, the packages added these (every one sandboxes the
paths it touches; `go test ./internal/...` runs them all):

| File | What it covers |
|---|---|
| `internal/cli/engineer_nosync_test.go`, `engineer_global_test.go` | The condition on the engineer tier (D48, D58): `syncInputs` reads everything a `host sync` of each registered host is built from (the script it would send, the console policy of this server's own entry, the host registry, the pins and recorded addresses, the `linux.*`, `host.*` and `tier.*` settings, the scope and prefix that answer each address) and `TestEngineerRowsWriteNoGlobalSetting` runs every command line an Engineer row opens, with a sandboxed model, and fails with the line and the field when `tacctl.yaml`, `console.yaml`, the SNMP files or any sync input differs afterwards; `TestSyncInputsSeeEveryInput` proves the reader sees a change to each input (the mutation proofs) |
| `internal/cli/engineer_fixes_test.go`, `engineer_h_test.go`, `engineer_i_test.go` | The reviews of the engineer tier: an unreadable `tacctl.yaml` or an invalid `tier.<group>` never leaves the band, a capped engineer keeps the console's lockdown, every verb that lowers a tier syncs this server, a group at priv-lvl 15 records its tier and an ambiguous one holds only its members at the operator tier, the engineer sshd drop-in with and without the console, `console check`'s stale-membership and local-administrator cases, `--staging --name` failing closed |
| `internal/tier/ambiguous_test.go`, `internal/policy/tiergroups*_test.go`, `internal/lifecycle/tiers_test.go` | The gate's treatment of ambiguous groups; which groups at priv-lvl 15 need a recorded tier (only the built-in `superuser` is exempt) and the pin writing only those; the upgrade's one-shot pin and its marker (never again, none after a failure or through an unreadable `tacctl.yaml`) |
| `internal/cli/shell_view_test.go`, `shell_view_fixes_test.go` | D56: for every tier, every verb of the completion tree is listed exactly when the gate would run it, the `?` and `help` notes, the background lookup of the tier (3 s, retry after 30 s) |
| `internal/cli/host_provisioner_test.go`, `host_provisioner_safety_test.go`, `internal/hosts/rotate*_test.go`, `revoke_test.go` | `host provisioner rotate` through the scripted runner: the order of the steps, the create and remove scripts as text, the adoption and refusal rules, the lock, the proof's ssh options; and the client script's `TAC_REVOKE_ENGINEER` option |
| `internal/cli/scope_snmp_test.go`, `scope_breakglass*_test.go`, `internal/conf/snmp_test.go`, `breakglass_test.go`, `internal/cidr/snmp_test.go`, `internal/snmpcred/scope_test.go`, `internal/policy/snmp_test.go`, `internal/devreg/location_test.go` | The per-scope SNMP settings and credentials, the client list rules, the break-glass record and its refusals, the device location |
| `internal/cidr/subtract_test.go`, `internal/model/breakglass_test.go`, `internal/conf/breakglass_hold_test.go`, `internal/render/tacacs/hold_test.go`, `internal/render/radius/hold_test.go`, `internal/devconf/plan/hold_test.go`, `internal/lifecycle/rollback_hold_test.go`, `internal/cli/breakglass_test.go` | The break-glass hold: the subtraction (tables and a random property test for both families), the carved model, the record's schema, both renderers with goldens (`tacquito.hold.rendered.yaml`, `radius.hold.conf`: a /24 minus a /32, a /32 equal to the hole, overlapping scopes, two holes in one /24, a tagged /32 and /28, an IPv6 /64, a RADIUS-only and a TACACS+-only scope) and the property that every address that is not held keeps its scope, the plan's report line, cover mark and after-steps, the rollback refusal, and the verbs end to end (hold, release, every display, the refusals, the engineer's read-only list, what the report says is carved and its warning from the seen data, a restart that failed, a hold made meanwhile, a hand-written key with a dot, the entries that are not usable holds, orphan records) |
| `internal/devices/snmp_test.go`, `breakglass_test.go`, `iptables_test.go` | The SNMP step, the break-glass step and the WTI IP Tables list of the three walkthroughs, whole, per vendor and case (goldens in `tests/fixtures/golden/` and `golden/snmp/`) |
| `internal/policy/baseline_test.go`, `canonical_test.go`, `tacquito_test.go` | The baseline command rules and privileges of the four roles decided by `tacquito_test.go`'s emulator of tacquito's authorizer (the regex wrapped, a missed match falling through, `*` deciding at once), the nesting of the roles, the regex lint and the Junos set sizes; the canonical state `group reset` compares against |
| `internal/cli/group_reset_test.go`, `group_section_reset_test.go` | `group reset`, `group privilege reset` and `group commands reset`: the golden diffs in `internal/cli/testdata/reset/`, the refusals, the writes, the audit lines |
| `internal/cli/rollback_test.go`, `internal/conf/rollback_test.go`, `internal/console/rollback_test.go`, `internal/devreg/rollback_test.go`, `internal/lifecycle/rollback_test.go`, `internal/tier/rollback_test.go` | `tacctl rollback`: each file's conversion, the round trip through a 0.2.3-style parser, the warnings, the sudoers drop-ins, and the real 0.2.3 binary (below) |
| `internal/cli/man_gate_test.go`, `man_gen_test.go` | The man page gate and its generated blocks (the notes on the manual page gate above; `make lint-man`, `make man`) |
| `internal/console/dropin_order_test.go`, `internal/lifecycle/engineer_dropin_test.go`, `preset_notice_test.go` | The engineer sshd drop-in sorts before the console's (with `sshd -T` where sshd is installed), its rename at upgrade, and the upgrade notice for 0.2.2's engineer preset |
| `internal/hosts/lockdown_test.go`, `internal/console/dropin_order_test.go` (`TestLockdownDropInSortsFirst`, `TestLockdownDropInInSshd`), `internal/cli/emergency_hosts_test.go`, `internal/lifecycle/rollback_lockdown_hosts_test.go`, `internal/conf/lockdown_test.go` | The emergency lockdown on enrolled hosts (0.2.23): the header's `TAC_LOCKDOWN` and protocol 7, the drop-in's name sorting before the engineer's and the console's (byte order, and `sshd -T` where sshd is installed, with the control that a `000-` name loses), the verbs offering the sync (no terminal, `--yes`, a failing host staying on the record's `pending` list, a lifted lockdown that waits for hosts, forget and rename following the list, a host enrolled meanwhile, a script written by hand), status, `config validate` and the audit lines, the record's schema, and the rollback refusals |
| `tests/integration/emergency_hosts.bats`, the lockdown cases of `tests/integration/config_linux.bats` | The same through the binary: the client script on scratch directories with `sshd`, `systemctl` and `loginctl` stubbed (the drop-in, its checks and their undo, the reload, the end of the sessions, the refusal of a host with no `Include`, removal), and the verbs with ssh stubbed (the terminal under `script`, the pending list, the rollback, a restored snapshot) |

## The device configuration Go test files

Device configuration reads, the password cache and per-device SNMP. Each test
sandboxes the paths it touches (`go test ./internal/...` runs them all; the
`internal/cli` ones need `setsid` and stdin from `/dev/null`, as above):

| File | What it covers |
|---|---|
| `internal/devssh/devssh_test.go`, `hostile_test.go`, `internal_test.go`, `review_test.go` | The SSH client against the fake device in process: password and keyboard-interactive, one attempt per wrong password, host-key pinning, the shell and exec CLI sessions, prompt detection and the paging guard (including hostile prompts and banners), NETCONF hello, framing and RPC, output limits, deadlines and typed errors |
| `internal/devssh/fakedev/fakedev_test.go` | The fake device's transcript reader (capture headers, command file names) and serve and stop |
| `internal/devssh/fakedev/junos_config_test.go`, `junos_config_fixture_test.go` | The Junos configure model over a real ssh client and an injected clock: prompts and modes, the exclusive lock and a stranger's staged change, `commit confirmed` expiring on the clock, confirm by `commit` and by `commit check`, cancel by `rollback 1`, the knobs (`load.errors`, `check.errors`, `version-gate`, `verify.fail`, `commit.drop`, `drop`, `slow`), local and root logins, the brace and compare forms, and the `junos-apply` fixture |
| `internal/devconf/compare_test.go`, `review_test.go` | Comparison states (`ok`, `differs`, `missing`, `n/a`, `not visible`), line texts, normalisation of every fixture, the superuser and engineer captures, ordering (`!`), secrets by presence and never in an output |
| `internal/devconf/junos_test.go`, `ios_test.go` | Extraction per vendor against the captures, the synthetic Junos cases and the IOS reference texts (also that every reference text is marked as such) |
| `internal/devconf/reader_test.go`, `store_test.go` | The read commands per vendor and the NETCONF unwrap; the record store (round trip, a corrupt file rebuilt, rename, forget, the lock) and staleness |
| `internal/devconf/batch/batch_test.go` | The pool: size and bound, results and exit statuses, timeouts, `--max-failures`, stop on the first authentication failure, the two-stage interrupt, the view's lines with a fixed clock |
| `internal/devconf/batch/timing_test.go` | The marks of a job and the timing made of them with a fixed clock: the durations between the phases, a phase that was not reached absent, a failed device's phases, the slowest device, merged runs, and that a mark is no view event |
| `internal/devssh/marks_test.go`, `internal/devapply/marks_test.go` | The phases the connection (connect, login, session) and the apply transaction (preflight, read, load, check, commit, verify, confirm, record) mark, against the fake device |
| `internal/cli/device_config_timing_test.go` | `--timing` of pull, diff, plan and apply end to end through the fake device with a growing clock, the text and the JSON, `testdata/timing`, and that the output without it does not change |
| `internal/devices/managed_test.go`, `snmp_device_test.go` | `devices.Managed` per vendor (goldens `tests/fixtures/golden/managed.*`), that every statement is in the walkthrough, secret marks, and the SNMP step naming a device's own settings |
| `internal/askpass/agent_test.go`, `client_test.go`, `hardening_test.go`, `prompt_test.go` | The password cache: the socket protocol, in-flight gating and the single get, tokens, peer uid, lifetimes against a fixed clock, the helper's prompt filter, the socket directory, the no-echo prompt |
| `internal/shell/cache_test.go` | The shell's use of the cache: open only for the lines that use it, `console forget`, `passwd` forgetting |
| `internal/cli/device_config_pull_test.go`, `device_config_render_test.go` | `device config pull|diff|list` in process against the fake device, refusals, the render shared per scope, every diff operator printed |
| `internal/cli/password_cache_test.go` | The root side of the cache: the variable taken out of the environment, a cached password used, a wrong one forgotten, a typed one stored only after a device accepted it, `tacctl ssh` with a cached password |
| `internal/cli/device_vendor_detect_test.go`, `internal/snmp/vendor_test.go` | Vendor detection (D260): `DetectVendor`'s table, the one-request identity read against the agent, `device add` (agreeing, disagreeing and absent `--vendor`, the question, a name asked for at a terminal, `--pull` waiting for the vendor), the `Vendor` row and `--all` report of `device check`, `device vendor --from-device`, `device discover --snmp`, the `vendor-differs` notice and `needs pull (vendor changed)` |
| `internal/cli/device_snmp_override_test.go`, `device_snmp_override_review_test.go`, `internal/snmpcred/device_test.go`, `internal/devreg/snmp_test.go` | `device snmp`: resolution and labels, the `snmp:` map and the credentials file, rename and removal, snapshots and restore, the engineer's reads and the logged reveals, unreadable files |
| `internal/cli/timeout_scale_test.go`, `timeout_scale_use_test.go`, `internal/devssh/timescale_test.go`, `internal/devreg/timeoutscale_test.go`, `internal/conf/timeoutscale_test.go`, `internal/lifecycle/rollback_timeoutscale_test.go` | The timing scale (0.2.22): the resolution order and its bounds, the clamps of a pull's time and of the SNMP timeout, the three verbs and what they write and show, the key in `devices.yaml` (round trip, validation, JSON, import) and in `tacctl.yaml` (schema, rollback keys), the host-key scans at scale 3 (a device that connects after 1.5 and greets 4 time units later is read at scale 3 and times out at scale 1), the sessions' budget, `tacctl ssh`'s ConnectTimeout, a typed `--timeout` winning, and every rollback target removing the scale (plan, apply, second plan) |
| `internal/cli/fakedev_testknobs_test.go`, `fakedev_off_test.go` | The `_fake-device` verb and the dial knob in a test build, and that a build without the tag has neither |
| `internal/devapply/driver_test.go`, `units_test.go`, `review_test.go`, `review2_test.go`, `observe_test.go`, `lab_test.go` | The apply driver against the fake transport: every exit of the transaction (applied, checked, no change, failed before and after the load, rolled back, pending), the cancel and the settle of a pending commit, the revert guards, the lock, the shape store, the fail-closed parsers and the device's own texts (`tests/fixtures/devconf/juniper/apply/texts.txt`), and that no secret leaves |
| `internal/devconf/plan/allowed_test.go`, `compare_text_test.go`, `shape_test.go` | What apply may type (one case per owned row, the never list), the compare text parsed and held fail-closed, and the shape: no secret in it, per-device values masked, the goldens `tests/fixtures/golden/shape.*.txt` |
| `internal/devconf/batch/canary_test.go` | The canary by shape, followers waiting for their canary, the pause between devices and its interrupt, the progress board |
| `internal/cli/device_apply_test.go`, `device_apply_run_test.go`, `device_config_needs_apply_test.go`, `config_devices_apply_test.go` | The apply verb in process: argument and tier gates, the review grouped by what it shows, `--confirmed` selection, interrupts and the pending record, the superuser rows, the two settings read out of range as defaults |
| `internal/cli/device_onboard_test.go`, `device_collect_test.go`, `device_collect_discovered_test.go`, `device_sync_test.go`, `device_add_pull_test.go`, `device_config_nudge_test.go` | `device onboard`, `collect`, `sync`, `add --pull` and the setters' nudge and `--apply` in process against the fake device: refusals before anything is sent, the table, the registration, the host-name rule, the stored pull alone deciding the nudge |
| `internal/cli/device_enroll_test.go` | `device enroll` in process against the fake device: the key's question (the name typed back, Enter, end of input, a wrong name, the rules of a typed name), one key pinned in type order, the vendor asked and `other`, the refusals before any question, no terminal and `--host-key`, the name step (renamed, taken, generic, invalid, held, an SNMP name not compared), the offer declined, taken and a device declined at the review, `--json`, `--discovered`, Ctrl-C between two questions, one snapshot, `audit.strict` on the acceptance line |
| `internal/devssh/junos_mode_test.go`, `junos_internal_test.go` | The Junos configure-mode session: prompts and the `[edit]` line, a prompt look-alike in output, root's wrapper, the local address, an algorithm mismatch as its own error |
| `internal/cli/rollback029_test.go`, `internal/lifecycle/rollback029_test.go` | `rollback 0.2.9`: every step listed, `--yes` while a setting is dropped, the round trip, the refusal while an apply is pending, the refusal of 0.2.8, `rollback 0.2.3` from this release, and `TestRollbackRealOldBinary029` (the 0.2.9 tag's binary refuses the 0.2.10 state and reads the converted one) |
| `internal/conf/device_config_test.go`, `internal/tier/rollback_test.go` | The `device.config.*` schema keys; the 0.2.3 sudoers texts, held to the tag |

### Device configuration fixtures (`tests/fixtures/devconf/`)

| Directory | What it holds |
|---|---|
| `juniper/lab-superuser`, `juniper/lab-engineer` | Sanitised `show configuration \| display set` captures of the same Junos device, as a superuser and as an engineer-class login (secrets masked); `juniper/README.md` says how they were sanitised |
| `juniper/synthetic-lab`, `juniper/synthetic-inherit` | Hand-made texts for the cases the captures lack (the engineer view, no `lo0` filter, group inheritance) with their expected sections and result goldens |
| `ios/reference-*`, `ios-xe/reference-16` | IOS and IOS-XE `show running-config` texts written from the vendor references (marked `# source: reference`; not captures), with expected sections and result goldens |
| `fake/junos`, `fake/ios` | The prompt of a fake device; the bats files add the read command's output (`tests/fixtures/devconf/fake/README.md`) |
| `fake/junos-apply` | A Junos device with a configure model: `config.set` (the committed configuration), `class`, `local`, `device`, `switch`; the knob files a test adds are in `tests/fixtures/devconf/fake/README.md` |
| `fake/junos-blank` | A Junos device with only local accounts and no server (`local`, `root` with its csh login, `show chassis hardware.out`, `template`): the target of `device onboard` and `device collect` |
| `juniper/apply/texts.txt` | The device's answers the apply transport parses (prompts, banners, errors, commit history), the constants of the fake's configure model |

## The bats harness

`tests/helpers/setup.bash` points `TACCTL_BIN_SCRIPT` at `dist/tacctl` (it
stops with a message when the binary is missing: run `make build`) and sets
`TACCTL_TREE` to this checkout, the tree the binary treats as its own
(templates, patches, the deploy clone of `config branch`).
`tacctl_tmpenv_init` (`tests/helpers/tmpenv.bash`) points every `TACCTL_*`
path into `$BATS_TEST_TMPDIR` and sets `TACCTL_SKIP_SUDO=1`;
`tests/integration/fixtures.bats` checks that it does.

**Writing a test:**

```bash
#!/usr/bin/env bats
load ../helpers/setup
load ../helpers/tmpenv
load ../helpers/mocks
load ../helpers/fixtures

setup() {
    tacctl_tmpenv_init
    tacctl_mocks_init
    stub_cmd systemctl
    load_fixture tacquito.minimal.yaml
}

@test "tacctl user list shows fixture users" {
    run "$TACCTL_BIN_SCRIPT" user list
    assert_success
    assert_output --partial 'alice'
}

@test "a mutation restarts tacquito" {
    run "$TACCTL_BIN_SCRIPT" user disable alice
    assert_success
    stub_called 'systemctl restart tacquito'
}
```

- `tacctl_mocks_init` prepends `$BATS_TEST_TMPDIR/stubs` to `PATH`;
  `stub_cmd <name> [body]` shadows a system command there and records each
  call in `$CALLS_LOG`; `stub_called`, `refute_called` and `stub_calls`
  check it. The binary finds programs through PATH, so the stubs work for it
  exactly as for a shell script. What it still runs: `systemctl`,
  `journalctl`, `ss`, `ps`, `visudo`, `install` (sudoers only), `ssh`,
  `podman`, `git`, `go`, `wget`, the package managers, `useradd`/`userdel`,
  `id`, `getent`, `logger`, `ip`, `tar`, `mandb`, `diff`, `tacquito` and the
  FreeRADIUS daemon's `-C`. File work, hashing, randomness, dates and YAML
  are native: there is nothing to stub for `chown`, `openssl`, `date`,
  `sleep`, `curl` or `python3`, so tests assert the effect (modes, contents,
  the knobs below fixing the clock and the random bytes).
- Ownership (`tacquito:tacquito`, `root:freerad`) is set natively and best
  effort; unprivileged it cannot be checked, so tests assert mode and content.
- Every scratch directory goes under `TMPDIR`; tests that care set `TMPDIR`
  to a directory of their own and assert it is empty afterwards.
- `config loglevel` and `server listen|metrics` restart a unit and check that it stayed
  up after `TACCTL_SETTLE_SECONDS` (default 0.5): export
  `TACCTL_SETTLE_SECONDS=0` in a file that runs many of them.
- `TACCTL_SYSTEMD_DIR` (unit files and the instances' drop-in directories)
  defaults to the parent of `TACCTL_OVERRIDE_DIR`, which tmpenv puts in the
  test's tmpdir. A test that needs the real layout exports both.
- The hidden commands are part of the contract the tests use:
  `_completion-names <kind>` (the completion bridge: users, groups, scopes,
  backups, backends, enabled-backends, listeners) and `_phase <backend>
  install|upgrade|uninstall <phase>[,<phase>...] [<tree>|--keep-logs]`,
  which runs lifecycle phases of one backend on their own and prints
  `SUMMARY <note>` / `SAVED <line>` for what they leave to the closing
  summaries (`radius.bats` drives the RADIUS upgrade and uninstall phases
  that way; the container drivers drive them in real containers).
- The completion is the binary's own: `tacctl completion bash` prints
  the script and `tacctl __complete <words>` answers it. `completion.bats`
  runs the generated bash script with the real bash-completion library and a
  `sudo` stub for the bridge; the Go tests (`internal/cli/completion_test.go`)
  check the words per verb.
- The manual page is gated (`make lint-man`, part of `make lint`; no terminal
  needed, a few hundred milliseconds): `internal/cli/man_test.go` checks that
  `man/tacctl.1` names every command of the tree and none that is not in it;
  `man_gate_test.go` that it has every flag of every command in the command's
  entry, every path of `internal/paths` under FILES, every environment
  variable the code reads under ENVIRONMENT (the test-sandbox variables are
  listed, with the reason, in `manEnvExempt`), every exit status the tests pin
  under EXIT STATUS, and every row of `tier.Rules` under TIERS in its tier;
  `man_gen_test.go` that the blocks generated from the code are current: the
  TIERS table, the `tacctl.yaml` and `console.yaml` key lists (type, default,
  the verb that sets it) and, in each command's entry, a `Requires:` tier line
  and its flags as the usage describes them. A generated block sits between
  `.\" BEGIN GENERATED: <name>` and `.\" END GENERATED: <name>`; a stale page
  fails with the names of the blocks, and `make man` (`go test ./internal/cli
  -run TestManGeneratedBlocksAreCurrent -update-man`) rewrites them and adds a
  command's block at the end of its first entry. A new key needs an entry in
  `manKeyDocs` (or `manConsoleDocs`) saying what it is for and which verb sets
  it, then `make man`; a new variable, exit status or path is documented by
  hand in the part of the page the failure names; the prose around the blocks
  is hand-written. Then the page must print
  nothing under `groff -k -ww -man -Tutf8` (`apt install groff`).

## Goldens

Device configs (`config cisco|juniper|wti`, with `--protocol radius` as
`*-radius-lab.conf`) are compared through the CLI; regenerate them after an
intended change and review the diff:

```sh
UPDATE_GOLDEN=1 make test-integration
git diff tests/fixtures/golden/
```

`internal/devices` checks the same eight goldens with the Go renderer and the
SNMP and NETCONF steps in `golden/snmp/`: `block-<vendor>-<case>.txt` (the
step of each vendor for no SNMP, v2c, v3, SHA-256, no ranges, ranges of /32,
/24, /8 and /12, unset contact and location, a missing community, an unknown
server address, a quoting case), `full-<variant>-*.conf` (whole walkthroughs
of the seven templates, an engineer's, with and without a management filter),
`addr-*.conf` (`--server` and `--source`) and `cli-<vendor>-lab.conf` (through
the command line). Regenerate them with `go test ./internal/devices -update`
and review the diff.

The other goldens come from the last bash release, never from the Go code
they check. Their generators need git (the release tag), bash and PyYAML,
and write nothing outside a temp directory:

| Files | Generator |
|---|---|
| `golden/dropin.*.conf`, `golden/rendered.json`, `internal/render/tacacs/testdata/corpus.jsonl` | `python3 internal/render/tacacs/testdata/gen.py` |
| `internal/conf/testdata/*` (defaults, the schema's acceptance and messages, writes) | `python3 internal/conf/testdata/gen.py` |
| `internal/store/testdata/load/*`, `internal/store/testdata/import/*` | the `gen.py` beside them |
| `internal/cidr/testdata/*` | `python3 internal/cidr/testdata/gen.py` |
| `internal/yamlpy/testdata/*`, `internal/conf/testdata/pyyaml/*` | `tests/tools/pyyaml-corpus.py` (`make test-pyyaml` checks them) |
| `internal/cli/testdata/usage/*` (every usage block) | `tests/tools/usage-goldens.sh` |

`internal/render/tacacs`'s replay of the 0.1.16 corpus (`corpus.jsonl`)
renders the match regexes as stored and pins the 0.1.16 shipped rules of
`operator` and `readonly`: since 0.2.3 tacctl wraps every stored regex as
`^(?:...)$` and ships other rules, and the three rendered goldens
(`tacquito.{minimal,multiscope,devauth}.rendered.yaml`) carry both. They are
rewritten from the current renderer (render each store with the default
`tacctl.yaml` and review the diff), not from the bash tag.

### Lab permission check

`tests/tools/permcheck.py` asks a TACACS+ server what it decides, without a
device: one RFC 8907 authorization request per line of a file of
`user|cmd|args|expected` lines (`permit` or `deny`), the way IOS asks per
command. `tests/tools/permcheck-baseline.txt` is the sample corpus of
`internal/policy/baseline_test.go` as the role preset decides it. Create
throwaway accounts in the groups `readonly`, `operator`, `engineer` and
`superuser` on a lab server (never a production one), apply the preset
(`tacctl group preset roles`), make the machine running the script a client
of a lab secret, and run

```sh
python3 tests/tools/permcheck.py --host <lab server> --secret <lab secret> tests/tools/permcheck-baseline.txt
```

It prints the lines that differ and exits 1 when any does. It proves what the
daemon does with the rendered regexes (anchoring, fall-through, the catch-all)
that the Go tests only emulate. It sends no password, starts no server and
needs no more than python3; `python3 -m py_compile` is its lint.

The store fixtures (`tests/fixtures/store.*.yaml`) and model JSON
(`tests/fixtures/model/*.json`) are PyYAML and Python output of the bash
release; `internal/store` and `internal/model` compare the Go output with
them byte for byte.

## Fixtures and the store

tacctl-owned state (users, groups, scopes, filters) lives in
`$TACCTL_STATE_DIR/store.yaml`, not in the daemon's `tacquito.yaml`. Three
helpers in `tests/helpers/fixtures.bash` put a fixture in place:

| Helper | Does |
|---|---|
| `load_fixture tacquito.X.yaml` | Copies the file to `$TACCTL_CONFIG` and seeds `store.yaml` from it with a strict `tacctl store import` (never `--force`). A fixture the importer rejects fails the test with the importer's report; fix the fixture. |
| `load_store_fixture store.X.yaml` | Copies `tests/fixtures/store.X.yaml` to `$TACCTL_STATE_DIR/store.yaml` (0600). Does not touch `tacquito.yaml`. |
| `place_fixture <name>` | Copy only: no seeding. For tests of the importer and of the no-store (legacy) read path, which need an empty state dir. |

Two more plant state an earlier release left: `rendered_record <file>...`
records files in `rendered.json` as rendered by tacctl, `rendered_forget
<file>...` drops their records. `golden_diff <actual> <golden>` compares with
`tests/fixtures/golden/` (or rewrites it under `UPDATE_GOLDEN=1`).

Notes:

- `load_fixture` of a directory fixture, or of a `legacy.*.yaml` file, copies and
  does not seed. Only `tacquito.*.yaml` names are seeded.
- A second `load_fixture tacquito.*.yaml` in the same test replaces both the file
  and the store.
- Seeding is cheap: the importer runs once per distinct fixture per bats run (in a
  scratch directory, cached under `$BATS_RUN_TMPDIR/store-seed`, safe for parallel
  jobs) and later loads copy the cached store. The seed is the `store.yaml` file
  only: no lock file, snapshot or output. If a test planted password-date or
  disabled-hash sidecars before loading, the helper imports directly instead,
  because the importer reads them.
- Commands read and write the store. `tacquito.yaml` is what tacctl renders from
  it, so after `load_fixture` the hand-built fixture file is only the starting
  artifact: a test that edits `$TACCTL_CONFIG`, or writes its own, changes
  nothing a command reads. Put the change in the store instead
  (`load_store_fixture`, a `tacctl` command, or an edit of
  `$TACCTL_STATE_DIR/store.yaml` when the test needs a store no command would
  write).
- The first mutating command after `load_fixture` replaces the fixture file with
  the render of the store and prints a `Previous … saved to …/backups/legacy/…`
  line: the file was never rendered by tacctl, and it is adopted because it says
  what the store says. A fixture file edited after loading no longer does, and
  the command is refused (exit 3) like any hand edit.
- What to assert on: the store (or a read command) for what a command *did*;
  `$TACCTL_CONFIG` text for what tacquito is *given* (anchor names, the
  `scopes:`/`groups:` of a user entry, the disabled marker, `secrets[]` order).
  Note the renderer quotes a hash whose hex is all digits.
- Every mutating command snapshots first: `$TACCTL_STATE_DIR/backups/<ts>/{store.yaml,tacctl.yaml,devices.yaml,manifest}` (`tacctl.yaml` and `devices.yaml` only when they exist).
  `tests/integration/backup.bats` has helpers for listing snapshots and comparing
  the live state before and after.
- For legacy read-only mode (no store), use `place_fixture`. Every mutating
  command must refuse there; `tests/integration/store_mutations.bats` holds the
  list of verbs and is where a new mutating verb gets added.
- The daemon load-smoke is skipped in tests (`$TACCTL_BIN` holds no `tacquito`);
  tests that exercise it install a stand-in script there.

### Which fixtures pass `store import --check`

`--check` renders the imported model and asks whether tacquito would behave
identically on the two files. The hand-built `tacquito.*.yaml` fixtures do
**not** pass as they stand, and that is the correct verdict: they carry no
per-group command rules (the product wrote those from `tacctl.yaml` on every
install and upgrade), `tacquito.legacy-exec.yaml` still names the Cisco
service `exec`, and `tacquito.multiscope.yaml` lists `prod` before the
narrower `prod-inner`, an order no pre-store release left on disk. All but
multiscope pass once the migrations every upgrade runs on a legacy file have
run on them (the exec service-name migration and the regeneration of the
command rules). Multiscope does not: upgrade never sorted `secrets`, and the
gate does not rewrite a file to make it pass, so it is the fixture for a
clean import that is not equivalent. `internal/model`'s
`TestImportCheckGoldens` pins these verdicts. A test that needs a config
which passes the check as-is should load `legacy.fresh-install.yaml` (what
the template-editing installer wrote: old layout, four disabled seed users,
scope `lab`), `golden/tacquito.minimal.rendered.yaml` or
`golden/tacquito.multiscope.rendered.yaml`.

## Backends

Generic code reaches a daemon only through the backend contract
(`internal/backend`); TACACS+ (tacquito) is `internal/backend/tacacs`,
RADIUS (FreeRADIUS) `internal/backend/radius`, both registered by
`internal/backend/all`.

- `internal/backend/faketest` is a stand-in backend with a knob for every
  failure point (gate refusing or adopting, stage or commit failing, an
  install phase failing, a start leaving the service down, a stop failing).
  `internal/backend` tests the one mutation path (`StoreApply`: gate,
  snapshot, store write, render of every enabled backend, commit all or
  restore all, restart what changed) with two backends;
  `internal/cli` tests `backend enable|disable`, the per-backend sections of
  `status`, `config validate`, `config show`, `log` and `backup restore` with
  it. `faketest.CheckContract` is the contract test each module runs on
  itself.
- `TACCTL_FAULT=<point>[,...]` (test builds only, below) makes a named step
  fail through the CLI: `render-stage:<id>`, `render-commit:<id>`,
  `snapshot`.
- `tests/integration/backend_cli.bats` drives `backend list|status` and the
  multi-backend sections through the command line with the two shipped
  backends; `tests/integration/radius.bats` drives `backend enable|disable
  radius` with the real module.
- Tests that need an id tacctl does not have use `ldap`.

## The RADIUS backend

The tests never run FreeRADIUS; what the real daemon does with the rendered
files is checked in containers (next section).

- `tacctl_tmpenv_init` points the module at the test's tmpdir:
  `TACCTL_RADIUS_DIR` (the raddb), `TACCTL_RADIUS_LOG`, `TACCTL_RADIUS_BIN`
  (the daemon binary; absent unless a test installs a stand-in, and then the
  module's config check runs it), `TACCTL_RADIUS_DICT` and
  `TACCTL_LOGROTATE_DIR`. The unit drop-in goes to `TACCTL_SYSTEMD_DIR`.
  `TACCTL_RADIUS_FAMILY=debian|rhel` selects the distro layout (unit,
  account, paths) instead of detection.
- `tests/fixtures/store.radius.yaml` has what the renderer must handle: a
  TACACS+-only and a RADIUS-only scope, an IPv6 prefix, overlapping prefixes,
  secrets that need each quoting form, a disabled user, the sink, a custom
  group and both filters. `internal/render/radius` renders it against the
  goldens `golden/radius.{debian,rhel}.{conf,users}` and `radius.dictionary`.
- `integration/radius.bats`: the commands, with stubs written in the file
  itself: a `systemctl` that remembers which units are active and enabled
  (in `$SD`), `apt-get`/`dnf` that "install" a stand-in daemon, `ss`, `id`.
  `$SD/fail-start` makes a start or restart leave the unit inactive,
  `$SD/fail-check` makes the daemon's `-C` reject the config.

## RADIUS in containers

The one check that runs real FreeRADIUS: rootless podman, one container per
distro, nothing on the host touched outside podman and a temp directory.
Needs podman and `python3-bcrypt` (and, for `almalinux-8`, Go in
`/usr/local/go`: the files are rendered on this machine); the first run of a
distro builds an image (`localhost/tacctl-radius-check:<distro>`, kept) and
needs the package mirrors. Inside the systemd containers tacctl is built by
its own bootstrap (`bin/tacctl.sh` downloads Go, verified, and builds from
the vendored sources), so they need network access to `dl.google.com`.

```sh
tests/containers/radius/run.sh ubuntu-noble     # FreeRADIUS 3.2.x, Debian layout
tests/containers/radius/run.sh almalinux-9      # 3.0.27, RHEL layout
tests/containers/radius/run.sh almalinux-8      # 3.0.20, RHEL layout
```

Each prints `PASS`/`FAIL`/`SKIP` lines and exits non-zero on a `FAIL`. Add
`--keep` to leave the container (`tacctl-radius-check-<distro>`) for a look;
remove it with `podman rm -f`.

| File | Does |
|---|---|
| `make-store.py <dir>` | writes a store with real bcrypt hashes (six users, ten scopes, both filters; four scopes enable vendor attributes, five addresses are tagged) and one `sec.<scope>` file per secret |
| `run.sh <distro>` | builds the image if needed, starts the container, runs the check, removes the container; for `almalinux-8` it renders with `tacctl config render --dry-run --out <dir>` (`TACCTL_RADIUS_FAMILY=rhel`) and serves the files with `radiusd` started by hand |
| `flow.sh <data dir>` | inside a systemd container with this checkout mounted read-only at `/opt/tacctl`: `tacctl backend enable radius` for real (package install, render, the daemon's `-C`, the drop-in with `-D`, start), then the cases, mutations, listeners, drift, reload, disable, re-enable, the uninstall phases (`tacctl _phase radius uninstall ...`), and the way from the release before the vendor attributes (that old bash release runs from a `git archive` of its commit; its upgrade step is `tacctl _phase radius upgrade config,files,finish`) |
| `cases.sh <data dir>` | the radclient cases, every reply decoded with tacctl's dictionary and compared attribute by attribute: Service-Type alone for a scope that enables nothing, each vendor's attribute per scope and per tagged address and never another's, rejects with none, no internal attribute anywhere; wrong password, user outside the client's scope, disabled user, sink, overlapping prefixes, a TACACS+-only scope, quoted secrets, both filters, the package's default client, IPv6, CHAP, Status-Server, accounting |

Notes:

- tacquito is not in the containers. The TACACS+ backend renders its config
  there and warns that its service did not restart; that is expected.
- The systemd containers run with `--cap-add SYS_ADMIN`: the Debian unit's
  sandboxing cannot be set up in a rootless container without it.
- Clients are told apart by source address. All of 127.0.0.0/8 is local, so
  `radclient` sends from 127.0.0.2, .3, .4, .9 and .66 with
  `Packet-Src-IP-Address`; a request to the container's own address comes
  from it (scope `prod`).
- Record what a run showed, with package versions, in `docs/radius-notes.md`.

## Linux hosts in containers

`tacctl host enroll|sync|unenroll` for real, for both methods: a server
container runs tacctl with real FreeRADIUS (installed by `backend enable
radius`) and real tacquito, and enrolls a client container of the
distribution under test over SSH; the logins are then made with SSH and
`sudo` on the client. Rootless podman, a network of its own
(`tacctl-host-check`), nothing on the host touched.

```sh
tests/containers/hosts/run.sh ubuntu-noble radius    # one client, one cycle
tests/containers/hosts/run.sh rocky-9 switch
tests/containers/hosts/run.sh almalinux-9 radius --server almalinux-9
tests/containers/hosts/run.sh debian-trixie probe    # what pam_radius_auth returns
tests/containers/hosts/matrix.sh [<log dir>]         # everything docs/radius-notes.md records
tests/containers/run-all.sh                           # the whole container matrix, with a table (below)
```

Clients: `ubuntu-noble`, `debian-trixie`, `debian-bookworm`,
`almalinux-8|9|10`, `rocky-8|9|10`. Cycles:

| Cycle | Does |
|---|---|
| `radius`, `tacplus` | (the client container maps IDs 0-49999, 65534-65541 and 80000-89999, since rootless podman's 65536 subordinate IDs cannot cover both with the default map) snapshot of the host; `host enroll --method <m>` (per-host scope); users added to the scope and pushed with `host sync` (one of them named like a pre-existing local account, which tacctl must leave alone and name in the summary as refused: `synced (4 users; 1 refused: carl)`; an account an earlier release adopted is taken out of tacctl's groups and nothing else on it changes; every account tacctl created has a UID in 80000-89999); an account left at a UID of 20000-29999 as an earlier release made it (state `created`, map entry at the legacy number) renumbered by the next sync on both sides (map rewritten and its old copy kept, UID, group and primary GID, home re-owned, a stray file outside the home reported and left, `synced (4 users; 1 renumbered; 1 refused: carl)`, nothing on a second sync); a disabled user expired and restored; removed users deleted (`userdel`, their group too, their UID still reserved on the server), the home kept without a terminal (moved to `/home/.tacctl-removed/<user>-<time>`, root's, 0700, a link in it not followed, unreadable to a local account later given the same UID) and deleted with `--remove-home`; the `/etc/login.defs` warning at enroll with `UID_MAX 85000` and none with the distribution's own (a real `useradd` then stays below 80000); the address enroll recorded, refused to `device add`; where the secret is; SSH login right and wrong, `sudo` and `sudo -i` for the superuser, none for the readonly user; the engineer tier (a group given `tier engineer`, `tier.<group>` in `tacctl.yaml`): the operator may not `sudo`, as an engineer he is in `tac-engineer` and not `tac-superuser`, the drop-in has the `%tac-engineer` line, `sudo` gives root, `config linux engineer-sudo /usr/bin/systemctl,...` reaches the host through `visudo` and lets him run `systemctl` and not `id`, and back; a user removed from the scope on the server and not yet synced, then deleted by the sync; the local administrator; the server unreachable (packets dropped at the server with nft) with timings; a wrong shared secret on the host; console login, the stand-in for GDM and a PAM client that is not root; re-enroll; the server's logs; `host unenroll`; the snapshot again, byte for byte |
| `switch` | all of `tacplus`, then `host enroll --method radius` on the enrolled host (nothing of pam_tacplus left, logins answered by FreeRADIUS), then back (nothing of pam_radius_auth's configuration left), then unenroll and the snapshot |
| `rotate` | on a client enrolled with `tacplus`: `host provisioner <name> rotate deploy2 --key <file>` (a key made by `ssh-keygen` in the server container) creates the account below the UID range with its sudoers line and `authorized_keys` (modes 0700/0600, `restorecon` where SELinux is on, `ls -Z` checked on the AlmaLinux and Rocky clients), proves it in a new connection and switches the registry; `host sync` then runs through the new account; the old account is removed with `--remove-old` over the new one (its home moved to `/home/.tacctl-removed`, root's); root's record of the account (`/var/lib/tacctl-provisioner`, 0700, 0600) and a GID below the range are checked; a rerun with an account that root's record names adopts it, and a rotation to a name that is another account, or that only carries the marker comment, is refused; a sshd that refuses the new account's key makes the proof fail and removes the account (and its record) again |
| `server` | no client enrolled: the role preset, four lab users (`gotestviewer`, `gotestoperator`, `gotestengineer`, `gotestsuper`) and `tests/tools/permcheck.py` with `permcheck-baseline.txt` asked of the real tacquito in the server container (`show version`, `show running-config` and `no aaa new-model` per role among them); then `host enroll --local` of the server container itself (its user namespace cannot hold 80000-89999, so with `config linux uid-range 50000-59999`): `tac-engineer` is the first GID + 5, the engineer is in it, no `%tac-engineer ALL` line on the server (`TAC_LOCAL`), `00-tacctl-engineer.conf` sorts before the console's drop-in and `sshd -T -C user=...` shows an engineer who is also in `tac-superuser` and `tac-console` with nothing forwarded while a superuser with the console may forward, `tacctl console check` passes on the clean server and finds the stale memberships of the two hand-made accounts |
| `lifecycle` | on a client enrolled with `tacplus`, against the real tacquito and pam_tacplus: a user (`lcuser`) logs in over SSH and runs `sudo`; `host rename c1 c2 --yes` renames the host and its own `linux-c1` scope (pin, record and hold follow; `host sync` warns of no missing host key; login still works); `breakglass hold c2 --reason lifecycle` (at a terminal from `script`) makes the same login and `sudo` through TACACS+ fail while the local administrator and a local account still log in locally, refuses `host sync` naming the hold with no ssh login made to the client, and `host list` shows `BREAK-GLASS`; `breakglass release` restores the login; `user rename lcuser lcuser2` plus `host sync` renames the account on the client with the same UID, the home still `/home/lcuser` and owned by `lcuser2`, and the sync prints `is now`; `host forget c2 --yes` drops the registry line, pin and record and leaves the client configured (the user still logs in); `host enroll` again at the same address is no duplicate; `host unenroll` and the snapshot of the host as before |
| `probe` | no enroll: installs the package and prints what `pam_radius_auth` returns for accept, reject, a wrong secret, a silent server with `retry=0..2`, a missing server file, account, session and password change, and the accounting records the server got |

Each run prints `PASS`/`FAIL`/`NOTE` lines and exits non-zero on a `FAIL`;
`--keep` leaves `thc-server` and `thc-client-<client>` for a look.

| File | Does |
|---|---|
| `run.sh` | builds the two images if needed (`localhost/tacctl-host-check:{server,client}-<distro>`, kept; the server image gets tacctl built from this checkout by its bootstrap, and the pinned pam_tacplus source through `tacctl config linux build`), starts the containers, runs the cycle |
| `matrix.sh` | the runs recorded in `docs/radius-notes.md`, one after another, a log per run |
| `server-setup.sh` | in the server: a store with five users (real bcrypt hashes), tacquito under its unit through the backend's own install phases (`tacctl _phase tacacs install account|start`), `backend enable radius` |
| `client-prep.sh` | at client image build: sshd, sudo, a local administrator `ladm`, a pre-existing account `carl`, a stand-in `gdm-password` service file, and what a rootless container needs (below). No PAM module, no EPEL: enrollment brings those |
| `sshtry.sh` | one SSH password login to the container's own sshd (via `SSH_ASKPASS`; `sshpass` is not in every base repository) |
| `pamprobe.py` | a PAM client: runs the phases of a service for a user and prints each return code and how long it took |

Notes:

- **tacquito is not built here.** The server image takes
  `/usr/local/bin/tacquito` from the machine that builds it; without one,
  only `radius` and `probe` can run. With `--server almalinux-9`
  (FreeRADIUS 3.0.27) only `radius` and `probe` run.
- No podman in the server container, so pam_tacplus is compiled on the
  client (the `--build-on-host` path), with the build packages enrollment
  installs.
- What the client containers need and a real host does not: `--cap-add
  AUDIT_WRITE` for sshd, `pam_loginuid` commented out, `pam_unix`'s account
  step replaced by `pam_permit`, and on the RHEL family `/etc/shadow` mode
  0400 instead of 0000 (pam_unix's helper `unix_chkpwd` drops root's
  capabilities, and current EL pam always goes through it). All are in
  place before the snapshot.
- SELinux is not enforced in containers: the policy modules are not
  installed there, let alone exercised (see `docs/radius-notes.md`).
- Remove the images to rebuild them after changing `client-prep.sh` or the
  package lists in `run.sh`: `podman rmi $(podman images -q localhost/tacctl-host-check)`.
- Record what a run showed, with package versions, in `docs/radius-notes.md`.

## The cross-over in containers

`tests/containers/crossover/` (see its README) rehearses `tacctl upgrade
--branch <Go tree>` from an installed bash release in a systemd container,
both ways the release hands over, then a second upgrade that must change
nothing, the way back to the bash release, and a fresh install through the
shim.

## A fresh install in a container

```sh
tests/containers/fresh/run.sh                # HEAD; --rev <commit> for another one
tests/containers/fresh/run.sh --worktree     # this checkout as it is: uncommitted changes and new files included
tests/containers/fresh/run.sh --rollback     # also back to the bash release and forward again
tests/containers/fresh/run.sh --release <tag>  # a published release: the shim must install its verified binary
```

An ubuntu:noble container with systemd, `git`, `wget`, `sudo` and
`iproute2`, no Go and no Python, installs with the README one-liner; its git
fetches the GitHub URL from a bare clone of this repository whose `master`
is the commit under test (with `--worktree`, a commit of HEAD plus every change and new file, made from a scratch index; no ref and no index of the repository changes). It checks that the bootstrap
installs Go (verified download) and builds `/usr/local/bin/tacctl`, `version
--long`, `user passwd engineer` answered through a pty, `config cisco --scope
lab`, `status`, `config validate`, and that `uninstall --yes` leaves only Go,
`/opt/tacquito-src`, `/root/go` and the build cache: the filesystem is
compared with its state before the install and with a second container that
only installed the same packages. `--rollback` adds `upgrade --branch
<bash release tag>` (the hand-over, which installs python3, python3-yaml and
python3-bcrypt first), `upgrade` on the tag, `upgrade --branch
master` and a second `upgrade` that must build nothing. Needs network access
(Ubuntu mirrors, `dl.google.com`, GitHub for tacquito, the Go module proxy);
prints `PASS`/`FAIL` lines and exits non-zero on a `FAIL`. With `--release
<tag>` the clone is at that tag and the shim downloads the real assets from
GitHub, so it runs only after the release is published; it checks `Installing
the <tag> release binary (linux/amd64, verified)` and that nothing was built.
The image `localhost/tacctl-fresh:noble` is kept; `--keep` leaves the container
`tacctl-fresh`.

`tests/containers/fresh/upgrade.sh [--from <tag>]` is the way from the release before: the same image, a
0.2.3 server (the README one-liner on the tag's commit, built from source),
state made with its own tacctl (a scope, the role preset, users of the four tiers, two devices),
`tacctl upgrade` to the working tree (the binary is built from it, tacquito stays active,
`status`, `config validate`, the user and device lists as before, a second upgrade builds nothing), then
`tacctl rollback 0.2.3` (a dry run that leaves the store byte for byte, then `--apply --yes`) and the
0.2.3 binary, built in the container from the tag's commit, reading the converted state (`config validate`,
`user list`, `device list`, `config render`). It needs the same network access as the fresh install.
Its container runs with `--cap-add SYS_ADMIN --cap-add NET_ADMIN`: `SYS_ADMIN` for systemd's unit sandboxing
in a rootless container, as in the fresh install, and `NET_ADMIN` because the rollback to 0.2.3 removes the
break-glass firewall with `nft`, which fails with `netlink: Error: cache initialization failed: Operation
not permitted` without it.

## The whole container matrix

```sh
tests/containers/run-all.sh                    # everything, in order, then a table
tests/containers/run-all.sh --list             # the cases, their commands and images
tests/containers/run-all.sh --only hosts-server,fresh --logs /tmp/logs
tests/containers/run-all.sh --skip hosts-radius-fr30 --keep
```

One driver for the whole of this section: a preflight of the machine (not root, `podman info` works and is
rootless, `/usr/local/bin/tacquito`, Go, `python3` with `bcrypt`, `ssh-keygen` and `git` are there, at least `--min-free-gb`
(default 6) free where podman keeps its images, and no container named like the scripts' (`thc-*`,
`tacctl-fresh*`, `tacctl-radius-check-*`: another run would be killed by these scripts)), the list of images
that are present or will be built, then the cases one after another (`--jobs 1` is the only value: they
share container names and the network `tacctl-host-check`). Each case's output is `<log dir>/<case>.log`
(default `${TMPDIR:-/tmp}/tacctl-containers.<time>/`), the table is `summary.txt` there too:

```
CASE               RESULT            PASS   FAIL  TRIES      TIME  LOG
hosts-tacplus      PASS                88      0      1    17m32s  /tmp/tacctl-containers.../hosts-tacplus.log
...
```

`PASS`/`FAIL` count the script's own lines; a case passes when its exit status is 0 and it printed no `FAIL`
line. `TRIES 2` means the first attempt ended without a `FAIL` line (an image build, a mirror or a pull that
failed, a crash: an infrastructure problem) and the case was run once more; the first log is
`<case>.attempt1.log`. A case with a `FAIL` line is a result and is never run again by the driver. A case
that runs longer than `--timeout` (default 3000 s) fails. The first lines of each failure are echoed under its case;
the rest is in the log. The exit status is 0 only when every case that ran passed. Without `--keep` the
containers of each case are removed after it; with it the last case's stay for a look.

The cases and about how long they take with the images built (an idle eight-core machine; every cold image build
adds the package mirrors' time, and a loaded machine doubles all of it):

| Case | Script | About |
|---|---|---|
| `hosts-tacplus`, `hosts-switch` | `hosts/run.sh ubuntu-noble tacplus` and `... switch` | 10 min, 15 min |
| `hosts-radius-alma` | `hosts/run.sh almalinux-9 radius` | 10 min |
| `hosts-radius-fr30` | `hosts/run.sh almalinux-9 radius --server almalinux-9` (FreeRADIUS 3.0.27) | 10 min |
| `hosts-rotate`, `hosts-rotate-alma` | `hosts/run.sh ubuntu-noble rotate` and `... almalinux-9 rotate` | 5 min each |
| `hosts-server` | `hosts/run.sh ubuntu-noble server` | 6 min |
| `hosts-lifecycle` | `hosts/run.sh ubuntu-noble lifecycle` | 4 min |
| `radius` | `radius/run.sh ubuntu-noble` | 6 min |
| `fresh` | `fresh/run.sh --worktree` | 8 min |
| `upgrade` | `fresh/upgrade.sh` | 8 min |

`--only` and `--skip` take case names (or a prefix: `hosts-rotate` is both rotate cases). The AlmaLinux server image
runs the `radius` and `probe` cycles only (no tacquito there), so the `rotate` case on AlmaLinux is a
client of the Ubuntu server. The `probe` cycles and the other clients of `hosts/matrix.sh` are not in the driver;
`hosts/matrix.sh` runs them.

## Install, upgrade, uninstall

These write fixed host paths (`/opt/tacctl`, `/usr/local/bin/tacctl`,
`/usr/local/go`, the bash completion, the man page, `/root`), so they run
only in test builds with `TACCTL_TEST_ROOT` (below), which moves all of them
under one directory:

- `internal/lifecycle`: state migration, seeding, the legacy migrations, the
  store gate and rollback, install, upgrade (self-update, the hand-over to a
  bash release, the offline and partial-failure matrix), uninstall, the
  template manifest; with the fake runner.
- `internal/backend/tacacs` and `internal/backend/radius`: each module's
  lifecycle phases (units and drop-ins, the conversion of a hand-managed
  drop-in, the restart and rollback of an upgrade, the tacquito patches).
- `tests/integration/shim.bats`: the bootstrap shim's own rows (a copy of
  `bin/tacctl.sh` in a scratch tree, Go and git stand-ins).
- `tests/integration/characterisation.bats` and `radius.bats` run
  `install|upgrade` argument handling and one whole `upgrade` under
  `TACCTL_TEST_ROOT`.

## Test knobs (`internal/app/knobs*.go`)

Environment variables let a test fix what a command takes from the world.
They are read **only** by a binary built with `-tags testknobs` (`make build`,
which the bats harness and the differential runner use); the installed binary
and the bootstrap shim do not read them at all, whatever the variables hold,
and `tacctl version --long` prints `test knobs: on|off`. `TACCTL_SKIP_SUDO` is
not a knob: it stays an ordinary environment check.

| Variable | Effect (test builds only) |
|---|---|
| `TACCTL_TEST_NOW=<RFC 3339>` | `Knobs.Now()` returns that instant, in the local zone, instead of the clock |
| `TACCTL_TEST_RANDOM=<hex>` | `Knobs.Rand()` yields those bytes, repeated as often as needed, each call starting at the first byte |
| `TACCTL_FAULT=<point>[,<point>...]` | `Knobs.Fault(point)` returns an error for each named point |
| `TACCTL_TEST_ROOT=<dir>` | tacctl's fixed host locations, which no `TACCTL_*` variable moves (the deploy clone `/opt/tacctl`, `/usr/local/bin/tacctl`, `/usr/local/go`, the bash completion, the man page, `/root`), move under `<dir>` (`paths.Paths.Reroot`), so a test can run `install`, `upgrade` and `uninstall` |
| `TACCTL_TEST_CONSOLE_ENV=1` | the console (`tacctl-console`) keeps `TACCTL_*` and `PATH` from its environment, so the sandbox's paths and stubs reach it |
| `TACCTL_TEST_PROC=<dir>` | stands for `/proc/self` where `host enroll --local` reads this machine's user namespace maps (`uid_map`, `gid_map`) |
| `TACCTL_TEST_DEVICE_DIAL=<host:port>` | every device `device config pull` logs in to is dialled at this loopback address instead of its own (the fake device below); a non-loopback value is an error |
| `TACCTL_TEST_DEVICE_QUIET=<duration>` | the quiet period of every device session (the wait for a device's output to stop after each prompt) instead of the 150 ms default: a Go duration up to `1s`, `25ms` for the fake device, which has nothing more to say; a malformed, negative or larger value is an error; tacctl itself never sets it |
| `TACCTL_TEST_DEVICE_PASSWORD=<text>` | the password a pull logs in with, in place of the terminal prompt (a bats test has no terminal) |
| `TACCTL_TEST_LOCAL_PASSWORD=<text>` | the password of the device's local account that `--login` and `device onboard` log in with, in place of the terminal prompt |
| `TACCTL_TEST_HOME=<dir>` | the caller's home for the commands that write a path the caller names (`device support-bundle`, `--out`, `--out-dir`, `--output`): they write only inside the home, which production takes from the account database of the person who ran `sudo` (never from `$HOME`); a bats test points this at its sandbox; a relative value is an error |
| `TACCTL_TEST_APPLY_PAUSE=gate:<seconds>` | `device config apply` waits that long (at most 600) between the gate and the open of its session, so a second session can commit in that window (`docs/plans/0.2.11-lab.md`, N4); read only in a `-tags testknobs` build; a malformed value is an error |
| `TACCTL_TEST_RESOLVE=<name>=<address>[,<address>][;<name>=...]` | the host name lookups of `device sync` (a reported host name must resolve to the device's address and no other) and of `--server` answer from this table instead of DNS; a name it lacks does not resolve |
| `TACCTL_TEST_PDF_TOOL=<absolute path>` | the program `device reports generate --format pdf` runs as the PDF tool, in place of `weasyprint` from the fixed directories (`/usr/bin`, `/usr/local/bin`, `/opt/weasyprint/bin`); a stub that writes `%PDF-1.7` and copies its standard input to its output lets a test read the HTML the tool was given |

`tacctl _fake-device <dir> [--user <name> --password <text>] [--info-file <file>] [--netconf off] [--seconds <n>]`
is a hidden verb of test builds only: the fake device of `internal/devssh/fakedev`
(ssh and NETCONF on 127.0.0.1, one fixed login, a fixed public host key), answering
CLI commands and NETCONF `<command>` RPCs from the transcript files of `<dir>`
(`tests/fixtures/devconf/fake/`; the layout is `internal/devssh/fakedev/transcript.go`).
It prints `<host:port>` and the host key it pins, one per line, and serves until
`--seconds` (default 120). `tests/helpers/fakedev.bash` starts it, registers devices
pinned to its key, and makes the device answer with what the walkthrough renders
(`device_config_pull.bats`, `device_config_diff.bats`, `device_config_list.bats`).
A production build contains neither the verb, nor the fake device, nor the two
variables' names.

A `<dir>` with a `config.set` (`tests/fixtures/devconf/fake/junos-apply`) is
a Junos device with a **configure model** (`internal/devssh/fakedev/junos_config*.go`,
plan D142), for the apply tests: the committed configuration, `configure`
in shared, exclusive and private mode, `set`, `delete` and `insert`,
`show | compare`, `commit check`, `commit [confirmed N] [comment "..."]` with
a timer, `rollback`, `show system commit`, `show system rollback compare`,
`show cli authorization`, a local account (`local`), a `root` login whose csh
starts the CLI, and `committed.set`, the committed configuration written to
`<dir>` after every commit and expiry, which a bats test reads as the device's
configuration. Failures are injected by files in `<dir>`, each on when it
exists: `load.errors`, `check.errors`, `version-gate`, `exclusive.held-by`,
`dirty.shared`, `private.no-confirmed`, `verify.fail`, `commit.drop`, `drop`,
`slow`, `banner`, `switch`, `echo.plain`, `rescue`; `timer.minute` (seconds per minute
of `commit confirmed`, `1` for a bats test that waits for the expiry). A Go
test injects the clock (`fakedev.WithClock(fakedev.NewFakeClock(t))`, then
`Advance`) and does not sleep. The files and the behaviour are listed in
`tests/fixtures/devconf/fake/README.md`; the model's texts are the constants
of `junos_config_texts.go`, marked with how sure each is.

A malformed value is an error naming the variable; an empty one is the same as
unset. The bootstrap shim honours `TACCTL_TEST_ROOT` for the installed command
and Go as well, and so does its build recipe (`bin/tacctl.sh --build`).
Run the Go tests of the knobs both ways: `go test ./internal/app` (the off
build: the variables are ignored) and `go test -tags testknobs ./internal/app`;
`make test-go` and `make lint` do both for every package.

## The fake runner (`internal/execx/fake`)

The Go counterpart of `mocks.bash`: `stub_cmd systemctl 'exit 3'` is
`r.On([]string{"systemctl"}, execx.Result{Code: 3})`, `stub_called 'systemctl restart tacquito'`
is `r.Called("systemctl", "restart", "tacquito")` (or `r.CalledRegexp` for the
bats pattern). Scripting: `On` (argv prefix, newest rule wins), `When`/`Func`/`OnFunc`
(by predicate or function), `Seq` (a different answer per call, the last repeats),
`Fail`, `Missing`/`Install` (what `LookPath` finds), `ExecErr`, `Strict` (an
unscripted call is an error). Asserting: `Calls`, `Records` (with the stdin each
call got), `Argvs`, `Called`, `Count`, `ArgvContains` (a secret must never reach an
argv), `Signals`, `Execs`, `Reset`.

## Coverage

```sh
make coverage        # coverage/go.out, coverage/index.html, the total on stdout
go tool cover -func=coverage/go.out | sort -k3 -n | head    # the least covered functions
```

The bats suite is not instrumented; what it covers shows as the black-box
contract, not as line coverage.

## Differential runner: `tests/diff/run.sh`

Runs every command of a corpus under two implementations of tacctl, each against
its own copy of the same fixture state, and reports any difference in stdout,
stderr, exit code, the calls made to the stubbed system commands (`systemctl`,
`logger`) and the resulting state tree (modes, sizes and contents of every file
under the sandbox root, an empty `TMPDIR` included).

```sh
make test-diff CORPUS=users                  # builds dist/tacctl first; A = the 0.1.18 tag, B = the binary
tests/diff/run.sh users groups store         # several corpora
tests/diff/run.sh --all                      # every corpus
tests/diff/run.sh --b bash users             # B = the tag again: a difference here is a runner bug
tests/diff/run.sh --filter 'user add' users  # only the lines matching a regex; --keep keeps the work dir
tests/diff/run.sh --self-test                # the runner against itself and against a deliberately wrong B
```

- **A is always a tag** (`--against`, default `0.1.18`, the last bash
  release): a shared clone of this repository checked out at the tag into a
  temp dir, run from there; nothing of the working tree is used for A. A tag
  of the Go era (`0.2.0` on) runs as its own binary, built from that checkout
  with the test knobs (as `make build` builds `dist/tacctl`). B is
  `go` (`dist/tacctl`, started with `TACCTL_TREE` pointing at this tree, as
  the bats harness does), `bash`, or any executable.
- **Corpora** are `tests/diff/corpus/<name>.txt`: `users`, `scopes`, `groups`,
  `config`, `backup`, `store`, `log`, `devices`, `hosts`, `lifecycle`. One command per line,
  program name left out; `<<< text` is stdin (`\n` a line break; no `<<<` means
  a closed stdin); ` ;; ` chains commands that share one state; `@fixture`,
  `@env`, `@unenv`, `@stub <cmd> <rc>`, `@known <why>`, `@path <dir>` (more
  stand-ins on PATH: the hosts corpus stubs ssh, podman, getent, ip and
  `git clone` from `tests/diff/stubs/hosts`, so nothing leaves the machine) and
  `@root <dir>` (files copied into the state root, such as the stand-in
  pam_tacplus tarball) are directives; `{HASH}`, `{FIXTURES}`, `{DATE}`, `{TS}`
  are placeholders. Commands run in the state root, so a file written to a
  relative path is compared with the rest of the state. The header of `run.sh`
  is the full syntax. Every corpus has at least as many failing lines as
  succeeding ones (the summary prints the count); add the error paths (unknown
  verb, missing argument, bad value, closed stdin, `n` to a prompt) with every
  success path.
- **Both sides run the same sandbox** (`env -i`; `TACCTL_*` paths under one root;
  `LANG=C.UTF-8`, `TZ=UTC`; `TACCTL_SKIP_SUDO=1`; PATH stubs). The two sides run one
  after the other in the same place, so a path a command writes into a file is the
  same on both. The fixture is built once, with A's implementation.
- **Determinism** comes from the stubs on the bash side and the test knobs on the Go
  side, fixed to the same values: the clock is today at 12:00:00 UTC (`date` stub;
  `TACCTL_TEST_NOW`), randomness is the bytes `a1b2c3d4e5f60718293a4b5c6d7e8f90`
  repeated (`openssl rand` stub; a `sitecustomize` that replaces python's
  `os.urandom`, which is where bcrypt takes its salt; `TACCTL_TEST_RANDOM`). So a
  generated password, secret or hash is the same on both sides; the Go code must
  draw its salts and secrets from `app.Knobs.Rand()` for that to hold. What is still
  normalised: ANSI colours (`--colour` keeps them), timestamps (`<TS>`, `<ISO>`), the
  version (and the commit and build date `version --long` prints), the sandbox and tree paths, the shipped template a device config's
  `Using template:` note names (`<SHIPPED>/<name>.template`, whether the side
  prints its path in the checkout or `built-in <name>.template`), and generated
  bcrypt hashes (not the ones the command line itself carries).
- Exit status: 0 no unexplained difference, 1 a difference, 2 a usage or setup
  error. A line marked `@known` (an intended change: an item of
  `docs/plans/go-rewrite.md` 3.9, or a numbered item of the CHANGELOG's 0.2.1
  list) is reported as `known`, not a failure; the
  runner says so when the marked line no longer differs.
- **A marker that no longer differs** is a notice (`ok ... marked @known, but
  no difference: drop the marker`), not a failure: the run still exits 0. The
  markers are a record, never pruned, of the intended changes of every
  release since the parity baseline, and each names the item that made the
  change. Against `--against 0.1.18` every marker still differs; against a
  later tag, the markers of the releases before it report the notice (against
  0.2.19, the markers written for 0.2.1 to 0.2.18: most of the corpus). So
  do not drop a marker because a run against the previous release reports
  it; drop one only when no tag the corpus is run with differs from it.
- **The run against the baseline is informational, not a gate.**
  `tests/diff/run.sh --all` (A = the 0.1.18 tag) currently shows 0 stale
  markers, 17 inert doubled markers (below) and about 281 unmarked
  differences (added audit `logger` calls on failing commands, and usage
  text). The gate is the run against the previous release tag
  (`tests/diff/run.sh --all --against <tag>`).
- **A doubled `@known` is inert.** The runner keeps one reason at a time, so
  a `@known` directive directly followed by another `@known` replaces the
  first, which is never consulted. 17 such pairs exist (in the `config`,
  `devices`, `scopes` and `store` corpora); they are kept as a record under
  the policy above. Merge a new doubled marker into one `@known` line that
  gives both reasons.

## Characterisation tests: `tests/integration/characterisation.bats`

CLI behaviour no other test pins: `hash generate|commands`, `user verify`,
the generated-password path of `user add|passwd`, `config defaults|branch`,
the argument handling of `install|upgrade --branch`, the top-level usage
(`help`, `-h`, no command, an unknown word, `version`), and every usage
block of `internal/cli/testdata/usage/` compared with the real output.
Quirks they pin on purpose: `user verify` exits 0 on a wrong password, a
closed stdin is a blank password (one is generated), `upgrade --branch`
without a value exits 1 without a word.

## Isolation guarantees

- Every bats test runs with `$TACCTL_ETC`, `$TACCTL_STATE_DIR`, `$TACCTL_LOG`,
  `$TACCTL_BIN`, `$TACCTL_VAR_LIB` and the RADIUS paths pointing at `$BATS_TEST_TMPDIR`. No test
  touches `/etc/tacctl`, `/etc/tacquito`, `/var/log/tacquito` or a FreeRADIUS
  directory on the host. A test that reaches `TACQUITO_SRC`, the Linux host
  data, the logrotate directory or the fixed host locations sets those to its
  tmpdir (`TACQUITO_SRC`, `TACCTL_LINUX_DIR`, `TACCTL_LOGROTATE_DIR`,
  `TACCTL_TEST_ROOT`).
- Go tests build their paths with `paths.Resolve` over a sandbox environment
  and `Paths.Reroot` for the fixed locations; the fake runner stands in for
  every program.
- `tacctl_mocks_init` prepends `$BATS_TEST_TMPDIR/stubs` to `PATH`, so stubs
  shadow real `systemctl`, `git`, `journalctl` and the rest. Stubs record
  calls to `$CALLS_LOG`.
- bats isolates each `@test` in its own process, so global state doesn't leak
  between tests.
