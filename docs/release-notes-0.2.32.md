# tacctl 0.2.32

0.2.32 fixes `tacctl device config apply` on a Junos device with two routing engines that commit
with `commit synchronize`: its confirmed commit was read as unreadable and rolled back, and now
it is read as the success it is. `tacctl rollback 0.2.31` is a target. The numbered list in
`CHANGELOG.md` (0.2.32) is everything that differs from 0.2.31.

## Two routing engines that commit with `synchronize`

**Before.** On a Junos device with two routing engines (`re0` and `re1`) that commit with
`commit synchronize`, `device config apply` committed under `commit confirmed`, could not read
the answer and rolled the commit back. The device had done what was asked: the answer is laid
out in a way no layout of the apply knew. Junos prints the note `commit confirmed will be
automatically rolled back in N minutes unless confirmed` once before the members and once in
each member's block, and splits `re0`'s lines over two blocks (`re0:` opens the first and, after
`re1`'s block, the second). A router of that kind could not be applied to, whatever the plan.

**Now.** That layout is read as a success on both routing engines, and the apply goes on to the
fresh-login check, the comparison with the check's answer and the confirming `commit` as on any
other device. Only a chassis of two members and two routing engines are read this way; the rest
stays as it was (two routing engines that commit without `synchronize` answer as a single
device does, and a virtual chassis is read as before).

**Still refused.** The answer is held to the rules of the other layouts, and the apply is still
stopped and rolled back when:

- a member does not complete, or completes twice;
- the note is missing, doubled or wrong, or the confirming `commit` prints one;
- a line is none of a member's lines, or a line stands before the first label that is not the
  note of the commit (that one line is read for two routing engines only);
- a member that `show version` did not list appears in the answer, or a listed member is
  missing from it.

The error names the member and the line, and shows the answer's lines, so that a layout not seen
before shows itself. Over NETCONF a reply of two or more members that names no member is still
refused (nothing proves the other member committed); the command line transport, the default,
can be used. The shape of the NETCONF replies is inferred, as before, and no capture of it
exists.

The pages are `docs/devices/planning.md` (What an apply proves) and the manual page.

## Rollback

**`tacctl rollback 0.2.31`, the release before this one, is a target.** This release changes
no stored file 0.2.31 reads strictly, so 0.2.31 reads everything it writes: the rollback
converts no file, removes no key and no field, takes no snapshot, needs no `--yes` and ends with
`tacctl upgrade --branch 0.2.31`. It is refused only while a device's apply is not settled.

The Junos blocks that 0.2.31 added (the `policy-options` and `firewall` blocks, and the `add`
and `absent` lines of an `snmp` block) stay: 0.2.31 has them. `rollback 0.2.30` and every older
target but 0.2.3 still convert them, and what they convert is the same as before. The file
transfer settings, the report limits, the chassis members of the pull records and every report
in the users' homes stay too.

```bash
tacctl rollback 0.2.31          # the dry run: steps, writes nothing
tacctl rollback 0.2.31 --apply
tacctl upgrade --branch 0.2.31
```

`tacctl rollback` now takes eighteen targets. The pages are `docs/cli/conventions.md`,
`docs/install/upgrading.md` (Rolling back, To 0.2.31), `docs/releasing.md` and the manual page.

## Upgrading

`tacctl upgrade` converts nothing in this release, and nothing has to be done after it. A
device with two routing engines that commit with `synchronize` can be applied to as soon as the
new binary is installed: `tacctl device config apply jsw1 --check` shows the plan and the checks
without committing.

## For developers

- **`make bats-all`** runs the bats suite of `tests/integration` as one run with a verdict
  line: only `BATS-ALL PASS` counts. Run it as an ordinary user, neither root nor one inside a
  `sudo` session; as root the recipe refuses before it builds anything. It is a step of the
  release checklist (`docs/releasing.md`), since the release gate runs the Go tests and the lint
  only.
- **The upgrade container** (`tests/containers/fresh/upgrade.sh`) runs with `--cap-add
  SYS_ADMIN --cap-add NET_ADMIN`: `SYS_ADMIN` for systemd's unit sandboxing in a rootless
  container, as in the fresh install, and `NET_ADMIN` because the rollback to 0.2.3 removes the
  break-glass firewall with `nft`, which fails without it (`tests/README.md`).
