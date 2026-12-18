# tacctl 0.2.31

0.2.31 is a Junos release. A Junos scope or device can now state the entries of its own prefix
lists, a client of an SNMP community it does not own, the entries and clients that must be gone,
and the terms of its own firewall filters, and `device config plan` and `apply` add, remove and
change exactly those statements under a lock-out guard that types a change only when it is
proved harmless. `--blocks` rolls out the blocks and nothing else, and a new page says what to
state. `tacctl rollback 0.2.30` is a target. The numbered list in `CHANGELOG.md` (0.2.31) is
everything that differs from 0.2.30.

## Prefix lists: the `policy-options` block

A Junos scope or device has a `policy-options` block of `set policy-options prefix-list <name>
<prefix>` lines, so that one address is added to a list on every device of a scope. The block is
add-only: the plan types the entries the device lacks and deletes nothing, `--converge` removes
nothing of the section, and the device's other entries of the lists are its own, listed and never
a difference.

- **The names are yours.** A block holds any number of lists, and no name has a meaning in
  tacctl. A name is 1 to 64 letters, digits, `-`, `_` and `.`; a prefix is an IPv4 or IPv6
  network with its length, as the device prints it (no host bits set, `/0` refused). Any other
  `policy-options` statement is an error that says what the block takes.
- **Per device.** `delete policy-options prefix-list <name> [<prefix>]` in a device's block says
  that the list or the entry is not managed on that device. The device's entries are added to the
  scope's.
- **`adopt`** reads `show configuration policy-options | display set` and takes the entries of
  the device's lists under their own names.
- **The plan.** `--section policy-options` of `plan`, `diff`, `apply` and `onboard` takes the
  section alone. An entry the device holds deactivated is named and not typed. A pull records
  which lists it read; a list added to the block afterwards is named and left out of the plan
  until the next pull. The back-out deletes the entries the plan added, one by one, never a
  whole list.

```bash
tacctl scope block lab juniper edit policy-options
tacctl device config plan jsw1 --section policy-options
```

The pages are `docs/devices/configuration.md`, `docs/devices/planning.md` (Add a management
address to every Junos device), `docs/cli/scope.md`, `docs/cli/device.md`,
`docs/cli/tunables.md` and the manual page.

## `add snmp community ... clients` lines

An `snmp` block can add one client to a community it does not own:

```text
add snmp community example-ro clients 203.0.113.0/24
```

The plan types `set snmp community <string> clients <prefix>` where the device lacks the client
and deletes nothing of the community; `set` keeps its meaning (the community is owned whole), and
a block without an `add` line renders, plans and backs out as before. `add` takes `clients`
only, refuses `/0`, and an `add` and a `set` of one community in one file are an error.

- **Held back, with the reason and the way out.** A community with no client and no
  `client-list-name` (its first client would shut the other pollers out), one that uses a
  `client-list-name`, a prefix the device holds with the other `restrict` setting, a community
  that a configuration group supplies or that is deactivated, and a pull read with a login that
  sees secrets masked. The plan goes on with the other devices.
- **Secrets.** Community strings stay marks (`<secret:1>`) everywhere. A plan whose only change is
  such a client has a real back-out, but its lines hold a secret and tacctl keeps none: the plan
  says to print it before the next pull (`device config plan <name> --backout`).

The pages are `docs/devices/planning.md`, `docs/devices/configuration.md`, `docs/cli/scope.md`,
`docs/cli/device.md` and the manual page.

## `absent` lines

`absent policy-options prefix-list <name> <prefix>` and `absent snmp community <string> clients
<prefix>` say that an entry must not be on the device, and the plan deletes exactly that entry.
Nothing else is removed: the blocks stay add-only, `--converge` deletes nothing, and an `absent`
line never names a whole list or community. The same entry in an `absent` line and in a `set` or
`add` line of one block is an error, and a device block wins over the scope block both ways.

The plan refuses a removal, device by device and with a reason, where it would lock people out: a
prefix list left empty while a statement uses it, a filter that is not proved to let the login and
the authentication servers through without the entry, and the last permit client of a community
(a community with none answers every address). It also holds the removal back when the pull
cannot show the facts (a list or section it did not read, a deactivated entry, a pull read
masked, a pull made before the line was in the block). The removals stand under a heading of
their own with their count, and `device config diff` shows `+ ... (required absent)` for an entry
still on the device.

To replace an address, add the new one, roll out, verify, then `absent` the old one, roll out, and
drop the line once no device has it.

The pages are `docs/devices/configuration.md`, `docs/devices/planning.md`, `docs/cli/scope.md`,
`docs/install/upgrading.md` and the manual page.

## The `firewall` block

A Junos scope or device has a `firewall` block of terms of the owner's own filters (`set firewall
family inet|inet6 filter <filter> term <term> from ...` and `then ...`, with `insert ...
before|after term <other>` for the place of a new term). It adds and changes terms and never
attaches a filter: any other statement, and every `interfaces` statement, is an error, and
attaching a filter is a step of yours, device by device. `device config plan|diff|apply
--section firewall` takes the section alone.

- **A new term needs its place.** The plan types a term the device lacks only when the block
  states where it stands and that place exists on the device; otherwise it is withheld with the
  reason, since a term typed at the end would stand behind the catch-all.
- **A changed action** is the delete of the old terminating action (in any form) and the set of
  the new one in one commit. A term holds one `count` and one `policer`: another name replaces
  the device's, and the plan says so in a warning.
- **What the device has stays.** A term of the device with a match the block does not state keeps
  it, named in a warning. A filter the device lacks is created whole, with the warning that it
  filters nothing until it is attached. `--converge` deletes nothing.
- **Two lines are held back and typed nowhere:** a match stated without `except` where the
  device's term has it with `except` (a `set` would change nothing), and a `policer` where the
  device's term has a `three-color-policer`.
- **The order of one commit** is the prefix list entries, then the terms, then the `insert`
  lines. The back-out deletes the terms the plan created and puts back the replaced action and
  the order of the other terms.
- **The management filter's name is reserved.** A block that states terms of tacctl's own
  management filter (`MGMT-ACL` or the name `scope mgmt-acl <scope> juniper-name` gives) is
  refused, and a store that already has one has those statements left out of every plan, with a
  warning.

Left for a later release: `absent firewall` lines, moving a term that already stands on the
device and `block adopt firewall`.

The pages are `docs/devices/configuration.md`, `docs/devices/planning.md`, `docs/cli/scope.md`,
`docs/cli/device.md`, `docs/cli/config.md`, `docs/security/management-acl.md`,
`docs/install/upgrading.md` and the manual page.

## The lock-out guard

An entry, a removal or a term that touches a filter that is applied can cut off the login of the
person applying the plan or the answers of an authentication server. The guard turns the question
round (D343): a change is typed when it is proved harmless, and held back, with the reason, when
it is not. What tacctl cannot tell counts against the change.

- **Proved harmless** means that the change can only widen what the filter accepts (new terms
  that state `accept`, an entry added to a list that only accepting terms read, one taken from a
  list that only discarding terms read), that the traffic certainly does not match what changes,
  that the filter certainly accepts it afterwards, or, for the answers of a server only, that it
  certainly did not before and the filter alone decides.
- **One judgement over the whole plan.** The filters and lists as the pull recorded them are
  judged against what the whole plan leaves, in every place a filter is applied (`lo0`, a
  management port, `irb`, a data interface, an `input-list`, a filter nested in another). Two
  changes that are harmless alone and cut the login off together are held together. The
  additions of a prefix list entry, the `absent` removals and the terms of the `firewall` block
  go through the same rule.
- **`--from`.** The login is the address tacctl reaches the device from. `device config plan`
  takes `--from <address>` and says when it was not given; an `apply` uses the address of its own
  connection and, without an address of the login, withholds the change of an attached filter
  unless the change can only widen. When a
  filter on `lo0` or a management port that alone decides does not accept the login from that
  address, the device sees the login from another address (a NAT, a VPN, a container): the plan
  warns, judges the login for any address, holds back what is not proved for every address and
  says to plan with `--from <the address the device sees>`. That detection holds for a filter
  applied alone on `lo0` or a management port; elsewhere the login is judged at the address
  given.
- **What `apply` says.** A device whose block was held back in whole used to print `no change`.
  The line of the device now names what was held back (`no change; held back, not typed: ...`),
  the summary counts the devices with something held back, and the JSON has `held_back`. A
  held-back change is no failure and the exit status is what it was.

The pages are `docs/devices/configuration.md`, `docs/devices/planning.md`,
`docs/devices/junos-management-access.md` and the manual page.

## `--blocks`

`device config diff`, `plan` and `apply` take `--blocks` (D342): they compare, plan, guard and
prove only the statements of the configuration blocks (`snmp`, `system`, `policy-options` and
`firewall` for Junos; `snmp` and `system` for Cisco), including the entries a block requires
absent, the clients its `add` lines state and the inserts of a `firewall` block. What else tacctl
renders (`aaa`, `roles`, `mgmt-acl`, its own SNMP community and settings) is neither planned nor
proved.

- **A device that differs elsewhere stays different.** The lines say `blocks only: N other
  differences left`, and the JSON has `blocks_only` and `other_differences`.
- **`--section` narrows the selection** and must name a section with a block (exit 2 otherwise).
  `--differs` with it selects the devices whose blocks differ.
- **Refused** with `--converge` and `--backout`, and for a WTI unit. Cisco: `diff` and `plan`
  work, `apply` stays refused.
- **The SNMP filter warning.** On every Junos plan an SNMP client that a filter on `lo0` or a
  management port accepted and would not after the plan, or does not accept when the plan adds
  it, is a warning. Nothing is held back for SNMP.

```bash
tacctl device config plan jsw1 --blocks --from 192.0.2.10
tacctl device config apply --scope lab --blocks --check
tacctl device config apply --scope lab --blocks --confirmed --yes --max 20
```

The pages are `docs/cli/device.md`, `docs/devices/planning.md` (Roll out only the blocks) and
the manual page.

## A block the pull has not read makes a device differ

`--differs` and `--stale`, `device config list`, `device list --differs` and the config report
said `ok` for a device whose last pull predates a block: a `system`, `policy-options` or
`firewall` block set after the pull, a list or filter the block gained since, or a
`policy-options` hierarchy the login of the pull could not see (D344). The device now `differs`,
in every reader alike, and the detail says why (`policy-options (not read)`, or `(not visible)`;
`--json` has `unread_in`). A pull settles `not read`; `not visible` needs a pull by a login that
sees the hierarchy, so `apply --pull --differs` lists the device as `could not be compared` after
its own pull. A device whose scope has no such block reads as before.

The same goes for a Junos device with its whole `snmp` hierarchy deactivated, which no longer
reads as consistent: the section differs and the plan names `activate snmp`.

The pages are `docs/devices/configuration.md`, `docs/cli/device.md` and the manual page.

## Junos management access

`docs/devices/junos-management-access.md` says, for the `policy-options`, `firewall` and `snmp`
blocks, what to state and why: one list for each purpose with the tacctl server in the managers'
list, the order of a routing-engine filter and a last term that counts, logs and discards, a
protocol and a port in every accept term, what a loopback filter must not cut, tacctl's own
management filter against your own, SNMP read-only with a client list, the rollout (pull, `plan
--blocks`, `apply --blocks --check`, one device first, `--confirmed`) and a checklist. It shows
one whole recipe, the poller network of many devices, block by block and command by command. The
commented examples that `edit` opens a new block with follow the same advice, and a test checks
every block of the page with `block check`. The example of a new `snmp` block names its
strings `change-me-community`, `change-me-other-community` and `change-me-traps` again.

The pages are `docs/devices/junos-management-access.md`, `docs/devices/README.md`,
`docs/devices/junos.md`, `docs/devices/configuration.md`, `docs/security/management-acl.md` and
the manual page.

## Smaller changes

- A second plan from the same pull no longer prints the first plan's back-out as its own: the
  kept back-out stands for a later plan only when it holds every line of that plan's own
  back-out (`docs/devices/planning.md`).
- The line after a scope change names `tacctl device config plan --scope <name>` when no Junos
  device would change, and `apply --scope <name> --check` only when one would (`docs/cli/scope.md`).

## Checked on a device

The blocks were run on a vMX with Junos 14.1R1.10 in a lab (the page's [What was
checked](devices/junos-management-access.md#what-was-checked) has the detail).

- **In the candidate configuration, with `show | compare`, rolled back:** a second `count` or
  `policer` in a term replaces the first, a `three-color-policer` replaces a `policer`, and a
  `set` of a match on a term that has it with `except` changes nothing.
- **By a real run of tacctl** (the pull over NETCONF, `device config plan --blocks --from`,
  `apply --blocks --check`, and `apply --blocks` under `commit confirmed 10`, with the fresh-login
  check and the confirm): on a filter of one term that accepts from a source prefix list,
  applied on `lo0` by hand, a list entry, a second list and a new accepting term placed with
  `insert ... after term` were typed and committed exactly; the first client of a community
  without clients and the entry of the login's own address were held back; an `absent` entry of
  another address was typed and committed; a wrong `--from` held both removals back, with the
  warning that the device sees the login from another address.
- **Still not checked on a device:** the BFD and VRRP terms and ports, whether a filter on `lo0`
  covers the management port on every platform, the permission bits of the login classes, and
  NETCONF and the command line on releases other than 14.1.

## Rollback

**`tacctl rollback 0.2.30`, the release before this one, is a target.** This release changes no
stored file 0.2.30 reads strictly but the forms of a Junos block it adds, so 0.2.30 reads
everything else it writes and the rollback converts no other file, removes no key and no field.
The file transfer settings, the report limits, the chassis members of the pull records and every
report in the users' homes stay. It is refused only while a device's apply is not settled, and it
ends with `tacctl upgrade --branch 0.2.30`.

What it converts is the Junos blocks of this release, which 0.2.30 refuses. After the snapshot
the rollback takes `policy-options` and `firewall` out of every list of `tacctl.yaml` (a list
left empty is removed), moves their files out of the block store, writes each `add snmp
community` and `absent snmp` line as a `#` comment (never as a `set` line, which would own the
community and delete its other clients) and moves an `snmp` block that states nothing else. The
original of every converted block is kept whole in `/etc/tacctl/blocks-rolled-back` (0600), which
no release reads, and nothing is deleted from a device. The dry run names what stops being
managed, `--apply` needs `--yes`, and the rollback names the command that puts each block back
after the next upgrade (`tacctl scope block <scope> juniper set <block> --file <original>`) and
is idempotent. A warning names an `add` line over a community another block states with `set`,
and an `absent` line over a client its scope's block states with `set`: the older release types
that client again.

```bash
tacctl rollback 0.2.30          # the dry run: steps, writes nothing
tacctl rollback 0.2.30 --apply --yes
tacctl upgrade --branch 0.2.30
```

`tacctl rollback` now takes seventeen targets. The pages are `docs/cli/conventions.md`,
`docs/install/upgrading.md` (Rolling back, To 0.2.30) and the manual page.

## Upgrading

`tacctl upgrade` converts nothing in this release. After it, pull the Junos devices again
(`tacctl device config pull --scope <name>`): a pull recorded before this release does not hold
the references that name a list or the filters of the lists, so a plan with an `absent` line or
an entry for a list that a filter reads says to pull again, and a block set after a pull leaves
the device `differs` until it is pulled.
