---
title: "Backups and Undo"
description: "Snapshots, comparing them, and restoring tacctl's configuration"
permalink: "/backups-and-undo/"
parent: "Tasks"
nav_order: 5
doctype: how-to
---

# Backups and Undo

*Snapshots, comparing them, and restoring tacctl's configuration · Checked against tacctl 0.2.31*

[Printable PDF](../pdf/tacctl-backups-and-undo.pdf){: .pdf-link }

Every tacctl change takes a snapshot of the configuration first. This page
explains what a snapshot holds, how to see what changed, when to restore and
when to fix forward, what to check after a restore, and what to know before
going back to an earlier tacctl release. Restoring is a
**superuser** task.

> **Example names used on this page**
> Scope: `site-a` · User: `alice` · Hosts: `web1`, `db1` · Ticket `CHG-1182`

---

## 1. What a snapshot is

| Question | Answer |
|---|---|
| When is one taken? | Automatically, before every change that would alter tacctl's configuration. Nothing is added when nothing would change. |
| What does it hold? | The store (users, groups, scopes) and `tacctl.yaml` (settings, including break-glass holds), plus the Linux host registry, host records and UID ledger |
| How many are kept? | The newest 30. `backup keep` copies one where no retention reaches it (§4.2). |
| What does it **not** do? | Touch any device or host. A restore changes tacctl's records only. |

> **Snapshots contain shared secrets and password hashes.** That is why
> `backup diff`, `backup restore`, `backup keep`, `backup unkeep` and
> `backup recover` are superuser-only, and why each diff writes a
> `secret-read` audit line.

---

## 2. See what changed

```bash
tacctl backup list                  # snapshots, newest first (operator tier and up)
tacctl backup diff                  # what changed since the most recent snapshot
tacctl backup diff <timestamp>      # ... since a specific one
```

To find the snapshot taken just before a given change, read the audit
trail: each change's `cmd end` line names it as `snapshot=<id>`
([Audit and Compliance](audit-and-compliance.md) §2).

```bash
journalctl -t tacctl --no-pager | grep 'cmd end' | grep 'user scope'
```

---

## 3. Restore or fix forward?

A restore puts back **everything** the snapshot holds, so it also undoes
every change made after it.

| Situation | Better choice |
|---|---|
| One wrong command, nothing changed since | Either. A targeted fix (`tacctl user scope alice remove site-b`) is often clearer in the audit trail. |
| Several related changes went wrong together | Restore the snapshot from before the first one |
| Others have made changes since the mistake | Fix forward with targeted commands, or you undo their work too |
| The configuration is broken and you don't know why | `tacctl config validate` first, then restore if needed |

---

## 4. Restore

**1. Preview.**

```bash
tacctl backup list
tacctl backup diff <timestamp>      # what the restore would put back
```

**2. Restore.** It asks for confirmation.

```bash
tacctl backup restore <timestamp>
```

What happens:

- tacctl first snapshots the **current** state, so a restore can itself be
  undone with another restore.
- Both configuration files come back, every enabled backend is re-rendered
  and the backends restart.
- Nothing changes if the snapshot is invalid or the render fails.
- Break-glass holds come and go with the snapshot, and the restore names
  them when they change, and the break-glass firewall is loaded again for
  the holds and the setting the snapshot brought back
  ([Break Glass](break-glass.md) §2.1). The restore also shows any emergency
  lockdown that stands.
- Host files come back too. Before the question and after the restore, a
  note names the hosts that come back, go, or are registered differently,
  and every user whose UID would be dropped or changed.

**3. Check.**

```bash
tacctl status                       # backends running?
tacctl config validate              # no new problems?
tacctl emergency lockdown status    # lockdowns as you expect?
tacctl breakglass list              # holds as you expect?
tacctl host check --all             # do the hosts still match?
```

> **No device or host is touched by a restore.** If the restore changed
> users or scopes, run `tacctl host sync --all` so the Linux hosts follow.
> If it changed a scope's secret, the devices need the matching key again.

### 4.1 Keeping the hosts' UIDs

If the hosts have synced since the snapshot was taken, keep the live UID
ledger, which is the one the hosts agree with:

```bash
tacctl backup restore <timestamp> --keep-uids
```

Users, groups, scopes and devices come back from the snapshot; restored
users keep the UIDs they have now.

### 4.2 Keeping a snapshot beyond the retention

The newest 30 snapshots are kept and older ones are pruned. A snapshot you
will need later (before a risky change, or the one a rollback names) can be
copied to a place no retention reaches:

```bash
tacctl backup keep <timestamp> --note "before INC-4821 cleanup"
tacctl backup list                  # a kept snapshot reads "snapshot, kept", with its note
tacctl backup unkeep <timestamp>    # remove the kept copy (asks first; --yes skips the question)
```

- The copy is in `/etc/tacctl/backups-kept/<timestamp>/` and is a snapshot
  like any other: `backup diff`, `backup restore` and `backup recover` find
  it there, also when the original has been pruned (`backup list` says
  `kept only`).
- The note is free text of at most 200 printable characters. It is shown by
  `backup list` and written as `<redacted>` in the audit line, but it is not
  a place for secrets.
- `backup unkeep` says first when the kept copy is the only copy.

### 4.3 Putting back only what a rollback dropped

`backup restore` puts back **everything**. After a rollback to an earlier
release and a new upgrade, use `backup recover` to put back only what the
rollback removed, and nothing else:

```bash
tacctl backup recover <snapshot> --dry-run                # what would come back
tacctl backup recover <snapshot> --only email,snmp-users  # asks first; --yes skips the question
```

- `email` puts back the users' email addresses and `snmp-users` the SNMPv3
  users. Without `--only` it recovers both.
- It adds, and never overwrites: a user who has another address now keeps
  it, an address another user holds is skipped, a default user already chosen
  stays, and a scope, device or user that no longer exists is skipped. Each
  skipped item is named; addresses and passphrases never are.
- It takes a snapshot of the current state first. Nothing is rendered or
  restarted.
- The rollback names the snapshot to use, and keeps it for you (§4.2). Remove
  the kept copy with `backup unkeep` once the data is back.

### 4.4 A snapshot that holds a user with a period

A snapshot taken by 0.2.25 or earlier can hold a user whose name has a period,
which 0.2.20 and 0.2.21 allowed. So can the snapshot `tacctl upgrade` takes
just before it renames such users. Since 0.2.26 a period is accepted nowhere
else, but `backup restore` and `backup recover` still read that snapshot: only
the user-name rule is relaxed, for the snapshot's store, and every other
problem still refuses it.

```bash
tacctl backup restore <timestamp>   # says which users have a period; renders nothing
tacctl upgrade                      # renames those users, then renders
```

- The restore says which users have a period, before the question and after
  the restore.
- It **renders nothing and changes no backend's file**: no renderer writes
  such a name, so the services keep the configuration they have. A snapshot
  of that kind that enables a backend this machine does not run now is
  refused, with nothing changed.
- It installs the snapshot's `console.yaml` without the settings of those
  users (the system shell, the password cache and the ignored `users`
  override), because the console cannot read a name with a period, and names
  each one (`dropped console setting of user alice.smith: system shell
  enable:operator`). Set it again after the upgrade has renamed the user. Every
  other setting is kept.
- The store then reads, and every write to it is refused until `tacctl
  upgrade` has renamed the users. The restore's note says that `tacctl
  upgrade` also updates tacctl if its branch has a newer release.
- This is also the way back when the upgrade's rename stops half way: restore
  the snapshot it named, fix the file it names, run the upgrade again
  ([Access Lifecycle](access-lifecycle.md) §2).
- `backup recover` skips such a user and names it, with a note that `tacctl
  upgrade` renames such users: a recovery sets data on users that exist and
  adds none.

---

## 5. Going back to an earlier tacctl release

A restore undoes changes within the release you run. To run the release
before it again, a superuser converts the state with `tacctl rollback`
first, then installs that release:

```bash
tacctl rollback 0.2.31            # the dry run: its steps and warnings; writes nothing
tacctl rollback 0.2.31 --apply    # convert the state (add --yes when it warns)
tacctl upgrade --branch 0.2.31    # install 0.2.31
```

`tacctl rollback` takes eighteen targets: `0.2.31`, the release before this
one, and also `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23`, `0.2.22`, `0.2.21`,
`0.2.20`, `0.2.19`, `0.2.18`, `0.2.17`, `0.2.16`, `0.2.9` and `0.2.3`. It refuses, the
dry run too and with nothing changed:

- while a Junos apply is not settled (`PENDING` or unknown);
- when the store cannot be read: a limit that cannot be seen is not hidden;
- for every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`,
  `0.2.23`, `0.2.22`, `0.2.21`, `0.2.20` and `0.2.19`, while an emergency lockdown locks a group;
- for every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24` and `0.2.23`, while an emergency
  lockdown has enrolled hosts, or a lifted one still waits for a host: an
  older release cannot lift sshd's lockdown drop-in on a host. The refusal
  names the hosts: lift the lockdown, then `tacctl host sync <hosts>`.

**The console's file transfer settings (0.2.28).** `console.yaml` holds
`settings.file_transfer` once anything in it is set (`console file-transfer`:
who has file transfer, and the quotas and rates). No release before 0.2.28
reads that key, 0.2.27 included (its reader answers `settings: unknown key
'file_transfer'`, the console falls back to its defaults and the commands
that write the file fail), so **every target but `0.2.31`, `0.2.30`, `0.2.29` and `0.2.28` removes it**
(0.2.28 to 0.2.31 read it, as this release does). With the settings
set, `--apply` takes a snapshot first, removes the key, keeps every other
setting and needs no `--yes`; the dry run lists the removal as a step of its
own with what it held. It ends with a note: until the older release is
installed, run no `tacctl console file-transfer` that sets something (it
writes the key again; run the rollback again if one was run), and the
snapshot holds the 0.2.32 state, which only 0.2.32 restores. The settings are
kept nowhere else: **set them again after the upgrade.**

**The Junos blocks (0.2.31).** Three forms of a Junos configuration block are
new in 0.2.31 and every older release refuses them: a `policy-options` block, a
`firewall` block and an `add snmp community <string> clients <prefix>` line of
an `snmp` block. Every target older than 0.2.31 but `0.2.3` (which has no
blocks at all) converts them (`0.2.31` reads them and leaves them), after the snapshot `--apply` takes first, and the dry run names each
block it converts, with the number of lines and each community string as
`<secret:N>`, never the string:

- It takes `policy-options` and `firewall` out of every list of `tacctl.yaml`
  (a list left empty is removed) and moves their files out of the block store.
- It writes each `add` line of an `snmp` block as a `#` comment, never as a
  `set` line (a `set` owns the community whole, and the older plan deletes the
  clients it does not state), and moves a block that states nothing else. An
  `absent snmp` line is kept like an `add` line, and the `absent` lines of a
  `policy-options` block go with its file: no older release reads an `absent`
  line, so nothing keeps the entry it names off a device there.
- The original of every converted block, whole, is kept in
  `/etc/tacctl/blocks-rolled-back` (0600; the next rollback uses
  `blocks-rolled-back-2`), which no release reads. The rollback changes no
  device. The conversion is a warning, so `--apply` needs `--yes`, and a second
  `--apply` has nothing to do.
- After the upgrade to 0.2.31 again, a command of the form
  `tacctl scope block <scope> juniper set <block> --file <original>` (for a
  device's block, `tacctl device block <device> set <block> --file <original>`)
  puts each block back; the dry run and `--apply` print the command for every
  block. Until then state no `add snmp community` line and no `policy-options`
  or `firewall` block.
- Two cases have a warning of their own that names the lines: an `add` line
  over a community that another block states with `set` (the older plan lists
  the client as an extra of that community and deletes it), and an `absent`
  line of a device's block over a client that its scope's block states with
  `set` (the older release renders it for the device again).

Below, **"converts nothing"** means no key or field of any other file; a store
with no such block converts nothing at all, takes no snapshot and needs no
`--yes`.

The target `0.2.31`, the release before this one, converts **nothing**. This
release so far changed no stored file 0.2.31 reads strictly, so the rollback
removes no key and no field, takes no snapshot, needs no `--yes` and leaves
every file alone. The Junos blocks above stay, 0.2.31 has them, and so do the
file transfer settings, the limits of the stored reports, the chassis members
of the pull records, the reports in the users' homes, the PDF ones included,
with their marker and packages, the per-tier sudoers drop-in (0.2.31 and this
release write the same text), the break-glass firewall, the users' email
addresses, the SNMPv3 users, the server name, the timing scale, an emergency
lockdown (with or without enrolled hosts) and every user, whatever the name. It
still refuses while a device's apply is not settled, and it ends with `tacctl
upgrade --branch 0.2.31`, with no closing note. This release changed nothing
outside the stored files either, so after that upgrade there is nothing of
this release's to undo or keep.

The target `0.2.30` converts **nothing but those blocks**. 0.2.31 and this
release changed no other stored file 0.2.30 reads strictly, so the rollback
removes no key and no field and leaves every other file alone: the file transfer settings, the
limits of the stored reports, the chassis members of the pull records (and the
`lists` of their `policy-options` entry, a key 0.2.30 ignores), the reports in
the users' homes, the PDF ones included, with their marker and packages, the
per-tier sudoers drop-in and every user, whatever the name, stay. It still
refuses while a device's apply is not settled, and it ends with `tacctl upgrade
--branch 0.2.30`, with no closing note. What 0.2.31 changed outside the
stored files is 0.2.30's to undo or keep: after that upgrade the note of
`device config plan` for a Junos plan whose back-out is not kept, and the
command that the line after a scope change suggests, are those of 0.2.30.

The target `0.2.29` converts **nothing** but those blocks. 0.2.29 reads every
file 0.2.30, 0.2.31 and this release write, so the rollback removes no key and no
field, and with no such block takes no snapshot, needs no `--yes` and leaves
every file alone: the file transfer
settings, the limits of the stored reports, the chassis members of the pull
records, the reports in the users' homes, the per-tier sudoers drop-in and
every user, whatever the name, stay. It still refuses while a device's apply
is not settled, and it ends with `tacctl upgrade --branch 0.2.29`, with no
closing note. What 0.2.30 and 0.2.31 changed outside the stored files is 0.2.29's
to undo or keep: after that upgrade `user add` and `user rename` take a new
name that starts with a digit, `-` or `_` again; `device config plan`,
`device reports export` and `device support-bundle` check the path as root
again, so in a home on an NFS `root_squash` export that others may not
search they refuse it with `cannot be resolved (Permission denied)` and the
sentence about `~` and variables; and a file uploaded with `scp -p` is
created 0644 (0600 after the umask) and gets the mode of its source only
from the permissions sent after the data. What was done in between keeps its
name and its mode.

The target `0.2.28` converts nothing but those blocks either. 0.2.28 reads
every file 0.2.29 to 0.2.31 and this release write, so the rollback removes no
key and no field, and with no such block takes no snapshot, needs no `--yes`
and leaves every file alone, and it ends with `tacctl upgrade --branch 0.2.28`,
with no closing note. What 0.2.29 to 0.2.31 changed outside the stored files is 0.2.28's to undo or keep:
after that upgrade a file uploaded through the console is 0600 again (0644
less the umask) whatever mode the client asks for, and `user add` and `user
rename` take a new name that starts with a digit, `-` or `_` again; the files
uploaded and the users added in between keep their mode and their name.

The target `0.2.27` converts nothing but the file transfer settings above and
those blocks.
0.2.27 reads every file 0.2.28 to 0.2.31 and this release write but that one setting,
so with the file transfer settings unset
the rollback removes no key and no field, takes no snapshot, needs no `--yes`
and leaves every file alone. The limits of the stored reports, the chassis
members of the pull records, every report in the users' homes (the PDF ones
included), the marker `/var/lib/tacctl/pdf-tools-offered` with its packages,
the per-tier sudoers drop-in, the break-glass firewall and the other
settings 0.2.27 knows all stay. It still refuses while a device's apply is
not settled, and it ends with `tacctl upgrade --branch 0.2.27`. What 0.2.28
to 0.2.31 changed outside the stored files is 0.2.27's to undo or
keep: after the rollback the support bundle of a Cisco IOS device starts its identity
lines with the tail of a long command's echo again; bundles made in between
stay as they were made.

The target `0.2.26` converts **nothing but the file transfer settings**
above and those blocks. 0.2.27 to 0.2.31 and this release changed no other stored file 0.2.26 reads
strictly, so with those settings unset the rollback removes no key and no
field, takes no snapshot, needs no `--yes` and leaves every file alone. The
limits of the stored reports, the chassis members of the pull records, every
report in the users' homes, the per-tier sudoers drop-in, the break-glass
firewall and the other settings 0.2.26 knows all stay. It still refuses while
a device's apply is not settled, and it ends with `tacctl upgrade --branch
0.2.26`. What 0.2.27 to 0.2.31 changed outside the stored files is
0.2.26's to undo or keep: after the rollback a row of `show switch` with a
blank version column is not read again, and the reports of a user below the
operator tier hold the model, serial number and release again, as in 0.2.26.

**PDF reports.** No target converts or removes them. A PDF report is a file
of the user's home like the others, and the packages `weasyprint` and
`fonts-dejavu-core` stay installed, as does the marker
`/var/lib/tacctl/pdf-tools-offered`, which no release reads but 0.2.27 and
the ones after it. 0.2.27 has the format and reads the reports as they are.
0.2.26 has no PDF format: it lists such a report, its `show --content` cleans
the bytes as text, and `device reports rename` of a PDF gives the file the new
name without its `.pdf`. So fetch the PDF first (with the `scp` line of
`device reports show`, where file transfer is enabled for you), and remove or
rename it before a rollback to 0.2.26 or older.

The target `0.2.25` removes the **limits of the stored reports** and converts
nothing else but the file transfer settings and the Junos blocks above. 0.2.25 reads every file
0.2.26 to 0.2.31 and this release write but those limits, so the rollback removes `reports.max_size` and `reports.max_count` from
`tacctl.yaml` and the users' own `reports_max_size` and `reports_max_count`
from `store.yaml` (0.2.25 refuses both: its `config validate` reports the
keys, its `backup restore` refuses a snapshot that has them, and every store
command fails on the fields).

- With none of them set (and no file transfer settings), it converts nothing,
  takes no snapshot and needs no `--yes`. With a setting or a limit it takes
  a snapshot first, and says that the snapshot holds the 0.2.32 state and is
  to be restored with 0.2.32 only,
  and says what 0.2.25's restore refuses: a `tacctl.yaml` with a key it does
  not know (a setting was removed), a `store.yaml` with a field it does not
  know (only a user's own limit was), or both.
- A user's own limit is data somebody chose for one user, so it is a warning:
  the dry run names each user with the values (`remove the report limits of
  bob (max-size 20 MiB, max-count 50 reports)`) and `--apply` needs `--yes`.
  The audit line of the rollback names the users (`limit-users=`), never a
  value. After the upgrade, `tacctl user reports-limit` sets them again from
  the list the rollback prints (`user reports-limit <user> max-size <value>`
  or `max-count <value>`); `backup recover` does not bring them back.
- It puts back the per-tier sudoers drop-in 0.2.25 wrote (this release's
  without the rows of `device reports`) when the file is exactly the text
  0.2.26 to 0.2.31 and this release write: the dry run shows the step, `--apply` writes it after
  `visudo -cf`, and a file `tacctl` did not write is left.
- **What stays.** The chassis `members` of the pull records (0.2.25 ignores
  the key) and every report in the users' homes. The reports are the users'
  own files, and 0.2.25 has no `device reports` verb to list or remove them.
  The closing note of the rollback says so and names the three commands that
  would write a limit again (`config reports max-size`, `config reports
  max-count`, `user reports-limit`).
- The break-glass firewall, the email addresses, the SNMPv3 users, the
  server name, the timing scale and an emergency lockdown stay, as 0.2.25 has
  them.

Every other target gets the same removal, the same warning and the same
closing note, since none of them reads the limits. The target `0.2.24`, which
converted nothing before, now removes the limits and puts back the same
sudoers drop-in as `0.2.25`, and nothing else; the break-glass firewall and
the other things 0.2.24 has stay. After that upgrade, a Junos device that
names its NETCONF capabilities with the XML namespace's prefix is recorded as
`no hello` again by its next pull, and an apply to a virtual chassis whose
master prints its own label is rolled back again, as in 0.2.24.

The target `0.2.23` removes the limits as above, and the one key 0.2.24 added
to the stored files, the setting of the break-glass firewall: after a snapshot,
when the setting is set, together with the nftables table, its rules file and
its boot unit (every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25` and `0.2.24` does; the nftables
package stays). With the key unset, no firewall file and no limit it takes no
snapshot and needs no `--yes`. It also puts back 0.2.23's sudoers drop-in,
without the operator's `log failures *`, when the file is exactly the text
0.2.24 and 0.2.25 wrote, or the one 0.2.26 to 0.2.31 and this release write.

> **A hold that stands stays, without the firewall.** The older release's
> server completes the TCP handshake of the held address again, so a device
> that falls back to its local accounts only when the server is unreachable
> will not. The dry run names the holds in a note. See
> [Break Glass](break-glass.md) §2.1.

The target `0.2.22` also removes the users' email addresses and writes the
SNMP credential files in version 1 again (the older releases read only that
version), after a snapshot that it **keeps** (§4.2) with a note saying what was
dropped. Version 1 holds one SNMPv3 user per level: the default stays and the
others are dropped, and a level with several users and none chosen as default
is refused, naming `v3-user default <user>`. The dry run names the users with
an address and counts the SNMP users, never an address or a passphrase, in a
warning, so `--apply` needs `--yes`; the users' own report limits are named in
a warning too. It names the snapshot and the command that
puts the data back once this release is installed again (§4.3).

The target `0.2.21` removes the name that `tacctl server name` set
(`server.name`) and the timing scale (`device timeout-scale`, `scope
timeout-scale`, `config devices timeout-scale`), after a snapshot, and
everything the target `0.2.22` removes. Every older target removes them too,
and the console shows the host name again. The plan names each device and key
that loses a scale in a note, not a warning: the older release connects to
every device with its fixed timings again, which a slow or distant device may
not meet. The values stay in the snapshot.

After a rollback, the older release's `config validate` reports the rendered
config as out of date. The comment at the top of the generated tacquito
drop-in names this release's commands (`server listen`, `server metrics`), so
the older release's first render rewrites it, which restarts tacquito once: a
brief interruption of TACACS+, RADIUS untouched. The rollback itself renders
and restarts nothing.

The conversion takes a snapshot before it changes anything. Read the dry run's warnings before
you add `--yes`:

| The dry run warns of | What happens after the rollback | What to do first |
|---|---|---|
| Users who log in to the server and lack its scope (every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23`, `0.2.22` and `0.2.21`) | The plan adds the scope of the server's own login (`tacctl`) to the scopes of each, and names them, because an older release answers that login only for users who have it. A warning, so `--apply` needs `--yes`. | Nothing: it is part of the rollback |
| Users with an email address, or SNMPv3 users beyond one per level (every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24` and `0.2.23`) | They are removed, and the rollback keeps the snapshot that holds them | After the upgrade, `tacctl backup recover <snapshot>` (§4.3) |
| Users with a limit of their own for the stored reports (every target before `0.2.26`) | The limits are removed (`--apply` needs `--yes`), and the snapshot holds them. The dry run names each user with the values; the audit line names the users, never a value | After the upgrade, set them again with `tacctl user reports-limit` (`backup recover` does not bring them back) |
| Users who must change their password | The requirement is removed. Once the older release renders, those users (superusers aside) can log in to the devices with the password they were to change. | Have them change it, or keep this release |
| Scopes with a strict Junos management filter | The mode is removed. The older release plans the `ssh-only` filter, which accepts by default again. | Keep this release, or leave those scopes' filters out of the older release's plans |
| Scopes that record `root` as a break-glass account | The entry stays, but the older release renders a `system login user root` line that Junos refuses, and pulls read the `breakglass` section as `differs` | `tacctl scope breakglass <scope> remove root` |
| Junos blocks of 0.2.31 (a `policy-options` or `firewall` block, an `add snmp community` or `absent snmp` line; every target older than 0.2.31 but `0.2.3`) | The blocks are moved out of force, with the originals kept whole in `/etc/tacctl/blocks-rolled-back`; the dry run names each one. A warning, so `--apply` needs `--yes`. The older release no longer types or removes what they stated, and a community a block states with `set` loses its other clients again | After the upgrade, put each block back with the command the rollback prints (`tacctl scope block <scope> juniper set <block> --file <original>`) |
| Users who would gain a system shell or the password cache | The older release reads the console's old per-tier and per-user switches again, and turns the cache on for every user of an allowed tier | `tacctl console password-cache tiers none`, and remove the switches the upgrading page names |

Without a warning, the rollback also removes the console's colour setting
and the per-user system-shell and password-cache choices, and writes a
`list-max` that never asks as 1000. Every target but `0.2.31`, `0.2.30`, `0.2.29` and `0.2.28` removes the file transfer
settings (see above), with a snapshot first and no `--yes`.

> **Until the older release is installed,** do not run
> `config breakglass-firewall`, `config reports max-size`,
> a `policy-options` or `firewall` block, an `add snmp community` or `absent`
> line in a block (`scope block ... set|edit`, `device block ... set|edit`),
> `config reports max-count`, `user reports-limit`,
> `user email`, `user add --email`, a second or
> non-default SNMPv3 user (`v3-user add`), `breakglass hold` or `release`,
> `device address` of a held device, `backup restore`, `server listen`,
> `scope mgmt-acl <scope> mode strict`, `user add`, `user passwd <name>`,
> `user require-password-change`, `console color`, `console list-max`,
> `console system-shell user`, `console file-transfer` (any form that sets
> something), `console password-cache on`,
> `server name <label>`, `device timeout-scale`, `scope timeout-scale` or
> `config devices timeout-scale`, and for a target before 0.2.21 not
> `server addresses add|replace` or `host enroll --local` either: each writes
> a setting the older release refuses. If one did, run the rollback with
> `--apply` again. The same applies, for a target before 0.2.21, to a user
> added, or given other scopes, in the meantime: the older release lets that
> user log in to the server only with the server's scope among their own, so
> run the rollback with `--apply --yes` again. A script that calls
> `server listen` or `server metrics` does not run on 0.2.21, which has
> those two under `config`.

Every step, per target, is in the repository's
[Rolling back](https://github.com/rett/tacctl/blob/master/docs/install/upgrading.md#rolling-back).

---

## 6. Quick reference

| Task | Command | Who |
|---|---|---|
| List snapshots | `tacctl backup list` | Operator |
| What changed since the latest | `tacctl backup diff` | Superuser |
| What changed since one | `tacctl backup diff <ts>` | Superuser |
| Restore | `tacctl backup restore <ts>` | Superuser |
| Restore, keep host UIDs | `tacctl backup restore <ts> --keep-uids` | Superuser |
| Keep a snapshot beyond the retention | `tacctl backup keep <ts> [--note "<text>"]` | Superuser |
| Remove the kept copy | `tacctl backup unkeep <ts>` | Superuser |
| Put back only email addresses or SNMPv3 users | `tacctl backup recover <ts> [--only email,snmp-users]` | Superuser |
| Find the snapshot before a change | `journalctl -t tacctl \| grep 'cmd end'` | Superuser |
| Prepare the release before this one (dry run) | `tacctl rollback 0.2.31` | Superuser |

---

*See also:* [Incident Response Runbooks](incident-response-runbooks.md) R8 ·
[Audit and Compliance](audit-and-compliance.md) ·
[Maintenance commands (repo)](https://github.com/rett/tacctl/blob/master/docs/cli/maintenance.md) ·
`man tacctl`
