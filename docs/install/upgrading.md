# Upgrading

[Documentation](../README.md) › [Installation and upgrades](README.md)

```bash
tacctl upgrade

# Switch to a specific branch during upgrade
tacctl upgrade --branch develop
```

The upgrade command:
1. Moves tacctl state into `/etc/tacctl` if it is not there yet (idempotent)
2. Pulls the latest tacquito server source and rebuilds the binary if the source or the patch overlay changed. The source comes from the project's fork, [rett/tacquito](https://github.com/rett/tacquito), whose `main` follows upstream by reviewed merges; a clone of upstream made by an earlier release is pointed at the fork first (`Tacquito source now pulls from ...`), and an origin set by hand is left alone. The pull is a fetch, then a fast-forward. The fetch never waits for an answer (git asks for no user name, password or key passphrase, and drops a transfer that stays under 1000 bytes a second for a minute), and a fetch that fails (no network) ends the install or upgrade there, since the checkout would be brought to the commit the last fetch left. A checkout that cannot fast-forward to the fork's `main` (a rewritten history) or is ahead of it (a commit made in the clone) is reset to it with a warning that names the commit it was at and the one it is at now; the checkout is only a build tree, so nothing is lost. The overlay's `0003` makes tacquito log the address a device connected from, which `tacctl log` and `device scan` read, and the address and port of the client the device reports; `0004` stops it sending a server message with a failed login; `0005` records in the accounting log the accounting of a device's local accounts and daemons, which tacquito refused (Junos: `AUDITD_TACPLUS_START_NO_RESPONSE`); `0006` adds the address of the device that sent a record to each accounting record (`"Device"`, which `tacctl log accounting` shows as the device's name) and writes `<`, `>` and `&` in it as they are. A server upgraded from 0.2.0, and a server upgraded to 0.2.24 from an earlier release, rebuilds tacquito once for them (see [patches/README.md](../../patches/README.md))
3. Pulls the latest tacctl repository into `/opt/tacctl` (after switching to the `--branch` given). If the installed binary was not built from the commit now checked out, it replaces it, with the verified release binary when the clone is at a release tag (`Installing the <tag> release binary (linux/<arch>, verified)`), otherwise built from the clone (`Building /usr/local/bin/tacctl from /opt/tacctl...`), and re-executes itself once, so the binary always matches the clone. The clone, the fetch and the pull never wait for an answer, as the pull of the tacquito source in step 2: git asks for no user name, password or key passphrase (`GIT_TERMINAL_PROMPT=0`, a failing `GIT_ASKPASS`, `SSH_ASKPASS` unset, `BatchMode=yes` for an ssh remote) and drops a transfer that stays under 1000 bytes a second for a minute, so the remote needs a key, the agent or a credential helper, and for an ssh remote its host key must already be in `known_hosts` (`BatchMode=yes` fails where ssh used to ask whether to trust an unknown host: connect once by hand, as the user git runs as, to record it); a fetch that fails still ends the upgrade (`git fetch failed. Check network / credentials.`). A `GIT_SSH_COMMAND` of your own is replaced, not honoured: set `core.sshCommand` in the clone (run `git config core.sshCommand "ssh -i /home/user/.ssh/deploy-key"` in `/opt/tacctl`) to choose the key, and `BatchMode=yes` is added after it (a clone not made yet reads only git's global and system configuration, not the repository you run `tacctl` in). A `GIT_SSH` of your own is replaced as well, and the `core.sshCommand` must take OpenSSH's `-o` options; an unknown host key is accepted only when your ssh configuration says `StrictHostKeyChecking accept-new`. `tacctl install` (which pulls an existing clone, or makes it) and `tacctl config branch` (its fetch and pull) are guarded the same way.
4. Installs packages a newer tacctl needs (0.2.24: `nftables`, which loads the table that refuses the TCP connections of the held addresses; a failed install retries after `apt-get update`, and a package that cannot be had is a warning that names the fix)
5. Brings the configuration in line with this release: re-renders each enabled backend from the store (RADIUS: and restarts it when its files or its unit drop-in changed); without a store, runs the in-place migrations of `tacquito.yaml`
6. Updates system files (unit files and drop-ins, logrotate, the tiers sudoers rules and the group drop-in `config sudoers install <group>` wrote, if those files are installed, the completion `tacctl completion bash` generates, the man page, templates you have not customized) if changed, and reports each one as `Updated:` or `Unchanged:`; a template you customized is kept, with the new release's version beside it as `<name>.template.new` (see [Custom Templates](../devices/templates.md#custom-templates))
7. For an install without a store: moves it into the store once the store gate (`tacctl store import --check`) passes
8. Restarts tacquito only if what it reads changed (its binary, a unit or drop-in, or `tacquito.yaml`), and rolls the binary and unit files back if it does not come up. A new README, logrotate file, completion or template restarts nothing, and neither does an upgrade with nothing new
9. Writes and enables the boot unit `tacctl-breakglass-firewall.service` and loads the nftables table of the break-glass firewall for the holds and the setting that stand (0.2.24; [The firewall](../devices/break-glass.md#the-firewall)). An upgrade from 0.2.23 with holds standing loads the table, so those holds get the fix: the server no longer completes the TCP handshake of a held address. A table that cannot be loaded while an address is held is a warning with the fix (`sudo apt-get install nftables`, then `tacctl config breakglass-firewall reject`), not a failure of the upgrade; so is a boot unit that cannot be enabled (the table is loaded, a reboot loses it). Without nft and with nothing to refuse (nothing held, or the setting `off`) the step says nothing, however often the upgrade runs. `nftables.service` is never enabled or touched
10. Sets up this machine's own login, or repairs it (see **This machine's own login (0.2.21)** below)
11. Offers the tools of the PDF device reports (0.2.27; see [PDF reports](#pdf-reports) below), last, once the upgrade is done

**A new user name starts with a letter (0.2.30).** `user add` and the new name of `user rename` refuse a name whose first character is not a lower-case letter, a to z (a digit and `-`, which no Linux account name starts with, and `_`, which Linux would take, are refused; a name with upper case is told its lower-case spelling only when that spelling is accepted, else what to fix at once). Every new user gets a Linux account, and a name that starts with a digit or `-` is no account name. Nothing is changed in the files: a user that exists as `9dave`, `_svc` or `-x` keeps working, is carried by the upgrade and by `backup restore` unchanged, and can be shown, changed, renamed away and removed. After the upgrade `tacctl config validate` warns, under `Names:`, of each user whose name starts with a digit or `-` (it has no Linux account, here or on a host) and names `tacctl user rename <name> <new-name>`; a name that starts with `_` has an account and is not warned of. A user with upper case whose lower-case spelling could not be a new name (`1Alice`, a name longer than 32 characters) gets that one warning, and `config validate --fix-names` offers no rename for it. The upgrade's own renames of users with a period keep the rule they had (see below).

**The unit comments name the current commands (0.2.22).** The shipped unit files and the comment at the top of the generated drop-in (`tacquito.service.d/tacctl.conf`) name `tacctl server listen` and `tacctl server metrics` where they named `config listen` and `config metrics`. The first render after the upgrade rewrites the drop-in, reloads systemd and restarts tacquito once, a brief TACACS+ interruption (the upgrade's own restart for the changed unit files is that one); nothing else in them changes.

**A user name with a period is renamed.** User names are letters, digits, `_` and `-`, and 0.2.20 and 0.2.21 allowed periods; a period cannot be part of a Linux account name. The upgrade renames every such user, replacing each period with `_` (`alice.smith` becomes `alice_smith`), with everything that follows a user name: the store record (group, scopes, email, flags and limits), the user's line in `linux-uids` and the user's settings in `console.yaml` (the system shell, the password cache and the ignored override of the `users` mapping). It takes a snapshot first and names it (`snapshot <id> holds the state before the rename`; `tacctl backup restore <id>` undoes the rename), and takes none when no user has a period. One line says each rename (`renamed user alice.smith to alice_smith`; when that name is taken, see below), and a note tells you to have the people log in with the new name: the name typed at a device's login changed, and the old one no longer works. A name with a period never had a Linux account, so no account on this server or on a host is renamed; the new name gets its account at the next sync, unless it cannot be a Linux account name (see below). When `linux-uids` has a line for the new name already, the line of the old name is not moved: the new name keeps its UID, the old line stays in the file as it is, and a warning says so (`'alice_smith' already has UID 80007 in linux-uids, so the line of 'alice.smith' (UID 80001) is not moved: 'alice_smith' keeps UID 80007 and the line of 'alice.smith' stays in the file as it is`). A second upgrade does nothing.

If the new name is taken (a user of that name, a second name that becomes the same, or a break-glass local user of one of the user's scopes), the user gets `_` and four random lowercase letters or digits after it, drawn again until the name is free of every user, every other new name and the break-glass users of the user's scopes: `alice.smith` becomes `alice_smith_k3x9`, and the line says so (`renamed user alice.smith to alice_smith_k3x9 (alice_smith was taken)`). Of two names that meet, the first in the store keeps the name without a suffix, and a name that would be longer than a Linux account name (32 characters) is cut before the suffix. Rename the user again afterwards with `tacctl user rename` if you want another name. The rule for the new name is not changed by what a Linux account may be: a new name with upper case letters (`Alice.Smith` becomes `Alice_Smith`) or longer than 32 characters is a user name but no account name (`user add` and `user rename` refuse a new name of more than 32 characters, but the upgrade shortens a name only to make room for a suffix: a name it renames without one keeps its length, even over 32 characters), so that user gets no account at a sync (and `device reports generate` cannot store a report for them). After the renames the upgrade lists each such user with the reason and the fix (`Alice_Smith has upper case letters: tacctl user rename Alice_Smith <new-name>`), and its closing note says that the other new names get their accounts, or that none can. Only a name that is not a user name even with the periods replaced (one with a space, say) stops the upgrade, before anything is changed: it names the key to edit under `users:` in the store, and you run `tacctl upgrade` again afterwards. When the release you upgrade from has already replaced `tacctl` and the tacquito build, the message says so: the store, the configuration and the services are not changed. An install that cannot read its store is not held up by this step; the warning says so.

The store is renamed before `linux-uids` and `console.yaml` follow, so the upgrade checks both first, before the snapshot and before any write: a `console.yaml` that cannot be read or holds a name the rule refuses (a space, say), or a ledger that cannot be read or locked, stops it with the file and the reason, `No user was renamed.` and `Nothing was changed.`; repair the file and run it again. A key with a period in `console.yaml` that no rename covers (a hand edit, a user who is gone, the `users` mapping) would make the file unreadable, and its settings belong to nobody: the upgrade drops it and says so (`dropped the console settings of 'alice.gone' ...`), also when no user in the store has a period; it is not renamed, because the next user of that name would inherit the system shell or the password cache. If the upgrade stops after the store was written (a crash, a failed write), the renames stay recorded in `upgrade-renames` in the state directory, and the next `tacctl upgrade` finishes the move for those users (`finished the rename of user alice.smith to alice_smith`: the ledger line and the console settings) and removes the file; `tacctl backup restore <id>` of the snapshot it named is the other way back (a restore forgets the record, since the state it describes is replaced). Until the upgrade has finished the move, `user add`, `user remove` and `user rename` refuse the new name of such a record, and `store import` and the restore of an old-style backup refuse whatever the names, with `The upgrade's rename of user alice.smith to alice_smith is not finished: run 'tacctl upgrade' first. Nothing was changed.`, because the upgrade would otherwise give the ledger line and the console settings of the person it renamed to whoever holds the name by then. The record is emptied before it is removed, so a removal that fails (it says so) does not replay the renames.

The upgrade changes an override only when it is exactly a value an earlier release shipped (the 0.2.3 rules of `operator` and `readonly` and the `operator` privileges list, which `group commands add` and `group privilege add` copy into `tacctl.yaml`): that one is dropped, with an info line, and the shipped value applies. Every other override stays as it is. An install that ran `tacctl group preset roles` on 0.2.2 carries that preset's engineer rules as overrides. Their Cisco denies did not hold (tacquito matches the whole arguments string, so `no aaa new-model`, `enable secret ...`, `ip ssh ...` and `do reload in 5` were permitted), so while `engineer` still has exactly those values the upgrade ends with a red notice that names `tacctl group reset engineer` (look first with `--dry-run`).

**From 0.2.1 to 0.2.3.** Before upgrading, note the newest entry of `tacctl backup list`: snapshots are taken before every change, the upgrade adds one only when it records a tier, and that entry is your way back (see [Rolling back](#rolling-back)). The first upgrade records `tier.<group>: superuser` for every group at priv-lvl 15 that has no setting and leaves `/var/lib/tacctl/tier-pinned`; an engineer group stays a superuser group until you set it, in this order: `tacctl config linux engineer-sudo all|<cmd>[,<cmd>...]` first (while it is unset, the first sync gives `%tac-engineer ALL=(ALL:ALL) ALL`), then `tacctl group edit <group> tier engineer` (it syncs this server's accounts at once), then `tacctl host sync --all`: engineer accounts move from `tac-superuser` to `tac-engineer` at the first sync after the tier is set, not at the upgrade. Engineers who were kept off the server's own scope go back with `tacctl user scope <user> add <server-scope>`; without `tacctl console install` they get `/usr/sbin/nologin` there. The upgrade never creates the tiers sudoers: check that `/etc/sudoers.d/tacctl-tiers` exists or run `tacctl config sudoers tiers install`. Then re-paste the device walkthroughs you want; the SNMP step of `config cisco` and `config juniper` is live (see [SNMP and NETCONF in the walkthroughs](../devices/walkthroughs.md#snmp-and-netconf-in-the-walkthroughs)).

**From 0.2.3 to 0.2.5.** The upgrade changes nothing on a device, and a device configured earlier keeps its lines; no walkthrough needs a re-paste to keep working, and the SNMP step differs from 0.2.3's only for a device with SNMP settings of its own. To see what a device needs to match this release, run `tacctl device config pull <device>` and then `tacctl device config plan <device>`, which prints exactly the lines the device needs, in the form its image stores them (an IOS 15.x image keeps a default-level line such as `privilege exec level 15 clear counters` where a privilege line is removed; it is the image's own and is not reported). A Cisco device configured from an earlier walkthrough reads as missing the lines of the standard block (see **A device configured from an earlier walkthrough** in [Cisco IOS / IOS-XE](../devices/cisco.md)), and the configuration syntax a Cisco device is compared in is its own setting, read from the pull's version line (`tacctl device ios-syntax`). The upgrade rewrites an installed tiers sudoers file that differs from this release's rules, and an installed group drop-in (`config sudoers install <group>`) that is exactly the text an earlier release wrote (one you edited is left, with a warning that names `tacctl config sudoers install <group>`); the tiers file gains the rows of `device config`, `device snmp`, `device ios-syntax`, `breakglass list` and `console forget`, and both keep `TACCTL_ASKPASS` for the command lines that use the password cache. The password cache is off for every tier until `tacctl console password-cache tiers` opens it, and no device is read until you run `tacctl device config pull`. An operator cannot interrupt service, even intermittently (see [Default Groups](../security/command-authorization.md#per-command-authorization)): the shipped rules and privileges lose `clear`, `monitor capture` and the unbounded and interactive forms of `ping` and `traceroute`, and Junos `OP-CLASS` loses the `clear` bit. Until the lines are removed from a device its operators keep the old reach whenever the server does not answer, and always over RADIUS. The lines are, on Cisco, `no privilege exec all level 7 ping`, `no privilege exec all level 7 traceroute`, `no privilege exec all level 7 monitor capture`, `no privilege exec level 7 clear counters`, `clear line`, `clear ip arp`, `clear arp-cache` and `clear mac address-table dynamic`, and on Junos `delete system login class OP-CLASS permissions clear`; the first upgrade onto this release prints this list. A stored `privileges.operator`, `commands.operator` or `commands.readonly` that is exactly what 0.2.3 shipped is dropped (also on a RADIUS-only install); any other stored value is named in a red notice with the command that puts it right (`tacctl group privilege reset operator`, `tacctl group commands reset <group>`, or `tacctl group reset <group> --preset --only commands,junos` for the values of a role preset of 0.2.3, which keeps its `show` denies), and `tacctl config validate` repeats the warning. Going back is `tacctl rollback 0.2.3` (see [Rolling back](#rolling-back)).

**From 0.2.5 to 0.2.6.** The upgrade changes nothing on a device or on the server. The Cisco rendering has no `aaa authentication enable` line (see **The `enable` design** in [Cisco IOS / IOS-XE](../devices/cisco.md)), so a pulled Cisco device that has the list reads `differs` in `tacctl device config list` until `tacctl device config plan <device>` is pasted; the pull need not be repeated, because the rendering is what changed. On a device that has the list the 0.2.5 walkthrough rendered, the plan is one line in its `aaa` region, `no aaa authentication enable default group <G> enable` (the back-out types it again); a list of another name stays, `aaa authentication enable default enable` is left as IOS's own default, and a device with no list has nothing to paste for it. Until the line is removed, `enable` on that device asks the server, and any user the server knows reaches privilege 15 with their own password. A device with no enable secret has no `enable` once the list is gone: set one first (Step 0), and the plan warns when there is none.

Running `tacctl upgrade` again right after an upgrade changes nothing. `--branch` switches to a different branch (for example `develop` for pre-release features); `tacctl config branch <name>` switches without upgrading.

**The store gate.** An install that has no store yet runs the legacy migrations of `tacquito.yaml`, then `tacctl store import --check` with the running binary: import (nothing unrepresentable), render, equivalence of what tacquito would load from the two files, and a load test of the rendered file on a loopback port. Only when all of that passes is `/etc/tacctl/store.yaml` written, the old file kept as `/etc/tacctl/backups/legacy/tacquito.yaml.pre-store.<timestamp>`, `tacquito.yaml` rendered from the store and tacquito restarted.

**When the gate stops**, the upgrade still completes: the code is installed, `tacquito.yaml` and the running daemon are left exactly as they were, and tacctl runs in **legacy read-only mode** (read commands work, changes are refused). The report says why: content the store cannot hold (another service on a group, a non-bcrypt authenticator, an unknown top-level key, ...), a render that is not equivalent, or a failed load test. It never forces either through. Fix what `tacctl store import --check` reports and upgrade again, or accept the difference: `tacctl store import --force`, then `tacctl config render --force`.

**Undoing the move into the store.** `tacctl store rollback` restores the kept pre-store `tacquito.yaml` and legacy read-only mode (refused while RADIUS is enabled: `tacctl backend disable radius` first).

After an upgrade: `tacctl status`, `tacctl config validate` (store, rendered config, drift), and `tacctl backup list` (the pre-store file is under the old-style backups).

**This machine's own login (0.2.21).** Every user can log in to the tacctl
server and its console, and `install` and `upgrade` set that login up with the
machinery of `tacctl host enroll --local` (see [Installing](installing.md)),
so that command is no longer a step of an install or an upgrade: it is the
command to rebuild, move or repair a server. An upgrade, at its end:

- does nothing and prints nothing when the login is there: the server is
  registered in the scope tacctl manages, the scope's prefixes are the
  server's login addresses, its secret is usable, the PAM files are in
  `/etc/pam.d` and the address is recorded in `server.addresses` (an entry
  from before that records the address in `tacctl.yaml`, in one line);
- repairs a managed scope whose prefixes drifted, in one line
  (`Repaired the managed server login.`), after a snapshot;
- runs the enrolment again, with no question, when the server was enrolled
  before and the login is gone or stale: a rebuilt server that has the registry
  entry but no PAM files, or an entry that is registered in a scope of the
  operator's, as an install from before 0.2.21 has it (the scope the server
  alone used is taken over, its secret kept; one that serves hosts or devices
  too stays for them and the server gets its own);
- sets a server with no entry up only when the question is answered `y` on a
  terminal: `Set up this machine's own login now, with <address> as the server
  address? [y/N]`. An upgrade has no `--yes` and does not read a pipe: without a
  terminal it prints one line, `This machine's own login was not set up (an
  upgrade does not ask without a terminal); to set it up: tacctl host enroll
  --local`, and goes on.

A step that cannot be done safely is a line (a warning, with the command to
run), never a failed upgrade: the upgrade completes and exits as it always
does, and nothing is left half applied (sshd is checked before it is reloaded
and the change undone when it refuses it).

**The login console on every account (0.2.20).** The console is the login shell of every managed user of every tier on the tacctl server, and there is no switch for it. The `tiers` and `users` mappings of `/etc/tacctl/console.yaml` (the per-tier and per-user switches of earlier releases) are ignored, never written again and left in the file; every managed user gets the console at the next `tacctl host sync <name of this server>`, which also puts sshd's drop-in in force for all of them. Local accounts that are not tacctl users are not touched.

**A scope called `tacctl` (0.2.21).** The name is the scope of this server's
own login, which tacctl manages from this release on. A scope of that name
that an earlier release has, and that answers an address other than this
server's own (`127.0.0.1` and the server address), is yours: tacctl does not
take it over or give it members, and it stays listed and editable. But the
server cannot get its own login while it exists: `host enroll --local`,
`host sync` of the server and `config validate` say `Scope 'tacctl' is
reserved. Rename the scope of that name first`, and `host sync --all` syncs
the other hosts. Before upgrading, rename it (`tacctl scope rename tacctl
<new-name>`; the hosts registered in it follow), then run `tacctl host enroll
--local`.

## PDF reports

`tacctl device reports generate --format pdf` needs `weasyprint` and the DejaVu fonts, which are optional: `install` and the package step of the upgrade (step 4) leave them alone. The last thing a successful `upgrade` does, on a Debian or Ubuntu system (`apt-get` and `dpkg-query` are there) where `weasyprint` or `fonts-dejavu-core` is not installed, is to offer them:

```
tacctl can write device reports as PDF. Install weasyprint and fonts-dejavu-core now? [y/N]:
```

- **`y`, `Y` or `yes`** (in any case) installs the missing ones the way the other packages are installed (`apt-get install -y -qq`, noninteractive, and after `apt-get update -qq` once if the install fails) and says whether it worked. A failure is a warning with the command to run by hand; it never fails the upgrade, and the next upgrade asks again.
- **Anything else** (Enter, `n`, `no`, no answer) is no, the default. Nothing is installed and the answer is remembered in the marker `/var/lib/tacctl/pdf-tools-offered`, so the next upgrades do not ask. To be asked again, delete it: `sudo rm /var/lib/tacctl/pdf-tools-offered`.
- **Without a terminal on standard input** (a script, a pipe) nothing is asked and nothing is installed: the upgrade prints `tacctl can write device reports as PDF. To install what it needs: sudo apt-get install -y weasyprint fonts-dejavu-core` and goes on. Without an answer there is no marker, so each such upgrade prints the line until the packages are installed or a terminal answers no.
- **Later**, by hand, at any time: `sudo apt-get install -y weasyprint fonts-dejavu-core`.

Nothing is asked when both packages are installed, on a system without `apt-get` (install the equivalents with its package manager), or when the marker exists. A rollback does not read or change the marker, and `uninstall` removes it.

## Rolling back

`tacctl rollback` takes eighteen targets: `0.2.31`, the release before this
one, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23`, `0.2.22`, `0.2.21`, `0.2.20`, `0.2.19`, `0.2.18`, `0.2.17`, `0.2.16`, `0.2.9` and
`0.2.3`. All are the dry run described below until `--apply` is given, all
refuse while an apply is not settled, all but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`,
`0.2.23`, `0.2.22`, `0.2.21`, `0.2.20` and `0.2.19` while an emergency
lockdown locks a group, all but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24` and `0.2.23` while an emergency lockdown has enrolled hosts, and each release's tool prepares the state for
the releases it knows. `0.2.4` to `0.2.8` and `0.2.2`
and older are refused with the way there (one release at a time, or `tacctl
backup restore` of a snapshot of the time); `0.2.10` to `0.2.15`, this
release and any other word are refused with the targets named.

**The Junos blocks (0.2.31).** Three forms of a Junos configuration block are new in 0.2.31 and every older release refuses them: the `policy-options` block and the `firewall` block (the name in `blocks.<scope>.juniper` and `blocks_device.<device>.juniper` is "not a block" there, and `config validate` reports an error) and an `add snmp community <string> clients <prefix> [restrict]` line of an `snmp` block (the grammar takes `set` and `delete` only, so the whole block is not rendered and every Junos device it reaches is refused). Every target older than 0.2.31 but `0.2.3` (which has no blocks at all and leaves the files, as before) converts them (`0.2.31` reads them and leaves them), after the snapshot `--apply` takes first, and the dry run names each block it converts: the `policy-options` and `firewall` files of every scope and device and the `snmp` blocks with `add` lines, with the number of lines and each community string as `<secret:N>`, never the string. The conversion takes the names `policy-options` and `firewall` out of every list in `tacctl.yaml` (a list left empty is removed) and moves the files out of the block store; it writes each `add` line of an `snmp` block as a `#` comment, the other lines as they were, and moves a block that states nothing else, taking `snmp` out of its list. An `add` line never becomes a `set` line: a `set` owns the community whole, and an older plan deletes the clients it does not state. An `absent snmp` line is kept like an `add` line (a `#` comment, counted in the dry run), and the `absent` lines of a `policy-options` block go with the file that moves; no release before 0.2.31 reads an `absent` line, so nothing keeps the entry it names off a device there. The original of every converted block, whole, is kept in `/etc/tacctl/blocks-rolled-back` (the next rollback uses `blocks-rolled-back-2`, and so on; the same tree as the block store, 0600, the directories 0700), which no release reads or reports. The rollback changes no device, and the older release neither types these entries and clients again nor removes them, but for a community that a block states with `set`, which it owns whole: its plan deletes a client the `set` lines do not state and types one they do. The conversion is a warning, so `--apply` needs `--yes`; a second `--apply` has nothing to do. Two cases need a decision of their own, and each has a warning that names the lines. The first: an `add` line over a community that another block (the scope's, for a device's block) states with `set` is a client the older plan lists as an extra of that community and deletes when it is applied, so the warning names the line and says to state the client with `set` in the block that owns the community before the next plan. The second: an `absent snmp` line of a device's block over a client that its scope's block states with `set` kept that client off the device; the older release renders it for the device again and its next plan types it, so take the client out of the scope's block, or state the community whole in the device's, before that plan. After the upgrade to 0.2.31 again, `tacctl scope block <scope> juniper set <block> --file <original>` (or `tacctl device block <device> set <block> --file <original>`) puts each block back; the dry run and `--apply` print the command for every block. Until then state no `add snmp community` line and no `policy-options` or `firewall` block: the older release refuses them. The audit line of the rollback names the counts, `block-files=` and `block-lists=`, never a name or a string.

**The break-glass firewall (0.2.24).** Every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25` and `0.2.24` removes the firewall of the held addresses: `breakglass.firewall` from `tacctl.yaml` (every older release refuses the key, so the key goes after the snapshot like the others they do not know), the nftables table `inet tacctl` with `nft` (the rest of the ruleset is not touched), `/etc/tacctl/breakglass-firewall.nft` and the boot unit `tacctl-breakglass-firewall.service` (disabled first). The `nftables` package stays installed. The dry run lists the step when the file or the unit exists, and the report says what went. A hold that stands stays (0.2.5 and later releases have the record) and is taken over as it is, without the firewall: the older release's server completes the TCP handshake of the held address again, so a device that falls back to its local accounts only when the server is unreachable (WTI `On (Transport Failure)`, Junos `authentication-order [ tacplus password ]`) will not; the plan names the holds in a note. Until the older release is installed, run no verb that changes the holds, their device or host names, the listeners or the setting (`breakglass hold|release`, `device address`, `device|host rename`, `device rename --replace`, `backup restore`, `server listen`, `config breakglass-firewall`): each writes the table, the rules file and the boot unit again, and the setting writes the key the older release refuses. Run the rollback again if one was run.

**The limits of the stored reports (0.2.26).** The settings `reports.max_size` and `reports.max_count` of `tacctl.yaml` (`config reports`) and a user's own limits, the fields `reports_max_size` and `reports_max_count` of the user in `store.yaml` (`user reports-limit`), are keys no release before 0.2.26 reads, so every target before 0.2.26 (`0.2.25` and older; `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27` and `0.2.26` have them and keep them) removes them. The settings go with the other keys the target does not know, after the snapshot `--apply` takes first, and need no answer. A user's own limit is data somebody chose for one user, so the dry run names each user with the values in a warning (`remove the report limits of bob (max-size 20 MiB, max-count 50 reports)`), `--apply` refuses without `--yes` while any user has one, the snapshot holds them, and the audit line of the rollback names the users (`limit-users=`, never a value). Once this release is installed again, `tacctl user reports-limit <user> max-size|max-count <value>` sets them again from the list the rollback prints (`backup recover` does not bring them back). A store that cannot be read refuses every target before 0.2.26: a limit that cannot be seen is not hidden. The reports in the users' homes stay, as the users' own files (an older release has no `device reports` verb to list or remove them), and so do the chassis `members` of the pull records, which an older decoder ignores; the per-tier sudoers drop-in loses the rows of `device reports` (every target before 0.2.26 rewrites it as it did, and 0.2.25 and 0.2.24 with the text they wrote; `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27` and `0.2.26` leave it, they wrote the same text as this release). Until the older release is installed, run none of `config reports max-size`, `config reports max-count` and `user reports-limit`: they write what the older release refuses. If one did, run the rollback again (with `--yes` while a user has a limit of their own). Every target before 0.2.26 ends with a note that says that the reports stay and what to avoid; `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27` and `0.2.26` have none, they have nothing to avoid.

**The console's file transfer settings (0.2.28).** `console.yaml` holds `settings.file_transfer` once something in it is set (`console file-transfer`: the tiers and users that have file transfer, and the quota and the rate of tiers and users). No release before 0.2.28 reads the key, 0.2.27 included: its reader answers `settings: unknown key 'file_transfer'`, the console falls back to its defaults and the commands that write the file fail. So every target but `0.2.31`, `0.2.30`, `0.2.29` and `0.2.28` (they read the key, as this release does) removes it: `--apply` takes the snapshot first, removes `settings.file_transfer` and keeps every other setting, and the dry run lists the key as a step of its own with what it held (the tiers, and how many user switches, quotas and rates). It needs no `--yes`. This is the one conversion of `0.2.27` and `0.2.26`, which otherwise convert nothing, and with the settings unset they still take no snapshot. When the key was removed the command ends with a note: until the older release is installed, run no `tacctl console file-transfer` that sets something (it writes the key again; run the rollback again if one was run), and the snapshot holds the 0.2.32 state, which only 0.2.32 restores (the older release would put back a `console.yaml` it cannot read). The settings are not kept anywhere else: set them again after the upgrade.

**PDF reports (0.2.27).** No target converts or removes them: a PDF report is a file of the user's home like the others, with a `.meta` file whose `format` is `pdf`, and the marker `/var/lib/tacctl/pdf-tools-offered` (see [PDF reports](#pdf-reports)) is a file no release reads but 0.2.27 and the ones after it. The packages `weasyprint` and `fonts-dejavu-core` stay installed. `0.2.27` has the format and reads the reports as they are. A release before 0.2.27 has no PDF format: 0.2.26 lists such a report and its `show --content` cleans the bytes as text, so fetch it with the `scp` line of `show` instead, and it must not be renamed with `device reports rename` (0.2.26 gives the file the new name without its `.pdf`); remove it or rename it before a rollback to 0.2.26 or older.

**A downgrade without the rollback.** `tacctl upgrade --branch <older>` onto 0.2.23 or earlier is not refused, and does not touch the table; those releases never update it. An address held and released under them stays refused on TCP, live and at boot, and `breakglass.firewall` in `tacctl.yaml` is a key they refuse. Prefer the rollback above, which removes all of it. Without it, as root and without tacctl, remove the key from `tacctl.yaml` and the firewall:

```
nft delete table inet tacctl
systemctl disable --now tacctl-breakglass-firewall.service
rm /etc/systemd/system/tacctl-breakglass-firewall.service /etc/tacctl/breakglass-firewall.nft
systemctl daemon-reload
```

`nft delete table` says `No such file or directory` when the table is already gone. The `nftables` package and `nftables.service` are left as they are.

**The drop-in comment (0.2.22).** The comment at the top of the generated tacquito drop-in names this release's commands. An older release's `config validate` reports the rendered config out of date until its first render rewrites the drop-in, which restarts tacquito once; a rollback converts and restarts nothing.

**Every user's login to this server (0.2.21).** This release lets every user
log in to the tacctl server and its console, unless disabled or of tier none,
without the server's scope in the user's own scopes. Every older release
needs it there (0.2.21 to 0.2.31 have it themselves), so every target but
`0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23`, `0.2.22` and `0.2.21` adds the scope of this server's own login (`tacctl`) to
the scopes of each user who logs in to the server and lacks it (the plan
counts and names them; a warning, so `--apply` needs `--yes`), after a
snapshot. Every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23` and `0.2.22` removes the server name
`server.name` (0.2.22, `tacctl server name`) from `tacctl.yaml`, and every
target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23`, `0.2.22` and `0.2.21` the server address `server.addresses` too; no older
release knows them. The host registry keeps the address in this server's
entry, which the older release reads, and the console shows the host name
again.

**The timing scale (0.2.22).** Every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24`, `0.2.23` and `0.2.22` also removes the
timing scale (`tacctl device timeout-scale`, `scope timeout-scale`, `config
devices timeout-scale`): `device.timeout_scale` and
`timeout_scale_scope.<scope>` from `tacctl.yaml`, and the `timeout_scale` of
each device from `devices.yaml`, because no older release knows the keys (an
older parser refuses a device with a key it does not know). The plan lists
each key and each device and says so in a note, not a warning: the older
release connects to every device with its fixed timings again, which a slow or
distant device may not meet. The values stay in the snapshot `--apply` takes
first.

**Email addresses (0.2.23).** `users.<name>.email` (`tacctl user email`, `user
add --email`) is a key no older release reads: every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24` and `0.2.23`, the
ones that return early and `0.2.22` included, removes it from `store.yaml` after a
snapshot. The plan names the users who have an address (never the address), in
a warning, so `--apply` needs `--yes`; a rollback of a store without an
address is as it was. The older release prunes `backups/` by its own retention
(the newest 30) and knows no marker, so `--apply` also keeps the snapshot
(`tacctl backup keep`: a copy in `/etc/tacctl/backups-kept/<snapshot>/`, with
a note that says what was dropped, never an address or a name), where no
retention reaches it, and names it with the command that puts the addresses
back once this release is installed again: `tacctl backup recover <snapshot>
--only email`. `backup unkeep <snapshot>` removes the kept copy after that. A
store that cannot be read refuses every target (an address that cannot be seen
is not hidden). Until the older release is installed, do not run `tacctl user
email` or `tacctl user add --email`; if one ran, run the rollback again.

**SNMPv3 users (0.2.23).** The credential files `snmp.yaml`,
`snmp/<scope>.yaml` and `snmp/devices/<device>.yaml` stay version 1, which
every release reads, while they hold only a community and at most one v3 user
that is the default, and nothing rewrites them at the upgrade (an older file
is read as a pool of one user that is the default). A command of this release
saves version 2 (`users:` and `default:`) only for what version 1 cannot hold:
a second or a non-default user, a default that names another level's user, and
the file of a device with no `snmp:` entry in `devices.yaml` (the older
releases ignore a version 1 file there). A device's file follows its entry: it
is saved version 2 while the device has no entry, written version 1 when an
entry appears (any setting of the device) and the content fits version 1 (a
pool of two stays version 2), and version 2 again when the entry is gone. No
older release reads version 2 ("unsupported version"), so every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24` and `0.2.23` writes
each version 2 file in version 1 again, after the snapshot `--apply` takes
first; a state with version 1 files only has nothing of this to convert.
Version 1 holds one v3 user for each level: the default user stays and the
rest are dropped. The plan names the levels and counts the users, never a name
or a passphrase, in a warning, so `--apply` needs `--yes`; a device whose
default names a user of its scope's or the config's pool loses the choice (it
reads with its scope's or the config's default user again), and a device with
no `snmp:` entry in `devices.yaml` loses its credentials file whole: the older
releases ignore the credentials of such a device, so a file in version 1 would
hand it to another level's credentials unseen. A level with several users and
none that is its own default has no answer to which one stays, and the
rollback is refused, naming the level and the command (`v3-user default
<user>`). A rollback that drops no user only rewrites the files and asks
nothing. As for the email addresses, the snapshot is kept in
`/etc/tacctl/backups-kept/` with a note that carries the counts, and `tacctl
backup recover <snapshot> --only snmp-users` puts the dropped users back once
this release is installed again (it skips a scope or device that is gone, a
name another pool holds now, and never overwrites a default). Until the older
release is installed, do not give a level a second or a non-default user
(`v3-user add`), a device a default that names another level's user (`device
snmp <device> v3-user default <user>`), or a device with no `snmp:` entry a
user of its own: the file is version 2 again. A community and one user that is
the default are version 1 and are fine (for a device, once it has an `snmp:`
entry: while it has none, its file is version 2, and so is the file of a
device whose entry is removed). If a version 2 file was written, run the
rollback again.

**Staging entries of addresses a scope answers already (0.2.23).** `device
clone` at a bench address its scope answers already writes an entry marked
`covered` to `state/staging` (no `/32` is added). An older release reads it as
a plain entry, and its sweep and `scope staging remove` take that `/32` out of
the scope, a prefix of the scope's own included. So every target but `0.2.31`, `0.2.30`, `0.2.29`, `0.2.28`, `0.2.27`, `0.2.26`, `0.2.25`, `0.2.24` and `0.2.23` drops these
entries from the file, after the snapshot; the plan names them, and nothing
asks (no warning, no `--yes`). A clone that still waits for its `device rename
--replace` loses its entry, and after a re-upgrade the verb refuses it as not
staged (this release cannot write the entry again): remove the clone and clone
again from the original, or restore the snapshot. Every other entry stays.

**An emergency lockdown stops every rollback to a release before 0.2.19**
(the dry run too): such a release has no such record and would render every
locked user back into the scope. 0.2.19 has the record as this release writes
it, so the rollback to 0.2.19 keeps it. The refusal lists each lockdown and the command that lifts it
(`tacctl emergency lockdown <scope> disable`); lift them, then run the
rollback again. A record that locks nothing (a hand-edited, partial one) is
removed by the rollback, because the older schemas refuse its keys.

**An emergency lockdown that has enrolled hosts stops every rollback but the
one to 0.2.31, 0.2.30, 0.2.29, 0.2.28, 0.2.27, 0.2.26, 0.2.25, 0.2.24 or 0.2.23**, the ones to 0.2.19 to 0.2.22 included (the dry run too). On a host the lockdown is
an sshd drop-in that only this release writes and removes, and the record
keeps the hosts it has not reached (a `pending` list that older releases
refuse), so an older release could not lift it and the hosts would stay
closed. The refusal names the hosts: lift the lockdown and sync them (`tacctl
emergency lockdown <scope> disable`, then `tacctl host sync <hosts>`). A
lockdown that was lifted on the devices but still waits for a host to drop the
file stops it too, and so does a list that names a host that is not enrolled
any more (`emergency lockdown <scope> enable <its groups>` or `disable` drops
the name). A lockdown on a scope with no enrolled host is taken over as
before.

**The password cache is the user's choice (0.2.20).** `console password-cache tiers` is now only the permission: a tier that is listed no longer has the cache on for everyone in it. Each user turns it on for themselves with `console password-cache on` (off by default), so a console that had the cache on for a tier has it off for every user until they do; `tacctl shell --password-cache` is unchanged. The choices are stored in `settings.password_cache_users` (written only when a user turned it on). No release before 0.2.20 reads that key: the rollback removes it for every target before 0.2.20 (0.2.19, 0.2.18, 0.2.17, 0.2.16, 0.2.9 and 0.2.3; the plan names the users), and the older release then has the cache on for every user of a listed tier, as it always did (0.2.3 has no cache). The targets 0.2.31 to 0.2.20 read the key and leave it.

**The system shell of single users.** `settings.system_shell_users` (`console system-shell user`, written only when a user has a setting) is a key no release before 0.2.20 reads: the rollback to a target before 0.2.20 removes it (the plan names the users and their setting), and the older release has the tiers' list `settings.system_shell_tiers` alone; the targets 0.2.31 to 0.2.20 read the key and leave it. That list always holds `superuser` once this release has written it.

**The console switches of `console.yaml`.** The `tiers` and `users` mappings that this release
ignores stay in the file, and a release before 0.2.20 (the targets 0.2.19 and older; 0.2.31 to 0.2.20
ignore them too, and their rollback says nothing of it) reads them as it always did: a tier or
a user switched off there gets a plain shell again at the next `host sync` of that release. A file
without the mappings is read there as the console on for every tier. The rollback lists every user
who would gain a system shell this way, and every user who would gain the password cache back (a
tier that is allowed it has it for everyone again), with the reason, as a warning: `--apply` refuses
without `--yes` while there is one (the dry run too shows it). To avoid it, remove the `tiers` and
`users` entries that switch the console off and run `console password-cache tiers none` before the
rollback; a system-shell `disable` of one user is dropped by the rollback, so that user has their
tier's setting.

**System blocks that use 0.2.19's statements.** This release added to the
grammar of the Junos and IOS `system` blocks: the syslog, login-policy, ssh and
summer-time statements, the login announcement, the `absent` lines and the IOS
`banner motd` and `banner exec`. Every older release lints a block that holds
one as an error and plans nothing for the devices it reaches. The rollback
does not rewrite the block files (they are your text); the dry run lists the
blocks that hold such statements, by scope or device, vendor and count, in a
warning that `--apply` refuses without `--yes`. Take the statements out
(`tacctl scope block ... system edit`, `tacctl device block ... system edit`)
before the upgrade, or expect the errors. Targets 0.2.18, 0.2.17, 0.2.16 and
0.2.9 warn so; 0.2.19 has the statements, and 0.2.3 has no blocks.

**Console settings of 0.2.20.** `console.yaml` may hold `settings.color` (the
`console color` setting, written only when it is `on` or `off`) and a
`settings.list_max` of `-1` (`console list-max` with a negative number: never
ask). No release before 0.2.20 reads either (it answers `unknown key 'color'` or
`settings.list_max must be 1-1000`, the console falls back to its defaults and
its writes fail), so every target before 0.2.20 (0.2.19 and older; 0.2.31 to 0.2.20 read
both) takes them out: `--apply` removes
`settings.color`, writes `list_max: 1000` in place of `-1`, keeps every other
setting, and takes the snapshot first. The dry run lists the change as a step
of its own.

**A scope's strict management filter mode.** The mode of the Junos
management filter (`tacctl scope mgmt-acl <scope> mode`, 0.2.20) is stored as
`scope_mgmt_acl.mode.<scope>` (only `strict` is stored), a key every release
before 0.2.20 refuses. Every target before 0.2.20 (0.2.19 and older; 0.2.31 to 0.2.20 read it
and leave it) therefore removes it from `tacctl.yaml` after a snapshot, and the dry run lists the scopes that were strict in a warning that
`--apply` refuses without `--yes`. The older release renders and plans the
`ssh-only` filter for them, which ends in a `default-accept` term, so its
`device config plan` or `device config apply` would put that filter back on a
device that holds the strict one, and the device would accept by default
again, without saying so. Nothing contacts a device. To stay deny by default,
keep this release, or leave the management filter of those scopes out of the
older release's plans.

**A required password change.** A user can be flagged to change the
password before logging in to anything but tacctl (`password_change_required`
in `store.yaml`, written only for a flagged user, 0.2.20). Every older
release refuses the key (`user '<name>': unknown field
'password_change_required'`), so every target but `0.2.31` to `0.2.20` (which read
it) removes it from the store after a snapshot, and the dry run lists the flagged users. Those who are not
superusers (the flag never binds a superuser) are named in a warning that
`--apply` refuses without `--yes`: the older release renders them into every
scope of theirs again, so they can log in to the devices with the password an
administrator set or knew, the one they were to change. The rollback does not
render, so the running TACACS+ and RADIUS files keep them off the devices
until the older release renders, and their expired accounts on the enrolled
hosts other than this server open again at each host's next `host sync`. Have them change the password first (they
log in to tacctl and are asked), or keep this release. The flags stay in the
snapshot `--apply` takes first.

**The Junos root account as a break-glass entry.** `scope breakglass
<scope> add root` (0.2.20) stores `root:admin`, which the schema of every
older release accepts, so the rollback keeps it. Those releases take `root`
for a local user like any other: the Junos walkthrough renders a commented
`set system login user root class ... authentication encrypted-password` line,
which Junos refuses (root is under `system root-authentication`), and neither
`set system root-authentication encrypted-password` nor `set system services
ssh root-login allow`; the Cisco and WTI walkthroughs render a root account;
and `device config pull` and `diff` (every target but 0.2.3) expect the login
line on each Junos device of the scope, so its `breakglass` section reads
`differs`. The dry run names the scopes that record `root` in a warning that
`--apply` refuses without `--yes`; `tacctl scope breakglass <scope> remove
root` takes the entry out (record it again after the next upgrade to this
release).

**Root's statements in the stored pulls.** The pull of this release keeps
`system root-authentication` (the leaf's name only) and `system services ssh
root-login` in the `breakglass` section of every Junos device, whether or not
the scope records `root`. An older release puts neither in a section, and
reading this release's sections file it takes them for extra statements, so
the `breakglass` section of every Junos device of a scope with a break-glass
user would read `differs` until its next pull. Every target but 0.2.3 (which
never opens the records) therefore takes the two out of the `breakglass`
section of the files in `/var/lib/tacctl/device-config/` (the sections file
and the plain view of each pull), under the records' lock, and leaves every
other line; the dry run lists each file. The files are derived and never in a
snapshot; this release, if it stays, reads the two as missing until its next
`device config pull`.

### To 0.2.31

0.2.31 reads every file this release writes: this release so far changed no stored file it reads strictly (the list of the targets of `tacctl rollback` and the documentation are all that moved). So the rollback converts nothing: it removes no key and no field, takes no snapshot, needs no `--yes` and leaves every file alone. The Junos blocks that 0.2.31 added the forms of (an `add snmp community` or `absent snmp community` line of an `snmp` block, the `policy-options` block with its `absent` lines, and the `firewall` block, see **The Junos blocks (0.2.31)**) stay, 0.2.31 has them: only the targets older than 0.2.31 convert them. The file transfer settings of `console.yaml` (see above) stay, 0.2.31 has them, as do the limits of the stored reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a user's own limits in `store.yaml`), the chassis `members` of the pull records and every report in the users' homes, the PDF ones included. The marker `/var/lib/tacctl/pdf-tools-offered` stays, and so do the packages `weasyprint` and `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.31 and this release write the same text. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay, and so does every user, whatever the name. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.31 pulls from. The command ends with the upgrade and has no closing note, because there is nothing to avoid.

This release so far changed nothing outside the stored files either, so after the `tacctl upgrade --branch 0.2.31` that ends the rollback there is nothing of this release's to undo or keep.

```bash
tacctl rollback 0.2.31          # the dry run: steps, writes nothing
tacctl rollback 0.2.31 --apply
tacctl upgrade --branch 0.2.31  # install 0.2.31
```

### To 0.2.30

0.2.30 reads every file 0.2.31 and this release write but the forms of a Junos configuration block 0.2.31 added (see **The Junos blocks (0.2.31)**): they changed no other stored file it reads strictly (the list of the targets of `tacctl rollback`, the note of `device config plan` that says its back-out is not kept, the command a scope's nudge suggests, and the documentation are all that moved). So the rollback converts those blocks only, and nothing else: it removes no key and no field, and leaves every other file alone. With no such block it takes no snapshot, needs no `--yes` and converts nothing. The file transfer settings of `console.yaml` (see above) stay, 0.2.30 has them, as do the limits of the stored reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a user's own limits in `store.yaml`), the chassis `members` of the pull records and every report in the users' homes, the PDF ones included. The marker `/var/lib/tacctl/pdf-tools-offered` stays, and so do the packages `weasyprint` and `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.30 to 0.2.31 and this release write the same text. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay, and so does every user, whatever the name. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.30 pulls from. The command ends with the upgrade and has no closing note, because there is nothing to avoid, but when it converted Junos blocks the note of **The Junos blocks (0.2.31)** follows (where the originals are and how each comes back).

What 0.2.31 changed outside the stored files is 0.2.30's to undo or keep. After the `tacctl upgrade --branch 0.2.30` that ends the rollback, the note of `device config plan` for a Junos plan whose back-out is not kept and the command that a scope's nudge suggests are those of 0.2.30.

```bash
tacctl rollback 0.2.30          # the dry run: steps, writes nothing
tacctl rollback 0.2.30 --apply
tacctl upgrade --branch 0.2.30  # install 0.2.30
```

### To 0.2.29

0.2.29 reads every file 0.2.30, 0.2.31 and this release write but the Junos blocks 0.2.31 added (see **The Junos blocks (0.2.31)**): they changed no other stored file it reads strictly (the check of the name of a new user, the user the check of the path of three commands runs as, the mode `scp -p` creates a file with, none of which writes a new form of a file, and the documentation are all that moved). So the rollback converts those blocks only, and nothing else: it removes no key and no field and leaves every other file alone. With no such block it takes no snapshot, needs no `--yes` and converts nothing. The file transfer settings of `console.yaml` (see above) stay, 0.2.29 has them, as do the limits of the stored reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a user's own limits in `store.yaml`), the chassis `members` of the pull records and every report in the users' homes, the PDF ones included. The marker `/var/lib/tacctl/pdf-tools-offered` stays, and so do the packages `weasyprint` and `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.29 to 0.2.31 and this release write the same text. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay, and so does every user, whatever the name: a user whose name starts with a digit, `-` or `_`, or has upper case, is read, listed and kept as before. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.29 pulls from. The command ends with the upgrade and has no closing note, because there is nothing to avoid, but when it converted Junos blocks the note of **The Junos blocks (0.2.31)** follows (where the originals are and how each comes back).

What 0.2.30 and 0.2.31 changed outside the stored files is 0.2.29's to undo or keep. After the `tacctl upgrade --branch 0.2.29` that ends the rollback, `user add` and `user rename` take a new name that starts with a digit, `-` or `_`, as they did. The users added in between keep their names. `device config plan --out|--out-dir`, `device reports export --out` and `device support-bundle` check the path as root again, so in a home on an NFS export with `root_squash` that others may not search they refuse it with `cannot be resolved (Permission denied)`, followed by the sentence about `~` and variables, as they did. A file uploaded with `scp -p` is created 0644 (0600 after the console's umask) and gets the mode of its source only from the permissions the client sends after the data, as it did; the files uploaded in between keep the mode they got.

```bash
tacctl rollback 0.2.29          # the dry run: steps, writes nothing
tacctl rollback 0.2.29 --apply
tacctl upgrade --branch 0.2.29  # install 0.2.29
```

### To 0.2.28

0.2.28 reads every file 0.2.29 to 0.2.31 and this release write but the Junos blocks 0.2.31 added (see **The Junos blocks (0.2.31)**): they changed no other stored file it reads strictly (the mode a file uploaded through the console gets, the check of the name of a new user, a test and the documentation are all that moved). So the rollback converts those blocks only, and nothing else: it removes no key and no field and leaves every other file alone. With no such block it takes no snapshot, needs no `--yes` and converts nothing. The file transfer settings of `console.yaml` (see above) stay, 0.2.28 has them, as do the limits of the stored reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a user's own limits in `store.yaml`), the chassis `members` of the pull records and every report in the users' homes, the PDF ones included. The marker `/var/lib/tacctl/pdf-tools-offered` stays, and so do the packages `weasyprint` and `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.28 to 0.2.31 and this release write the same text. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.28 pulls from. The command ends with the upgrade and has no closing note, because there is nothing to avoid, but when it converted Junos blocks the note of **The Junos blocks (0.2.31)** follows (where the originals are and how each comes back).

What 0.2.29 to 0.2.31 and this release changed outside the stored files is 0.2.28's to undo or keep. After the `tacctl upgrade --branch 0.2.28` that ends the rollback, a file a client uploads through the console is created with the mode 0644 (0600 after the console's umask) whatever mode the client asks for, as it was in 0.2.28, and `user add` and `user rename` take a new name that starts with a digit, `-` or `_`, as they did. The files uploaded and the users added in between keep the mode and the name they got.

```bash
tacctl rollback 0.2.28          # the dry run: steps, writes nothing
tacctl rollback 0.2.28 --apply
tacctl upgrade --branch 0.2.28  # install 0.2.28
```

### To 0.2.27

0.2.27 reads every file 0.2.28 to 0.2.31 and this release write but one setting of `console.yaml`: they changed no other stored file it reads strictly (how the answer of a Cisco IOS device to a long command is read, the mode of a file uploaded through the console, the check of a new user name, and the documentation, are all that moved). So the rollback converts nothing, with one exception: it removes the file transfer settings of `console.yaml` (see above) when they are set, after the snapshot `--apply` takes first, and keeps every other setting. With none set it removes no key and no field, takes no snapshot, needs no `--yes` and leaves every file alone. The limits of the stored reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a user's own limits in `store.yaml`) stay, 0.2.27 has them, as do the chassis `members` of the pull records and every report in the users' homes, the PDF ones included, which 0.2.27 reads. The marker `/var/lib/tacctl/pdf-tools-offered` stays, and so do the packages `weasyprint` and `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.27 to 0.2.31 and this release write the same text. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.27 pulls from. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

What 0.2.28 to 0.2.31 and this release changed outside the stored files is 0.2.27's to undo or keep. After the `tacctl upgrade --branch 0.2.27` that ends the rollback, the support bundle of a Cisco IOS device starts its identity lines with the tail of a long command's echo again, as it did in 0.2.27, when the device cuts its display of the command. The bundles made in between stay as they were made.

```bash
tacctl rollback 0.2.27          # the dry run: steps, writes nothing
tacctl rollback 0.2.27 --apply
tacctl upgrade --branch 0.2.27  # install 0.2.27
```

### To 0.2.26

0.2.26 reads every file 0.2.27 to 0.2.31 and this release write but one setting of `console.yaml`: they changed no other stored file it reads strictly (what the `show switch` reader accepts, what the reports of a user below the operator tier hold, the audit line of a prune of other users' reports, the PDF format of the reports and the offer of its tools, how the answer of a Cisco IOS device to a long command is read, the wording of two notes and the documentation are all that moved). So the rollback converts nothing but the file transfer settings of `console.yaml` (see above): with none set it removes no key and no field, takes no snapshot, needs no `--yes` and leaves every file alone. The limits of the stored reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a user's own limits in `store.yaml`) stay, 0.2.26 has them, as do the chassis `members` of the pull records and every report in the users' homes, which 0.2.26 reads. The per-tier sudoers drop-in is left too: 0.2.26 to 0.2.31 and this release write the same text. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.26 pulls from. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

What 0.2.27 to 0.2.31 and this release changed outside the stored files is 0.2.26's to undo or keep. After the `tacctl upgrade --branch 0.2.26` that ends the rollback, a row of `show switch` whose H/W version column is blank is not read again by the next `device config pull`, as in 0.2.26, and the reports a user below the operator tier makes hold the model, serial number, release and chassis members of a device again, as they did in 0.2.26. The reports made in between stay as they were made.

```bash
tacctl rollback 0.2.26          # the dry run: steps, writes nothing
tacctl rollback 0.2.26 --apply
tacctl upgrade --branch 0.2.26  # install 0.2.26
```

### To 0.2.25

0.2.25 reads every file 0.2.26 to 0.2.31 and this release write but the limits of the stored reports, so the rollback removes those and converts nothing else but the file transfer settings of `console.yaml` (see above): the settings `reports.max_size` and `reports.max_count` from `tacctl.yaml`, and the users' own limits from `store.yaml`. With none of them set it converts nothing, takes no snapshot and does not need `--yes`; with a setting or a limit of a user it takes the snapshot first, and a limit of a user needs `--yes`. When it took a snapshot, the next steps say that it holds the 0.2.30 state and is to be restored with 0.2.30 only, and says what 0.2.25's restore refuses: a `tacctl.yaml` with a key it does not know when a setting was removed, a `store.yaml` with a field it does not know when only a user's own limit was, both when both were. It puts back the per-tier sudoers drop-in that 0.2.25 wrote, this release's without the rows of `device reports`, when the file is exactly this release's text: the dry run shows the step, `--apply` writes it after `visudo -cf` (no snapshot holds a sudoers file), and a file `tacctl` did not write is left. It leaves the `members` of the pull records (0.2.25 ignores the key) and every report in the users' homes, and ends with the note about them and about the three commands that write a limit again. The break-glass firewall, the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.25 pulls from. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.25          # the dry run: steps, writes nothing
tacctl rollback 0.2.25 --apply
tacctl upgrade --branch 0.2.25  # install 0.2.25
```

### To 0.2.24

0.2.24 reads the files 0.2.25 reads, so its rollback is the one above: it removes the limits of the stored reports, puts back the per-tier sudoers drop-in with the text 0.2.24 and 0.2.25 wrote, and converts nothing else. It removes no other key (`breakglass.firewall` and the firewall stay, 0.2.24 has them); the users' email addresses, the SNMPv3 users, the covered staging entries, the server name, the timing scale, the server address, the users' login to this server and an emergency lockdown (with or without enrolled hosts) all stay. It still refuses while an apply is not settled. `--hosts` is accepted and does nothing. The tacquito checkout in `/opt/tacquito-src` keeps pointing at the project's fork, which is what 0.2.24 pulls from. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

What 0.2.25 changed outside the stored files is 0.2.24's to undo or
keep. After the `tacctl upgrade --branch 0.2.24` that ends the rollback, a
Junos device whose NETCONF hello names the capabilities with the XML
namespace's prefix is recorded as `no hello` again by its next `device config
pull`, and `device config apply` to a Junos virtual chassis whose master
prints its own label is rolled back again, as it was before 0.2.25.

```bash
tacctl rollback 0.2.24          # the dry run: steps, writes nothing
tacctl rollback 0.2.24 --apply
tacctl upgrade --branch 0.2.24  # install 0.2.24
```

### To 0.2.23

0.2.23 reads every file 0.2.24 to 0.2.31 and this release write but `breakglass.firewall`
(0.2.24's) and the limits of the stored reports (0.2.26's). The rollback removes the key when it is set, after a snapshot, with
the table, the rules file and the boot unit of the break-glass firewall (above), and the limits as above
(`--yes` while a user has one of their own). It converts no other file; with the key unset, no
firewall file and no limit it takes no snapshot and does not need `--yes`. When it took one, the next steps say that the
snapshot holds the 0.2.32 state and is to be restored with 0.2.32 only: 0.2.23's
restore refuses the snapshot's `tacctl.yaml`, which has the key. It puts back 0.2.23's per-tier sudoers drop-in,
without the operator's `log failures *` (0.2.23 has no log filters), when the
file is exactly the text 0.2.24 and 0.2.25 wrote, or the one 0.2.26 to 0.2.31 and this release write: the dry run shows the step, `--apply`
writes it after `visudo -cf`, and a file `tacctl` did not write is left. Every
older target that rewrites the per-tier drop-in recognises this release's text,
0.2.25's and 0.2.23's as `tacctl`'s own and puts back its own. The users' email addresses, the SNMPv3 users, the covered staging entries, the
server name, the timing scale, the server address, the users' login to this
server and an emergency lockdown (with or without enrolled hosts) all stay. It still refuses while an apply is not settled.
What 0.2.24 changed outside the stored files is 0.2.23's to undo or keep. The `tacctl upgrade --branch 0.2.23` that ends the rollback writes the console's sshd drop-in from 0.2.23's text, without the block of users held to a password change, so their new connections forward again as their tier allows. It keeps the tacquito 0.2.24 built until it next rebuilds it (a new commit on the fork's `main`), so accounting records keep `"Device"` and the literal `<`, `>` and `&`; 0.2.23's `log accounting` shows them as they are written. On a device whose `single-connection` 0.2.24 removed, 0.2.23's `device config diff` and `plan` show the line as missing, and applying that plan types it again.
`--hosts` is accepted and does nothing. The tacquito clone in `/opt/tacquito-src`
keeps pointing at the project's fork, which has the same history as the
upstream clone 0.2.23 made, so 0.2.23's own
upgrade pulls from it unchanged. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.23          # the dry run: steps, writes nothing
tacctl rollback 0.2.23 --apply
tacctl upgrade --branch 0.2.23  # install 0.2.23
```

### To 0.2.22

0.2.22 reads every file 0.2.23 to 0.2.31 and this release write but the users' email addresses in
`store.yaml`, so the rollback removes those and the limits of the stored reports
(above) and converts nothing else but the sudoers drop-in (below): the server name, the timing scale, the server
address, the users' login to this server and an emergency lockdown (of
scopes with no enrolled host) all stay. With no address
or limit of the stored reports in the store, no SNMP credential file in version 2 (a second or a non-default
user, a default naming another level's user, a device's file without an
`snmp:` entry: above) and no covered staging entry (above), no file is
converted, no snapshot is taken and `--yes` is not needed; with an address or
a version 2 file the rollback takes a snapshot first and needs `--yes` when
anything is dropped, and with only a covered staging entry it takes the
snapshot and asks nothing. The per-tier sudoers drop-in, when it is exactly
this release's text, 0.2.25's or 0.2.23's, is rewritten with 0.2.22's (after `visudo
-cf`): it loses the engineer's row of `device clone`; an edited drop-in is left. `--hosts` is
accepted and does nothing. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.22          # the dry run: steps, writes nothing
tacctl rollback 0.2.22 --apply
tacctl upgrade --branch 0.2.22  # install 0.2.22
```

### To 0.2.21

0.2.21 reads every file this release writes but `server.name`
(`tacctl server name`) and the timing scale, so the rollback removes those
keys, after a snapshot, and converts nothing else: no scope is added to the users (0.2.21 has the login to
this server itself) and an emergency lockdown stay (0.2.21 reads it), and the
new `server show`, `server listen` and `server
metrics` write the keys that `config listen` and `config metrics` wrote. The
per-tier sudoers drop-in, when it is exactly this release's text, 0.2.25's or 0.2.23's,
is rewritten with 0.2.21's, which is 0.2.22's (it loses the engineer's row of `device
clone`); an edited drop-in is left. `--hosts` is accepted and does nothing. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.21          # the dry run: steps, writes nothing
tacctl rollback 0.2.21 --apply
tacctl upgrade --branch 0.2.21  # install 0.2.21
```

Until 0.2.21 is installed, do not run `tacctl server name <label>`, `tacctl
device timeout-scale`, `tacctl scope timeout-scale`, `tacctl config devices
timeout-scale`, `tacctl user email` or `tacctl user add --email`; if one ran,
run `tacctl rollback 0.2.21 --apply` again (with `--yes` when an email address
stands). The scripts that call `config listen` or `config metrics` are the
ones of 0.2.21; the ones that call `server listen` or `server metrics` do not
run there.

### To 0.2.20

0.2.20 reads every file this release writes but `server.addresses`,
`server.name` and the timing scale, so the rollback removes those keys and adds the scope of this server's own login to the
users' scopes (above), after a snapshot. The per-tier sudoers drop-in, when it
is exactly this release's text, 0.2.25's or 0.2.23's, is rewritten with 0.2.20's, which is 0.2.22's
(it loses the engineer's row of `device clone`); an edited drop-in is left.
Nothing else is converted, and `--hosts` is accepted and does nothing. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.20          # the dry run: steps, warnings, writes nothing
tacctl rollback 0.2.20 --apply --yes
tacctl upgrade --branch 0.2.20  # install 0.2.20
```

Until 0.2.20 is installed, a user added or given other scopes logs in to this
server only with that scope in the user's own scopes: run
`tacctl rollback 0.2.20 --apply --yes` again (its plan warns of the users it
adds, so it needs `--yes`).

### To 0.2.19

The per-tier sudoers drop-in of this release grants the engineer `scope
mgmt-acl * mode` and the operator the read forms of `console system-shell`
and `console password-cache [on|off]`; 0.2.19 has none of them. `--apply`
rewrites `/etc/sudoers.d/tacctl-tiers`, when it is exactly the text this
release writes, with the text 0.2.19 writes (after `visudo -cf`); an edited
file is left, and 0.2.19's upgrade rewrites it. Beside that, it removes what
every target removes (the management filter mode, the required password
change and the console settings of 0.2.20, above), after a snapshot when there
is one of them. An emergency lockdown, a standing one too, is 0.2.19's own and
stays. Nothing else is converted: `devices.yaml`, the group drop-in, the
other blocks, the apply state, the host registry and the hosts are in formats 0.2.19
reads. `--hosts` is accepted and does nothing. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.19          # the dry run: steps, warnings, writes nothing
tacctl rollback 0.2.19 --apply  # convert (--yes when it warns)
tacctl upgrade --branch 0.2.19  # install 0.2.19
```

Until 0.2.19 is installed, do not run `scope mgmt-acl <scope> mode strict`,
`user add` or `user passwd <name>` (both require a password change by
default), `user require-password-change`, `console color`, `console list-max`,
`console system-shell user` or `console password-cache on`: they write a key
0.2.19 refuses. If one did, run `tacctl rollback 0.2.19 --apply` again.

### To 0.2.18

The per-tier sudoers drop-in of this release grants the engineer the rows of
`device config apply`, `device enroll`, `device collect`, `device onboard`,
`device sync` and `device support-bundle`; 0.2.18 has none of them. `--apply`
rewrites `/etc/sudoers.d/tacctl-tiers`, when it is exactly the text this
release writes (or the one 0.2.19 wrote), with the text 0.2.18 writes (after
`visudo -cf`); an edited file is left, and 0.2.18's upgrade rewrites it.
Nothing else is converted: `devices.yaml` (0.2.18 reads `ios_syntax`),
`store.yaml`, the group drop-in, the apply state and the hosts are in formats
0.2.18 reads. `--hosts` is accepted and does nothing. Until 0.2.18 is
installed, do not run `tacctl emergency lockdown`: it writes the record 0.2.18
refuses. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.18          # the dry run: steps, warnings, writes nothing
tacctl rollback 0.2.18 --apply  # convert
```

### To 0.2.17

Three verbs have other names in 0.2.17: `device ios-syntax` is `device
config-syntax`, `device notice list` is `device notices` and `device
client-config` is `device ssh-config`, and the per-tier sudoers drop-in grants
the names of the release that wrote it. `--apply` rewrites
`/etc/sudoers.d/tacctl-tiers`, when it is exactly the text this release writes
(or the one 0.2.19 or 0.2.18 wrote), with the text 0.2.17 writes (after
`visudo -cf`); an edited file is left, and 0.2.17's upgrade rewrites it. This
release also stores a device's configuration syntax setting in `devices.yaml`
as `ios_syntax`, which 0.2.17 refuses (`unknown key 'ios_syntax'`): when a
device has one, `--apply` takes a snapshot first (`tacctl backup list`) and
writes the setting under `config_syntax`, the key 0.2.5 to 0.2.17 read; the
value and every other key stay. A partial lockdown record in `tacctl.yaml` is
removed (0.2.17 refuses its keys). Nothing else is converted: `store.yaml`,
the group drop-in and the hosts are in formats 0.2.17 reads. `--hosts` is
accepted and does nothing. Until 0.2.17 is installed, do not run a command
that changes the device registry: it writes `ios_syntax` again (run the
rollback again if one did). Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

```bash
tacctl rollback 0.2.17          # the dry run: steps, writes nothing
tacctl rollback 0.2.17 --apply  # convert (after a snapshot when needed)
tacctl upgrade --branch 0.2.17  # install 0.2.17
```

### To 0.2.16

0.2.17 added one setting that a 0.2.16 binary refuses, `audit.strict`
(its `config validate` reports `audit.strict: unknown config key` and its
`backup restore` refuses a snapshot that has it). Everything else it writes, a
0.2.16 binary reads or ignores. Run the rollback on this release first, then
install the tag:

```bash
tacctl rollback 0.2.16          # the dry run: steps, warnings, writes nothing
tacctl rollback 0.2.16 --apply  # convert (after a snapshot)
tacctl upgrade --branch 0.2.16  # install 0.2.16: switches the clone to the
                                # tag, builds it, re-executes it
```

`--apply` takes a snapshot first (`tacctl backup list`), then removes
`audit.strict` from `tacctl.yaml` when it is set, and the `audit:` mapping
with it. When the value is `true` the dry run warns that 0.2.16 runs a command
whose audit line cannot be written, and `--apply` refuses without `--yes`; a
`false` value is removed without a warning. The configuration syntax setting
of `devices.yaml` is written under `config_syntax`, as for 0.2.17. Nothing
else is converted: `store.yaml`, the sudoers drop-ins, the
SNMP credentials, the other blocks, `/var/lib/tacctl/device-apply/` and the rendered
backend files are in formats 0.2.16 reads, nothing is re-rendered or restarted
and no device is contacted. `--hosts` is accepted and does nothing. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

Until 0.2.16 is installed, do not add the `audit` setting to `tacctl.yaml`
again, and do not change the device registry; if one was, run `tacctl rollback
0.2.16 --apply` again. The snapshot the rollback takes holds this release's
form: restore it with this release, not with 0.2.16.

### To 0.2.9

This release adds settings that a 0.2.9 binary refuses (`device.apply.transport`, the `netconf_scope` settings of `scope netconf`, and the `netconf:` map that `device netconf` writes to a device of `devices.yaml`: its `config validate` reports the keys, its `backup restore` refuses a snapshot that has them, and its parser answers `unknown key 'netconf'` for the registry); everything else it writes, a 0.2.9 binary reads or ignores, and it changed no sudoers text. Run the rollback on this release first, then install the tag:

```bash
tacctl rollback 0.2.9                  # the dry run: steps, warnings, nothing written
tacctl rollback 0.2.9 --apply --yes    # convert (after a snapshot)
tacctl upgrade --branch 0.2.9          # install 0.2.9: switches the clone to the tag, builds it,
                                       # re-executes it
```

`--apply` takes a snapshot first (`tacctl backup list`), then, in this order:

1. **`tacctl.yaml`**: removes `audit.strict`, `device.apply.transport` and every `netconf_scope.<scope>` key when set (the dry run warns with their values, and `--apply` refuses without `--yes` while a `device.apply.transport` or `netconf_scope` key is set, or `audit.strict` is `true`; the snapshot keeps them, and `tacctl backup restore` of it, **with this release**, brings them back). Every other key stays, `device.apply.confirm_timeout` and `device.apply.pause` included.
2. **`devices.yaml`**: removes the `netconf:` map of every device that has one, and writes the configuration syntax setting under `config_syntax` (as for 0.2.17: 0.2.9 refuses `ios_syntax`). The devices then follow their scope's setting, which is gone too: 0.2.9 neither plans nor compares the NETCONF service, and a service a device runs, or has had deleted, stays as it is.
3. **Leaves, and lists**, what this release wrote that 0.2.9 ignores; nothing is deleted. In `/var/lib/tacctl/devices-config.json` (version 1, as 0.2.9 reads it) this is the `via` field of the `applied` part of the records (the transport the apply wrote through): 0.2.9 reads the file without the field and does not write it back.
4. **Everything else** is in a format 0.2.9 reads: the sudoers drop-ins (this release changed none), `store.yaml`, the SNMP credentials, the other blocks, `/var/lib/tacctl/device-apply/` and the rendered backend files are not touched, nothing is re-rendered or restarted and no device is contacted. `--hosts` is accepted and does nothing. Like every target older than 0.2.31 but 0.2.3, it also converts the Junos blocks of 0.2.31 when the store has any (see **The Junos blocks (0.2.31)**, with its snapshot and its `--yes`); with none, what is said above about the snapshot and `--yes` stands.

**An apply that is not settled stops the rollback** (the dry run too): a device whose record says `pending` (a confirmed commit whose window has not ended) or `unknown` (its outcome could not be read) is named with its time and the apply's identifier, because a rollback that cannot read the device must not hide an open window. `tacctl device config apply <name> --check` reads the device and settles the record, or `tacctl device config forget <name>` drops it once the device has been dealt with by hand; then run the rollback again. A records file that cannot be read stops it for the same reason (move it aside when no apply is pending: a pull rebuilds it).

Until 0.2.9 is installed, do not run `scope netconf`, `device netconf`, `config devices apply-transport`, `device config apply --transport` or another command that changes the device registry: they write the settings (and `ios_syntax`) again. If one did, run `tacctl rollback 0.2.9 --apply` again. Installing the tag is the documented next step (`tacctl upgrade --branch 0.2.9`, and the output says so). **Back to 0.2.8** is two steps, one rollback per release: this rollback and the install of 0.2.9, then 0.2.9's own `tacctl rollback 0.2.8`.

### To 0.2.3

This release writes keys and fields that a 0.2.3 binary refuses (it reads `console.yaml` and `devices.yaml` strictly, and its `config validate` and `backup restore` report or refuse a `tacctl.yaml` with a key it does not know). Going back is therefore not a plain checkout of the old tag: run `tacctl rollback 0.2.3` on this release first. Without `--apply` it is a dry run, which lists every step and every warning and changes nothing. Each release's tool converts what that release changed, so `0.2.2` and older are refused (go back one release at a time: this rollback, `tacctl upgrade --branch 0.2.3`, then the rollback of that release; or restore a snapshot of the time with `tacctl backup restore`), and anything else is refused as unknown. The apply state of `device config apply` (`/var/lib/tacctl/device-apply/` and the `applied` part of the pull records) is left and listed, as for 0.2.9; an apply that is not settled stops this rollback too.

```bash
tacctl rollback 0.2.3                  # the dry run: steps, warnings, nothing written
tacctl rollback 0.2.3 --apply --yes    # convert (after a snapshot)
tacctl upgrade --branch 0.2.3          # install 0.2.3: switches the clone to the tag, builds it,
                                       # re-executes it
```

`--apply` takes a snapshot first (`tacctl backup list`), then, in this order:

1. **`tacctl.yaml`**: removes `device.config.max_concurrency`, `device.config.transport`, `device.config.timeout`, `device.config.confirm_timeout`, `device.apply.confirm_timeout`, `device.apply.pause`, `device.apply.transport` and `audit.strict`, every `netconf_scope.<scope>`, `cisco.source_interface.<scope>` and `breakglass_hold.<device>` key (the keys 0.2.5 added, and any other key 0.2.3 does not know). Every other key stays. A break-glass hold that stands stops the rollback instead, so no hold is ever dropped by it.
2. **`console.yaml`**: removes `settings.password_cache` (the password cache's tiers and lifetimes: 0.2.3's parser rejects the key, the console would fall back to the defaults and its writes would fail), so the cache is off again; `settings.color`, a `list_max` of `-1` and `settings.file_transfer` go as for every target (above); every other setting stays, `tiers.engineer` and `settings.space_completion` included (they are 0.2.3's own).
3. **`devices.yaml`**: removes the `snmp:` map of every device (a device's own SNMP version, port, timeout and allowed clients: 0.2.3's parser answers `unknown key 'snmp'` and cannot read the registry) the `ios_syntax` key of every Cisco device that has one (`device 'x': unknown key 'ios_syntax'`) and the `netconf:` map of every Junos device that has one (`unknown key 'netconf'`). The devices are then read with their scope's or the default's settings, and the dry run warns that 0.2.3 compares a `legacy-ssh` Cisco device as IOS 12.x again; the locations and everything else stay.
4. **The sudoers drop-ins**: a per-tier drop-in (`/etc/sudoers.d/tacctl-tiers`) or a group drop-in (`config sudoers install <group>`) that is exactly the text this release writes (or the one 0.2.4 to 0.2.8 wrote) is rewritten with the text 0.2.3 writes, after `visudo -cf` (it loses the `TACCTL_ASKPASS` alias and `env_keep` line, and, in the per-tier file, the rows of `device config`, `device snmp`, `device ios-syntax`, `breakglass list` and `console forget`). A file an administrator edited is left as it is; a drop-in that `visudo` refuses is left and named, and the rollback goes on (0.2.3's upgrade rewrites the per-tier file with its own text).
5. **Leaves** `snmp/devices/` (the devices' own SNMP credentials, mode 0600: 0.2.3 opens `snmp/<scope>.yaml` by name and never lists the directory, so it ignores the subdirectory; 0.2.5 ignores a device's file too until the device has settings of its own again (its `snmp:` map gates the file), and `device snmp <name> clear` removes it; they are in the snapshot), the records of the configuration pulls in `/var/lib/tacctl` (`devices-config.json` and `device-config/`: derived from the devices and never in a snapshot, which 0.2.3 does not open and 0.2.5 rebuilds; `tacctl device config forget --all` of 0.2.5, before the rollback, deletes them), `store.yaml` (0.2.5 did not change its format) and the rendered backend files (nothing it removes reaches them, so nothing is re-rendered or restarted).
6. **`--hosts`** is accepted and does nothing: 0.2.5 changed nothing on the enrolled Linux hosts, so no host is synced.

**A break-glass hold stops the rollback** (the dry run too): `Break-glass is held on <device> (<address>, by <user> since <time>). 0.2.3 has no such record: the device would stay unanswered until 0.2.3's first render and then be answered without anyone releasing it. Release it first: tacctl breakglass release <device>. Nothing was changed.` Release the holds (`tacctl breakglass list`), then run it again.

**A management ACL entry with services stops the rollback** (the dry run too): 0.2.3 reads `mgmt_acl.permits` and `scope_mgmt_acl.permits.<scope>` as plain CIDRs, so it would refuse the file, and rewriting an entry to its CIDR would permit every protocol and port from that source. The refusal lists each entry with its key and the command that removes it (`tacctl config mgmt-acl remove <entry>`, `tacctl scope mgmt-acl <scope> remove <entry>`); remove them, or replace each with the plain CIDR you mean it to be, then run the rollback again. Nothing is changed.

**Warning that needs a human**: *Settings 0.2.3 cannot use are dropped* lists the devices that lose their own SNMP settings (what each set), the devices that lose their configuration syntax (`device ios-syntax`; 0.2.3 compares a `legacy-ssh` Cisco device as IOS 12.x again), the `device.config` values, the Cisco source interface of each scope and the password cache's settings, and `--apply` refuses without `--yes` while any applies. Everything removed from `tacctl.yaml`, `console.yaml` and `devices.yaml` stays in the snapshot; `tacctl backup restore` of it, **with 0.2.5**, brings it back (0.2.3's restore refuses a `tacctl.yaml` with a key it does not know). Without a store there is no snapshot to take; copy the three files first.

Until 0.2.3 is installed (between `rollback --apply` and `upgrade --branch 0.2.3`), do not run a command that writes the console's settings, a device's SNMP settings or configuration syntax, a scope's Cisco source interface or the `device config` settings (`config devices`). If one did, run `tacctl rollback 0.2.3 --apply` again. Once 0.2.3 is installed a 0.2.5 command cannot run. The fallback that needs no tool is `tacctl backup restore <id>` of a snapshot of the time you want back: it brings back the state of that day and loses what changed since.

**Back to 0.2.2** is two steps, one rollback per release: (1) `tacctl rollback 0.2.3 --apply --yes` and `tacctl upgrade --branch 0.2.3`; (2) with 0.2.3 installed, its own `tacctl rollback 0.2.2` (and `--hosts` there, which takes the engineers' sudo off the enrolled hosts), then `tacctl upgrade --branch 0.2.2`.
