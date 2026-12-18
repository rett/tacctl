# Planning a device's change

[Documentation](../README.md) › [Network devices](README.md)

`tacctl device config plan` turns the last pull into what a technician pastes to make a device match what tacctl renders: the report first, in plain words (what is irregular on the device and what the paste does about each item), then one region between two banners that is copied once and pasted once, then the check and the one line to type yourself afterwards. It connects to nothing (`--pull` reads the devices first, as `device config diff --pull` does) and writes to no device, ever: the paste is the technician's.

```
$ tacctl device config plan sw-lab-1
##### sw-lab-1  192.0.2.21  scope lab  juniper (TACACS+) #####
# Based on the pull of 2026-10-10 14:02 by alice over netconf (18 minutes ago; the login could see
# secrets) and the standard of 2026-10-10 14:20 (tacctl 0.2.5).
#
# What is irregular on sw-lab-1 (2 items; the paste fixes 1, leaves 1):
#  1. aaa      ACCESS     extra: a TACACS+ server 192.0.2.99 (set system tacplus-server 192.0.2.99
#                         secret <secret>). Left alone. To remove it later: delete system
#                         tacplus-server 192.0.2.99
#  2. snmp     COSMETIC   missing: the SNMP description is Core switch (set snmp description "Core
#                         switch"). Fixed by region line 3.
# Consistent: roles, mgmt-acl. Not planned: netconf, breakglass (walkthrough Steps 6 and 7).
# Kept: snmp 2 statements of the device's own (communities, trap groups): left alone, listed by
# device config diff.
# Secrets: 3 present (the TACACS+ server key, the SNMP community); only their presence is checked,
# --secrets writes them again.
# The switch undoes this by itself in 5 minutes unless you type the one word after the check (see
# below).
#
# Type this first, on sw-lab-1, and check the name:   show version | match Hostname
# The region opens configure exclusive: the session holds the configuration lock until you type exit
# (after commit, to confirm). If it printed "error: configuration database modified", another
# session
# has uncommitted changes: have that person commit or discard them, then paste again. If it printed
# "error: configuration database locked by", another session holds the exclusive lock: wait for it
# to
# exit, then paste again. Either way nothing happened (every later line is an unknown command).
#
##### PASTE FROM HERE: sw-lab-1 #####
configure exclusive
# snmp: the description tacctl renders
set snmp description "Core switch"
show | compare | no-more
commit check
commit confirmed 5 comment "tacctl plan sw-lab-1 2026-10-10T14:20Z by alice"
##### PASTE TO HERE: sw-lab-1 #####
#
# Check now. In 5 minutes the switch undoes this by itself unless you type one word.
#   From the tacctl server:   tacctl device config pull sw-lab-1 --diff     (snmp: ok)
#   In a second terminal:     ssh sw-lab-1, then: show cli authorization | no-more
# When both checks are fine, type this one word yourself:  commit     (before the 5 minutes end)
# ...
```

- **One region, nothing to select.** Between `PASTE FROM HERE` and `PASTE TO HERE` there are only statements the device takes as they stand, the wrapper lines, and one label comment per section; no kept line, no warning, no alternative, nothing to uncomment. Everything else, the report, the check, the follow-up and the back-out, is a comment line outside it. Both banners carry the device's name, a file is named by the device, and the line to type first (`show version | match Hostname`, `show version | include uptime` on IOS) prints the name to check against the box.
- **Safe when pasted whole.** On Junos the region is `configure exclusive`, the statements, `show | compare | no-more`, `commit check` and ends at `commit confirmed N comment "..."`: without the follow-up the switch rolls back by itself in N minutes (`config devices confirm-timeout`, 1-60, default 5), and `commit` (the one word) is typed by hand after the check. The session holds the configuration lock until you type `exit` (after `commit`, to confirm); a private session cannot be used, because Junos refuses `commit confirmed` in one. If `configure exclusive` printed `error: configuration database modified`, nothing happened (every later line is an unknown command): another session has uncommitted changes, so have that person commit or discard them, then paste again; `error: configuration database locked by: <name>` means another session holds the exclusive lock: wait for it to exit. On IOS the region is `configure terminal`, the lines, `end`; the change is live at `end` and **nothing rolls it back by itself**: there is no revert timer, because on IOS 15.x it reverts only while the session that armed it stays open, which fails the case that matters: a paste that cuts the technician's own session. `write memory` is the follow-up after the check, never in the region; until it is typed a reload brings back the saved configuration. Keep a second terminal logged in at privilege 15 until the end.
- **The report.** One item per finding of the comparison: *missing* (a standard line the device lacks), *different*, *out of order*, *extra* (a line in a standard hierarchy the standard does not have), *secret not visible* and *not plannable for this login*; its section; the statement in plain words with the line (a secret's value elided); **what the paste does** (`Fixed by region line 3`, `Left alone`, `Not fixable by this login: EN-CLASS cannot change 'snmp' (ask a superuser)`); and its severity: `ACCESS` (anything on the login path: AAA, the authentication order, template users, the management filter, a second AAA server), `MONITORING` (SNMP communities, clients) or `COSMETIC` (order, contact, location, accounting events, privilege lines). `device config diff` is the same comparison line by line for engineers; `plan` is the explained version with the commands.
- **The secrets line is information.** A secret is compared by presence only (tacctl never reads a device's secret back), so once the secrets were pushed the line is the same for good. `Secrets: 3 present (the TACACS+ server key, the SNMP community); only their presence is checked, --secrets writes them again.` names the kinds that are present (never a value, a community or a label) and is no item, no irregularity and not a reason for the report to say anything but `CONSISTENT: nothing to paste.`; `--secrets` types them again, as the line says. Secrets the pull's login could not read are a limit of that login and are said apart: `N not visible to the pull's login: the plan could not check them (--secrets pushes them).` `--json` has the `secrets` object (`present`, `kinds`, `not_visible`; omitted when there is none).
- **The device's own statements are no irregularity.** A statement the comparison counts as unmanaged (in `snmp`: another community with its clients and leaves, a trap group, the `snmp name`, trap options, a client list, view or SNMPv3 user tacctl does not render, a location, contact or description when tacctl renders none; in `system` and `netconf`: what the device holds beside the block's or the setting's statements; in `aaa`: the leaves of tacctl's own server (a source address, a timeout, a routing instance) the client's options that do not decide who can log in or what they may do, and on IOS the vrf, source interface and dead time of tacctl's server group; on a WTI unit the other protocol's page, the system name and the trap settings of the unit) has no item, is not in the header's count, does not keep its section out of the `Consistent:` line and does not make the plan non-empty: a device whose only extras are of this kind reads `CONSISTENT: nothing to paste.` The report keeps them visible in one line per section, `Kept: snmp 17 statements of the device's own (name, communities, trap groups, ...): left alone, listed by device config diff.`; the number is the one `device config list` shows as `snmp +17 unmanaged` (the comparison's own), the kinds never name a community or a value. A finding stays an item: a source of the AAA client (a Junos `source-address`, an IOS `source-interface`) that the device does not hold, which reads `source-address <ip> is not an address of any interface this login can see` or `source-interface <name>: no such interface with an address that this login can see` with severity ACCESS and `Left alone: add the address to an interface, or change the source (not managed by tacctl).` (the paste does not fix it and `--converge` does not remove it; a device whose interface addresses are not recorded, or that its login cannot see, is not checked and gets one `Note:` line instead), a managed object that differs or is missing, a stray leaf of tacctl's own community, a deactivated statement, a statement under a community of a record made by an older tacctl (the community's name is not visible), another server or server block, a group or a list of another name in `aaa`, an extra login class or user in `roles`, an extra filter in `mgmt-acl`. `--json` has no irregularity for them either: the `kept` list (section, `count`, `kinds`; omitted when empty) holds the numbers, and `extras` marks each of these statements `"own": true` (they keep the removal line that `--converge` and a person may use); the cover page does not count them as extras.
- **Extras and `--converge`.** A statement in a standard hierarchy that the standard does not have is reported with its severity and the exact line that removes it, and left alone: one paste fixes what is safe to fix, and the person who runs `plan` decides about the rest once, not the technician per line. `--converge` makes the **cleanup region** for a device that has nothing else to paste: the plan made after the paste and the pull that verified it (`tacctl device config pull <name> --diff` reads `ok` for `aaa`, and a new session as yourself works), so the paste that adds the new server is never the one that removes the old. That region is the whole output of the device, between `CLEANUP FROM HERE` and `CLEANUP TO HERE`: it is never beside a first region, because whoever copies a whole output runs every region in it (on Junos the second `commit check` would confirm the first region's pending `commit confirmed` unverified). A device that still has a first region gets that region and one report line, `cleanup comes after this region is pasted and verified: pull the device, then plan --converge again`. The cleanup holds only other servers of the scope's own protocol and their groups (IOS: the legacy `tacacs-server host` form, a `tacacs server` block, an old `aaa group server` with its entries first, then the group, then the server it names; Junos: another `system tacplus-server` (on a RADIUS scope another `system radius-server`: never the other protocol's, which may serve accounting or another login method, nor a server that a staying `system accounting destination <protocol> server <address>` names), a login class no user uses, the entries of another `snmp client-list`). Another SNMP community is never in it: its name is not known to tacctl, so it and what is under it stay (`ok (+N unmanaged)` when nothing else differs). On Junos the check pull the first region asks for is taken before its `commit`, so the cleanup's report and follow-up also ask that `show system commit` shows no pending `commit confirmed` (type the plan's `commit` first). Never a login, a line, the enable secret, a method list (a named `aaa authorization commands` list included: the pull does not say which line uses it, so the report gives the `no` line to type when you know it is not in use), another ACL, a server or group of the other protocol (the RADIUS of an 802.1X switch on a TACACS+ scope), or a server or group that a statement which stays names (a group in `aaa authentication login VTYLIST group OLD local` stays, and the servers it names; while a staying list uses `group tacacs+` or `group radius` no server of that protocol goes); never a line that holds the address given with `--from` (without `--from` no client-list entry is removed: it could be your own source); and the whole cleanup is refused while the standard's server is missing and the paste does not put it there. A section the pull's login could not see completely is not cleaned. `--converge --json` has the `cleanup` list and, for a device with a first region, `cleanup_deferred`.
- **The back-out.** `--backout` prints the back-out region alone (`BACK-OUT FROM HERE` ... `BACK-OUT TO HERE`): the statements that put back what the pull showed, for the sections the plan changed (on IOS the `no` lines in reverse order, with the console and VTY login leaves typed again, never a `no line`; a secret tacctl does not hold is a comment saying to type it again). The check the plan asks for is a pull, and a pull replaces the picture a back-out is computed from; so every plan that has changes **keeps its back-out** beside the device's record (`<name>.backout`, 0600, stamped with the pull it was computed from, the device's address and the sections it undoes; a secret's value is never in it; `device config forget` and `device rename` carry it). `--backout` prints the kept one whenever one exists, whatever pull it was made from (it is what was pasted), with a first comment line that names the sections and the pull (`This back-out undoes the plan of aaa, snmp made from the pull of <time> (UTC)`), and prints it even when the plan itself cannot be made (a stale record): with one line on standard error. A later plan from the same pull whose back-out lines the kept one all holds (a narrower plan: `plan <name>`, then `plan <name> --section snmp`) does not replace it: the lines are compared, never the names of the sections, so a block edited between two plans gets its own back-out (plan A pasted, the block grown, plan B from the same pull: B's back-out holds A's lines and its own, and replaces A's; a line for a community or trap group, whose name tacctl does not hold, is never taken for an earlier plan's). Any other later plan with changes replaces it, and when the kept one was of another pull or holds a line the new one lacks, the report says `this plan replaced the kept back-out of the plan from the pull of <time> (UTC), of <sections>: if that plan was pasted and not undone, its back-out is no longer kept; use the device's own rollback` (the replaced one cannot be printed any more); a plan with changes and no line tacctl can type to undo them removes it and says so, so that an earlier plan's back-out is never printed for it; a plan whose back-out lines all hold a secret has a back-out and keeps none, since tacctl stores no secret (a Junos plan whose only change is a client of an `snmp` block's community: its back-out is `delete snmp community <string> clients ...`): the plan's text says that tacctl does not keep it, the report says `the back-out of this plan is not kept: its lines hold a secret and tacctl stores none. Print it before the next pull: tacctl device config plan <name> --backout`, and the back-out kept from an earlier plan is removed, with a warning, so that `--backout` prints this plan's, which it computes from the pull (a later pull replaces that picture, so print it before the next pull); a plan with nothing to paste leaves it. For a device name whose address changed since the plan it says `nothing to back out: the kept back-out is for another device address` (exit 0); with none kept it computes it from the pull, and with no plan to undo it says `nothing to back out: no plan was made from an earlier pull of <name>` (exit 0). `--backout --pull` is refused (exit 2: the pull is the picture it would replace). `--out-dir` also writes it beside the plan, as `<name>.backout.txt`.
- **Cisco: the standard block, in two steps.** The region follows the order of the standard block (`aaa new-model`, the server, the group, the method lists with `aaa authorization exec` directly after the login list, accounting, `roles`, `snmp`, `mgmt-acl`, the console and VTY login leaves). **Command authorization (`aaa authorization commands <level>`, `config-commands`) is held back** until the pulled configuration already uses the scope's server (its address in a server block or host line and a login or exec method list that names the group): once the commands list names the server, every further command of the pasting session and of its back-out is asked of the server, which answers FAIL for a user it does not know and never falls through, so a device whose TACACS+ path has not been proven could end with no session able to run a command. The report then says `command authorization is not in this paste: log in on a new session with your own account and check 'show privilege', then plan again; it is the one group of lines left`: the first plan puts everything else, the check proves the path, the second plan adds the one group of lines. A `default` list of `aaa authentication enable` on the device (the standard has none: `enable` is the local enable secret) is removed with its own `no` line, the full statement, after the added lines; the back-out types it again, and a list of another name is left alone. A device that has no local user at privilege 15 and no `aaa new-model` is refused for `aaa` (add the break-glass user first). The device's configuration syntax is the one resolution of `device ios-syntax` and the pull's version line (a Cisco device that needs a pull is `cannot be planned`); the ssh flag has no part in it. The report says which release trains the standard block was checked on and that the other trains are written from the vendor's references.
- **Cisco: a restore point (`--restore-point[=<fs>]`, IOS and IOS-XE only).** The region's own way back is the back-out's `no` lines; the flag adds a file to go back to. The output gets a block of its own before the region, outside the `PASTE FROM HERE` banners, between `RESTORE POINT FROM HERE: <device>` and `RESTORE POINT TO HERE: <device>`: one `copy running-config <fs>tacctl-<device>-<yyyymmdd-hhmm>.cfg` and one empty line (it answers the `Destination filename` prompt; a paste tool that drops blank lines turns the closing banner into the file name, and `file prompt quiet` turns the prompt off). `<device>` is the device's name up to its first dot (IOS limits a file name to about 63 characters) and the time is the plan's, in UTC. The comments above the block say to paste it first and on its own at the privileged prompt, to check that `dir <fs>` lists the file, that the file holds the device's secrets in their own forms (protect it, delete it when done) and needs free space, and that it is a file and no rollback timer: IOS has no commit-confirm for a pasted plan. **The file system** is the one named (`--restore-point=disk0:`: lower case letters and digits, then a colon; a network file system such as `tftp:` is refused, since its copy asks for more than one empty line answers), or, for the bare flag, the device's own archive path, which the pull keeps in its record (the file system word only, never the host or user of a remote path): the block is then the one line `archive config`, which asks for no name. A bare flag for a device whose last pull read no archive path is refused with exit 2 and says to name a file system or to pull again. **The back-out** gains an alternative after its `no` lines, as comments: `configure replace <file> force` (for `archive config`, the newest entry of `show archive`), with the caveats: where a release lacks it, `copy <file> running-config` only merges, on IOS 12.4 a replace can skip the removal of `aaa new-model` or stop at a line it cannot remove (an `ntp server` with options): do not rely on it for AAA, use the `no` lines, and the file and any copy the replace leaves are to be deleted afterwards. The kept back-out records the file (its first comment line says `its restore point is <file>`), so the name in the back-out is the one the block made. Off by default: without the flag the IOS output has no restore point block. The flag is refused for a device of another vendor (naming it), with `--plain` and with `--backout`; the region's whole-paste check still refuses a `copy`, and the block has an allowlist of its own (exactly `archive config`, or one `copy running-config <fs>tacctl-<name>-<time>.cfg` and one empty line). The report says that the `archive config` form is not checked against a device.
- **A server entry of another name at the standard's address.** IOS silently refuses a second server entry with the same address and key, so a device that holds the standard's server as a named `tacacs server <OTHER>` block or as the legacy `tacacs-server host` line on a modern image cannot take `tacacs server TACACS` beside it. The region replaces it in an order that keeps the pasting session: (a) the command-authorization lists that name the group are taken off first (`no aaa authorization config-commands`, then each `no aaa authorization commands <level> ...`), typed while the server still answers; (b) the group's `server name <OTHER>` or `server <address>` entry, then the old block or `no tacacs-server host <address>`; (c) the standard block, the group's `server name TACACS` and the rest of the standard's order; (d) the lists again, last. A group of another name that held the old entry is pointed at the standard block by its own name, so the method lists that name it keep resolving; the report says which entry is replaced and why. The back-out is the inverse (the old block and entry back, its key a note for you to type, the lists last; it starts by taking command authorization off). A `radius server <OTHER>` block at the standard's address and ports is replaced the same way. Only a device that authorizes commands and shows no server in use (no login or exec list names a group), where nothing proves the pasting session is a TACACS+ user, is refused for `aaa`, with the steps by hand below the region. The old entry is removed by the region only when the plan types the standard block's address or key.
- **Secrets.** A secret the device lacks (a missing server key or community) is typed in its line, and the output then says `THIS OUTPUT HOLDS THE TACACS+ KEY OF SCOPE lab` (first line of the report, and on standard error so a redirected output carries it; the back-out says it only when a line of it holds a value, and a back-out that types a server line again shows `<secret>` and a note to type the key, so it says nothing); one the device has, or one the pull's login could not see, is neither printed nor changed unless `--secrets` (then every secret statement of the planned sections is typed again, the way to rotate a key). `--no-secrets` leaves each as a comment line (`# VALUE NEEDED, then remove this mark: ...`) so a paste as it stands cannot set the literal `<SECRET>`; `--plain --no-secrets` is refused. `--json` never holds a value, and the audit line says only `secrets=none|values|placeholders`. The values are the ones `device config show` prints for the same caller, and an engineer's print logs `secret-read`.
- **Formats and files.** `--plain` is the region's statements alone, no wrapper line, no comment, no banner, for `load set terminal` / `load set <file>` on Junos (one device; with `--converge` a device that has a cleanup makes two files, the plan's and `<name>.cleanup.set`); `--json` one object per device (`name`, `scope`, `vendor`, `based_on`, `status` `consistent`, `needs-change`, `left-alone` or `cannot-plan`, `reason`, `irregularities`, `region`, `after`, `backout`, `extras`, `withheld`, `held_back` (what the plan did not type of the `snmp`, `system`, `policy-options` and `firewall` sections, and why: per filter, list, the SNMP clients or a section the login's class cannot see, and per reason, `subject`, `why` and `statements`, a community string as its mark; absent when nothing was held back), `warnings`, with `--restore-point` `restore_point` (`mode`, `file`, `command`, `file_system`, `note`), and with `--converge` `cleanup`, `cleanup_after`, `cleanup_deferred`); `--out <file>` one device's output in a file; `--out-dir <dir>` one file per device (`<name>.txt`, `.set` with `--plain`, `.json` with `--json`), each plan's `<name>.backout.txt`, and for several devices `COVER.txt`. The files go inside the home of the user who ran sudo (never `$HOME`): tacctl does not expand `~` or variables, and a path outside the home, through `..` or through a link, is an argument error (exit 2) before any device is read. Files are 0600 and written as the user who ran sudo, with that user's own user and group alone (a directory that only a supplementary group of the user may write is refused), into a directory that is 0700 (an existing directory open to others is refused); an existing file is refused, all of them before any is written, unless `--force`; the name of a device's cleanup file and `COVER.txt` (when a cover is written) count as files of the run, and a device that cannot be planned gets no `--plain` file (an empty one would read as nothing to load). A `--plain` run that writes a device's file also removes that device's `<name>.cleanup.set` (`<out>.cleanup.set` for `--out`) of an earlier plan when it does not write one itself, and a text `--out-dir` run removes `<name>.backout.txt` when the plan has no back-out to write (each says so on standard error), so an old cleanup is never left beside new statements; `--plain --converge` says on standard error why a device has no cleanup file (deferred to after the first region, refused, nothing to remove). Several devices print the **cover page** first, one line per device (`consistent`, `needs change: 2 irregularities fixed by the paste, 1 left (1 ACCESS), 1 extra`, `NOT consistent, nothing to paste`, `cannot be planned: not pulled`), then the outputs separated by a rule; `--plain` of several devices is refused without `--out-dir` (a paste into the wrong device is the one mistake the output is built to make hard).
- **A WTI unit: steps to type and one block to paste.** A unit has no configuration to paste: its settings are the items of numbered menu pages, a value is live as soon as its Enter is accepted, the configuration is written to flash when a top-level menu is left with ESC, and the unit has no commit-confirm and no rollback. So its plan is, after the report, the check (`/H` must show `Version 8.10`; `/J` shows the Site ID the pull read), a serial console or second session to keep open and `/SN` to see that no other administrator is on the unit (the pull's count of other sessions is in the report), **a numbered checklist** between `DO THESE STEPS ON: <unit>` and `END OF STEPS`, one comment line for each setting that differs: the keys typed from the prompt (`/N  28  4`), the item as the unit prints it, what to enter after the arrow (a pick's number and its text, a number, or the text; an address item asks the protocol first, `1 (IPv4), then 192.0.2.10`) and `was:`, the value the pull showed. The order cannot take away the way in before the step that needs it: Multiple Logins first of all (`/N  31`, a pick of Off or On, rendered On: a unit with it Off refuses the second session that every check, and the pull itself, logs in from, and the report says why the step goes first), then the SNMP page, then the page of the scope's protocol (the secret word only when the pull shows it undefined, the host, the port, the service name, the Default User Access page, the account and session modules, the fallback timer, Fallback Local, Debug, and the protocol's Enable last), then `ESC ESC` (the save) and a `CHECK` step (a login as a member of the scope from a second session and `/H`). A secret step names the command that shows the value (`<the scope's TACACS+ secret: tacctl scope secret show lab>`, `tacctl scope snmp lab show --reveal`); a unit's plan types no secret unless `--secrets` is given, and then the output says so on its first line and on standard error (`--no-secrets` is the default made explicit). A step on the AAA page carries a warning that a wrong secret word, host, port or service name does not stop a login but returns every login to the unit's Default User Access level. **The IP tables list is presented, never applied.** Between `IP TABLES (replaces every entry; see the notes)` and `END OF IP TABLES` there is one `<iptables>` block, the whole rendered list followed by the unit's own tail exactly as the pull showed it (the final DROP, the OUTPUT ACCEPT and the three policies; with none shown, the plan warns that the list restricts nothing until the walkthrough's last step), which is pasted at the page's prompt (`/N`, 5) and replaces every entry; its lines are the only lines of a unit's output that are not comments, so a copy of a whole output pastes nothing else. An entry the unit lacks, an extra entry of its own or another order is one finding, fixed by the paste. The section is refused, with the reason in the report and the rest of the plan still made, when the list would hold more than 48 entries (the tail counted) or an entry the paste does not take (not printable ASCII, not `iptables -A` or `-P`, longer than 256 characters), when it does not permit the tacctl server's address to reach the unit's ssh, or when it does not permit the address given with `--from`; without `--from`, a list that ends with the final DROP, and other sessions on the unit at the pull, are warnings. A plain entry of the permit list renders as a rule for every protocol and port, so a list that pastes one carries the report note `N plain permit(s) of the rendered list allow every protocol and port from the source (...)` (the unit's telnet and web pages included; `<cidr>:tcp/22` restricts a permit to ssh); the check that the tacctl server and `--from` reach the unit's ssh reads a rule for tcp 22, a port range that holds 22, every tcp port and every protocol. A scope with no management permit list (or none that permits ssh) has no IP tables section, and one whose server address is not known is refused for it. What the standard does not render and the unit has is its own and is left alone (the SNMP system name and trap settings, the tail, the other protocol's page while it is switched off); a second host, a read/write community, the other protocol's page switched on and a local account the scope does not record are findings, each with the step that removes it (`/N 25 8`, then `<SPACE><CR>`), and `breakglass` is compared and reported, never planned (walkthrough Step 10). `--backout` prints the steps again with the pulled values as targets, last step first, a secret or community as a line that says to re-enter the one you keep, and the old list as an `<iptables>` block (an old empty list: clear the slots one by one with `<SPACE><CR>`), the list first because it is the change that can lock out; it is never part of the plan's own output. `--converge` offers only the removal of a read/write community and the other protocol's Enable set to Off, for a unit with nothing else to type. `--plain` and a `--section` of `roles` or `system` are refused for a unit (exit 2), and `--out-dir` writes `<name>.txt`, `<name>.backout.txt` and `COVER.txt`, never a `.set`.
- **Cannot be planned** (exit 1, one line on standard error): a device never pulled (`tacctl device config pull <name>`, or `--pull`), a pull older than `stale-days` (a technician must not paste from a stale picture), one whose last pull failed, a Cisco device whose syntax is not known, and a plan with nothing to paste because a section was refused: a statement that a Junos group applies (`display inheritance` against the plain view the pull also reads), the lock-out guards of the `aaa` unit, the guards of a WTI unit's IP tables list when no step is left. Exit status: 0 the outputs were made (a consistent device included), 1 a device cannot be planned, 2 wrong arguments (with `--exit-code` also: a device needs a change and none could not be planned), 130 interrupted.
- **Who.** An engineer plans the devices of their own scopes; a section their login's class cannot commit (an `EN-CLASS` login: the server, accounting, `login`, `snmp`) is not in the region and the report says so in one line (`Not fixable by this login`), the class being the one of the caller's group as the rendering gives it. An operator may not plan (`device config list` only). The audit line is `device config plan user= device= status= sections= converge= secrets= out=` (`out=` is the resolved absolute path of the device's file, `-` when none).
- **The management filter and its mode.** The filter (`firewall family inet filter <name>`) is owned whole: its terms, their leaves and their order are the rendering's. The scope's mode (`tacctl scope mgmt-acl <scope> mode`, see [Management ACL](../security/management-acl.md#strict-mode-for-junos)) is therefore planned in both directions: from `ssh-only` to `strict` the plan deletes the `deny-mgmt` and `default-accept` terms and the ssh and NETCONF leaves of `permit-mgmt` and sets the service terms, and back it sets them again; a pulled filter is compared with the rendering of the scope's mode, so a strict filter reads as different from the `ssh-only` rendering and the other way round. A plan that changes the filter says in a warning what it does to the traffic. For `strict`, where the device's filter accepts by default (it has a `default-accept` term) or there is none: the traffic that stops once the filter is on `lo0` (routing protocols carried over IP from neighbours that are not in the list, BFD among them, TACACS+ and RADIUS replies from a server that is not in it, NTP, syslog and DHCP, SNMP from sources outside it other than its clients, every other protocol; IS-IS is not carried over IP, so the `family inet` filter neither stops nor permits it), the sources the filter accepts, apart from the address it accepts the authentication server's answers from (`permit-auth-replies`), and to keep a console session open; whether the device applies the filter to `lo0` already says whether that is from the commit or from the line that does, which stays a comment. For `ssh-only`, where the device's filter has terms and no `default-accept` term (a strict filter of tacctl's, or the site's own under the same name): that the plan adds the term, that the device then accepts everything but ssh, NETCONF and SNMP from outside the list again, and the command that sets `strict`.
- **The lock-out check of the filter.** When the pulled configuration applies the filter to `lo0`, a plan that changes it needs `--from <address>`, the address you are logged in from: without it the report warns; with it, a filter that would not permit that address is refused for its section (the rest of the plan stands). In `ssh-only` the address must be inside a source of `permit-mgmt`; in `strict`, inside a source that the filter accepts for ssh: `permit-mgmt`, or a service term that holds `tcp/22` (a source that has `udp/161` only is not one, and neither is the `permit-auth-replies` address, which the filter accepts for the answers of the TACACS+ or RADIUS server only; the refusal says so). An IPv6 address is not checked against the family inet filter and is warned of. A filter that the device does not apply to `lo0` has no check.
- **What it never emits**, whatever flag is given: `breakglass` (a walkthrough step), `netconf` unless the scope's or the device's NETCONF setting enables or disables the service (then exactly `set system services netconf ssh`, its two limits with a value of 1 to 250, or `delete system services netconf`: a trace option, the port or a limit the setting states none of is the device's own and is kept), the application of the management filter on `lo0` and the `access-class` binding, `system root-authentication`, `system services ssh`, groups and `apply-groups`, `username`, `enable secret`, a `line` header or `no line`, a plain `commit`, `exit`, `rollback`, `write memory`, `configure confirm`, `copy`, `delete /force`, `reload`. Everything in a region is checked to be printable ASCII and of an owned shape before it is printed; a region that fails the check is not printed.

## Applying a plan

`tacctl device config apply` is the step after `plan` for a Junos device, and the engineer's (on the devices of their own scopes): it types the same statements into the device itself, under a confirmed commit, and proves the result, where `plan` prints them for a person to paste.

A rollout is several devices changed in one go. Three words come up in it. A **shape** is one change as it applies to several devices. A **canary** is the first device of a shape, applied alone before the rest of that shape. A **confirmed** shape is one that a verified apply (or a person's word) has already vouched for. The first sections below meet them in the order a rollout does; the options and the details of one run follow.

### A rollout in five steps

1. **Pull.** `tacctl device config pull --scope lab` reads the devices and keeps what it read. `apply` reads each device again itself, so the pull is for `plan` and for choosing devices with `--stale` and `--differs` (`apply --pull` does both in one run).
2. **Plan one device, to read it.** `tacctl device config plan sw1` prints, in plain words, what is irregular on `sw1` and the statements `apply` would type. It contacts nothing.
3. **Check, to file the shapes.** `tacctl device config apply --scope lab --check` reads every device, loads the change in an exclusive configure session, runs the device's own `commit check` and discards the candidate. Nothing is committed. Each device that needs a change is named with its shape, and the shape is filed as `new` unless it is already known.
4. **Apply one device or one scope: the review and the canary.** `tacctl device config apply sw1` shows the change once per shape, asks for the device's name typed back, commits under `commit confirmed`, proves the result with a fresh login and confirms it. That is the review of the shape and its canary, and it turns the shape from `new` to `confirmed`. With `--scope lab` instead, every shape of the run is reviewed and the first device of each goes alone (see "Canary and confirmed").
5. **The rest.** Run `tacctl device config apply --scope lab` again: a device that is done reads `no change` and the others are asked for by name. In a script use `tacctl device config apply --scope lab --confirmed --yes`, which applies only the shapes already confirmed, asks nothing and skips the rest. `tacctl device config shapes` lists the shapes and where each device is, at any step.

What each step does to a device:

| Step | Command | Reads the device | Changes the device |
| --- | --- | --- | --- |
| 1 | `pull` | yes | no |
| 2 | `plan` | no (it uses the pull) | no: the statements are for a person to paste |
| 3 | `apply --check` | yes | no: the candidate is discarded, nothing is committed |
| 4, 5 | `apply` | yes | yes: a confirmed commit, kept only when the proofs pass |
| any | `shapes`, `shapes seed` | no | no (`seed` writes tacctl's own shape file only) |

Only `apply` without `--check` writes to a device. `shapes` is the superuser's; an engineer sees the same facts in the check lines and the review (`new`, or `confirmed on <device>`).

### Add a management address to every Junos device

The task: put one more management address, `192.0.2.50/32`, into the prefix list `mgmt-hosts` of every Junos device of the scope `lab`, and a poller network, `198.51.100.0/24`, into a second list, `snmp-pollers`, where each device's own firewall filters already read the lists (`set firewall family inet filter MGMT-ACL term permit-mgmt from source-prefix-list mgmt-hosts`). The names are the owner's own choice and tacctl gives none a meaning: a block holds as many lists as it states, and each is planned, applied and backed out on its own. The entries and the other lists a device holds stay as they are: the `policy-options` block only adds, and removes one entry only where an `absent` line asks for it (the last section of this recipe). tacctl attaches no filter: that stays manual and device specific.

1. **Look at the terms first.** A list is read by terms of the device's own filters, and a new entry takes the action of those terms. On one device: `show configuration firewall | display set | match mgmt-hosts`. If the term is `then accept` the address is let in; if it is `then discard` or `then reject`, adding the address blocks it. Check the action before adding anything, and add each address to the list the term you mean reads.
2. **State the entries.** `tacctl scope block lab juniper edit policy-options` opens the block (or `set policy-options --file entries.txt`, `adopt <device> policy-options` to start from what a device holds: every list the device has, each under its own name, for you to prune). The text is one line per entry:

       set policy-options prefix-list mgmt-hosts 192.0.2.50/32
       set policy-options prefix-list snmp-pollers 198.51.100.0/24

   `tacctl scope block lab juniper check policy-options --file entries.txt` names a mistake with its line (host bits set, no prefix length, `0.0.0.0/0`, a name with a character outside letters, digits, `-`, `_`, `.`). A device that needs another entry, or a list of its own, takes it in its own block: `tacctl device block jsw1 edit policy-options` (its entries are added to the scope's, also to the same list).
3. **Pull.** `tacctl device config pull --scope lab` reads what each device holds. A record from before the block was set says `pull again`.
4. **Plan one device.** `tacctl device config plan jsw1 --section policy-options` prints the `set` lines the device lacks, list by list, and nothing else; what the device holds beside is listed as kept. `tacctl scope block lab juniper check policy-options --against jsw1` shows the section of that device from its last pull.
5. **Check the scope.** `tacctl device config apply --scope lab --section policy-options --check` loads the change in an exclusive session, runs `commit check` and discards the candidate: no device changes. Devices with different entries of the lists and the same missing ones share one shape.
6. **Apply one device, then the scope.** `tacctl device config apply jsw1 --section policy-options` reviews the shape, commits under `commit confirmed`, proves the entries are on the device and confirms it. Then `tacctl device config apply --scope lab --section policy-options --confirmed --yes --max 20` applies the confirmed shape to up to 20 devices in the run (5 is the default: run it again for the rest) and skips any device that needs something else.
7. **The same pollers as SNMP clients.** If the poller network is also a client of an SNMP community on the devices, state it in the scope's `snmp` block with one line, `add snmp community example-ro clients 198.51.100.0/24` (written with the community's real string; the plan and the review show it as `<secret:N>`), then pull, `tacctl device config plan jsw1 --section snmp` and apply as in steps 3 to 6 with `--section snmp`. The line states one client and does not own the community: the plan types `set snmp community <string> clients 198.51.100.0/24` and deletes nothing of it. A device whose community has no client and no `client-list-name` is open to every address, and the first client would shut the other pollers out: the plan holds that line back and says so (state the community with `set`, or add the client by hand); where the community uses a `client-list-name`, add the address to that list (the `policy-options` block does it when the list is a prefix list). To undo it: `plan jsw1 --section snmp --backout` deletes the client entries the plan added, and the whole community when the plan created it.

8. **The same pollers through the device's own filter.** If the filter that protects the device does not let the poller network in yet, the scope's `firewall` block states the term, and the list entry, the term and the community client go out in one plan. State the term and where it stands (`tacctl scope block lab juniper edit firewall`):

       set firewall family inet filter MGMT-ACL term snmp-pollers from source-prefix-list snmp-pollers
       set firewall family inet filter MGMT-ACL term snmp-pollers from protocol udp
       set firewall family inet filter MGMT-ACL term snmp-pollers from destination-port snmp
       set firewall family inet filter MGMT-ACL term snmp-pollers then accept
       insert firewall family inet filter MGMT-ACL term snmp-pollers before term deny-rest

   Then pull and `tacctl device config plan jsw1` (without `--section`): the plan types, in the order of the plan's sections, the community client (with the `snmp` block of step 7), the entry of `snmp-pollers` (step 2) and then the term with its place, so the list is on the device before the term reads it. The term is typed only when `deny-rest` stands on the device (a term typed at the end of the filter would stand behind the catch-all and never match) and a change of an applied filter is typed only when it is proved not to stop your login or the authentication servers' answers. This term only accepts, so it is typed as it is; for any other change add `--from <your address>`, so that the plan can check your login (an apply takes it from its connection). What is not proved is withheld, with the flow, the term and the place named; a term the device already holds with another match is kept as it is, with a warning. tacctl attaches no filter: a filter the device lacks is created whole, filters nothing until you attach it, and the plan says so. To undo it: `plan jsw1 --section firewall --backout` deletes the term the plan created and restores the order. A filter that no term of the block names, and every other term of `MGMT-ACL`, is kept, and `--converge` deletes none of it.

To undo it: `tacctl device config plan jsw1 --section policy-options --backout` prints `delete policy-options prefix-list mgmt-hosts 192.0.2.50/32` for each entry the plan added (a list the plan created may remain, empty, and the back-out says so with a comment line; `delete policy-options prefix-list snmp-pollers` removes it once nothing else uses it); or take the entry out of the block and remove it on the devices by hand: no plan deletes an entry that no `absent` line names, `--converge` included. The back-out undoes the lines the plan typed and nothing else: a list the plan did not read (added to the block after the pull) or withheld (the login of its pull could not see the hierarchy) is not in it, and a later plan from the same pull may have replaced it (that plan's report says so). Only `plan` keeps a back-out: a device that `device config apply` changed and that was never planned has none, and `--backout` says `nothing to back out: no plan was made from an earlier pull of jsw1`. For such a device there are three ways back. While the confirmed commit of the apply is still pending (see Pending, under the apply) the device undoes it by itself when its window ends. Once it is confirmed, `show system commit` on the device lists the commits and `rollback <n>` of the entry just before the one commented `tacctl apply` followed by `commit` returns the whole configuration to that point, which also undoes what others committed since. Or type the commands yourself: the `delete policy-options prefix-list mgmt-hosts 192.0.2.50/32` line of each entry the apply added.

### Replace a management address on every Junos device

The task: the management address `192.0.2.50/32` of the list `mgmt-hosts` is replaced by `192.0.2.60/32` on every Junos device of the scope `lab` (and the poller `198.51.100.7/32` leaves the `example-ro` community). The order matters, because a firewall filter that reads the list may be the way you reach the device:

1. **Add the new address first.** State `set policy-options prefix-list mgmt-hosts 192.0.2.60/32` in the scope's block, and apply it as in the recipe above. Both addresses are in the list.
2. **Verify it.** Log in from the new address to a device (or to each) before anything is taken away.
3. **State the old one absent.** `tacctl scope block lab juniper edit policy-options` and add the line `absent policy-options prefix-list mgmt-hosts 192.0.2.50/32` (for a poller of a community, `absent snmp community example-ro clients 198.51.100.7/32` in the `snmp` block, written with the community's real string). `tacctl scope block lab juniper check policy-options --against jsw1` shows the section of the device from its last pull; the line is an error beside a `set` of the same entry.
4. **Pull and plan.** `tacctl device config pull --scope lab`, then `tacctl device config plan jsw1 --section policy-options` shows the removals under their own heading with their count, or the reason a removal is refused or held back: the list would be left empty while a term uses it, a filter on the device is not certain to accept your ssh login (from the address you pass with `--from`, which an apply takes from its connection; when a filter on `lo0` or a management port does not accept that address today, the device sees your login from another address, a NAT, and the removal is judged for any address and held back: plan with `--from <the address the device sees>`) or an authentication server's answers without the entry (protocol and port are read: an `icmp` term beside the ssh term does not save the login, and a term for snmp only does not matter; a new entry that covers you does, which is why the new address goes first), the community would be left with no permit client, or the pull cannot show something (a deactivated entry, a group, a masked read). A refused device is not changed; the others go on.
5. **Check, apply, verify.** `tacctl device config apply --scope lab --section policy-options --check`, then apply one device under `commit confirmed` and confirm it, then the scope, as in the recipe above. `tacctl device config plan jsw1 --section policy-options --backout` types the entry back with the flags it had.
6. **Drop the line.** Once no device holds the entry, `tacctl scope block lab juniper check policy-options --against jsw1` and `tacctl device config diff --scope lab` show nothing required absent, and the `absent` line is taken out of the block. Left in, it keeps deleting the entry from any device that gets it again.

`absent` never removes a whole list or community, and `--converge` deletes nothing: a list or community that goes is deleted by hand.

Good practice for lists that guard management access: keep a second way in (a break-glass account, `tacctl breakglass`), add the address to a lab device before the scope, keep `--confirmed` so that a commit that locks you out rolls back by itself, and give each list one purpose (a list read by a permit term and a deny term at once is the mistake in step 1).

### Roll out only the blocks

The task: the scope `lab` states blocks (`snmp` clients, the `policy-options` lists `mgmt-hosts` and `snmp-pollers`, a `firewall` term), and some devices of the scope differ from the rest of what tacctl renders (their AAA, their roles, the structured SNMP settings) for reasons of their own. The rollout of the blocks must not plan or prove any of that. `--blocks` does it:

1. **See what the blocks lack.** `tacctl device config pull --scope lab`, then `tacctl device config diff --scope lab --blocks` lists, per device, the block statements that are missing and ends the device's heading with `blocks only: N other differences left`: N counts what is different outside the blocks (the AAA, the roles, the management filter, tacctl's own community, client list, location and contact), none of it listed. `--differs --blocks` selects the devices whose blocks differ, and leaves out the one that differs only elsewhere; a device whose block gained a list, a filter or a whole block after the pull stays selected, because the pull has not read it (pull again to compare it).
2. **Plan one device.** `tacctl device config plan jsw1 --blocks` types the statements of the blocks, in every section that has one, and nothing else; the report says `BLOCKS ONLY`, `Not selected (--blocks): roles, aaa, mgmt-acl` and what is left. A device whose blocks are right reads `CONSISTENT: nothing to paste; blocks only: N other differences left`. `--section snmp,policy-options` narrows it further, and must name a section that has a block.
3. **Check the scope.** `tacctl device config apply --scope lab --blocks --check`. The lock-out guards judge exactly the lines the plan types: an entry that would cut the login off is held back as it is without `--blocks`, and the line says so. Devices that need the same block statements share a shape whatever else they differ in; a shape of `--blocks` is the hash of its own lines, so a plan of the whole device is another shape.
4. **Apply one device, then the scope.** `tacctl device config apply jsw1 --blocks`, then `tacctl device config apply --scope lab --blocks --confirmed --yes --max 20`. After the commit the device is read again and the block statements are proved; what the device still differs in elsewhere neither fails nor passes the proof, and the line says `applied ...; blocks only: N other differences left`. A device whose blocks are already right is `no change; blocks only: N other differences left`, never a bare `no change`.
5. **Undo it.** `tacctl device config plan jsw1 --backout` prints the back-out kept from the plan; it says it covers the blocks only and undoes the statements of the blocks that plan typed, nothing else.

Two things `--blocks` leaves alone are worth knowing. A community a block owns whole still loses what the block does not state, with the warning of the plan without `--blocks`. The management filter's `permit-snmp` term carries the clients of an SNMP block too but is not a block statement: on a device that has the management filter, when the term would change and the plan types something of SNMP, the plan warns and names `--section mgmt-acl`, which plans it without `--blocks` (a device with only its own filters, and a plan that changes nothing of SNMP, get no such warning). And when an SNMP client may be turned away by the device's own filter (a filter on `lo0` or a management port that does not certainly accept udp port 161 from every address of the client after the plan's own list entries and terms, where it did before or for a client the plan adds), the plan warns, naming that filter as the device has it and the client, as it does on every Junos plan without `--blocks`: look at the term that accepts the pollers, or at its list (`snmp-pollers` in these examples). Neither warning types or holds anything.

On Cisco, `diff` and `plan` take `--blocks` for the `snmp` and `system` blocks; `apply` stays Junos only. After a block is set, edited, adopted or removed, the line that says what the devices need names the form of the check: `tacctl device config apply --scope lab --check --blocks` for Junos, `tacctl device config plan --scope lab --blocks` for Cisco.

### What a shape is

A shape is the same change on several devices. Two devices that need the same statements have one shape; two that need different ones have two. It is a 12-hex id: a hash of the statements of the change, as `plan` would type them, with two things taken out so that devices can be compared and the shape filed safely:

- every **secret** is removed (only its mark stays, so a shape never holds a value);
- every **per-device value** is masked, because it is the device's and not the change's: the SNMP location, contact and description, the host name, the login message and announcement, and the source address of a TACACS+ or RADIUS server (`set system tacplus-server 192.0.2.10 source-address <v>`). Two devices that differ only in these have the same shape. The order of the statements does not matter.

The shape comes from the plan made from the device's fresh read, so it is known at the check, before anything is loaded or committed. A device with no change has no shape. If a statement of the change would put a value into the shape, the change has `no shape`: it is reviewed device by device and `--confirmed` skips it (`no shape: the change cannot be matched to a confirmed one; review and apply it by hand first`).

A shape exists for two reasons. The review shows the change once per shape and set of notes, not once per device: fifty switches that need the same change are usually one heading to read (devices of one shape whose warnings, sections left out or kept statements differ get a heading each; each device is still asked for by name). And tacctl remembers what was proved: when a device took the change and passed the proofs, its shape is filed as confirmed, and a later run can apply it to other devices without a new review.

A worked example: three devices of the scope `lab`. `sw1` and `sw2` need the same AAA change; `sw3` needs a different set of SNMP values.

```
$ tacctl device config apply sw1,sw2,sw3 --check
Password for alice (device login):
  sw1  checked: shape 3f2a1b9c0d4e (new) (aaa: 3 set, 1 delete); check ok
  sw2  checked: shape 3f2a1b9c0d4e (new) (aaa: 3 set, 1 delete); check ok
  sw3  checked: shape 8d41c7e2a5b0 (new) (snmp: 2 set); check ok

  3 checked
  Nothing was committed: --check ends after the device's own commit check.
```

There are two shapes: `3f2a1b9c0d4e` (`sw1` and `sw2`) and `8d41c7e2a5b0` (`sw3`), both `new`. A review of this run has two headings, and reading `sw1`'s statements covers `sw2`'s. After `tacctl device config apply sw1` has passed its proofs, the same check reads:

```
  sw1  no change
  sw2  checked: shape 3f2a1b9c0d4e (confirmed on sw1) (aaa: 3 set, 1 delete); check ok
  sw3  checked: shape 8d41c7e2a5b0 (new) (snmp: 2 set); check ok
```

`sw1` is done, `sw2` needs the same change as the one that worked, and `sw3` needs a change nobody has proved yet.

### Canary and confirmed

These are two different things: a canary is about the order inside one run, and confirmed is about what an earlier run proved.

**Canary.** In a run, the first device of every shape is applied alone, and the rest of its shape start only when it applied. If it did not (it failed, was rolled back or is pending), the rest of that shape is skipped with `skipped: canary <name> failed`. The other shapes go on only under a higher `--max-failures`; at its default of 1 that failure also stops the run, and every device not yet started, of any shape, is `not started` (failure limit reached). The canary is the first approved device of the shape in registry order, and every shape has one, `new` or `confirmed`. `--no-canary` starts the devices of a shape together. With the default of one device at a time the order of a run is: the first device of each shape, one after the other, then the remaining devices in registry order, with `--pause` seconds from one device's end to the next one's start. For `sw1`, `sw2` and `sw3` above that is `sw1`, `sw3`, `sw2`: `sw3` is the canary of its shape, so it goes before `sw2`, which waits for `sw1`.

**Confirmed.** A shape is in one of three states, shown in the `STATE` column of `tacctl device config shapes`:

| State | How a shape gets there | What it allows |
| --- | --- | --- |
| `new` | A check or an apply found the change on a device (`--check` files it). Nothing has been proved. | It can be applied after a review (the heading says `not confirmed yet`). `--confirmed` skips it: `unknown shape <hash>: review and apply it by hand first`. |
| `confirmed` | An apply on one device went through: committed, a fresh login as you worked, what landed is the change the check showed, the planned sections read back whole, and the confirming `commit` was typed. The device is filed with the shape. | `--confirmed` applies the shape to other devices, and with `--yes` asks nothing (the heading says `confirmed on <device>`). |
| `seeded` | A superuser ran `tacctl device config shapes seed <name>` for a device that was applied and verified by hand, and answered the question (`--yes` answers it). It is their word, logged as `device config shapes seed`. | The same as `confirmed`. |

An apply that ends as applied by someone else's commit does not confirm its shape.

`shapes list` has more columns than the state. `CONFIRMED` counts the devices that confirmed the shape. `NOW` counts the devices whose last check or apply is at it (from the records: no device is contacted), and their names follow the table, wrapped at 80 columns. `LINES` is the size of the shape. For a `new` shape the `NOTE` column says `nearest confirmed <hash>, N lines differ`: the confirmed (or seeded) shape whose statements differ least from this one, N being the lines that are in one of the two and not in the other, the `[section]` headings included. A small N means the change is a known one plus or minus a few statements; compare the two with `shapes list --show <hash>`. With no confirmed shape the note is `-`.

```
  SHAPE         STATE      CONFIRMED  NOW        LINES  NOTE
  3f2a1b9c0d4e  confirmed  1 device   2 devices  5      -
  8d41c7e2a5b0  new        -          1 device   3      nearest confirmed 3f2a1b9c0d4e,
                                                          8 lines differ

At a shape now (last check or apply):
  3f2a1b9c0d4e  sw1, sw2
  8d41c7e2a5b0  sw3
```

(The title of the table and the rules under it are left out here, and the note is wrapped; a shape one line away reads `1 line differs`.) `--confirmed --yes` is the form for a script: it applies the confirmed shapes and skips every other device, `sw3` here, with the row `skipped: unknown shape 8d41c7e2a5b0: review and apply it by hand first`. `--confirmed` without `--yes` selects the same devices but still asks for each by name, so it needs a terminal.

### The options of a rollout

| Option | What it controls | Default and range |
| --- | --- | --- |
| `--check` | Stop after the device's own `commit check`: nothing is committed, the device's shape and result are recorded. `--exit-code` with it exits 2 when a device needs a change. Not with `--hold`, `--pause` or `--no-canary` (exit 2). | |
| `--confirmed` | Which shapes are applied: only the confirmed and seeded ones, the other devices are skipped. The one form that `--yes` answers the review of. | |
| `--yes` | Answers every device's question (`mode=scripted`). Only with `--confirmed` (with `--check` it does nothing). | |
| `--no-canary` | Starts the devices of a shape together, not the first alone. | first alone |
| `--blocks` | Compares, plans and proves only the statements of the scope's and the device's blocks; the rest of the device is neither planned nor proved and is counted (`blocks only: N other differences left`). `--section` narrows it and must name a section with a block. See "Roll out only the blocks". | |
| `--max <n>` | How many devices one run applies, counted after `--confirmed`, in registry order; the rest are `skipped: beyond --max <n>: run it again for the rest`. The check still covers every selected device. | 5; 1 to 1000 |
| `--pause <seconds>` | The wait from one device's end to the next one's start. The first device is not delayed; the wait also separates a canary from the rest. | `config devices apply-pause`, 60; 0 to 3600 |
| `--concurrency <n>` | How many devices are worked on at a time. Never above `device.config.max_concurrency`; `--hold` takes only 1. | apply 1; check the setting (8) |
| `--max-failures <n>` | After n failed devices no new one is started (the running ones finish). One refused password stops the run at once, in either phase. | apply 1; check none |
| `--hold` | After the fresh login, keep the change only when you log in with one account of each class and type `OK`. | |

### One run, in detail

The run below is a scope of three devices: two need the same change and the third needs none.

```
$ tacctl device config apply --scope lab
Password for alice (device login):
  sw-lab-1  checked: shape 3f2a1b9c0d4e (new) (aaa, snmp: 5 set, 1 delete); kept 1; check ok
  sw-lab-2  checked: shape 3f2a1b9c0d4e (new) (aaa, snmp: 5 set, 1 delete); kept 1; check ok
  sw-lab-3  no change

Shape 3f2a1b9c0d4e, 2 devices (sw-lab-1, sw-lab-2), not confirmed yet:
  aaa      the authentication order tacctl renders; tacctl's TACACS+ server
    set system tacplus-server 192.0.2.10 secret <secret>
    ...

Apply to 2 devices (sw-lab-1, sw-lab-2), one shape's first device at a time, each under commit
  confirmed 10 and kept only after a fresh login as alice works and what landed is what the check
  showed?
  Each device is applied only when its name is typed back.
  sw-lab-1  shape 3f2a1b9c0d4e (new), 5 set, 1 delete
  Type the device name to apply to sw-lab-1: sw-lab-1
  sw-lab-2  shape 3f2a1b9c0d4e (new), 5 set, 1 delete
  Type the device name to apply to sw-lab-2: sw-lab-2
  sw-lab-1  committed, verifying ...
  sw-lab-1  confirming ...
  sw-lab-1  applied (aaa,snmp: 5 set, 1 delete) [tacctl-20261013T141201Z-3f2a]
  sw-lab-2  applied (aaa,snmp: 5 set, 1 delete) [tacctl-20261013T141233Z-81c0]

  2 applied, 1 no change
```

- **Two phases, a question per device.** Every selected device is checked
  first, in the pool of `pull`: tacctl reads it, plans from that read, loads
  the statements in an exclusive configure session (`configure exclusive`: a
  private session does not take `commit confirmed` on the devices of the lab,
  so there is no other mode), runs the device's own `commit check` and
  discards the candidate. `--check` ends there: nothing is committed, the
  device's shape and result are recorded. The devices that need a change are
  then shown grouped by shape and by what the review shows of each (two
  devices of one shape whose warnings, sections left out, kept statements or
  not-found deletes differ are two headings), every secret elided, a statement
  whose per-device value differs printed for each device after its name, with
  what the plan keeps and what it leaves out. Then each device to apply is
  asked for in turn, in the order of the apply (registry order, at most
  `--max`): its line (shape and counts), then `Type the device name to apply
  to <name>:`. The name typed back approves the device (spaces and tabs around it are
  ignored); anything else (another name, another case, a number, a carriage
  return or any other character, Enter) declines it with no second try, and
  the end of input declines it and every device after it. There is no answer for
  several devices and no default. Every question is answered before the first
  commit, so the canary, `--pause`, `--concurrency` and `--hold` run over the
  approved devices as before (with `--hold` a device has two answers, its name
  before and `OK` after). A declined device is a skipped row (`skipped: not
  approved (the answer typed is not its name)`), nothing is sent to it, the
  approved ones are still applied, and the run exits 1 (JSON
  `"stop":"not-approved"`); with `--json` each answer is an object with
  `"phase":"review"`, `"status":"approved"` or `"declined"` and `"mode"`, and
  a declined device has only that object, no `"phase":"apply"` one. A Ctrl-C
  at a question, or after the last answer and before the first commit,
  applies nothing and exits 130; the answers already given stay logged, and
  one line `device config apply review user= result=interrupted applied=0
  mode=` (with `--json` an object `"phase":"review","status":"interrupted"`)
  says the review was cut short. A device whose plan
  refuses a section (what makes `device config plan` exit 1) is not applied:
  its row is `failed: the plan refuses <section> (<why>)`. A terminal is
  needed; without one the only way through is `--confirmed --yes`, which
  answers every device's question and applies only shapes an earlier apply
  confirmed. `--yes` without `--confirmed` is a usage error: a batch of shapes
  nobody reviewed is not run blind. The audit lines say which form it was:
  `device config apply review user= device= shape= answer=approved|declined
  mode=` per device, `device config apply user= approved=<n> shapes= canary=
  mode=` for the approval and the per-device apply line `device config apply
  user= device= id= shape= sections= result= commit= until= mode=`, with
  `mode=attended` for the typed names and `mode=scripted` for `--confirmed
  --yes`.
- **Pulling first.** `--pull` reads the selected devices before the check,
  as `tacctl device config pull` does (its lines, records and audit lines,
  over `device.config.transport`; `--transport` is how the apply writes),
  with the same password, asked once for the pull, the check and the apply.
  A device whose pull fails is a failed row and is not checked, and a pull
  that stops (interrupted, a refused password, `--max-failures`) ends the
  run with nothing checked. `--stale` and `--differs` are then applied to
  the records the pull has just written, so `tacctl device config apply
  --scope lab --pull --differs` reviews the devices that differ now; a
  device that no longer does is `skipped ...: pulled, and the fresh pull
  matches what tacctl renders`. Without those two, every device pulled is
  checked. `--pull` goes with `--check`, `--confirmed --yes` and `--hold`, and
  writes nothing to a device that the apply would not.
- **Timing.** `--timing` adds, after the summary, where each device's time
  went over the whole run (the pull of `--pull`, the check and the apply
  added up, a phase the device did not reach left out) and the slowest
  device: `connect`, `login`, `session`, `preflight`, `read`, `load`,
  `check`, `commit`, `verify`, `confirm` and `record`
  ([Device configuration](configuration.md), "Where the time goes"). With `--json` each device's object of a phase has `timings` and the
  summary has `timings.slowest`. Nothing is stored.
- **What an apply proves.** The device is committed under `commit confirmed N` (`config devices apply-confirm-timeout`, default 10), then a second connection logs in as you through the device's own login path, `show system commit` must show tacctl's commit and the device's banner must say a confirmed commit is pending, `show configuration | compare rollback 1` must be the change the check showed, and a read of the planned sections must lack nothing. Only then, with a minute of the window left, the confirming `commit` is typed in the session that committed (no other session ever confirms for it). A proof that fails cancels the commit (`rollback 1` and `commit` in the held session) and the device is `rolled back`; a window that ran short is left to the device's own expiry. On a device with several members (a virtual chassis, two routing engines, a cluster) the members are the blocks `show version` lists (`fpc0:`, `re0:`, `node0:`), and the answers of `commit check` and of the commits must name exactly those, each with its own success; a member that is missing, unexpected or answers otherwise fails the step, and the error names the member and its text. The local (master) member of a virtual chassis answers without a label: its success comes first, the other members follow with their header (`fpc1:`), and on a commit its `commit complete` is the last line, after theirs. It is read as the member the labelled blocks leave out (exactly one member of `show version` may lack a block), and held to rules like the others': its lines are the check (a commit leaves it out or prints it) and, on a confirmed commit only, the note, then `commit complete` last; a member's block is the check (optional on a commit), `commit complete` and, on a confirmed commit only, the note, which every member of a confirmed commit must print; each line once and in that order. A line that is none of these, a label twice and two members without a block fail the step. A virtual chassis of two members whose master prints its own label too (captured from a real chassis of two) is read by its blocks: a label opens a block of lines up to the next label, and the master's lines come in two blocks, its check and the note first and its `commit complete` last, after the other member's block. A member's blocks are joined in the order they appear and its lines held to rules: the check (optional, first), then `commit complete` and, on a confirmed commit only, the note, once each and in either order (the master prints the note before its `commit complete`, the other member after it), and nothing else. Every member of `show version` must be in the answer and end in `commit complete`. A line before the first label (but for the note of two routing engines, below), a member that `show version` did not list, a member without lines or missing, a line twice or none of these, a confirmed commit whose note a member does not print, and a note on the confirming commit fail the step, and the error names the member and the line. Only a chassis of two and two routing engines are read so: in a chassis of three or more in which every member has a label, the answer is read one line per label as before, and an answer refused in that layout says when a label appears twice (no capture of a larger one shows how the blocks fall). The error of a refused answer shows its lines, up to 40, each cut at 120 bytes (200 over NETCONF, and for the reason that names a member), with control characters (C0, DEL and C1), formatting characters (such as the bidirectional overrides) and line separators shown as `?`, so that a layout not seen before shows itself. A chassis of one member answers like a single device: `show version` prints its header (`fpc0:`) and the answers carry no member label, which is read, as is a block labelled with that one member; a block of any other member, or a label twice, fails the step. Two routing engines that commit without `synchronize` answer as a single device does, which is read as before. Two routing engines that commit with `commit synchronize` answer in blocks, and are read as a virtual chassis of two members is (a member's blocks are joined and held to the same rules): on a confirmed commit Junos prints the note once before the first label and then once in each member's block, and splits `re0`'s lines over two blocks (`re0:` opens the first and, after `re1`'s block, the second). That layout is read as a success on both routing engines. The one line before the first label is read only for two routing engines, only when the commit has a note, and only if it is that note, once; the layout read before, the note once standing alone and one line for each label, is still read where the blocks refuse the answer. A member that does not complete or completes twice, a missing, doubled or other note (or a note on the confirming commit), a line that is none of a member's, a member `show version` did not list or the answer lacks, a label with no line, labels of two kinds and any other line before the first label fail the step, as for the other layouts, and the apply is rolled back. Over NETCONF each member is a `routing-engine` element named by its label; a reply of a virtual chassis or a cluster of two or more members that names no member is refused, because nothing proves the other members committed (a confirmed commit rolls back by itself), and the command line transport (the default) can be used; a chassis of one member is read like a single device, with no member element or one named by that member, and another name is refused. The shape of these replies over NETCONF is inferred: no capture of it exists, nor of the commits' replies of a chassis of three or more in which every member has a label on the command line (the shape with an unlabelled master was captured from a real three-member chassis, the shape with a labelled master from a real chassis of two, and the shape of two routing engines that commit with `synchronize` from a real pair). `--hold` adds the one proof a machine cannot make: after the fresh login you log in with one account of each class in another terminal and type `OK`; anything else, or no answer while a minute of the window is left, rolls the change back. A line typed before a device's question is not its answer. `--hold` needs a terminal and is refused with `--json` (exit 2).
- **Pending.** Over the command line and over NETCONF alike a device undoes a confirmed commit only when its window ends (10 minutes by default), not when tacctl's session closes or dies, and any `commit` or `commit check` typed on it confirms the change. A device whose state could not be read after the confirmed commit is therefore reported `PENDING until <time>` (and said in red on standard error): type nothing on it before then. The record says `pending` with the identifier and the window's end from the moment the confirmed commit is typed, so a tacctl killed during the verification leaves a record the next run settles (a record that cannot be written then is said at once in red on standard error, and the transaction goes on); `device config list` and `device show` say it, and the next `apply` or `--check` of that device first reads its commit history, records what happened (`applied`, `rolled-back`) and only then goes on; while the window stands it sends nothing. The history is read whatever words each commit was typed with (`synchronize` on a dual-routing-engine or virtual-chassis device, `and-quit`, `force`, `full`, `prepare`, `at <time>`, `confirmed, rollback in N mins`), and a newest entry that is none of these is refused with its text. Where the history alone does not say (the commit after tacctl's is `by root via other`, the device's own rollback or a commit of the system, or someone else's), the device's rollbacks do: with tacctl's commit at history entry N, `show configuration | compare rollback N` empty is `applied` and `compare rollback N+1` empty is `rolled-back`, both read in one operational session; anything else is `unknown`, never applied, whatever the rendering is now. The settled result is printed above the device's line (`the earlier apply <id> by <user> was rolled back by the device at <time>`; JSON `settled`) and logged (`device config apply settle user= device= id= result=`). If the history can no longer say, the refusal names `device config forget <name>` for after the device was looked at by hand.
- **Re-read at each device's start.** At the start of each device's apply the break-glass hold, the registry entry (name, address, vendor, hostname, port, host keys) and the scope that covers it are read again: a device held, changed or no longer yours since the review fails with the reason, and nothing is sent to it. The shape, the canary, `--confirmed` and the options of a rollout are described above; the shape store, `shapes list` and `shapes seed` are described in "Canary and confirmed".
- **The transport.** A device is reached over the Junos command line or over NETCONF, as `--transport` of the run (or `config devices apply-transport`, default `cli`) says. NETCONF is opt-in: `auto` uses NETCONF for a device whose last read found the service answering and whose login may commit, and otherwise the command line; the line says why when it fell back (`[via cli: NETCONF port closed at the last read]`; a device never read says nothing, the JSON has `via` and `via_reason` always). `cli`, the default, is what 0.2.9 did. `netconf` never falls back: a device that does not answer, or cannot confirm, is `failed`. Over NETCONF the change is loaded under the candidate's lock (a Junos device refuses a confirmed commit in a private session), checked, committed under a confirmed commit and confirmed by the session that made it; a session that ends without confirming leaves the commit pending until its window ends, as over the command line (a failed verification is cancelled at once, `rollback 1` and a commit, while tacctl runs), and the same fresh login proves the device. A candidate that holds another editor's staged change is refused, never committed with the change. A change to the NETCONF service itself (`scope netconf`, `device netconf`) is always made over the command line, because its verification depends on the service; `--transport netconf` refuses it. Its proof, before the confirming commit, is a NETCONF probe on a fresh login: enabling the service must be answered by a hello as you, disabling it must find the hello no longer answered (`port closed` or `no hello`); a probe that cannot tell fails the proof and rolls the change back. A device that answers with something that is not a usable hello fails an enabling change with the reason and the first 120 bytes the device sent (`no hello: the device's hello is not a hello; the device sent "..."`). A device that ends the channel after accepting the subsystem, or sends no hello in time, is one the probe cannot tell about, for a change that disables the service too: the message is `the NETCONF probe could not tell: session closed: the channel closed after the subsystem was accepted` (or `timed out: no hello from the device in time`), cut to 120 bytes, and the proof fails. The line says `[NETCONF verified: hello ok]` or `[NETCONF verified: not answering]` (the JSON's `service_proof`), and the record's NETCONF probe becomes what was proved; a rolled-back change leaves it as it was. The record's `applied.via` and the JSON's `via` say which transport.
- **What it never writes.** `breakglass` (a walkthrough step), `system root-authentication`, `system services` (but for the exact statements of the NETCONF setting, and the delete of a service the system block requires to be absent: `delete system services telnet|ftp|finger|xnm-clear-text|web-management`), `netconf` otherwise, `interfaces`, groups and `apply-groups`, any local user's credentials, the root user, the account that is running it, the login class that account belongs to, and the deletion of a whole hierarchy tacctl renders. The statements are held against the planner's own ownership tables before the first is typed, whatever the flags: a statement outside them stops the device with nothing sent. A statement that a group supplies is never changed; the section that would have to is left out and the review says so. `--section` limits the sections (`aaa`, `roles`, `mgmt-acl`, `snmp`, `system`, `netconf`); `--converge` is not offered: the cleanup is a second reviewed run after the first is verified.
- **Refusals before any login.** A caller below the engineer; root (the login is the invoking user's); a device held for break-glass (the server does not answer it); a device no scope covers or whose scope is not yours; a Cisco device or a WTI unit (a selector leaves them out and counts them; a named one is a failed row). A device that reports another name than the registry's name or hostname is `failed: calls itself '<x>'`, one with another editor's staged or open configuration is `failed: other editors or staged changes`, and an exclusive session someone else holds names the holder.
- **Interrupts, exit and audit.** The first Ctrl-C starts no more devices and lets the running one finish (a transaction is never cut by it); the second cancels: before the commit the candidate is discarded, after it the commit is cancelled where the window allows and otherwise left `PENDING`. Exit status: 0 every device applied, was checked or had no change; 1 a device failed, was rolled back or is pending, the review was not answered, or devices were selected and none was applied or found already applied (`--confirmed --yes` that skipped them all: `Nothing was applied: every device was skipped.`, JSON `"stop":"nothing-applied"`); 2 wrong arguments (`--check --exit-code`: a device needs a change); 130 interrupted. A device whose plan held statements back says so on its own line, after what the line says (`no change; held back, not typed: the prefix list bad: <reason>: 'set policy-options prefix-list bad 192.0.2.1/32'`, or `checked: ...; check ok; held back, not typed: ...` when the rest is typed): what the guards of the `policy-options`, `firewall` and `snmp` blocks did not type (a term, an entry added to or removed from a list, an SNMP client an `add` or an `absent` line names, an entry the device holds deactivated), per filter or list or for the SNMP clients, the reason once and every statement named (a community string as its mark), in the check, the review (a note under the shape) and the apply alike, so a device that has nothing typed is never read as already right. The summary counts them beside the words (`1 no change, 1 with changes held back`; the JSON summary has `held_back`, and each device's object has `held_back` with the `subject`, `why` and `statements`). Holding a change back does not change the exit status: a device that had no change typed is `no change` as before (exit 0). `--json` prints one object per device and phase, then the summary; the review goes to standard error. The audit lines are `device config apply user= device= id= shape= result= duration=` (each check), `device config apply review user= device= shape= answer= mode=` (each device's answer), `user= approved=<n> shapes= canary= mode=` (the approval; `canary=` names the first device of each shape, or `none` with `--no-canary`), `user= device= id= shape= sections= result= commit= until= mode=` (each apply), `device config apply settle user= device= id= result=` (an earlier apply's pending record settled) and `device config shapes seed user= device= shape=`; none holds a value.
- **The records.** `/var/lib/tacctl/device-apply/shapes.json` (0600) holds each shape's elided lines and who confirmed it, `locks/` a lock per device (`another apply is running on <name>`); the `applied` part of the device's record is described under *Records* in [Device configuration](configuration.md). No raw device output and no password is kept anywhere.

## Enrolling a device

`tacctl device enroll <address>... | --discovered` runs the chain from a new
address to its plan in one attended command: the host key, the vendor and the
name, the registration, the pull, the device's own name, the plan and, for a
Junos device, the apply review. It is the engineer's, logs in as you, and
asks its questions device by device. `--discovered` takes the addresses
`device discover` lists.

```
$ tacctl device enroll 192.0.2.10
  192.0.2.10 offers:
    Will pin:  ED25519  SHA256:...
    Also offered, not pinned (unverified):
      RSA      SHA256:...
    On the device: Junos: 'file show /etc/ssh/ssh_host_ed25519_key.pub' (...)
  Compare the key with the console of 192.0.2.10. Type the device name (sw1)
  to accept it and register it, or press Enter to skip the device: sw1
  Register 192.0.2.10 as 'sw1' (juniper, the device says so)? [y/N] y
[INFO] Device 'sw1' registered: 192.0.2.10, juniper.
  Host key pinned (the key you accepted):
    ED25519  SHA256:...
  ...
Password for alice (device login):
  sw1  ok, differs in aaa via netconf
  ...
Run the apply review for sw1 now (the plan is checked on each device, then
each is confirmed on its own)? [y/N] n

Enrolled 1 address(es)
-------------------------------------------------------------
  ADDRESS     NAME  VENDOR   KEY       PULL  PLAN     RESULT
  -----------------------------------------------------------
  192.0.2.10  sw1   juniper  accepted  ok    differs  planned

  192.0.2.10: next: tacctl device config apply sw1
```

- **Refused before any question.** An address registered already (it is
  reached by `device config pull`), one no scope covers, one in a scope you
  are not a member of, one on which break-glass is held, and one that offers
  no ssh host key (a device that answers only the legacy algorithms is found
  and registered `--legacy-ssh`). Each is a row of its own and the run goes
  on.
- **The host key, accepted by its device's name.** Of the keys the address
  offers, the one that will be pinned is the first of ed25519, ECDSA, RSA; it
  is shown with the command that shows it on the device's console (every
  vendor's when the vendor is not known yet), the others as offered and not
  pinned. Compare it with the console and type the device's name: the name
  the device gives itself by SNMP, or, when SNMP gives none, the name to
  register it as (checked as every new name is: lower case, not taken, not
  generic). Enter skips the device; any other answer refuses it, with no
  second try. There is no `--yes`, no answer for several devices and no trust on
  first use. Without a terminal the one way in is `--host-key SHA256:<fp>` for
  one address, the fingerprint read on the console; it pins that key. The
  other keys are pinned after a check of their own with `device hostkey
  <name> accept`.
- **The vendor and the registration.** The vendor the device names by SNMP
  (as `device add` reads it) is taken; when it names none, you are asked
  (`cisco`, `juniper`, `wti` or `other`; Enter skips the device). `other`
  registers the device and ends its chain there: set the vendor with `device
  vendor <name> <vendor>` (or `--from-device`), then pull. One y/N, then the
  device is registered at once through `device add`. The first registration
  takes one snapshot for the whole run. Without a terminal, `--vendor` and
  `--name` give what SNMP does not read (one address); a device left without
  them is skipped with the `device add` line to run.
- **The pull and the device's own name.** After every question, your
  password is asked once and the devices registered with a vendor tacctl
  reads are pulled together. When the name registered was typed or given
  (not read by SNMP), the name the device is configured with replaces it in
  the registry: Junos `system host-name`, IOS `hostname`, a WTI unit's Site
  ID (not a generic one), the first label in lower case. It is a rename of
  tacctl's registry entry only; nothing is written to the device. The name
  registered is kept, and the row says why with the `device rename` line to
  run, when the device's name is taken by a device or an enrolled host, is
  generic, is not a valid name, or a break-glass hold stands on the device.
- **The plan and the apply review.** Each device pulled is planned as
  `device config plan --no-secrets` plans it: the report and the change,
  with each secret a marked line, so the run prints no secret; `device
  config plan <name>` prints the region to paste. For the Junos devices
  whose plan has a change, one question offers the apply review; `y` runs
  `device config apply` for them with the same password, and the review
  asks for each device's name as it always does. A device whose plan has
  no change says `nothing to apply` (`nothing to paste` for another vendor)
  in its row, and no review is offered for it. With `--json`, or without a
  terminal, the run ends at the plan and names the apply to run.
- **What a run leaves.** A device registered stays registered when a later
  stage fails or the run is interrupted; the table's rows say how far each
  went and the line under it each one's next step. Exit status: 0 every
  address went as far as its vendor allows (a declined offer and an `other`
  device included), 1 one was refused, skipped or failed at any stage, 2
  wrong arguments or no terminal, 130 interrupted.
- **Audit.** The command's `cmd start` and `cmd end` (the end line names the
  run's one snapshot), `device enroll hostkey user= addr= device= alg= fp=
  result=accepted|skipped|refused source=confirmed|flag` at `auth.notice` for
  every answer to a key, before the key is pinned, the `device add` line of
  each registration, the pull's and the plan's lines, `device rename from=
  to= reason=device-name` for a name taken over, the apply's lines with
  `mode=attended` when the review runs, and one `device enroll user= addr=
  device= vendor= source=snmp|given|asked result=` per address. With
  `audit.strict`, an acceptance whose line cannot be written refuses that
  device before anything is pinned.

## Onboarding a blank device

`tacctl device onboard <address> --login <local-user>` brings a Junos device that has no TACACS+ or RADIUS server yet, reached with one of its local accounts, under tacctl in one run. It is the engineer's, for an address of one of their own scopes. Any local account may be named, a break-glass account included; only `root` is handled apart (its csh wrapper, below).

```
$ tacctl device onboard 192.0.2.31 --login admin --name sw-lab-5
  192.0.2.31 offers:
    Will pin:  ED25519  SHA256:...
    On the device: Junos: 'file show /etc/ssh/ssh_host_ed25519_key.pub' (...)
  Compare the key with the console of 192.0.2.31. Type the device name
  (sw-lab-5) to accept it and send it the local password of 'admin', or press
  Enter to stop: sw-lab-5
Password of admin on 192.0.2.31 (a local account; asked once, never kept):
  192.0.2.31  Junos 25.4R1  ex4300-48mp  device reports host name sw-lab-5; no TACACS+ or RADIUS
                                         server
[INFO] Device 'sw-lab-5' registered: 192.0.2.31, juniper.
  Host key pinned (the key you accepted):
    ED25519  SHA256:...
  From the device: location "Lab rack 2"
  sw-lab-5  read as local:admin: aaa, roles differ from what tacctl renders
  sw-lab-5  checked: shape ee791d20ded1 (new) (roles, aaa: 17 set, 0 delete); check ok

Shape ee791d20ded1, 1 device (sw-lab-5), first-time plan:
  ...
Apply to sw-lab-5 under commit confirmed 10, as 'admin', kept only after a TACACS+ login as
  alice works and what landed is what the check showed?
  Type the device name to go on: sw-lab-5
Password for alice (device login):
  sw-lab-5  committing as admin, verifying as alice ...
  sw-lab-5  applied (roles,aaa: 17 set, 0 delete) [tacctl-20261013T141201Z-71be]
  The local account 'admin' was not probed: a login would send its password to the TACACS+ server.
```

- **The host key, accepted by the device's name, first.** Of the keys the
  address offers, the one that will be pinned is the first of ed25519,
  ECDSA, RSA; it is shown with the Junos console command that shows it, the
  others as offered and not pinned. Compare it with the console and type the
  device's name before any login: `--name`, else the name the device gives
  itself by SNMP, else the name to register it as (checked as every new
  name is: lower case, not taken, not generic), which is then the name it is
  registered under. Enter, the end of input or any other answer sends
  nothing, with no second try. There is no `--yes` and no trust on first use.
  A device an earlier onboard registered is asked for its registered name
  and nothing new is pinned: its pinned keys are listed, the key is shown
  under `Key to check`, and a key that is not among them refuses the run
  (re-pin it after a check: `device hostkey <name> set <fp>`).
  `--host-key SHA256:<fp>` (the fingerprint read on the device's console)
  answers instead and pins that key. Without a terminal and without
  `--host-key` the run is refused, and without a terminal only `--check`
  runs.
- **Pre-flight as the local account.** Its password is asked once on the terminal and never kept or cached. `show version`, no pending confirmed commit, a login class that may commit, no TACACS+ or RADIUS server (`system tacplus-server`, `radius-server` or `accounting destination tacplus|radius server`, also in a group: a device that has one is reached by the normal flow, `device add`, `device config pull`), and no local account of your own name (a login as you could be that account's, not TACACS+). `--login` may not name your own login, and `--section` must include `aaa`. What the device reports is shown with its control characters replaced.
- **Registration.** The name is the one the key was accepted under; with
  `--host-key` it is `--name`, else the host name the device reports, else
  asked for at the terminal (a generic or taken one). The device is registered
  through `device add` with the key of the first step pinned (the others are
  pinned after a check of their own with `device hostkey <name> accept`); its
  own `snmp location` and `snmp description` fill the registry's empty
  location and description. Its host name is only shown (`device reports host
  name`): it never fills the registry's hostname, which ssh would dial instead
  of the address. A device an earlier onboard registered, and that was never
  read as your own login, is taken again under its name and pinned keys.
- **Read, plan, check.** The read is recorded as a pull made as the local account (`login=local:<account>`); the plan is the ordinary planner's first-time plan, checked on the device with its own `commit check` as `device config apply --check` does. `--check` stops here: the device is registered and nothing is committed. The plan never holds the break-glass accounts, root, the local account, system services or interfaces.
- **Commit as the local account, proven by your login.** After the review (the device's name typed back) your own password is asked (the password cache may answer it). The change is committed as the local account under `commit confirmed`; every session after the commit is your own TACACS+ login: the fresh login, the landed change and the reads of the planned sections. Its `show cli authorization` must name, as the current user, the template user your group's Juniper class renders, with that class; a local account is not a proof. The confirm is typed in the held local session. A fresh login that is refused or is not that template user rolls the change back and leaves the local account as it was. The local account is never tried again after the commit, `root` included: with `authentication-order tacplus` Junos sends a local account's password to the TACACS+ server, so the run says `was not probed` (`--json` has `"probe": "not-probed"`).
- **Audit.** `device onboard hostkey user= addr= device= alg= fp=
  result=accepted|skipped|refused source=confirmed|flag` at `auth.notice`
  for the answer to the key, before the key is used (`device=` is the name
  shown in the question, on a refusal too, or the name typed when it was
  accepted, never a refused text; `-` on a skip; with `audit.strict`, an
  acceptance whose line cannot be written refuses the run before anything is
  sent); `device onboard user= device= approved=1 shape= login=
  mode=attended` at the answer to the review and `device onboard user=
  device= addr= login=local:<account> result=` at the end; never a
  password.

### One read as a local account

`device config pull <name> --login <local-user>` (and `diff --pull`, `plan --pull`) logs in to one registered Junos device with a pinned host key as one of its local accounts instead of you, for a device the server does not answer yet. It is the engineer's (a lower tier is refused by the tier gate), takes one device by name (a list, `--all` or any selector is a usage error) and needs a scope that answers the address; a device on which break-glass is held is refused (release it first), as for every pull. Any local account may be named, a break-glass account included; only `root` is handled apart. The password travels as above: asked on the terminal, sent to the one connection, never stored in or asked of the password cache. `root` is accepted only for a device never read as your own login; its csh is left at once by the remote command `sh -c 'PATH=$PATH:/usr/sbin:/usr/bin:/sbin:/bin; exec cli'`, and it reads over the ssh command line only. The audit line is `device config pull user= device= login=local:<account>`.

## Collecting from addresses nobody registered

`tacctl device collect <address>... | --discovered` reads what an address is before it is registered, with one login. It is the engineer's, for the addresses of their own scopes (`--discovered` leaves out the others), and is for Junos devices; the registry forbids a login without a pinned key, so this is the verb that makes one first. `--discovered` takes the addresses `device discover` lists (the seen cache: unregistered and authenticated; run `device discover` first to refresh it).

```
$ tacctl device collect 192.0.2.31 192.0.2.32 --register

  192.0.2.31 offers:
    Will pin:  ED25519  SHA256:...
    On the device: Junos: 'file show /etc/ssh/ssh_host_ed25519_key.pub' (...)
  Compare the key with the console of 192.0.2.31. Type the device name (sw-lab-5) to accept it
  and send it the password of 'alice' (your tacctl password), or press Enter to skip the
  address: sw-lab-5

  192.0.2.32 offers:
    Will pin:  ED25519  SHA256:...
    On the device: Junos: 'file show /etc/ssh/ssh_host_ed25519_key.pub' (...)
  Compare the key with the console of 192.0.2.32. Type the address (192.0.2.32) to accept it
  and send it the password of 'alice' (your tacctl password), or press Enter to skip the
  address: 192.0.2.32
Password for alice (device login):

Collected from 2 address(es)
------------------------------
  ADDRESS      HOSTNAME  MODEL        RELEASE      AUTH-ORDER        SERVERS    RESULT
  192.0.2.31   sw-lab-5  ex4300-48mp  25.4R1-S2.3  tacplus,password  tacplus:2  collected
  192.0.2.32   -         -            -            -                 -          not-junos

  ADDRESS      EN-CLASS  NETCONF  LO0-FILTER  LEGACY
  192.0.2.31   yes       yes      MGMT-ACL    -
  192.0.2.32   -         -        -           -

  192.0.2.32: not a Junos device (...); the session was closed
  tacctl device add sw-lab-5 192.0.2.31 --vendor juniper

Register 1 device(s), pinning the host key accepted for each: sw-lab-5 (192.0.2.31)? [y/N] y
```

- **Admitted first.** Before anything is scanned or sent, an address a registry entry holds (it is reached by the normal flow, `device config pull`), an address no scope answers, one on which break-glass is held and, for your own login, a caller who is not an active member of the scope are refused, and the run stops: nothing was sent.
- **The host key, accepted address by address.** The host keys are read
  (nothing is authenticated); then, for each address in turn and before any
  login, the one key that will be pinned (the first of ed25519, ECDSA, RSA)
  is shown with the Junos console command that shows it, the others as
  offered and not pinned. Compare it with the console and type the address
  back; with `--register`, the device's name when it gives one by SNMP (its
  sysName in lower case, when it is a name a new device may take: valid,
  not taken by a device or an enrolled host, not generic; else the address
  is asked for, with a line that says why; the name is only the answer, the
  device is registered under the name it reports to `show version`). Enter skips the address and
  any other answer refuses it, with no second try; nothing is sent to it,
  and its row says `skipped` or `refused`. The end of input ends the
  questions (the addresses after it are `not-tried`). There is no `--yes`, no
  answer for several addresses and no trust on first use. `--host-key
  SHA256:<fp>` (read on the device's console) answers for one address and
  pins that key; without a terminal and without `--host-key` the run is
  refused. A device that offers only the legacy algorithms is found by the
  scan and registered `--legacy-ssh`.
- **One login, once per address.** Your own login (your tacctl password; the password cache may answer it) or, with `--login <local-user>`, one local account of the devices for the whole run: its password is asked once on the terminal, never kept or cached, and goes to each address once; `root` is reached through its csh wrapper. The first refusal of the password ends the run (`auth-failed`; the addresses after it are `not-tried`), so a wrong password reaches one address only. A device whose authentication order is `tacplus` only refuses local accounts while the server answers.
- **Nothing else.** In that session `show version` and the pull's read command are typed, and nothing more. An address whose `show version` is not a Junos answer is listed `not-junos`, its session closed and never registered.
- **The table.** One table with the device's own host name, model and release, its `authentication-order`, the number of TACACS+ and RADIUS servers, whether tacctl's engineer class `EN-CLASS` is configured, NETCONF over ssh and the filter applied on `lo0`; `--json` prints one object (the progress goes to standard error; `host_keys` lists only the key accepted, none for a skipped or refused address). Each collected device is followed by the `device add` line it would run; one that reports no name the registry accepts (generic, taken, or the same as another address of the run) says so.
- **`--register`.** After the table, one question; then each device is registered through `device add`, the same code as every registration, with `--vendor juniper`, the key accepted pinned (the login was made against exactly that key; the others offered are shown, not pinned) and `--legacy-ssh` when the handshake needed it. The read is kept as the device's first pull record, as a pull makes it (`login=local:<account>` for a local login), so `device sync` and `device config plan` have one at once; no plain view was read, so a plan says the groups' inheritance was not checked until a pull reads it. `--yes` answers that question (without a terminal it is needed), never a key's. Without `--register` nothing is kept.
- **Audit and exit.** `device collect hostkey user= addr= device= alg= fp=
  result=accepted|skipped|refused source=confirmed|flag` at `auth.notice`
  for every answer to a key, before the key is used (`device=` is the name
  shown in the question, on a refusal too, never the text typed; `-` when
  the answer is the address or the address was skipped), and `device
  collect user= addr=
  login=own|local:<account> result=` per address, never a password or a
  device's text. With `audit.strict`, an acceptance whose line cannot be
  written refuses that address before anything is sent. Exit status: 0
  every address collected, 1 one was skipped, refused, failed or not Junos,
  2 wrong arguments, 130 interrupted.

## Filling the registry from the records

`tacctl device sync <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor>` fills a device's empty `hostname`, `location` and `description` in the registry from what the device said of itself in its last pull record: its `system host-name` (with `domain-name`), `snmp location` and `snmp description`. The `hostname` is filled only when the name resolves, with the system resolver, to the device's registered address and to no other. It is the engineer's, for the devices of their own scopes, reads only Junos records and logs in to nothing (it does look the name up); a device with no pull record is named with the command that makes one (`device config pull`, or `device collect --register`).

```
$ tacctl device sync sw-lab-5
  DEVICE    FIELD        REGISTRY  DEVICE SAYS           ACTION
  sw-lab-5  hostname     -         sw-lab-5.lab.example.net  fill: resolves to the address
  sw-lab-5  location     -         Lab rack 2            fill
  sw-lab-5  description  -         Lab switch five       fill
  ...
  3 field(s) on 1 device(s) would be written. Write them with --apply.
$ tacctl device sync sw-lab-5 --apply
```

- **Preview first.** The table shows, per field, what the registry has, what the device says and the action: `fill` (empty in the registry), `same`, `keep` (set, and different: `--overwrite` replaces it), `replace` (`--overwrite`, with the old value shown), `none` (the device states none) or `refused`. A second table gives the record's facts (login, model, release, serial number), which are the record's and never written to the registry.
- **`--apply`.** After one question (`--yes` answers it; without a terminal it is needed), one registry write under the registry's own lock, with a snapshot first; each field is checked again against the live file, so a value set since the preview is left as it is and said. The file is never re-imported. The name, address, vendor and scope are never touched.
- **What a device reports is checked.** A value with control characters (a newline, a terminal escape), invalid UTF-8, one the registry would not accept from a person (more than 120 characters, a `?` in a location or description) and a host name that is not a DNS name (the device states no `domain-name`: a bare label) are listed `refused` and never written. Text a device reports is shown with control characters as `?` and cut at 64 characters.
- **A host name must resolve to the address.** The registry's `hostname` is where tacctl connects (it is dialled instead of the address, with your password), so a name the device reports is filled only when the system resolver answers it with the registered address and no other. A lookup that fails, an answer without the address and an answer with any other address are listed `refused: does not resolve: not filled`; the hostname stays empty and logins keep using the address. `--overwrite` follows the same rule: it never replaces a hostname with a name that does not resolve to the address (a filled row reads `fill: resolves to the address`). `location` and `description` are not looked up.
- **Audit and exit.** `device sync user= devices= fields=` when fields were written. Exit status: 0, 1 refused, 2 wrong arguments.
