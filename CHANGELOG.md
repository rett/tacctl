# Changelog

All notable changes to tacctl. The README and the manual page describe only the
current behaviour; this file is where history lives.

## 0.2.32 (unreleased)

1. **`tacctl rollback 0.2.31`, the release before this one, is a target.**
   So far this release changes no stored file 0.2.31 reads strictly, so 0.2.31
   reads everything it writes: the rollback converts no file, removes no key
   and no field, takes no snapshot and needs no `--yes`. The Junos blocks that
   0.2.31 added the forms of (an `add snmp community` line and an `absent
   snmp community` line of an `snmp` block, the `policy-options` block with
   its `absent` lines, and the `firewall` block) stay, 0.2.31 has them:
   `rollback 0.2.30` and every older target but 0.2.3 still convert them.
   The file transfer settings of `console.yaml` (`settings.file_transfer`)
   stay, 0.2.31 has them, and so do the limits of the stored reports, the
   chassis `members` of the pull records and every report in the users'
   homes, the PDF ones included, with the marker
   `/var/lib/tacctl/pdf-tools-offered` and the packages `weasyprint` and
   `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.31 and
   this release write the same text. The break-glass firewall, the users'
   email addresses, the SNMPv3 users, the covered staging entries, the server
   name, the timing scale and an emergency lockdown with enrolled hosts, which
   the older targets drop or refuse, stay as well, and so does every user,
   whatever the name. It is refused only while a device's apply is not
   settled. The command ends with `tacctl upgrade --branch 0.2.31` and, having
   nothing to avoid, has no closing note. `rollback 0.2.30` and older behave
   as before, and the lists of "every target but" in the rollback pages and
   the manual page now include 0.2.31. The top-level help,
   `docs/cli/conventions.md`, `docs/install/upgrading.md` (Rolling back, To
   0.2.31), `docs/releasing.md`, the manual page and the completion list the
   new target, and `tacctl rollback` now takes eighteen targets. The note that
   follows a rollback that took a snapshot names this release, 0.2.32, as the
   state the snapshot holds ("Restore it with 0.2.32 only"); the pages that
   said 0.2.31 there now say 0.2.32. The sections of
   `docs/install/upgrading.md` and the entries of the manual page for
   `rollback 0.2.29` and older, which said that the target converts nothing
   (or nothing but one setting), now say that every target older than 0.2.31
   but 0.2.3 also converts the Junos blocks of 0.2.31 when the store has any,
   and point at the paragraph that describes the conversion.

2. **`tacctl device config apply` reads the answer of two routing engines that
   commit with `commit synchronize`.** On a Junos device with two routing
   engines (`re0` and `re1`) the apply read the answer to `commit confirmed`
   as unreadable and rolled the commit back. Junos prints the "commit
   confirmed will be automatically rolled back" note once before the members
   and once in each member's block, and splits `re0`'s lines over two blocks.
   That layout is now read as a success on both routing engines. A member that
   does not complete, a doubled or wrong note, an unknown line or an unlisted
   member still stops the apply and rolls it back. The manual page and
   `docs/devices/planning.md` ("What an apply proves") say what two routing
   engines print and that it is read, and that the one line before the first
   label, which the other layouts refuse, is read for two routing engines when
   it is the note of the commit.

## 0.2.31 (2026-12-17)

1. **`tacctl rollback 0.2.30`, the release before this one, is a target.**
   This release changes no stored file 0.2.30 reads strictly but the forms
   of a Junos block it adds (see item 5), so 0.2.30 reads everything else it writes:
   the rollback converts no other file, removes no key and no field. The file transfer
   settings of `console.yaml` (`settings.file_transfer`) stay, 0.2.30 has them,
   and so do the limits of the stored reports, the chassis `members` of the
   pull records (and the `lists` of their `policy-options` entry, item 7, a key
   0.2.30 ignores) and every report in the users' homes, the PDF ones included,
   with the marker `/var/lib/tacctl/pdf-tools-offered` and the packages
   `weasyprint` and `fonts-dejavu-core`. The per-tier sudoers drop-in is left
   too: 0.2.30 and this release write the same text. The break-glass firewall,
   the users' email addresses, the SNMPv3 users, the covered staging entries,
   the server name, the timing scale and an emergency lockdown with enrolled
   hosts, which the older targets drop or refuse, stay as well, and so does
   every user, whatever the name. It is refused only while a device's apply is
   not settled. The command ends with `tacctl upgrade --branch 0.2.30` and,
   having nothing to avoid, has no closing note. `rollback 0.2.29` and older
   behave as before (`0.2.29` and `0.2.28` still convert nothing, `0.2.27` and
   older still remove the file transfer settings), and the lists of "every
   target but" in the rollback pages and the manual page now include 0.2.30.
   The top-level help, `docs/cli/conventions.md`, `docs/install/upgrading.md`
   (Rolling back, To 0.2.30), `docs/releasing.md`, the manual page and the
   completion list the new target, and `tacctl rollback` now takes seventeen
   targets. The note that follows a rollback that took a snapshot names this
   release, 0.2.31, as the state the snapshot holds ("Restore it with 0.2.31
   only"); the pages that said 0.2.29 there now say 0.2.31.

2. **A Junos plan whose back-out is not kept no longer says there is nothing
   to undo it with.** A plan whose only change is a client of an `snmp`
   block's community (`set snmp community <string> clients <prefix>` in the
   statements, `delete snmp community <string> clients <prefix>` to undo it)
   has a real back-out, and `--backout` prints it, but the copy tacctl keeps
   beside the device's record elides every line that holds a secret, and the
   community string is one, so nothing was left to keep. The note said `the
   back-out of this plan could not be kept for later: plan: there is nothing
   tacctl can type to undo this plan`, which was untrue. It now says `the
   back-out of this plan is not kept: its lines hold a secret and tacctl
   stores none. Print it before the next pull: tacctl device config plan
   <name> --backout`; the text of the plan says the same in its undo line
   (Junos, IOS and WTI), where it used to promise a kept back-out. No secret
   is stored: no stored file holds the community string, as before. When a
   back-out of an earlier pull is kept, the plan removes it and warns
   (`this plan has a back-out that is not kept (its lines hold a secret) and
   removes the kept back-out of the plan from the pull of <time> (UTC), so that
   --backout does not print that plan's for this one`), as it does for a plan
   with no line to type, so that `--backout` prints this plan's and not the
   earlier one's. `docs/devices/planning.md` and the manual page (`device
   config plan`) say so.

3. **The line after a scope change names the plan when no Junos device would
   change.** `tacctl scope block lab cisco set ...` (or any other verb that
   writes what a scope's devices are rendered from) on a scope with only Cisco
   devices said `The configuration of devices in scope lab would change:
   tacctl device config apply --scope lab --check`, which skips every Cisco
   device and checks nothing. The line now names `tacctl device config apply
   --scope <name> --check` only when a Junos device of the scope has a stored
   pull the planner would change, and a superuser is reading; in every other
   case (a scope of Cisco or WTI devices, a Cisco block on a mixed scope whose
   Junos devices agree with their rendering, a caller who is not a superuser)
   it names `tacctl device config plan --scope <name>`. The nudge still reads
   the stored pulls only and plans the scope's devices once each, stopping at
   the first Junos device that would change. `docs/cli/scope.md` and the
   manual page (`scope`) say so.

4. **A Junos `snmp` block can add one client to a community it does not own.**
   `add snmp community <string> clients <prefix> [restrict]` in a scope's or a
   device's Junos `snmp` block states ONE client: the plan types `set snmp
   community <string> clients <prefix>` where the device lacks it and deletes
   nothing of the community, `--converge` removes nothing of it, and the
   management filter's `permit-snmp` term permits an added unrestricted IPv4
   client as it does a `set` one. `set` keeps its meaning (the community is
   owned whole) and a block without an `add` line renders, plans and backs out
   byte for byte as before. `add` takes `clients` only (anything else is an
   error that says what it takes), refuses `/0` as the `policy-options` block
   does, and an `add` and a `set` of one community in one file are an error
   that names both lines. In the layers an `add` over a scope's `set` adds the
   client to the owned set, an `add` over an `add` is the union, and a device's
   `set` replaces the scope's object whole, its `add` lines included. The plan
   holds a line back, names it with the reason and the way out, and goes on
   with the other devices, where the community has no client and no
   `client-list-name` on the device (it is open to every address and the first
   client would shut the other pollers out: state it with `set`, or add the
   client by hand), where it uses a `client-list-name` (add the address to that
   list; a `policy-options` block does it for a prefix list), where the device
   holds the same prefix with the other `restrict` setting or only `restrict`
   clients, where the community has no statement under it or only deactivated
   permit clients (it answers every address, so it is open, not absent), where a
   configuration group supplies the community or a statement of it, where the
   community, the client or the whole snmp hierarchy is deactivated (the plan
   names the deactivate line), and where the
   pull was read with a login that sees secrets masked. A device that lacks the
   community gets it from the line, read-only by the Junos default, with a
   warning in the plan and the review. The back-out deletes exactly the client
   entries the plan added from a community the device had (a comment says to
   look at the remaining clients first) and the whole community when the plan
   created it. Community strings stay secret everywhere (marks in `show`,
   `--effective`, `check`, the plans and the golden files; `--reveal` is
   logged), `adopt` says which communities it leaves because the block only
   adds to them, and `list` and `check` count the owned communities and the ones
   added to apart. The management address recipe in `docs/devices/planning.md`,
   `docs/devices/configuration.md`, `docs/cli/scope.md`, `docs/cli/device.md`
   and the manual page say so.

5. **The rollback converts the Junos blocks 0.2.31 added.** An `add snmp
   community` line of an `snmp` block, the `policy-options` block and the
   `firewall` block are forms
   `tacctl rollback 0.2.30` (and every older target but 0.2.3) cannot leave
   as they are: the older release refuses the names `policy-options` and `firewall` in the
   lists of `tacctl.yaml` (`config validate` reports an error) and the whole
   `snmp` block that holds an `add` line. After the snapshot, the rollback
   takes `policy-options` and `firewall` out of every list (a list left empty
   is removed), moves the `policy-options` and `firewall` files out of the block store, writes each `add`
   line as a `#` comment (never as a `set` line, which would own the community
   and delete its other clients) and moves an `snmp` block that states
   nothing else, with `snmp` out of its list. The original of every converted
   block is kept whole in `/etc/tacctl/blocks-rolled-back` (0600), which no
   release reads; nothing is deleted from a device. The dry run names what stops
   being managed (community strings elided as `<secret:N>`), `--apply` needs
   `--yes`, names the command that puts each block back after the next upgrade
   (`tacctl scope block <scope> juniper set <block> --file <original>`) and is
   idempotent. An `add` line over a community another block states with `set`
   is named in a warning of its own: the older plan would list the client as an
   extra of the community. So is an `absent` line of a device's block (item 9)
   over a client its scope's block states with `set`: the older release reads no
   `absent` line, renders the client for that device again and types it with its
   next plan. Tested against the real 0.2.30 build: its `config
   validate` refuses the state before and reads it after. `docs/install/upgrading.md`
   (Rolling back, To 0.2.30) and the manual page (`rollback`) say so.

6. **A Junos `policy-options` block keeps the entries of the device's own
   prefix lists.** `tacctl scope block <scope> juniper ... policy-options` and
   `tacctl device block <name> ... policy-options` (`list`, `show`, `check`,
   `set`, `remove`, `edit`, `adopt`) hold, for Junos devices only, `set
   policy-options prefix-list <name> <prefix>` lines, so that one address can be
   added to a list on every device of a scope. A name is 1 to 64 letters,
   digits, `-`, `_` and `.`; a prefix is an IPv4 or IPv6 network with its
   length, written the way the device prints it (no host bits set, `/0`
   refused); any other `policy-options` statement is an error that says what
   the block takes, each with its line. `delete policy-options prefix-list
   <name> [<prefix>]` in a device's block says the list or the entry is not
   managed on that device; a block that states an entry and also deletes it
   is an error, and so is a scope's block that states a list and also deletes
   the whole list, while a device's whole-list delete beside its own entries of
   the list leaves the scope's entries of it out and uses these. The device's
   entries are added to the scope's (an exact duplicate is a note). The list names are the owner's own: a block
   holds any number of lists, and no name has a meaning in tacctl. Nothing in
   the block is secret, so `show --reveal` logs no secret read. `adopt` reads
   `show configuration policy-options | display set` (over ssh or NETCONF) and
   takes the prefix-list entries of the device under their own names, naming
   every other statement in one comment line; a login the device refuses the
   hierarchy to is a failed read, not an empty one. An IOS scope or device
   refuses the name before a file or `tacctl.yaml` is touched, and Tab and `?`
   offer it for Junos only. The block is rendered in the walkthrough under a
   comment that names it, with the verify commands that read each list back.
   `docs/devices/configuration.md`, `docs/cli/scope.md`, `docs/cli/device.md`,
   `docs/cli/tunables.md` and the manual page say so.

7. **`device config plan` and `apply` add the entries of a `policy-options`
   block and never remove one.** A Junos device whose scope has the block has a
   `policy-options` section (`--section policy-options` of `plan`, `diff`,
   `apply` and `onboard`; a WTI unit refuses it). Only the lists the block
   names are read: the device's other entries of them are its own (listed, never
   a difference), and its other lists and statements are not in the section. A
   prefix is compared by its canonical text. The plan types each entry the
   device lacks (`set policy-options prefix-list <name> <prefix>`) and
   deletes nothing: `--converge` removes nothing of the section, and `apply`'s
   allow-list holds a `set` of the rendering's own lines (an entry the block
   does not state, a `delete` and any other statement are refused before a
   session opens, on the command line and over NETCONF alike). An entry the
   device holds deactivated is not typed and is named, with the way out; a
   login class that cannot see the hierarchy has the section withheld, and so
   is the section a pull read empty because its own login could not see the
   hierarchy (the pull records whether its login could; a local account's does
   not know, and a section read empty then is planned with a warning that
   names the doubt). A pull
   records which lists it read: a list added to the block after the pull is
   named by `plan`, `diff` and `check --against` and left out of the compare,
   the plan and the back-out until the next pull, and a record that does not
   say counts as having read none. The
   back-out deletes the entries the plan added, one by one and never a whole
   list (a list the plan created may remain, empty, and a comment line of the
   back-out says so). Two devices that lack the same entry have one shape. A list that
   a firewall term with a discard action reads blocks the address added to
   it, so the recipe "Add a management address to every Junos device" in
   `docs/devices/planning.md` starts with the term's action; tacctl attaches no
   filter. The manual page and `docs/devices/planning.md` say so.

8. **A second plan from the same pull no longer prints the first plan's
   back-out as its own.** Every plan with changes keeps its back-out beside the
   record, and a later plan from the same pull kept the earlier one whenever
   its sections were among the earlier plan's, even when its lines were not:
   after a block was edited between two plans (`192.0.2.51/32` added to the
   list the first plan had typed one address into), `--backout` printed the
   first plan's lines for the second, and a plan whose back-out lines all hold
   a secret said "type that command before the next pull" while the command
   printed an earlier plan's. The kept back-out now stands for a later plan of
   the same pull only when it holds every line of that plan's own back-out
   (the lines are compared, not the names of the sections; a line for a
   community or trap group, whose name tacctl does not hold, is never taken for
   an earlier plan's); otherwise the later plan's own back-out replaces it, or,
   when every line of it holds a secret and nothing can be kept, the kept one
   is removed. When the replaced back-out held a line the new one lacks, or was
   of another pull, the report says that the earlier plan's back-out is no
   longer kept and to use the device's own rollback (the earlier wording told
   the reader to print what the plan had just replaced). `docs/devices/planning.md`
   and the manual page say so.

9. **`absent` lines remove one prefix-list entry or one SNMP client from a
   Junos device, with guards against a lock-out.** The `policy-options` block
   takes `absent policy-options prefix-list <name> <prefix>` and the `snmp`
   block takes `absent snmp community <string> clients <prefix>`: the line
   says the entry must not be there, and `device config plan` and `apply`
   delete exactly that entry and nothing else. Nothing is removed otherwise:
   the block stays add-only, `--converge` deletes nothing, `delete` keeps its
   meaning (not managed on this device), the same entry in an `absent` line and
   in a `set` or `add` line of one block is an error, a device block wins over
   the scope block both ways, and an `absent` line never names a whole list or
   community (`block check` says to delete it by hand). The plan refuses a
   removal, device by device and with a reason, while the other devices go on,
   where it would lock people out: a prefix list left with no entry while
   statements of the configuration use it (or have its name as a word, and
   may); a firewall filter applied on the device that is not proved to let the
   traffic that must keep passing through without the entry (the rule is in
   item 10); and the last permit client of an SNMP
   community (a community with none answers every address; a client list the
   community names counts only when it holds an address in force once the plan
   is typed, on the device or by this plan's own line). The traffic is
   the person's login from the address tacctl reaches the device from (tcp to
   ssh, to the registry's port when that is another, to the ports the device's
   own ssh and NETCONF services are set to, and to NETCONF's port
   where the device or the scope uses NETCONF, both the packet that opens the
   connection and those within it) and the answers of each authentication
   server, those of the rendering and those of the device's own configuration
   (tacplus from tcp port 49 or the port stated, radius
   from its udp ports), the mirror image for an output filter. The filters
   are read the way real routing-engine filters are written: protocol and
   next-header, port, source-port and destination-port (numbers, names,
   ranges and the `-except` forms), `tcp-established` and `tcp-initial`, the
   terms in order, `except` by the longest match. A term for another protocol or
   port does not cloud the answer, and a list that only an snmp term reads does
   not hold a removal that cannot affect the login. A plan without `--from`
   checks the servers only and says the
   login was not checked; the plan of an apply, which has the address of its
   connection, never types the removal without it. It holds the
   removal back, naming it and never typing it, when the pull cannot show the
   facts: a list the pull did not read, a section that is not visible, an
   entry a configuration group supplies, a deactivated entry, list or
   hierarchy, a client whose `restrict` flag alone is deactivated, a pull read masked, an empty read that is doubtful, a pull made
   before the line was in the block. The policy-options record now holds the
   references that name a list (a word after `source-prefix-list`,
   `destination-prefix-list`, `prefix-list`, `prefix-list-filter` or
   `client-list-name`; a statement that only has the name as a word is
   recorded cut before it, never with the rest, so no secret is kept), which
   an older record lacks (the plan then says to pull again). The plan types the additions before
   the deletes; the back-out puts the entry back with the flag the pull showed
   (`restrict` included), the kept back-out follows the same rules, and
   community strings stay marks everywhere. `device config plan` and the review
   of `apply` show the removals under a heading of their own with their count,
   `--section policy-options` and `--section snmp` include them, `device config
   diff` shows `+ ... (required absent)` for an entry still on the device, and
   the allow-list of `apply` admits a delete only for exactly the entry the
   rendering requires absent. The shared lock-out function
   (`internal/devconf/filtereval`) is pure and is the one the `firewall` block
   uses. `tacctl rollback 0.2.30` keeps an `absent snmp` line like an `add`
   line (a `#` comment, never a `set`), counts the `absent` lines of the
   policy-options block it moves out and names the clients the older release
   types again (item 5). Replacing an address is: add the new one,
   roll out, verify, then `absent` the old one, roll out, and drop the line once
   no device has it (`tacctl scope block <scope> juniper check <block>
   --against <device>`, `tacctl device config diff --scope <scope>`). The
   manual page, `docs/devices/configuration.md`, `docs/devices/planning.md`,
   `docs/cli/scope.md` and `docs/install/upgrading.md` say so.

10. **A Junos `firewall` block adds and changes terms of the owner's own
    filters, under a lock-out guard.** `tacctl scope block <scope> juniper ...
    firewall` and `tacctl device block <name> ... firewall` state, for Junos
    devices only, terms of filters (`set firewall family inet|inet6 filter
    <filter> term <term> from ...` and `then ...`, with `insert ... before|after
    term <other>` for the place of a new term). Any other statement, and every
    `interfaces` statement, is an error: tacctl never attaches or detaches a
    filter, and no statement, flag or plan line does (the owner attaches by
    hand, device by device). `device config plan|diff|apply --section firewall`
    takes the section alone. The plan types a term the device lacks, and only
    when the block states where it stands and that place exists on the device
    (otherwise it is withheld, with the reason, since a term typed at the end
    would stand behind the catch-all); a changed terminating action is the delete
    of the old one (in any form, `reject tcp-reset` too) and the set of the new
    one in one commit; a term holds one `count` and one `policer` (two of either
    in one term are an error, a device's block replaces the scope's), so another
    name replaces the device's, which the plan says in a warning and the back-out
    undoes (checked on a vMX with Junos 14.1R1.10 in a lab); a term of the device with a match the block does not
    state keeps it, named in a warning (narrower than the block reads); a filter
    the device lacks is created whole, with the warning that it filters nothing
    until it is attached. The `insert` lines may stand in any order, and
    `0.0.0.0/0` and `::/0` are taken in a term (a prefix list refuses them).
    Everything else of the device's filters is kept and listed, and `--converge`
    deletes nothing of it. In one commit the prefix list entries come first,
    then the terms, then the `insert` lines; a term that reads a list the device
    does not hold and the plan does not create is withheld. The lock-out guard
    types a change of a filter that is applied only when it is proved not to
    stop the login of `--from` (ssh and NETCONF) or the TACACS+ and RADIUS
    answers, and withholds it with the reason when it is not. The filters and
    lists as the pull recorded them are judged against what the whole plan
    leaves, in every place (`lo0`, a management port, `irb`, a data interface,
    an `input-list`, a filter nested in another, a statement or a group that
    names the filter). A change is proved harmless when it can only widen what
    the filter accepts (new terms that state `accept`, an entry added to a list
    that only accepting terms read, one taken from a list that only discarding
    terms read), when the traffic certainly does not match what changes, when
    the filter certainly accepts it afterwards, or, for the answers of a
    server only, when it certainly did not before and the filter alone decides.
    Never for the login: a filter on `lo0` or a management port that alone
    decides and does not accept the login from `--from` (or from the address
    an apply connects from) means the device sees the login from another
    address (a NAT, a VPN, a container), so the plan warns, judges the login
    for any address, holds back what is not proved for every address and says
    to plan with `--from <the address the device sees>`. What tacctl cannot tell counts against
    the change: a match it does not model, the device's own address, a filter of
    a family it does not evaluate, the interfaces of a device whose login is not
    shown them. Two changes that are harmless alone and cut the login off
    together are held together, one that stands in the way alone is held alone,
    and a term that would read a list nothing creates any longer goes with it.
    An entry or list deactivated on the device counts as absent. A filter the
    device writes in the older form (`firewall filter <name>`) is read and not
    changed, one that is applied and not shown by the read is never created, and
    a term that uses a policer the device does not have is withheld. It warns
    for a new term after a catch-all, for a filter attached nowhere, for ssh
    accepted from every address and where the read does not show which
    authentication servers the device uses, and `apply` without the address of
    the login withholds the change of an attached filter unless it can only
    widen. A filter the block names and the pull did not read is held back as
    unread (pull again), never taken for missing and created whole. The back-out
    deletes the terms the plan created, puts back the replaced action and the
    order of the other terms; a filter created whole goes with one delete, after
    a comment line that says to look first (it takes every term added since, and
    the commit fails while the filter is attached). `apply` allows exactly the lines of the rendering
    and the one delete of a terminating action it replaces, on the command line
    and over NETCONF. `tacctl rollback 0.2.30` moves the `firewall` files out of
    the store like the `policy-options` ones (item 5). Left for a later release:
    `absent firewall` lines, moving a term that already stands on the device,
    and `block adopt firewall` (refused with a message). Tested on filters of
    terms by protocol and port, icmp, established, a catch-all and an
    `input-list`, both transports, with a test for every guard that fails
    without it. The manual page, `docs/devices/configuration.md`,
    `docs/devices/planning.md`, `docs/cli/scope.md`, `docs/cli/device.md` and
    `docs/install/upgrading.md` say so.

11. **A prefix list entry that a plan adds is checked against the filters that
    read the list, with the rest of the plan.** An address added to a list that a `then discard` or
    `then reject` term of an attached filter reads can cut off the login of the
    person applying the plan or the answers of an authentication server.
    `device config plan` and `apply` judge the addition by the rule of item 10,
    with every other change of the plan to the filter
    and its lists (the entries removed by `absent` lines, the terms of the
    `firewall` block, a second list), and withhold the entry with the
    reason when it is not proved harmless, or when the login of the read is not
    shown the filters. An entry of a list that only accepting terms read is always
    typed; a pull recorded before the
    lists were followed to their filters types the entry in a plan with a warning that
    says to pull again (an apply plans from its own read and holds the entry
    back without that), and a list used by more statements than a pull
    records is not added to, in a plan or an apply. A list no filter reads is
    added as before. `device config apply` now passes the record of the
    filters its own read made to the planner, so the section `firewall` is
    planned in an apply and not left out as if no filter was recorded. The
    manual page and `docs/devices/configuration.md` say so.

12. **`device config apply` says what the lock-out guards held back.** A
    device whose block was held back in whole printed `no change`, and one
    held back in part said nothing of the rest. The line of the device now
    names it, after what the line says (`no change; held back, not typed:
    ...`, `checked: ...; check ok; held back, not typed: ...`), for the
    removals, the entries added to a list (one the device holds deactivated
    included), the SNMP clients an `add` line states (`held back, not typed: the
    SNMP clients: community with no client (its first client would shut out
    every other address): 'set snmp community <secret:1> clients ...'`) and the
    terms of a filter alike: per filter or list, the reason once and each
    statement named, a community string as its mark, in the check, the review
    and the apply. The summary counts the devices with something
    held back beside their words (`1 no change, 1 with changes held back`),
    and the JSON has `held_back` in the summary and in each device's object.
    The exit status is what it was: a held-back change is no failure. A line
    that was `no change; removal not typed (<reason>): <entry>` is now
    `no change; held back, not typed: the prefix list <name>: <reason>:
    'delete policy-options prefix-list <name> <entry>'`. `device config plan`
    says why a term is not typed on its item (`Not typed: <reason>`, not "cannot
    change") and warns per filter, and its JSON has `held_back`, also without any
    of the new blocks: for a person whose login class cannot see `snmp` (or the
    part of `system` a block states) it holds the statements `withheld` lists,
    with the class and the missing permission as the reason. The manual
    page, `docs/devices/configuration.md` and `docs/devices/planning.md` say so.

13. **A Junos device with its whole `snmp` hierarchy deactivated no longer reads
    as consistent.** Where tacctl renders SNMP for a device (the scope's
    community or an `snmp` block, of any kind) and the device has the statements
    and one `deactivate snmp` over them, nothing of it is in force, but `device
    config pull`, `diff` and `list` said `ok` and `plan` said `CONSISTENT`: only a
    deactivated community or leaf was seen. The section now `differs` (also in
    `list --differs`, `diff --exit-code` and the JSON), and the plan names the line (`'snmp'
    is deactivated on the device, so tacctl's statement is not live: type
    'activate snmp' yourself`). No line is typed for it, the shapes are the same,
    and a device whose scope renders no SNMP reads as before.
    `docs/devices/configuration.md` and the manual page say so.
14. **`--blocks` of `device config diff`, `plan` and `apply` syncs only the
    statements of the configuration blocks.** A device that differs from what
    tacctl renders in its AAA, its roles or its structured SNMP settings, and
    lacks a statement of a scope's or a device's block, gets the block
    statement alone: `--blocks` compares, plans, guards and proves only what a
    block states, in every section that has one (`snmp`, `system`,
    `policy-options`, `firewall` for Junos; `snmp` and `system` for Cisco),
    including the entries a block requires `absent`, the clients its `add`
    lines state and the inserts of a `firewall` block. What else tacctl
    renders (`aaa`, `roles`, `mgmt-acl`, tacctl's own SNMP community, client
    list, v3 users, location, contact and description) is neither planned nor
    proved. The selection is made on the comparison, before the lock-out
    guards, the allow-list, the shape and the back-out, so they see exactly
    the statements that are typed, and what a guard holds back is said as
    without `--blocks`. A device that differs elsewhere stays different: the
    reports, the read-back after an apply's commit and its proofs judge the
    block statements alone, and the lines say `blocks only: N other
    differences left` (`no change; blocks only: N other differences left` for
    a device whose blocks are right, also when it has no `snmp` statement at
    all and no block states one; the JSON has `blocks_only` and
    `other_differences`). `--section` narrows the selection and must name a
    section with a block (exit 2 otherwise); `--differs` with it selects the
    devices whose blocks differ, and keeps a device whose block the pull has
    not read whole (a block set, a list or a filter added after the pull, a
    hierarchy its login could not see: the plan says to pull), and with
    `apply --pull` a device left out says `pulled, and the blocks of the fresh
    pull match what tacctl renders`; it is refused with `--converge` and
    `--backout` and for a WTI unit. A community a block owns whole still loses
    what the block does not state, with the same warning. The management
    filter's `permit-snmp` term carries the clients of an SNMP block too and
    is not a block statement: on a device that has that filter, when the term
    would change and the plan types something of SNMP, the plan warns and
    names `--section mgmt-acl` (never on a device with its own filters only,
    nor on a plan that changes nothing of SNMP). On every Junos plan, with or without `--blocks`,
    an SNMP client of the rendering or of a block that the device will have
    after the plan is a warning that names the client and a filter of the
    device on `lo0` or a management port (found by the device's own
    attachments, never by a name) when the filter certainly accepted udp port
    161 from it and would not certainly after the plan, or when the plan adds
    the client and the filter does not certainly accept it; a client prefix
    is accepted only when every address of it is, and nothing is held back
    for SNMP. The shape
    of a blocks-only change is the hash of its own lines, and the back-out kept
    from the plan says it covers the blocks only (`blocks: yes` in the kept
    file, a line 0.2.30 reads past: the rollback to 0.2.30 converts nothing).
    Cisco: `diff` and `plan` work, `apply` stays refused. The line that says
    what the devices need after a block is set, edited, adopted or removed now
    names `apply --check --blocks` (Junos) or `plan --blocks` (Cisco). The
    manual page, `docs/cli/device.md` and `docs/devices/planning.md` ("Roll
    out only the blocks") say so.
15. **A page of best practices for the management access of a Junos device.**
    `docs/devices/junos-management-access.md` says, for the `policy-options`,
    `firewall` and `snmp` blocks, what to state and why: one list for each
    purpose with the tacctl server in the managers' list, the order of a
    filter of the routing engine and a last term that counts, logs and
    discards, a protocol and a port in every accept term, what a loopback
    filter must not cut and how to find where a filter is attached, tacctl's
    own management filter against your own, SNMP read-only with a client list
    that agrees with the filter, the rollout (pull, `plan --blocks`,
    `apply --blocks --check`, one device first, `--confirmed`, `commit
    confirmed`, what the fresh login proves), what the lock-out guard types and
    holds back as undecided, and a checklist. It shows one whole recipe, the poller network of
    many devices, block by block and command by command. tacctl still
    attaches no filter: attaching one is a step of yours, on each device. The
    names of lists, filters and terms are free: no page, check or template
    reads a meaning into a name. The commented examples that `edit` opens a
    new `policy-options`, `firewall` or `snmp` block with follow the same
    advice (several lists, a term with a protocol and a port, a last term
    that discards, SNMP clients from a list). The terms for VRRP and BFD read
    a list of the neighbours, and the BFD one names udp and the control port
    (the echo and multihop ports are left out, and the page says so). A test
    checks every block of the page with `block check`, and a bats test runs
    its recipe, with `--blocks`, on a fake device and writes the outputs the
    page shows. The manual page, `docs/devices/README.md`,
    `docs/devices/junos.md`, `docs/devices/configuration.md` and
    `docs/security/management-acl.md` say so. What the lock-out guard and
    `--blocks` do was checked on a vMX with Junos 14.1R1.10 in a lab, by a
    real run of tacctl (the pull over NETCONF, `device config plan --blocks
    --from`, `apply --blocks --check` and `apply --blocks` under `commit
    confirmed 10`, with the check of the fresh login and the confirm): on a
    filter of one term that accepts from a source prefix list, applied on
    `lo0` by hand, an entry of a list, a second list and a new accepting term
    placed with `insert ... after term` were typed and committed exactly; the
    first client of a community without clients was held back; an `absent`
    entry of another address was typed and committed; the entry of the
    login's own address was held back; a wrong `--from` held both removals
    back, with the warning that the device sees the login from another
    address. Still not checked on a device: the BFD and VRRP terms and ports,
    whether a filter on `lo0` covers the management port on every platform,
    the permission bits of the login classes, and NETCONF and the command line
    on releases other than 14.1 (`docs/devices/junos-management-access.md`,
    What was checked, has the detail).
16. **A device whose last pull has not read a block of its scope is no longer
    `ok`.** `--differs` and `--stale` of `device config pull`, `diff`, `plan`
    and `apply`, `device config list`, `device list --differs` and the config
    report said `ok` (and left the device out) for a device whose pull
    predates a block: a Junos `system`, `policy-options` or `firewall` block set
    after the pull, a prefix list or a firewall filter the block gained since,
    or a `policy-options` hierarchy its login could not see, so the plan said
    to pull and no command selected the device. The device now `differs`, in
    every reader alike (one rule in the code, the one `--differs --blocks`
    already had), and the detail says why: `policy-options (not read)`, or
    `(not visible)` for a hierarchy the login of the pull could not see
    (`--json`: `unread_in`, a map of section to `not read` or `not visible`,
    the section also in `differs_in`). A pull settles `not read`; `not
    visible` needs a pull by a login that sees the hierarchy, so `apply --pull
    --differs` does not count it as a difference after its own pull (it would
    select the device for ever) and does not call it a match: the device is
    listed as `could not be compared` after the pull. A device whose scope has
    no such block reads as before. The CONFIG column of `device list` without
    `--differs` is still the pull's record, as it was. `docs/devices/configuration.md`,
    `docs/cli/device.md` and the manual page say so.
17. **tacctl's own management filter name is reserved in a `firewall` block.**
    A Junos `firewall` block that stated terms of a filter named like the
    management filter tacctl renders (`MGMT-ACL`, or the name `tacctl scope
    mgmt-acl <scope> juniper-name` or `tacctl config mgmt-acl juniper-name`
    gives) passed `block check` and `set`, and then every pull of the scope's
    devices failed (`cannot build the expected configuration ...`) once the
    scope had a permit list. `scope block ... check`, `set` and `edit`, and
    their `device block` forms, now refuse it (`the firewall block names the
    filter MGMT-ACL, which is the management filter tacctl renders for scope
    'lab' ...`), permit list or not, and `scope mgmt-acl <scope> juniper-name`
    and `config mgmt-acl juniper-name` refuse a name a `firewall` block of the
    scope (the scopes with no name of their own, for the global one) or of one
    of its devices already states terms of, and change nothing. A store that
    already has such a block no longer makes its devices unpullable: while
    the management filter is rendered, the block's statements of that filter
    are left out of the walkthrough, the managed sections and every plan, the
    block's other filters are planned as before, the plan warns and names the
    filter, and `block list` says `names the management filter, left out of
    every plan`. The firewall template, `docs/devices/junos-management-access.md`
    (section 5), `docs/devices/configuration.md`, `docs/cli/scope.md`,
    `docs/cli/config.md`, `docs/security/management-acl.md` and the manual
    page say so.
18. **The example of a new `snmp` block names its strings `change-me-...`
    again.** The commented example `edit` opens a new Junos `snmp` block with
    had its names changed to `example-ro`, `example-other` and
    `example-traps`, strings that someone may uncomment as they are and so give
    every device of the scope a community string that is in the documentation.
    The names are `change-me-community`, `change-me-other-community` and
    `change-me-traps` again, with the advice kept (the community reads the
    client list `snmp-pollers`, the list the `policy-options` example states and
    the filter's SNMP term reads), and the template says to replace them.
    `block check` does not refuse a string that starts with `change-me`: no
    check of a placeholder exists for a community string, and the example of
    every template has to pass the check uncommented. `docs/cli/scope.md` and
    the manual page say so.
19. **A `firewall` block no longer types a line that changes nothing, or a
    policer beside a three-color policer.** Where the block states
    `from source-address 192.0.2.0/24` and the device's term has
    `from source-address 192.0.2.0/24 except`, the plan typed a `set` that
    changes nothing on the device (a set of a match does not take the flag
    off). The line is held back with the reason and typed nowhere; the block
    states the match with `except`, or the device's entry is deleted by hand.
    Where the device's term has a `three-color-policer` action, a `then
    policer <name>` of the block is held back too, with the reason: a term
    takes one of the two (on a vMX with Junos 14.1R1.10 in a lab a
    `three-color-policer` replaced a `policer`), and the plan still types
    neither. A `set` of a match on a term that has it with `except` changes
    nothing, as the same vMX showed in its candidate configuration with
    `show | compare`. `docs/devices/configuration.md` and the manual page say
    so.

## 0.2.30 (2026-11-10)

1. **`tacctl rollback 0.2.29`, the release before this one, is a target.**
   This release changed no stored file 0.2.29 reads strictly (the check of the
   name of a new user, item 2, writes no new form of a file, and the
   documentation moved), so 0.2.29 reads everything it writes: the rollback
   converts no file, removes no key and no field, takes no snapshot and needs
   no `--yes`. The file transfer settings of `console.yaml`
   (`settings.file_transfer`) stay, 0.2.29 has them, and so do the limits of
   the stored reports (`reports.max_size` and `reports.max_count` in
   `tacctl.yaml`, and a user's own `reports_max_size` and `reports_max_count`
   in `store.yaml`), the chassis `members` of the pull records and every
   report in the users' homes, the PDF ones included, with the marker
   `/var/lib/tacctl/pdf-tools-offered` and the packages `weasyprint` and
   `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.29 and
   this release write the same text. The break-glass firewall, the users'
   email addresses, the SNMPv3 users, the covered staging entries, the server
   name, the timing scale and an emergency lockdown with enrolled hosts,
   which the older targets drop or refuse, stay as well, and so does every
   user, whatever the name. It is refused only while a device's apply is not
   settled. The command ends with `tacctl upgrade --branch 0.2.29` and,
   having nothing to avoid, has no closing note. `rollback 0.2.28` and older
   behave as before (`0.2.28` still converts nothing, `0.2.27` and older
   still remove the file transfer settings), and the lists of "every target
   but" in the rollback pages and the manual page now include 0.2.29. The
   top-level help, `docs/cli/conventions.md`, `docs/install/upgrading.md`
   (Rolling back, To 0.2.29), `docs/releasing.md`, the manual page and the
   completion list the new target, and `tacctl rollback` now takes sixteen
   targets. The note that follows a rollback that took a snapshot names this
   release, 0.2.30, as the state the snapshot holds ("Restore it with 0.2.30
   only").

2. **A new user name starts with a lower-case letter.** Every new user gets a
   Linux account, on this server and on the enrolled hosts, and a name that
   starts with a digit or `-` is no account name, so `user add` and the new
   name of `user rename` now refuse a first character that is not a letter, a
   to z (a digit and `-`, which no Linux account name starts with, and `_`,
   which Linux would take, are refused so that every new name is an account
   name everywhere): `Username '1alice' must start with a letter (a to z):
   every new user gets a Linux account, and a name that starts with a digit or
   '-' is no account name (a new name does not start with '_' either).`, exit
   status 1, nothing changed. A new name is
   now a lower-case letter, then lower-case letters, digits, `_` and `-`, at
   most 32 characters. The checks run in a fixed order and the first that
   fails is the answer (`names.CheckNewUsername`): the shape (no period), the
   reserved names, upper case, the length, the first character. A name with
   upper case is told its lower-case spelling (`Names are lower case: use
   'alice'.`) only when that spelling passes every other check, so the
   suggestion is always a name the command takes; for `1Alice`, `_Alice`,
   `Root`, `Tacquito` or `Alice` followed by 41 characters the answer is the
   first check the lower-case spelling fails, said with the name as typed and
   with the lower case among what to fix (`Username '1Alice' must be lower
   case and start with a letter (a to z): ...`). Only a new name is checked:
   a user that exists as `9dave`, `_svc` or `-x` keeps working and is shown,
   changed, renamed away, removed, restored and carried by the upgrade as
   before. `config validate` warns, under `Names:`, of an existing user
   whose name starts with a digit or `-` (no Linux account, here or on a host)
   and names `tacctl user rename <name> <new-name>`; a name that starts with
   `_` has an account and gets no warning, unless it is also longer than 32
   characters, when the warning gives the letter rule next to the length so
   that the replacement is not refused in turn. A user stored as `-x` is
   reached by the verbs as a bare word (`tacctl user show -x`); `--` is not
   an end-of-options marker of the user verbs. `config validate --fix-names`
   offers the rename to the lower-case spelling of a name with upper case only
   when that spelling would pass all the rules of a new name: for `1Alice`,
   `_Alice`, `Root` or `Alice` followed by 41 characters it offers nothing,
   and the user gets exactly one warning, which names the rename to a name of
   your choice and says what else is wrong with the name (`--fix-names`
   counts nothing as not offered or failed for it and exits 0). The rollback
   to 0.2.29 (item 1) leaves every user as it is. `docs/cli/user.md`
   (`user add`, `user rename`, A new name starts with a letter),
   `docs/cli/config.md`, `docs/install/upgrading.md` and the manual page say
   so.

3. **What a home on an NFS `root_squash` export does to the two commands
   that write as root is documented and tested.** `config render --dry-run`
   and `config linux script|remove-script` check the path as root, so a home
   that others may not search is refused by the check
   (`cannot be resolved (Permission denied)`), and in one that others may
   search they write nothing and say `Permission denied`, with the path.
   Tests pin both, and `docs/cli/conventions.md` and the manual page say to
   write the file on the local disk of the host and copy it to the home as
   yourself.

4. **The three commands that write as you work in a root-squashed home that
   others cannot search, and a path that cannot be resolved is not told to
   be spelled differently.** `device config plan --out|--out-dir`,
   `device reports export --out` and `device support-bundle` write as the
   person who ran `sudo`, but their check of the path (inside the home, links
   resolved) ran as root: on an NFS home with `root_squash` that others may
   not search (0700, 0750) root could not look at the path and the check
   refused it, `cannot be resolved (Permission denied)`, although the write,
   as you, would work. The check now runs as you for these three, and the
   other rules are unchanged. `config render --dry-run` and
   `config linux script|remove-script` write as root and still check as root
   (item 3). A refusal that says `cannot be resolved (<cause>)` (permission
   denied, a link that leads nowhere) now gives the cause and the path and no
   longer ends with `tacctl does not expand ~ or variables; name a path inside
   your home, relative to the current directory`, which is about the
   spelling of the path and stays on the other refusals (an empty path, a
   NUL, a `$` or backtick, a `~`, a path outside the home).
   `docs/cli/conventions.md` and the manual page (`device config plan`) say so.

5. **A file uploaded with `scp -p` is created with its mode.** The `scp` of
   OpenSSH 9 or later sends the permissions together with the times in the
   request that opens the file (twelve bytes of attributes), and the console
   read only a block of four bytes, because the library that speaks SFTP does
   not say which attributes a request holds: the file was created 0644 (0600
   after the umask, 077) and got its mode only from the permissions that
   follow the data. The console now reads the attribute flags of the open
   request itself, before the library sees it, so the permissions are found
   whatever else the request carries (the times, a size, an owner), and a
   size is never read as a mode. A new file is created with the permission
   bits asked for, reduced by the umask as before: a script asked at 0755 is
   0700 from the start, and an upload of `scp -p` that is interrupted leaves
   that mode and not 0600. A request without permissions, or that asks for no
   permission bit, still gives 0644 (0600), a file that exists keeps its
   mode, and the mode and the times the client sets at the end are applied as
   given, as before. The page of the console (`docs/cli/console.md`, file
   transfer) and the manual page say so.

## 0.2.29 (2026-11-09)

1. **A file uploaded through the console keeps the owner's execute bit.** The
   console's file transfer gave every new file the mode 0644 and ignored the
   mode in the request that opens it, so a script copied with the `scp` of
   OpenSSH 9 or later (which speaks SFTP and sends the permissions in that
   request) lost its execute bit. A new file now gets the mode the client
   asks for in the open request when the request carries a block of four
   bytes, read as the permissions alone (the library does not say which
   attributes a request holds; four bytes is what the OpenSSH `sftp` and
   `scp` send): the permission bits only (set-user-ID, set-group-ID and
   sticky are ignored), reduced by the umask of the console, 077. The
   owner's bits survive and the group and other bits go: a script asked at
   0755 is 0700, a file asked at 0644 is 0600. A request without
   permissions, or that asks for no permission bits (the mode 0, with or
   without file type bits; a block of four bytes of zero is also what a
   request with no attributes but the extended ones looks like), still gives
   0644, 0600 after the umask. A file that already exists keeps its mode, and a download changes nothing. A file asked at a
   mode without the owner's write bit (0444, or 0555, which `scp` sends for
   a read-only source) is created writable by its owner and gets the mode
   asked for, reduced by the umask, when the client closes the handle:
   without `-p`, `scp` ends an upload by setting the size of the file, which
   the kernel refuses on a file its owner cannot write, so the mode comes
   last. A change of the permissions before the close, by the client or by
   anything else (a `chmod` in a shell, another session), is kept: the close
   gives the mode back only to a file that still has the mode the open gave
   it. An upload of a read-only source that is interrupted ends read-only
   (0400, say), since the session ends by closing the handle, and resuming it
   with `put -a` or `reput` is refused with permission denied, as it is by
   the OpenSSH server. A request that carries other attributes
   together with the permissions (the times that `scp -p` sends) is read as
   carrying none, and such a file gets 0644, 0600 after the umask, as before;
   `scp -p` then sets the permissions and the times of the file after the
   upload, which are applied as given, with no umask, so a script ends with
   the mode of its source, 0755. A new directory is not affected: the
   library does not deliver the mode of a request to make a directory, so it
   is 0755, 0700 after the umask, whatever the client asks, and a client
   that wants another mode sets it afterwards. `docs/cli/console.md` and the
   manual page say so.

2. **`tacctl rollback 0.2.28`, the release before this one, is a target.**
   This release changed no stored file 0.2.28 reads strictly: no change of
   0.2.29 writes a stored file in a form 0.2.28 does not read, so 0.2.28 reads
   everything it writes: the rollback
   converts no file, removes no key and no field, takes no snapshot and needs
   no `--yes`. The file transfer settings of `console.yaml`
   (`settings.file_transfer`) stay, 0.2.28 has them, and so do the limits of
   the stored reports (`reports.max_size` and `reports.max_count` in
   `tacctl.yaml`, and a user's own `reports_max_size` and `reports_max_count`
   in `store.yaml`), the chassis `members` of the pull records and every
   report in the users' homes, the PDF ones included, with the marker
   `/var/lib/tacctl/pdf-tools-offered` and the packages `weasyprint` and
   `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.28 and
   this release write the same text. The break-glass firewall, the users'
   email addresses, the SNMPv3 users, the covered staging entries, the server
   name, the timing scale and an emergency lockdown with enrolled hosts,
   which the older targets drop or refuse, stay as well. It is refused only
   while a device's apply is not settled. The command ends with `tacctl
   upgrade --branch 0.2.28` and, having nothing to avoid, has no closing note.
   `rollback 0.2.27` and older behave as before (they still remove the file
   transfer settings), and the lists of "every target but" in the rollback
   pages and the manual page now include 0.2.28. The top-level help,
   `docs/cli/conventions.md`, `docs/install/upgrading.md` (Rolling back, To
   0.2.28), `docs/releasing.md`, the manual page and the completion list the
   new target, and `tacctl rollback` now takes fifteen targets. The note that
   follows a rollback that took a snapshot names this release, 0.2.29, as the
   state the snapshot holds ("Restore it with 0.2.29 only").

3. **A new user name is at most 32 characters.** A Linux account name is at
   most 32 characters, but `user add` took any length, so a longer name became
   a tacctl user that has no account on the tacctl server or on a host.
   `user add` and the new name of `user rename` now refuse a name of more
   than 32 characters, change nothing and exit 1, with
   `Username 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' is 33 characters; a user name
   is at most 32 (the longest a Linux account name can be).` (the name is
   given in full). A name of exactly 32 is accepted. Only the creation
   paths check it: a user that exists with a longer name keeps working (it is
   shown, changed, renamed away to a shorter name and removed as before) and
   `backup restore` and `tacctl upgrade` carry it unchanged; `store import`
   loads it as it is too, with one line (`1 user name(s) are longer than 32
   characters and are loaded as they are; new names are at most 32, and such
   a user has no Linux account (tacctl config validate lists them).`), as it
   says for names with upper case. `docs/cli/user.md`, `docs/install/upgrading.md` and the
   manual page say so; they no longer say that every user has an account.

4. **`config validate` warns of a user whose name is longer than 32
   characters.** Item 3 keeps such a user (from an earlier release) working,
   but it has no Linux account, here or on a host, so it gets none at a
   sync. It is a `Names:` warning now, as a name with upper case is, with the
   rename that fixes it: `the user 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' has a
   name of 33 characters; new user names are at most 32, and this user has no
   Linux account, here or on a host (tacctl user rename
   aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa <new-name>)`. It is a warning, never an
   error, and `config validate --json` has it under the section `names`;
   `--fix-names` does not offer it, since there is no name to propose. A
   user whose name is also in upper case gets this one warning, not a second
   one that proposes the lower-case spelling (also over 32 characters, so
   `user rename` would refuse it): it reads `has a name of 40 characters and
   has upper case letters; new user names are at most 32 and lower case, and
   this user has no Linux account, here or on a host`, and `--fix-names`
   offers nothing for the user and exits as for a store with no fixable
   names. The superuser's view only. `docs/cli/config.md` and the manual page say so.

5. **`tacctl ssh <device> --login <local-user>` logs in as one of the device's
   own accounts.** In the tacctl console the words after `--` are the remote
   command and ssh's `-l admin` is refused, and while break-glass is held on a
   device only its local accounts work, so a person had no way to open a
   session as `admin` from the console. `tacctl ssh <name|address> --login
   <local-user> [-p <port>] [-X|-Y] [-g] [-L|-R|-D <spec>]... [-- <ssh args>]`
   (and `tacctl device ssh`, the same command) now runs ssh as you, as
   before, with `-l <local-user>` in place of your name. It is for
   registered devices of any vendor; an enrolled host is refused in one
   sentence (hosts are reached as you) and nothing is started. The device must
   have a pinned host key: without one the line is refused and names
   `tacctl device hostkey <name> accept`, because a local password goes only
   to a device whose key was verified; with one, ssh checks the key strictly
   against the pin, exactly as for a plain session. It needs the engineer tier
   or above, as the other `--login` verbs do (a lower tier gets
   `'tacctl device ssh --login' is not permitted for the <tier> tier.`), and
   the device must be in one of your scopes, as for every ssh. The name is
   letters, digits, `.`, `_` and `-`. The device asks for the account's
   password at its own prompt: tacctl never asks for it, caches it or stores
   it, and the password cache of the shell and the console is not used for the
   line (it is not asked, filled or told to forget, not even when ssh ends with
   status 255, and the shell gives the line no token). The session's
   `ssh user= device= addr=` and `ssh end` lines carry `login=<local-user>`
   (after the device and address fields; `from=` and `console=` follow) and
   have no `password=` field; a plain session's lines are unchanged. The
   warning for a device with break-glass held says `you log in as its local
   account '<local-user>'` and the session goes on. Help (`tacctl ssh -h`,
   `tacctl device` and `help device`, which now list `--login <local-user>`
   under `ssh` as they list its other options), the tier lines of `ssh` and
   `device ssh` in the manual page (a session as you is every tier's,
   `--login` needs the engineer tier), the completion (a `--login` flag with no candidates, as for
   the other `--login` verbs), the manual page, `docs/cli/console.md`,
   `docs/cli/conventions.md`, `docs/cli/device.md`,
   `docs/cli/shell.md`, `docs/devices/connecting.md`,
   `docs/devices/walkthroughs.md` and `docs/devices/break-glass.md` describe it.

## 0.2.28 (2026-11-09)

1. **A support bundle from a Cisco IOS device no longer starts the identity
   lines with the tail of the command.** Item 9 of 0.2.27 dropped the echo
   of a command longer than the terminal is wide, but only when the first
   line of the answer was the start of the command. On a Cisco 2811 the
   `show running-config | include ^(hostname|ip domain|clock
   timezone|snmp-server location|snmp-server contact)` file began with the
   line `$clock timezone|snmp-server location|snmp-server contact)` (the `$`
   is where the device cut its display) and then the `hostname` line: the
   start of the echo was not a line of its own, so only the tail reached
   the check, which wanted the start. The tail is dropped as well now: a
   first line of `$` and pieces of the command, the last of which ends the
   command, is the echo, whether or not the start of the echo stands before it.
   Nothing else is dropped: a line with text that is not in the command, a
   tail that does not end the command, and an output line that begins with
   `$` stay. `docs/devices/support-bundle.md` and the manual page say so.

2. **`tacctl rollback 0.2.27`, the release before this one, is a target.** It
   converts nothing but the file transfer settings of `console.yaml` (item 3).
   This release changed no other stored file 0.2.27 reads strictly (how the
   answer of a Cisco IOS device to a long command is read, and the
   documentation, are all that moved), so 0.2.27 reads everything else it
   writes: with those settings unset the rollback removes no key and no field,
   takes no snapshot and needs no `--yes`. The limits of the stored reports (`reports.max_size` and
   `reports.max_count` in `tacctl.yaml`, and a user's own `reports_max_size`
   and `reports_max_count` in `store.yaml`) stay, 0.2.27 has them, and so do
   the chassis `members` of the pull records and every report in the users'
   homes, the PDF ones included, which 0.2.27 reads, and the marker
   `/var/lib/tacctl/pdf-tools-offered` with the packages `weasyprint` and
   `fonts-dejavu-core`. The per-tier sudoers drop-in is left too: 0.2.27 and
   this release write the same text. The break-glass firewall, the users'
   email addresses, the SNMPv3 users, the covered staging entries, the server
   name, the timing scale and an emergency lockdown with enrolled hosts,
   which the older targets drop or refuse, stay as well. It is refused only
   while a device's apply is not settled. The command ends with `tacctl
   upgrade --branch 0.2.27` and, having nothing to avoid, has no closing note
   unless it removed the file transfer settings (item 3).
   `rollback 0.2.26` and older behave as before, and the lists of "every target
   but" in the rollback pages and the manual page now include 0.2.27. The
   top-level help, `docs/cli/conventions.md`, `docs/install/upgrading.md`
   (Rolling back, To 0.2.27), `docs/releasing.md`, the manual page and the
   completion list the new target, and `tacctl rollback` now takes fourteen
   targets. The note that follows a rollback that took a snapshot names this
   release, 0.2.28, as the state the snapshot holds ("Restore it with 0.2.28
   only").

3. **File transfer through the console: its settings, off by default.** The
   console is to get a built-in file transfer, and a superuser decides who
   has it. `tacctl console file-transfer <tier> enable|disable` opens it to a
   tier and `tacctl console file-transfer user <name> enable|disable|clear`
   to one user, over the tier's setting in both directions, as `console
   system-shell` does: an enable lasts only while the user stays in the tier
   it was set for (a move to another tier leaves it listed as stale), a
   disable holds in any tier, `clear` returns the user to the tier's setting,
   and `user rename` and `user remove` move or drop a user's settings. It is
   off for every tier but the superuser tier, which always has it and cannot
   be disabled; unlike the system shell and forwarding the engineer tier is
   not closed to it, because a transfer reaches the user's home only, and a
   caller with no tier never has it. `console file-transfer quota` is the
   bytes the whole home may hold, 256M for the readonly, operator and
   engineer tiers and none for the superuser tier until it is set
   (`quota <tier> <size>|unlimited|default`, `quota user <name>
   <size>|unlimited|clear`), and `console file-transfer rate` is the bytes a
   second a transfer may go at, off by default (`rate <tier> <size>|off`,
   `rate user <name> <size>|off|clear`). A size is a number of bytes or a
   number with `K`, `M`, `G` or `T` (powers of 1024, `512K`, `256M`, `2G`),
   printed back in the largest unit that holds it exactly; zero, a negative
   number, a fraction, an overflow and more than `1T` are refused, and a
   user's value wins over the tier's. With no argument, `console
   file-transfer`, `quota` and `rate` list the tiers and the users with a
   setting of their own, and `console show` lists each tier's state, quota and
   rate and each user's next to the system shell. The settings are
   `settings.file_transfer` in `console.yaml` (written only when something in
   it is not the built-in setting), apply from the next console login, are
   logged as `console set key=file-transfer` at `auth.notice`, and reach the
   console through `tacctl _console-policy` (`file_transfer=yes ft_quota=
   ft_rate=` for a caller who has it). The settings decide who may transfer
   files, and the console's file transfer (item 4) reads them. Setting them is the
   superuser's, and so are the read forms: the verb has no row in the tier
   table, so every form of `console file-transfer` is refused below the
   superuser tier, while `console show`, which the operator tier and up can
   run, lists every user's state, quota and rate. 0.2.27 and
   every older release reject the key (their reader answers `settings:
   unknown key 'file_transfer'`, the console falls back to its defaults and
   writes fail), so every `tacctl rollback` target removes it with the
   snapshot of `--apply`, keeps every other setting, needs no `--yes` and
   ends with a note on what to avoid until the older release is installed.
   `docs/cli/console.md`, `docs/security/login-console.md`, `docs/cli/user.md`,
   `docs/security/audit.md`, `docs/install/upgrading.md` (Rolling back, To
   0.2.27) and the manual page say so.

4. **The console serves SFTP to the accounts that have file transfer.** The
   sftp subsystem, which sshd's `ForceCommand` hands to the console as the
   `-c` string `/usr/lib/openssh/sftp-server` or `internal-sftp`, is no longer
   refused for everyone: for an account that item 3's settings give file
   transfer, the console serves the protocol itself on standard input and
   output, as the logged-in user (no change of privilege). The user's home
   directory, as the account database names it and never `$HOME`, is the root:
   `/` is the home, `..` does not leave it, `.ssh` is not listed and every
   request for it is refused, no symbolic link is followed, and neither a
   symbolic link nor a hard link can be created through the console. A file
   that already has more than one name (a hard link made outside SFTP)
   cannot be opened, downloaded or written, and its mode and times cannot be
   changed (refused, reason `link`); it can still be listed, renamed and
   removed. Setting the mode of a directory without the owner's read and
   search bits is refused. The size of a regular file can be set (cut, or
   extended with zeros), which is what `scp` does after an upload to give the
   file its final size; it counts against the quota like a write, and a request
   that also asks for a new owner is refused whole. A new directory gets the
   mode the client asks for and a new file 0644, both reduced by the console's
   umask, 077; the set-user-ID, set-group-ID and sticky bits are ignored.
   Changing a mode or times goes through `/proc/self/fd`, so file transfer
   needs `/proc` mounted. A listing comes in the order of the file system,
   not sorted (the OpenSSH `sftp` client sorts what its `ls` prints itself),
   and a session has at most 256 files and listings open at once (reason
   `too-many-open-files`). `sftp` and the `scp` of OpenSSH 9 or later (which
   uses SFTP) work; `scp -O`, `rsync`, programs and shell words stay refused,
   with a text that no longer says file transfer is unavailable: `the tacctl
   console does not run programs or shell commands; file transfer is SFTP only
   (sftp, scp of OpenSSH 9 or later)`. The quota (the bytes the home may hold:
   the sizes of its regular files, each inode once, never directories, links
   or inodes; the reports and support bundles of the user are included)
   refuses a write that would go over it; an upload refused part way leaves
   what was written before in the home (the client does not remove it), and
   the OpenSSH `sftp` and `scp` show only `Failure` for it, the reason
   (`reason=quota`) being in the console's audit log. It is measured per session, so N
   sessions at once can reach about N times the quota; a deleted file that a
   handle still holds stays counted until the handle is closed; and a
   directory of the home that the session cannot read or search (for example
   one owned by root with mode 0700) makes the home count as full, so every
   upload that grows it is refused with `disk quota exceeded` until the
   directory is readable. The rate (bytes a second, reads and writes
   together, a burst of one second) slows the session. For an account without
   file transfer the subsystem is refused with status 126 and `file transfer is
   not enabled for this account; an administrator can switch it on (tacctl
   console file-transfer)`, which `sftp` and `scp` show only as `Connection
   closed` (sshd shows no error text of a subsystem; the audit log has
   `reason=file-transfer`); a session held to a required password change, or
   one whose policy cannot be read (a user who is no superuser), and a missing
   home are refused with a text of their own. The console's idle timeout does
   not apply to a transfer: it lasts as long as the connection, ends with
   status 0 when the client closes it, and a protocol error ends it with
   status 1 and one line on standard error; nothing but protocol is written
   to standard output. A transfer is in the console's own log under the tag
   `tacctl-console`: `console sftp start` (the tier, the home, the quota and the
   rate in effect), `console sftp upload|download|delete|rename|mkdir|setstat`
   (each with `tier=`, like the refusals), `console sftp DENY ... reason=` for a
   refused request of any kind (`.ssh`, `outside-the-home`, `symlink`, `link`,
   `quota`, `unsupported`, `bad-path`, `too-many-open-files`; a refused
   `readlink` or `realpath` too) at `auth.warning`, `console sftp end` (the
   bytes up and down, the requests, the refusals), and `mode=sftp` and
   `reason=sftp` on the session's start and end lines; the successful `stat`,
   listing, `readlink` and `realpath` are not logged. The subsystem refused is
   `console DENY ... reason=file-transfer|password-change|policy|home|stream
   subsystem=sftp`. A path is a file name, so unlike a refused command it is
   logged, but as a double-quoted string with control characters, quotes,
   backslashes and bytes that are not UTF-8 escaped, cut at 200 bytes of the
   escaped text, so that no name forges a field or a line and `logger` keeps
   the whole line (the error text does not repeat the path). If `logger`
   cannot write a line, the warning `The audit line was not written (logger:
   <reason>); the command continues.` can appear on standard error during a
   transfer and the transfer goes on, unaudited. sshd starts the subsystem only if its configuration defines
   `Subsystem sftp ...`, which a `Match` block cannot: `console file-transfer`
   with no argument and the server section of `console show` now print `sshd
   sftp subsystem: <program>` or `none` (from `sshd -T`) and warn in red when
   file transfer is on for a tier other than the superuser tier, or for a user,
   and sshd defines none. The reading of `console file-transfer` is the
   superuser's only (item 3 said the operator tier and up could read it: the
   verb has no row for them in the tier table); every user's state, quota and
   rate are in `console show`, which the operator tier and up can run.
   `docs/cli/console.md` (File transfer), `docs/security/login-console.md`,
   `docs/security/audit.md`, `docs/devices/reports.md`, `docs/cli/device.md`
   and the manual page say so.

## 0.2.27 (2026-11-09)

1. **A read-only user's device reports no longer hold what `device show`
   hides from them.** `device show` and `device list` show the model, serial
   number and release of a device, and its chassis members, from the operator
   tier up, but `device reports generate` put them in the `inventory`,
   `members` and `software` reports of a read-only user. The reports follow the
   same rule now: below the operator tier the `model`, `serial` and `release`
   of the `inventory` and `software` rows are empty (`-` in text, an empty cell
   in CSV, an empty string in JSON), the `members` count of `inventory` is `-`
   (`0` in JSON) and the `members` report has no rows. The name, address,
   vendor, scope, location, description and the `pulled` date stay, as
   `device show` shows them to every tier, and the `config` report is as it
   was. The operator tier and up see what they saw. A report a read-only user
   made with 0.2.26 keeps what it holds.

2. **A superuser's `device reports prune` of other users' reports writes its
   audit line before it reads their directories.** Item 7 of 0.2.26 said every
   access to another user's reports is audited before anything is read or
   changed, but `prune --user <name>` and `--all-users` listed every directory
   first and wrote the line afterwards, and only for a user with something to
   prune. The line is now written for each other user whose directory the run
   reads, before it is read and also when none of that user's reports is old
   enough, and with `--all-users` every line is written before the first
   directory is read, so under `audit.strict` a line that cannot be written
   refuses the whole run before any directory of another user is read. The
   line no longer carries the number of reports, which is not known before the
   read: `device reports access verb=prune owner=bob report=* by=alice`
   (`prune-dry-run` for `--dry-run`), as `list` writes `report=*`. The
   superuser's own reports write no access line, as before.

3. **The reader of `show switch` accepts a row whose H/W version column is
   blank.** A row such as `4  Member 0000.0000.0000  1            Provisioned`
   was dropped silently, because the reader wanted a word between the priority
   and the state; the member is now read, with the state `Provisioned` and no
   version, and shows in the chassis members of `device show` and in the
   members report. Rows with a version are read as before. This says what the
   reader accepts, not which devices print such a row.

4. **Two notes of the upgrade and the rollback say what they do.** When
   `tacctl upgrade` renames a user whose name has a period and `linux-uids`
   already has a line for the new name, it reused the text of `user rename`
   (the account is removed on hosts and the new name created with another
   UID), which is false for a name that never had an account. Nothing in the
   ledger changes in that case, and the warning now says so: `'alice_smith'
   already has UID 80007 in linux-uids, so the line of 'alice.smith' (UID
   80001) is not moved: 'alice_smith' keeps UID 80007 and the line of
   'alice.smith' stays in the file as it is`. The note that ends `tacctl
   rollback 0.2.25` and `0.2.24` after a snapshot said that the older
   release's restore refuses a `tacctl.yaml` with a key it does not know, also
   when only a user's own report limit (a field of the store) was removed. It
   now names what the restore refuses for what was removed: a `tacctl.yaml`
   with a key it does not know (the settings), a `store.yaml` with a field it
   does not know (a user's own limit), or both.

5. **The reports page no longer says every user has an account on the
   server.** It said the directory of the reports is the home of the user's
   Linux account, "which every tacctl user has", but a user whose name has upper
   case letters or is longer than 32 characters (a user name, not a Linux
   account name) has none, and neither has a user no sync has given an account
   yet. The page and the manual page now say what `device reports` does for
   such a user: `generate` refuses and stores nothing (`the user 'Carol' has no
   account on this server`), `--stdout` still prints the report, and
   `tacctl user rename` gives the user a name that can be an account.

6. **`tacctl rollback 0.2.26`, the release before this one, is a target.**
   This release changed no stored file 0.2.26 reads strictly (what the
   `show switch` reader accepts, what the reports of a user below the operator
   tier hold, the audit line of a prune of other users' reports, the wording of
   two notes and the documentation are all that moved), so 0.2.26 reads
   everything it writes: the rollback converts no file, removes no key and no
   field, takes no snapshot and needs no `--yes`. The limits of the stored
   reports (`reports.max_size` and `reports.max_count` in `tacctl.yaml`, and a
   user's own `reports_max_size` and `reports_max_count` in `store.yaml`) stay,
   0.2.26 has them, and so do the chassis `members` of the pull records and
   every report in the users' homes, which 0.2.26 reads. The per-tier sudoers
   drop-in is left too: 0.2.26 and this release write the same text. The
   break-glass firewall, the users' email addresses, the SNMPv3 users, the
   covered staging entries, the server name, the timing scale and an emergency
   lockdown with enrolled hosts, which the older targets drop or refuse, stay
   as well. It is refused only while a device's apply is not settled. The
   command ends with `tacctl upgrade --branch 0.2.26` and, having nothing to
   avoid, has no closing note. `rollback 0.2.25` and older keep removing the
   limits as before, and the lists of "every target but" in the rollback pages
   and the manual page now include 0.2.26. The top-level help, `docs/cli/conventions.md`,
   `docs/install/upgrading.md` (Rolling back, To 0.2.26), `docs/releasing.md`,
   the manual page and the completion list the new target, and `tacctl
   rollback` now takes thirteen targets. The note that follows a rollback that
   took a snapshot names this release, 0.2.27, as the state the snapshot holds
   ("Restore it with 0.2.27 only").

7. **The files tacctl writes at a path you name go inside your home only, and
   `device support-bundle --out` names a bundle, not a path.**
   `tacctl device support-bundle sw1 --out ~/x` made a
   directory literally named `~` in the current directory when the `~` reached
   tacctl unexpanded (a quoted argument, a script), because tacctl took the
   path as given. `--out` is now a name: a letter or digit, then letters,
   digits, `.`, `_` or `-`, at most 64 characters; anything else (a `/`, `..`,
   a leading dot, `~`, `$`) is refused with exit status 2 and a sentence that
   says the rule, before anything is asked or written. The bundle is
   `support-bundles/<name>` and its private map `support-bundles/<name>.map`,
   in the home of the person who ran `sudo` (else of the user running tacctl),
   taken from the account database and never from `$HOME`; the
   `support-bundles` folder is created with mode 0700 when it is missing, and
   one that is a link leading out of the home is refused. Without `--out` the
   name is `<device>-<UTC YYYYMMDD-HHMMSS>` (it was `support-bundle-<UTC
   time>` in the current directory). A name that exists, or whose `.map`
   exists, is refused as before, the files are still written as the caller and
   never replace anything, and the success lines print the full paths. The
   audit line is unchanged.

   The other options that name a file or directory to write follow one rule:
   `device config plan --out` and `--out-dir`, `device reports export --out`,
   `config render --dry-run --out`, and `config linux script` and
   `remove-script --output` (`-o`). tacctl never expands `~` or variables, and
   the path must be inside the home of the person who ran `sudo` (else of the
   user running tacctl, from the account database, never `$HOME`). An empty
   path, a NUL, a first component that starts with `~`, a `$` or a backtick,
   the home itself, and a path that after `..` and the symbolic links of its
   existing part is not strictly inside the home are refused with one
   sentence (`tacctl does not expand ~ or variables; name a path inside your
   home, relative to the current directory`), before a device is read, a
   report is opened or a script is made, and nothing is written; `plan` and
   `reports export` end with exit status 2, the others with 1. Before, these
   options took any path the caller could write, `~` included, and so
   `--output /dev/stdout` and a directory outside the home such as `/var/tmp`
   are refused now (the default file name of the two scripts, in the current
   directory, is not a path you named and is unchanged). Relative paths are
   taken from the current directory. A home directory of `/` (an account
   whose home is the root directory) is refused, since every path is inside it.
   The files keep the protections they had, which differ by command.
   `device config plan`, `device reports export` and `device support-bundle`
   write as the caller: new files only, a link never followed, replaced only by
   `--force` where that option exists. `config render --dry-run` writes as
   root, as before: the new or empty directory it names and everything in it
   are root-owned (0700, 0600), and the files are now written through a handle
   on that directory, so a link planted in it after the emptiness check cannot
   send a root write elsewhere. `config linux script` and `remove-script` make
   the file as root (0600; 0644 for the removal script) and hand it to the
   person who ran `sudo`, and, as before, replace a file of that name without
   `--force`; after the write they no longer follow a link swapped in at the
   name (`lchown`, and the mode set on the open file). `--output` naming an
   existing directory, or a link to one, is refused (`--output '<path>' names a
   directory, name a file.`) and nothing is written: it used to write the
   script inside it as `tmp.XXXXXXXXXX` (the removal script as
   `client-remove.sh`) and hand the directory itself to the caller. Without
   `--output` the two scripts are `tacctl-linux-<scope>.sh` and
   `tacctl-linux-remove.sh` in the current directory, a name that is not
   checked (the help said "in your home"). The audit fields `out=` of
   `device config plan` and `file=` of the `secret-export` record of the script
   now hold the resolved absolute path, not the path as typed. The pages of
   every command, the conventions page, the manual page, the help and
   `tests/README.md` (the `TACCTL_TEST_HOME` knob of the bats suite) say so.

8. **`tacctl device reports generate --format pdf` writes the report as a PDF.**
   The format sits beside `text`, `csv` and `json` and sets the extension
   `.pdf`. The document is letter landscape: a title block (the type, when the
   report was made, the filters, the date of the oldest datum), then the table
   in 8 pt DejaVu Sans with the header row repeated on each page, light
   stripes, no row split across two pages and a page counter. It is made from
   the report itself (not from the text file) as one HTML document with every
   cell escaped and no link, image, script, style sheet or font reference, and
   turned into a PDF by `weasyprint` (`sudo apt-get install -y weasyprint
   fonts-dejavu-core`). The tool is found in `/usr/bin`, `/usr/local/bin` or
   `/opt/weasyprint/bin` and nowhere else (not in the caller's `PATH`), and
   only if it, what a link of it leads to and every directory above are owned
   by root and not writable by the group or by others (otherwise `weasyprint at
   <path> is not owned by root or is writable by others: not used`), and
   when tacctl runs as root through `sudo` it runs the tool as the person who
   ran `sudo` (as root only in a root session that has no `sudo` caller, with
   the home of root), with an environment of `PATH`, `LANG`, `HOME`,
   `XDG_CACHE_HOME` (`~/.cache`) and `PYTHONNOUSERSITE=1` only, 120 seconds
   and 64 MiB of output at the most (a tool that runs over is stopped with
   every process it started). A PDF that cannot be written to standard output
   (a full disk, a closed pipe) is an error with exit status 1, for `generate
   --stdout` and `export`. Without
   the tool the command refuses first, before it reads a device or writes a
   file (`PDF reports need weasyprint, which is not installed here. Install it:
   sudo apt-get install -y weasyprint fonts-dejavu-core`, exit 1); a tool that
   fails, makes no PDF or runs over a limit gives an error with the first five
   lines of its own, and nothing is written. A PDF is binary: `--stdout` refuses
   at a terminal and writes the bytes when it is redirected. The `.meta` file is
   JSON as before and says `"format": "pdf"`. The other verbs treat a PDF like
   any report, by the extension its metadata names, and never print binary to
   a terminal: `export` to standard output refuses at a terminal (`PDF is
   binary: use --out FILE or redirect`) and writes the bytes as they are when
   it is redirected (for a superuser's `export <user>/<report>` too, which
   cleans the lines of a text report but not the bytes of a PDF that never
   reach a terminal), `show --content` prints `binary PDF, <n> bytes: use
   export` in place of the first 200 lines, and `list`, `rename`, `remove`,
   `prune`, the per-user and superuser listings, the completion of names and
   the access audit lines work on `.pdf` files as on the others. A file you
   put in the directory that ends in `.pdf` is binary as well. A long
   unbroken value (a word of more than 24 characters) gets a zero-width space
   (U+200B) after every 24 characters so that it can wrap, so copying such a
   value out of the PDF can carry invisible characters. A file counts
   as a PDF only by its name ending in `.pdf` (its metadata file saying `pdf`
   is not enough, the owner writes that too) and, for a superuser's
   `export <user>/<report>`, only if it also starts with `%PDF-`; anything else
   is cleaned as text. With `--stdout`, in every format, the notices `No
   device matches: the report has no rows.` and `No device to read: ...` go to
   standard error like the pull's output, so that standard output holds the
   report only (they were printed before it).

   `tacctl upgrade` offers the tools, last, once the upgrade is done: on a
   Debian or Ubuntu system (`apt-get` and `dpkg-query` are there) where
   `weasyprint` or `fonts-dejavu-core` is not installed, it asks at a terminal
   `tacctl can write device reports as PDF. Install weasyprint and
   fonts-dejavu-core now? [y/N]` (the default is no) and, on `y` or `yes` (in
   any case), installs the
   missing ones as the other packages are installed (noninteractive, with the
   `apt-get update` retry); a failure is a warning with the command and never
   fails the upgrade. A no is remembered in the marker
   `/var/lib/tacctl/pdf-tools-offered`, so that it is not asked at every
   upgrade; delete the file to be asked again. Without a terminal nothing is
   asked or installed and the upgrade prints `sudo apt-get install -y
   weasyprint fonts-dejavu-core`. `install` does not offer them, `uninstall`
   removes the marker and a rollback leaves it.

9. **`device support-bundle` keeps model names, object identifiers and the
   layout of every answer, keeps the public names of vendors, and replaces
   every serial number.** Captures of real devices showed what the scrubber
   got wrong. It took model names for serial numbers (`PID: CSR1000V` lost its
   model and `DESCR: "Cisco CSR1000V Chassis"` became `Cisco SN000001
   Chassis`), it missed serial numbers that have no serial shape, it rewrote
   `sysObjectID.0: 1.3.6.1.4.1.2636.1.1.1.2.165` as pieces of example IPv4
   addresses, it replaced the vendors' own host names, it moved the columns of
   a table, a sysDescr came out garbled, and a command the IOS terminal echoed
   in several lines left them at the top of its file
   (`07-identity-lines.txt`). Now: the values after `PID:` (up to two blanks,
   a comma, `VID:` or `SN:`) and `VID:`, the quoted `DESCR:` strings of `show
   inventory`, the model of the `Model:` line of Junos, the model of the
   `cisco <model> (...) processor` and `Cisco IOS Software, <model> Software`
   lines of IOS `show version` and every model name the files of the bundle
   state are kept, in all the files, the model itself and never the rest of
   its line (the serial after a model is replaced, and a quoted `NAME:` is not
   exempt). The serial numbers are replaced by their field, whatever their
   length, case or digits, and the same real serial is the same example in
   every file: the `SN:` value of `show inventory`, `Hw Serial#:` in a
   description, `Processor board ID`, `System serial number`, the generic
   `Serial number:` field and the Junos `Serial ID` of a routing engine (the
   value runs to the next blank, comma or quote and ends at its last letter or
   digit, so `(serial: abc12345)` keeps its parenthesis), and the serial cell
   of every row of `show chassis hardware` (the transceiver, PIC and power
   supply rows included) and of Junos `show virtual-chassis`, cut at the
   column its header gives. In that column any word with a letter or digit is
   a serial, whatever its length, case or digits, except the status words
   (`Prsnt`, `NotPrsnt`, `Unprvsnd`, `Absent`, `Present`, `Inactive`,
   `Online`, `Offline`, `Master`, `Backup`, `Linecard`, `Spare`, `Empty`, in
   any case). A table ends at a blank line, a line of one word and a colon, or
   a prompt line that begins with `{`, and not at a row with nothing in or
   after the serial column (`Midplane`, a member without a serial). A
   tab-separated row has its serial at the header's column when it has as many
   cells as the header, and by shape (the one cell that is a word with a
   digit, or the one after the part number) when it has fewer or its
   description holds two blanks; a cell with a hyphen (`650-114384`,
   `NON-JNPR`, `EX4300-48T`) is a part number or a model, never a serial. An
   empty or `BUILTIN` cell and the Description column stay, and only that
   column escapes the serial shape. An object identifier (a dotted run that
   begins `1.3.6.1.`) is never an address, the digits around any other address
   (`10.20.30.40.179`) do not make it one. The bare domain of cisco.com,
   juniper.net, hpe.com, hp.com, gnu.org, fsf.org, openssl.org, ietf.org or
   kernel.org, with one of the labels `www`, `tools`, `ftp`, `cdn`, `software`
   or `support` in front of it, and the example.* names, are kept, but a mail
   address (a vendor's too), a customer's name under those domains and any
   name under a learned domain are replaced. The parent domain of every host
   name that is replaced is learned as the owner's, so once `acme-corp.hpe.com`
   is replaced, `hpe.com` and `www.hpe.com` are replaced in every file of the
   bundle, and the files are looked at until nothing new is learned; a public
   label is never replaced as a word of its own (`www` and `Technical
   Support:` stay). When a replacement is shorter or longer than the text it
   replaces and blanks follow, the blanks are added or taken away so the
   columns after it stay where the device printed them. The sysDescr garble
   was the learn step: an empty `sysLocation.0:`, `sysContact.0:` or
   `snmp-server contact` line took the next line as its value and replaced all
   of it by an example; the patterns for the hostname, domain, location and
   contact lines stay on their line now. A Cisco session also drops the echo
   of a command longer than the terminal is wide (the device scrolls it over
   lines that start with `$`), so the `show running-config | include
   ^(hostname|...)` file starts with the device's answer. Release strings such
   as `12.4(15)SW4` and `16.07.01` were never read as addresses and still are
   not. `docs/devices/support-bundle.md` and the manual page say what is
   replaced and what stays.

## 0.2.26 (2026-11-06)

1. **The break-glass firewall line of `tacctl upgrade` and `install` is one
   short sentence.** It read `Break-glass firewall: the table inet tacctl is
   loaded (reject on tcp/49, no address held); tacctl-breakglass-firewall.service
   loads it at boot.` and, with an address held, `Break-glass firewall:
   192.0.2.10 refused on tcp/49 (reject); tacctl-breakglass-firewall.service
   loads the table at boot.` It now reads `Break-glass firewall: loaded (reject
   on tcp/49), no address held.` and `Break-glass firewall: 192.0.2.10 refused
   on tcp/49 (reject).` The boot unit is described in the break-glass pages,
   and `status` still shows its state.

2. **`tacctl upgrade` renames a user whose name has a period.** 0.2.20 and
   0.2.21 allowed periods in a user name; a name is letters, digits, `_` and
   `-` since 0.2.22, because a period cannot be part of a Linux account name,
   and the upgrade refused while one was stored. It now renames every such
   user, replacing each period with `_` (`alice.smith` becomes `alice_smith`),
   with everything that follows a user name: the store record (group, scopes,
   email, flags and limits), the user's line in `linux-uids` and the user's
   settings in `console.yaml` (the system shell, the password cache and the
   ignored override of the `users` mapping). A snapshot is taken first and
   named in the output (`snapshot <id> holds the state before the rename`),
   and none is taken, and nothing printed, when no user has a period. Each
   rename is one line (`renamed user alice.smith to alice_smith`, with an audit
   line as `user rename` writes), followed by a note to tell the people to log
   in with the new name: the name typed at a device's login changed. A name
   with a period never had a Linux account, so no account on the server or a
   host is renamed; the new name gets its account at the next sync. When the
   new name is taken (a user of that name, a second name that becomes the same,
   or a break-glass local user of one of the user's scopes) the user gets `_`
   and four random lowercase letters or digits after it, drawn again until the
   name is free of every user, every other new name and the break-glass users
   of the user's scopes (`alice.smith` becomes `alice_smith_k3x9`; a name that
   would be longer than a Linux account name is cut before the suffix), and the
   line says why (`renamed user alice.smith to alice_smith_k3x9 (alice_smith
   was taken)`); the first of two names that meet keeps the name without it.
   Only a name that is not a user name even with the periods replaced (a space,
   say) stops the upgrade before any change, naming the key to edit in the
   store; run it again afterwards. A second upgrade does nothing.

   The store is renamed before the UID ledger and `console.yaml` follow, so
   the upgrade first checks, before the snapshot and before any write, that
   both can take the renames: a `console.yaml` that cannot be read or holds a
   name the rule refuses, or a ledger that cannot be read or locked, stops it
   with the file and the reason and nothing changed. A key with a period in
   `console.yaml` that no rename covers (a hand edit, a user who is gone, the
   `users` mapping) would make the file unreadable and belongs to nobody: it
   is dropped, with a line naming it, also when the store has no such user,
   and not renamed, so that the next user of the name does not inherit its
   system shell or password cache. The renames are recorded in `upgrade-renames`
   in the state directory before the store is written; an upgrade that stops
   after the store (a crash, a failed write) is finished by the next one, which
   moves the ledger line and the console settings of those users to the names
   the store holds (`finished the rename of user alice.smith to alice_smith`),
   and the message of a failed follow-up now says so besides the snapshot.
   Until that move is finished, `user add`, `user remove` and `user rename`
   refuse a name the record holds, and `store import` and the restore of an
   old-style backup refuse whatever the names (`The upgrade's rename of user
   alice.smith to alice_smith is not finished: run 'tacctl upgrade' first.
   Nothing was changed.`): a user removed and added again under the new name
   would otherwise be given the renamed person's ledger line and console
   settings by the next upgrade. A restore of a snapshot forgets the record,
   as the state it describes is replaced. The record is emptied before it is
   removed, and a removal that fails is reported, so it does not replay.

   The rule for the new name does not change, so a new name can be a user name
   that no Linux account can have (upper case: `Alice.Smith` becomes
   `Alice_Smith`; longer than 32 characters). Such a user never gets an account
   at a sync, and the line "the new names get theirs at the next sync" was wrong
   for them. After the renames the upgrade now lists each of them with the
   reason and the fix (`Alice_Smith has upper case letters: tacctl user rename
   Alice_Smith <new-name>`), and the closing note says that the other new
   names get their accounts, or that none can.

3. **A user name with a period is not accepted anywhere.** 0.2.22 to 0.2.25
   refused a period in a new user name but still read one that a store from
   0.2.20 or 0.2.21 held: `user rename` ran from it, `config validate` reported
   it, the password verbs and `config linux uid` refused it with a line of their
   own, `tacctl rollback` refused or noted it, and the TACACS+ renderer wrote a
   special anchor for it. All of that is gone, since `tacctl upgrade` now renames
   such a user (item 2). Every `user` verb, `passwd` and `config linux uid`
   refuse a name with a period, existing or not, with `Username must contain
   only letters, numbers, underscores and hyphens (a period cannot be part of a
   Linux account name).`, the store and `console.yaml` validate user names
   strictly, and `user rename` takes no old name with a period. A store that
   still holds one (an upgrade that stopped for a name that is not a user name, or a
   restored snapshot of 0.2.25 or earlier) fails every write with `user
   'alice.smith': invalid name (a period cannot be part of a Linux account
   name; 'tacctl upgrade' renames such a user)`, and the upgrade is the way
   out. `config validate` no longer has a separate error for it, `tacctl
   rollback` to any target no longer looks for one, and the manual page and the
   documentation lose the sentences about the tolerated user.
   `backup restore` and `backup recover` still read a snapshot that holds such
   a user (every snapshot of 0.2.25 or earlier can, and so is the one the
   upgrade takes before its rename, which its advice names when a rename stops
   half way): only the user-name rule is relaxed, for the snapshot's store. A
   restore says which users have a period, before the question and after, and
   renders nothing (no renderer writes the name, so the services keep their
   configuration; a snapshot of that kind that enables a backend not running now
   is refused), and `tacctl upgrade` then renames the users and renders. A
   recovery skips such a user, naming it: it adds no user to the store. The
   restore installs the snapshot's `console.yaml` without the settings of such a
   user (the system shell, the password cache and the ignored `users` override),
   because the console cannot read a name with a period and every user below
   the superuser would be held at the password change until the upgrade;
   it names each one (`dropped console setting of user alice.smith: system
   shell enable:operator`) and says to set it again after the upgrade has
   renamed the user. Every other setting is kept. The restore's note also
   says that `tacctl upgrade` updates tacctl if its branch has a newer release.

4. **A good pull records the members of a Junos virtual chassis or a Cisco
   stack.** `tacctl device config pull` recorded one model and one serial number
   per device (the chassis's or the first unit's), nothing of the other units of
   a stack or a virtual chassis. After the configuration, the pull now also
   reads the units of the chassis, best effort like the other facts: on Junos
   `show virtual-chassis status` (with the `show chassis hardware` and `show
   version` it reads already), on IOS and IOS-XE `show switch` (with `show
   inventory`, and, when a stack is found, `show version` for the release of
   each switch). Each member is recorded with its id, role (`master`, `backup`,
   `linecard` or `member`; Cisco `Master`, and `Active` as IOS-XE 16.x and
   later (Catalyst 3650, 3850, 9000) print it, are `master`, and `Standby` is
   `backup`, the words Junos uses), model, serial number, release, status
   (`Prsnt`, `Ready`) and priority, at most 32 per device. A device that lists one unit,
   has no chassis, refuses a command or prints something else has no members,
   never fails the pull, and a pull that reads none leaves the list empty, never
   the old one. `device show` and `device config show` print a `Chassis
   members:` table under the data block (`ID`, `ROLE`, `MODEL`, `SERIAL`,
   `RELEASE`, `STATUS`, `PRIORITY`), and `device show --json` has a `members`
   list of the same fields; they are shown to the operator tier and up, as the
   release, model and serial number are (the tier table's note for `device
   show`, in the manual page too, names the table and `members`). They are also
   what the members report of `tacctl device reports` is made of (item 5). An existing record has no
   members until its device is pulled again, and nothing else about the record
   changes: the key `members` is derived data that 0.2.25 ignores, so `tacctl
   rollback` leaves it.

5. **`tacctl device reports` makes saved, dated reports of the registered
   devices.** `device show` and `device config list` show the facts of the
   devices on the screen, nothing that can be kept, dated or handed on. `tacctl
   device reports generate --type inventory|members|software|config` now makes
   one from what tacctl stores, with no login: `inventory` has a row for each
   device (address, vendor, scope, model, serial number, release, the number of
   chassis members, location, description, the date of the pull), `members` a
   row for each chassis member of item 4 (a device that is no chassis is one
   row, from its own model and serial number), `software` the model and release
   of each device, and `config` the state `device config list` shows, with the
   dates of the pull and the apply. A device that was never pulled is a row with
   empty facts and `never` in the `inventory`, `software` and `config` reports,
   not left out (the `members` report lists the devices that have a model or a
   serial number, so a device with neither is not in it), every row carries the
   date of the pull its facts came from, and the heading gives the date of the
   oldest datum.
   `--format text|csv|json` (text is the default; a CSV cell that starts with
   `=`, `+`, `-` or `@` is quoted with a leading `'`, so that a spreadsheet does
   not run it; a JSON report is one object with `schema`, `type`, `generated`,
   `oldest_data`, `filters` (`scope` and `vendor` as given, only those that
   were, `{}` for none), `columns` and `rows`), `--scope` and `--vendor` narrow
   the report, `--name` names it, `--stdout` prints it and stores nothing, and
   `--pull` reads the devices first as `device config pull` does, with your own
   password (the engineer tier). A report holds the devices of your scopes (a
   superuser's: all) and no secret, hash or community string. It is the file
   `~/reports/devices/<type>-<yyyymmdd>.<txt|csv|json>` of your home (the
   directory 0700, the file 0600, made as you; a second report of a day is
   `-2`), with a `.meta` file beside it that records when, by whom, the command
   line, the filters and the date of the oldest datum. `list`, `show` (which
   prints the `scp` line that fetches the file), `export [--out <file>]`,
   `rename` and `remove` look after them, a file you put in the directory is
   `other` and left alone, and every tier can run them for its own reports; only
   `--pull` is the engineer's. The `state` and `applied` columns of the
   `config` report are the configuration state that `device list` and
   `device config list` keep for the operator tier and up (the CONFIG column):
   for a read-only user both are `-` in text and CSV and `null` in JSON. Nothing
   changes for existing data: the first report creates the directory.

6. **`tacctl device reports prune` removes the reports that are old.** Reports
   pile up in a home; nothing deletes one by itself. `prune --older-than
   <n>h|<n>d|<n>w` (no default; `12h`, `30d`, `4w`) lists the reports made
   longer ago than that (name, type, the date they were generated, size) and
   removes them with their `.meta` files after one question; `--yes` skips the
   question and `--dry-run` only lists. The age is the `generated` date in the
   metadata file, not the time of the file; a file with no metadata (listed as
   `other`) and anything outside the reports directory is never removed.

7. **A superuser reaches the reports of other users, and every access is
   audited.** `device reports list --user <name>`, `list --all-users`, `show`,
   `export`, `rename` and `remove` with `<user>/<report>` and `prune --user
   <name>` or `--all-users` are the superuser's, whatever devices the report
   holds. Each writes one `device reports access verb=... owner=... report=...
   by=...` line at `auth.notice` before anything is read or changed (a prune one
   line for each user, with `count=` and never a name), and never a content;
   with `audit.strict` an access whose line cannot be written is refused. No
   verb writes into another user's home and there is no `generate --as`: a user
   makes their own reports, and a superuser already makes one of every scope. A
   user's own `generate`, `rename`, `remove` and `prune` write the detail lines
   `device reports generate type= name= format= rows=`, `rename`, `remove` and
   `prune`.
   A report file is opened without following a link and without waiting, and
   only a regular file is read (a link, a FIFO or a device node in the directory,
   or put there after the listing, is refused, as is a `.meta` file that is not
   a regular file): `export` reads at most the size limit in force for the
   report's owner (or the size its metadata records, 1 GiB at the most) and
   `show --content` reads the first 200 lines, no further than 256 KiB, so
   that a file a user grew cannot exhaust the memory of the process that reads
   it with a superuser's reach.
   `list --json` cleans every string (file, name, type, format, user, filters)
   as the text list does, and `export <user>/<report>` of another user's file
   to the standard output cleans every line as `show --content` does (control
   and formatting characters, escape sequences and line separators print as
   `?`), whether or not the file has a valid metadata file, which its owner
   makes too and so cannot vouch for it; `--out` copies the bytes as they are.

8. **The reports of a user are limited in size and number, by settings.** A
   directory of reports must not grow without bound. `tacctl device reports
   generate` now refuses a report larger than `reports.max_size` (default 10
   MiB, which holds the inventory of about 20,000 devices) and a report that
   would make a user's reports more than `reports.max_count` (default 100),
   names the setting by its key in `tacctl.yaml` (`reports.max_size` or
   `reports.max_count`) with the command a superuser changes it with
   (`tacctl config reports max-size <bytes>`) and the way out (`device reports
   remove`, a narrower `--scope`, or `--stdout`), and writes nothing. A superuser sets the two for
   the server with `tacctl config reports [show|max-size|max-count] [<value>]`
   (a size is bytes or a number with `Ki`, `Mi` or `Gi`, up to 1Gi; a count up
   to 100000; 0 is no cap; `tacctl.yaml` keys `reports.max_size` and
   `reports.max_count`, written only when set), and gives one user a value of
   their own that wins for that user with `tacctl user reports-limit <user>
   [max-size|max-count [<value>|clear] | clear]`; the other limit stays the
   server's, an own 0 lifts a limit for that user and `clear` returns the user
   to the server's. `user show` prints a `Report max-size:` and a `Report
   max-count:` line for a user who has an own limit. The own limits are the
   fields `reports_max_size` and `reports_max_count` of the user in
   `store.yaml`, written only when set, so a store without one is unchanged;
   `user rename` carries them and `store import --replace` keeps them. Both
   verbs are the superuser's and write the detail lines `config reports` and
   `user reports-limit`; a limit restarts nothing. An upgrade changes nothing on
   its own (the keys and the fields are written only when set); 0.2.25 refuses
   them, so `tacctl rollback` removes them (item 9).
   The limits count the reports tacctl made (the files with a valid `.meta`
   file) and are a guard rail against growth, not a quota enforced against a
   user who edits their own directory.

   A name in use is refused with the way on that fits the verb: `export
   --out` and `plan --out` say `--force` replaces it, `generate` says to
   choose another name with `--name`, and `rename` to give another new name
   (all said `--force` before, which only the first two have).

9. **`tacctl rollback 0.2.25` is a target.** The release before this one is
   prepared like the older ones: a dry run that lists the steps, `--apply` to
   convert, `--yes` for what needs a decision. 0.2.25 reads every file this
   release writes but the limits of the stored reports (item 8), so the target
   removes `reports.max_size` and `reports.max_count` from `tacctl.yaml` and the
   users' own `reports_max_size` and `reports_max_count` from `store.yaml`
   (0.2.25 refuses both: its `config validate` reports the keys, its `backup
   restore` refuses a snapshot that has them, and every store command fails on
   the fields), and puts back the per-tier sudoers drop-in 0.2.25 wrote, this
   release's without the rows of `device reports`, when the file is exactly this
   release's text. It takes a snapshot only when it removes a key or a field; a
   user's own limit is a warning that `--apply` refuses without `--yes`, naming
   each user and the values, and the audit line of the rollback names the users
   (`limit-users=`, never a value). It leaves the chassis `members` of the pull
   records (0.2.25 ignores the key) and every report in the users' homes, which
   are the users' own files and which 0.2.25 cannot list or remove, and its
   closing note says so and names the three commands that would write a limit
   again (`config reports max-size`, `config reports max-count`, `user
   reports-limit`). Every other target gets the same removal, the same warning
   and the same closing note, since none of them reads the limits; the target
   `0.2.24`, which converted nothing before, now removes the limits and puts
   back the same sudoers drop-in as `0.2.25`, and the targets `0.2.23` and older
   name the users' limits in their warnings. The rollback pages and the manual
   page list `0.2.25` as the release before this one.

## 0.2.25 (2026-11-05)

1. **`tacctl device config shapes` keeps its table narrow.** The list put every
   device now at a shape into one cell, so with fifty devices at a shape the
   table, its title rule and its header rule were thousands of characters wide
   and the listing could not be read in a console. The table now holds the
   shape, its state, the devices it was confirmed on, a count of the devices
   at it now (`NOW`: `49 devices`, `1 device`, `-`), the number of lines and
   the note. Below it, a block headed `At a shape now (last check or apply):`
   names the devices at each shape that has any, in the table's order, one
   entry per shape (`  <shape>  sw1, sw2, ...`) wrapped at 80 columns with the
   continuation lines under the first name; a name is never split, and there is
   no block when no shape has a device. `shapes list --show <hash>` wraps its
   `at this shape now` line the same way. `--json` is unchanged: it lists every
   device of every shape.

2. **The explanation of shapes, canary and confirmed is rewritten.** A rollout
   with `tacctl device config apply` was hard to follow: one dense paragraph
   held what a shape is, the canary and the options. "Applying a plan" in the
   planning page now opens with a rollout in five steps (pull, plan one device,
   `apply --check`, apply one device or a scope, then the rest or
   `--confirmed --yes`) and a table of what each step does to a device, then
   says what a shape is (with a worked example of three devices, `sw1`, `sw2`
   and `sw3`), what a canary is (the first device of each shape, applied alone;
   the order of a run) and what the states `new`, `confirmed` and `seeded`
   allow, and holds the options (`--check`, `--confirmed`, `--yes`,
   `--no-canary`, `--max`, `--pause`, `--concurrency`, `--max-failures`,
   `--hold`) in one table. The entries of `device config apply` and
   `device config shapes` in the device reference, the help, the man page and
   the text of `config devices apply-pause` (the wait from one device's end to
   the next one's start, the first device not delayed) say the same in plain
   words. No behaviour, JSON or audit line changed, and the only output that
   changed is the apply-pause line of `tacctl config devices`, which now ends
   `0-3600, from one device's end to the next one's start`.

3. **A Junos device's NETCONF hello is read as it is sent, and a failed hello
   says why.** A Junos device names its capabilities with the XML namespace's
   prefix (`urn:ietf:params:xml:ns:netconf:base:1.0`) where RFC 6241 has
   `urn:ietf:params:netconf:base:1.0`; the client looked for the second only, so
   such a device was recorded as `no hello` although it answered, a pull read
   it over the command line, `device check` showed `NETCONF: no hello`, and an
   apply that enabled the service was rolled back with `the device does not
   answer NETCONF after the change`. Both spellings are now the same
   capability (the candidate and the confirmed commit are found in either, so
   such a device is also applied over NETCONF). The hello is also read as a
   device prints it: comments, an XML declaration, a byte order mark or text
   (even with a `&` or a `<`) before `<hello>`, and white space or line breaks
   inside a capability; a device that ends the channel right after its hello
   still gives it. A hello that is none is no longer silent. The pull records
   `no hello` for every failure to open the session but a refused subsystem
   (`port closed`), and its line (`ok via ssh (netconf: no hello: the device's
   first message is <rpc-error>, not a hello; the device sent
   "<rpc-error>...")`, and `fallback` in `--json`) gives the reason (not a
   hello, not a hello but another message, no `base:1.0` framing with the
   capabilities offered, the channel closed after the subsystem was accepted,
   no hello in time) and the first 120 bytes the device sent, on one line with
   control characters shown as `?`. The message of an apply that enabled
   NETCONF gives the reason in the same form (`the device does not answer
   NETCONF after the change (no hello: ...; the record's NETCONF probe stays
   'port closed')`) only when the device answered with something that is not a
   usable hello (not a hello, another message, no `base:1.0` framing). A device
   that closed the channel after the subsystem was accepted, or sent no hello
   in time, is one the probe cannot tell about, as before, for a change that
   disables the service too: the message is `the NETCONF probe could not tell:
   session closed: the channel closed after the subsystem was accepted` (or
   `timed out: no hello from the device in time`), cut to 120 bytes with what
   the device sent, and the proof fails. The record still stores `hello ok`,
   `port closed`, `no hello` or `not probed` only, so `device check` shows the
   word without the reason.

4. **A slow device no longer fails `device config apply` or a pull with
   `open: configure exclusive` or `pre-flight ...: not recognised`.** On a
   device that answers slowly (a satellite or WAN link, a loaded switch) the
   ssh client types its empty line a second time to learn the prompt, and the
   answer to that second line could still be on its way when the first command
   was typed. It then arrived in front of the command's echo, and the answer to
   the command began with the device's prompt and the echo on one line
   (`alice@sw1> configure exclusive`) instead of the echo alone: the
   parser refused an answer that was otherwise exact, and on a run where it
   arrived before the command was typed the session failed with `output between
   commands`. The same device usually worked on another run. The first command
   now takes that late answer for what it is: the line break, the `[edit]`
   location line, the line a Junos virtual chassis prints before every prompt
   (`{master:0}`), the `# commit confirmed will be rolled back in N minutes`
   line it prints before every prompt while a confirmed commit is pending (as
   it is on the verification login of every apply), a line the device printed
   in front of the prompt of the command before, and the prompt in front of
   the echo are dropped and the echo stays;
   anything else between commands, and a prompt more than the commands account
   for, is still refused.

5. **A Junos virtual chassis whose master prints its own label is applied to.**
   `device config apply` rolled back every apply on a virtual chassis of two
   members (FPC 0 the master, FPC 1 the backup) with `the confirmed commit's
   answer: ... a line "commit confirmed will be automatically rolled back in 10
   minutes unless confirmed" outside the members' answers`: this chassis prints
   a label for every member, the master too, and a label opens several lines,
   not one (`fpc0:`, its check and the note; `fpc1:`, `commit complete` and the
   note; `fpc0:`, `commit complete`). The reader of a commit's answer now takes
   a label and the lines up to the next label as a block, joins a member's
   blocks in the order they appear, and holds each member's lines to rules:
   the check (optional, first), then `commit complete` and, on a confirmed
   commit only, the note, once each and in either order, and nothing else.
   Every member of `show version` must be in the answer and finish with
   `commit complete`. A line before the first label, a member `show version` did
   not list or one missing, a label with no line, labels of two kinds, a line
   twice or none of these, a confirmed commit whose note a member does not
   print and a note on the confirming commit are refused, and the error names
   the member and the line. Only a chassis of two is read so (the capture is of
   two members): in a chassis of three or more members that all print a label,
   the answer is read one line per label as before, and an answer refused in
   that layout says when a label appears twice (no capture of a larger chassis
   exists); every other layout (an unlabelled master, a single member, two
   routing engines, a cluster) is read as before. A refused answer was shown
   cut to its first six lines of 200 bytes, which hid the layout that mattered;
   the error now shows the answer's lines, up to 40, each cut at 120 bytes (the
   reasons that name a member are cut at 200 bytes, and so is every line of an
   answer over NETCONF). The device's text in these lines is shown with every
   control character (C0, DEL and C1, as U+009B), formatting character (the
   bidirectional overrides) and line separator replaced by `?`, in the
   terminal line and in `--json`; only C0 controls and DEL were before.

6. **`tacctl rollback 0.2.24`, the release before this one, is a target.**
   This release changed no stored file 0.2.24 reads strictly (the shapes list,
   the help and the documentation, the spelling of the NETCONF capabilities
   and the reasons of a failed hello, the readers of a device's shell session
   and of a Junos virtual chassis's commit answers, and the cleaning of a
   device's text are code only; a NETCONF probe is still stored as `hello ok`,
   `port closed`, `no hello` or `not probed`), so 0.2.24 reads everything it
   writes: the rollback converts no file, removes no key (the break-glass
   firewall, `breakglass.firewall` and the nftables table stay, 0.2.24 has
   them), leaves the per-tier sudoers drop-in (0.2.24 and this release write
   the same text), takes no snapshot and needs no `--yes`. The users' email
   addresses, the SNMPv3 users, the covered staging entries, a user name with
   a period and an emergency lockdown with enrolled hosts, which the older
   targets drop or refuse, stay. It is refused only while a device's apply is
   not settled. The command ends with `tacctl upgrade --branch 0.2.24`. What
   this release changed outside the stored files is 0.2.24's to undo or keep:
   after that upgrade a Junos device whose hello names its capabilities with
   the XML namespace's prefix is recorded as `no hello` again by its next
   `device config pull`, and an apply to a Junos virtual chassis whose master
   prints its own label is rolled back again. The top-level help, `docs/cli/conventions.md`, `docs/cli/user.md`,
   `docs/install/upgrading.md` (Rolling back, To 0.2.24), the manual page and
   the completion list the new target, and `tacctl rollback` now takes eleven
   targets. The note that follows a rollback that took a snapshot (every
   older target that converts a file) named 0.2.23 as the release whose state
   the snapshot holds, "Restore it with 0.2.23 only", and the notes after a
   rollback that dropped email addresses or SNMPv3 users said "once 0.2.23 is
   installed again, `tacctl backup recover <id> --only email`" (or `--only
   snmp-users`); none was moved on in 0.2.24, and all three now name this
   release, 0.2.25. The pages that say what "every target" does name the
   exceptions of 0.2.24 and 0.2.23 (the break-glass firewall, an emergency
   lockdown with enrolled hosts, the email key and the required password
   change).

7. **The next steps of `tacctl rollback 0.2.23` name the snapshot when the
   break-glass firewall setting was set.** With `breakglass.firewall` set the
   rollback to 0.2.23 removes the key and takes a snapshot first, but the next
   steps did not say so: the note that names where the state before the
   rollback is ("holds the 0.2.25 state. Restore it with 0.2.25 only") was
   printed for every other target that takes one and not for this one. It is
   now printed there too, ending "0.2.23's restore refuses a tacctl.yaml with a
   key it does not know", since the snapshot's `tacctl.yaml` has the key. With
   the key unset, nothing is converted but the sudoers drop-in, no snapshot is
   taken and the note is not printed, as before. `docs/install/upgrading.md`
   (To 0.2.23) and the manual page say so.

8. **`tacctl device config shapes` says "1 line differs".** The note of a new
   shape that is one line away from a confirmed one read `nearest confirmed
   <shape>, 1 lines differ`; it now reads `1 line differs` and, for any other
   number, `N lines differ` as before. `--json` is unchanged (`nearest_differs`
   is the number). The planning page says so.

9. **The `device config apply` row of the device usage no longer says a shape
   is "shown once in the review".** The review groups devices by shape and by
   what it shows of each (warnings, sections left out, kept statements,
   not-found deletes), so one shape can have several headings. The row now
   says that devices that need the same change share a shape and are reviewed
   together, unless their warnings or notes differ, and that each kind then has
   its own heading. The manual page and `docs/cli/device.md` already said so.

10. **The rollback pages name the targets that remove the keys 0.2.20 added.**
    `docs/install/upgrading.md` and the manual page said that every target
    removes `scope_mgmt_acl.mode.<scope>`, the console settings `color` and
    `list_max: -1`, `settings.password_cache_users` and
    `settings.system_shell_users`. Only the targets before 0.2.20 (0.2.19,
    0.2.18, 0.2.17, 0.2.16, 0.2.9 and 0.2.3) do; 0.2.24 to 0.2.20 read those
    keys and leave them, as the entry for the required password change
    already said. The paragraph on the `tiers` and `users` switches of
    `console.yaml` now says that the older release that reads them is a target
    before 0.2.20, and that 0.2.3 has no password cache. No behaviour changed.

## 0.2.24 (2026-11-05)

1. **`tacctl man` finds each entry on groff 1.24.** groff 1.24 narrowed the
   default body margin of the man macros from 7 to 5 columns and sets the text
   of a six-character tag on the line below it, so the search that puts the
   pager on an entry (`tacctl man device add`) found no line and the pager
   stayed at the top of the page. The page now sets its own margin
   (`.nr BP 7n`, the one every earlier groff drew), and the search for a tag
   of six characters (`status`) no longer includes the first word of its text.
   Three runs of unbreakable words (the `secret-read` line, the SNMP setting
   names and the options `device ssh` adds for a `legacy-ssh` device) are set
   unjustified, so the page is silent under `groff -k -ww` on 1.24.

2. **tacquito is built from the project's fork, `rett/tacquito`.** `tacctl
   install` clones `https://github.com/rett/tacquito.git` instead of
   upstream; the fork's `main` follows upstream only by reviewed merges
   (`patches/README.md`, Following upstream), so a host no longer builds
   whatever upstream pushed last. The patch overlay stays in `patches/`. A
   checkout cloned from upstream by an earlier release is pointed at the fork
   the next time `install` or `upgrade` pulls it (`Tacquito source now pulls
   from ...`); an origin set by hand is left alone, and a failure to repoint
   is a warning, the checkout still pulling from upstream.

3. **CI runs `make lint`, and the man page margin is pinned by a test.** For
   developers: a `lint` job of the `test` workflow runs `make lint` on Ubuntu
   24.04 (its shellcheck and groff 1.23, golangci-lint at the version the
   Makefile pins), so a lint failure no longer waits for a maintainer's
   machine; `TestManPageSetsTheBodyMargin` fails when `man/tacctl.1` loses its
   `.nr BP 7n` line, which the pager search of `tacctl man` relies on, and the
   pre-push hook (`make hooks`) also runs `no-short-yes.sh` and
   `no-os-tempdir.sh`. `make lint` and the man search tests must pass on both
   the CI tools and newer ones (`tests/README.md`). The Go test jobs install
   the tools that tests skip without (`shellcheck`, `groff`, `less`, `man-db`,
   `openssh-server`), so those tests can run in CI instead of skipping, and
   the last line of `make gate-go` and `make gate-ci` carries `skipped=<n>`
   (the `--- SKIP` lines of the run) with the first 20 names of the skipped
   tests listed above it, so a skip no longer passes unseen. Their Go build
   cache moved from `$TMPDIR` (often a tmpfs, which a day of runs could fill)
   to `~/.cache/tacctl/gate-go-build`; the old
   `/tmp/tacctl-gate-go-cache-<uid>` can be deleted.

4. **`tacctl rollback 0.2.23`, the release before this one, is a target.**
   This release changed no stored file, so 0.2.23 reads everything it writes:
   the rollback converts no file, removes no key but `breakglass.firewall`
   (item 11; a snapshot is taken when it is set), and needs no `--yes`. It puts back 0.2.23's per-tier sudoers drop-in, without the
   operator's `log failures *` (item 9), when the file is exactly this
   release's text (the dry run shows the step, `--apply` writes it after
   `visudo -cf`; a file tacctl did not write is left), and every older target
   that rewrites the per-tier drop-in recognises this release's text and
   0.2.23's as tacctl's own and puts back its own (the others leave the file
   to their own upgrade). The users' email addresses, the SNMPv3 users and the
   covered staging entries, which every older target drops, and an emergency
   lockdown on a scope with enrolled hosts, which every older target refuses,
   stay. What this release changed outside the stored files is 0.2.23's to
   undo or keep: the `upgrade --branch 0.2.23` that ends the rollback writes
   the console's sshd drop-in from 0.2.23's text, without the block of users
   held to a password change (item 6), so their new connections forward again
   as their tier allows; it keeps the tacquito this release built until it
   next rebuilds it (a new commit on the fork's `main`), so accounting records
   keep `"Device"` and the literal `<`, `>` and `&` (item 8), which 0.2.23's
   `log accounting` shows as they are written; and on a device whose
   `single-connection` this release removed (item 7), 0.2.23's `device config
   diff` and `plan` show the line as missing, and applying that plan types it
   again. The top-level help, `docs/cli/conventions.md` and `docs/cli/user.md`
   list 0.2.23 among the targets. The command ends with
   `tacctl upgrade --branch 0.2.23`. A host rolled back keeps its tacquito
   checkout pointed at the project's fork (item 2), which has the same history
   as the upstream clone 0.2.23 made. `tacctl rollback` now takes ten targets;
   `docs/install/upgrading.md` (Rolling back, To 0.2.23), the manual page and
   the completion list them.

5. **The tacquito pull cannot stall or build old source.** `install` (on an
   existing checkout) and `upgrade` pulled the tacquito source with a plain
   `git pull`, which stops when the checkout cannot be merged with the fork's
   `main` (a rewritten history, a commit made in the clone by hand), and every
   later `install` and `upgrade` stopped at the same place. The pull is now a
   `git fetch` and a `git merge --ff-only`. A fetch that fails (no network) ends
   the phase with git's exit status, as the pull did, and builds nothing from
   the stale tracking ref. When the checkout cannot fast-forward, or is ahead of
   the fork's `main` (a commit made in the clone, which a fast-forward leaves,
   so that every later `upgrade` would rebuild and restart on it), it is reset
   to the branch it tracks (`git reset --hard @{u}`) with a warning that names
   the commit it was at and the one it is at now (`Tacquito source at ... could
   not fast-forward; reset it to its upstream branch (was 1111111, now
   2222222).`, or `... is ahead of its upstream branch; reset ...`). The clone
   is only a build tree (the patches applied last time are dropped before the
   pull and applied again after), so nothing is lost. When the reset fails, the
   phase ends with the exit status of the step that sent it there; `upgrade`
   then puts the previous binary back instead of leaving the `tacquito.bak`
   copy it had made. The clone and the fetch no longer wait for an operator: git
   asks for no user name, password or key passphrase (`GIT_TERMINAL_PROMPT=0`, a
   failing `GIT_ASKPASS`, `SSH_ASKPASS` unset, `BatchMode=yes` for an ssh
   remote) and drops a transfer slower than 1000 bytes a second for a minute
   (`http.lowSpeedLimit`, `http.lowSpeedTime`). `docs/install/upgrading.md` and
   the manual page (`TACQUITO_SRC`) say so.

6. **A user who must change the password gets no port forwarded through the
   server on a new connection, in any tier.** A forwarding (`ssh -N -L`, `-R`,
   `-D`, `-J`) opens no session and never reaches the console that holds such
   a user, so a user of a tier in `console forwarding tiers` (default:
   superuser only, who is never held) kept forwarding ports with the old
   password; the limitation was to take the tier out. sshd's drop-in for the
   console (`/etc/ssh/sshd_config.d/tacctl-console.conf`) now begins, when
   anyone is held, with `Match User <names>` setting `DisableForwarding yes`
   and `AllowTcpForwarding`, `AllowStreamLocalForwarding`, `X11Forwarding`,
   `AllowAgentForwarding`, `PermitTunnel` and `GatewayPorts` to the closed
   value, ahead of the tier blocks (sshd keeps the first value of a keyword).
   sshd applies a `Match` block when a connection authenticates, so a
   connection the user has open already keeps the forwardings it had until it
   closes; tacctl does not end it (the administrator can:
   `loginctl terminate-user <name>`). The names are the users held now (`user
   require-password-change`, `user add` and an administrator's `user passwd`
   by default), sorted, only those of a Linux account, a superuser never, at
   most 50 to a `Match User` line (more users make further blocks, all before
   the tier blocks); with nobody held there is no block and the file is the
   one of earlier releases. The sync of the server writes the list (the `user`
   verbs, `host sync`, `console install`, `upgrade`; it stays as it was when
   the store or `tacctl.yaml` cannot be read), and so do the verbs that change
   who is held, each by itself, because a sync of the server reaches the
   drop-in only when the server is enrolled, its checks pass and a user of the
   scope gets the console: `user require-password-change` in every form,
   `user add`, `user remove`, `user rename`, `user move`, an administrator's
   `user passwd`, the user's own `passwd`, a group command that lowers a tier
   (the one change of a group's tier that syncs the server; raising a tier
   leaves the list as it was until the next rewrite, which only closes
   forwarding), `store import`, `backup restore` (a snapshot or an old-style
   backup) and `store rollback` (legacy mode holds nobody). The
   rewrite checks the drop-in with `sshd -t`, undoes it when sshd refuses it
   (one warning with `tacctl console install` then), and reads the users and
   installs the file under the apply lock, so two commands that flag users at
   the same time cannot leave one out. Any other write of the store leaves the
   drop-in as it is until the next of those. `console check` counts the list
   as part of the drop-in: a list that is not the users held now is drift,
   shown with both lists, and a held user is probed with `sshd -T` like the
   first user of each kind (`console show` expects forwarding closed for
   them, the agent included, whatever `console agent-forwarding` says). An
   earlier release reads the extra block without complaint; its `console
   check` calls the file different.

7. **The walkthroughs no longer set `single-connection`.** tacquito closes a
   connection that has been idle for 15 seconds. A device with
   `single-connection` keeps one connection open for many sessions, so after
   the close it held a dead socket (`CLOSE_WAIT` on Junos) and a later login
   over it failed (`Network read timed out`), and the server logged each idle
   close as an error. `config juniper` no longer prints `set system
   tacplus-server <address> single-connection`; `config cisco` prints no
   `single-connection` line under `tacacs server TACACS`, and with `--legacy`
   the host line is `tacacs-server host <address> [port <n>] timeout 5 key
   ...` (the port, when the listener is not on 49, now follows the address).
   A device that already has it is converged: `device config plan` and
   `apply` delete it from tacctl's server (`delete system tacplus-server
   <address> single-connection` on Junos, `no single-connection` under
   `tacacs server TACACS` on IOS; the IOS 12.x host line is typed again
   without it), and `diff` and `plan` list it as an extra on the `aaa`
   section, no longer as the device's own setting. A Junos `single-connection`
   that only an apply-group gives cannot be deleted at the top level: it
   does not refuse the `aaa` section (as another inherited statement does),
   the plan keeps it, lists it as left alone (`inherited from a group: remove
   it from the group by hand`) and plans the other fixes. The report names
   the leaf (`single-connection on the TACACS+ server <address>, no longer
   rendered`), and the IOS 12.x host line has a comment of its own in the
   paste region. The back-out of a plan says `THIS OUTPUT HOLDS THE ...` only
   when a line of it holds a value; the back-out of a retyped server line
   holds `<secret>` and a note to type the key, and no longer warns. A custom
   template keeps whatever it says; a copy of `cisco.template` or
   `cisco-legacy.template` made earlier still renders the line. Another
   server's `single-connection` is left alone. The plan of a device that has
   the line is not the one it was, so its shape (`device config shapes`) is a
   new one: `device config apply --confirmed` takes it once a device of that
   shape has been applied and confirmed again.

8. **An accounting record names the device that sent it, and is readable.**
   A record in the TACACS+ accounting log carried `RemAddr`, where the person
   connected from, and nothing that said which device sent it, so with
   several devices the log could not answer "which device was changed". The
   new patch `patches/0006-acct-device-address.patch` makes both accounters
   append `"Device"`, the address of the connection as the server saw it, to
   the record (`unknown` when there is none); the existing fields keep their
   names and order, so a reader of the old line still parses the new one.
   `tacctl log accounting` shows the registered name of the device or
   enrolled host at that address (`"Device":"sw1"`), the address when none is
   registered (or outside the scopes of an operator, engineer or read-only
   caller), and no device for a record written before the patch. The same
   patch writes `<`, `>` and `&` in a record as they are: Go escaped them as
   `\u003c`, `\u003e` and `\u0026`, so a Junos command read
   `\u003cunconfigured\u003e -> \"test\"\u003ccr\u003e`. The line is still
   one line of valid JSON. `log accounting` shows the values decoded, those
   of records already in the file too, and leaves out the `<cr>` Junos
   appends to a `cmd=` value, in the display only (the file keeps it). A host
   rebuilds tacquito once to get the patch (`tacctl upgrade`; `tacctl
   install` applies it); until then its records have no device and keep the
   escapes. `log tail` and `log search` read the journal: their display is
   not changed by this (their filters are item 9).

9. **The logs can be filtered, and written as JSON.** `tacctl log tail`,
   `search`, `failures` and `accounting` take `--since <time>` and `--until
   <time>` (`YYYY-MM-DD[ HH:MM[:SS]]`, `now`, `today`, `yesterday`, `-1h` or
   `2 hours ago`; any other form is a usage error), `--user <name>`,
   `--device <name|address>` (a registered device or enrolled host the caller
   may see, or an address in canonical form), `--type login|change|command`
   (accounting only: a record with a Junos change-log command is a `change`,
   one with any other command a `command`, one that starts or stops a session
   a `login`) and `--json` (one object per line, no headings; an accounting
   record keeps its fields, decoded, with `DeviceName` and `Time` added). The
   filters combine, `tail -f` applies them to new entries, and a count limits
   the output after filtering. Each log matches what it names: the journal
   the bracketed user and the address of the device that asked, the
   accounting logs the record's `User` and `Device`, the RADIUS auth log
   `user=` and `client=`; a log that names no device (the FreeRADIUS daemon
   log, a record written before patch 0006) shows nothing for `--device` and
   says so. Without a filter the commands print what they did. The operator
   tier's sudo rule for `log failures` now takes arguments (`log failures
   *`), so an operator can pass the filters (and `--backend`) to it through
   sudo as to the other three; `tacctl config sudoers tiers install` and the
   upgrade write the new rule. `tacctl help` lists the log viewer as taking
   filters, and a filter option typed wrongly (or `--backend` without an id)
   is refused with the problem on one line and the usage on the next.

10. **The pulls of tacctl's own clone no longer wait for an operator.**
    Item 5 gave the clone and the fetch of the tacquito source a guard; the
    clone in `/opt/tacctl` ran plain git, so `tacctl upgrade`, `tacctl install`
    and `tacctl config branch` could stop at a user name, password or key
    passphrase asked on `/dev/tty`, or wait for ever on a stalled transfer.
    Their `git clone`, `git fetch` and `git pull` (not the local `checkout`,
    `rev-parse` and the like) now run with git asking for nothing
    (`GIT_TERMINAL_PROMPT=0`, a failing `GIT_ASKPASS`, `SSH_ASKPASS` unset,
    `BatchMode=yes` for an ssh remote) and dropping a transfer slower than
    1000 bytes a second for a minute (`http.lowSpeedLimit`,
    `http.lowSpeedTime`), through one shared implementation (`internal/gitx`).
    A `GIT_SSH_COMMAND` of the operator's is replaced, as for the tacquito
    pull; the `core.sshCommand` of the clone is honoured, with `BatchMode=yes`
    after it (for a clone not made yet, git's global and system configuration
    is read, not the repository the operator stands in). A remote that needs a
    password now fails where it used to ask:
    `git fetch failed. Check network / credentials.` for the upgrade (or, when
    the upgrade has to make the clone, the warning
    `Failed to clone management repo.`, and it goes on), the exit
    status of `git clone` for an install (a failed pull of an existing clone is
    still not an error, as before), and the unchanged messages of
    `config branch`; use a key, the agent or a credential helper. An ssh remote
    whose host key is not in `known_hosts` now fails too, where ssh used to ask
    whether to trust it (`BatchMode=yes`): an ssh remote needs a key, the
    agent or a credential helper, and its host key in `known_hosts` (unless
    ssh's own configuration sets `StrictHostKeyChecking accept-new`). An
    operator's `GIT_SSH` is replaced as well, and a `core.sshCommand` that is
    not OpenSSH's `ssh` (one that refuses `-o`) fails. The manual
    page (`upgrade`, `install`, `config branch`, `TACQUITO_SRC`),
    `docs/install/upgrading.md` and `docs/cli/config.md` say so. The clone of
    `pam_tacplus` that `tacctl config linux build` makes (also when the
    upgrade makes it) is guarded the same way (`docs/hosts/README.md`, manual
    page).

11. **A held address no longer sees a server that answers.** `tacctl
    breakglass hold` took the address out of every scope's prefixes, which
    silences RADIUS (UDP): FreeRADIUS ignores the device and it times out. But
    tacquito listens on TCP: the kernel completed the handshake, tacquito
    accepted, found no secret for the address and closed the connection. A
    device whose fallback to its local accounts needs the server to be
    unreachable (a WTI unit with `Fallback Local: On (Transport Failure)`, a
    Junos switch with `authentication-order [ tacplus password ]`) saw a
    reachable server and never fell back. tacctl now owns one nftables table,
    `inet tacctl` (nothing else of the host's ruleset is read, flushed or
    touched): two sets of held addresses (IPv4, IPv6) and one input-hook chain
    at priority -10, policy accept, whose rules match a source address in a set
    and a TCP destination port of a tacquito listener (every listener) and
    either `reject with tcp reset` or `drop`. There is no connection-state
    match, so a session that is open from the address is cut too. Devices and
    Linux hosts are held alike; the RADIUS ports are not matched.
    `tacctl config breakglass-firewall reject|drop|off` (superuser; the new key
    `breakglass.firewall` of `tacctl.yaml`, `reject` by default) chooses the
    verdict, and `off` loads no table (the 0.2.23 behaviour); a change is
    applied at once and the command says what it did. tacctl writes the whole
    table to `/etc/tacctl/breakglass-firewall.nft` (it starts with `table inet
    tacctl` and `delete table inet tacctl`, so `nft -f` replaces it in one
    step; empty sets when nothing is held) and loads it at the point the
    backends restart, on every hold, release, `device address` move of a held
    device, rename of a held device or host, every `backup restore` (it loads
    the holds and the setting the snapshot brought back, changed or not),
    `server listen` change and change of the setting. The report of a
    hold has a line `Firewall: <address> refused on tcp/49 (reject)` (or
    `drop`, or `off: the server still completes the TCP handshake ...`), the
    report of a release the reverse, and the `auth.info` lines of hold,
    release and hold-move end `firewall=reject|drop|off|failed`. When `nft` is
    missing or fails the hold still stands (the record, the rendering and the
    restarts are as before), the report says in red that the server still
    completes the TCP handshake on the port(s) for the address, so a device
    that falls back only when the server is unreachable will not, it names the
    fix (`sudo apt-get install nftables`, then `tacctl config
    breakglass-firewall <the current setting>`, which loads the table even when
    the setting is unchanged) and the command exits 1; a release that cannot
    load the table says the address may still be refused and exits 1 the same
    way, and so does `config breakglass-firewall` (with the real reason, also
    with nothing held). Where the table would refuse nothing (the setting
    `off`, nothing held, no TACACS+ listener on a TCP port) a missing `nft` is
    no failure: no table is loaded, nothing is red and the exit status is 0
    (the setting command, a release of the last hold, `backup restore`,
    `device rename --replace`, `server listen` and a second `upgrade` are as
    quiet, and no rules file is written); only a host where a table was
    loaded before (the boot unit is the sign, and `off` removes it) and
    nftables was removed since is red, because the table may still refuse
    released addresses. A boot unit that cannot be enabled is a yellow line,
    not a failure. `status`, `config validate` and `breakglass list` (the superuser's)
    compare the live table (`nft -j list table inet tacctl`) with the holds and
    the setting and name each difference with the command that fixes it (a
    table that differs is a `config validate` error, section
    `breakglass_firewall`; a table that cannot be read, or the setting `off`,
    is said and is no finding); `breakglass list --json` rows have `firewall`.
    `install` and `upgrade` install the `nftables` package like FreeRADIUS's
    (a failed install retries after `apt-get update`; a package that cannot be
    had is a warning), write and enable the oneshot unit
    `tacctl-breakglass-firewall.service` that loads the file at boot before the
    network and tacquito, and load the table: an upgrade from 0.2.23 with holds
    standing gives those holds the fix. `nftables.service` is never enabled or
    touched. Every `tacctl rollback` target removes the setting (older
    releases refuse the key), the table, the rules file and the boot unit,
    leaves the package, and says so; a hold that stands stays, without the
    firewall, as in 0.2.23; until the older release is installed no verb that
    changes the holds, their names, the listeners or the setting may be run
    (each writes the table again), and a downgrade with `upgrade --branch`
    without the rollback leaves a table the older release never updates: the
    manual page and `docs/install/upgrading.md` give the four commands that
    remove it by hand. `uninstall` removes the same three. The manual
    page, `docs/devices/break-glass.md` (The firewall), `docs/cli/config.md`,
    `docs/cli/tunables.md`, `docs/install/installing.md`,
    `docs/install/upgrading.md` and `docs/security/audit.md` describe it.

## 0.2.23 (2026-10-31)

1. **`tacctl rollback 0.2.22`, the release before this one, is a target.**
   0.2.22 reads every file this release writes but the users' email addresses
   (item 8), so the target converts nothing else but the per-tier sudoers
   drop-in (item 17: exactly this release's text is rewritten with 0.2.22's,
   and so for the `0.2.21` and `0.2.20` targets): the server name, the timing
   scale, the server address, the users' login to this server, a user name
   with a period and an emergency lockdown all stay (a lockdown with enrolled
   hosts stops every target, item 20). With no address in the store, no SNMP
   credential file in version 2 (item 14: a second or a non-default v3 user, a
   default naming another level's user, a device's file without an `snmp:`
   entry) and no covered staging entry (item 17), no file is converted, no
   snapshot is taken and it needs no `--yes`; with an address or a version 2
   file it takes the snapshot first and needs `--yes` when anything is dropped
   (items 11 and 14), and with only a covered staging entry it takes the
   snapshot and asks nothing. `--hosts` is accepted and does nothing. The
   older targets (`0.2.21` and back) still remove the server name and the
   timing scale, and still say so; only the `0.2.22` target keeps them. What a
   change of this release stores in a file that 0.2.22 refuses is a step of
   every target, the ones that return early included: the steps for a
   release's changes are listed once (`rollbackAdditions`, in
   `internal/lifecycle/rollback_additions.go`) and added to the plan of each
   target older than that release, so the timing scale is such an entry for
   the targets before 0.2.22, the email addresses one for every target, and a
   new entry reaches `0.2.22` too. Every target also drops the staging entries
   marked `covered` from `state/staging` (item 17), after the snapshot,
   without a question.

2. **`device rename` carries the staging address.** A device staged at a bench
   address (`config <vendor> --staging <address> --name <device>`) is recorded
   in the `staging` file under its name, and the sweep that ends the `/32`
   once the device is registered at an address its scope covers looks the
   device up by that name. `device rename` (and the rename `device enroll`
   makes to the name a device gives itself) renamed the registry entry, the
   pull record, the SNMP credentials, the blocks and a break-glass hold, but
   not the staging line, so a renamed device was never found again and its
   `/32` stayed in the scope until `scope staging remove <address>`. The name
   in the line follows the rename now, as `host rename` already carries a
   host's. Names compare without regard to case, as the registry's do, so a
   line spelled differently is the device's too, and a rename of the spelling
   only keeps it; a line that an earlier device of the new name left is
   dropped, and a failure to write the file is a warning that names the
   addresses.

3. **The summary of `device list` is shorter.** The one line that Tab, `?`,
   the completion scripts and `help` list for `device list` was 90 characters,
   over the 72 the lists allow. It reads `Registered devices, by name: scope,
   state, last seen, notices`; which options narrow the list is in its usage
   block, `help device list` and the manual page, as for every other verb.

4. **`host rename` carries a staging line spelled differently.** The staging
   line of a host holds its name as it was written, and names compare without
   regard to case. `host rename` matched the old name exactly, so a line
   spelled with other case than the registry's was not carried to the new
   name, and in a rename of the spelling only (`host rename Web1 web1`) the
   host's own line counted as a leftover of an earlier host of that name: the
   rename asked for `--yes` and then dropped the line. The old name is matched
   without regard to case first, so such a line is carried (or kept) and only
   a line of the new name that is not the host's own is a leftover. The
   warning of a staging file that cannot be written names the addresses of the
   dropped lines too.

5. **The device's own settings of its AAA server are no difference.** A Junos
   device that holds `set system tacplus-server <address> source-address
   <address>`, a `timeout`, a `retry`, a `routing-instance` or an option of
   `system tacplus-options` or `radius-options` that does not decide who can
   log in, and an IOS device that holds a `send-nat-address` or an
   `automate-tester` under tacctl's `tacacs server` or `radius server` block,
   was listed by `device config plan` as an access irregularity that the paste
   leaves alone (`the paste fixes 0, leaves 1`, then `Nothing to paste`), and
   `diff`, `device config list`, `device list` and `--differs` said the device
   differed. The planner already left these alone; the comparison did not call
   them the device's own, which it did for `snmp`, `system` and `netconf`
   only. They are the device's own now: the `aaa` section reads `ok (+N
   unmanaged)`, the plan has no item for them, and the device is consistent
   when nothing else differs. `--differs` recomputes at once; the state in the
   CONFIG column of `device list` and in `device config list` is the pull's
   record, and changes at the next pull of the device. The leaves of tacctl's
   own server that the standard does not state are the device's own; a leaf it
   states with another value (the timeout of an IOS block, the port of a
   RADIUS server) is still a difference that the plan replaces in place. A
   TACACS+ `port` is never the device's own: the standard states one only for
   a server off the default port, so a port on the device against a server on
   the default is the device asking the wrong port. Of the client's options,
   those that change the service asked for or how a password is checked stay
   differences (`tacplus-options service-name` other than `junos-exec`,
   `strict-authorization`, `radius-options password-protocol`); the others are
   the device's own. What decides who can authenticate stays a difference:
   another server or server block, another group, a method list or login list
   of another name, the login method of a line, the authentication order, a
   `tacacs-server host` line and a deactivated statement. The source interface
   is compared only where the scope sets one, as before. The `Kept:` line of
   the plan names these statements `TACACS+ server settings`, `RADIUS server
   settings`, `TACACS+ options` or `RADIUS options`, and so does `kinds` of
   `--json`. The IOS server group tacctl renders (`aaa group server
   tacacs+|radius`) has the same: its `ip vrf forwarding`, its own `ip tacacs
   source-interface` or `ip radius source-interface` and its `deadtime` are
   the device's own (`TACACS+ group settings`, `RADIUS group settings`), while
   a server line in it (`server`, `server name`, `server-private`, with or
   without a key) is another server and stays a difference, as does every leaf
   of another group.

6. **The source of the AAA client must be an address of the device.** A
   source address that no interface of the device holds, or a source
   interface that does not exist or has no address, may not be used, and the
   AAA packets may not reach the server, without a word. The leaves of
   tacctl's own server are the device's own settings (item 5), so the
   comparison now checks the one that can break the login. A Junos `system
   tacplus-server` or `radius-server <address> source-address <ip>`, and an
   IOS `ip tacacs source-interface` or `ip radius source-interface` (the
   device's own, tacctl's own from `config cisco source-interface`, and the
   one under tacctl's `aaa group server`), that matches nothing the device
   holds is a difference: `aaa` reads `differs`, `device config diff` lists
   it as a `+` line with its reason (`--json` has it as `why`), `device
   config list`, `--differs` and the CONFIG column of `device list` follow,
   and `device config plan` reports an ACCESS item, `source-address <ip> is
   not an address of any interface this login can see` or `source-interface
   <name>: no such interface with an address that this login can see`, with
   `Left alone: add the address to an interface, or change the source (not
   managed by tacctl).` The paste never fixes it and `--converge` never
   removes it. Addresses compare as parsed addresses (an IPv6 address in any
   spelling, a prefix length ignored), interface names without regard to
   case (the name is the first word of the `interface` line, so `Serial0/0.1
   point-to-point` is `Serial0/0.1`); the virtual address of a VRRP group
   and the address of `lo0` count, a deactivated interface, unit, family or
   address does not, and an interface that is shut (Junos `disable`, IOS
   `shutdown`) still holds its address: operational state is not checked.
   An interface that takes its address by itself or derives it makes every
   source possible: on Junos `family inet dhcp`, `dhcp-client`,
   `negotiate-address`, `family inet6 dhcpv6-client` and an `address ...
   eui-64`; on IOS `ip address dhcp`, `negotiated` or `pool`, `ipv6 address
   dhcp`, `autoconfig` or `... eui-64`, and `ip unnumbered`. The global IOS
   source interface is not checked while tacctl's server group holds a
   source interface of its own for the protocol, which overrides it. Only the
   source of the AAA client is checked; syslog, NTP and SNMP sources are not.
   The check assumes that the login of the pull sees every interface: a Junos
   class that hides only some of them cannot be told from one that shows all,
   and a source on a hidden interface reads as one the device does not hold.
   To tell, `device config pull` now records the addresses of the device's
   interfaces, read from the configuration it already reads (no new
   command), in `/var/lib/tacctl/devices-config.json`; no output, `--json`
   document or audit line shows them. A device pulled before this release
   has none and a login that cannot see the interfaces records none: its
   source stays the device's own, and `diff` and `plan` say once that it is
   not checked (`their addresses are not recorded (pull the device again)`,
   `this login cannot see the interfaces`), only where there is a source to
   check. The new key is ignored by every earlier release, so `rollback` has
   nothing to undo.

7. **New: `device check --sources` and `device scan --sources` test the AAA
   source addresses.** A source address the device holds can be another
   device's, or out of this server's reach, and the check of item 6 cannot
   tell. With `--sources`, the source addresses of a device's TACACS+ and
   RADIUS clients (a Junos `source-address` under `system tacplus-server` or
   `radius-server`; the addresses of the interface an IOS `ip tacacs
   source-interface` or `ip radius source-interface` names, from the interface
   facts of the last pull, the one in tacctl's `aaa group server` included)
   are tested, each but the device's registered address, at most eight per
   device: this server connects to the address, reads the SSH host key
   without logging in (the read of `device hostkey` and of the host-key scan:
   ssh-keyscan, then tacctl's own client, with the timing scale of the device)
   and compares it with the key pinned for the device. An address that does
   not answer is a warning, `source-address <address> is unreachable from
   this server; it may be unreachable by design`, and so is one whose key is
   not the device's, `source-address <address> presents another SSH host key
   (<fingerprint>), the device's is <fingerprint>: the address may belong to
   another device` (with the name of the registered device that holds the
   address, when there is one); an address from an IOS source interface is
   named `source-interface <name> (<address>)`, and an error that is not "no
   answer" reads `could not be tested: <reason>`. One info line sums up the
   device (`3 source addresses tested, all present the device's key`).
   Skipped with the reason: a source-interface whose addresses are not
   recorded (`pull the device again`), whose login could not see the
   interfaces, or whose address is learned dynamically; a loopback,
   link-local, unspecified, multicast or broadcast address; and the addresses
   beyond the eighth. Not compared: a device with no pinned key (`not
   compared: no host key is pinned for <device>`, nothing is connected to)
   and an address that presents only a key type that is not pinned (`not
   compared: presented only rsa, pinned ed25519`). In a scan, a device that
   cannot be tested is named with the reason and the last line counts them.
   The test is a warning and no more: the device keeps its state, no
   difference is counted, nothing is pinned, recorded or stored, and a pull,
   a plan, a diff and a list never run it. An unanswered address costs about
   8 seconds; devices are tested eight at a time, the addresses of one device
   one after the other, the timing scale of the device multiplies the time,
   a terminal gets a progress line on standard error, and Ctrl-C stops the
   test. `device check --json` has a `sources` array with the flag
   (`address`, `interface`, `result` `ok`, `unreachable`, `mismatch` or
   `skipped`, `fingerprint`, `pinned` and `device` for a mismatch, `source`
   and `reason` for a source left out). The audit line is `sources tested=N
   unreachable=N mismatched=N` and names no address. `scan --sources` is
   refused with `--if-stale` and `--quiet`. Both verbs stay the operator
   tier's.

8. **A user can have an email address.** `tacctl user add <name> <group>
   --email <address>` records one with the user, and `tacctl user email <name>
   [<address>|clear]` prints, sets or removes it (both are the superuser's).
   It is the key `users.<name>.email` of `store.yaml`, written only when set,
   so a store without an address is the file it was and the store version
   stays 1. The address is a plain `local@domain`: exactly one `@`, a local
   part, a domain of at least two dot-separated labels, at most 254
   characters, and no spaces, angle brackets, quotes or control characters;
   it is kept as typed, and `clear` is not an address. An address belongs to
   one user, compared without regard to case: `user add --email`, `user
   email` and the store's own validation refuse a second user with the same
   address and name the first user. `user show` prints an `Email` line for a
   user who has one, to every tier that can run `user show`; `user list` does
   not show it, and `store show --json` carries it. `user rename` carries the
   address, and `store import --replace` keeps the one an existing store has
   (a rendered or legacy file cannot hold one). No mail is sent to it, and
   changing it renders nothing and restarts no service. The address is never
   in an audit line: `--email` is a secret flag, the address of `user email`
   is written as `<redacted>` in `args=` whichever way it is typed (in the
   place of the name, with extra words), the `user email` line says only
   `op=set` or `op=clear`, and no message repeats the address. A word with
   an `@` typed in the place of a name, a group or a scope in another `user`
   verb is redacted and not repeated either, and the history of `tacctl
   shell` keeps the line up to the address (the `--email` value, the address
   of `user email`, or the first word with an `@` in any other `user` verb)
   and `…(redacted)` in place of the rest. The accounting sink takes none.

9. **`tacctl backup keep` and `backup unkeep` persist a snapshot that
   matters.** Snapshots live in `backups/`, of which this release prunes the
   oldest beyond 30 and the older releases a rollback goes to do the same
   without knowing any marker. `tacctl backup keep <snapshot> [--note
   <text>]` (the superuser's) copies the snapshot to
   `/etc/tacctl/backups-kept/<snapshot>/` (0700, files 0600), outside
   anything a retention reaches, with a file `kept` that records the note,
   who last set it (the user and the session id) and when. Keeping a snapshot
   that is kept already says so, and a new `--note` replaces the note. `tacctl
   backup unkeep <snapshot> [--yes]` removes the copy after a confirmation and
   says first when no snapshot of that id remains in `backups/` (the copy is
   then the only copy). `backup list` marks a kept snapshot (`snapshot, kept`,
   `kept only` when the original is pruned) and shows its note; `backup diff`,
   `backup restore` and `backup recover` find an id in `backups/` first and
   then among the kept copies, with the same checks, so a kept copy still
   restores after its original is gone; a restore does not touch
   `backups-kept/`; `uninstall` archives it with `backups/` when the backups
   are kept. The note is free text stored in the kept copy and is not a place
   for secrets: it is written as `<redacted>` in the audit line, which carries
   the id and `note=yes|no` only.

10. **`tacctl backup recover <snapshot>` puts back one kind of data from a
   snapshot.** `backup restore` brings back the whole state; `backup recover
   <snapshot> [--only <kind>[,<kind>...]] [--dry-run] [--yes]` (the
   superuser's) brings back a kind and leaves everything else as it is. The
   kinds are listed in one place (`recoverKinds`, `internal/cli/
   backup_recover.go`): `email` recovers the email addresses of users (item
   8), and `snmp-users` the SNMPv3 users a rollback dropped (item 16). Without
   `--only` it recovers every kind. For `email` it reads the snapshot's
   `store.yaml` and sets the address of each user who has one there and exists
   now with none, through the same validation as `user email`, so an address
   still belongs to one user. A user who no longer exists, a user who has
   another address now (the current one is kept) and an address another user
   holds now are skipped and named; a user who has it already is nothing to
   do. The lists name users, never an address. The snapshot is found as
   `backup diff` and `restore` find one (item 9): in `backups/`, then among
   the kept copies, so a snapshot a retention pruned is still recovered from
   its kept copy, which is named with the command that removes it (`backup
   unkeep`). `--dry-run` lists and changes nothing; otherwise it asks for
   confirmation (`--yes` does not), takes a snapshot of the current state
   first (the retention keeps the one being read) and ends with the numbers
   recovered and skipped. The audit line `backup recover id= pre= kinds=
   restored= skipped=` holds counts and snapshot ids, never an address.

11. **A rollback removes the email addresses, after a snapshot that it
    keeps.** No older release knows `users.<name>.email`, so every `tacctl
    rollback` target removes it from `store.yaml`, the `0.2.22` target and the
    ones that return early included. The dry run names the users who have an
    address, never the address, in a warning, so `--apply` needs `--yes`; it
    takes the snapshot first (the `0.2.22` target takes one only when an
    address stands, or an SNMP credential file in version 2 has to be
    converted, item 14) and keeps it (item 9): the older release prunes
    `backups/` by its own retention and knows no marker, so the snapshot is
    copied to `backups-kept/`, where no retention reaches it, with the note
    `rollback to <target>: dropped the email addresses of N users` (a count,
    no name and no address). The apply names the snapshot, the kept copy and
    the command that puts the addresses back once this release is installed
    again (`tacctl backup recover <snapshot> --only email`, item 10; `backup
    unkeep` removes the copy after that), and the audit line of the rollback
    carries the kept snapshot's id and the users (`kept=` `email-users=`),
    never an address. A store that cannot be read refuses every target. Until
    the older release is installed, `tacctl user email` and `tacctl user add
    --email` write the key again, and the command says so.

12. **A user change syncs this server's own accounts at once.** After
    `tacctl user add` the new user could not log in to this server to change
    the password, because the account and its UID were made by the next `host
    sync` of the server. `user add`, `remove`, `rename`, `move`, `enable`,
    `disable`, `scope add|remove|replace|remove --all` and
    `require-password-change` now run the accounts-only sync of `host sync
    <this server>` themselves, once the change is stored and the service
    restarted, when the server is enrolled (`host enroll --local`): once for
    a change of several users, with no snapshot of its own, and without the
    set-up of the server's own login scope, which `host sync` and `host
    enroll --local` keep. One line says what was done (`This server's
    accounts were synced: 1 created (UID 80003).`: the counts of accounts
    created, updated, renamed and removed, no name but the user's own); the
    sync's own lines are not shown, its warnings are. A sync that fails is a
    warning with the retry command (`tacctl host sync <name>`) and what the
    script said as plain lines under it, never a second level; the change
    stays and the command exits 0. A server that is not enrolled gets no sync
    and no word about one. `user passwd` syncs only when it enables a
    disabled user; `user list`, `show`, `email` and `verify` never do. The
    group verbs keep their own sync after a lowered tier. The warning
    `'<user>' must change the password, but the account is made at the next
    sync of this server` is gone, and so are the red lines `'<user>' keeps
    the groups of the old tier` of the user verbs: a sync that fails is the
    one warning.

13. **The notices of a user change are two levels, and the hosts it reaches
    are offered a sync.** INFO says what was done (the change, the restart,
    the sync); WARN says that something failed or that the operator has to
    act; a fact is said once. `user add` says the password-change rule of the
    new user in one line, `user require-password-change` says its result in
    one line (`Flagged 2 (bob, carol), skipped 1 (1 superuser), already
    required 0: each can log in to tacctl only, and ...`; `Cleared 1 (bob),
    not required 0.`), and a password change that could not be required of a
    new user is a warning, as it is for `user passwd`. The other enrolled
    hosts a change reaches are named in one warning with the command that
    syncs them (`tacctl host sync web1 web2`, `--all` above four hosts), for
    `user add`, `remove`, `rename`, `move`, `enable`, `disable`, `scope`,
    `passwd` and `require-password-change`; on a terminal the verb then asks
    `Sync these hosts now? [y/N]` (the default is no, and `--yes` or any
    other option does not answer it), and with no terminal the warning is
    all. Yes runs `host sync` of just those hosts and says so in one line.
    `tacctl passwd` informs of the hosts and offers nothing. `user rename`
    names the hosts only when the user has a UID, or the new name has one,
    as before, and a move, a scope change and a removal name them now too. A
    host is named only when its own account of the user changes: disabling or
    enabling a user who must change the password names none, as the account is
    expired on the other hosts already, and a name that is no Linux account
    name names none.

14. **The SNMP credential files hold a pool of v3 users, and a rollback
    writes version 1 again.** `snmp.yaml`, `snmp/<scope>.yaml` and
    `snmp/devices/<device>.yaml` are version 2 (`users:` and `default:`: a
    pool of v3 users, a name and two passphrases each, and the default user
    or none); a version 1 file (one v3 user) reads as a pool of one user that
    is the default, nothing rewrites it at the upgrade, and a command saves
    version 1 again whenever the content fits it (a community and at most one
    v3 user, that user the default) and version 2 only for what version 1
    cannot hold: a second or a non-default user, a default that names another
    level's user, and a device's file that counts without an `snmp:` entry in
    `devices.yaml` (the older releases ignore a version 1 file there). One
    writer chooses (`Creds.Text`), so a community saved by this release is a
    file 0.2.22 reads; a device's file follows its entry (version 2 while it
    has none, version 1 once any setting gives it one when the content fits
    it, version 2 again if the entry is emptied, a registry import included),
    so a command does not leave a device with a version 1 file that the older
    releases ignore: it says so when it rewrites such a file as version 2 (the
    device's own file stays in force), and a file it cannot write is a
    warning that names the command that writes it again, with exit status 1
    when the file is then ignored. A device reads with its own default
    user, else its scope's, else the config's, which may name a user of its
    scope's pool or the config's (never a user that is in no pool it may use:
    that is an error naming the command that fixes it, not another user), and
    a user name stands for one user across the pools a device can see.
    No older release reads version 2 ("unsupported version"), so every
    `tacctl rollback` target writes the files in version 1 after the snapshot
    (an entry of `rollbackAdditions`, in
    `internal/lifecycle/rollback_snmp_pool.go`): the community stays, and a
    level keeps its default user and drops the rest. A level with several
    users and none that is its own default has no answer, and the rollback is
    refused naming the level; a device that chose a user of its scope's or
    the config's pool loses the choice; a device with no `snmp:` entry in
    `devices.yaml` loses its file whole, since the older releases ignore the
    credentials of such a device and would otherwise hand it to another
    level's credentials unseen. The dry run names the levels and counts the
    users, never a name or a passphrase, in a warning, so `--apply` needs
    `--yes` when anything is dropped; a rollback that drops none only
    rewrites the files. The snapshot is kept (item 9) with a note that
    counts what was dropped (`rollback to <target>: dropped 2 SNMPv3 users in
    2 levels`), the audit line adds `snmp-users=N snmp-levels=M
    snmp-choices=K snmp-devices=P`, and the apply names `tacctl backup
    recover <snapshot> --only snmp-users`. Until the older release is
    installed, what makes version 2 again is a second or non-default user, a
    default naming another level's user, or a user of its own for a device
    with no `snmp:` entry; the apply says so. A rollback of a state with
    version 1 files only converts nothing.

15. **SNMPv3: a pool of users for each level, one default.** The version, the
    port, the timeout and the two protocols stay one setting for the config, a
    scope and a device; the v3 users are now a pool of names with their
    passphrases and a default user or none. `config snmp v3-user`, `scope snmp
    <scope> v3-user` and `device snmp <device> v3-user` take `add <user>
    [--default] [--stdin]` (and `--auth`, `--priv` for the config and a
    scope), `remove <user>`, `default [<user>|--none]` and `list`; the old
    `v3-user <user>` is not accepted (it fails with the usage of the new
    verbs). Adding a user changes nothing but the pool: it no longer sets the
    version, so `config snmp version [v2c|v3]` is new (a scope's and a
    device's `version` are as before) and `--default` makes the new user the
    level's default. A device reads with its own default user, else its
    scope's, else the config's, and `device snmp <device> v3-user default
    <user>` may name a user of its own pool, its scope's or the config's. A
    name stands for one user across the pools a device can see (the config's
    against every scope and device, a scope's against the config and its
    devices, a device's against its scope and the config), so a scope's user
    cannot shadow the config's: adding a name another pool holds is refused
    and names the level, and a user that a device's default names cannot be
    removed. A chosen user that is missing, or lacks a passphrase, is an error
    that names the command that fixes it (`tacctl scope snmp lab v3-user add
    alice`), never a fallback to another user; the walkthroughs and the
    rendered blocks name only the user in force, and their placeholder for a
    missing user names the new verb. A credentials file of version 2 (item 14)
    counts for a device without the `snmp:` map of the registry that version 1
    needed. `show --reveal <user>` prints one user's passphrases; every reveal
    that prints a user's passphrases logs `secret-read ... user=<name>`.
    `device show --json` and `device check --json` gain `v3_users` (the names
    in the device's own pool) and `v3_default` (its own default) beside
    `v3_user`, the user in force. The passphrases are entered as before (asked
    twice, or `--stdin`; at least 8 characters), the audit line masks any word
    typed in their place, and the shell history masks them too. An engineer
    reads `v3-user list` and `default` of their own scopes and devices and may
    reveal a user of the level's own pool or the user in force, never another
    user of the config's pool; changing a default (`default <user>`, `default
    --none`) is the superuser's. Below the engineer tier an error about a
    chosen user does not name it (`device check`, `device scan`), as `device
    show` does not. `config validate` warns (section `snmp_users`) when two
    pools a device can see hold the same user name under the scopes as they
    are now; the device's own pool is searched first, then its scope's, then
    the config's.

16. **`backup recover --only snmp-users` puts back the SNMPv3 users a rollback
    dropped.** It reads the credential files of the snapshot and adds each
    user to the pool of the same level now, and a default where the level has
    none and the user it chose is there (a device's may be a user of its
    scope's pool or the config's that the same run restores); it never
    overwrites a default, and a default that named a user of the level's own
    pool is not given to another pool's user of the same name. A scope or
    device that no longer exists is skipped and named, a user the level has
    already is nothing to do, and a name another pool that can see it holds
    now is skipped (the current user is kept) and says which pool. The dry run
    lists levels and counts, never a name or a passphrase; the audit line
    carries counts and snapshot ids.

17. **`device clone <name> <new> --staging <bench-ip>` registers a copy of a
    device's intent at its bench address.** A device that will be replaced is
    provisioned from the one it replaces: the copy has the registry's settings
    (vendor, ssh port, description, location, legacy-ssh, ios-syntax), the
    SNMP settings and credentials file (the community and the pool of v3
    users, the default included), the NETCONF settings, the timing scale and
    the configuration blocks with their list in `tacctl.yaml`. It has none of
    what belongs to the one device that is there: its address, its name, its
    DNS name (it names the original), the pinned host keys, the acknowledged
    notices, a break-glass hold and the configuration record. `--staging` is
    required, since the registry holds one device for each address; the bench
    address is added to the scope of the original as a /32 before the registry
    is written, as `config <vendor> --staging` does (an address the scope
    answers already gets a staging entry without a /32, written once the
    registry line is, which nothing takes out of the scope, and which lasts
    until the device is seen at another address, `device rename --replace`
    ends it or a superuser removes it: a clone that is removed later leaves
    it, as a staging /32 is left; an address already staged for a host or
    another device is refused before the snapshot; an entry with no name, from
    `config <vendor> --staging <ip>` without `--name`, is the bench device's
    and is named for the clone once it is registered, and named back if the
    clone fails), and a device no scope answers is refused. The new name
    follows the rules of `device add` (lower case, not taken, not generic
    unless `--allow-generic`). Every refusal, those of the staging address
    included, comes before the one snapshot; what can be read is read before
    anything is written, and a write that fails takes the registry line, the
    files and the /32 back. An engineer clones the devices of their own
    scopes, the SNMP credentials included (they can read them there); the verb
    gives them no way to set SNMP settings that are not a copy of the
    device's. The audit line is `device clone from= to= address= scope=
    snmp_users= block_files= count=1`, counts and names, never a credential,
    and the entry without a /32 is audited as the add of a /32 is, `scope
    staging add cidr= scope= device= covered=yes`. The engineer's sudoers rows
    gain `device clone *`; the texts that `tacctl rollback` puts back for the
    older releases do not have it: the `0.2.22`, `0.2.21` and `0.2.20` targets
    rewrite the per-tier drop-in, when it is exactly this release's text, with
    0.2.22's (`tier.Sudoers0222`, after `visudo -cf`), and the older targets,
    which recognise that text as an older one, put back their own. The staging
    file's line gains an optional sixth field, `covered`, for the entry of an
    address the scope answered already. An older release reads the line as any
    other and writes it back without the field, and its sweep and `scope
    staging remove` take the /32 of the entry out of the scope, a prefix of
    the scope's own included: every target drops those entries from
    `state/staging` after the snapshot, names them in the plan and asks for
    nothing (no warning, no `--yes`). A clone that still waits for its `device
    rename --replace` loses its entry, and 0.2.23 cannot write it again after
    a re-upgrade: the `--replace` then refuses it as not staged. The way back
    is to remove the clone and clone again from the original, or to restore
    the snapshot.

18. **`device rename <replacement> <name> --replace` puts a device registered
    at a bench address where the device it replaces is.** The original is
    removed with its files (its SNMP credentials file, its configuration
    blocks and their list, its configuration record, its acknowledged
    notices); the replacement takes its name and its address, keeps its own
    pinned host keys and settings, and takes the original's DNS name when it
    has none. The replacement must have a staging entry (`device clone`, or
    `config <vendor> --staging --name` for a bench address no prefix of the
    scope covers: the /32 of its bench address, or, for a clone at an address
    its scope answers already, the entry alone): its /32 ends in the scope
    that holds it, the original's own staging entries stay (they name the
    device now at its address), and the replacement is answered by the scope
    of its new address, which the plan says when it is not the scope of its
    bench address. A break-glass hold on the original is shown in the plan and
    cleared as `breakglass release` does (one render, the backends that serve
    the address restarted); it is never moved to the replacement, and a
    replacement with a hold of its own is refused until it is released. An
    original with a hold needs the superuser, and an engineer is refused
    naming it. The plan lines come first, then one question: a closed stdin is
    a no and `--yes` is the only way to skip it. One snapshot covers all the
    steps. A file of the original that cannot be removed, or of the
    replacement that cannot take the name (its SNMP credentials, blocks or
    record), fails the verb with exit status 1 and names it, rather than
    leaving the device on the original's files with a warning; and the staging
    entry follows the rename before the /32 ends, so that one that cannot end
    names a device that is registered. The audit line is `device replace old=
    new= address= hold_cleared=yes|no snmp_files= block_files= notices=
    count=1`, with `scope staging done` for the /32 and `breakglass release`
    for a hold. No stored format changes and no sudoers row is added (`device
    rename` has one), so `tacctl rollback` has nothing to undo for it.

19. **The client script writes and removes sshd's lockdown drop-in, and speaks
    protocol 7.** A host enrolled in a scope that is locked down gets one
    static sshd drop-in, `/etc/ssh/sshd_config.d/00-tacctl-0-lockdown.conf`,
    with `Match Group tac-users,!tac-superuser` and `PubkeyAuthentication no`,
    `AllowTcpForwarding no`, `AllowStreamLocalForwarding no`, `X11Forwarding
    no` and `AllowAgentForwarding no`: it closes ssh key logins and every
    forwarding for each account of tacctl's tiers that is not a superuser. It
    matches the tiers' groups, not the store's, so it cannot tell the groups
    of a lockdown apart; the provisioning login has no `tac-users` group and
    is not matched. The header of the script has one new variable,
    `TAC_LOCKDOWN` (`on`, or `on-end`, which also ends the live sessions of
    the matched accounts; with none the drop-in is removed), so the script
    protocol is 7, and `host show --check` reports a host that ran protocol 6
    until its next sync. Both forms of the script write or remove the file: a
    sync (`--accounts-only`) and an install.

    The file is checked before sshd reads it, with `sshd -t` and with `sshd -T
    -C user=<account>,host=localhost,addr=127.0.0.1,laddr=127.0.0.1, lport=22`
    for one account it matches (the five keywords are `no`) and one it does
    not (what sshd says is what it was before); a failed check puts the old
    file back and fails the run, and so does a `sshd -T` that itself fails,
    which is said as that (the first line of what sshd printed), not taken for
    a keyword that is not set. A host whose `sshd_config` does not include its
    `sshd_config.d` directory (RHEL 8 and OpenSSH before 8.2) is refused
    before anything changes, because the file would be silently inert and only
    look like a lockdown, and so is a run started from a tacctl account that
    is not a superuser (a member of `tac-users` and not of `tac-superuser`,
    named in the message), as when the host is provisioned through one: the
    lockdown would close that account's key and with it the way to the host.
    The check is made again, for runs over ssh only, right before the file is
    written, because the sync in between can make the account a member (it
    creates `tac-users` and adds the accounts of the scope), and it is skipped
    for the server's own script (`TAC_LOCAL=1`), which tacctl runs locally: an
    engineer or operator running a user verb there loses no ssh login.

    sshd is reloaded, never restarted (`systemctl reload`, or the SIGHUP to
    the process its pid file names where there is no systemd, as in a
    container), and `restorecon` runs on the file. The state file
    `/var/lib/tacctl-client/lockdown` says what the running sshd may enforce:
    `on` once the file is loaded, `off` while a lift is under way. A reload
    that fails, after a write or after a removal, fails the run and is tried
    again by the next sync, which finishes it even when the file is gone (a
    lift is not forgotten because its file was removed first).

    `on-end` ends the live sessions after the file is in place and sshd is
    reloaded: `loginctl terminate-user` for each matched account where
    systemd-logind knows it, else its processes are ended; root, the
    superusers, the provisioning login, the account the script was started
    from (`SUDO_USER`, `LOGNAME`, `USER`) and any account under UID 1000 (a
    system account, such as the one sshd's listener runs as) are never
    touched, the last one with a warning. `client-remove.sh` (`config linux
    remove-script`, `host unenroll`) removes the file and reloads sshd. A lift
    on a host whose sshd is gone says that nothing was reloaded. The name
    sorts before `00-tacctl-engineer.conf` and the console's drop-in, in the
    byte order and in a locale's, so its values are the first sshd takes (the
    engineer drop-in may let agent forwarding through); the test hooks
    `TACCTL_CLIENT_LOCKDOWN_DROPIN`, `TACCTL_CLIENT_SSHD_CONFIG` and
    `TACCTL_CLIENT_SSHD_PIDFILE` move the paths for the test sandbox. The
    verbs that set the state come with the next item.

20. **`emergency lockdown` closes the enrolled hosts too.** `enable` and
    `disable` change the devices as before, then name the scope's enrolled
    hosts with the command that settles them (`tacctl host sync web1 web2`)
    and, on a terminal, ask `Sync these hosts now? [y/N]`. Only the long
    `--yes` answers yes for you (new on both verbs); with no terminal nothing
    runs and the notice is all. The exit status stays 0 when hosts are left to
    sync (the lockdown on the devices is in force; the notice is a warning
    that names them), as for the hosts a user change reaches. The sync is the
    client script of item 19: the hosts get sshd's lockdown drop-in (no key
    login, no forwarding for an account that is not a superuser's), and
    `enable` ends the live sessions of those accounts on each host once, at
    the sync of a host that waits for it. `disable` ends nothing, and a host
    synced later or enrolled while the lockdown stands only gets the drop-in.
    A host knows the tiers' groups, not the store's, so on the hosts the
    lockdown closes every account that is not a superuser's: when the groups
    it locks leave out users of the scope, `enable` says so in red, naming
    them, before it asks for the scope's name, and it names a host that is
    provisioned through a tacctl account that is not a superuser's, which the
    sync would refuse. The server's own console users are closed and ended
    like any host's.

    A host that is unreachable, held or refused (a sshd that does not include
    `sshd_config.d`) stays on a list in the lockdown's record
    (`emergency.lockdown.<scope>.pending`, host names). At `enable` every host
    of the scope is on it, read when the record is written, after the name is
    typed. At a full `disable` every enrolled host of the scope is on it, the
    ones that waited for the start too, since a listed host may hold the file
    (a run that failed after the script wrote it) and a sync of a host without
    the file removes nothing; a lockdown lifted while hosts are on the list
    stays in the record with no group and those hosts. `emergency lockdown
    status` shows the hosts the drop-in has not reached (and a lifted record
    that waits, in `--json` too, with `"lifted": true`) and the command,
    `status --json` has `hosts` and `pending_hosts` (and `lifted`: an element
    with `"lifted": true` is a lockdown that was lifted and waits for hosts,
    with no groups and no locked users, a kind of element the array did not
    hold before, so a consumer must read that field to tell it from a standing
    lockdown), and `config validate` warns of them. A host comes off the list
    when a sync or an enrolment of it succeeds, but only if its script was
    written for what the record still says (a sync that started before a
    `disable` does not clear the host the `disable` just listed); a record
    with no group and no host goes. `enable` or `disable` on a scope offers
    the hosts that wait again. `host forget` and `host unenroll` drop the name
    (`host forget` says that the file stays on a host it had reached, or that
    waits to lose it), `host rename` follows it, and `host move` into a scope
    that is locked down gives the host the step that ends its accounts'
    sessions (the list of the scope it leaves loses the name; the script it
    runs removes or writes the file as the new scope says). A script written
    by `config linux script` for a locked scope carries the drop-in. `host
    show --check` compares the file with the scope's state (missing under a
    lockdown, present without one, or removed with sshd not yet told); a host
    that a sync cannot lock down is told the real reason and not a sync (it
    has no sshd, which is a note; its `sshd_config` does not include
    `sshd_config.d`; it is provisioned through a tacctl user that is not a
    superuser). The log has `hosts=<count>` on the `enable` line and
    `emergency lockdown hosts action= scopes= hosts= synced= pending=`, host
    names only.

    **Restore.** The hosts keep the file whatever a restored record says, so a
    restore that ends a lockdown (a snapshot taken before it) writes a lifted
    record that lists every enrolled host of the scope, one that brings a
    lockdown back or changes its groups lists every host as waiting, and the
    report names the hosts and the command; a lockdown that is the same is
    left as the snapshot has it.

    **Rollback.** 0.2.22 and older refuse the `pending` leaf and cannot lift
    the drop-in on a host, so `tacctl rollback` to any target is refused (the
    dry run too) while a lockdown stands on a scope that has an enrolled host,
    while a lifted one still waits for a host, and while a list names a host
    that is not enrolled any more; the refusal names the hosts and the
    commands (`emergency lockdown <scope> disable`, then `host sync <hosts>`).
    A lockdown on a scope with no enrolled host is taken over by 0.2.22 to
    0.2.19 as before, and the older targets refuse every lockdown as before.

## 0.2.22 (2026-10-29)

1. **A device `ssh-keyscan` reads nothing from, but plain `ssh` reaches, gets
   its host key read.** `device hostkey <name> accept|set`, `device add`,
   `device onboard` and the host-key re-scan of `device scan` and `device
   check` refused such a device with `(ssh-keyscan)` only. `ssh-keyscan` gives
   up after 5 seconds and prints nothing for a server that is slow to greet,
   and it prints nothing for a refused connection or an address nobody
   answers at either; only a name that does not resolve produces a message
   (`getaddrinfo <host>: Name or service not known`). When `ssh-keyscan` reads
   no key and prints nothing, tacctl's own ssh client (no password sent) now
   reads the keys once, without the one-type retry, as nothing shows the
   device accepted a connection. Its TCP connect is bounded by 3 seconds and
   its handshake by 10 as before, so a refused device costs nothing more,
   and a filtered or powered-off address costs 3 seconds more per scan. The
   keys are read one type after the other, so a device that is slow to greet
   can take several seconds. A name that does not resolve costs one
   `ssh-keyscan`. When the built-in client reads nothing either, the refusal
   reads `(ssh-keyscan, and tacctl's own ssh client)`, with a line to see the
   key by hand, `ssh-keyscan -T 30 [-p <port>] -t ed25519 <address>` (also
   `-t ecdsa`, `-t rsa`), and the two ways to accept a key by its
   fingerprint, `--host-key SHA256:<fp>` and `device hostkey <name> set
   SHA256:<fp>`. A `legacy-ssh` device, a device that
   answered, `device enroll` and `device collect` are scanned as before, and
   so is the diagnosis `tacctl ssh` prints after an ssh that ended with 255.
2. **A Junos virtual chassis whose master answers without a label is applied to.**
   `device config apply` failed at the check on a virtual chassis with `a
   line "configuration check succeeds" outside the members' answers`: the
   local (master) member answers `commit check` and the commits without a
   label, and only the other members get a header (`fpc1:`, `fpc2:`). The
   master's success comes first, and on a commit its `commit complete` is the
   last line, after the other members' blocks. tacctl now reads the lines no
   label opens as the answer of the one member of `show version` that has no
   block, and holds them to rules like the others': its lines are the check
   (optional on a commit) and, on a confirmed commit only, the note, then
   `commit complete` last; every other member's block is the check (optional
   on a commit), `commit complete` and, on a confirmed commit only, the note,
   which each member of a confirmed commit must print as the real chassis
   does, so a confirmed commit without it is refused. A failing text, a
   missing last line, an extra line, a label twice and two members without a
   block still fail the step, and the error names the member and its line. A
   single member, two routing engines, a cluster and a chassis in which every
   member has a label are read as before.

3. **User names are letters, digits, `_` and `-` again.** Since 0.2.21 every
   user has an account on the tacctl server, and a name with a period cannot
   be a Linux account name, so such a user could not be created properly or
   change a password. `user add` and the new name of `user rename` refuse a
   period with `Username must contain only letters, numbers, underscores and
   hyphens (a period cannot be part of a Linux account name).` Device and host
   names keep their periods (fully qualified names); group, scope and class
   names never had them. A user already stored with a period (0.2.20 and
   0.2.21 allowed it) stays readable: every store command still runs, and the
   user can be shown, listed, disabled, moved, given scopes, removed and
   renamed, so `user rename alice.smith alice-smith` is the way out. `passwd`,
   `user passwd` and `user require-password-change` follow the new rule for
   that user until it is renamed (a user that stands gets the line `rename it
   first: tacctl user rename <name> <new-name>`), `config linux uid <user>`
   prints its number if the ledger has one but `config linux uid <user> <uid>`
   is refused, and `host sync` still skips it. `config validate` reports each
   such user as an error with the ready command `tacctl user rename <name>
   <new-name>` (also in `--json`, section `names`), and `config validate
   --fix-names` does not offer one. `tacctl upgrade` refuses while the store
   has one, listing each user with that command. Rename such a user before
   upgrading from 0.2.20 or 0.2.21: the upgrade of those releases has already
   replaced `tacctl` and the tacquito build when the new `tacctl` refuses (the
   store, the configuration and the services are not changed, and the refusal
   says so), and `tacctl upgrade` run again after the rename finishes it.
   `tacctl rollback` keeps refusing them for every target but 0.2.21 and
   0.2.20, which read them (a restored snapshot of 0.2.20 or 0.2.21 can bring
   one back).
   The refusal of a rename to a name with a period and its notes are gone, as
   that name can no longer be made. The older entries of this file stay as
   they were written.
4. **The command names of the top-level list are teal.** The `?` list of the
   shell and the console, Tab's columns, the `Usage:` rows and `-h` /
   `--help` showed the command names (`device`, `user`, `scope`) in bright
   white, while the sub-commands, fixed words and options were teal, so the
   list at `tacctl>` looked unlike the one after a sub-command. Command
   names, sub-commands, fixed words and options are now all teal, and the
   live names (users, groups, devices, hosts) stay bold. The colour is
   emitted where it was: on a terminal, off in a pipe, with `NO_COLOR` and
   `TACCTL_COLOR=never`, and in the console as `console color` says.

5. **`host list` shows what `device list` shows of a device.** Its table has
   STATE after SCOPE (`configured` when the host's scope exists,
   `unconfigured`, a `stale` mark, and `BREAK-GLASS` in place of both while the
   host is held; the column used to be the last and appeared only while a
   hold was in the caller's scopes), LAST SEEN and BY from the seen cache, and
   NOTICES last; a line under
   the table gives the age of the seen data (`seen data as of ...`) and how
   many notices are open (`tacctl device notice list` lists them), and the
   heading counts the hosts (`Enrolled Linux hosts (2), of 5` when narrowed).
   The new options narrow the list as `device list`'s do: `--name <text>`,
   `--ip <addr|cidr|text>` and `--scope <scope>` take one value or a comma
   list, `--stale` keeps the hosts not seen for stale-days, and all must
   match. ADDRESS is the address recorded at the last enroll or sync, else the
   single address of the host's scope (a host never synced shows it now, where
   it showed `-`), the address LAST SEEN is looked up by. An engineer's list
   and counts hold the hosts of their own scopes only; this server's own
   login still shows `-` as its scope and `--scope` never selects it.
   `host list --json` has the new fields `state`, `seen` (as in `device list
   --json`, absent when the address was never seen) and `notices`, and its
   `address` follows the rule above; the fields it had are unchanged.

6. **`device list` lists network devices only; the hosts are in `host list`.**
   `device list` showed the registered devices and the enrolled Linux hosts
   in one table (heading `Registered devices (n) and enrolled hosts (m)`, a
   `linux` vendor), the tacctl server's own entry among them. It now lists
   the registered devices alone, heading `Registered devices (n)`, in the
   table and in `--json`, which loses the rows with `"source": "host"`. A
   script that read the hosts from `device list` or `device list --json`
   breaks and reads them from `host list` or `host list --json` (item 5: the
   same fields and filters). `--vendor linux` is a vendor no device has,
   like any other unknown name (it matches nothing), and there is no
   `--hosts` option and no alias. The word, `--name`, `--ip`, `--scope` and
   `--stale` no longer match a host, and the counts of the heading leave
   them out. `device show`, `check`, `hostkey`, `notice` and the other verbs
   that take a name still take a host's, and `device notice list` still lists
   the hosts' notices; their behaviour does not change.

7. **`device list --differs` lists the devices whose configuration differs.**
   It keeps the devices whose last pull differs from what tacctl renders
   now, computed from the pull records with no login, the way `device config
   list --differs` does (one shared computation, so both name the same
   devices): after a change of the store, `tacctl device list --differs` is
   the list of devices to pull or plan. It is the operator tier's, like the
   CONFIG column (a read-only user is refused, as for `--scan`), and an
   engineer gets the devices of their own scopes. The CONFIG column then
   says `differs`, and `device list --json` has `config: "differs"` and the
   new field `differs_in`, the sections that differ (as `config list
   --json`); without the option `device list` still reads the record only and
   has no such field. `device list --stale` is still the devices not seen for
   stale-days, where `device config list --stale` is the devices never read,
   failed or differing. `--stale`, `--unconfigured` and `--differs` now count
   as narrowing the list: the heading says `Registered devices (1), of 5` and
   an empty result says `None match.` (it said `None. Register one with...`
   for `--stale` and `--unconfigured` over a registry with devices). The usage
   of `device list`, its Tab completion and the manual page show the option.

8. **`--yes` has no `-y` shorthand.** `-y` looked out of place and was too
   easy to type without thinking, so every command that took it takes `--yes`
   only: `install`, `uninstall`, `backend enable|disable`, `log clear` (which
   also takes `--force`), `config validate --fix-names`, `host enroll`, `host
   move`, `host rename`, `host forget`, `scope block` and `device block`
   (`set`, `remove`, `edit`, `adopt`), `device remove`, `device import`,
   `device address`, `device vendor`, `device location`, `device hostkey
   accept`, `device collect --register`, `device sync`, `device config apply`
   (with `--confirmed`) and `device config shapes seed`. A script that passes
   `-y` now fails with the usual refusal of an argument the command does not
   know (`Unknown option: '-y'`, `Unknown argument: '-y'` or `Unknown flag:
   '-y'`, with the usage line) and changes nothing: change `-y` to `--yes`.
   `log clear -y` is refused the same way, as is any word but `--force` and
   `--yes` (it was passed on and left the question asked). The usage lines,
   `help`, the shell, the completion scripts, the manual page and the docs
   name `--yes` only. The older entries of this file stay as they were
   written.

9. **`host sync --concurrency <n>` syncs several hosts at once.** `host sync`
   took its hosts one after the other. `--concurrency <n>` (1 or more, the
   default 1 is as before, byte for byte) runs n hosts side by side with the
   runner `device config pull` uses. Each host's output is held and printed
   whole in the order the hosts were typed, so lines never mix; the lines,
   the final status (1 when a host failed, the others still run) are those of
   a sequential run; each host's audit line is the same as in a sequential
   run, written when that host ends. What the hosts write on the
   server (the UID ledger, the host records, the device registry, the staging
   addresses) is written one host at a time. Nothing is asked and no terminal
   is used with more than one host at once: ssh runs in BatchMode (a key or the
   agent; no password or passphrase) and the remote sudo is `sudo -n`, so the
   login must be root or have passwordless sudo, and the questions about the
   home directories of removed users are not asked. Those homes are kept, as
   with no terminal, and the host says so after the line that names the
   removed users (`web1: the home directories of removed users are kept, as no
   questions are asked with --concurrency above 1: add --remove-home to delete
   them, or sync web1 alone to be asked.`); `--remove-home` deletes them.
   Registrations that share an ssh target and port are synced one after the
   other, as they share one connection. Ctrl-C stops the run as it stops a
   sequential one: no further host is started, the connections of the hosts
   under way are ended and those hosts are reported, recorded and audited as
   interrupted, not as script failures, and the hosts not started are named
   (status 130). Nothing carries the interrupt to a script already running on
   a host, as a terminal does in a sequential run, so that script may finish.
   With one host `--concurrency` changes nothing. There is no `--timeout` and no
   `--max-failures`: a time limit would cut a script off in the middle of its
   account changes.
10. **`host check --concurrency <n>` checks several hosts at once.** `host
   check` read its hosts one after the other. `--concurrency <n>` (1 or more,
   the default 1 is as before, byte for byte) reads n hosts side by side with
   the runner `host sync --concurrency` uses. Each host's text, with what the
   host prints on standard error, is held and printed whole in the order the
   hosts were typed, a held host in its place, so the report, the `--json`
   array, the count and the exit status (1 when a host differs or could not
   be checked) are those of a sequential run. Nothing is asked and no terminal
   is used with more than one host at once: the login runs in BatchMode (a key
   or the agent; no password or passphrase) and the remote sudo is `sudo -n`,
   so the login must be root or have passwordless sudo. Hosts that share an
   ssh target and port are checked one after the other. Ctrl-C stops the run
   as it stops a sequential one: no further host is started, the reads under
   way are ended and give no result, and the hosts not started are named
   (status 130). With one host `--concurrency` changes nothing. There is no `--timeout` and no `--max-failures`.

11. **An unknown sub-command is one short answer, not the usage.** `tacctl
   device config seed jr1` (`seed` belongs under `device config shapes`)
   printed `[ERROR] Unknown subcommand: 'seed'` and then the whole usage page
   of `device config`. Every command with sub-commands, and every verb that
   takes a word after a name (`scope secret <scope> <verb>`), now answers a
   word that is none of them on standard error with the error line, a `Did
   you mean` line when something fits, and `Run 'tacctl <command> -h' for
   usage.`, exits 1, and prints nothing on standard output:
   ```
   [ERROR] Unknown subcommand: 'seed'
   Did you mean: tacctl device config shapes seed?
   Run 'tacctl device config -h' for usage.
   ```
   The hint names the sub-commands of that command within two letters of the
   word (`lst` → `tacctl scope list`, the rule of an unknown first word), or,
   when the word is a verb further down the command, the commands that have it
   (`seed` → `device config shapes seed`; `apply` below `device` →
   `device config apply`); in `tacctl shell` and the console only the commands
   the tier can run, and for a command run under `sudo` those of the caller's
   tier. `user`, `group`, `config`, `backend`, `backup`, `log`, `store`,
   `config allow|deny|linux|sudoers [tiers]` and `group preset` printed their
   usage (or `Unknown store subcommand`, `Invalid subcommand ... Use: ...`)
   for such a word and answer the same way now. Where they printed a
   bare usage, a word that starts with `-` (a flag may come before the verb:
   `log --backend tacacs tail`), `help` and no word keep printing it; `host`
   has no `help` word, so `host help` is an unknown sub-command, as it was.
   The refusal of `scope mgmt-acl` no longer repeats its verbs in the error
   line (`tacctl scope mgmt-acl -h` lists them). The pointers `Run 'tacctl scope
   prefixes <scope>' for usage.` and the like are the `-h` form (`tacctl scope
   prefixes -h`).
12. **An unknown sub-command of a command with fixed sub-commands no longer
   asks for the sudo password first.** Only an unknown first word was
   answered before `sudo` (0.2.19); `tacctl device config seed jr1` asked for
   the password (`[sudo] password for ...`) and only then said `Unknown
   subcommand`. `tacctl` now walks the command tree with the words typed, as
   the user, before it runs `sudo`, and answers the first command with
   sub-commands that is given a word that is none of them with the same short
   answer as any unknown sub-command (error line, hint, pointer, exit 1), in
   the plain command, in `tacctl shell` and at the console, with no password
   asked and no process started. It looks at the fixed words of the tree only.
   A word that follows a name or a value (`scope secret lab shwo`, `user scope
   alice bogus`, `scope prefixes lab bogus`, `host provisioner web1 bogus
   rotate`: a scope, a user and a host are root-only data), the words after a
   command that has no sub-commands, a flag and its value, a verb of another
   family (`device config shapes seed jr1` is not `device config seed`) and a
   word that starts with `-` are left to `sudo` and the command, which ask for
   the password and answer as before; so is a verb that exists but that the
   caller's tier cannot run (the tier check says so). In a managed shell or
   console, a mistyped line that `sudo` used to refuse is now reported as
   `Unknown subcommand` instead of a tier denial. Nothing of tacctl's state is
   read, so the hint of this answer cannot know the caller's tier outside
   `tacctl shell` and the console, and may name a verb the tier cannot run;
   the answer that comes after `sudo` is filtered.

13. **`server show`: this server at a glance.** `tacctl server show [--json]`
   prints the address devices and hosts reach this server at (the setting, else
   the copy in this server's registry entry), the default method of `host
   enroll`, the metrics exporter (address, enabled or disabled, loopback only or
   externally reachable), each backend with whether it is installed and enabled
   and the state of its service, and each listener of the installed or enabled
   backends with its network, address, port and the state of its unit. It
   changes nothing and writes no audit line. `--json` has the same data
   (`addresses`, `address_source`, `default_method`, `metrics`, `backends` with
   their `listeners`). Like the rest of the family it is the superuser's: the
   tier table has no row for `server`, so the sudoers rules of the tiers are
   unchanged.

14. **`config listen` is `server listen`.** The listeners of the backends are
   a setting of this server, and `tacctl server` is where its settings are:
   `tacctl server listen [--backend <id>] [--listener <name>] [show|reset|<network>
   <address>]` does what `config listen` did, with the same options, the same
   confirmation for `tcp6` and `udp6`, the same restart of the unit and the same
   stored keys (`listeners.<backend>.<name>` of `tacctl.yaml`). The old form is
   gone, with no alias: `tacctl config listen ...` is answered as any word
   `config` does not have (`Unknown subcommand: 'listen'`, the closest verbs,
   `Run 'tacctl config -h' for usage.`, exit 1), so a script, a runbook or a
   note that uses it must change to `server listen`. The log line of a change is `server listen backend=
   listener= from= to=` (it was `config listen`), the command line in the
   central audit lines is `server listen`, and the messages that name the
   command (a listener that does not exist, a missing address, the install
   plan's next steps) name the new one. The descriptions of `--listener` and
   `--backend` are shorter.
15. **`config metrics` is `server metrics`.** `tacctl server metrics
   [show|enable|disable|reset|address <host:port>]` does what `config metrics`
   did (the Prometheus exporter of the TACACS+ backend, stored as
   `backends.tacacs.metrics_address`, unchanged). The old form is gone, with no
   alias: `tacctl config metrics ...` is answered as any word `config` does not
   have (`Unknown subcommand: 'metrics'`, the closest verbs, `Run 'tacctl
   config -h' for usage.`, exit 1), so a script that uses it must change to
   `server metrics`. The log line of a
   change is `server metrics from= to=` (it was `config metrics`) and
   `tacctl status` and the scrape hints name the new command. The tier table
   has no row for `config listen`, `config metrics` or `server`: both are still
   the superuser's, and the sudoers rules of the tiers are unchanged.

16. **`server name`: the name the console shows for this server.** The
   console's prompt (`<host>> `) and its notices (the banner of a session, `tacctl
   console on <host>`, and the header of `device client-config`) showed the short
   host name of the machine. `tacctl server name [<label>|unset]` sets another
   name, recorded as the new setting `server.name` of `tacctl.yaml`; with no
   word it shows the name in effect and whether it is the setting or the host
   name, and `unset` removes it. A name is 1 to 63 lower-case letters, digits and
   hyphens, a letter first and no hyphen last (upper case, a period, an
   underscore and a digit first are refused; `unset` removes the name and cannot
   be one; a bad value in the file is reported by `config validate`). Nothing else is renamed: the
   host name, this server's entry in the host registry and the accounts stay.
   The console reads the name once, when a session starts, from the root side
   (`_console-policy` carries `name=<label>`; an older console ignores it).
   `server show` has a `Name` line and `name` in `--json`. Only the superuser sets
   it. An older release refuses the key, so `tacctl rollback` removes
   `server.name` for every target.

17. **`tacctl rollback 0.2.21`, the release before this one, is a target.**
   0.2.21 reads every file this release writes but the new keys of
   `tacctl.yaml`, `server.name` (`tacctl server name`) and the timing scale
   (`device.timeout_scale`, `timeout_scale_scope.<scope>`), which its schema
   refuses: its `config validate` says `unknown config key` and its `backup
   restore` refuses a snapshot that has them, and the `timeout_scale` of a
   device in `devices.yaml`, which its parser refuses. The new target removes
   those keys after a snapshot and converts nothing else. It does not add the scope of this server's own login
   to the users' scopes (0.2.21 has the login itself, which the older targets
   need it for), and it is not refused for a user whose name has a period or for
   an emergency lockdown (0.2.21 reads both); it needs no `--yes` (it has no
   warning). The other targets (`0.2.20`, `0.2.19`, `0.2.18`, `0.2.17`,
   `0.2.16`, `0.2.9`, `0.2.3`) remove `server.name` too, with `server.addresses`
   and the other keys they removed before. Nothing else this release changes
   needs a conversion for 0.2.21: the user name rule (0.2.21 reads a name with a
   period as it reads any), the `server listen` and `server metrics` verbs (they
   write the keys `config listen` and `config metrics` wrote, so 0.2.21's
   scripts keep working against the same `tacctl.yaml`), the host-key scan, the
   Junos virtual chassis apply and the checks of this release store nothing
   0.2.21 would not read. The per-tier sudoers drop-in is the one 0.2.21
   writes (the `server` family has no tier row), so no drop-in is rewritten.
   `TestRollbackRealOldBinary0221` builds 0.2.21 from its tag and runs its
   `config validate` before and after, its render, `user show` of a user with a
   period, `server addresses` and `host list`.

18. **The generated drop-in and the shipped unit comments name the current
   commands.** The comment at the top of every rendered tacquito drop-in
   (`tacquito.service.d/tacctl.conf`, `tacquito@<name>.service.d/tacctl.conf`)
   and the comments of the shipped `tacquito.service` and `tacquito@.service`
   said `tacctl config listen` and `tacctl config metrics`, which are
   `tacctl server listen` and `tacctl server metrics` since item 14 and 15; they
   say so now (`tacctl config loglevel` is unchanged). Nothing else in them
   changes: the settings, the units and the other comments are as they were.
   The text is part of the file, so the first render after the upgrade (the
   upgrade's own, or the first `config render` or change of a listener,
   `loglevel` or exporter) rewrites each drop-in, reloads systemd
   (`daemon-reload`) and restarts tacquito once: a brief interruption of
   TACACS+ (RADIUS is not touched). The upgrade itself restarts tacquito once
   at its end for the changed unit files and drop-ins, as it does for any
   changed unit or drop-in. A drop-in you edited by hand is saved aside
   before it is replaced, as before.
   After a rollback the older release's `config validate` reports the rendered
   config out of date until its first render writes its own comment, which
   restarts tacquito once; the rollback itself renders and restarts nothing.

19. **A timing scale for slow or distant devices.** Every network timing
   tacctl uses to reach a device was a constant or a global setting, which a
   device behind a satellite circuit (a round trip of about 600 ms) or with a
   slow CPU (one measured needs about 4 s for each ssh connection) can miss.
   One whole number from 1 to 10, `timeout_scale`, now multiplies them all; 1,
   the default, is every timing as it has always been, byte for byte.
   `tacctl device timeout-scale <name> [<n>|clear]` sets a device's own,
   `tacctl scope timeout-scale <scope> [<n>|clear]` a scope's, and `tacctl
   config devices timeout-scale [<n>]` the default of the whole server
   (`device.timeout_scale`). The scale in force is the device's own, else its
   scope's, else the server's, else 1, the order of the NETCONF service
   setting. With no value a verb prints the scale in force and where it comes
   from (the device, the scope, the server or built in) and, above 1, what it
   makes of each timing, with the SNMP maximum and the bounds of a pull's time
   said. `clear` removes a device's or a scope's own. `device show` has a
   `Timeout scale` row and `--json` a `timeout_scale` object (`scale` and
   `from`), and `scope show` a row, when the scale in force is not 1. The
   verbs are the superuser's, as the NETCONF service setting's are; an
   engineer reads the scale in `device show` and `scope show`. A scope's
   scale follows `scope rename` and goes with `scope remove`. The values are
   `device.timeout_scale` and `timeout_scale_scope.<scope>` in `tacctl.yaml`
   and the device's `timeout_scale` in `devices.yaml`, each written only when
   set; `config validate` checks all three (a new `devices` finding reports a
   `devices.yaml` that does not load). Older releases refuse the new keys, so
   every `tacctl rollback` target removes them after a snapshot: the two
   `tacctl.yaml` keys with the other keys it removes, and each device's
   `timeout_scale` from `devices.yaml`, listed in the plan with a note (not a
   warning: the older release connects with its fixed timings again) and
   named in the command's last lines with the three verbs not to run until the
   older release is installed. The plan of the rollback to 0.2.9 no longer
   lists the keys other releases added (the server address and name) as
   NETCONF settings in its warning.

20. **The timing scale multiplies the host-key scans, the sessions, the SNMP
   timeout and the per-device time of a pull.** At a scale above 1: the
   connect and handshake budget of every ssh and NETCONF session to a device
   (10 s: `device config pull`, `diff --pull`, `plan --pull`, `apply`,
   `enroll`, `onboard`, `collect`, `support-bundle`) and the `ConnectTimeout`
   of `tacctl ssh` (10 s); the host-key scans (ssh-keyscan's `-T` of 5 s and
   3 s, and the built-in client's connect of 3 s, handshake of 10 s and
   per-type attempt of 5 s), for `device add`, `hostkey`, `scan`, `check`,
   `enroll`, `collect`, `onboard` and the diagnosis after a failed `ssh`; the
   SNMP timeout (`snmp.timeout`, `scope snmp timeout`, `device snmp timeout`,
   2 s by default), never above its maximum of 10 s, which the scale's read
   says; and the per-device time of a pull or an apply
   (`device.config.timeout`, 90 s by default), kept between 10 s and 600 s.
   The confirmed-commit windows (`device.config.confirm_timeout`,
   `device.apply.confirm_timeout`) are timers on the device and are never
   scaled. An option typed on the command line wins over the scale:
   `--timeout` of a pull or an apply is the time of every device of that run,
   as typed; the scale replaces only the default, `device.config.timeout`. Where one run covers devices with different scales, each device has
   the time its own scale gives.

21. **`--timing` shows where the time of each device went.** `device config
   pull`, `device config diff --pull`, `device config plan --pull` and
   `device config apply` take `--timing`, for a run over many devices of which
   some are slow (one may need seconds for the ssh connection alone). After the
   summary it prints, per device, the phases it went through in order with
   their time and its total, and names the slowest device:
   ```
     timing:
       sw1   connect 4.0s  login 900ms  session 1.2s  read 2.1s  compare 40ms  record 12ms  total 8.3s
       jsw1  connect 210ms  login 180ms  session 95ms  read 1.4s  compare 33ms  record 10ms  total 2.0s
     slowest: sw1 (8.3s)
   ```
   The phases are `connect` (the TCP connect and the ssh key exchange up to
   the device's pinned host key), `login` (the authentication), `session`
   (opening the command line, NETCONF or terminal session), `read`, `compare`
   and `record` for a pull, and, for an apply, `preflight`, `read`, `load`
   (opening the candidate and loading the plan), `check`, `commit`, `verify`
   (the fresh login and what it proves), `confirm` and `record`, the pull of
   `--pull`, the check and the apply of a device added up. A phase the device
   did not reach is absent, not zero (a pull has no `commit`); a device that
   failed shows the phases it reached and, under the word of its status
   (`failed`, `auth-failed`, `timeout`), the time it spent in the one it
   failed in. With `--json` each device's line has a `timings` object (the
   `steps` in order, each with its `ms`, and `total_ms`) and the summary line
   has `timings.slowest` and `timings.slowest_ms`; `diff --pull --json`, which
   prints the array of devices only, marks the slowest device's `timings` with
   `"slowest": true`, and `plan --pull` prints the timing on standard error,
   standard output staying the plan. Nothing is stored, no timeout changes,
   and without the option every output is as it was.

## 0.2.21 (2026-10-28)

1. **`user rename` to a name with a period says what to do.** The refusal of
   a rename to a name with a period, for a user that has a UID or an account
   on a host, now names the two ways forward, one line each: choose a name
   without a period, or make a new user (`user remove`, `host sync --all`,
   which removes the accounts, then `user add` under the new name with the
   group and scopes of the old one, printed in the line), who gets a new
   password and no UID (the old number stays reserved). A third line says that
   a user whose name has a period has no Linux account on any host, the
   tacctl server included, so no console login.

2. **Every user can log in to the tacctl server and its console.** The
   server's own TACACS+/RADIUS client entry is managed by tacctl and is not a
   scope you create: `host enroll --local` sets up this machine's own login,
   and every user logs in to it, unless disabled or of tier none, whatever
   their scopes (a user is kept off the server only by `user disable` or a
   group of tier none). Device logins keep the user's own scopes. A user's own
   scopes are written as before; when a command next writes a user's record, a
   stored copy of the server's scope is dropped from it. The name `tacctl` is
   reserved: no command creates, renames to, edits or lists it, and no listing
   or Tab completion shows it (`scope list`, `scope routing`, `user list`,
   `user show`, `user scope <user> list`, `status`, the scope column and the
   JSON of `host list` and `host show`; `scope lookup` finds no scope for an
   address only it answers, `emergency lockdown tacctl ...` is refused, and a
   prefix its login holds is refused with no command to run; a lockdown of
   `--all-scopes` includes it, as before, and says `this server's own login`).
   `host enroll --local` takes no `--scope`; its `--server` is the address
   devices and hosts reach the server at (an IP address, which may be behind
   NAT or a VPN; not a host name, `0.0.0.0`, `::`, loopback, link-local,
   multicast, broadcast or IPv4-mapped IPv6), recorded in the new
   `tacctl.yaml` key `server.addresses` (a list that holds one address for
   now); without `--server` the recorded address is used, else `--server`
   defaults to the address of the interface with the default route, said in
   one line; this server's own PAM client always connects to `127.0.0.1`, the
   address is what devices and other hosts use. An install from before whose
   server is registered in a scope that serves the server alone is taken over
   at the next `host sync` of the server or `host enroll --local` (renamed,
   its secret kept, in one line; a default-scope marker on it is cleared, in
   one line); one that also serves hosts or devices is left to them, and `host
   enroll --local` sets the server's login up apart from it; an enrolment that
   fails or is interrupted (an error, Ctrl-C, a failed client script) puts the
   prefixes back and takes the new scope out again, and the same command run
   again does it. A `host sync` of the server repairs its login when it was
   changed by hand (`Repaired the managed server login.`), `host move` of the
   server says it is set up by `host enroll --local`, and `host forget` and
   `host unenroll` of the server take its login with them, its `tacctl.yaml`
   keys too, as `scope remove` does. A scope called `tacctl` that an earlier
   release made is yours when it answers an address other than this server's
   own login addresses: it is never taken over, given members or repaired, and
   stays listed and editable. While it exists, `host enroll --local`, the sync
   of the server and `config validate` stop with one line that names it and
   the fix (`scope rename tacctl <new-name>`), and `host sync --all` goes on
   with the other hosts; rename it before upgrading. `store import` of a
   rendered file does not import the scope `tacctl` either and takes it out of
   the users' scopes (in one line; a server registered in it keeps its own),
   so a migrated store enrols cleanly. A user who must change the password
   keeps exactly the server's login, as before; `host enroll --local` of a
   server registered in a scope it shares with devices is accepted while a
   user must change the password (the managed scope keeps the user a login,
   and the devices of the old scope stop accepting the password), where a
   method other than the registered one, `host forget` and `host unenroll` of
   the server are still refused.

3. **`tacctl rollback 0.2.20`, and every target keeps the users' server
   login.** The new target removes `server.addresses` (0.2.20 reads every
   other file this release writes). Every target adds the server's scope to
   the scopes of each user who logs in to the server and lacks it, since the
   older releases need it there (a warning that counts and names them, so
   `--apply` needs `--yes`, after a snapshot), and removes `server.addresses`;
   the host registry keeps the address in the server's entry.

4. **A Junos virtual chassis of one member is applied to like a single
   device.** `device config apply` refused such a device at `commit check`
   with `check: the members that answered are not the chassis' (fpc0): no
   answer from fpc0; configuration check succeeds`: `show version` prints the
   header `fpc0:` even for one member, so the pre-flight listed a chassis,
   but the answers of `commit check` and of the commits carry no member label.
   A chassis of exactly one member (any kind of label) now answers like a
   single device: its plain lines are read, and so is a block labelled with
   that one member; a block of another member, or a label twice, is still
   refused. Over NETCONF a reply with no member element, or one element named
   by that member, is read, and another name is refused. A chassis, a cluster
   or a pair of routing engines of two or more members is read as before.

5. **`ssh` and `device ssh` keep the password you give them.** With the
   password cache on (`console password-cache on`) the cache stayed empty
   after an `ssh`: only the logins tacctl makes itself (`device config pull`,
   `diff --pull`, `plan --pull`, `block ... adopt`, `device config apply`,
   `device onboard`, `device collect`, `device enroll`) stored the password a
   device accepted, and `ssh` only used a cached one. Now, with the cache on
   and empty, `ssh` and `device ssh` to a device with a pinned host key ask for
   your password themselves the first time, before they connect (the prompt
   `Password for <you> (device login):`, no echo, on the terminal), store it
   and then connect by the cached path (the password goes to ssh through the
   askpass helper, as when it was cached by a pull), so it is typed once,
   before the device banner, and the next `ssh` to any device asks nothing;
   the shell says `password cached for this session (console password-cache)`.
   Ctrl-C at the prompt ends the line with status 130 with nothing started, and
   an empty answer stores nothing. A wrong password stays only until the first
   ssh that ends with status 255, which forgets it (a typo costs one more
   typing, as with ssh itself). The ssh audit line gains `password=asked` for
   the line that prompted (`password=cached` for a line that used the cache is
   as before); the password is in no argument, environment of another process,
   log, audit line or file. A line that keeps today's path: no terminal to
   prompt on, an entry with no pinned host key, an option of ssh's own after
   `--`, an account not in the local account database, the cache off or
   unavailable. `docs/cli/shell.md` (Password cache) lists the lines that use
   the cache and those that store into it.

6. **The server's port in device walkthroughs follows the configured
   listener.** The Cisco, Junos and WTI walkthroughs assumed TACACS+ on tcp 49,
   so `tacctl config listen` could move the listener and leave every device
   configuration, every compare and every plan on the old port. One helper,
   `backend.ServerPort`, now returns the port from the listeners in effect:
   the TACACS+ `default` listener's, the RADIUS `auth` listener's for the
   authentication port and the `acct` listener's for the accounting port (any
   further listener is for other clients and is never the answer). With a
   listener that moved, `config cisco` adds `port <n>` under `tacacs server
   TACACS` (after `address ipv4`; with `--legacy`, after `single-connection`
   on the `tacacs-server host` line) and `config juniper` adds `set system
   tacplus-server <address> port <n>`; the WTI walkthrough's Authentication
   Port item and its ping note, the `UDP, not TCP/<port>` line of the RADIUS
   output and the source port of the strict Junos filter's
   `permit-auth-replies` term say the configured port too. `device config
   pull --diff`, `diff` and `plan` render the same statements, so a device
   that still has the old port is a difference and its plan types the new
   one (`- tacacs server TACACS > port 4949`, `+ tacacs server TACACS > port
   49`; on a WTI unit the Authentication Port item). With the built-in
   listeners nothing in any output changes (the goldens are byte for byte the
   same): a port is written only for a listener that is not on the default,
   except the WTI item, which always showed 49. The Linux host script already
   took its port from the listeners; its fallbacks use the helper now, and a
   test pins that the client script names no port of its own. A device that
   carries a port the listener no longer has (the listener is back on 49, the
   device says `port 4949`) is an extra statement, which a plan leaves alone
   as before. A template you changed in an earlier release has none of the
   new variables (`TACACS_PORT_LINE`, `TACACS_HOST_PORT`, `TACACS_PORT`):
   the upgrade leaves it and writes the new default beside it as `.new`.

7. **`tacctl install` and `tacctl upgrade` set up this machine's own login.**
   The managed server login of item 2 (the scope `tacctl`, this server's
   registry entry, the PAM client and sshd's drop-in, and the server's
   accounts) is made by `install` and `upgrade` with the machinery of `host
   enroll --local`, so that command is the way to rebuild, move or repair a
   server, not a step of an install. Every safeguard of the enrolment holds
   (sshd is checked with `sshd -t` before it is reloaded and the change undone
   when it refuses it, local administrators and root are not touched, the PAM
   files are backed up) and a snapshot is taken first. A healthy setup does
   nothing and prints nothing; a managed scope whose prefixes drifted is
   repaired (`Repaired the managed server login.`); a server enrolled before
   whose login is gone (a rebuilt server: the entry is there, the PAM files
   are not) or is still in a scope of the operator's is set up again, with no
   question. A server with no entry is asked once, with the server address in
   the question (`Set up this machine's own login now, with <address> as the
   server address? [y/N]`): `install -y` answers yes, `install` reads the
   answer from standard input as its other prompts do, and `upgrade`, which
   has no `-y`, asks on a terminal only. What cannot be done safely does not
   stop the command: it completes as before, nothing is left half applied, and
   one line says what was skipped and names `tacctl host enroll --local`. The
   new `install --server <ip>` is the server address (an IP address that
   devices and hosts reach this server at); otherwise the recorded
   `server.addresses` wins, then the address of the interface with the
   default route, said in one line every time it was detected.

8. **`tacctl server addresses [list]|add|remove|replace <ip>`.** A new family
   for the address devices and hosts reach this server at (the setting
   `server.addresses`). It holds one address in this release: `add` sets it
   when none is set and is refused while one is (`only one server address is
   supported yet; use replace`), `remove` of the only address is refused
   (`the server needs an address; use replace`), `replace` changes it; the
   grammar takes `<ip>[,<ip>...]` and refuses more than one element with the
   same words, so a later release only lifts the limit. A change takes a
   snapshot and runs in one apply: the setting, the registry copy, the managed
   scope's prefixes and the server's own PAM and accounts, by the enrolment of
   this server that `host enroll --local --server <ip>` runs (that command is
   this change when the address differs from the recorded one), and says once
   what is left to do (`Re-point the devices and hosts at the new address: tacctl
   host sync --all; the device walkthroughs name the new address`). If the
   setup on this machine fails nothing is changed: the managed scope is put
   back as it was. The verb is the superuser's alone (the tier table has no
   row for it, so the sudoers drop-in is unchanged and the rollbacks need no
   step for it); `list` writes no audit line, a change writes the pair of
   `cmd` lines and `server addresses op=<op> address=<ip>`. The word
   `server` is a top-level command now, so the manual page no longer says
   `tacctl server` for the machine.

9. **The recorded server address is the default of `--server`.** The device
   walkthroughs (`config cisco|juniper|wti`, and so `device config show`,
   `pull`, `diff`, `plan` and `apply`, which render the same text),
   `config linux script` and `host enroll` read the first element of
   `server.addresses` as the default of `--server`, and so does the managed
   scope's derived prefixes (`host sync` of the server). An explicit
   `--server` wins for that run; with nothing recorded the behaviour is as
   before (the source address of the route to the Internet, or to the host).
   A walkthrough names the recorded address where the device is told where
   the server is and keeps the detected address as the one tacctl reaches the
   devices from, saying which plays which role when they differ
   (`server.addresses` is named as the source of the first); a RADIUS listener
   bound to an address keeps that address in a RADIUS walkthrough. `host
   enroll` of a host already enrolled keeps the server address the host has,
   so a re-enrolment for a repair never repoints it; `--server` changes it.

## 0.2.20 (2026-10-28)

1. **A user name may hold periods.** `user add alice.smith operator` is
   accepted: a name is letters, digits, `_` and `-`, in runs joined by single
   periods. It never starts or ends with a period, never has two in a row, and
   is never only periods (`.alice`, `alice.`, `alice..smith`, `.` and `..` are
   refused, with the new error text `Username must contain only letters,
   numbers, underscores, hyphens, and periods (not first, not last, not two in
   a row).`); the other rules (lower case for a new name, the reserved names
   `root` and `tacquito`) are as before. The rule is the shape of every place
   that checks a user name: the commands, the store, and the users of the
   console file. Group, scope and Juniper class names keep their patterns (a
   class name had the shape a user name had, and still has it). Consequences
   handled: the `tacquito.yaml` authenticator of such a user gets an anchor
   with each period written `_dot_`, because a YAML anchor cannot hold one
   (the render failed on the name before); a name with a period is no Linux
   account name, so `host sync` and `host enroll` skip the user with the
   existing warning and give it no UID (it logs in at devices only),
   `config linux uid <user> <uid>` refuses it, and `user rename` refuses to
   give such a name to a user that has a UID or an account on a host, since the
   next sync would remove the account (and also when the host registry cannot
   be read, since the hosts are then unknown). A release before 0.2.20 refuses a
   store with such a name, so `tacctl rollback` to any target is refused, in the
   dry run too and with nothing changed, while the store has a user with a
   period; the refusal lists each with `tacctl user rename <name> <new-name>`.
   An override under such a name in `console.yaml` (item 18 ignores them) does
   not stop it: the rollback takes that entry out of the file.

2. **Tab and `?` describe a command as the completion scripts do.** The bash,
   zsh and fish scripts and the shell and console lists took the description
   of a sub-command from different texts, so 31 differed (`config cisco`,
   `scope protocols` and `device config` showed the text of one of their
   forms; most others the same text with a detail added). Both now list one
   text per command, the one of the scripts; `device ?` describes `config`
   as the walkthrough it is and no longer as `config forget`. The usage text
   (`tacctl scope`, `help scope`) is as before. `emergency lockdown` is
   described as "Refuse the logins of the groups on the scope's devices and
   hosts".

3. **The completion scripts describe the verb words after a name.** In bash,
   zsh and fish, `scope mgmt-acl lab <Tab><Tab>` listed `add`, `cisco-name`,
   `clear` ... bare, and only the sub-commands and flags had a description.
   The words that follow a name or another word (the verbs of `scope
   mgmt-acl`, `scope snmp`, `scope prefixes`, `group edit`, ...) are
   described as the shell's `?` describes them. A word that is a value
   (`on`, `off`, a vendor) or one of a choice that stands for several forms
   (`user scope alice`: `add`, `list`, `remove`, `replace`) stays without
   one.

4. **The completion scripts name a device or host with its vendor and
   scope.** `device show <Tab><Tab>` in bash, zsh and fish listed the bare
   names; each is now followed by `cisco lab` (`linux site-a` for an enrolled
   host), as the shell's list has it, without the address, so a line stays
   short. The names still come from `sudo -n tacctl _completion-names`, which
   takes `--desc-short` for this (the same sudoers rule covers it).

5. **`completion` is offered in the scripts as it is in the shell.** The
   shell listed `completion bash|zsh|fish` among the commands; the bash, zsh
   and fish scripts hid it. Both offer it now, with the three shells as its
   words (`tacctl completion <Tab>`). It is a readonly-tier row of the tier
   table, like `hash`: it runs as the invoking user and reads no state, so
   this changes no permission. `shell` stays offered by the scripts only,
   as it cannot nest in the shell.

6. **The `?` list keeps its descriptions on the screen.** The argument column
   took the width of the widest form, 125 characters in `config ?`, so
   on a 120-column terminal every row wrapped and the description landed under
   nothing. The column is at most 40 characters now: a longer form is cut at
   a word and ends in `...` (`devices [show|max-concurrency|transpo...`; the
   usage of the command, `config devices ?`, has the whole form), and a
   description that does not fit after the column goes on the lines below,
   indented to the column where it starts.

7. **The shell lists the verbs of `device config` by their own tier.** The
   lists follow the gate's two words, `device config`, so an operator was
   offered `apply` and `shapes` (and `show`, `pull`, `diff`, `plan`), which
   the verb then refused. Tab, `?` and a typed space list the verbs by the
   tier of each now (an operator: `list`; an engineer: all but `forget` and
   `shapes`), and `?` on one typed by hand says `Needs the engineer tier.` or
   the superuser's. Display only: the gate and the verb refuse as before, and
   the completion scripts, which run as the user and know no tier, list all
   eight.

8. **A long name no longer widens the `?` column.** The argument column of
   the `?` list is at most 40 characters, but a candidate with no column of
   its own (a device or host name, a user) was shown whole, so a name of 60
   characters moved every description to the right. It is cut at 40 and ends
   in `...` like a long column (the word itself is what Tab inserts).

9. **A wrapped description keeps its aligned columns.** The `?` list of devices
   and hosts shows `cisco   192.0.2.1    site-a`, the words aligned by runs of
   blanks. When such a description did not fit after the column and went on
   the line below, the runs were collapsed to one blank and the alignment
   was lost; only the blanks at the cut are dropped now.

10. **`-h` and `--help` print the help that `?` prints.** After the words of a
    command, in bash and in the shell and console, `tacctl user --help`,
    `tacctl user add -h` and `device config pull --help` print the text of `?`
    at that place, from one renderer: a command with sub-commands lists them
    with their arguments and descriptions, any other prints its usage lines,
    its options with their values, and `Next:`. It exits 0, runs as you
    without `sudo`, and lists no live names (`user show --help` is the usage of
    `show`). The tier's view applies in the shell and the console. A family's
    `--help` was its usage block with exit 1 (a few exit 0); it is this list
    now. `tacctl --help` alone is the top-level usage and exit 1 as before, and
    the word is a value after `--` or as the value of a flag. No verb has a
    flag named `-h`.

11. **The bash script lists the words alone.** A second Tab in bash listed the
    sub-commands and flags with their descriptions once more than one word
    matched, and bash cut the list to the width of the screen, so a word and
    its description were not always whole. `tacctl completion bash` asks for
    the words without descriptions now (`__completeNoDesc`), so bash lists
    them in columns as the shell and the console do. The zsh and fish scripts
    keep the descriptions in their menus, each cut to 72 characters (the
    style rule's limit; some commands and many flags had a longer one, which
    the `?` list of the shell wraps under its column and the menus now end in
    `...`). Regenerate the bash script with `tacctl completion bash` after the
    upgrade (`install` and `upgrade` do it for `/etc/bash_completion.d`).

12. **One palette for the command lists.** Tab's columns, the `?` list (the
    sub-commands, and the `Usage:`, `Options:` and `Next:` lines of a verb)
    and `-h` / `--help` show the command names (the first word at the top
    level) in bright white, the sub-commands, fixed words and options in teal,
    the live names (users, groups, devices, hosts) in bold, and the
    descriptions in plain text. This replaces the bold labels of the `?` list.
    The colour is where it was: on a terminal, off in a pipe, with `NO_COLOR`
    and with `TACCTL_COLOR=never`. Every width, cut and wrap counts the text
    without the colour sequences, so the columns are those of the plain list,
    and a style that a wrapped description leaves open is closed at the end
    of its line and opened on the next.

13. **`console color` and `console list-max` set what the console's lists
    look like.** `tacctl console color [auto|on|off]` decides whether the
    console's lists (Tab's second press, `?`, `-h` and `--help`) are in
    colour: `auto`, the default, lets the terminal decide as everywhere else,
    `on` always colours them, `off` never does. The console's environment is
    scrubbed of `NO_COLOR` and `TACCTL_COLOR`, so this is how the operator
    chooses. `tacctl console list-max [<n>]` sets the longest list the
    console shows without asking `Show all N?` (default 40, at most 1000; 0
    is the default, a negative number never asks, and `console list-max` and
    `console show` print it as `never ask`); the key `settings.list_max` was in
    the file already, with no verb. Both are server-wide, a
    superuser's, shown by `console show`, logged as `console set key=color`
    and `key=list-max`, and read by each console session when it starts.
    `settings.color` is written to `console.yaml` only when it is `on` or
    `off` (`true` or `false`), so a file that never chose is the file of
    before. No older release reads the key or a `list_max` of -1, so `tacctl
    rollback` takes them out for every target (the colour setting is removed
    and `list_max` is written as 1000, every other setting is kept, a
    snapshot comes first); a `console.yaml` that this release cannot read now
    refuses the rollback to every target, as it did for 0.2.3.

14. **A help key for bash.** The bash completion script ends with a binding
    for the question mark: on a line that starts with `tacctl`, `?` prints
    the help of the words before the cursor (`tacctl user add ?` prints what
    `tacctl user add --help` prints, in colour on a terminal) and leaves the
    command line as it is. It runs one thing, the hidden `tacctl __help --
    <words>`, which prints the help and runs nothing else, so a flag that
    waits for its value, a `--` earlier or a hidden command is never run or
    given `--help`. It types a `?` instead on a line that does not start
    with `tacctl`, and when anything but ASCII letters, digits, spaces, tabs
    and `_ @ % + = : , . / -` is before the cursor (a quote, a backslash,
    `$ * ~ ! # [ {`, an operator, a carriage return, a non-ASCII character); on a `tacctl` line of plain
    words it always asks, even inside a word. `TACCTL_HELP_KEY`, read when
    the script is sourced, changes the key: unset or `?` is the question
    mark, a readline spelling such as `\eh` is that key, `off` binds nothing
    (sourcing replaces a previous binding and does not restore it). Regenerate
    the script with `tacctl completion bash` (`upgrade` does it for
    `/etc/bash_completion.d`).

15. **The console does not run the tool's entry points.** `__help`,
    `__complete`, `_console-policy` and every other word that starts with an
    underscore, typed at the console's prompt or in a batch, run as the user
    with no tier view (they are the scripts', the bash key's and the
    console's own words) and listed every verb whatever the tier. The console
    now answers them as any word that is no command (`Unknown command:
    '__help'`, no hint that it exists) and runs nothing; from a normal shell
    the scripts call them as before.

16. **A strict, deny-by-default mode for the Junos management filter.** `tacctl
    scope mgmt-acl <scope> mode [ssh-only|strict]` shows or sets the mode of
    the scope's Junos filter (the superuser sets it; an engineer may read it
    for a scope of their own, through one new row of the engineer's sudoers
    rules, `scope mgmt-acl * mode`, which `tacctl upgrade` installs: the permit
    list, the names and the setter stay the superuser's, and another scope does
    not exist for an engineer). It affects Junos devices only: the Cisco
    VTY-ACL and the WTI IP Tables list are the same in both modes. `ssh-only`
    is the default and is the filter as it was. In `strict` the filter accepts
    every protocol from the scope's permit list (the tacctl server's own
    address stays first; an entry with services keeps only those, as one term
    for each service: `permit-tcp-22`, `permit-udp-161-162`, `permit-tcp-any`,
    `permit-icmp`) and has no `default-accept` term, so the implicit discard
    drops the rest; the `permit-snmp` and `deny-snmp` terms stay and the `lo0`
    application stays a comment. The walkthrough has a second server address
    only when the device authenticates against another address than the one
    tacctl reaches it from: `--server` (unless it is the detected address or
    `--source`), `--source` alone (the device is still told the address
    detected for the server), or a RADIUS listener bound to another address.
    With neither flag, with `--server` equal to the detected address or to
    `--source`, or with the address inside a plain entry of the permit list,
    there is one address and `permit-mgmt` holds one source /32 for it. The
    second address is not a source of `permit-mgmt`: the device starts those
    sessions, so a term of its own, `permit-auth-replies`, last in the filter
    (after the SNMP terms, so that `deny-snmp` decides udp port 161 first),
    accepts from it only the answers of the server: for TACACS+ tcp from source
    port `tacacs` with `tcp-established` (not the first packet of a connection,
    so a new connection from that port is refused), for RADIUS udp from
    `radius` and `radacct`, the listener's ports. The filter keeps no state and
    matches the answers by source port, so for RADIUS it cannot tell an answer
    from another udp packet sent from those ports. An entry with services for
    the address keeps its services and the term adds the answers; adding the
    address to the permit list accepts more from it. The comment says what
    stops once the filter is on `lo0` (routing protocols carried over IP from
    neighbours outside the list, BFD included, TACACS+ and RADIUS replies from
    a server that is not in it, except the one the walkthrough names, NTP,
    syslog and DHCP, SNMP from sources outside the list other than its clients,
    which still poll, every other protocol; IS-IS is not carried over IP, so a
    `family inet` filter on `lo0` neither stops nor permits it), and to keep a
    console session open and commit with `commit confirmed`. `device config
    plan` and `device config apply` move a device between the two filters in
    both directions and compare a pulled filter with the rendering of the
    scope's mode; the report lists the traffic that stops, or what a move back
    accepts again (which also covers a site's own deny-by-default filter under
    the same name, which the `ssh-only` plan used to turn accept-by-default
    without a word). The refusal of a filter that would not permit `--from`
    holds for the strict filter: the address must be a source that is accepted
    for ssh, in `permit-mgmt` or in a term that holds `tcp/22` (the
    authentication server's address, accepted for its answers only, is not one,
    and the refusal says so). Only `strict` is stored
    (`scope_mgmt_acl.mode.<scope>` in `tacctl.yaml`, moved by `scope rename`
    and dropped by `scope remove`), so a state that never sets a mode is
    unchanged, and the change is logged as `scope mgmt-acl op=mode value=`.
    `tacctl rollback` to an older release removes the key, which its schema
    refuses, after a snapshot, and warns which scopes were strict: the older
    release plans the `ssh-only` filter for them (`--apply` needs `--yes`). The
    rollbacks to 0.2.18, 0.2.17 and 0.2.3 also rewrite the tiers drop-in when
    it is the text 0.2.19 wrote. A list with no IPv4 entry that permits ssh
    renders no filter in either mode. The strict filter has not yet been
    checked on a Junos device.

17. **A required password change.** A user can be required to change the
    password before logging in to anything but tacctl (a device in a scope
    shared with the server, and port forwarding by a tier of `console
    forwarding tiers`, excepted; both below). `tacctl user add` and
    `tacctl user passwd <name>` (an administrator's reset, as opposed to the
    user's own `tacctl passwd`) require it by default, and `--no-change-required`
    skips it; `tacctl user require-password-change <name>|--all [on|off]`
    (default `on`) flags or clears users on demand and ends with `Flagged N,
    skipped M, already required K.` (`Cleared N, not required K.`). An upgrade
    flags nobody. A flagged user is rendered into no scope of the TACACS+ and
    RADIUS configuration but the one this server is enrolled in (`host enroll
    --local`, the scope that must answer `127.0.0.1`), and only in the protocol
    of the method it is enrolled with; in the other protocol the user is not
    rendered at all, even where a catch-all scope answers `127.0.0.1` too. So
    every device refuses the user as it refuses an unknown user, and the login
    at tacctl, which comes from the server, still works. On every enrolled
    Linux host but the server itself the next `host sync` expires the
    account of such a user as it expires a disabled user's (a password and
    an SSH key both fail, the files are kept), and the sync after the change
    opens it again; the server's own sync keeps the account. Until a host is
    synced it is as it was: `require-password-change`, `user passwd` and the
    user's own `passwd` name the hosts with `tacctl host sync --all`, and
    `host show` counts the account with the disabled ones. A server enrolled with
    `--server <address>` is also logged in from that address, which its scope
    must answer too, and the prefixes the shared-scope warning counts as the
    server's own are the loopback range and that address. The stored scopes are
    not changed; a change of the flag restarts the backend whose file changed
    and nothing when the user has no other scope. A scope that holds the server
    together with devices cannot be cut apart: the verbs warn and name its
    prefixes, a prefix added to the server's scope later warns again, enrolling
    the server in such a scope warns, and `user list`, `user show` and `status`
    say `flagged, devices in a scope shared with the server still accept the
    password`. A user who must change the password and has no login on the
    server (not in its scope, the scope no longer answers `127.0.0.1`, the
    backend of the server's own logins is not enabled, the server not
    enrolled) is shown as `flagged, cannot log in to change it`, and a change
    that would leave one is refused with nothing changed, with `tacctl user
    require-password-change <name> off` as the way out. A store change (`user
    scope ... remove|replace`, `scope prefixes ... remove`, `scope protocols`,
    a rename) is refused before anything is written; every other write of the
    store or `tacctl.yaml` is checked by one guard under the apply lock and
    put back before anything is rendered (after the pre-change snapshot):
    `scope add` of a scope that answers the server's address more closely
    than its own, `group edit ... tier` or `priv-lvl` (and the other group
    writes) that newly holds a member with no login on the server, `backend
    disable` of the backend of the server's own logins. So is `host forget`,
    `host unenroll` or `host enroll --local` (the move included) with another
    scope or method while a user is flagged, because the backends' files are
    rendered from that registration, and `host enroll --local --server
    <address>` whose scope does not answer that address.
    `scope rename` renames the server's registration before the backends
    render. A superuser is never held to it: the tier of the user's group
    decides each time (a render, a login, a command), not when the flag is set,
    so a flagged user moved into a superuser group is exempt and one moved out
    must change the password; the verbs do not set it for a superuser. A user
    with no login on this server (it is not enrolled, the user is not in its
    scope, the name has a period, the user is disabled) could never change the
    password: the flag is not set, `user add` says why, and
    `require-password-change on` skips the user with the reason. While a
    password change is required of the caller, and the caller is no
    superuser, every command but `passwd`, `version` and `help` is refused
    with one message and exit status 1 (a plain shell and `ssh <server>
    tacctl ...` included; root and a local administrator who is no tacctl user
    are not affected), and the refusal is logged as `password-change DENY` (the live names that Tab asks
    for in a plain shell are refused without a message or a line).
    The lock holds the console, not sshd's forwarding: a user of a tier in
    `console forwarding tiers` (default superuser only, who is never held)
    still forwards ports through the server (`ssh -N -L ...`, which opens no
    session) with the old password until it is changed.
    The login console opens, for such a user, with a notice and the password
    change dialog straight away; until the password is changed nothing else
    runs there (every other line, `help` included, is refused with status 1, and
    Tab and `?` list the change only), `-c` lines and batches are held the
    same way, Ctrl-C in the dialog ends the session and a failed change leaves a
    locked prompt where `passwd` tries again. The root side tells the console in
    its policy line (`password_change=yes`), and the session is logged as
    `console password-change required|done|failed` and `console DENY ...
    reason=password-change`. A locked session asks the root side again at each line
    it would refuse and goes on as any other once the requirement is gone, so a
    second session is not left locked by a password changed in the first, nor
    one held because the answer could not be read once it can be. The opening dialog is held to the console's idle time as a prompt
    is: a dialog nobody answers is ended after that time and the session ends as an idle one. A line typed while the session is locked is not
    entered in the history file (it may be a password typed at the prompt after
    a failed dialog), and Up, Down and Ctrl-R recall no earlier line until the
    lock lifts. Whether a change is required is one of three
    answers, and the third fails closed: when the policy line cannot be read
    (sudo refuses, the answer is garbage, `console.yaml` or the store cannot
    be read) the console cannot tell, and a caller who is no superuser gets a
    session held as above, with the notice `It could not be read whether a
    password change is required of your account` instead of the dialog (`console
    password-change unknown`); the command line's gate holds such a caller the
    same way (`password-change DENY ... state=unknown`). A superuser is never
    held by a read error: the console knows one by the system group
    `tac-superuser`, which needs no store, and the root side by the tier. The user's own
    `tacctl passwd` (which already refused the current password as the new one)
    lifts the requirement, and so does `user passwd --no-change-required` (or
    the reset of a superuser); a reset that cannot require a change for another
    reason (the host registry cannot be read, the user has no login here) keeps
    a flag that stands and says why, and for an unflagged user says the change
    could not be required. The flag is the user's `password_change_required` in
    `store.yaml`, written only when set; `user add` and `user rename` of a user who must change the password
    say that the account exists on the server only after the next `host sync`,
    until when the user can neither log in nor change the password. `user list` marks the date with
    `(change required)`, `user show` has a `Password change` line, and `status`
    counts the users pending. The flag set and lifted is logged as `user
    password-change name= state=required|cleared via=require|add|passwd|self`.
    The TACACS+ file names the users it cut out of their scopes in a
    `# tacctl-carved reason=password-change|lockdown protocol=tacacs users=`
    comment of its users section, and `store import` (`--check` too) of such a
    file, the live one included, lists each as something the store cannot
    represent and needs `--force`: the file does not hold the scopes the user
    had, so a plain `store import --replace` would have brought a flagged user
    (or a locked group's member) back with the server scope only. The
    requirement itself, which no rendered file holds, is carried over from the
    existing store as the password dates are (`kept the required password
    change of N user(s) from the existing store`), so no import lifts it, the
    forced one and that of a user whose only scope is the server's (whom the
    comment does not name) included. A release before 0.2.20 refuses the key, so `tacctl rollback` to any target
    removes it after a snapshot and warns which users who are not superusers
    get their device access back with the password they were to change
    (`--apply` needs `--yes`); their accounts on the other enrolled hosts open
    again at each host's next `host sync`.

18. **The console is the login shell of every managed user, and there is no
    switch for it.** `tacctl console tiers` and `tacctl console user` are gone
    (an unknown sub-command, with the usage), along with the "always on"
    exception for the engineer tier: every managed user of every tier gets the
    console as login shell at the next `host sync` of the server (or `host
    enroll --local`), and sshd's drop-in forces it for all of them. The
    `tiers` and `users` mappings of an existing `console.yaml` are ignored
    from now on: nothing reads them, nothing writes them (a file that never had
    them does not get them; one that has them keeps them untouched when a
    setting changes), and `console show` does not mention them. A user is left
    without the console only where it cannot be provisioned (the
    `tacctl-console` link is missing: bash only with the system shell, item
    22) or has no tier (nologin). `console show` lists each managed user's shell and why (a
    managed user). The refusal of `console remove` while an account has the
    console now names `tacctl host unenroll <server>`. Upgrading: the switches
    of `console.yaml` are ignored and every managed user gets the console at the
    next `host sync` (docs/install/upgrading.md). `tacctl rollback` leaves the
    two mappings in the file, which an older release reads as it always did
    (a file without them is read as the console on for everyone); only an
    override under a user name with a period, which no older release reads, is
    taken out, and shown in the plan as a removal of `users.<name>`.

19. **The system shell is an opt-in per tier and per user, and only a
    superuser sets it.** `tacctl console system-shell` lists each tier as
    `enabled` or `disabled` (the superuser tier is `enabled (always)` and
    cannot be disabled; readonly and operator are disabled by default; the
    engineer tier is `disabled (never)` and `enable` is refused with the
    existing reason), then the users with a setting of their own and their
    tier; `console system-shell <tier>` prints one tier, and `console
    system-shell <tier> enable|disable` sets it. It replaces `console
    system-shell tiers [<csv>|none]`, which is gone. `console system-shell user
    <name> [enable|disable|clear]` gives the system shell to one user or takes
    it from one, over the tier's setting in both directions (`clear`: the tier
    decides). A superuser cannot be disabled (refused, by the tier the user has
    at that moment), an engineer cannot be enabled, and enabling a superuser or
    disabling an engineer stores nothing. A setting follows the user (item 20);
    an entry of a name that is no user is listed as `no such user` and `clear`
    removes it. The same people
    may open an editor from the console. Only a superuser sets it (a tier, a
    user or the path); the read forms are open to the operator tier and up
    (item 21), and the verb refuses every write with the usual `is not
    permitted for the <tier> tier`, logged as a tier denial. `console show` prints the system shell by tier and,
    for each user of the server, the effective access and why (`tier operator`,
    `user setting`, `always`, `never`). The changes are logged as `console set
    key=system-shell item=<tier>|user:<name>|path`. The tiers are still stored
    in `settings.system_shell_tiers` (now always holding `superuser`, which a
    list without it does not change), and a user's setting in the new
    `settings.system_shell_users`, written only when a user has one; that key
    is one no older release reads, so `tacctl rollback` to any target removes
    it (the plan names the users) and the older release has the tiers' list
    alone. `settings.system_shell` is the shell's path as before.

20. **A user's system-shell setting follows the user.** `user remove` drops
    the `console system-shell user` setting of the user and `user rename`
    moves it to the new name, so the person keeps the access they had and a
    user created later under the old name does not inherit it. Both say so in
    their output (`The system-shell setting of 'bob' (enable) moves to
    'robert'.` / `... is dropped.`) and log `console set key=system-shell
    item=user:<name> from= to=` at `auth.notice`, one line for a removal and
    two for a rename. `user add` drops an entry left under the name (a hand
    edit, or a removal whose write of `console.yaml` failed, which names the
    command to finish it). A user without a setting leaves `console.yaml`
    alone. An entry for a name that is no user is not honoured (the policy
    looks the caller up by a name that is a user of the store) and is listed
    as `no such user`. The rollback removes the whole key as before.

21. **An operator and an engineer can read every form of `console
    system-shell`.** `console system-shell` (the list), `console system-shell
    <tier>`, `console system-shell user <name>` and `console system-shell
    path` are open to the operator tier and up; every form that sets
    something (a tier with `enable|disable`, a user with `enable|disable|clear`,
    `path <new>`) stays the superuser's, and an operator or an engineer is
    refused with `'tacctl console system-shell' is not permitted for the
    <tier> tier.`, logged as a tier denial; a readonly user is refused at the
    gate as before. The tier table has one row for the verb (its note is in
    the manual page's TIERS section), and the per-tier sudoers drop-in grants
    the read forms by exact pattern (the four tiers and `path`), plus `user *`,
    whose wildcard also matches `user <name> enable`: the verb refuses that
    write itself. The rollbacks to 0.2.18 and earlier rewrite the drop-in as
    before (the 0.2.19 text lacks all of the new patterns).

22. **The password cache is the user's own choice, within the tier's
    permission.** `console password-cache tiers` now only says which tiers
    may use the cache; for a listed tier it is no longer on for everyone in
    it. Each user turns it on for themselves, and it is off until they do:
    `console password-cache on` is a word of the shell and the console (listed
    by `?` and completed): it saves the choice for every later session and
    starts the cache in the running one at once; `console password-cache off`
    saves that, forgets a cached password (`password forgotten (console
    password-cache off)`) and stops caching; with no argument it prints the
    tiers, the limits, whether the caller's tier is allowed, the caller's
    setting and, in a session, whether a password is cached now. When the tier
    is not allowed, `on` is refused in one sentence naming the fix (`a
    superuser allows it with: tacctl console password-cache tiers <tiers>`)
    and saves nothing. The words are open to the operator tier and up and set
    only the caller's own value: they take no name, the root side takes the
    user from the one `sudo` was run by, and the sudoers drop-in grants exactly
    `console password-cache`, `... on` and `... off` (a new row; the derived
    0.2.19 text leaves it out); the other forms (`tiers`, `idle`, `max`, `user`)
    stay the superuser's and are refused with the usual tier denial.
    `console password-cache user [<name> [clear]]` lets a superuser list who
    turned the cache on and clear a user's choice, and `console show` lists
    them. The choice is `settings.password_cache_users` in `console.yaml`
    (a map of user to true, written only when a user is on) and is logged as
    `console set key=password-cache item=user:<name> from= to=`. `user rename`
    moves it and `user remove` drops it (and `user add` drops a stale entry),
    as for the system shell of a user (item 20). The `_console-policy` line
    carries `password_cache=yes|no` (allowed and on: the console starts the
    cache) and `pc_allowed=yes` (the permission alone, which `tacctl shell
    --password-cache` still needs: that flag is an explicit request and works
    as before). No older release reads the new key, so `tacctl rollback` to
    any target removes it (the plan names the users) and keeps the cache's own
    settings for the targets that have them; the older release has the cache
    on for every user of a listed tier, as it always did. Upgrading: a console
    that had the cache on for a tier has it off for every user until they turn
    it on (docs/install/upgrading.md).

23. **No bash for those without the system shell when the console link is
    missing.** `host sync` and `host enroll --local` on the server gave every
    readonly and operator user `/bin/bash` when `/usr/local/bin/tacctl-console`
    was missing, a full system shell for those who have none (item 19). Now an
    account gets `/bin/bash` there only if it has the system shell (a
    superuser, a user of a tier a superuser opened it to, or a user it was
    opened to) and `/usr/sbin/nologin` otherwise, the engineer tier and a tier
    that is none included; the warning says so. Item 18's mention of bash for
    that case is adjusted.

24. **A user's system-shell enable is for the tier it was set for.**
    `console system-shell user <name> enable` gave a user the shell for as
    long as the entry stood, so a user moved to a lower tier kept a shell the
    new tier does not give. The enable is now recorded with the tier the user
    has when it is set (`settings.system_shell_users` holds `enable:<tier>` and
    `disable`) and counts only while the user is in that tier: after a demotion
    or a promotion it does nothing, and `console system-shell`, `console show`
    and the user's own query list it as `stale: set for operator, now readonly`
    until it is set again; it counts again if the user returns to the tier. A
    disable holds in any tier, and a superuser (always) and an engineer (never)
    are not affected. An enable cannot be set for a user with no tier. The
    setting moves with `user rename` as before, with its tier.

25. **A console.yaml that cannot be read stops `user add|remove|rename`.**
    The settings that follow a user (the system shell, the password cache) are
    dropped or moved by those verbs, but a file that did not parse was skipped
    in silence: `user remove bob` exited 0 and left `bob`'s system shell for
    the next user of the name. The three verbs now read console.yaml before
    they change the store and, when it cannot be read, exit 1 with the path,
    the cut parse error and `nothing was changed`; the store change is made only
    after the file is known to be readable, because the other order leaves the
    user gone and the entry behind with no way to take the store change back.
    A file that breaks in between, or is locked, makes the verb exit 1 after the
    change and name the two commands that check the settings of the user once the
    file is repaired. An absent console.yaml is not an error.

26. **`tacctl rollback` lists who would gain a system shell or the password
    cache.** The rollback keeps the `tiers` and `users` switches of
    `console.yaml` that this release ignores, and an older release reads
    them as it always did: a user or a tier switched off there gets a plain
    `/bin/bash` at its next `host sync` instead of the console; a system-shell
    `disable` of one user is removed, so the user has their tier's setting;
    and the password cache, which is each user's choice now, is on again for
    every user of a tier that is allowed it. None of that was named in the plan.
    Each user (and, with no store to read, each tier and setting) who would gain
    a system shell or the cache is now listed with the reason, in a warning
    that `--apply` refuses without `--yes` (on every target; the cache only on
    the targets that have it), and the warning stays while the switches do.
    The upgrading page says how to avoid it.

27. **`root` is a break-glass account of a scope's Junos devices.** Many Junos
    devices keep `root` as their local access, which Junos holds under `system
    root-authentication`, not under `system login user`. `tacctl scope
    breakglass <scope> add root` is accepted (it was refused as a system
    account; `remote` still is): the role is always `admin` (`--role operator`
    and `--role readonly` are refused, and `config validate` refuses a
    `root:operator` entry written by hand), and only the lower-case spelling is
    the account. `scope breakglass list` and `scope show` print it with a note
    that it is the Junos system account. The Junos walkthrough renders two
    statements in the break-glass step, commented out and with the usual
    placeholder rule (tacctl stores and generates no password or hash):
    `set system root-authentication encrypted-password '<HASH>'` and `set
    system services ssh root-login allow`, with a comment that Junos refuses
    root over ssh by default, that allowing it is a security trade-off (root
    can then log in over ssh, so keep the device behind the management
    filter), and nothing for a user named `root` under `system login user`.
    `root (admin)` is on the `Unfilled break-glass credentials` line. Cisco
    and WTI have no such account: their walkthroughs render nothing for it and
    say so in one line, leave it off the `Unfilled` line, and a scope whose
    only entry is `root` still gets their no-break-glass notice. `config
    validate` counts `root` for Junos devices only: a scope with `root` alone
    is warned about once per scope, naming the vendors of its registered
    Cisco and WTI devices. `breakglass hold` and its documentation list `root`
    among the accounts it makes usable on a Junos device.

28. **`device config pull|diff` checks the Junos `root` break-glass account.**
    For a scope that records `root`, the `breakglass` section of a Junos
    device is checked by two facts: the root password is set (`set system
    root-authentication encrypted-password (present, not compared)`, by
    presence, as a named user's hash is) and `set system services ssh
    root-login allow` is there. A device with the password and without the
    `allow` reads as missing the `allow` statement only; `root-login deny`
    and `deny-password` (no password login, which break-glass needs) read as
    a difference with the reason; a device whose `system root-authentication`
    holds only ssh keys has no password and says so (a deactivated password
    is no password), and one with neither reads `missing`. The pull now reads `system
    root-authentication` and the `root-login` leaf of `system services ssh`
    into the `breakglass` section (every other leaf under `system services
    ssh` stays the device's own), for every Junos device, and leaves them out
    of the comparison for a scope that does not record `root`, so such a scope
    reads as before. A root hash or key is never put in the output, the
    record, the sections file or a log: only the leaf's name is kept. A record
    made by an earlier release lacks the two statements and reads them as
    missing until the next `device config pull`. `device config plan` and
    `apply` still never type either statement (the plan keeps `breakglass`
    among the sections it does not plan, and its report names the
    walkthrough's break-glass step).

29. **`breakglass hold` names `root` for Junos devices only.** The
    confirmation of a hold lists the local accounts of the device's scope
    that become the only way in. `root` is a Junos account, so it is listed
    for a Junos device and left out for a Cisco or WTI one (a scope whose only
    entry is `root` reads `no local account is recorded` there).

30. **A device that does not answer the combined host-key scan is asked one
    key type at a time.** `ssh-keyscan -t ed25519,ecdsa,rsa` opens one
    connection per type at once, and a Juniper SRX answered it with no key
    (`ssh-keyscan -t ed25519 <address>` by hand worked), so `device add`,
    `device enroll`, `device collect`, `device onboard`, `device hostkey
    accept|set`, `device scan`, `device check` and the pin of `host enroll`
    and `host sync` could offer no key to accept. When the combined
    scan reads no key from a device that accepted the connection, tacctl now
    runs `ssh-keyscan -T 3 -t <type>` for `ed25519`, `ecdsa` and `rsa` in turn
    (and `ssh-rsa` for a `legacy-ssh` device), one after the other, and
    returns the keys of every type that answered: a type that fails does not
    fail the scan, so the pinned set is as complete as the combined scan's.
    A device that refused the connection, timed out or did not resolve costs
    its one `ssh-keyscan`, as before: ssh-keyscan's messages tell them apart
    (its banner line `# <address>:<port> SSH-2.0-...`, or `Connection closed
    by remote host`, `Connection reset by peer` or a failed negotiation, say
    the server answered; its exit status does not, being the same for both),
    so the re-scan of every device (`device scan`, `device check`) stays as
    fast and as parallel (eight at a time) for unreachable devices, and a
    silent one costs at most 9 seconds more (12 with `legacy-ssh`).

31. **The built-in ssh client reads the host keys of any device ssh-keyscan
    cannot.** Only a `legacy-ssh` device was handed to it; now a device that
    accepted the connection and gave `ssh-keyscan` no key, not even one type
    at a time (item 30), is read by it as well, in `device add`, `device
    enroll`, `device collect`, `device onboard`, `device hostkey accept|set`,
    `device scan` and `device check`. A device that refused the connection or
    did not answer is not dialled a second time. The client no longer opens
    with its long offer of the legacy key exchanges and ciphers and every host
    key algorithm, which some devices drop: it asks ed25519 alone with the
    library's default algorithms, then each of the other key types in turn
    with those, and makes the connections of an old device (the legacy lists,
    the preferred key first) only when none of them read a key. `device enroll`
    and `device collect` still find out whether a device needs `legacy-ssh`:
    a device only the built-in client reads is registered with it, one that
    `ssh-keyscan` reads one type at a time is not.

32. **The refusal of a device that gave no host key says what was tried and
    what to do.** `No ssh host key could be read from <address> port <port>
    (ssh-keyscan); nothing was changed.` stays as it was for a device that did
    not answer. For one that accepted the connection and gave no key to any
    read, the parenthesis names them (`ssh-keyscan, then one key type at a
    time (ed25519, ecdsa, rsa), and tacctl's own ssh client`; with `ssh-rsa`
    and `for legacy-ssh` for a `--legacy-ssh` device), and two lines follow:
    the command that shows the key by hand (`ssh-keyscan -t ed25519
    <address>`, with `-p <port>` for another port, also `-t ecdsa` and `-t
    rsa`), and the ways to accept a key by its fingerprint (`--host-key
    SHA256:<fp>` for `device add`, `enroll`, `collect` and `onboard`, `tacctl
    device hostkey <name> set SHA256:<fp>` for a registered device).

33. **`host enroll` and `host sync` name the reads of a host that gave no
    key.** The warning `no ssh host key could be read from <host> port <port>
    (ssh-keyscan) to check the session's against; none pinned.` says `(ssh-keyscan,
    then one key type at a time (ed25519, ecdsa, rsa))` for a host that
    accepted the connection (item 30); a host that did not answer is worded as
    before. What is pinned is unchanged: only keys the host's own key files
    and the scan both hold.

34. **The device's own statements are no irregularity in `device config
    plan`.** A device whose managed statements were all pasted and whose
    `snmp` section held the device's own (another community with its clients,
    a trap group, `snmp name`, trap options, a view, an SNMPv3 user, an
    interface) kept reading `What is irregular on <device> (14 items; the
    paste fixes 0, leaves 14)`, one MONITORING item per statement with the
    action `Left alone`, `Nothing to paste: everything above is left alone`,
    and `snmp` missing from the `Consistent:` line, while `device config
    list` read the same device `ok` with `snmp +17 unmanaged` (the plan also
    folded the statements of one community into one item, so its number was
    not the comparison's). A statement the comparison counts as unmanaged (in
    `snmp`, `system` and `netconf`, on Junos and IOS) now has no item: it is
    not in the header's number, does not keep its section out of
    `Consistent:` and does not make the plan non-empty, so such a device reads
    `CONSISTENT: nothing to paste.` and `consistent` on the cover page. One
    line per section keeps them visible, `Kept: snmp 17 statements of the
    device's own (name, communities, trap groups, ...): left alone, listed by
    device config diff.`, with the comparison's number (the one `device config
    list` shows) and the kinds, never a community or a value. A real finding
    stays an item: a managed object that differs or is missing, a stray leaf
    of tacctl's own community, a deactivated statement, a statement under a
    community of a record made by an older tacctl, an extra in `aaa`, `roles`
    or `mgmt-acl`. `--json` has the `kept` list (section, `count`, `kinds`;
    omitted when empty) and marks the extras that are the device's own with
    `"own": true`; the cover page no longer counts them as extras.
    A WTI unit's own statements (the other protocol's page, the system name,
    the trap settings) were a `Note: snmp: 4 statements of the device's own,
    kept on purpose`; they are the same `Kept:` line now. `--converge` is as
    before: it still offers the removal lines of the extras it is allowed to
    remove.

35. **The `Secrets:` line of `device config plan` is information.** It read
    `Secrets: 3 present on the device, not changed (--secrets pushes them).`
    on every plan of a device that had its secrets, for good, because a secret
    is compared by presence only (tacctl never reads a device's secret back),
    which reads as a complaint. It now says which kinds are present, never a
    value, a community or a label: `Secrets: 3 present (the TACACS+ server
    key, the SNMP community); only their presence is checked, --secrets writes
    them again.` It is no item and no irregularity, and a plan with nothing to
    paste stays `CONSISTENT: nothing to paste.` Secrets the pull's login could
    not read are a limit of that login and are said apart: `N not visible to
    the pull's login: the plan could not check them (--secrets pushes
    them).` `--json` has the `secrets` object (`present`, `kinds`,
    `not_visible`; omitted when there is none).

36. **The pre-flight reads every commit command the device prints.** `device
    config apply` (and `--pull`) failed with `show system commit: entry 0 ends
    "commit synchronize": the device's answer is not recognised` on a Junos
    device whose commits end in `synchronize` (a dual-routing-engine or
    virtual-chassis device). The newest entry of `show system commit` is now
    read as a commit command in all its spellings: `commit` with `and-quit`,
    `synchronize`, `force`, `full`, `prepare` and `at <time>` in any order,
    and `commit confirmed, rollback in <n>mins` followed by the same words
    (a confirmed commit still counts as pending only as before); an entry
    with no text after `via <way>` (a commit of the system) is an ordinary
    commit. A text that is no commit command is still refused, and the error
    names the entry, its time, user and way, and the text. A time written
    with a numeric zone (`+03`, `+0530`) is read with its offset.

37. **The apply reads the answers of a device with several members.** On a
    Junos virtual chassis (or two routing engines) `commit check` prints a
    block for each member (`fpc0:` and then `configuration check succeeds`),
    which `device config apply` refused as an answer it did not know
    (`check: fpc0:; configuration check succeeds; fpc1: ...`). The members are
    now the blocks `show version` lists (`fpc0:`, `re0:` or `node0:`, one
    kind per device), and the answers of `commit check`, `commit confirmed`
    and `commit` must name exactly those members: each with the check's
    success and, for a commit, the commit's after it (on the command line the
    check's block is optional in a commit's answer). A member that is
    missing, unexpected or answers otherwise (an error, a warning, no text, a
    label of another kind) fails the step, and the error names the member and
    its text. A single device's answers read as before, and so do those of two
    routing engines that commit without `commit synchronize`: they answer
    with the single device's lines, which are read as before, or with exactly
    their blocks. Over NETCONF the reply is read member by member
    (`routing-engine` elements named by the label): the check's success and
    then the commit's, or the commit's alone, an error inside an element
    names the member. A NETCONF reply of a virtual chassis or a cluster that
    names no member is refused, because nothing proves the other members
    committed (a confirmed commit is left to roll back by itself); the
    command line transport, the default, can be used. For two routing engines
    a reply with no member element, or one, is read as before. What is
    inferred and unverified: no capture exists of the commits' replies on a
    device with members, so their shape (the check's blocks, the confirmed
    note, the `commit complete` blocks) is taken from the check's; no capture
    exists of the NETCONF reply, including the check's, nor of the NETCONF
    `show version` reply, whose text (the `output` elements only) gives the
    NETCONF member set, and a chassis may answer with a
    `multi-routing-engine-results` of `multi-routing-engine-item` elements,
    each with a `re-name` and its `output`, which is read into the same
    labels from the documented shape, not from a capture.

38. **The end of a pending window is the device's own wall clock.** `PENDING
    until <time>` and the refusals that name a pending commit computed the end
    of the window by converting the time of the entry, which moved the wall
    clock of a device whose zone is written `GMT+3` or `GMT-3` by the hours of
    the zone (a window of 5 minutes from 14:00 read 17:05 or 11:05). The end is
    now the entry's wall clock exactly as the device printed it, the window
    added, and the zone as printed, for every form (an abbreviation, `UTC`,
    `GMT+3`, `+03`, `+0530`).

39. **`tacctl man` opens the manual page, for every tier and in the console.**
    The console has no `man` command and its users no shell, so the page
    that documents every command was out of their reach. `tacctl man` shows
    it in a pager and returns when the pager is quit; `tacctl man tiers`,
    `tacctl man audit log`, `tacctl man user` and `tacctl man device config
    plan` open it at that heading, family or command (searches in the pager
    for the heading or the first words of the entry, made after those of the
    entries just before it, so `n` finds the next match; the words only
    choose the place and never reach an argument, and
    words that name nothing open the page at the top and say so on standard
    error). `tacctl man --path` says which page is shown and where one is installed. It runs as
    you, with no `sudo` and no tier gate, like `completion` and `version`
    (readonly tier row, audit class `read`), and is listed by Tab, `?`, `help`
    and `-h` in the shell and the console. The page is the copy the binary
    now carries (`man/tacctl.1` is embedded, still the one generated file),
    the page of the version that runs, whether or not `install` and `upgrade`
    placed one; `tacctl man --path` prints `built into tacctl` and, when
    the installed file exists, `installed: <path>` with whether it is
    identical or differs. It is rendered by `man -l`, given the page on
    standard input, else by `groff` and `less`; with neither, it says so and
    exits 1. The pager cannot start a program: it is
    the `less` found in `/usr/local/bin:/usr/bin:/bin` (the fixed `PATH` the
    programs get; `man` and `groff` are looked for there too, never in the
    caller's `PATH`), run with `LESSSECURE=1` (no shell escape, no
    editor, no pipe, no log file) and a `LESS` of tacctl's own, and `man`,
    `groff` and `less` get an environment made from `TERM`, `LANG` and `LC_*`
    and a fixed `PATH`, so a `PAGER`, `MANPAGER`, `LESS`, `LESSOPEN`,
    `LESSCLOSE`, `MANPATH`, `MANOPT`, `MAN_*` or `GROFF_*` of the caller does
    nothing and no `~/.lesskey` or `~/.manpath` is read. Without `less` the
    page is printed whole, with a line on standard error saying so (`more`
    has a shell escape that cannot be switched off, so it is not used).

40. **`tacctl rollback 0.2.19`.** The release before this one is a rollback
    target (beside 0.2.18, 0.2.17, 0.2.16, 0.2.9 and 0.2.3). `--apply`
    rewrites the per-tier sudoers drop-in, when it is exactly this release's
    text, with 0.2.19's (the engineer's row of `scope mgmt-acl * mode` and the
    operator's rows of `console system-shell` and `console password-cache`
    are taken out), and removes what every target removes: the management
    filter mode of a scope (item 16), the required password change (item 17)
    and the console settings 0.2.19's parser refuses (items 13, 19 and 22),
    with their warnings and a snapshot first. 0.2.19 has the emergency
    lockdown record as this release writes it, so a lockdown that stands
    refuses the rollback to every target but this one, and the record stays.
    `devices.yaml`, the group drop-in, the blocks, the apply state, the host
    registry and the hosts are left: 0.2.19 reads them as they are. The
    command ends with `tacctl upgrade --branch 0.2.19` and names the verbs
    that would write a key 0.2.19 refuses again before it (`scope mgmt-acl
    ... mode strict`, `user add` and `user passwd`, which require a password
    change by default, `user require-password-change`, `console color`,
    `console list-max`, `console system-shell user`, `console password-cache
    on`). The check runs that
    release, built from its tag, against the converted state.

41. **`tacctl rollback` warns of a `root` break-glass entry.** The schema of
    every release a rollback goes to accepts `root:admin` (item 27), so the
    entry stays in `tacctl.yaml`, but those releases take `root` for a local
    user like any other: the Junos walkthrough renders a commented `set
    system login user root class ... authentication encrypted-password` line
    (which Junos refuses) in place of the `system root-authentication` and
    `root-login allow` statements, the Cisco and WTI walkthroughs a root
    account, and `device config pull|diff` (every target but 0.2.3) expect
    the login line on each Junos device of the scope, whose breakglass
    section then reads `differs`. Every target now names the scopes that
    record `root` in a warning (`--apply` needs `--yes`), with `tacctl scope
    breakglass <scope> remove root` as the way out.

42. **`tacctl rollback` takes root's statements out of the stored pulls.**
    The pull of this release keeps `system root-authentication` (the leaf's
    name only) and `system services ssh root-login` in the breakglass section
    of every Junos device (item 28). An older release puts neither in a
    section and, reading this release's sections file, takes them for extra
    statements, so the breakglass section of every Junos device of a scope
    with a break-glass user read `differs` until its next pull (checked with
    0.2.19). Every target but 0.2.3, which never opens the records, now
    takes the two out of the breakglass section of the sections files and
    the plain views in `/var/lib/tacctl/device-config/`, under the records'
    lock, and leaves every other line; the dry run lists each file. The
    files are derived and not in the snapshot; this release, if it stays,
    reads the two as missing until its next pull, as for a record of an
    older release.


## 0.2.19 (2026-10-25)

1. **A mixed Junos virtual chassis passes the pre-flight.** `device config
   apply` (and `--check`) failed with `show version: two values ... the
   device's answer is not recognised` on a virtual chassis whose members are
   different models (for example EX4600 and EX4300), because every member's
   `Model:` line had to match. The members must still agree on the hostname
   and the Junos release; the first member's model is the one reported.

2. **The pre-flight reads the release of an older Junos.** A device whose
   `show version` has no `Junos:` line (before 14.1, and the SRX and MX
   trains) failed with `show version: no Hostname or Junos line`. The release
   is now also read from the `JUNOS Base OS boot [...]` or `JUNOS Software
   Release [...]` line, and the error names what is missing (the hostname,
   the release, or both, with the first line of the answer). The release
   fact of `device config pull` reads it the same way.

3. **The login's permissions are read from the name of each row.** Junos 15.1
   and later print `show cli authorization` rows as `name -- what it
   allows`; every word of the description was taken for a permission, so a
   class passed the "may commit" check by the word `all` in "Can view all
   configuration". Only the name before the dashes counts now. A class may
   commit with `all`, or with `all-control` and `configure` (a super-user's
   list shows the bits it stands for and no `all` row), so a class that has
   all of them still applies.

4. **An unknown command no longer asks for a password.** `tacctl enroll` on
   the command line, in `tacctl shell` and at the console ran the word
   through `sudo`, which asked for the password before tacctl could say the
   word is no command. A first word that is no command (hidden ones count;
   `help`, `-h` and `--help` are the usage as before) is now answered before
   `sudo` runs, with the same error line, `Did you mean` suggestion and exit
   status 1. Every other word still goes through `sudo`, whose rules stay
   the authority.

5. **Engineers enroll, collect, onboard, sync and apply.** `device enroll`,
   `device collect`, `device onboard`, `device sync` and `device config
   apply` (and `--login <local-user>` on `pull|diff|plan`) were the
   superuser's; they are the engineer tier's now, for the devices of their own
   scopes. An address that a scope of another team answers is refused by
   `enroll`, `collect` and `onboard` (`--discovered` leaves such addresses
   out), a device of another scope is not found by `sync` and `apply`, and a
   registration outside the engineer's scopes is refused as `device add` does.
   `device config forget` and `device config shapes` stay the superuser's. The
   per-tier sudoers drop-in gains the five rows (`tacctl upgrade` rewrites an
   installed one, and `tacctl rollback` recognises 0.2.18's text).

6. **`device support-bundle` collects what a developer needs of a device.**
   `tacctl device support-bundle <name> [--vendor cisco|juniper|wti]
   [--login <local-user>] [--out <dir>]` (the engineer's, for the devices of
   their own scopes) logs in once, as `device config pull` does, and runs a
   fixed list of read-only commands for the device's vendor (Junos: the
   versions of every member, the chassis hardware, the virtual chassis and
   cluster, the login's permissions, the commit history; IOS: the version,
   inventory, stack, privilege; a WTI unit: its screens without the user
   directory) and the SNMP system group, not the configuration itself (Junos:
   only the difference of a candidate to the committed one; IOS: only the lines
   that name the device). The text is
   written to a directory after it is scrubbed: names, users, classes,
   addresses, serial numbers, locations, contacts and time zones become the
   standard example values, secrets are removed, and what was replaced is in
   `<dir>.map` (mode 0600), beside the directory. `--vendor` reads a device
   as another vendor for one run; the registered vendor is the default.

7. **A block holds its own hierarchy only, pinned by a test.** The Junos
   `system` block accepts only `set|delete system ...`, the `snmp` block only
   `set|delete snmp ...`, the IOS blocks only their own lines; a statement of
   another hierarchy, a second statement on a line, a `;` or a pipe is an
   error finding, so a block that holds one is refused at `edit` and `check`
   and is never rendered in part. No behavior changed; one test now covers
   all four block grammars.

8. **A scope's block states only what is the same for every device.** The
   statements that name the device itself (Junos `trap-options source-address`
   and `ntp source-address`, IOS `snmp-server trap-source` and the `source
   <interface>` of an `ntp server`) are an error in the default and in a
   scope's block, where they were a note: the device's own block states them.
   The loopback by its convention name (`lo0`, `Loopback0`) stays allowed in a
   scope's block, with a note. A scope block that holds one stops rendering
   until the line moves to the devices' blocks (`scope block <scope> <vendor>
   check <block>` names it); `adopt` into a scope leaves such lines out and
   lists them.

9. **A plan and a walkthrough say which block a statement comes from.** In
   the region of `device config plan` and in the walkthrough of `config
   juniper|cisco` and `device config show`, a statement that a configuration
   block states has a comment before it that names the block in the words of
   the verb that edits it: `# from scope block lab juniper system` (edit it with
   `tacctl scope block lab juniper edit system`) or `# from device block sw1
   system` (`tacctl device block sw1 edit system`); on IOS the comment starts
   with `!`. The comment changes where the layer does, so a device's own block
   laid over the scope's shows both. The reason above a section and the plan's
   findings name the layers the block is made of, too (`scope 'lab' with the
   block of device 'sw1' over it`; a community or trap group is named for the
   layer that wrote it), where they said only `scope 'lab'`. The walkthrough
   carries the per-statement comments where the two layers are laid together
   (its heading names a block of one layer already). `--plain` stays
   statements only, to load.

10. **The login message is printed by `block show`.** `scope block ... show`
    and `device block ... show` printed the Junos login message and the IOS
    banner as a mark of their size (`<message: 2 lines, 82 characters>`) unless
    `--reveal` was given, as a secret is. A device shows them to anyone before
    the login, so they are no secret: they are printed as they are, with the
    Junos announcement, and `--reveal` is for the NTP keys and the SNMP
    community strings. The check's diff still prints a banner's size, the
    stored pull record still holds the message as its size and a digest (the
    way two forms of the text compare equal), and no finding or error holds a
    word of the text.

11. **The Junos `system` block takes syslog, the login announcement, the
    retry options and the password policy.** `set system syslog host <h>
    <facility> <level>` (and `facility-override`, `log-prefix`,
    `explicit-priority` of a host, `time-format`, and in a device's block
    `source-address`), `set system login retry-options <leaf> <n>`, `set system
    login password <leaf> <value>` and `set system login announcement
    <<'EOF'` are statements of the block, each checked against a closed table
    (the facilities, the levels and the ranges Junos takes); anything else under
    `syslog` or `login` is an error. They are compared, planned (a differing
    value is replaced in place, nothing is deleted, the device's syslog files and
    users are left alone), admitted by the apply allow-list (the confirmed
    commit types them as it types the others), adopted from a device (`adopt`)
    and named in the read-back commands of the plan. The plan prints an
    announcement as its text and not as the mark the comparison holds.

12. **The IOS `system` block takes logging, timestamps, the login and password
    policy, the ssh settings and summer time.** `logging host`, `logging trap`,
    `logging buffered`, `logging origin-id hostname`, `service timestamps
    log|debug`, `login on-failure|on-success log`, `login delay`, `security
    passwords min-length`, `security authentication failure rate`, `ip ssh
    version 2`, `ip ssh time-out`, `ip ssh authentication-retries` and `clock
    summer-time` are statements of the block, each checked against a closed
    table; any other `logging`, `service`, `login`, `security` or `ip ssh`
    statement is an error. They are compared, planned (a differing value is
    replaced in place, nothing is removed, the device's other statements are
    kept and listed), adopted from a device (`adopt` reads the wider `show
    running-config | include`), offered in the block's template, and the three
    ssh settings are the only `ip ssh` statements the planner types.

13. **`tacctl emergency lockdown`: refuse the logins of groups on a scope.**
    `emergency lockdown <scope> enable [<groups>] [--tier <tier>] [--reason
    <text>] [--dry-run]` (and `--all-scopes`) takes the users of the locked
    groups out of the scope when the backends render, so the server answers
    every login and every further command authorization with a refusal and
    never with silence (a device does not fall back to its local accounts on
    that account); `disable [<groups>]` lifts it and the files come back byte
    for byte; `status [<scope>] [--json]` lists what stands, who is locked out,
    who keeps access and the ways a device's local accounts stay usable. It is
    the superuser's, asks for the scope's name typed back, never locks a user
    of a superuser group, and has no timer. The record is
    `emergency.lockdown.<scope>.groups|since|by|reason` in `tacctl.yaml`. Every
    command that names the scope or one of its devices or hosts, and `status`,
    `config validate` and the lists, writes one red line on standard error
    while it stands (an engineer sees their own scopes'); `config validate`
    warns and reports a record that names a scope or group that is gone.
    `scope rename` moves the record, `scope remove` drops it and `group
    remove` takes the group out, and `group edit <group> tier superuser` is
    refused while the group is locked (a superuser group is never locked). A
    rollback to an older release is refused while a lockdown stands. The log has
    `emergency lockdown enable|disable scope= groups= ...`.

14. **The `system` blocks take `absent` lines: services a scope requires to be
    absent.** Junos `absent system services telnet|ftp|finger|xnm-clear-text|
    web-management` and IOS `absent ip http server|ip http secure-server|
    service tcp-small-servers|service udp-small-servers|ip finger|service
    finger` are statements of the block (a `set system services` line is an
    error; `ssh` and `netconf` are not in the list). The device that holds the
    service, or anything under it, differs; the plan deletes the whole
    statement once (`delete system services telnet`, `no ip http server`) under
    a comment that names the block, and the back-out types it again. A `delete`
    or `no` line of a device's block takes the marker out for that device.
    These deletes are the only ones under `system services`, besides the NETCONF
    setting's, that `device config apply` admits, and only when the rendering
    states the marker.

15. **The IOS `system` block takes `banner motd` and `banner exec`.** Beside
    `banner login`, each a heredoc of the block (at most 20 lines of 80
    characters, one of each kind), typed as IOS's multi-line banner with a
    delimiter the text does not contain, compared by its size and a short
    digest, planned in place, adopted from a device (`adopt` reads `show
    running-config | section ^banner`), and taken out for a device by a `no
    banner motd|exec` line. A device's own motd or exec banner is the section's
    only where the block states one of that kind.

16. **A host name may hold dots.** `host rename dev dev.example.net` and
    `host enroll ... --name` took only letters, digits, `_` and `-` (26 at
    most); a host name now has the shape of a device name that starts with a
    letter: letters, digits, `.`, `_` and `-`, at most 253 characters with each
    dotted part at most 63. The target, the address and the scope of the host
    stay as they are. A host's own `linux-<name>` scope keeps its name when the
    new one has a dot, because a scope name has none; `host rename` says so.
    The name taken from a target is still its short name.

17. **`tacctl rollback 0.2.18`.** The release before this one is a rollback
    target (beside 0.2.17, 0.2.16, 0.2.9 and 0.2.3). `--apply` rewrites the
    per-tier sudoers drop-in, when it is exactly this release's text, with
    0.2.18's (the engineer's rows of `device config apply`, `enroll`,
    `collect`, `onboard`, `sync` and `support-bundle` are taken out). Every
    target is refused while an emergency lockdown locks a group, removes a
    partial lockdown record (the older schemas refuse its keys) and, for every
    target that has blocks, warns of the `system` blocks that use statements
    this release added (the older release lints them as errors): the dry run
    lists them by scope or device, vendor and count, and `--apply` needs
    `--yes`. The block files are not rewritten.

18. **`?` describes the words of `scope block` and `device block`.** At the
    shell or console prompt, `?` after `scope block <scope> ` listed the
    vendors, and after `show`, `check`, `set`, `remove`, `edit` or `adopt
    <device>` the block names, without a description (the verbs had one).
    The vendors, the block names `snmp` and `system` and the verbs of both
    commands now each carry a one-line description, the same as the other
    lists. The usage of both commands gains the rows they come from, and
    says the block commands cover snmp and system for Junos and IOS, that the
    system block is additive but for an `absent` line, and that the IOS
    banners are login, motd and exec.

## 0.2.18 (2026-10-24)

1. **`device config-syntax` is now `device ios-syntax`, and `device add
   --config-syntax` is `--ios-syntax`.** The verb sets the Cisco IOS
   configuration syntax (`auto`, `ios12`, `modern`) as before; every message,
   usage line, walkthrough comment, help text, Tab completion and the manual
   page name the new verb and flag. The old names are gone: `device
   config-syntax` is an unknown subcommand and `--config-syntax` an unknown
   option, so a script that uses them must change. The stored setting is
   renamed too (item 4). The tiers sudoers drop-in grants the
   engineer tier `device ios-syntax *` in place of `device config-syntax *`;
   `tacctl upgrade` rewrites an installed drop-in. `tacctl rollback` takes
   `0.2.17` (the release before this one): its `--apply` puts back the tiers
   drop-in 0.2.17 writes and converts nothing else. `0.2.16`, `0.2.9` and
   `0.2.3` stay targets.

2. **`device notices` is now `device notice list`.** `tacctl device notice
   list [<name>] [--all]` prints the open notices (`--all`: the acknowledged
   ones too) as `device notices` did, for every tier and filtered to the
   caller's scopes; `device notice <name> ack|unack <kind>` is unchanged and
   stays the superuser's. Three words are the ack form, so a device named
   `list` still takes `ack` and `unack`. Tab completion offers `list` and the
   device names after `notice`. `device notices` is an unknown subcommand. The
   pointers in `device list` and `tacctl status` name the new verb. The tiers
   sudoers drop-in grants every tier `device notice list` and `device notice
   list *` in place of `device notices` and `device notices *`.

3. **`device ssh-config` is now `device client-config`.** Same output (the
   ssh_config fragment of the devices and hosts you may see, the Include hint
   on standard error), same tier; the hint names `tacctl device client-config
   > ~/.ssh/tacctl.conf`, and so does the fragment's header line. `device
   ssh-config` is an unknown subcommand. The tiers sudoers drop-in grants
   `device client-config` in place of `device ssh-config`; `tacctl rollback
   0.2.17` puts back the rules of items 1 to 3 as 0.2.17 has them.

4. **The configuration syntax setting is stored as `ios_syntax`.** The key of
   a device in `devices.yaml`, `device export` (YAML and `--json`), `device
   list --json` and `device show --json` is `ios_syntax` (it was
   `config_syntax`), and the audit line of a change is `device set ...
   field=ios-syntax`; the values (`ios12`, `modern`, `auto`) are unchanged. A
   script that reads `config_syntax` from the JSON must change. A registry, a
   snapshot or an imported file that holds `config_syntax` is read as before,
   and the next change of the registry writes `ios_syntax`; a device with both
   keys and different values uses `ios_syntax`, and the device commands say
   so. `tacctl backup diff` does not report the key's new name as a change.
   `tacctl rollback 0.2.17`, `0.2.16` and `0.2.9` write the setting back under
   `config_syntax` (after a snapshot), and `rollback 0.2.3` removes it under
   either key.

5. **Tab completion of `device ios-syntax` offers the Cisco devices, and of
   `device netconf` the Junos devices.** The generated bash, zsh and fish
   scripts and `tacctl shell` (the login console's included) offer only the
   registry devices of that vendor, filtered to the caller's scopes as
   before; enrolled hosts and the devices of other vendors are not offered.
   The `?` listing keeps its columns (vendor, address, scope). What a typed
   name is checked against does not change.

6. **An unknown command is an error line, not the whole usage.** `tacctl
   enroll` prints `[ERROR] Unknown command: 'enroll'`, then `Did you mean:
   tacctl device enroll, tacctl host enroll?` (the verbs of that name, at most
   four) and `Run 'tacctl' for the commands.` on standard error, and exits 1
   as before; a word within two letters of a command is answered with that
   command (`tacctl devce`: `Did you mean: tacctl device?`), a word that starts
   with `-` is `Unknown option: '<word>'`. Nothing is printed on standard
   output. A line of `tacctl shell` runs the command the same way and prints
   the same lines. `tacctl`, `tacctl help`, `-h` and `--help` print the
   top-level usage as before.

7. **Tab completion and `?` list every command, flag and fixed word with
   its own description, in one style.** In `tacctl shell` and the login
   console, `?` takes a flag's description from the lines of its own verb
   (`config cisco --legacy` no longer shows `backup restore`'s, `rollback
   --yes` no longer `install`'s), with the whole sentence where the usage
   goes on over several lines; shows the usage line and description of
   `install`, `upgrade`, `uninstall`, `rollback`, `shell`, `version` and the
   `console` verbs; shows the usage of the `config allow|deny|mgmt-acl`,
   `group commands|privilege` and `scope prefixes|secret|mgmt-acl` verbs,
   which it left out; lists only the forms of a verb that the words typed so
   far fit, and `Next:` names the choice where they part (`group edit` →
   `Next: <name> priv-lvl|juniper-class|wti-level|tier ...`); describes a
   fixed word by the usage line that has it (`priv-lvl`, `scope snmp <scope>
   show`); and keeps the vendor, address and scope beside the names of a
   comma list (`breakglass hold`, `device config pull`). A row whose argument
   column was split wrongly (`backup restore`, `config validate`, `config
   cisco`, `scope aaa-order`) is whole again. The usage text writes every
   placeholder `<name>` (optional `[<name>]`; `[timestamp]`, `[n]`, `[name]`
   and `<CLASS>` are gone), begins every description with a capital and ends
   none with a full stop; `tacctl device` describes `list --vendor`, `list
   --scope`, `sync --apply`, `sync -y`, `collect -y` and `config apply
   --transport`, and `tacctl host` the `provisioner` `--remove-home` and
   `-y`. `help console` in the shell prints the console's usage. The manual
   page's option lists follow the usage. A number range is written `<10-14>`
   (`config bcrypt-cost [<10-14>]`) and a choice of words `a|b` in the
   lists' order (`scope block <scope> cisco|juniper`), a verb whose forms
   take different arguments has a row for each (`scope breakglass`,
   `protocols`, `vendor-attrs`, `devices`, `staging`, `device snmp`), the
   usage an error prints is the command's rows (`scope snmp`, `scope
   mgmt-acl`, `group edit`, `config get`), and `host move` is among the verbs
   of `--allow-uid-mismatch` and `--remove-home`. No command, flag or exit
   status changes.

## 0.2.17 (2026-10-24)

1. **Audit lines: one writer, a session id, no line lost to a signal, a
   warning when `logger` fails.** Every line tacctl writes to syslog now goes
   through one writer. Each line of a run ends in the same `sid=<id>` (8
   characters of `a-z0-9`, made for each run; the tier gate's `DENY` lines and
   the login console's `tacctl-console` lines included), so `grep sid=k3x9a0bq`
   finds every line of one command. The words and keys of the lines are
   unchanged and `sid=` is the last key, so a filter that matches the start of
   a line, or `by=` and `user=`, still matches; a filter that anchors the end
   of a line (`$`) must allow the id. A line is no longer dropped when Ctrl-C,
   SIGTERM or a hangup is ending the command: `ssh end` and `console end` were
   lost on a hangup, because `logger` was not started on a cancelled context.
   When `logger` cannot be started or exits non-zero (not installed, the
   syslog socket refused, no answer in 10 seconds), the command prints once on standard error `[WARN]
   The audit line was not written (logger: <reason>); the command continues.`
   and goes on with its own status; before, every such line was lost
   silently. `tacctl install` and `tacctl upgrade` warn when `logger` (package
   `util-linux`) is not installed.

2. **Audit log: every state-changing command writes `cmd start` and `cmd end`,
   a refusal inside a verb writes `cmd DENY`.** A command that changes state
   or logs in somewhere every time it runs (`user add`, `host sync`, `ssh`,
   `log clear`, ...) writes `cmd start v=1 user= uid= origin= tier= tty=
   console= cmd= args=` before it does anything and `cmd end v=1 user= cmd=
   result= status= duration= snapshot=` where its exit status is decided, at
   `auth.info` (`auth.notice` for `install`, `upgrade`, `uninstall`,
   `rollback`, `log clear`, the whole-state replacements, `group edit <group>
   tier|priv-lvl`, `config sudoers` and the console's reach; `auth.warning`
   for an end line whose result is not `ok`). `result` is `ok`, `failed`,
   `denied`, `interrupted` (130) or `aborted` (a panic of tacctl's own code,
   status 2); `snapshot` names the snapshot the command took. A command that
   is a read or a write by its later arguments (`scope secret show|set`,
   `device port <name> [<n>]`, `config loglevel [<level>]`, ...) writes the
   pair only when it writes, from the first thing it changes; the commands
   that only read write none. `args=` shows the command line with the value of
   `--hash`, of `--secret` of `scope add` and of `scope secret <scope> set`
   as `<redacted>`. A refusal inside a verb (an engineer naming a scope's
   secret to change, or another scope's device; the superuser's verbs) writes
   `cmd DENY v=1 user= uid= tier= cmd= args= reason=superuser|scope` at
   `auth.warning`; its message and exit status are unchanged. A start line
   with no end line means the command did not finish. The new page
   `docs/security/audit.md` and the manual page's AUDIT LOG section describe
   the lines, their fields and forwarding; the manual page lists the commands
   by class. A person who runs tacctl as root with no `SUDO_USER` is
   `user=root origin=root`. The lines that existed keep their words.

3. **Audit log: no secret in `args=`, and the console's refusal names only a
   verb.** `args=` of the `cmd` lines now hides every place a secret can be
   typed: the value of `--hash` and of `scope add --secret`, the value of
   `scope secret <scope> set`, every word of `hash` and `passwd`, and a word
   typed in the place of a prompt, where the command refuses the line after
   its start line is written (`user passwd bob <password>`, `user add bob
   operator <password>`, `scope snmp <scope> community <value>` and the
   `v3-user` and `device snmp` and `config snmp` forms). A refused `-c` string
   of the login console logs `first=<word>` only when the word is a verb of
   tacctl or one of the console's words (`help`, `history`, `exit`, `quit`,
   `system-shell`); any other word, a program or a password typed at the
   prompt, reads `console DENY ... reason=command first=- len=<n>`, `n` the
   length of the string (the line used to carry any first word). Free text
   such as `breakglass hold --reason` and the arguments of `ssh` after `--`
   are logged as typed, as before; the docs say so.

4. **Audit log: detail lines for every change, `result=` on the lines that
   existed, a list is one word.** A command that changes something now says
   what it changed in a line of its own beside the `cmd start`/`cmd end` pair,
   at the priority of its class and ending in `by=<user>` and the `sid`: `user
   add name= group= scopes=`, `user passwd name= source=prompt|hash|generated`,
   `user rename from= to= uid=`, `user scope name= op= scopes=`, `group add`,
   `group edit name= key= from= to=` (one line for each setting changed),
   `group commands`, `group privilege`, `group preset`, `config sudoers op=
   file=`, `console set key= item= from= to=`, `backup restore id= pre=
   keep-uids= legacy=`, `store import`, `store rollback`, `install`, `upgrade
   from= to= branch=`, `uninstall`, `scope add|remove|rename|default`, `scope
   prefixes op= scope= cidr=`, `scope protocols|vendor-attrs|auth-method|
   aaa-order|exec-timeout|tacacs-group|radius-group|netconf scope= from= to=`,
   `scope devices`, `scope mgmt-acl`, `scope secret set scope= source=`, `snmp
   set kind=` (with `scope=` or `device=`), `config allow|deny|mgmt-acl op=
   value=`, `config <tunable> from= to=` (`password-age`, `bcrypt-cost`,
   `password-min-length`, `secret-min-length`, `loglevel`, `metrics`,
   `listen`, `branch`, `devices`, `cisco source-interface`), `config render
   backends=`, `config linux uid`, `backend enable|disable id=`, `host sync`
   for each host (`created= updated= renamed= removed= remove-home= result=`),
   `host move`, `device add|remove|rename|import` with counts and `device set
   name= field= from= to=` for every setter. A value is a name or a count,
   never a secret, a hash or a password. Every `show` that prints a secret is
   now `secret-read kind= name=` for every caller (before, only for the
   restricted tiers), and so are `store show`, `config dump` and `backup
   diff`; `config linux script` writes `secret-export scope= file=`. The lines
   that existed keep their words and gain `result=ok` when the change was made;
   a change that failed is written too, at `auth.warning`, as `result=failed
   reason=<word>` (`script`, `store`, `race`, `lock`, `write`, `ssh`, `sshd`,
   `interrupted`; never the text of an error): `host enroll|unenroll|rename|
   forget|target`, `breakglass hold|release|remove-record|hold-move`,
   `rollback`, `device sync`, `block-set|edit|adopt|remove`, `scope
   breakglass`, `scope staging`, `group reset` and its sections, `device
   hostkey`, `device config forget`, `linux engineer-sudo` and `console
   provision|deprovision`. `host unenroll` says `force=yes|no`, `device sync`
   `names=` (the first 20 devices) and `passwd` `source=self` where it said
   `(self-service)`; `uid-map renumbered`, `uid-range set`, the two
   `hostkey-mismatch` lines and `console policy ... unusable` end in
   `by=<user>`. A comma is now written as it is in a value, so a list reads
   `scopes=core,lab` and the `snapshot=` of a `cmd end` line that took two
   snapshots `snapshot=<id>,<id>`; a space, a quote or a control character is
   still quoted. The `secret-read` line of the walkthroughs and of `scope
   snmp|device snmp show --reveal` is also written for a superuser, and the
   `Reveal logged:` line of those two verbs is printed for every caller; a
   verb that shows no secret (`device config list`, the note after a setter)
   writes none. The
   page `docs/security/audit.md` and the manual page's AUDIT LOG section list
   the lines and their keys.

5. **A snapshot's manifest records who took it.** The `manifest` file of a
   snapshot gains `sid` (the session id of the audit lines), `user` (the
   person who ran the command) and `command` (its words, without arguments),
   so the `snapshot=` id of a `cmd end` line and the snapshot lead to each
   other. Snapshots of earlier releases have none of them; `backup restore`
   and `backup diff` do not read the manifest, and 0.2.16 ignores the new
   keys.

6. **`audit.strict`: refuse a command whose audit line cannot be written.** A
   new key of `tacctl.yaml`, `audit: {strict: false}` by default, valid values
   `true` and `false` (anything else is a `config validate` error). With
   `strict: true`, a command that changes state (an action command, or a mixed
   command at the first thing it would change) whose `cmd start` line `logger`
   did not write is refused before it changes anything: `[ERROR] The audit line
   cannot be written (logger: <reason>) and audit.strict is set; nothing was
   changed.`, status 1, with no snapshot taken and no `[WARN]` beside it; a
   command that only reads runs. An end line that cannot be written is still
   the warning of item 1. Edit the file to set it; it is listed under
   CONFIGURATION KEYS in the manual page and in `docs/cli/tunables.md`, and
   `docs/security/audit.md` describes it. `tacctl rollback 0.2.16` is a new
   target for the release before this one: it removes `audit.strict`, which a
   0.2.16 binary refuses as an unknown key (its `config validate` reports it
   and its `backup restore` refuses a snapshot that has it), and asks for
   `--yes` when the value was `true`; the rollbacks to 0.2.9 and 0.2.3 remove
   the key too.

7. **A shared secret and a password hash without the secret on the command
   line.** `tacctl scope secret <scope> set` with no value asks for the secret
   twice at a terminal, without echo, and `set --stdin` reads one line of
   standard input (a script); the minimum length and the single-class check
   apply to the value read, which is taken as it is (less its line end, a CR LF
   included) and refused when it holds a control character, whichever way it
   is given; `--stdin` at a terminal is typed without echo. `tacctl user add`
   and `tacctl user passwd` take `--hash -` to read the hash from one line of
   standard input (a control character in it is refused). The forms with
   the value on the command line (`set <value>`, `--hash <hash>`) work as
   before; sudo's log records the whole command line and `ps` shows it while
   the command runs, which the new forms avoid. The `args=` of the audit lines
   shows `--stdin` as typed and still writes `<redacted>` for the `-` of
   `--hash -` and for any value typed beside `--stdin`.

8. **The vendor from the device by SNMP.** `tacctl device add` reads the
   device's `sysObjectID.0` and `sysDescr.0` (the two in one request of their
   own, beside the name and location reads, with the credentials of the name
   hint) and says which vendor they name: `cisco` for an enterprise 9 answer
   whose sysDescr starts `Cisco IOS Software` or `Cisco IOS XE Software`,
   `juniper` for an enterprise 2636 answer whose sysDescr names Junos, and
   `wti` for an enterprise 2634 answer (its sysDescr is generic Linux text);
   any other enterprise 9 sysDescr, an unknown enterprise, and a missing
   value name none. A `--vendor` that disagrees is a warning with the
   `device vendor` command; without `--vendor` a terminal is asked
   one `y/N` to register with the vendor named (`device add <address>` folds
   it into its question), and `--pull` without `--vendor` uses it. `device
   add <address>` asks a terminal for the name when the device gives none
   that can be offered, instead of refusing. `device check` has a `Vendor`
   row (`vendor_detected` in `--json`) and `--all` ends with the devices
   registered as `other` that name a vendor; `device vendor <name>
   --from-device [-y]` sets it from the device; `device discover --snmp`
   puts each address's sysName and vendor in its `device add` line. The
   vendor read last is kept in the seen cache, and one that is not the
   registered vendor is the notice `vendor-differs` (not acknowledgeable). A
   vendor change marks the last pull `needs pull (vendor changed)`, so
   `device config diff`, `plan` and `sync` no longer read a record in the
   new vendor's shape. Nothing is written to a device.

9. **`--differs`, `--name` and `--ip` select devices for `device config pull`,
   `diff`, `plan` and `apply`.** Beside names, `--all`, `--scope`, `--vendor`
   and `--stale`, `--differs` keeps the devices whose last pull differs from
   what tacctl renders now (the state `device config list --differs` shows,
   decided from the records with no login; a device that needs a pull, was
   never read or failed is `--stale`, not `--differs`), `--name <text>` the
   devices whose name contains the text, and `--ip <addr|cidr|text>` those
   whose address equals the address, lies in the prefix or contains the text.
   `--name` and `--ip` take comma lists, as in `device list`. The filters
   combine; names and `--all` still stand alone, and the three refusals
   (exit 2) now name the new flags. `device config list` takes `--name` and
   `--ip` too, and says `None: no device matches.` when they leave nothing.
   `--login` still takes one named device. An `apply` still checks every
   selected device on the device itself. `--name` and `--ip` match text, so
   select the devices of an `apply` by exact names, a full address or a CIDR.
   A selector given with no value (`--scope=`, `--name ""`) is refused with
   exit 2 instead of selecting every device.

10. **`device config apply --pull` pulls the devices before the check.** The
    selected Junos devices are read first, as `device config pull` reads
    them (its lines, records and audit lines, over
    `device.config.transport`), with the one password of the run, asked
    once for the pull, the check and the apply. A device whose pull fails
    is a failed row and is not checked; a pull that stops (interrupted, a
    refused password, `--max-failures`) ends the run with nothing checked.
    `--stale` and `--differs` are then applied to the fresh records, so
    `apply --pull --differs` reviews the devices that differ now; a device
    that no longer does is named in the summary (`pulled, and the fresh
    pull matches what tacctl renders`, JSON `left_out.match_after_pull`),
    and one that cannot be compared is named apart (`could not be
    compared`, JSON `left_out.not_compared_after_pull`) and not checked
    either. With no other selector `--pull --differs` pulls every Junos
    device you can see; the apply stays capped by `--max`. The review,
    `--check`, `--confirmed -y`, `--hold` and every refusal are unchanged
    and come before any login. With `--json` each pull object carries
    `"phase":"pull"`; a device whose pull failed has only that object and
    is counted failed in the summary. No new write path: the pull only
    reads.

11. **`device config apply` asks for each device by its name, and the audit
    lines say how the review was answered.** The review still shows the
    devices grouped by shape, then asks for each device to apply in turn:
    its line (shape and counts), then `Type the device name to apply to
    <name>:`. The name typed back approves that device (spaces and tabs
    around it are ignored); anything else (a number, another case, a
    carriage return or any other character, Enter) declines it with no
    second try, and the end of input declines it and every device after it. The single answer for
    several devices (the number of devices) is gone, and there is no
    default. All the questions are answered before the first commit, so the
    canary, `--pause`, `--concurrency` and `--hold` are unchanged. A declined
    device is a skipped row (`skipped: not approved (the answer typed is not
    its name)`) and nothing is sent to it; the approved ones are still
    applied, and the run exits 1 (`--json`: `"stop":"not-approved"`, and one
    object per answer with `"phase":"review"`, `"status":"approved"` or
    `"declined"` and `"mode"`; a declined device has only that object, no
    `"phase":"apply"` one). A Ctrl-C at a question, or after the last answer
    and before the first commit, applies nothing and exits 130; the answers
    already given stay logged and one line `device config apply review user=
    result=interrupted applied=0 mode=` (with `--json` an object
    `"phase":"review","status":"interrupted"`) says the review was cut
    short. `--confirmed -y` works as before for superusers. Each answer
    is a line `device config apply review user= device= shape=
    answer=approved|declined mode=`, and the approval line and each device's
    apply line carry `mode=attended` (names typed back) or `mode=scripted`
    (`--confirmed -y`); `device onboard`'s approval line
    says `mode=attended`. A script that typed the count must type each
    device's name, or use `--confirmed -y`.

12. **`config audit-strict [on|off]`, and `audit.strict` refuses a reveal
    whose line cannot be written.** `tacctl config audit-strict` (superuser)
    shows `audit.strict` and where it comes from; `on` writes `audit:
    {strict: true}` to `tacctl.yaml` and `off` removes the key. The change is
    the central pair and a detail line `config audit-strict from= to=` at
    `auth.notice`. The command is never refused by the setting, so `off` works
    while `logger` is down and every other change is refused. With the
    setting on, a command that shows a secret (`scope secret <scope> show`,
    `config cisco|juniper|wti`, `device config show`, `device config plan`
    unless `--no-secrets`, `--reveal` of `scope snmp`, `device snmp`,
    `config snmp show`, `scope block` and `device block`, their `edit` and
    `adopt`, `store show`, `config dump`, `backup diff`, the diff of `backup
    restore` and `config restore`) is now refused, for every tier, when its
    `secret-read` line cannot be written: `The audit line cannot be written
    (logger: <reason>) and audit.strict is set; nothing was shown.`, exit 1,
    before any secret is printed. `block edit` and the two restores now write
    that line (the editor and the diff show the secrets). `config linux
    script` writes its `secret-export` line before the script, not after, and
    is refused the same way before the file is written; `scope secret
    generate` writes its start line before it prints the value. The `device
    config` verbs that only compare a rendered configuration or elide its
    secrets (`list`, `diff`, `plan --no-secrets`, and the render of `pull`,
    `apply`, `device collect` and `onboard`) keep their `secret-read` lines
    without this refusal. Without the setting a line that cannot be written
    is still the warning, and the secret is shown.

13. **`tacctl device enroll <address>... | --discovered`: one attended
    command from a new address to its plan.** Superusers. Per address, in
    the order given: what is refused before any question (registered
    already, no scope, a scope you are not a member of, break-glass held, no
    ssh host key) is a row and the run goes on; the one host key that will
    be pinned (ed25519 first, then ECDSA, then RSA) is shown with the
    console command that shows it, and is accepted by typing the device's
    name (its SNMP sysName, or, when SNMP gives none, the name to register
    it as, checked as every new name); Enter skips the device and any other
    answer refuses it. There is no `-y`, no answer for several devices and
    no trust on first use; without a terminal the one form is `--host-key
    SHA256:<fp>` for one address, with `--vendor` and `--name` where SNMP
    reads none. The vendor the device names by SNMP is taken, else asked
    (`other` registers the device and ends its chain). After one y/N the
    device is registered at once through `device add` with that key alone
    pinned; the run takes one snapshot. Then your password once, the pull of
    every device registered with a vendor tacctl reads, the registry rename
    to the name the device is configured with when a name was typed or given
    (Junos `host-name`, IOS `hostname`, which the pull record now keeps, a
    WTI Site ID; kept, with the reason and the `device rename` line, when it
    is taken, generic, invalid or the device is held; nothing is written to
    the device), the plan, printed as `device config plan --no-secrets`
    prints it (`device config plan <name>` prints the region to paste), and
    for Junos devices whose plan has a change one question that runs the
    apply review; a device with nothing to apply says so in its row. `--json` ends at the plan. A device
    registered stays registered when a later stage fails; the table
    (`ADDRESS NAME VENDOR KEY PULL PLAN RESULT`) gives each one's next step.
    Exit 0 every address went as far as its vendor allows, 1 one was
    refused, skipped or failed, 2 wrong arguments or no terminal, 130
    interrupted. Every answer to a key is `device enroll hostkey user= addr=
    device= alg= fp= result=accepted|skipped|refused source=confirmed|flag`
    at `auth.notice`, written before the key is pinned (with `audit.strict`
    an unwritten line refuses that device), and each address ends with
    `device enroll user= addr= device= vendor= source= result=`; a rename is
    `device rename ... reason=device-name`. The sudoers drop-ins keep the
    password cache's variable for `device enroll` too: `tacctl upgrade`
    rewrites the tiers drop-in and a group drop-in that is exactly 0.2.16's
    text.

14. **`device collect` and `device onboard` accept a host key per device,
    as `device enroll` does.** The one `Trust these keys ...? [y/N]` for
    every key of a run is gone. Before any login, the one key that will be
    pinned (ed25519 first, then ECDSA, then RSA) is shown with the Junos
    console command that shows it, the others as offered and not pinned,
    and the key is accepted by typing back: for `collect`, the address, or
    with `--register` the device's SNMP sysName when it gives one a new
    device may take (valid, not taken, not generic; else the address; the
    device is still registered under the name it reports to `show
    version`), address by address; for `onboard`, `--name`, else its SNMP
    sysName, else the name to register it as (checked as every new name),
    which is then the name it is registered under. Enter skips the address
    (`onboard`: stops), any other answer refuses it, nothing is sent to it,
    and a `collect` row says `skipped` or `refused` (exit 1). Only the key
    accepted is pinned at registration (`device hostkey <name> accept` pins
    the others after a check), and `collect --json` lists under `host_keys`
    only that key (none for a skipped or refused address). `--host-key SHA256:<fp>` is unchanged and
    remains the form without a terminal; `collect --register -y` answers
    only the registration question, never a key's. Every answer is
    `device collect hostkey` or `device onboard hostkey` at `auth.notice`
    with the keys of `device enroll hostkey`, written before the key is
    used; with `audit.strict` an unwritten line refuses that address
    (`onboard`: the run) before anything is sent.

## 0.2.16 (2026-10-23)

1. **`config validate` takes no argument.** `config validate extra` ran the
   report and ignored the word. It now refuses it like the other verbs with a
   fixed number of arguments: `Unknown argument: 'extra'`, the usage, exit
   status 1, and no report. `--json`, `--fix-names` and `-y` are unchanged.

2. **`config validate --fix-names`: a host renamed whose own scope is refused
   counts as renamed.** `--fix-names` counted the host as failed and then
   offered its `linux-<name>` scope on its own, where the same refusal came
   again. The host now counts as renamed, and the scope is not offered in that
   run. One line takes the place of the question: `'linux-Web1' is not
   offered: its rename was refused with the host's (<reason>); retry: tacctl
   scope rename linux-Web1 linux-web1`. The scope counts under `not offered`
   and the run exits 1. The next `--fix-names` offers the scope again. `host
   rename` typed directly prints and exits as before.

3. **`host enroll` checks the device namespace again after the script has
   run.** The check of a new host name against the device registry ran only
   before the client script, which can take minutes. A `device add` that
   finished meanwhile left a host and a device with one name. The check is now
   repeated under the device registry's lock, right after the registry line is
   written. A conflict takes the line back, writes no record, pins or audit
   line, and exits 1 with `A device named '<name>' (<address>) was registered
   while the client script ran; a host and a device cannot share a name.` and
   the `host enroll ... --name <other>` command to run next. The script has
   already run on the host, and what the command did before it stays: if it
   opened the host's own `linux-<name>` scope to both protocols, or added the
   `--staging` bench address, a warning says so and names the command that
   undoes it (`Scope 'linux-web1' is still open to tacacs, radius; see
   'tacctl scope protocols linux-web1'.`, `Staging address 192.0.2.50/32
   stays in scope 'lab' for the host 'web1', which is not enrolled; remove
   it: tacctl scope staging remove 192.0.2.50/32`). The same warnings follow
   when another enrolment of the name finishes first. A re-enrolment or move
   of an enrolled host is not checked again.

4. **The comment of the rendered backend files names a held host as a host.**
   The comment block of `tacquito.yaml` and the RADIUS `clients.conf` now
   reads `(host <name>)` for a break-glass hold on an enrolled host instead of
   `(device <name>)`; a held device reads as before. The word comes from the
   host registry when the files are rendered, so `config validate` still reads
   them as up to date. `backup restore` words a hold by the registry it puts
   back: when the restore changes the enrolled names, the files are rendered
   again after the host files are in place, so a hold on a host the snapshot
   enrolls or forgets reads `(host <name>)` or `(device <name>)` to match.
   This adds no restart. If that second render fails, the restore stands and a
   warning says to run `tacctl config render`.

5. **The UID ledger has a lock; two concurrent `host sync` could give one UID
   to two users.** `linux-uids` was read and written by several commands with
   nothing between them. Two `host sync` runs that met a new user each took the
   same next number, so the user got two lines or two users shared a number.
   `config linux uid <user> <uid>` checked the holder and wrote in two steps,
   and `user rename`'s move ran beside a sync with no order. Every command that
   writes the ledger or decides from it now holds `/etc/tacctl/.linux-uids.lock`
   (0600) for its read-and-write window and nothing longer:

   - `host enroll`, `host sync` and `config linux script` hold it while they
     work out the users and their numbers, never while the script runs on a
     host.
   - `config linux uid <user> <uid>` holds it from the holder check to the
     write.
   - `config linux uid-range` and the renumbering of an old file, `user
     rename`'s move, and `backup restore`'s put of the ledger hold it for
     their own writes.
   - Every snapshot copies the ledger under it.

   `--keep-uids` takes none. The commands that only show the ledger (`config
   linux uid` with no number, `user list`, `user show`, `host show`, `host
   check`, `backup diff`) take no lock; every write replaces the file whole,
   so they see it before or after a change. A command that finds the lock held
   waits up to 30 seconds, then stops with nothing changed: `the UID ledger
   (linux-uids) is locked by another tacctl command; try again in a moment
   (waited 30s)`. A `host sync` building its script now sends the names as they
   were before a concurrent `user rename` or after it, never a mix. No state
   format changes.

6. **`host enroll` refuses a new name that a break-glass hold is recorded
   under.** `host rename` already did. `host enroll --name web9` for a name
   that a hold (without a host) is recorded under was accepted, and the files
   kept saying `(device web9)` until the hold was released. It now exits 1
   before any ssh with `A break-glass hold is recorded under the name 'web9'
   (<address>) ...` and `A hold is removed only by 'tacctl breakglass release
   web9'. Nothing was changed.` The check applies to a name no host has;
   a host that is enrolled is not affected by it.

## 0.2.15 (2026-10-19)

1. **Small fixes.** The client script's UID check no longer says `Nothing was
   changed.` when an account may have been renamed earlier in the same run: it
   says `No account was created or removed (an account renamed above keeps its
   new name).` The line for a renamed account shows the account's own UID, and
   on a host still on an earlier UID range adds `, to be renumbered to <uid> later
   in this run`. The `host sync` help line and the documentation now say that
   a sync pushes renames as well (a renamed user's account is renamed, keeping
   its UID and home). `host list` counts the `Names:` findings about hosts in
   its footer, and `host list --json` lists them under the host's `findings`.

2. **`device config apply --hold` takes an answer typed ahead.** An answer
   typed before the first question is now taken as that device's answer, and
   an answer that comes after a device's window is still dropped, not given to
   the next device. Each line is matched to the question it was read under.
   This also closes an occasional wrong rollback when the review's answer and
   the hold's answer were typed together (a pasted `name`/`OK`).

3. **`backup restore` refuses while a host is locked.** The restore now tries
   the per-host lock that `host provisioner rotate`, `host rename` and `host
   forget` hold, for every host in the live registry and in the snapshot's,
   without waiting. If another command holds one, it stops before the
   snapshot of the current state with nothing changed, names the host and
   says to run it again when that command has finished; the locks are
   released when the host files are back, and a snapshot that does not know
   the hosts takes none. The restore can no longer interleave with a running
   rotation, which removes the known limit of 0.2.14. The three refusals for
   a busy host lock (`host provisioner rotate`, `host rename`, `host forget`)
   now read `'<name>' is locked by another tacctl command (a rotation,
   rename, forget or restore of it is running); nothing was changed. Run
   this again when it has finished.`

4. **A `host sync` no longer makes the next snapshot new.** When tacctl
   decides whether the state equals the newest snapshot, it now ignores what
   `host enroll` and `host sync` write into each host record on every run
   (`last_sync` and `facts`) and compares only the `provisioner` entry, so a
   command that changes nothing else no longer uses up one of the 30 kept
   snapshots after a sync. A record present on one side only counts as equal
   when it has no `provisioner` entry; a snapshot that is taken still holds
   the records whole. The snapshot that `backup restore` takes first still
   compares everything, records included, so the undo puts back the sync
   information as it was.

5. **`host sync` takes several names.** `tacctl host sync <name>...` syncs the
   hosts named in one run, in the order typed, each as `--all` would sync it;
   the UID numbering is done once, a host that fails does not stop the others,
   and the exit status is 1 when any failed. Every name is checked before the
   first host is touched: an unknown name refuses the run, a name given twice
   counts once, a host with a break-glass hold among the names refuses the
   whole run (nothing is attempted over ssh; `--all` still skips a held host
   and says so), and names together with `--all` are a usage error. The names
   complete at every position.

6. **`backup restore <timestamp> --keep-uids` leaves the UID ledger as it
   is.** The flag (also on `config restore`) restores a snapshot's registry,
   host records and staging but not `linux-uids`. Use it when the snapshot is
   wanted for its users, groups, scopes or devices and the hosts have synced
   since: the live ledger is the one the hosts agree with. In place of the
   list of users whose number would be dropped or changed, the note before
   the question and after the restore is one line saying the ledger is kept.
   A restored user with no line gets one at the next `host sync`. A snapshot
   that does not know the hosts never touches the ledger, and the flag says
   so. `--keep-uids` with `--legacy`, or without a store, is a usage error.

7. **`host check <name>... | --all [--json]` compares hosts and changes
   nothing.** It runs, for each host named or for every enrolled host with
   `--all`, the read-only comparison that `host show <name> --check` makes,
   and changes nothing here or on any host. Every name is checked first: an
   unknown name refuses the run, a name given twice counts once, and names
   with `--all` are a usage error. Each host gets one result: `as tacctl
   would make it`, its differences with the command that fixes each,
   `skipped` for a host with a break-glass hold (typed or not), or `could not
   be checked` with the reason. With more than one host a last line counts
   them by state. The exit status is 1 when a host has a difference or could
   not be checked, and a skipped host is not a failure. `--json` prints an
   array (`[]` for no host) and nothing else on standard output, with `name`,
   `target`, `state` (`ok`, `differences`, `failed`, `held`), `differences`,
   `notes`, `error` and `breakglass`. It is the superuser's, like `host show
   --check`.

8. **`config validate --json` prints the findings as one JSON object.** The
   object has `valid`, `errors`, `warnings`, `mode` (`store` or `legacy`),
   `counts` (users, groups and scopes; `null` when the model cannot be read),
   `backends`, and `findings` in the order the text report lists them. Each
   finding has `section` (a fixed token for each label of the text report),
   `level` (`error` or `warning`), `text`, `fix` (the command that puts it
   right, `""` when none), and `backend` or `hosts` where they apply. Nothing
   else is printed on standard output (the complaint of an unreadable store
   goes to standard error), and the exit status is the text report's: 1 when
   `errors` is not 0, with the object printed either way. An option other
   than `--json` is now refused with the usage line. The verb stays the
   operator's: the per-tier sudoers rules gain the exact `config validate
   --json` row, `tacctl upgrade` rewrites an installed drop-in, and `tacctl
   rollback` recognises the 0.2.14 text. A finding the text report colours
   red but does not count (a break-glass hold with no registered device) is a
   `warning` in the object.

9. **`config validate --fix-names [-y]` renames the names the report flags.**
   After the report it offers each device, host, user and scope with upper
   case in its name, one question each (`Rename user 'Alice' to 'alice'?
   [y/N]:`; a piped `y` answers, and `-y` answers yes to all). Each rename is
   the existing verb (`device rename`, `host rename`, `user rename`, `scope
   rename`) with its own snapshot, and the findings are read again after each
   one, so a scope that a host rename carried is not offered twice. A name
   whose lower-case spelling is taken is not offered, and its line names the
   verb that picks another name. A rename the verb refuses is printed and
   counted, and the rest go on. The run ends with `Names: renamed N, declined
   N, not offered N, failed N.` and exits 1 when the report had errors, a
   rename failed or a name was not offered; a decline does not fail it. It is
   the superuser's, needs the store, and is a usage error with `--json`.

## 0.2.14 (2026-10-18)

1. **`device address` moves a break-glass hold with its device.** On a
   device that is held, changing the address used to be refused until the
   hold was released, which answered the old address again. It now moves the
   hold: the new address must pass what a new hold passes (not a loopback
   address, not one a listener of either backend binds, not an enrolled
   host's address, not held by another record, covered by a scope), and one
   line names both addresses and asks to confirm (`-y` skips it). The
   registry and the record are written together, rendered once, and each
   backend whose file changed is restarted once; a restart that fails is
   reported as `NOT restarted` and exits 1, with both left on the new
   address. A refused address changes nothing. The superuser moves a hold
   (an engineer is refused), `--apply` is refused for a held device, and
   `device remove` and `device import` of a held device are still refused.
   The log line is `breakglass hold-move device= from= to= by=`.

2. **A break-glass hold can be placed on an enrolled Linux host.**
   `tacctl breakglass hold|release|list` now name hosts and devices alike,
   with the same record (`breakglass_hold.<name>` in `tacctl.yaml`: since,
   by, reason, address) and the same carve-out: the host's address, the one
   `host enroll` or `host sync` recorded (else its ssh target's, when that is
   an address), is taken out of every scope's prefixes at render time, so
   the server answers no login and no sudo check for it while the host's
   local administrator and its console keep working. The hold report, the
   prompt and the way in are the host's own; `list` has a KIND column and
   `--json` a `kind` field. The refusals stay for this server's own host
   (`--local`), loopback addresses, listener addresses, a host with no
   address, an address no scope covers and a name that is both an enrolled
   host and a registered device (ambiguous: both are named, nothing is
   changed); a device is still not held, nor moved by `device address`, at
   an enrolled host's address, and a host is not held at a registered
   device's address. A host is held by its name: an address that is only its
   ssh target's is refused, naming the host. `host sync`, `host show --check`, `host
   enroll` of a registered host (and so `host move`), `host target <name>
   <target>`, `host provisioner <name> rotate` and `host unenroll` (also
   with `--force`) are refused for a held host, naming the hold and
   `tacctl breakglass release <name>`, before anything is attempted over
   ssh (also when the device registry, which records the host's address,
   cannot be read: nothing is attempted); `host sync --all` skips a held host
   and says so; `tacctl ssh` of a
   held host warns. `host list` marks a held host (`BREAK-GLASS` in a STATE
   column and a footer), `host show` has a Break-glass section (`breakglass`
   in `--json`), `status`, `scope` and `config validate` name the hold, and a
   record whose host is no longer enrolled at the record's address is an
   orphan, as for a device. Holds and releases are the superuser's; an
   engineer sees the holds of the hosts of their own scopes. The log lines
   are `breakglass hold|release host=<name> addr=<ip>`. The state format is
   unchanged.

3. **`host enroll` holds a new host name to the device name rules, and a
   missing option value is a usage error.** A name no enrolled host has with
   exactly that spelling (`--name`, or the one worked out from the target)
   must now be no tacctl word, as for a device: a host can no longer be
   called `all`, `scope`, `local` and the like. Names are not
   case-sensitive: `Web1` is refused while `web1` is enrolled (`'web1' is
   enrolled; names are not case-sensitive.`), where both could be enrolled
   before and shared one pin record in the device registry; a registered
   device of that name, in any case, is refused as before and now says
   `Nothing was changed.` A refusal changes nothing and attempts nothing over
   ssh. Enrolling a registered host again under its registered spelling is
   allowed, as before, so a host already named with a reserved word or
   enrolled twice in two cases keeps working. `host enroll --scope`,
   `--server`, `--name`, `--port` or `--identity` with no value (or an empty
   one) used to exit 1 without a word; it now prints `<option> needs a
   value.` and the usage line, as `--method` does. No other `host` verb
   exited silently on a missing value.

4. **Snapshots hold the host state, and a restore puts it back.** A
   snapshot now also holds `linux-hosts` (the registry of enrolled Linux
   hosts), `hosts/` (the per-host records), `staging` (the staging addresses)
   and `linux-uids` (the UID ledger), 0600 in a 0700 directory. `linux-hosts`
   is in every new snapshot, empty when there is no registry, so a snapshot
   that has it is one that knows the hosts; the provisioner's lock files and
   the caches are not kept. A snapshot is skipped only when all of it equals
   the newest one, so a change of the registry alone makes a new snapshot,
   and the first one after the upgrade is taken once even when nothing else
   changed. `host enroll` (so `host move`) and `host unenroll` take a
   snapshot just before the registry changes, after the script on the host
   has succeeded; if the snapshot cannot be taken the registry is left and
   the command says so. `host sync` takes none. `backup restore` of a
   snapshot that knows the hosts puts `linux-hosts` back whole, makes
   `hosts/` match (a record the snapshot lacks goes), puts `staging` back or
   removes it and puts `linux-uids` back as it was, after the render and the
   other files, under the apply lock; the snapshot of the current state it
   takes first holds the live host files, so the restore can be undone. A
   snapshot without `linux-hosts` (0.2.13 and older) leaves all four alone.
   No host is touched and nothing is reconciled: before the question, and
   again after the restore, a note names the hosts that come back, go or are
   registered differently, what to do about a host whose state no longer
   matches (`host sync`, `host show --check`, `host unenroll` again, `host
   enroll` again), and every user whose UID the restored ledger drops or
   changes, since a host may already hold that number. `backup diff` adds
   `linux-hosts`, `staging`, `linux-uids` and each host record where either
   side has one; `backup list` is unchanged. The state format does not
   change and 0.2.13 ignores the new entries. `host move --all` takes one
   snapshot before the first move and none per host, so a batch of more than
   30 hosts does not push the state before it out of the 30 snapshots kept.
   The restore takes the host registry's lock before it changes anything: a
   registry another command holds for 30 seconds stops it with nothing
   changed. If putting the host files back fails after the render, the
   backends are still restarted and the failure is a warning that names the
   snapshot of the state from before the restore. A host file that cannot be
   read is named in a red line before the question (`could not compare the
   host files`), and the restore still puts the files back. When the snapshot
   fails after `host unenroll` ran the removal, the message says to add
   `--force` if the removal cannot run again.

5. **`host rename <old> <new>` gives an enrolled host another name, and
   `host enroll` can no longer register a name twice.** The rename is the
   superuser's and local: nothing is sent to the host, so a host with a
   break-glass hold may be renamed, and a running `host provisioner rotate`
   of the host refuses it. The new name follows the rules of a new host name
   with no way round them: no tacctl word, no generic name, no other host or
   registered device equal to it in any case; changing only the spelling
   to lower case (`Web1` to `web1`) is allowed and the same name says
   `already has that name`. What an earlier host of the new name left (a pin, a record,
   staging addresses) is listed and replaced after a confirmation (`--yes`
   skips it); a break-glass hold under the new name is always refused. After
   a snapshot the registry line is renamed where it is, one write of the
   device registry renames the pinned keys, the address, its history and the
   acknowledged notices (`known_hosts` follows; if that write fails the
   registry line is renamed back and nothing is changed), then the record,
   the staging addresses, the hold (same address) and the host-key scan
   result follow, each a warning with the fix when it cannot. The log line
   is `host rename old= new= by=`. When the host's scope is `linux-<old>`,
   no other host uses it and `scope rename` would accept `linux-<new>`, the
   command also asks `Scope 'linux-<old>' is this host's own (no other host
   uses it). Rename it to 'linux-<new>' too? [y/N]` (`--yes` answers yes);
   the scope is then renamed after the host, with its own snapshot, and the
   host's registry line and staging addresses follow it. A scope left alone
   gets one line saying why, or the `tacctl scope rename` line to run; if the
   scope step fails the host stays renamed in its old scope and the command
   says `Host renamed. Scope 'linux-<old>' was NOT renamed` with the retry
   and exits 1. `scope rename` itself is unchanged. The registry write of
   `host enroll` for a new name is now checked again under the registry's
   lock: two enrolments of `Web1` and `web1` started together can no longer
   both be written, the second says the name is taken and writes nothing
   (the client script has already run on its host). `backup diff` against a
   snapshot of 0.2.13 or older no longer lists the live host files as only in
   the current state, which a restore of it would not change; it prints
   `host files: not in this snapshot (it predates 0.2.14)` when the server
   has host files.

6. **`host forget <name>` repairs duplicate and orphaned hosts, and
   `config validate` and `host list` report them.** `config validate`
   (under `Linux hosts:`, warnings only) and `host list` (one last line,
   `N finding(s): see tacctl config validate`) now name, for the superuser,
   two enrolled names equal ignoring case, a host named like a registered
   device, two hosts with the same recorded address and ssh port (one
   address on another port is another machine, as `host enroll` judges it),
   and a pin, record or staging entry that no registry line has, each with
   the verb that fixes it (a break-glass hold with no host is the hold's own
   orphan line). Nothing is repaired where it is reported. `tacctl host
   forget <name> [--yes]` is the repair: superuser only, local, with no ssh
   and nothing sent to the host. After a snapshot it drops the registry
   line, the pinned keys, address and history (the generated `known_hosts`
   follows), the record, the host's staging entries and the host-key scan
   result, after listing what it would drop and asking (`--yes` skips the
   question). The host itself is not touched: its accounts, secrets and PAM
   setup stay (`host unenroll` cleans a host that can be reached). For this
   server's own host (`--local`) it says before it asks that this server's
   PAM setup and console accounts still use the scope, points to `host
   unenroll <name>`, and does not suggest `scope remove`. It is refused for
   a held host (release it first), a name a hold is recorded under, and
   while a rotation of the host runs. The name is the registered spelling;
   the leftovers of a name with no registry line are named by their spelling
   and forgotten the same way (when a pin cannot be removed, the retry
   hint names the pin's own spelling); a name that matches one enrolled host
   ignoring case is that host, several are refused; pins shared by names
   equal ignoring case stay while another host has such a name. `host
   unenroll` now also drops the host's staging entries, so a routine
   unenroll of a host enrolled with `--staging` leaves no orphan; the /32
   stays a prefix of the scope, and both commands print the `scope prefixes
   <scope> remove` line for it. The log line is `host forget name= by=`. The
   state format does not change. Also, in `host rename`: the device
   registry is checked for the new name under its lock when the pins are
   written, so a device registered at that moment can no longer share a name
   with the renamed host (the registry line goes back and nothing is
   changed), and `device add|rename` refuse a name an enrolled host has
   taken since their checks. That closes the window between `host rename`
   and `device add|rename` only: `host enroll` checks the device name before
   its script runs on the host, which can take minutes, and does not check
   again, so a host and a device can still end up with one name that way;
   the new findings report it. The messages for an undo that cannot restore
   the pins, or that replaced a leftover pin, say what was left; a scope
   another host was enrolled into since the question keeps its name; a
   record that cannot be moved stays under the old name, which `host
   forget` drops.

7. **`host list --json`, an ADDRESS column, and `host show` words a missing
   record neutrally.** `tacctl host list --json` prints a JSON array, `[]`
   when there is no host, with no table, footer or warning. Each host has
   `name`, `local`, `target`, `port` (22 unless the registry gives one; 0 for
   this server's own host), `scope`, `server`, `method`, `identity` (the path
   only), `address` (the address recorded at the last enroll or sync, empty
   when unknown), `users`, `drift` (the scope warning the table prints,
   empty when none), `breakglass` (the hold, as in `host show --json`, only
   while the host is held) and `findings` (the `config validate` findings
   that name the host, each with `text` and `fix`; always empty for an
   engineer). An engineer lists the hosts of their own scopes in both forms;
   the engineer sudoers rule gains `host list --json` (`tacctl upgrade`
   rewrites the drop-in). The table has an ADDRESS column
   after TARGET: the recorded address, or `-` when none. `host list` takes
   no other argument (it ignored them before). The model is read once for
   all rows. `host show` prints `no record under this name` where it printed
   `not recorded (before 0.2.2)` for the last sync and the host facts of
   a host with no record under its name: nothing tells a host enrolled
   before the records from one whose record was lost or forgotten.

8. **New device, host, user and scope names are lower case.** `device add`
   and `rename`, `host enroll` and `host rename`, `user add` and `user rename`, and
   `scope add` and `scope rename` (also the scope that `host rename` offers
   to rename) refuse a name with an upper-case letter: `Names are lower
   case: use 'alice'. Nothing was changed.` For a device or a host, a name
   taken in another case or a generic one is refused for that reason first.
   The name derived from the target's host name (`host enroll
   admin@Web1.example.net`, `--local`) is lowercased silently, because host
   names are not case-sensitive; a host already enrolled in another spelling
   keeps that spelling; a name given with `--name` is not changed. The name a device reports to `device onboard` and `device collect
   --register`, and the name `device discover` suggests, are lowercased the
   same way. A name that exists with upper case keeps working as it is:
   nothing is migrated or folded, no login changes, and the verbs that read
   names match them as before. A rename that changes only the spelling to
   lower case (`user rename Alice alice`, `device rename Core-SW1 core-sw1`,
   `scope rename Lab lab`, `host rename Web1 web1`) is how an old name is
   fixed; what follows the name (the users' scope lists, the keys and files
   of a scope or device, the registration of a host) follows it as in any
   rename. A user rename carries the Linux UID (item 10): on an enrolled
   host the next sync renames the account `Alice` to `alice`, with its UID
   and home.
   `device import` (a registry file or a CSV, so a server can be rebuilt
   from `device export --csv`) and `store import` load names with upper case
   as they are and say in one line how many. `config validate`
   warns of each such device, host, user and scope with the verb that
   renames it (`Names:`); the warning for a user says that devices match the
   typed login name exactly, so the rename changes what the person types at
   the device. The superuser sees the warnings; an engineer none.

9. **Host verbs: `-y`, one prompt shape, and the scope line of `host
   rename`.** `host enroll`, `host move`, `host rename` and `host forget`
   take `-y` as well as `--yes`, as the `device` verbs do. Their questions
   have the shape of the device questions, an indented `  <Question>?
   [y/N]: `; the words of the questions and the answers that count (`y` or
   `Y` alone) do not change. When `host rename` does not rename the
   scope `linux-<old>` (it is not offered, or another host has taken it
   since the question), the line `Scope 'linux-<old>' keeps its name: ...`
   is a warning, so `--yes` does not hide it. `host unenroll` removes the
   login method from the host and the registration, `host unenroll --force`
   removes the registration even when the host cannot be cleaned, and `host
   forget` only drops this server's record of the host.

10. **`user rename` carries the user's Linux UID.** The line of the old name
    in `linux-uids` becomes the new name's, in place (comments, the range
    lines and the order stay), inside the apply lock after the pre-change
    snapshot, which holds the ledger. The command says `UID <uid> follows
    the rename (linux-uids).` and, with enrolled hosts whose scope lists the
    user, how many hosts rename the account at their next sync (`tacctl
    host sync --all`). A user with no line is renamed as before. A new name
    that already has a line keeps its number, the ledger is left alone, and
    a warning says that hosts remove the old account and create the new one
    with that number. If the ledger cannot be written after the rename, the
    command says so, names the snapshot to restore and exits 1. The client
    script, run by `host sync`, renames the account: a listed user with no
    account here whose UID belongs to an account tacctl created under
    another name, no longer listed, is that account renamed (`usermod -l`:
    the login name only; the home keeps its path, the full name and the
    `created` and `expired` lists follow). It works from the UID alone, so a
    host that was offline, synced later, or saw the user renamed twice or
    back ends the same, and so does a host still on an earlier UID range
    (the account is found at the number the user had there, renamed, then
    renumbered). A disabled user, or one kept without a login (its group
    has no priv-lvl), is renamed too: the server writes the numbers of the
    scope's disabled and kept users that have one in a new header line,
    `TAC_INACTIVE_UIDS` (`name:uid` lines, left out when there is none; a
    header without it still works), and the account stays expired under
    its new name. A user who is logged in (processes under the UID)
    defers the rename to the next sync, with both names left untouched; a
    local account of the new name keeps the old account and says so; two
    users that swapped names are no rename, and the UID check reports the
    differences. The script never removes an account of tacctl's whose UID
    the server has given to a listed or disabled user: it keeps it and says
    so, which includes a new name that tacctl already created with another
    UID (no rename: both accounts stay and the UID check reports the
    difference). If the lists of created and expired accounts cannot be
    rewritten, nothing is renamed. `host sync` no longer asks whether to
    delete the home of the renamed user's old name, and `host show` lists
    the account under Updated. The script protocol stays 6; a script written
    by an earlier release with `config linux script` has no rename and
    stops at the UID check until it is written again (do not pass
    `--allow-uid-mismatch` to such a script: it would create the new name
    at a free number and delete the old account). Until every host has
    synced the rename, do not give the old name to a new user: that host's
    UID check refuses the sync. The ledger has no lock of its own: a `host
    sync` that reads it at the moment of the rename sees the file before or
    after it. `config validate` says that the next sync renames the
    account.

## 0.2.13 (2026-10-16)

1. **The `test` workflow no longer runs on a push to `master`.** After a
   release `master` and `develop` hold the same files, so the second run
   tested nothing new. The release procedure pushes the release branch and
   opens a pull request to `master`, so the Go tests run on the release
   commit before the tag exists (`docs/releasing.md`).

2. **The temporary directory is read from the invocation's environment.**
   Where tacctl stages private copies while it works (rendered trees, a
   candidate sudoers file, a script for a host, an import check) is the
   `TMPDIR` of the environment the command was given, now documented in the
   manual page (ENVIRONMENT, FILES) and in `docs/cli/exit-status.md`; unset,
   it is the system temporary directory as before, and sudo's environment
   policy may replace it. For developers: the Go tests no longer set `TMPDIR`
   for the process, and `tests/tools/no-os-tempdir.sh` (in `make lint`)
   keeps the code from reading the process's temporary directory.

3. **The `internal/cli` tests run in parallel.** The package took 24
   minutes in one run. What a test replaced for the whole process (a dial,
   a prompt, a terminal check, a timeout, the login records, the temporary
   directory) is now a field of the invocation, so the sandbox tests run
   side by side in one process: about six minutes on eight cores, also
   under the race detector, in a shuffled order and with `-parallel 32`.
   The tests that set the process environment, signal the process or write
   a registry stay serial. CI runs `internal/cli` in two shards instead of
   four. Nothing in tacctl changes.

## 0.2.12 (2026-10-16)

1. **`config get` and `config get-list` complete every key of the schema.**
   Tab used to offer a short fixed list of top-level keys. It now offers
   every key the schema holds (`device.apply.transport`,
   `backends.tacacs.level`, `linux.uid_min` ...) and the start of each family
   of keys that carries a name (`tier.`, `privileges.`, `snmp_scope.`,
   `blocks.`) with no space after it; once the prefix is typed the groups
   or the scopes of the store follow (`tier.ops`, `snmp_scope.lab.`). The
   list is built from the schema, and a test fails for a family that is
   not decided, so a key added to the schema is completed with no second
   list to keep.

2. **`config validate` warns of keys that name a group or scope the store
   does not have.** `tier`, `wti_level` and `junos` settings of a missing
   group were reported already; the same check now covers
   `privileges.<group>` and `commands.<group>` and every per-scope key
   (`snmp_scope`, `breakglass_scope`, `blocks`, `netconf_scope`,
   `exec_timeout`, `aaa.order`, `tacacs_group`, `radius_group`,
   `scope_auth_method`, `scope_mgmt_acl.*`, `cisco.source_interface`). One
   `Orphan settings:` line names each key; the built-in groups are never
   named, the exit code does not change, and the line says the key is
   removed from `tacctl.yaml` by hand (a group or scope added later under
   the name would take it over). They come from a store import, a restore
   or a hand edit; `group remove` and `scope remove` drop what they own.

3. **The tier notes are a field of the tier table.** The sentences that say
   what a family's help adds to the tier a verb needs (`scope secret`,
   `scope snmp`, `host show`, `device config` ...) were a second list in
   the shell code next to the table; each is now the `Note` of the row it
   explains, and the manual page's TIERS block reads it from there. No help
   text changes.

4. **A re-run of `tacctl install` takes the apply lock.** Over a live
   store it renders and restarts the services as an upgrade does, and
   took no lock, so another command's change could be put back or lost
   between its steps. It now holds the lock from the seed (the store
   check, the configuration step of each backend, the render) to the end of
   the start phase, and waits as the other commands do while another one
   holds it. The builds, the clone, the packages and the service accounts
   before it do not hold it; a fresh install has nothing to wait for.
   Ctrl-C while it waits, there or in `upgrade` after its pull, now says that
   the store, `tacctl.yaml` and the services were not changed and to run
   the command again, not "Nothing was changed.", which was not true of the
   builds and the clone before it.

5. **`config validate` warns of files that belong to a device or scope that is
   not registered.** The records and files of a device's last pull
   (`device-config`), the SNMP credentials of a device (`snmp/devices`) and
   of a scope (`snmp/<scope>.yaml`) are taken away by `device remove` and
   `scope remove`, but not by an import or a restore of the registry or by
   a hand edit; a device or scope added later under that name picks them up,
   or is refused for them. One `Orphan files:` line names each, with the
   command that removes it where there is one. A warning; the exit code does
   not change; an engineer's run, which has no scopes of the leftovers, does
   not print them.

6. **`breakglass hold` and `release` take a list of devices.**
   `tacctl breakglass hold sw1=<reason>,sw2 --reason "<text>"` holds
   several devices in one command (the list is one argument; quote it when a
   reason holds a space), each with its own reason after `=` or
   the `--reason` default (a device with neither is a usage error naming
   it), and `tacctl breakglass release sw1,sw2` releases several. The list
   is best effort: each device is checked as a single one is, the ones that
   pass are held together in one write, one render and one restart of each
   backend, and each refused or already-held device is named with why on a
   `Not held: <name>: <why>` line, in the confirmation and in the report;
   the exit code is 1 when any was not held. The names of the devices that
   pass are typed back, as printed, comma separated. A release names what is
   not held under `Not released:`, releases the rest and exits 1. One device
   is held, asked and reported exactly as before.

7. **A source interface typed inside the server group is named as an older
   form.** `ip tacacs source-interface` under `aaa group server tacacs+ <G>`
   (or the RADIUS equivalent) was listed with the group's other leaves as a
   statement nobody explained. The plan and the diff now say that the group
   has its own source interface, an older per-group form, and that the
   standard sets one for the device. Nothing is rendered or removed
   differently.

8. **The Go tests run in CI.** A `test` workflow runs on a pull request and
   on a push to `develop` or `master`: gofmt, `go vet`, every package but
   `internal/cli` with the race detector, and `internal/cli` (which takes
   over twenty minutes in one run) in four shards, each with and without
   the test knobs. `tests/tools/go-test-shard.sh <index> <count>` runs one
   shard and `--check <count>` fails unless every test is in exactly one.
   The bats suite, the diff corpus and the container matrix stay on the
   maintainer's machine. The actions of both workflows (the release
   rebuild too) run on Node 24 and are pinned by commit.

## 0.2.11 (2026-10-15)

1. **`tacctl group preset roles` shows what each setting changes.** Under every
   setting that is not unchanged, `--dry-run` (and the confirmation of a real
   run) prints the value now and the preset's, the Cisco rules and the Junos
   deny-set patterns removed and added, in the form `group reset` uses; a
   setting that is written without changing what applies says so (the WTI
   level or tier that follows the priv-lvl and is now set explicitly). A step
   that is unchanged prints nothing more. Before, the line said only `set`,
   `kept (pass --force)` or `replaced`.

2. **A session start brings the seen data up to date in the background.** A
   login used to show in LAST SEEN only after someone ran `device scan`.
   An interactive session of the console or of `tacctl shell` (operator tier
   and up) now starts `device scan --if-stale --quiet` as it opens, detached,
   with its output thrown away, under the same sudo rules as the session's
   own lines; nothing a person types waits for it, and `list` and `show` still
   read the cache only. `--if-stale` does nothing when the cache is younger
   than five minutes or another scan holds it (sessions that start together
   run one scan, the others leave at once), and re-scans a device's host keys
   only when its last scan is a day old, so a session start does not touch
   every device; `--quiet` prints nothing. Both are options of `device scan`
   for use by hand too; `--if-stale` refuses `--full` and `--since`. When the
   seen data is an hour old or more (no session has started since), the
   footer of `device list` and the `Last seen` line of `device show` say how
   old it is and to run `tacctl device scan` (a read-only caller is told that
   an operator can).

3. **`tacctl group list` says when no group has the engineer tier.** The
   engineer tier exists only through a tier setting, so an install without
   the role looked the same as one that had decided against it. When the
   table has no group at the engineer tier, one `[INFO]` line follows it
   (for every caller tier) naming the two ways to give it: `group preset
   roles` and `group edit <group> tier engineer`. The line is not printed
   once any group has the tier, nor while a `tier.<group>` setting of
   `tacctl.yaml` is not a tier (`config validate` and the other warnings
   own that).

4. **`config validate` warns about an empty `privileges.<group>` on a
   built-in group that ships a list.** An empty list in `tacctl.yaml`
   (what removing the last mapping once stored) hides the shipped default
   of `readonly` (`show running-config`) and `operator` (`undebug all`). The
   warning is a `Group settings:` line naming the shipped mappings and
   `group privilege reset <group>`, which removes it; the exit code is
   unchanged. `group privilege list` of such a group no longer reads as if
   the group had never been given a list: a second line says that
   `tacctl.yaml` stores an empty list that hides the shipped default.

5. **`config devices` help names the apply transport default as `cli`.**
   The one-line help of `tacctl config devices` said the apply transport
   defaults to `auto`; it is `cli` (`config devices apply-transport`), as
   the manual and the documentation already said.

6. **Tab completion offers the values of `--tier`, `--wti-level`, `--priv`
   and `group edit <group> tier`.** `group add --tier` and `--wti-level`
   and `group edit <group> tier` (with `auto`) take their words from the
   lists the commands validate against, and `--priv` of `config snmp v3-user`
   and `scope snmp v3-user` offers `aes128`, as `--auth` of the same
   verbs offers `sha` and `sha256`.

7. **Every release is rebuilt and compared by a published check.** The
   repository gains its first workflow, `release-reproducible`: when a
   release is published it checks out the tag on a clean runner, installs the
   Go version that tag's `bin/tacctl.sh` names, rebuilds both binaries and
   compares the sums with the published `SHA256SUMS`, whose signature it
   verifies with the tag's own `release/allowed_signers` (no key and no
   secret are involved). It also checks that the rebuilt binaries have the
   test knobs off and the tag's commit stamped in, and it can be run by hand
   for an older tag. The logic is one script,
   `tests/tools/release-reproduce.sh` (`make release-reproduce TAG=<tag>`
   runs it locally), which replaces the second build of `docs/releasing.md`.
   Around it, `make release-verify` also checks both binaries for test knobs
   and commit without running them, and `make release-assets` first checks
   that the release metadata is in place (the dated CHANGELOG heading, the
   man page's `.TH` line, the release notes file). No change to the binary
   or the commands.

8. **The NETCONF limits are documented as the service port's.** A lab run
   showed that `--connection-limit` and `--rate-limit` bound the NETCONF
   service on TCP 830 and not the SSH subsystem that `device config apply`
   and the pull use (seven simultaneous sessions and four applies inside a
   minute were not refused on Junos 25.4 with the limits at 5 and 10). The
   manual page and `docs/cli/scope.md` say so; nothing else changes.

9. **Commands that change the configuration wait for each other.** A
   command that failed put back the whole of `store.yaml`, `tacctl.yaml` and
   `rendered.json` from the copies it took at its start, and with them what
   another command had written in between, which printed success. The next
   change then found the rendered file recorded as hand-edited and was
   refused. Every command that changes the store or `tacctl.yaml` now takes
   one lock, `.store-apply.lock` in the state directory, from before it
   copies the files it may put back to after its last restart: a second
   command prints `Waiting for another tacctl command that is changing the
   configuration...` once and runs when the first is done, and Ctrl-C ends
   the wait with `Nothing was changed.` and exit 1. It covers the store commands, `config render`,
   `config listen|loglevel|metrics`, the RADIUS listener changes,
   `backend enable|disable`, `store import` and `store rollback`, `backup
   restore`, every write of `tacctl.yaml`, and `upgrade` after its
   self-update. A file that was edited by hand while a command ran is saved
   as `<file>.overwritten-<stamp>` in the state directory (and named in a
   warning) before the command puts its own copy back. A read command takes
   no lock.

10. **`config validate` names what an interrupted command left behind.** A
    command that is killed while it changes the configuration leaves a
    private copy of `tacctl.yaml`, usually with `store.yaml` (secrets
    included), in the state directory: `.apply.*`, `.restore.*`, `.enable.*`,
    `.units.*` or `.disable.*`. When one is older than ten minutes and no
    command holds the apply lock, `config validate` prints a `Leftovers:`
    warning naming it and what to check before removing it. The exit code is
    unchanged.

## 0.2.10 (2026-10-15)

1. **`tacctl scope netconf` and `tacctl device netconf`: the NETCONF service
   of the Junos devices, per scope with a per-device override.** Three states:
   `enable` (`set system services netconf ssh`, with `--connection-limit <n>`
   and `--rate-limit <n>`, 1 to 250 each, `none` to remove one), `disable`
   (`delete system services netconf`) and `leave`, the default, which plans and
   compares nothing of the service, as before. `scope netconf <scope>` with
   `leave` removes the scope's setting and with `disable` drops its limits.
   `device netconf <name>` takes the device's own word over its scope's: `leave`
   leaves the device alone whatever its scope says, `clear` gives the decision
   back to the scope, and the state and each limit layer on their own, the
   device's value over the scope's. `show` (or no word) prints the setting and
   where each value comes from, `device netconf --apply` runs `device config
   apply` for the device as the other setters do, and `device show` has a
   `NETCONF` row (and `--json` a `netconf` object) for a Junos device whose
   setting is not the default. Both verbs are the superuser's. The scope's
   values are `netconf_scope.<scope>.state`, `.connection_limit` and
   `.rate_limit` in `tacctl.yaml`, and follow the scope on rename and removal;
   a device's own is the optional `netconf:` map of its entry in
   `devices.yaml`, refused for a device of another vendor, and removed with a
   warning when `device vendor` makes the device one. A 0.2.9 binary does not
   know the keys and its `devices.yaml` reader refuses the map.

2. **The walkthrough, `device config pull`, `diff` and `list` follow the
   setting.** For `enable` the Junos walkthrough's NETCONF step is live: the
   statement, or the limits' statements when a limit is set (a limit's
   statement creates `ssh` and the device prints no bare `ssh` beside it), and
   `netconf` is a section like the others: compared by statement, with what
   the device holds under `system services netconf` beside them (a trace
   option, the SSH port, a limit the setting states none of) shown as
   unmanaged and kept, and a limit with another value a difference. For
   `disable` the step is a live `delete system services netconf` and the
   section expects nothing under the hierarchy: every statement the device has
   there is a difference. `leave` is the commented step and no section, byte
   for byte as in 0.2.9.

3. **`device config plan` and `device config apply` write the setting.** The
   `netconf` section is planned where the setting is `enable` or `disable`
   (`--section netconf` names it; it is refused with the setting to make where
   the scope leaves the service alone): `set system services netconf ssh` and
   the limits, or the one statement `delete system services netconf`, and
   nothing else under `system services`, the delete of a limit included. The
   statements are held against the rendering before the first is typed, as
   every other statement is: `set` of what the section renders and `delete` of
   the service only when the setting disables it; the rest of `system
   services`, the SSH service among it, stays on the list of what is never
   written. The plan warns that disabling the service ends it for every NETCONF
   client of the device, and its back-out types the service again.

4. **`device config apply` writes over NETCONF where the device offers it
   (`--transport auto|cli|netconf`, `config devices apply-transport`).** The
   check and the apply of a Junos device go over the NETCONF subsystem when
   the device's last read found it answering and the login may commit, and
   over the command line otherwise, when asked for: NETCONF is opt-in and
   `cli`, the default, is what 0.2.9 did. `auto` says why a device was not
   taken over NETCONF (`[via cli: NETCONF port closed at the last read]`; a
   device never read says nothing);
   `netconf` never falls back, and a device that does not answer or cannot
   confirm is failed. `--transport` of one run replaces the setting
   (`device.apply.transport`, a superuser's, written only when set). Over
   NETCONF the change is loaded under the candidate's lock (a Junos device
   refuses a confirmed commit in a private session, and a locked candidate
   that holds another editor's staged change is refused), checked, committed
   under a confirmed commit and confirmed by the session that made it; a
   session that closes or dies without confirming leaves the commit pending
   until the window ends, as over the command line (a failed verification
   is cancelled at once while tacctl runs), and the fresh login proves the
   device through NETCONF as before. A change to the NETCONF service itself (`scope netconf`, `device
   netconf`) is always made over the command line, because its verification
   depends on the service: `auto` takes the command line and says so,
   `--transport netconf` refuses it. The device's line, the JSON (`via`,
   `via_reason`) and the record (`applied.via`) say which transport ran; a
   read through NETCONF also records the hello. A 0.2.9 binary does not know
   `device.apply.transport`.

5. **A change to the NETCONF service is proved by a NETCONF probe before it
   is confirmed.** After the fresh login and before the confirming commit,
   an apply that enables the service must be answered by a NETCONF hello as
   you, and one that disables it must find the hello no longer answered
   (`port closed` or `no hello`); a probe that cannot tell is a failed
   proof, and a failed proof rolls the change back. The line says
   `[NETCONF verified: hello ok]` or `[NETCONF verified: not answering]`
   (the JSON has `service_proof`), and the record's NETCONF probe becomes
   what was proved, so `device config list` and the next apply see it at
   once; a rolled-back change leaves the record's probe as it was and the
   reason says so. A NETCONF fresh login that sees no pending confirmed
   commit names the history it read, not a prompt.

6. **`tacctl rollback 0.2.9` prepares the state for the release before this
   one.** It is the dry run it always was until `--apply`, which takes a
   snapshot and then removes `device.apply.transport` and the
   `netconf_scope` keys from `tacctl.yaml` (the dry run warns with their
   values and `--apply` refuses without `--yes` while one is set) and the
   `netconf:` map of every device from `devices.yaml`, so a 0.2.9 binary's
   `config validate`, `backup restore` and device registry read the files.
   What 0.2.9 ignores is left and listed: the `via` field of the apply
   records. 0.2.10 changed no sudoers text, so no drop-in is rewritten.
   `rollback 0.2.3` removes the same settings on its way, and the refusal of a
   rollback while an apply is not settled stands for both targets. `0.2.8` is
   no longer a target: the way is this rollback, the install of 0.2.9, then
   0.2.9's own `tacctl rollback 0.2.8`, and the refusal of `0.2.4` to `0.2.8`
   says so.

7. **`tacctl version --long` is laid out as a title card and a list of
   facts.** The first line is the version, as `tacctl version` prints it; the
   project's name, the address and licence, and the copyright follow on
   their own lines, and the facts (commit, build date, Go version, test
   knobs) come after a blank line with their values aligned; no line is wider
   than 62 columns, where the old copyright line wrapped on an 80-column
   terminal. The build date is the commit's date shown as `2026-10-14 15:34
   UTC` in the local time zone. The field labels (`commit:`) and the short
   `tacctl version` are as before.

## 0.2.9 (2026-10-14)

1. **`config devices apply-confirm-timeout` and `apply-pause`.** The two
   settings of `device config apply`: `device.apply.confirm_timeout`, the
   minutes of its `commit confirmed` (3 to 60, default 10: a window under three
   minutes cannot hold the verification), and `device.apply.pause`, the seconds
   it waits between the devices of a batch after the canary (0 to 3600, default
   60; 0 is none). Both are the superuser's, are written to `tacctl.yaml` only
   when set, are checked by the schema (`config validate` reports a hand-edited
   value out of range) and appear in `config devices` with the others. A 0.2.8
   binary does not know the keys; `tacctl rollback 0.2.3` removes them with the
   other keys the older release lacks and says so.

2. **The sudoers drop-ins keep `TACCTL_ASKPASS` for `device config apply`,
   `device onboard` and `device collect`.** The password cache's alias in the
   per-tier drop-in and in the group drop-in gains the three command lines, so
   the shell's cache answers the logins they make (`device config shapes` logs
   in to nothing and is not among them). The cache answers a `device collect`
   line for your own login and is left shut for one with `--login`, which never
   has it. The drop-ins' bytes change: `upgrade` rewrites a tiers file that
   differs from this release's rules and a group drop-in that is exactly
   0.2.8's text, as for every earlier change, and `rollback` knows 0.2.8's
   texts as older ones. The rows are unchanged: `device config apply` and
   `device config shapes` are the superuser's (the engineer's `device config`
   rows name `show`, `pull`, `diff` and `plan` only, and the verb holds every
   lower tier back as well), so no sudoers line is added for a lower tier.

3. **`device add --pull` reads the device's configuration as it registers it.**
   `tacctl device add <name> <address> --vendor cisco|juniper|wti --pull`
   registers the device as before and then runs `device config pull` for it, as
   the invoking user, in the same command; the pull's output follows the add's
   report. The flag is off by default and asks nothing. It is refused before
   anything is registered when the caller's tier may not run `device config
   pull`, when run as root, or when the vendor is not one the pull reads. A
   device no scope's prefixes cover is registered and not pulled, with one line
   that names `tacctl scope prefixes <scope> add <cidr>` and the pull command.
   A pull that fails leaves the device registered and the command exits with
   the pull's status. The manual page, `docs/cli/device.md` and
   `docs/devices/connecting.md` describe it.

4. **`device config apply`: the plan, typed into Junos devices by tacctl.**
   `tacctl device config apply <name>[,<name>...] | --all | --scope <scope> |
   --vendor juniper` is the superuser's step after `plan`: it writes the same
   statements itself instead of a paste. It logs in as you (the password is
   asked once and never stored), reads each device, loads the plan in an
   exclusive configure session, runs the device's own `commit check` and
   discards the candidate; `--check` ends there and commits nothing. The
   devices that need a change are then shown grouped by shape and by what the
   review shows of each (the same change under one heading, every secret
   elided, a per-device value printed for each device, what the plan keeps and
   what it leaves out; two devices whose warnings, sections left out, kept
   statements or not-found deletes differ are two headings) and ONE question is
   asked, answered by typing the device's name (one device) or the number of
   devices back; there is no answer without a terminal except `--confirmed
   --yes`. A device whose plan refuses a section (what makes `device config
   plan` exit 1) is not applied and is a failure, with the reason. At the start
   of each device's apply the break-glass hold, the registry entry and the
   scope that covers it are read again: a device held, changed or no longer
   yours since the review fails and nothing is sent. Each device is committed
   under `commit confirmed` (`config devices apply-confirm-timeout`), proven by
   a fresh login as you, by what landed being the change the check showed and
   by a read of the planned sections, and then confirmed; a failed proof rolls
   the change back, and a device whose state could not be read is reported
   `PENDING until <time>`: nothing may be typed on it before then, and the next
   `apply` of it reads its commit history before anything else. The record says
   `pending` from the moment the confirmed commit is typed, so a tacctl killed
   during the verification leaves a record the next run settles; a record that
   cannot be written then is said at once in red on standard error. Never
   written: `breakglass`, `netconf`, the root account and yours, `system
   services`, `interfaces`, groups; the statements are held against the
   planner's own ownership tables before the first one is typed. `--section`,
   `--hold` (keep the change only when you type `OK` after logging in with one
   account of each class; it needs a terminal and is refused with `--json`,
   exit 2), `--server`, `--source`, `--concurrency`, `--timeout`,
   `--max-failures` and `--json` (one object per device and phase, then the
   summary) are the options. Exit status: 0 every device applied, was checked
   or had no change, 1 a device failed, was rolled back or is pending (or the
   run applied none of its devices and found none already applied: `--confirmed
   --yes` that skipped them all), 2 wrong arguments (with `--check
   --exit-code`, a device that needs a change), 130 interrupted (the first
   Ctrl-C starts no more devices, the second cancels the running ones: a
   candidate is discarded, a pending commit is cancelled where the window
   allows). A Cisco device or a WTI unit named is refused with the reason and a
   selector leaves them out. Audit lines carry the user, device, change
   identifier, shape and result, never a value; the approval's line names the
   canary of each shape (`none` with `--no-canary`). The manual page,
   `docs/devices/planning.md` and `docs/cli/device.md` describe it.

5. **Shapes, `--confirmed`, `--max` and `device config shapes`.** Two devices
   that need the same change have the same shape (a hash of the statements with
   each secret elided and each per-device value, such as a location, masked).
   The first device of every shape is applied alone and the rest of its shape
   follow only when it applied (`--no-canary` starts them together; `--pause`
   or `config devices apply-pause` waits between devices). `--confirmed`
   applies only shapes an earlier apply confirmed and skips the others
   (`unknown shape <hash>: review and apply it by hand first`), and is the one
   form `--yes` answers the review of, so a script runs a batch without a
   terminal; `--max <n>` (default 5) caps the devices of every apply run.
   `tacctl device config shapes [list [--show <hash>] [--json]]` lists the
   shapes seen, which are confirmed, on which devices, and for a new one the
   nearest confirmed shape; `shapes seed <name>[,<name>...] [-y]` files the
   shape of a device's last check or apply as confirmed on your word (one
   question), for a device applied and verified by hand. They are the
   superuser's and contact no device; the store is
   `/var/lib/tacctl/device-apply/shapes.json` (0600: statements with values
   elided).

6. **What an apply leaves in the record.** The `applied` part of a device's
   record in `devices-config.json` (version 1, fields added) holds the last
   check or apply: when, by whom, the change identifier, the result (`checked`,
   `applied`, `rolled-back`, `pending`, `failed`, `unknown`), the reason, the
   end of a pending window, the shape, the planned sections, the statement
   counts, the confirming commit and the fingerprint of each planned section
   before the change; never raw device output and never a secret. Every read an
   apply makes refreshes the pull part of the record (the read after a
   confirmed apply is the picture `device config diff` then shows). `device
   config list` gains an `APPLIED` column once a listed device was checked or
   applied (`checked`, `applied <time>`, `PENDING <time>`, `rolled-back`,
   `failed`), its `--json` and `device show --json` gain `applied`, and the
   Configuration row of `device show` ends with `apply: ...`, in red and with
   what must not be typed for a pending commit. `device config forget` removes
   it with the pull record.

7. **The Junos plan's region types `configure exclusive`.** A private session
   cannot `commit confirmed` on Junos 25.4 (`error: commit confirmed not
   supported for private configuration`), so a pasted plan never reached its
   confirmed commit and nothing was committed. The plan, cleanup (`--converge`)
   and `--backout` regions now open with `configure exclusive`, which takes
   `commit confirmed` and is refused with `error: configuration database
   modified` when another session has uncommitted changes, or `error:
   configuration database locked by: <name>` when another session holds the
   lock. The region's report and follow-up say that the session holds the
   configuration lock until `exit` (typed after `commit`), and what to do when
   it is refused; the whole-paste check refuses a region that starts with
   `configure private`. The manual page and `docs/devices/planning.md` describe
   it.

8. **A setting that changes the rendered configuration says so.** After `device
   location`, `description`, `address`, `config-syntax` or `vendor` stores a
   value that is rendered, and the device has a stored pull that `device config
   plan` would now change, the verb prints one line: `The configuration of
   <name> would change: tacctl device config apply <name> --check` (`device
   config plan <name>` for a device that is not Junos, or for a caller who is
   not a superuser). The line is made from the stored pull alone: no login, no
   network, and nothing for a device that was never pulled, whose pull is
   stale, or that cannot be planned. `device rename` says the device's own host
   name is unchanged and not planned by tacctl; `port`, `legacy-ssh` and
   `hostname` say nothing about the configuration. A change that writes what a
   scope's devices are rendered from (`scope prefixes`, `secret`, `mgmt-acl`,
   `snmp`, `block`, and the protocol, AAA order, timeout and group settings)
   prints the same line for the scope (`tacctl device config apply --scope
   <name> --check`) when at least one of its devices has a stored pull that
   would change.

9. **`--apply` on `device address`, `description`, `location` and
   `config-syntax`.** After the value is stored, `--apply` runs `device config
   apply` for that one device in the same command: the same review, answered by
   typing the device's name back and never skipped, and the confirmed commit.
   It is the superuser's, for a Junos device and at a terminal; otherwise it is
   a usage error before anything is changed. A value that is already set
   changes nothing and applies nothing, and the exit status is the apply's.
   `--apply` with no value, or with `location --from-device`, is refused.

10. **`device onboard`: a blank Junos device brought in with one of its local
    accounts.** `tacctl device onboard <address> --login <local-user>` is the
    superuser's. Any local account may be named, a break-glass account
    included; only `root` is handled apart (its csh wrapper). The host keys the
    address offers are shown and one question is asked before any login
    (`--host-key SHA256:<fp>` answers it; without a terminal and without it the
    run is refused, and without a terminal only `--check` runs). `--login` may
    not name your own login, and `--section` must include `aaa`. As the local
    account (its password asked once on the terminal, never kept or cached) the
    pre-flight reads the release, a pending commit, the login's class, whether
    a TACACS+ or RADIUS server is there already (`system tacplus-server`,
    `radius-server` or `accounting destination tacplus|radius server`, also in
    a group: then refused, such a device is reached by the normal flow) and
    whether a local account of your own name is there (then refused: a login as
    you could be that account's). The device is registered through `device add`
    with the keys shown (`--name`, else the name it reports, else asked), its
    own location and description fill the empty fields (its host name never
    fills the registry's `hostname`, which ssh would dial instead of the
    address), its read is recorded as a pull made as the local account, and the
    ordinary planner's first-time plan is checked on the device; `--check`
    stops there. After the review (the device's name typed back) your own
    password is asked and the change is committed as the local account under
    `commit confirmed`; every session after the commit, every read included, is
    your own TACACS+ login, which proves the change before it is confirmed in
    the held session: its `show cli authorization` must name the template user
    your group's class renders, with that class, never a local account. A
    refused or wrong fresh login rolls it back and leaves the local account as
    it was. Afterwards the local account is never tried again, `root`
    included (a login would send its password to the TACACS+ server): the
    run says it was not probed, and `--json` has `probe` with `not-probed`. What the device reports is shown with its control characters
    replaced. The plan never holds the break-glass accounts, root or the local
    account. `--legacy-ssh` (also taken by itself when the handshake needs the
    legacy algorithms), `--section` and `--json` (one object at the end).
    Logged: `device onboard user= device= addr= login=local:<account> result=`,
    never a password.

11. **`--login <local-user>` on `device config pull`, `diff --pull` and `plan
    --pull`.** A superuser reads one registered Junos device with a pinned host
    key, whose address a scope answers, as one of its local accounts instead of
    their own login: for a device the server does not answer yet. Any local
    account may be named, a break-glass account included; only `root` is
    handled apart. One device by name only (a list, `--all`, `--scope`,
    `--vendor` or `--stale` is a usage error); an engineer with the flag is
    refused by the tier gate, and a device on which break-glass is held is
    refused (release it first), as for every pull and for `device onboard`. The
    password is asked once on the terminal, sent to the one connection and
    never stored in, asked of or forgotten by the password cache. `root` is
    accepted only for a device never read as the invoking user (a pull record
    file that cannot be read refuses it), through the remote command `sh -c
    'PATH=$PATH:/usr/sbin:/usr/bin:/sbin:/bin; exec cli'` (root's shell is a
    csh), over the ssh command line only. The record says
    `login=local:<account>` (the pull records' file gains `login` and
    `user_pulled`, which 0.2.8 ignores), and the pull is logged as `device
    config pull user= device= login=local:<account>`.

12. **`device collect`: what an address nobody registered is, with one login.**
    `tacctl device collect <address>... | --discovered` (a superuser, Junos
    devices) is the login before the registration, which the registry forbids
    today (no pinned key, no entry). For each address no registry entry holds
    it reads the host keys (nothing is authenticated), shows them with their
    fingerprints and asks ONE question before any login (`--host-key
    SHA256:<fp>` names the key of one address instead; without a terminal one
    of the two is needed); then, in one session per address, `show version` and
    the pull's read command, and nothing else. The login is yours (the password
    cache may answer it) or, with `--login <local-user>`, one local account for
    the run (the one-shot password of item 11: asked once, never kept or
    cached, sent to each address once; `root` through its csh wrapper). The
    first refusal of the password ends the run, and an address whose `show
    version` is not a Junos answer is listed `not-junos`, its session closed
    and never registered. The result is one table (address, host name, model,
    release, authentication order, servers, `EN-CLASS`, NETCONF, `lo0` filter,
    legacy ssh, result) and the `device add` line each device would run;
    `--json` prints one object. `--register` asks one question and then
    registers each device through `device add` (the same code as every
    registration) with the keys shown pinned and `--legacy-ssh` where the
    handshake needed it, and keeps the read as the device's first pull record,
    as a pull makes it (`login=local:<account>` for a local login), so `device
    sync` and `device config plan` have a record at once (`-y` answers the
    question; without a terminal it is needed). Refused before anything is
    sent: an address a registry entry holds, one no scope answers, one with
    break-glass held, and (for your own login) a caller who is not an active
    member of the scope. `--discovered` takes the addresses `device discover`
    lists from the seen cache. Logged: `device collect user= addr= login=
    result=` per address, never a password or a device's text.

13. **`device sync`: the registry's empty fields from the pull records.**
    `tacctl device sync <name>[,<name>...] | --all | --scope <scope> | --vendor
    <vendor> [--apply] [--overwrite]` (a superuser; no login) fills a Junos
    device's empty `hostname`, `location` and `description` from what its last
    pull record says the device holds (`system host-name` with its
    `domain-name`, `snmp location`, `snmp description`). The preview is one
    table of the fields (what the registry has, what the device says, the
    action: `fill`, `same`, `keep`, `replace`, `none`, `refused`) and one of
    the record's facts (login, model, release, serial number, which are the
    record's and not written). `--apply` writes after one question (`-y`;
    without a terminal it is needed) in ONE registry write under the registry's
    lock, each field checked again against the live file so a value set since
    the preview is kept, and never as an import of a re-serialised file.
    `--overwrite` replaces a field that is set and shows the old value; the
    name, address, vendor and scope are never touched. A value with control
    characters (a newline, a terminal escape), one the registry would not
    accept from a person, and a host name that is not a DNS name (no
    `domain-name`: a bare label is not an address tacctl can connect to) are
    listed `refused` and never written; text a device reports is shown with
    control characters as `?`, cut at 64 characters. A host name is filled only
    when the system resolver answers it with the device's registered address
    and no other (the registry's `hostname` is where tacctl connects, so a name
    the device merely reports must not redirect later logins): a failed lookup,
    a different address or extra addresses are listed `refused: does not
    resolve: not filled`, and `--overwrite` never replaces a hostname with such
    a name. Logged: `device sync user= devices= fields=` when fields were
    written.

14. **A pull record keeps the device's host name.** The record of a Junos
    device gains `hostname` (`system host-name`, with `domain-name` appended
    when the name has no dot), read from the configuration the pull already
    has, for `device sync`; 0.2.8 ignores the field, and a record made before
    this release has none until the next pull.

15. **`tacctl rollback 0.2.8`.** The rollback takes the release before this one
    as a target as well as `0.2.3` (which works as before). A dry run unless
    `--apply [--yes]`: it removes `device.apply.confirm_timeout` and
    `device.apply.pause` from `tacctl.yaml` (a 0.2.8 binary refuses them; the
    dry run warns with the values and `--apply` needs `--yes` while one is
    set), rewrites the per-tier and group sudoers drop-ins that are exactly
    this release's text with 0.2.8's, after `visudo -cf` (an edited one is left
    and named), and lists, without deleting, what 0.2.9 left that 0.2.8
    ignores: the `applied` parts and the `login`, `user_pulled` and `hostname`
    fields of `devices-config.json`, and the apply state directory
    (`device-apply/`: the shape store and the device locks). Both targets are
    refused, the dry run too, while a record says a confirmed commit is
    `pending` or `unknown`: the refusal names each device and time and the
    command that settles it (`device config apply <name> --check`, or `device
    config forget <name>`). `0.2.4` to `0.2.7` are refused with the
    one-release-at-a-time rule. The output ends with `tacctl upgrade --branch
    0.2.8`, and the audit line is `rollback target=0.2.8 keys=<n> by=<user>`.
    `rollback 0.2.3` also lists the apply state it leaves. The manual page and
    `docs/install/upgrading.md` describe it.

16. **A leading `tacctl` is dropped in the shell and the console.** A line
    pasted from the help or the documentation, `tacctl device list`,
    `sudo tacctl device list` or `/usr/local/bin/tacctl device list`, runs
    as `device list`; Tab, `?`, a typed space, `help` and the `-c` guard of
    the console see the same words, so they cannot disagree. Only the first
    word (and `sudo` before it) is dropped, once: `tacctl` later in the line
    is an argument. A line that is only `tacctl` prints the top-level usage
    exactly as `tacctl` with no arguments does, and ends with status 1. The
    history keeps the line as typed and redacts what follows it as before.
    The manual page, `docs/cli/shell.md` and `docs/security/login-console.md`
    describe it.

17. **A device that answers a login slowly no longer fails the pull.** The
    ssh client types an empty line to learn the device's prompt and, when
    nothing comes back in a quiet period, types it once more. A device that
    answered both lines late was refused with "the prompt cannot be told from
    the banner"; the answers are now counted against the lines sent, and a
    device that stays silent is given ten quiet periods before the login
    fails.

18. **A Junos device with a saved rescue configuration can be checked and
    applied.** The `rescue <time> by <user> via <how>` line that `show system
    commit` ends with in that case was refused as an unknown line; it is now
    read as a marker that is no history entry, and any other unknown line is
    still refused.

19. **`device config apply` reads a compare that adds an entry beside existing
    ones.** A Junos compare prints the unchanged neighbours of an added name
    server, NTP server, community, trap target or filter term as context
    (`<entry> { ... }`), which failed every check of such a change and named
    the wrong reason at the staged-changes gate; context lines are now skipped
    inside a hunk and are never a change, and any other unknown line is still
    refused.

20. **A pending apply is settled from the device's own rollbacks.** When the
    commit after tacctl's is the device's rollback (`by root via other`) or
    someone else's, `show configuration | compare rollback N` against
    tacctl's commit and the one before it decides `applied` or `rolled-back`,
    and anything else is `unknown`; a rendering changed since the commit no
    longer turns a rollback into `applied`. The settled result is printed
    above the device's line and logged (`device config apply settle`).

21. **The help title no longer names the backends.** The first line of
    `tacctl --help` and the manual's NAME line describe tacctl as pluggable
    network-device AAA management; the backends are interchangeable and are
    no longer named in the title.

22. **`device config apply` reads a change of one element of a Junos list.**
    Junos prints a change of one element of a bracket list (`system
    accounting events [ ... ]`, `system domain-search [ ... ]`) as the whole
    list removed and added, so the elements on both sides were taken as
    changes outside the delta and every check of such a change failed. An
    element shown both removed and added at the same path is now no change;
    only the net elements are held against the delta, in the check and in the
    landed compare. An element added or removed by someone else, a list whose
    kept elements change order, a hidden secret and an annotation are still
    changes.

## 0.2.8 (2026-10-13)

1. **The documentation is a tree of topic pages.** `README.md` holds the
   quick start and an index; the reference is under `docs/` by topic
   (`install`, `server`, `security`, `hosts`, `devices`, `cli`,
   `development`), each folder with its own README. The pages are in the
   project clone (`/opt/tacctl/docs/`).

2. **tacquito's authentication lines carry the client's address and port.**
   Patch `0003` (now `0003-authen-log-addresses.patch`) appends what the
   authentication start packet holds to the `accepting user` and `failed to
   validate the user` lines: `... from [<device or host>] using a bcrypt
   password; client [<address>] port [<port>]`. A device fills in the address
   of the person logging in, and `sshd` on a host does through PAM; a `sudo`
   prompt on the server itself gives none, and the fields are left out. The
   `from [...]` part and its readers (`device scan`, `log`) are unchanged.

3. **`ssh` audit lines say where the caller logged in from.** The `auth.info`
   and `auth.warning` lines of `tacctl ssh` and `device ssh`, and the block
   editor's refusals, gain `from=<address>`: the first field of
   `SSH_CONNECTION` when the environment has it, else the host of the login
   record of the terminal (sudo removes `SSH_CONNECTION`; sshd records the
   client there). The field is omitted when it cannot be told.

4. **The restore point is marked as unchecked only in its `archive config`
   form.** The copy form (`--restore-point=<fs>`) and the back-out's
   `configure replace <file> force` ran on IOS 12.4(15)SW, IOS 15.6(2)T and
   IOS-XE 16.7 without `archive` configured: the file was written, the pasted
   region converged, and the replace returned the access list to its first
   state. The report's "not lab-tested" note and the "tried only on devices
   with `archive`" caveat are gone for that form; the bare form keeps its
   note, and `copy <file> running-config` is still described as a merge.

5. **`install` and `upgrade` no longer put a copy of the README into
   `/etc/tacquito`.** That directory is the daemon's; tacctl's documentation is
   in the project clone (`/opt/tacctl/docs/`). The first upgrade removes the
   copy an earlier release left there (`Removed: README.md`).

6. **A pull records the release, model and serial number of the device.** What
   a device reports about itself is kept with the last-pull record (replaced by
   every good pull, never in `devices.yaml`): the release (a Junos device's
   `show version` `Junos:` line, else the configuration's `set version`; the
   `Cisco IOS Software ... Version X,` line of the version output a Cisco pull
   already reads; a WTI unit's command menu version), and the model and serial
   number from more commands in the same session (`show chassis hardware` and
   `show version` on Junos, `show inventory` on IOS and IOS-XE). A device that
   refuses one is pulled all the same with the field empty, and a command that
   stalls takes the pull at most 15 seconds more; no extra login. `device show`
   has `Release:`, `Model:` and `Serial:` rows after the Configuration row,
   `device config list` a `RELEASE` column, and `--json` of both (and `device
   list`) the fields `release`, `model` and `serial` (`release` in `device
   config list`); the operator tier and up see them, as the Configuration row.

7. **A Junos walkthrough follows the device's recorded release for the idle
   timeout.** `set system login idle-timeout` exists from Junos 16.1; the
   walkthrough of a registered device (`device config show`) whose last pull
   recorded an older release sets the timeout on each login class instead. A
   device with no recorded release gets the global statement, as before. The
   statements a release lacks are kept as rows of one table
   (`internal/devices/gates.go`), added when a device refuses one. The compare
   and the plan leave the idle timeout out in both forms.

8. **IOS block lines were run on three releases; the compare reads IOS's
   default zone.** The system and snmp block lines (banner, domain name and
   list, name servers, NTP servers, community, trap host, `enable traps`, trap
   source) were pasted and read back on IOS 12.4(15)SW, 15.6(2)T and IOS-XE
   16.7.1. `clock timezone UTC 0` is the default zone and no release prints
   it: the rendered line now reads as present on a device with no `clock
   timezone` statement (it read `differs` for good). The report's "not
   checked on a device" note for the blocks is now only for a system block
   with NTP key lines. IOS 12.4 stores an `ntp server <host> version 3`
   without the option: for a device in the IOS 12.x syntax the walkthrough,
   the managed `system` section and the plan type and compare the line
   without `version 3`, and every other option and version stays; the block's
   text, `show`, `check` and `adopt` are unchanged, and other devices get the
   line as typed. The restore point's caveat says that a 12.4 `configure
   replace` can stop at an `ntp server` with options.

9. **The IOS `system` and `snmp` blocks take the VRF forms and the `informs`
   host kind.** `ntp server vrf <name> <host> ...`, `ip name-server vrf <name>
   <address> ...`, `ip domain name vrf <name> <name>` and `ip domain list vrf
   <name> <name>` in a system block, and `snmp-server host <address> [vrf
   <name>] [informs|traps] [version 1|2c] <community> ...` in an snmp block,
   are statements of the block (SNMPv3 stays refused, and `informs` needs
   `version 2c`, which `check` enforces). The vrf is part of the object: a
   line with it is satisfied by no line without it and the other way round,
   `ip domain name` is one per vrf, and a `no` line names the vrf it takes
   out. A trap host is the entry IOS keeps: one object per address, vrf,
   kind, `udp-port` (162 is the default) and community. One address as traps
   and as informs, or on two ports, is several hosts, which a block states one
   line each, `adopt` takes as they are and a device's own beside the block's
   stay kept and listed; the version and the notification types are
   attributes, replaced in place when they differ (this also holds for a
   0.2.7 block: a host the block states on another port than the device's is
   typed beside it, no longer in its place). The compare reads the stored
   forms of IOS 15.6 (a vrf's name servers one line each) and IOS-XE 16.7
   (one line), and the two blanks IOS prints before `config` in `udp-port
   1162  config`. The plan's undo of a trap host is `no` and its line up to
   its `udp-port`, without the types (`no snmp-server host <address> C` does
   not take away an informs host or one with a `udp-port`); a vrf statement
   is undone as `no ntp server vrf <name> <host>`, `no ip name-server vrf
   <name> <address>`, `no ip domain name vrf <name>` or `no ip domain list vrf
   <name> <name>`. A device's own `ip domain name` is kept when the block
   states only a vrf's. `check` notes each vrf a block names: tacctl does not
   create one, and the device refuses a line that names one it lacks. The
   report words name the vrf (`the NTP server <host> in vrf <name>`), and a
   device's host of another vrf, kind or port is reported as its own entry.

10. **Colour appears only on a terminal, and `NO_COLOR` and `TACCTL_COLOR`
    decide it.** Output was coloured whatever it went to; a pipe or a file
    held escape sequences. Now each of standard output and standard error is
    styled only when it is a terminal and `TERM` is neither empty nor `dumb`.
    `TACCTL_COLOR=always` styles both even into a pipe, `TACCTL_COLOR=never`
    neither, and either wins; otherwise a non-empty `NO_COLOR` means never.
    The `[INFO]`, `[WARN]` and `[ERROR]` lines (they carry their word) and the
    bold titles of the listings follow the rule; the decision is made once
    per process, and a program tacctl starts keeps the terminal it is
    attached to. The sudoers drop-ins (per-tier and group) keep the two
    variables through sudo: their `env_keep` line is now `SSH_AUTH_SOCK
    TACCTL_CONSOLE DISPLAY NO_COLOR TACCTL_COLOR`, and `tacctl upgrade`
    rewrites a group drop-in that is exactly the text 0.2.7 or an earlier
    release wrote (an edited one is left, with the warning that names
    `config sudoers install <group>`) and the per-tier drop-in as before.
    Without a drop-in, a user's `NO_COLOR` is not seen under sudo and the
    terminal decides; the login console decides by its terminal only.
    `rollback` to 0.2.3 puts 0.2.3's text back over both forms.

11. **`tacctl help` says what tacctl is and where it lives.** The title line
   reads "Network-device AAA from one store: TACACS+ (tacquito) and RADIUS
   (FreeRADIUS)", a second line names the copyright holder, the licence and
   the project address, and the last line points to the manual page and
   `/opt/tacctl/docs/`. `version --long` ends with the copyright, licence and
   address line; `version` is unchanged.

12. **`version --long` no longer asks for a password.** The per-tier sudoers
   drop-in listed `tacctl version` and not `tacctl version --long`, so a
   caller through `sudo` (the shell, the console) was asked for a password for
   the longer form. The drop-in lists both; the first upgrade rewrites an
   unedited drop-in.

13. **Help text and the shell's `?` listing are highlighted on a colour
   terminal.** Verbs and listing labels are bold, option names and
   placeholders cyan; the plain text is the same bytes. The same colour rule
   as the `[INFO]` and `[WARN]` lines applies.

14. **Go 1.27.2.** The toolchain `install` and `upgrade` fetch and verify, and
   the one tacctl is built with, is Go 1.27.2 (`go.mod` says `go 1.27.0`). The
   Python 3.12 `repr` that the configuration reader reproduces now uses
   CPython's own printable-character table (Unicode 15.0) instead of the Go
   toolchain's, so what tacctl prints no longer moves with a Go release.
   An upgrade that has to build tacctl from source on a host whose Go is
   older than the tree needs (a branch, or a release binary that cannot be
   verified) installs the toolchain first; before, the build stopped at
   `go.mod requires go >= 1.27.0`.

## 0.2.7 (2026-10-12)

1. **The break-glass section compares login names without regard to case, and says so.**
   A scope's break-glass user `NetEngineer` and a device whose account is
   `netengineer` were reported as one missing and one extra user. They are now
   one account for the section's state, which reads ok, with a note under the
   section: `login user 'netengineer' on the device is 'NetEngineer' in the
   scope: the names differ only in case, and they are case-sensitive on the
   device, so a login by the scope's spelling is refused there`. Junos and IOS
   login names are case-sensitive, so the note stays until the record or the
   device is changed (`tacctl scope breakglass <scope> add <name>`). A device
   that has the rendered spelling as well keeps the other spelling as an extra,
   and only the break-glass section is affected (IOS `username` lines and Junos
   `system login user` statements).

2. **SNMP community and trap-group names are told apart in the compared form,
   not all elided to `<secret>`.** Every community name read from a device was
   one mark, so another community's `authorization` looked like tacctl's own,
   and a leaf under a community could not be attributed to one. A name is now
   elided to a label that says whose it is and never holds the string:
   `<secret:N>` for the N-th community of the scope's rendering (in the order
   of the rendering) and `<other:N>` for the N-th other string on the device
   (by first appearance). One string has one label throughout a pull, a Junos
   `trap-group` name (the community its traps are sent with) and the community
   word of an IOS `snmp-server host` included. `device config diff`,
   `pull --diff`, the plan's report and its `--json`, and the stored sections
   show the labels (`+ set snmp community <other:1> authorization read-only
   (present, not compared)`, `- snmp-server community <secret:1> RO
   TACCTL-SNMP`). The labels are relative to the rendering the pull was
   compared with: after a scope's community is changed, pull the device again.
   A record made by an older tacctl (the bare `<secret>` for every name) still
   loads and compares: its communities are compared by presence, a note under
   the section says so, and `device config plan` leaves every statement under
   a community of that record alone (`the community's name is not visible`),
   with a line that says to pull the device again to plan them.

3. **The Junos plan no longer types a delete for another community's
   statements, and another community's `authorization` no longer satisfies
   tacctl's.** A `clients` leaf of a community that was not tacctl's was
   answered with `delete snmp community <tacctl's community> clients <addr>`,
   which the device refuses (`statement not found`) and which the report
   excused in a note; an `authorization` of another community made tacctl's
   own read as present. Both are gone: a statement under another community is
   kept (`Left alone`), the note is gone, and a rendered community the device
   lacks is set whole (`set snmp community <name> authorization read-only` and
   its `client-list-name`), with a back-out that deletes the community. A stray
   leaf of tacctl's own community (a `clients` entry) is still deleted, under
   the community's real name, and a rendered leaf that the device holds with
   another value is replaced in place by its set. The report and the back-out
   show the label, `<secret:N>` (`<SECRET>` with `--no-secrets`); the line to
   paste holds the name.

4. **A section that holds only the device's own statements beside what tacctl
   renders reads `ok (+N unmanaged)`.** The `snmp` section is a hierarchy
   the device shares with its monitoring, and every extra made it `differs`,
   so a device that was brought to the standard and kept its other community,
   its trap groups or its `snmp name` could never read `ok`: it stayed in
   `--stale` and `--differs` and made `device config diff --exit-code` exit 2.
   A section whose rendered statements are all present and unchanged, and
   whose every extra is one the plan keeps by rule, is now `ok`, with the
   number of those extras: another community and its client lists and leaves,
   a client list, view or SNMPv3 object tacctl does not render, a location,
   contact or description when tacctl renders none, and the statements that
   have no row at all (`snmp name`, `engine-id`, trap groups and options, on
   IOS `snmp-server host`, `enable traps` and the rest of `snmp-server`).
   Text shows `ok (+N unmanaged)` in `device config diff`, `pull --diff` and
   the Configuration row of `device show`; `diff` and `pull --diff` list the
   statements as `+` lines with the note `N statements of the device's own,
   kept on purpose`; `device config list` keeps the state `ok` and its DETAIL
   reads `snmp +N unmanaged`. These devices are not in `--differs` or `--stale`
   and do not make `--exit-code` of `diff` or `plan` exit 2 (the plan still
   lists the extras, as left alone). In `--json` the `state` strings are
   unchanged (`ok` stays `ok`) and a section has the integer `unmanaged`
   (omitted when 0) in `pull` and `diff`, `device config list` has the map
   `unmanaged` (section to count, for the sections that are ok), and
   `devices-config.json` has `sections.<name>.unmanaged`. Only `snmp` can
   read this way: the extras of `aaa`, `roles` and `mgmt-acl` (another
   server, a login class, a filter, a user nobody recorded) are findings about
   who can log in and stay `differs`, as does any deactivated statement.
   In a record made by an older tacctl, whose communities are not told apart
   (item 2), an extra statement under a community is a difference until the
   device is pulled again.

5. **Configuration blocks have a home: `/etc/tacctl/blocks` and the lists in
   `tacctl.yaml` that put them in force.** A block is vendor syntax that a
   scope or a device owns beside the structured settings, written in the
   device's own language and never translated (the Junos `snmp` and `system`
   blocks are the first). A scope's blocks are the files
   `/etc/tacctl/blocks/<scope>/<vendor>/<block>` and a device's
   `/etc/tacctl/blocks/_devices/<device>/<vendor>/<block>` (the device's name in
   lower case; `_devices` cannot be a scope's name), 0600 in 0700 directories,
   written atomically; `<vendor>` is `juniper` or `cisco`, `<block>` is `snmp`
   or `system`. A block is in force only while `tacctl.yaml` names it:
   `blocks.<scope>.<vendor>` and `blocks_device.<device>.<vendor>` are lists of
   block names (the device's dots written `~`, as `breakglass_hold` does); a
   file that no list names is not used. Snapshots hold the directory and
   `backup restore` puts it back; `scope rename` and `scope remove` carry a
   scope's blocks, `device rename` and `device remove` a device's (`device
   remove` and `device import --replace` say so before they ask, because a block
   holds community strings); a scope or device name that has blocks left on
   disk or in `tacctl.yaml` is refused for a new scope, device or rename, with
   the path. `rollback 0.2.3` removes the lists and leaves the files. A scope
   called `devices` is an ordinary scope name.

6. **A scope's Junos `snmp` block is rendered, compared and planned.** The
   block's communities (`authorization`, `clients`, `client-list-name`), trap
   groups (`version`, `categories`, `targets`) and trap options are appended
   to the SNMP step of `device config show` and `config juniper`, and to the
   managed `snmp` section, as live lines under a comment that names the
   scope's block (never a string); they are rendered even when the scope's own
   SNMP settings are not configured. Each community and trap group of the
   block is an object tacctl owns whole: the plan sets what the device lacks
   and deletes a `clients` entry, a leaf or a trap-group target the block does
   not state, under the object's real name, and the back-out deletes what the
   plan created. The device's other communities stay `<other:N>`: kept, listed
   and counted as unmanaged. The management filter's `permit-snmp` term also
   permits the block's unrestricted IPv4 clients (a `restrict` entry is no
   permit; a community that uses a `client-list-name` gets a comment, because
   the list's addresses are on the device), so the filter's `deny-snmp` term
   does not refuse a community the block grants. A block with an error is never
   rendered in part: every Junos device of the scope is refused, with the line
   numbers and the verb that checks the block, and a block community that is
   the scope's own community is refused without printing it. A scope with no
   block renders exactly what it did.

7. **A scope's Junos `system` block is a seventh managed section.** The login
   message, domain name, domain search list, time zone, name servers and NTP
   servers (with `prefer`, `version`, `key`, `routing-instance`), boot server,
   source address, authentication keys and trusted keys that the block states
   are rendered as the last lines of the SNMP step, compared and planned
   additively: a statement the device lacks is set, a single value that
   differs (the login message, domain name, time zone, boot server, source
   address) is replaced in place, a list entry is added, and nothing the
   device holds is ever deleted (the extras are listed as unmanaged; `ok (+N
   unmanaged)` applies). An NTP key is typed only where its number is missing
   (the device keeps ciphertext, so presence is all that is compared), and a
   login message is kept in the record, the diff and the report as its size and
   a digest, never as text; the plan's pasted statement is the whole message,
   with a warning when the one-line statement is over 1,000 characters (a line
   over 1,023 pasted into an interactive terminal is truncated: use `device
   config plan <name> --plain`). The section exists only for a scope that has
   the block, so no other device gains `~` lines for its own NTP; `--section
   system` selects it in `device config diff` and `plan`. An older record has
   no such section and is not compared until the next pull; the plan says to
   pull again. The back-out types a replaced value back and deletes what the
   plan added; for a replaced message it names the rollback, because only a
   digest is kept.

8. **`tacctl scope block <scope> juniper` and `tacctl device block <name>`
   keep the configuration blocks: `list`, `show`, `check`, `set`, `remove`.**
   `list` names each block of the scope (or device) with its state (in force,
   named in `tacctl.yaml` with no file, or a file `tacctl.yaml` does not name,
   which is ignored), its size, what it states (communities and trap groups,
   or statements and the login message's lines, or the number of errors) and
   the findings of the store against `tacctl.yaml`; for a device it also names
   the scope's blocks beneath, and the device's orphans (a vendor directory
   that is not the device's vendor). `show <block>` prints the block elided:
   `<secret:N>` for a community string, `<group:N>` for a trap group's name,
   `<secret>` for an NTP key, `<message: N lines, M characters>` for the
   login message, and never a comment line (a comment may hold anything);
   `--reveal` prints the file as stored. `device block <name> show <block>
   --effective` prints the block as it is rendered for the device, the scope's
   with the device's laid over it, with a comment before each object saying
   which layer it comes from. `check <block> [--file <path>|-]` lints the file
   in force, a file (read as the caller, at most 256 KiB) or standard input:
   every finding with its line, the objects that become owned, the number of
   statements that carry a secret, the diff against the file in force (elided;
   a changed string shows as the same mark removed and added), and a block
   community that is the scope's own community (refused, by its place and
   without printing it); the exit status is 1 on an error. `check --against
   <device>` (at the device level `--against`) plans that Junos device with the
   text in force and prints the statements of the block's section from its last
   pull, every secret as a mark: nothing is written, no back-out is kept and no
   device is reached; a device that was not pulled is told to be pulled first.
   `set <block> (--file <path>|-) [-y]` runs the check (an error refuses it and
   writes nothing; a text that states nothing is refused, use `remove`),
   shows the owned objects and the diff, asks, takes the configuration
   snapshot, writes the file (0600, atomically) and names it in `tacctl.yaml`
   (blocks.<scope>.juniper or blocks_device.<device>.juniper); a block read
   from standard input needs `-y` unless standard input is a terminal, and the
   same text as the file in force is no change. `remove <block> [-y]` takes
   the entry and the file away after a snapshot (a file no list names is
   removable too) and says that nothing is deleted from a device: what the
   block set is no longer rendered, and the next compare lists those
   statements as the device's own, kept. Nothing is restarted by either.
   `set` and `remove` are the superuser's and are logged `block-set` and
   `block-remove` (name `<scope>/juniper/<block>`, or `_devices/<device>/
   juniper/<block>`, with the size and counts, never a value); an engineer
   reads (`list`, `show`, `check`) the blocks of their own scopes and of the
   devices there, another scope or device is not found, and an engineer's
   `show --reveal` is logged as `secret-read kind=block name=<that name>`. A
   write is refused, before anything is changed, when `tacctl.yaml` cannot be
   read or written. `cisco` is refused (`IOS blocks come in the release
   after`), and so is a device that is not a Junos device, an enrolled host and
   a device in no scope (its blocks can still be removed). The two verbs are in
   the engineer's rows of the tier table and the sudoers drop-in
   (`scope block *`, `device block *`), in the shell's and the console's lists
   and in tab completion (scope and device names, `juniper`, the block names,
   `--file` paths).

9. **A device's own blocks are rendered, compared and planned over its scope's,
   and `config validate` reports the blocks.** The walkthrough of a registered
   Junos device (`device config show <name>`, `config juniper --name <name>`)
   and the managed `snmp` and `system` sections of `device config
   pull|diff|plan` are made from the scope's block with the device's laid over
   it per object: a community (by its string), a trap group (by its name) or a
   trap-options leaf the device states replaces the scope's of the same key
   whole, one it adds is added, and the scope's others stay; in the system
   block a single value is the device's and a list entry is added, or replaced
   when it has the same value; the device's `delete` line takes the scope's
   object out for that device. The management filter's `permit-snmp` term
   permits the resolved block's clients. The comment above the block's
   statements says which layers it is made of and the verb that shows it
   (`tacctl device block <name> show snmp --effective`), and a refusal names
   the layer: a device block with an error refuses that device alone, with
   `tacctl device block <name> check <block>`; a block community that is the
   scope's own community is refused naming the device's block when it holds it.
   A batch resolves the device level once per device that has blocks of its
   own, before its workers start; an engineer's pull logs the read of a
   device's block under its own name. `config validate` gains a `Config
   blocks:` line when there are blocks: a name in `tacctl.yaml` with no file and
   a block in force that does not parse are errors (exit 1), a file no list
   names and a device's orphans (not registered, another vendor) are warnings;
   an installation with no blocks prints nothing new.

10. **`tacctl scope block <scope> juniper edit <block>` and `tacctl device
    block <name> edit <block>` open a block in your editor.** Superuser only,
    and refused without a terminal on standard input and output. The editor is
    yours, as `visudo` and `sudoedit` take it: `VISUAL`, else `EDITOR`, else
    `editor` (the system's alternative), else `vi`; a value may carry
    arguments (`emacs -nw`) and a name is looked up in `PATH`, a path must be
    absolute. It runs as the invoking user, never as root, on a private copy
    (mode 0600, named for the block: `scope-lab-juniper-snmp.txt`) in a
    directory of its own (0700, made under `/var/tmp` and handed to that user),
    with the user's `HOME`, `TERM`, `LANG` and `LC_*`, `PATH`, and `VISUAL` and
    `EDITOR` as given, and nothing of sudo's or tacctl's; the directory, with
    whatever swap or backup files the editor wrote there, is removed afterwards
    on every path, a stop signal included. The seed is the file in force; for a
    block that does not exist, the block's grammar and an example as `#`
    lines, and for a device's new block also the scope's objects as `# set ...`
    lines to uncomment where the device differs (a device's object replaces
    the scope's of the same key whole). What the editor leaves is read as the
    user (a regular file of at most 256 KiB that is theirs; a link or anything
    else is ignored and nothing is written), checked as `set` checks it, and
    installed as `set` installs it: the owned objects and the elided diff, the
    question (`-y` answers it), the snapshot, one atomic write, the entry in
    `tacctl.yaml`, logged `block-edit name=<scope>/juniper/<block>` (or
    `_devices/<device>/juniper/<block>`) with the size and counts. A text that
    fails the check is offered back to the editor (up to five rounds) with the
    errors as `# tacctl:` lines at the top, numbered as the editor's window is;
    those lines are removed before any text is read and never reach the file.
    An editor that exits non-zero, a text that is empty or states nothing, and
    an edit that changes nothing write nothing. In the login console the rule
    of the system shell applies, since an editor can start a shell: an edit is
    open to the tiers of `console system-shell tiers` (default `superuser`,
    never the engineer), and a refusal is logged `block edit DENY`.
    **The sudoers drop-ins change.** sudo's `env_reset` drops `VISUAL` and
    `EDITOR`, so both drop-ins (`/etc/sudoers.d/tacctl-tiers` and the group
    drop-in of `config sudoers install`) gain a `Cmnd_Alias` of the four command
    lines that open an editor (`scope block * edit *`, `scope block * adopt *`,
    `device block * edit *`, `device block * adopt *`) and a `Defaults!` line
    that keeps those two variables for them, the way `TACCTL_ASKPASS` is kept,
    and for nothing else; no `SETENV` tag is added. tacctl takes both variables
    out of its own environment at start on the sudo side, so no program it runs
    (git, a pager) inherits an editor the caller named. `tacctl upgrade`
    rewrites an installed tiers drop-in and a group drop-in that is exactly the
    text 0.2.4 to 0.2.6 wrote; `tacctl rollback` puts 0.2.3's text back over
    either. Without the refreshed drop-in, `VISUAL` and `EDITOR` do not reach
    tacctl (unless the caller's own sudoers rule allows the assignments tacctl
    puts on those four lines) and the editor is `editor`, else `vi`. The editor
    has to stay in the foreground until the text is saved (`code --wait`,
    `gvim -f`). An editor may write swap or backup files beside its working
    copy, which is why that directory is private; a block holds community
    strings, a poller's credential, on this host and in the snapshots.

11. **`tacctl scope block <scope> juniper adopt <device> <block>` and `tacctl
    device block <name> adopt <block>` read a Junos device's own statements and
    open them as the draft to prune.** Superuser only, with the same terminal,
    console and editor rules as `edit`. The device is read live with your login
    as `device config pull` reads it: the password from the cache or the
    terminal (the shell keeps the line's `TACCTL_ASKPASS` for `adopt` too), the
    transport of `device.config.transport` (NETCONF, the command line as the
    fallback under `auto`), `device.config.timeout`, the pinned host key and the
    pull's words for a failure (`Cannot read <device>: authentication failed.`,
    `no host key is pinned for the device` with the command that pins it); one
    device, one login, one command (`show configuration snmp | display set` or
    `show configuration system | display set`). Nothing of the device's text is
    stored: it exists in memory and in the editor's private copy, which is
    removed. The read is logged as a reveal is, `secret-read
    kind=block-adopt name=<scope>/juniper/<block>` (or `_devices/<device>/...`;
    never a value), whoever reads, and `block adopt-read user= device=
    transport= result=`. The draft holds the statements the block's grammar
    takes minus what tacctl renders itself (the scope's own community and its
    client list, the v3 settings, a location or contact it renders) and the
    device's identity (`snmp name`, `engine-id`); for a device's block also
    minus what the scope's block states with the same statements (an object that
    differs is the device's exception, whole). A community string or trap group
    name the login sees masked (`/* SECRET-DATA */`, `<masked>`, asterisks) or
    only as the device's ciphertext cannot be adopted: each such statement is
    named as a `# left out:` line with its shape and no value, and an NTP
    authentication key, always ciphertext, is left out the same way. The
    system block's draft converts the device's `\n`-escaped login message to the
    heredoc form (`blocks.FromDeviceMessage`) and takes `domain-name`,
    `domain-search`, `time-zone`, `name-server` and `ntp server`, `boot-server`,
    `source-address` and `trusted-key`. An existing block of that name is not
    merged: its text is opened first, whole, and the adopted statements follow
    under a `# adopted from <device> at <time>` comment with the counts; an
    object the file already has with other statements is left as it is and
    counted. A draft with nothing adoptable opens no editor and says why; one
    pruned to nothing writes nothing (`No statement was adopted`); the rest is
    `edit`'s: check, diff, question, snapshot, write, logged `block-adopt`.

12. **`config wti`'s IP Tables step gives the list as one paste, adds ICMP
    and warns at 48 entries.** Step 5 follows the numbered list with the same
    rules as one `<iptables>` ... `</iptables>` block for the unit's IP Tables
    prompt (the unit takes the whole list in one paste, replacing every entry,
    and applies it at once), and the list gains one `-i eth0 -s <net> -p icmp
    -j ACCEPT` line per network of the server, the management permits and the
    SNMP clients (the unit's own Ping Access item is separate). Step 11 gives
    the whole list, the DROP, `iptables -A OUTPUT -j ACCEPT` and the three
    `-P INPUT|OUTPUT|FORWARD DROP` policies (last, the order a lab unit took
    without cutting the pasting session off) as one block, with the revert
    (clear the slots, or paste Step 5's block again). A list that would exceed
    the unit's 48 entries says so in Step 5, in Step 11 and at the end of the
    output, and is not cut. From a lab test on a WTI 8.10 unit; the walkthrough
    no longer says that when the unit applies a changed list is unknown (it
    applies a paste at once, and any session leaving a top-level menu saves
    it).

13. **`config snmp test <address|device>` follows a registered device.** The
    test used the default's settings only, so a device with an SNMP community
    of its own (or in a scope with its own) answered "no answer" to it. It now
    reads a registered device with the settings the device is read with
    everywhere else (its own, else its scope's, else the default's) and says
    which it tried (`(tried with the settings of device 'sw1' (tacctl device
    snmp sw1 show))`, also in the "no answer" report); an address that is no
    device is read with the default's as before, and `scope snmp <scope> test`
    is still the scope's.

14. **`device list` is sorted by name and can be narrowed.** The rows were in
    registry order, devices before hosts. They are now sorted by name (case
    ignored, then address), in the table and in `--json`. `--name <text>` keeps
    the names that contain the text, `--ip <addr|cidr|text>` the addresses
    equal to an address, inside a CIDR (`10.20.0.0/16`, `2001:db8::/32`) or
    containing a text (`10.20.1.`), `--vendor <vendor>` and `--scope <scope>`
    those exact values; each takes one value or a comma list (any of them
    matches) and different options must all match. A bare word
    (`device list sw1`, `device list lab`) keeps the entries whose name or
    address contains it or whose vendor or scope it is. The heading then reads
    `Registered devices (N) and enrolled hosts (M), of T`, an empty selection
    says `None match.`, and `--stale`, `--unconfigured`, `--scan`, `--probe`
    and `--json` combine with all of it.

15. **`config wti`'s SNMP step uses the item names of a WTI 8.10 unit.** The
    step said its menu names were from WTI's documents and sent you to "the
    entry labelled SNMP". It now names the page (`/N`, item 25, SNMP Access)
    and its items as the unit prints them: Enable, Version (`V1/V2 Only` for
    v2c), Read Only, Read-Only Community, Contact and SNMP Location, with the
    note that other firmware may number them differently. The statements a
    pull compares for a unit (`snmp enable on`, `snmp version v1-v2-only`,
    `snmp read-only yes`, ...) are the ones this step tells it.

16. **`device config pull`, `diff` and `list` read WTI units.** A WTI console
    server has no command that prints its configuration, so a pull walks the
    unit's menus over ssh as you (the pages of command menu version 8.10 the
    tables name: the login's help, the network status, the Site ID, and under
    `/N` the SNMP, TACACS+, RADIUS and IP tables pages), typing only the keys a
    page lists and never the final ESC that makes a unit save its
    configuration. The user directory is read in a second connection with the
    same password. The pages are never kept: the extraction is, compared with
    what tacctl renders as for any device, with a community the unit prints in
    clear kept as a label (`<secret:N>`, `<other:N>`). A unit has four
    sections, `aaa`, `mgmt-acl`, `snmp` and `breakglass`; `roles`, `netconf`
    and `system` are not listed for it. Units are selected by `--all`,
    `--scope`, `--vendor wti` and `--stale` like any device, the record has the
    command menu version (`os`), the unit's Site ID and the number of other
    sessions it had, and the line of a pull says `1 other session on the unit`
    (a count; no name is read into any output).
    The results are new for a unit: **`denied`** (the login's WTI level cannot
    configure it: `the login's WTI level is User; SuperUser or Administrator
    is needed`, with `tacctl group edit <group> wti-level superuser`), a failed
    pull that exits 1 and does not stop a batch; **`unsupported`** (`command
    menu version 7.4; tables are verified for 8.10`, before any page); and
    **`parse-failed`** (a page the tables do not know: its path and title line
    only). A user directory that cannot be read is a warning on the line, the
    pull is `ok`, and `breakglass` reads `n/a` with a note. `device config
    list --failed` includes `denied` and `unsupported`, `device list` shows the
    state in its CONFIG column instead of `-`, and `device show` replaces `not
    read (WTI units are not read in this release)` with the last pull.
    `--transport netconf` is refused for a unit as for a Cisco device. In
    `--json`, a pull has `unit` (`version`, `level`, `site_id`,
    `other_sessions`, `users_read`) and `warning`, `device config list --json`
    has `unit` for a unit (`version`, `site_id`, `other_sessions`,
    `users_read`), and a record made before 0.2.7 is unchanged.

17. **`device config plan` plans a WTI unit.** A unit has nothing to paste:
    its settings are the items of numbered menu pages, a value is live as soon
    as its Enter is accepted, and it has no commit-confirm and no rollback. Its
    plan is the report, the version check (`/H` must show `Version 8.10`, `/J`
    the Site ID the pull read), what to have ready (a serial console or a
    second session that stays open, `/SN` for other administrators, the
    other sessions the pull saw), **a numbered checklist of menu steps**
    between `DO THESE STEPS ON: <unit>` and `END OF STEPS` (the keys typed from
    the prompt, the item as the unit prints it, what to enter, and `was:` the
    pulled value), the `ESC ESC` that saves and a `CHECK` step, and **one
    `<iptables>` block** between `IP TABLES (replaces every entry; see the
    notes)` and `END OF IP TABLES`. The steps are ordered so that none takes
    away the way in before the one that needs it (the SNMP page, then the
    protocol's page with its secret word first and its Enable last); a step on
    the AAA page carries the warning that a wrong secret word, host, port or
    service name returns every login to the Default User Access level. The
    block is the whole rendered list followed by the unit's own tail exactly as
    the pull showed it, is presented and never applied, and its lines are the
    only lines of the output that are not comments. The IP tables section is
    refused, the rest still planned and the report saying why, when the list
    would hold more than 48 entries or an entry the page does not take, does
    not permit the tacctl server's address to reach the unit's ssh, or does not
    permit the `--from` address; without `--from`, a list that ends in the
    final DROP and other sessions on the unit are warnings. A secret step names
    the command that shows the value (`tacctl scope secret show <scope>`,
    `tacctl scope snmp <scope> show --reveal`) and a unit's plan types none
    unless `--secrets` is given. A second host, a read/write community, the
    other protocol's page switched on and a local account the scope does not
    record are findings with the step that removes them; `breakglass` is
    reported and never planned (walkthrough Step 10). `--backout` prints the
    steps with the pulled values (a secret as "re-enter the one you keep") and
    the old list as a block, or the slots to clear; `--converge` offers only
    the read/write community and the other protocol's Enable. `--plain` and
    `--section roles|system` are refused for a unit (exit 2), `--out-dir`
    writes `<name>.txt` and `<name>.backout.txt`, never a `.set`, and `plan
    --pull` and `--all`, `--scope` and `--vendor wti` select units.

18. **A WTI pull reads the whole SNMP system name, contact and location.** The
    SNMP access page prints these three texts cut at about 16 characters and
    ending in `...`, so a pull kept `wti.site.exam...` and compared it by its
    beginning, with a note that it was taken as equal. A pull now opens the
    item's text prompt for each of the three that the page shows cut that way:
    the item's number and a CR print the whole value, and ESC leaves the
    prompt with the value as it was. Nothing is typed at a prompt (no text, no
    CR and no `<SPACE><CR>`, which would clear the field), a value the page
    shows whole is not opened, and the prompts of the communities and secret
    words are never visited. The whole values are extracted, shown by `device
    config diff` and compared exactly: a contact that merely begins as the
    rendered one is now a difference, and the note `the unit shows a truncated
    value` is gone for a value read that way. The prompt pages are three more
    screens of the pull, and the document is not kept. A record made by an
    earlier pull holds the cut value and is still compared by its beginning,
    with the note, until the unit is pulled again. The prompt pages print
    values and nothing else; the SNMP access page itself prints the read-only
    and read/write communities in clear on this firmware, and they are turned
    into labels in memory and never stored or logged, as before.

19. **`config wti`'s IP Tables list no longer opens tcp 443.** The list gave
    the server and each permitted range ssh (22) and https (443). Web access
    is off on the units and the REST API is not used, so the list now permits
    ssh only: the numbered list, the `<iptables>` blocks of Step 5 and Step 11
    and the managed `mgmt-acl` statements lose their `--dport 443` lines, and
    the 48-entry count falls with them (a scope with ten permits is 25
    entries, 30 with the last step's tail). A unit whose list still has the
    443 lines reads `differs` in `mgmt-acl` until its list is replaced. To
    allow https, telnet or http, add the same line with `--dport 443`, `23`
    or `80` by hand, as the step's notes say.

20. **A management ACL entry can list the services it permits.** The lists
    `mgmt_acl.permits` and `scope_mgmt_acl.permits.<scope>` (`tacctl config
    mgmt-acl` and `tacctl scope mgmt-acl <scope> add|remove|list|clear`) took
    a CIDR and nothing else. An entry is now `<cidr>[:<service>[,<service>...]]`
    with `<service>` one of `tcp/<ports>`, `udp/<ports>` and `icmp`, and
    `<ports>` one of `N`, `N-M` and `*`:
    `tacctl scope mgmt-acl lab add 172.16.100.0/23:tcp/22,udp/161,udp/162`.
    A token that starts with `tcp/`, `udp/` or `icmp` belongs to the entry
    before it in a comma-separated `add` or `remove` (a service before any
    CIDR is refused), and the CIDR is split from its services at the first `:`
    that is followed by `tcp/`, `udp/`, `icmp` or `*`, so an IPv6 CIDR is
    written as it is. An entry is stored in one form: the canonical CIDR, then
    the services lower-cased, without repeats, in the order tcp, udp, icmp and
    ports ascending (`tcp/*` takes the other tcp services; `<cidr>:*` and
    `<cidr>:tcp/*,udp/*,icmp` are the plain CIDR); ports are 1 to 65535, a
    range has its low port first, `icmp` takes no port, and an entry holds at
    most 8 services. The same CIDR may be listed twice with different
    services; an exact duplicate is still a no-op; entries sort by the CIDR as
    before, then by services. `remove <entry>` removes that exact entry, and
    `remove <cidr>` with no services removes every entry of that CIDR and says
    how many; `list` prints the services after the CIDR. `config validate`
    and the schema check each element and name the services problem.

    **Behaviour change for WTI units: a plain `<cidr>` now permits every
    protocol and port from that source.** A plain entry of an existing list
    renders as `iptables -A INPUT -s <cidr> -j ACCEPT` in the unit's IP Tables
    list, where 0.2.6 and before rendered ssh and ICMP for it, so a list of
    plain permits is wider on the unit than the same list was: the unit's
    telnet and web pages are reachable from those sources. A network with a
    plain entry has no separate ICMP line. To keep what the list permitted,
    replace each plain entry with `<cidr>:tcp/22` (`tacctl scope mgmt-acl
    <scope> remove <cidr>`, then `add <cidr>:tcp/22`). The notes of Step 5
    name the plain entries and say so, and `device config plan` of a unit
    whose paste carries one reports `N plain permit(s) of the rendered list
    allow every protocol and port from the source`. An entry that lists
    services renders one rule for each, in order: `-p tcp -s <cidr> --dport
    22`, `--dport 161:162` for a range, no `--dport` for `tcp/*` or `udp/*`,
    and `-i eth0 -s <cidr> -p icmp` for `icmp`; the ICMP line of a network is
    still added unless its entry lists `icmp`, and the SNMP client lines are
    unchanged. An entry equal to the tacctl server's own /32 adds its services
    after the server's lines; it is not a permitted range for the lock-out
    guard, which now also needs at least one entry that permits ssh (plain, or
    with `tcp/22`), else the DROP stays a comment. The 48-entry count and the
    plan's check that the server and `--from` reach the unit's ssh follow the
    new rules (the check reads tcp 22, a range that holds it, every tcp port
    and every protocol).

    **Cisco and Junos list a source only when its entry permits ssh.** A
    standard access list and the `permit-mgmt` term match a source and
    nothing else, so a plain entry, and an entry whose services include
    `tcp/22` (alone, in a range, or as `tcp/*`), are listed by their source as
    before and every other entry is not listed, with a comment above the list
    that names it (`entry 10.0.0.0/8:udp/161 permits udp/161 only: not in the
    VTY access list VTY-ACL ...`). The managed `mgmt-acl` sections use the
    same list, so `device config diff` and `plan` agree with the walkthrough.
    Output for lists of plain entries is unchanged.

    **`tacctl rollback 0.2.3` is refused while any entry carries services**
    (the dry run too): 0.2.3 reads these lists as plain CIDRs and refuses the
    file, and a rewrite to the CIDR would permit every protocol and port. The
    refusal lists each entry with its key and the command that removes it
    (`tacctl config mgmt-acl remove <entry>`, `tacctl scope mgmt-acl <scope>
    remove <entry>`) and changes nothing. Remove them, or replace each with
    the plain CIDR you mean it to be, then run the rollback again.

21. **A scope's and a device's IOS `snmp` block (checked on one IOS 15.6(2)T
    router).** `tacctl
    scope block <scope> cisco list|show|check|set|remove|edit|adopt <block>`
    and `tacctl device block <name> ...` for an IOS or IOS-XE device keep an
    `snmp` block of IOS configuration lines (the verbs, the files under
    `blocks/<scope>/cisco/`, the lists `blocks.<scope>.cisco` and
    `blocks_device.<device>.cisco`, the tiers, the snapshot and the elided
    reads are those of the Junos block). Grammar, one statement per line, `#`
    and `!` comment lines:

        snmp-server community <string> RO|RW [<acl-name>]
        snmp-server host <address> [version 1|2c] <community> [udp-port <n>] [<type> ...]
        snmp-server enable traps [<type> [<subtype> ...]]
        ip access-list standard <NAME>
         permit <address> [<wildcard>] | permit host <address> | permit any
        no snmp-server community <string>      (also: host, enable traps, ip access-list standard)

    `check` refuses, with the line and never a string: tacctl's own names
    (the scope's community, `TACCTL-SNMP`, `TACCTL-VIEW`, `TACCTL-GROUP` and
    the scope's management access list), a numbered access list, a read-write
    community with no access list or whose list permits `any`, an access list
    with no entry, a `deny` or `remark` entry, an address with bits set under
    its wildcard, `snmp-server contact|location|trap-source|engineID|user|
    group|view`, a trap host in a `vrf` or with `informs` or SNMPv3, a
    placeholder, a tab and any token off the grammar. A `no` line means "not
    managed on this device" and is kept, never rendered. Resolution is per
    object (a community by its string, a list by its name, a host by its
    address and community, an `enable traps` line by its words): a device's
    object replaces the scope's of the same key whole, and its `no` line takes
    the scope's out.

    The block's lines follow the structured SNMP step of the walkthrough
    (also when the scope's SNMP is not configured), under a comment that names
    the block and never a string, and are the last lines of the managed `snmp`
    section. The plan owns a community (retyped in place when its access or
    list differs, never removed) and a list the block defines (whole: an entry
    it does not state is removed with a `no` line, and a list it only names is
    the device's own); a trap host (compared by address, community and the
    set of its options, because IOS leaves out the default version, kind and
    port and keeps its own order of types) and an `enable traps` line (present
    when the device enables it in the expanded form it prints, a line with no
    type present when the device has any) are only ever added. The device's
    other communities, hosts, lines and lists stay and are listed (`ok (+N
    unmanaged)`), and `--converge` removes none of them. IOS has no confirmed
    commit, so the plan is pasted line by line and undone by its `no` lines; a
    community or host the plan replaced is typed again by value. A block
    community equal to the scope's own, and a list named as the management
    list, are refused by `check` and by every render without printing the
    string. The report says, among its notes, that the block's lines (list
    entries, trap hosts, `enable traps` lines) were written from the vendor's
    references and have not been checked on a device; it says so for every
    release, because it cannot know which one a device runs. A lab IOS
    15.6(2)T router took a block's communities with their lists, list
    entries, a trap host and the trap types, read them back as `ok`, and took
    the `no` line that removes a stray list entry. Other releases and IOS-XE
    have not been checked. The IOS `system` block and `trap-source` are
    item 22.

    `adopt` reads `show running-config | include ^snmp-server` and, for each
    standard list a community names, `show running-config | section ip
    access-list standard <NAME>` (the whole configuration once when the image
    does not know `| section`), as the caller, over the ssh command line; it
    drops tacctl's own community and list, v3 and the device's identity and
    names what a block cannot hold (a numbered list, a view or IPv6 list, a
    deny entry, a string shown as ciphertext) as `# left out:` lines. Limits:
    VRF forms (`snmp-server host ... vrf <v>`, management VRFs on IOS-XE) are
    refused in a block, and the device's own such lines stay unmanaged.

    **Every `show --reveal` of a block is logged**, the superuser's too, as
    `secret-read kind=block name=<scope>/<vendor>/<block>` (or
    `_devices/<device>/<vendor>/<block>`), never a value; an elided read is
    not.

22. **The IOS `system` block, and `trap-source` in the IOS and Junos `snmp`
    blocks (IOS checked on one 15.6(2)T router).** `tacctl scope block
    <scope> cisco list|show|check|set|remove|edit|adopt` and the device level
    (`tacctl
    device block <name> ...`) now take the block name `system` for IOS and
    IOS-XE, as they take it for Junos; the refusal `The IOS system block is
    not built` is gone. The block is IOS configuration lines, `#` and `!`
    comments, and the login banner as a heredoc so that its text is easy to
    read and edit:

        banner login <<'EOF'
        <text lines>
        EOF
        ip domain name <name>
        ip domain list <name>
        clock timezone <zone> <hours> [<minutes>]
        ip name-server <address> [<address> ...]
        ntp server <address-or-name> [prefer] [version <1-4>] [key <n>] [source <interface>]
        ntp authentication-key <n> md5 <string>
        ntp trusted-key <n>
        ntp authenticate
        no <statement>

    The block is additive, as the Junos system block is: a statement is set
    when the device lacks it, a single value that differs (banner, domain
    name, time zone, an NTP server's options) is replaced in place, a list
    entry is only added, and what the device holds beside is its own, listed
    and kept (`ok (+N unmanaged)`); a `no` line says "not managed here" and is
    never rendered. A device's block is laid over its scope's per object (a
    server by its host, a key by its number, a single value whole), and its
    `no` line takes the scope's object out for that device. The banner is
    rendered as IOS's multi-line banner, `banner login <d>`, the text, `<d>`
    alone on a line, where `<d>` is the first of `^ ~ % # @ $ &` that the text
    does not contain; a text of at most 20 lines of 80 characters of ASCII
    with no tab or control character is accepted, and one that holds every
    candidate is refused. An `ntp authentication-key` string is typed only
    where the device has no key of that number (a pulled device shows
    ciphertext, so a key is compared by its number alone), and `ntp
    authenticate` is one boolean; the plan pastes the NTP lines in the order
    IOS needs (keys, trusted keys, servers, `ntp authenticate` last) and says
    so. Refused by `check`, without the line's words: a placeholder
    (`<secret>`, `<message: ...>`), a key with no key number or of another
    algorithm, an abbreviated interface (`Lo0` for `Loopback0`), an IPv6 NTP
    server, and every VRF form (`ntp server vrf`, `ip name-server vrf`, `ip
    domain name vrf`): a device's own lines of those forms stay unmanaged. `ip
    domain-name` and `ip domain-list`, the legacy spellings, are accepted and
    read as the current ones.

    The comparison puts both sides in one form: the banner is `banner login
    <message: N lines, M characters, id xxxxxxxx>` (its size and a short
    digest; no text of it is stored, shown in a report or kept in a record,
    and `show`, `check` and the plan's report print the mark), `clock timezone
    CET 1` (12.4) and `CET 1 0` (15.x) are one statement, `ip name-server A B`
    is a statement per address, an NTP server's keywords are compared as a set
    whatever order the device stored them in, a host name and an interface are
    compared without case, and the banner a device prints with `^C` or any
    single delimiter is read as its text between the delimiters. The
    walkthrough puts the block's lines after the SNMP step under a comment
    that names the block (and the delimiter chosen), and the Step 0 comment
    `ip domain name <DOMAIN>` names the block's value for a scope that has
    one; with no block every walkthrough, section and golden is as it was. The
    plan has a section `system` (after `snmp`, before `mgmt-acl`), `--section
    system`, the rows `ios.system.*` of the ownership table, a back-out that
    types a replaced single value again, takes an added statement away as the
    device takes it (`no banner login`, `no ntp authentication-key 5`, `no ntp
    server <host>`) and, for a replaced banner (only its digest is kept),
    names the way back (`configure replace` with the archived or the startup
    configuration), and a warning when a banner line is longer than the 255
    characters IOS takes on a typed line. The whole-paste check understands a
    banner: its text is any text up to the closing delimiter (a line that
    starts with `!` is no comment there), and no label or comment may stand
    inside it. `--converge` removes none of the device's own lines. The report
    says, among its notes, that the system block's lines (banner, domain, time
    zone, name servers, NTP) were written from the vendor's references and
    have not been checked on a device; it says so for every release. On a lab
    IOS 15.6(2)T router a block with a banner (typed with the `^` delimiter),
    `ip domain name`, `ip domain list`, `clock timezone`, `ip name-server`
    and `ntp server ... prefer` was pasted and read back as `ok` (the device
    stores the time zone as `CET 1 0`, which compares equal to `1`); a
    changed banner, an added list entry and name server, and `ntp server`
    typed again without `prefer` came out as the planned lines and replaced
    the server line in place; `adopt` drafted the block from the device and
    left the other banners out; and `snmp-server trap-source` was pasted and
    read back. Not checked on a device: the NTP key lines
    (`ntp authentication-key`, `ntp trusted-key`, `ntp authenticate`, the
    `key` option), a delimiter other than `^`, IOS-XE and IOS 12.4, and the
    Junos `trap-options source-address`.

    `adopt` reads `show running-config | include ^(banner|ip domain|ip
    name-server|clock timezone|ntp )` and the banner's own lines with `show
    running-config | section ^banner login` (the whole configuration once when
    the image does not know `| section`), as the caller, over the ssh command
    line; the draft holds the device's banner as the heredoc and its
    statements minus what the block or the scope's block states already, and
    leaves each `ntp authentication-key` out with a `# left out:` line (the
    string is never adopted).

    `snmp-server trap-source <interface>` (IOS) and `set snmp trap-options
    source-address <address>|lo0` (Junos) are accepted in the `snmp` blocks,
    which refused them until this release. One is in force at most, the
    interface is written in full (`Loopback0`, which is how the device stores
    it) and compared without case, and the address is canonical IPv4 or IPv6
    or the keyword `lo0`. A scope's block that states one gets a note that the
    same source interface or address is stated for every device of the scope
    (a device's own block can state another; the default layer refuses it).
    The plan sets it when the device's differs, in place (a `set` over the old
    value, never a delete), and the device's own is kept while the block
    states none; on IOS `no snmp-server trap-source` and on Junos `delete snmp
    trap-options source-address` say "not managed", and the report names the
    leaf as the block's. `adopt` takes the device's own trap source into the
    draft.

23. **`device config plan --restore-point[=<fs>]` adds a restore point to an
    IOS or IOS-XE plan (the copy form checked on one 15.6(2)T router).** The
    plan's region can only be
    undone with the back-out's `no` lines; the flag puts a file of the
    running configuration beside it first. The output gets a block of its
    own before the region, outside the `PASTE FROM HERE` banners, between a
    banner pair of its own:

        !!!!! RESTORE POINT FROM HERE: <device> !!!!!
        copy running-config <fs>tacctl-<device>-<yyyymmdd-hhmm>.cfg

        !!!!! RESTORE POINT TO HERE: <device> !!!!!

    The comments above it say to paste the block first and on its own at the
    privileged prompt, to check that `dir <fs>` lists the file, that the file
    holds the device's secrets in their own forms (protect it, delete it when
    done), that it needs free space on the file system, and that it is a
    file, not a rollback timer: IOS has no commit-confirm for a pasted plan.
    The one empty line answers the `Destination filename` prompt; a paste
    tool that drops blank lines turns the closing banner into the file name,
    and `file prompt quiet` turns the prompt off. `<device>` in the file name
    is the device's name up to its first dot (IOS limits a file name to about
    63 characters), the time is the plan's, in UTC.

    The file system comes from the flag or from the pull. `--restore-point=
    <fs>` names it (`flash:`, `bootflash:`, `disk0:`: lower case letters and
    digits, then a colon; a network file system such as `tftp:` is refused,
    since its copy asks for more than the one empty line answers) and makes
    the named copy above. The bare flag uses the device's own archive path:
    the pull now keeps the file system of the `archive` / `path` statement
    in its record (the word up to the colon only, never the host or user of a
    remote path), and the block is then the one line `archive config`,
    which asks for no name. A bare flag for a device whose last pull read no
    archive path is a usage error (exit 2) that says to name a file system
    or to pull again.

    The back-out gains an alternative after its `no` lines (the plan's
    after-steps say so too): `configure replace <file> force` for the named
    copy, or for the newest entry of `show archive` after `archive config`,
    as comments, with the caveats: it was tried only on devices with
    `archive` and a `path` configured, `copy <file> running-config` only
    merges, the removal of `aaa new-model` was skipped in one pass on IOS
    12.4 (use the `no` lines for AAA), and the file and the copies the
    replace leaves are to be deleted. The file name in the back-out is the
    block's, and the kept back-out records it (a `restore:` line of its
    stamp, and `its restore point is <file>` in the line `--backout` prints
    first). `--json` gains `restore_point` (`mode`, `file`, `command`,
    `file_system`, `note`) when the plan has a region to paste with the
    flag; the report's notes say the block and the alternative have not been
    checked on a device, for every release. The `copy` form was typed on a lab
    IOS 15.6(2)T router: the single empty line answered the `Destination
    filename` prompt and `dir flash:` listed the file. `archive config` and
    `configure replace` were not tried. Off by default: without the flag
    every IOS output, JSON and back-out is as it was. The flag is refused for
    another vendor
    (naming the devices), and with `--plain` (a plain file is the region's
    statements and has no room for a block of its own) and with `--backout`
    (the kept back-out names the file its plan made). The region's own
    whole-paste check is unchanged and still refuses a `copy`; the restore
    block has an allowlist of its own (exactly `archive config`, or one
    `copy running-config <fs>tacctl-<name>-<time>.cfg` and one empty line).
    Completion offers `--restore-point` and, after the `=`, the file
    systems.

24. **A WTI unit's Multiple Logins setting must be On, and the standard, the
    comparison and the plan say so.** A unit's `Multiple Logins` (`/N`, item
    31; Off or On) decides whether a second session may log in while one is
    open. `device config pull` opens a second session to read the user
    directory, and the walkthrough and every plan tell you to keep a session
    open as the way back and to check from a second login: with the setting
    Off a unit refuses all of them. The standard now has one statement for
    it, `unit multiple-logins on`, in the `aaa` section of every WTI
    rendering (`device config show`, `config wti` Step 3 for both protocols,
    the managed sections). A pull reads the item from the `/N` page it
    already opens, with no extra navigation, and a unit that prints it Off
    differs in `aaa` (`- unit multiple-logins on`, `+ unit multiple-logins
    off`, severity ACCESS). `device config plan` fixes it with one step,
    `/N 31 -> 2 (On)   was: 1 (Off)`, which is **the first step of the
    checklist**, ahead of the SNMP page and the AAA pages: it cannot lock
    anybody out, the checks of the steps after it and the pull that confirms
    them need a second session, and the report's item for it says so. Its
    back-out puts it Off again, last. A unit whose `/N` page does not print
    item 31 has no statement for it, and the standard's is then reported
    missing.

25. **Plain management ACL entries on WTI units are named by the upgrade and
    at the top of the plan.** Item 20 made an entry with no `:service` mean
    every protocol and port; on a WTI unit that differs from 0.2.6, which
    rendered such an entry as ssh (tcp/22) and ICMP. The meaning is kept, and
    two things say where it applies before anything is pasted. The first
    `tacctl upgrade` onto this release prints, once, for every scope that has
    a registered WTI unit and a plain IPv4 entry in the list that applies to
    it (its own permit list, else the global one): `Management ACL: plain
    entries now permit every protocol and port on WTI units.`, then one line
    per scope with the entries and up to five unit names, what a WTI plan
    renders for them (`iptables -A INPUT -s <cidr> -j ACCEPT`, where 0.2.6
    rendered ssh and ICMP) and how to keep ssh only (`tacctl scope mgmt-acl
    <scope> remove <cidr>`, then `add <cidr>:tcp/22`). A marker in the state
    directory (`wti-plain-acl-noted`, beside the other notice markers; a fresh
    install writes it too) records that it was said: a later upgrade prints
    nothing of it, `config validate` does not repeat it, and a plain entry
    added afterwards is not announced by an upgrade. The plan says the same at
    the top of its report: when a WTI plan pastes a list that holds plain
    entries, a `# WARNING:` line follows the box and the basis of the pull,
    ahead of the irregularities, and names the entries. It replaces the note
    that stood among the notes at the bottom, and `--json` carries it first in
    `warnings`. `--backout` prints the same line when the list it puts back
    (the unit's own, as the pull showed it) holds plain entries.

## 0.2.6 (2026-10-12)

A hotfix for 0.2.5, started from `master`. The items below are everything that
differs from 0.2.5. The server, the store and the rendered TACACS+ and RADIUS
files are untouched; what changes is the standard Cisco block that
`config cisco` and `device config show` print and the managed `aaa` section
that `device config pull`, `diff`, `list` and `plan` compare.

### What changed

1. **The standard Cisco block has no `aaa authentication enable` list.**
   0.2.5 rendered `aaa authentication enable default group <G> enable` for
   TACACS+ (and carried the RADIUS form commented out) on the reading that
   the server would refuse an `enable` it did not know. It does not: tacquito
   answers a TACACS+ enable request as a login with the user's own password,
   so an operator at privilege 7 who typed `enable` and their own password
   reached privilege 15 and could `show running-config` (the TACACS+ key, the
   enable secret's hash and the local users' hashes). This was tested on lab
   devices running IOS 15.6 and IOS-XE 16.7; command authorization at level 15
   still denied `configure`, `debug` and `clear`. The line is gone from the
   three templates (`cisco`, `cisco-legacy`, `cisco-radius`), from the managed
   `aaa` section, from the walkthrough's Step 1 and from the RADIUS
   walkthrough, where the commented line and its "not verified (lab item E2)"
   note are replaced by one comment: there is no enable list, and `enable`
   uses the local enable secret and nothing else (0.2.3's behaviour). The Step
   0 note about the enable secret says the same. The cost, stated in the
   README and the manual page: the local enable secret is again the one
   shared secret of the way up, on the vty and on the console alike, while
   the server is up, and who holds it is site policy (Step 0). Command
   authorization at level 15 still asks the server with the user's group
   rules, so an operator who knows the secret cannot configure, debug or
   clear, and can read the running configuration. `pull`, `diff`, `list` and
   `plan` treat the line as an extra of the standard, for TACACS+ and RADIUS
   alike: `aaa authentication enable default group <G> enable`,
   `default group tacacs+ ...`, `default enable group <G>`, `default line`,
   `default none` or any other `default` list is `+`, severity ACCESS, and
   `device config plan` removes it with one `no <the statement>` line in the
   `aaa` region (after the added lines; the back-out types it again).
   `aaa authentication enable default enable`, which is what IOS does with no
   list, is tolerated and left; a list of another name is an extra of that
   name and is kept, as before. A pulled Cisco device that has the list reads `differs` in
   `device config list` after the upgrade without a new pull, because the
   rendering changed; `device config plan <device>` prints the one line.
   Items 30, 31 and 76 of 0.2.5 say what 0.2.5 shipped and stand as written.

2. **The break-glass texts no longer make the console depend on a silent
   server.** The README, the manual page, the `breakglass hold` report and
   the Cisco walkthrough said that the console's local login and `enable`
   work only while no server answers, because `enable` asked the server
   first. With no enable list the `CONSOLE` login list is local and `enable`
   uses the local secret, so on a Cisco console a local account logs in and
   reaches privilege 15 while the server is up. The text now says so: the hold
   is for a vty local login (a server's FAIL for a local name is final) and
   for the local accounts of a Junos or WTI device. The Cisco way in in the
   hold report reads: ssh as a local account; on the console, the local
   account, then `enable` with the local enable secret.

## 0.2.5 (2026-10-11)

The items below are everything that differs from 0.2.3. Items 1 to 29 were
drafted under the working name 0.2.4 (the diff corpus and a few comments in the
code call them `0.2.4 item N`); items 30 and later were drafted as 0.2.5, and
all of them ship together as this release. The numbers 62 to 69 are not used.

### What changed

1. **`tacctl device config pull` reads what the devices run and compares the
   sections tacctl manages with what tacctl renders for each device.** Nothing
   is written to a device. It logs in to each device as the user who invoked
   tacctl (`SUDO_USER`; root is refused, and so is a caller who is not an active
   tacctl user with the device's scope, as for `tacctl ssh`) with that user's
   tacctl password, asked for once on the terminal without echo and never
   stored, put in an argument or the environment, written to a file or logged
   (the session's password cache, below, can hold it). The devices are named
   (`<name>[,<name>...]`) or selected with `--all` (every device of yours) or
   with `--scope`, `--vendor` and `--stale`, which combine; names and `--all`
   stand alone. An engineer's selection is their own scopes' devices. A device
   of vendor `other`, one in no scope and one in a scope you are not in are
   refused when named and left out, with a note that names them, by a selection;
   so is a WTI unit, which is not read: named, it is recorded `unsupported` and
   the run exits 1. A device needs a pinned host key (`device hostkey <name>
   accept`): an unpinned device is refused with that command, a key that is not
   the pinned one is `host-key-mismatch` and raises the `hostkey-changed`
   notice, and nothing is trusted on first use. Junos is read over NETCONF (the
   ssh subsystem, a `<command>` RPC) where the device answers and over an ssh
   exec channel otherwise (`--transport auto`, the default; `netconf` and `ssh`
   never fall back); IOS and IOS-XE are read with `terminal length 0` and `show
   running-config` over the ssh command line (not lab-tested; a Cisco device is
   never read over NETCONF, and `--transport netconf` refuses it before any
   login, leaving its record alone, or as wrong arguments when every selected
   device is Cisco). From the text six sections are extracted (`aaa`, `roles`,
   `mgmt-acl`, `snmp`, `netconf`, `breakglass`), compared with what tacctl
   renders for that device (the same builders as the walkthroughs; a Cisco
   device with `legacy-ssh` against the IOS 12.x syntax; `--server` and
   `--source` as for `config <vendor>`) and recorded. A secret (a server key, a
   community, a hash) is compared by presence only: no output, record or file
   holds a device's secret value. One line per device (`ok via netconf`, `ok,
   differs in aaa,snmp via ssh (netconf: port closed)`, `failed: <reason>`),
   rewritten in place on a terminal and appended otherwise; then `12 ok, 2
   differ, 1 failed`. `--diff` prints the differences, `--json` one JSON line
   per device and a summary line, `--timeout <seconds>` bounds one device
   (10-600, default 90, connect included), `--max-failures <n>` stops starting
   devices after n failures. At most `device.config.max_concurrency` devices are
   read at once (default 8; `--concurrency` lowers it, never raises it). The
   first rejected password stops the batch, so one wrong password is not tried
   on every device; the first Ctrl-C stops starting devices and lets the running
   ones finish (the rest are `not started`), a second cuts them off. Exit status
   0 (differences are not failures), 1 (a device failed or was refused), 2
   (wrong arguments), 130 (interrupted). Every device is logged (`auth.info
   device config pull user= device= transport= result= duration=`, never a
   credential) and an engineer's pull logs the `secret-read` lines the
   walkthrough logs.

2. **`tacctl device config diff` shows the last pull against what tacctl renders
   now, per section.** `-` is a rendered statement the device lacks, `+` one it
   has in a managed hierarchy that tacctl does not render, `!` the same
   statements in another order (a Junos authentication order or filter terms, a
   Cisco ACL), `?` a secret the login could not see (a Junos class without the
   secret permission masks its secrets and omits a server's `secret`: a masked
   one is present, an omitted one is never `-`), `=` a secret that is present. A
   section tacctl renders nothing for is `n/a`, with the device's statements
   listed. `--pull` reads the devices first (with the options of `pull`),
   `--section <list>` limits the output, `--json` prints an array and
   `--exit-code` makes a difference exit 2 (a device that could not be compared
   exits 1). A device never pulled is said so, with the command that reads it.
   With `--pull` the status follows the pull: a device whose pull failed, or was
   not started, counts as failed (1) even when the last good pull's diff is
   printed for it, and an interrupt is 130.

3. **`tacctl device config list` and `forget`, and the records.** A pull keeps,
   per device, `/var/lib/tacctl/devices-config.json` (when, by whom, over which
   transport, what the NETCONF probe found, the result, the state of each
   section; 0600, derived, never snapshotted) and
   `/var/lib/tacctl/device-config/<name>.yaml` (the managed sections of the last
   successful pull, secret values elided). `device config list` shows each
   device's state (`ok`, `differs`, `never`, `failed`) computed against today's
   rendering, so a change of the store makes a device `differs` without a new
   pull; `--stale` is `--never`, `--failed` and `--differs` together,
   `--transport netconf|ssh|none`, `--scope`, `--vendor` and `--json` narrow it.
   `device config forget <name>[,...]|--all` deletes records (they are derived:
   a pull makes them again). A failed pull changes the record's result and keeps
   the sections of the last good one, which `diff` still compares. `device
   rename` carries a record along; `device remove` and `device import --replace`
   drop the record and the sections file of the devices they remove.

4. **`device list` has a CONFIG column and `device show` a Configuration row.**
   The column is the state the last pull recorded (`ok`, `differs`, `never`,
   `failed`; `-` for a host, a vendor `other`, a WTI unit and a device in no
   scope) and is `config` in `--json`; the row says when, by whom and over what
   the device was read, the result and the state of each section (`pulled
   2026-10-09 14:02 by alice over netconf (hello ok), ok; sections: aaa ok,
   roles ok, ...`). Both are the operator tier's: a read-only user's `device
   list` and `device show` (and their JSON) have neither the column nor the row.
   `device list --stale` keeps its meaning (not seen in the logs for
   `stale-days`); the configuration's staleness is `device config list --stale`.

5. **`device check` shows a NETCONF row for a Junos device.** What the probe of
   the device's last pull found (`hello ok`, `port closed`, `no hello`, with the
   time), or `not probed` and the command that probes it; the check logs in to
   nothing. It is `netconf` in `--json`. A Cisco device is not read over NETCONF
   and has no row.

6. **`tacctl config devices` sets how pulls read the devices.**
   `max-concurrency` (1-64, default 8), `transport` (`auto`, `netconf`, `ssh`)
   and `timeout` (10-600 seconds, default 90) are the schema's
   `device.config.max_concurrency`, `.transport` and `.timeout`; with no word it
   shows them and whether each is set. Superuser only. `--concurrency` above the
   cap is refused, naming the cap and the verb that raises it.

7. **Tiers: `device config list` and the shell word `console forget` are the
   operator's, `device config show|pull|diff` and `device snmp` the engineer's,
   `device config forget` the superuser's.** The gate sees `device config`, so
   the verb holds each to its tier (`'tacctl device config pull' is not
   permitted for the operator tier.`, logged as a tier denial; the operator
   tier's `device config show` refusal now names the verb too). The tiers
   sudoers drop-in grants the operator `device config list` and `console forget`
   and the engineer `device config show|pull|diff` and `device snmp *`, and
   keeps `TACCTL_ASKPASS` for five command lines only: a `Cmnd_Alias` of `device
   config pull|diff|plan`, `ssh` and `device ssh` (named differently in the group
   drop-in, since sudoers refuses an alias defined twice) with its own
   `env_keep` line, so the variable is in the environment of the sudo process
   and never on sudo's command line (argv is world-readable). The rules are
   re-rendered by `config sudoers tiers install`, and `upgrade` rewrites an
   installed drop-in. An engineer's `device config list`, `pull` and `diff`
   cover the devices of their own scopes; another scope's device is not found.

8. **The shell and the login console can keep your network password in memory
   for the session, so a pull, a diff and the `ssh` lines after it ask once.**
   It is off for every tier until `tacctl console password-cache tiers
   <operator,engineer,superuser|none>` opens it (a read-only user has no pull
   and is not offered it); the console then has it for those tiers, and a plain
   `tacctl shell --password-cache` asks the same policy (a caller outside
   `tac-users` asks for it themselves). `console password-cache idle` is 1-120
   minutes without a use (default 15; each use restarts it) and `max` 1-24 hours
   from the moment the password was cached (default 8; use does not extend it);
   `tiers`, `idle` and `max` are superuser verbs. The settings are
   `settings.password_cache` in `console.yaml`, written only when one is not the
   default, and `console show` lists them; the policy line `_console-policy`
   carries `password_cache=yes pc_idle= pc_max=` for a tier that has the cache
   (an older console ignores them). The shell says `password cached for this
   session (console password-cache)` when it keeps a password and `password
   forgotten (<why>)` when it lets go: after the idle time, the maximum
   lifetime, `passwd` (or `user passwd`), the shell word `console forget`
   (operator and up; handled in the session's own process, without sudo), a
   device's refusal, a clock that went backwards, and the end of the session. It
   is for the interactive session only: `-c` and batch lines keep no process
   around and use no cache, and the plain CLI from bash asks per run. When the
   cache cannot start (memory cannot be locked, a debugger is attached, no
   private directory is available for its socket, or the policy cannot be read
   or does not allow the tier) one line says `password cache unavailable:
   <why>`.

9. **The cache lives in the session's own process and is opened only for the
   lines that use it, each with a token of its own.** The password is in a
   locked page of the shell's (or console's) process, which is marked not
   dumpable before it checks for a tracer, and is zeroed when it is forgotten;
   no file, log, argument or environment holds it. The process listens on a
   socket in a private directory (`$XDG_RUNTIME_DIR/tacctl`, else
   `/run/user/<uid>/tacctl`, else `~/.local/state/tacctl/run`) and is shut
   between lines. For a line that runs `device config pull`, `device config
   diff --pull`, `ssh` or `device ssh` (and no other) it makes a token for that line,
   puts `TACCTL_ASKPASS=<socket>:<token>` in the environment of that line's sudo
   process and answers the same user or root with that token once, until the
   line ends, when the token is dead: after the line's one get the token can do
   nothing but forget, a value read out of an earlier line, or by another
   process of the user after the line, opens nothing, and a request that was
   waiting when its line ended is refused. What remains is a process of the same
   user that reads the line's environment and reaches the socket before that one
   get. The root side marks its process not dumpable and, as the first thing any
   verb does, takes `TACCTL_ASKPASS` out of its environment, so no program it
   starts inherits it.

10. **A pull stores only a password it prompted for, after a device accepted it,
    and forgets it when one refuses it.** `device config pull` and `diff --pull`
    ask the session's cache first and prompt on the terminal only when nothing
    is cached; a password that came from the cache is never stored again, so the
    maximum lifetime cannot be stretched by use, and a device that refuses a
    cached password makes it forgotten at once and stops the run. A store never
    lands after a forget in one run.

11. **`tacctl ssh` uses a cached password for a device with pinned host keys.**
    ssh is started as the user directly, without sudo, so the token is never a
    sudo variable or argument and reaches no log, and runs `SSH_ASKPASS` (the
    tacctl binary; it answers a password prompt and nothing else) with
    `SSH_ASKPASS_REQUIRE=force`, one password prompt, no configuration file (no
    `SendEnv`, `ProxyJump` or `Match exec` of the user's) and strict checking of
    the pinned host key; an option word after `--`, an unpinned device or an
    account that is not in the local account database keeps the prompt as
    before. An ssh that ends with status 255 makes the cache forget the
    password, since a refusal cannot be told from other failures. The audit line
    says `password=cached` when the cache was used.

12. **`tacctl upgrade` rewrites the drop-in `config sudoers install <group>`
    wrote with an earlier release.** When the file is exactly the text 0.1.x to
    0.2.3 wrote for the group its header names, it is replaced by this release's
    (after `visudo -cf`), so a host that installed it before the password cache
    keeps `TACCTL_ASKPASS` through sudo: `Updated: sudoers for group <name>`, or
    a warning and the old file when `visudo` refuses. A file an administrator
    edited (a rule, a host restriction, extra lines) or that only has a tacctl
    header is left as it is with `customised`, naming `tacctl config sudoers
    install <group>`; one that says tacctl wrote it but names no group
    `config sudoers install` accepts (`[a-zA-Z_][a-zA-Z0-9_-]*`) gets one
    line, `<file>: not written by tacctl for a group it knows; left alone`; a
    file that is not tacctl's, a current one and an absent one are left alone
    and not mentioned.

13. **`tacctl device snmp <name>` gives one device SNMP settings of its own.**
    `device snmp <name> [show [--reveal] | version v2c|v3 | port <n> | timeout
    <seconds> | clients list|add|remove <cidr> | community [--stdin] | v3-user
    <user> [--stdin] | clear]`: a device that its scope's (or the default's)
    settings do not fit has its own version, agent port, wait, list of allowed
    clients and credentials. The order is the device's value, then its scope's,
    then the default's, then the built-in, one setting at a time (the v3 user
    and both passphrases come from one level, so a user is never joined to
    passphrases nobody paired with it); a device's list of allowed clients
    replaces its scope's for that device (the tacctl server's /32 stays first,
    `0.0.0.0/0` refused last). `community` and `v3-user` make the device's
    version `v2c` or `v3`, as the scope's verbs do. The non-secret settings are
    an optional `snmp:` map of the device in `devices.yaml` (`version`, `port`,
    `timeout`, `clients`), written only when something is set, so a registry
    that sets none is byte for byte what it was; the credentials are
    `/etc/tacctl/snmp/devices/<name>.yaml` (the lowercased name, 0600 in a 0700
    directory, the format of `snmp.yaml`, atomic writes; 0.2.3 never opens the
    subdirectory). `device remove` and `device import --replace` delete the file
    and `device rename` moves it; a new device, or a rename onto a name whose
    file is already there (an earlier device's, kept by a rollback), is refused
    with the file's path. `device import` and `device export` carry the map: a
    file without one never drops a device's own, and `device export --json` has
    it as `snmp`. 0.2.3 refuses a registry that has the map, so a rollback to
    0.2.3 has to remove it first.

14. **`device show`, `device check`, `scope snmp show`, `device config show` and
    the walkthrough say which value a device is read with and where it comes
    from, and every read uses it.** `device show` has an `SNMP` row (`version
    v2c (scope lab), port 2161 (device), timeout 4 s (scope lab)`, then the
    credentials as set or not, and the clients), `device check` an `SNMP` and an
    `SNMP creds` row before the sysName, and both put an `snmp` object (values,
    `*_from`, never a secret) in `--json`; `device config show` has the same
    rows in its data block, and the SNMP step of `config <vendor> --name
    <device>` says `Credentials: this device's own (tacctl device snmp <name>
    show --reveal).` and `this device's own ranges` when they are. `scope snmp
    <scope> show` prints the order of resolution and which of the scope's
    devices have settings of their own (what they set, never a value). The
    labels are `(device)`, `(scope <scope>)`, `(default)`, `(built-in)` and
    `(not set)`. `device add`, `device check` and `device location
    --from-device` read a registered device with its own version, port, timeout
    and credentials when it has them (`scope snmp <scope> test` and `config snmp
    test` still try the scope's and the default's), and `device config pull`,
    `diff` and `list` compare the `snmp` section (and the management filter's
    SNMP terms) with what tacctl renders for that device with its own values
    over its scope's; a device whose own credentials file cannot be read fails
    on its line instead of being compared with its scope's.

15. **Tiers, logging and snapshots for a device's own SNMP settings.** Setting
    and clearing are the superuser's; an engineer reads `device snmp <name>
    [show [--reveal]]`, the plain reads of version, port, timeout and `clients
    list` for the devices of their own scopes, and each `--reveal` (or
    walkthrough that prints the device's own credentials) is logged as
    `secret-read kind=snmp-device name=<device> by=<user>`, never the value; an
    engineer's `--reveal` logs one such line for each level a printed secret
    comes from (`kind=snmp-device name=<device>`, `kind=snmp name=<scope>`,
    `kind=snmp-default name=default`). The SNMPv3 user's name is the engineer
    tier's: `device show` and `device check`, and their `--json`, print `v3 user
    set` and `v3_user_set` below the engineer tier and the name (`v3_user`) from
    engineer up. An engineer's `device import` neither sets nor drops a device's
    own settings (a file that carries a map that differs is refused). Snapshots
    hold `snmp/devices/` in its modes, and `device snmp <name> community`,
    `v3-user` and `clear` take the snapshot before the credentials file is
    written or removed, so it holds the old credential (also for a clear of a
    file that has no map). `backup restore` makes `snmp/devices/` match the
    registry it restores, also when the snapshot has no `snmp/` directory
    (absent means none), so no device file is left that the restored registry
    has no map for; a snapshot without a registry (0.2.0) leaves them alone. A
    file that cannot be read can be repaired: `clear` removes the file without
    parsing it, `community` and `v3-user` replace a file that cannot be parsed
    and say so, every read that meets one names it and the way out, and `scope
    snmp <scope> show` lists the device as unreadable instead of skipping it.

16. **`tacctl rollback 0.2.3` prepares the state for 0.2.3, and 0.2.2 is two
    steps away.** The tool of 0.2.3 (target 0.2.2) is replaced: each release's
    rollback converts what that release changed, so this one takes `0.2.3` only,
    as a dry run unless `--apply` (a snapshot first; `--yes` while a setting is
    dropped). It removes `device.config.max_concurrency`, `.transport` and
    `.timeout` from `tacctl.yaml` (and any key a 0.2.3 binary does not know),
    `settings.password_cache` from `console.yaml` (the cache is off again;
    `tiers.engineer` and `space_completion` are 0.2.3's own and stay) and the
    `snmp:` map of every device from `devices.yaml` (0.2.3's parser answers
    `unknown key 'snmp'` and cannot read the registry); it rewrites the tiers
    sudoers drop-in and the `config sudoers install <group>` drop-in with
    0.2.3's text, after `visudo -cf`, when the file is exactly this release's
    text (an edited file, or one `visudo` refuses, is left and named; 0.2.3's
    upgrade rewrites the tiers file itself). It leaves, and lists,
    `snmp/devices/` (0.2.3 never opens the subdirectory), the records of the
    pulls in `/var/lib/tacctl` (`devices-config.json`, `device-config/`:
    derived, never snapshotted; `device config forget --all` before the rollback
    deletes them), `store.yaml` and the rendered backend files, and re-renders
    and restarts nothing. `--hosts` is accepted and says no host needs anything.
    `rollback 0.2.2` is refused with the way there: this rollback, `tacctl
    upgrade --branch 0.2.3`, then 0.2.3's own `rollback 0.2.2` (so the 0.2.2
    conversions, the tier marker, the SNMP credentials directory and the
    `--hosts` sync of the engineers' sudo are that release's tool). The snapshot
    holds the 0.2.5 form: restore it with 0.2.5, not with 0.2.3. Rolling back,
    then: dry run `tacctl rollback 0.2.3`, `tacctl rollback 0.2.3 --apply
    --yes`, `tacctl upgrade --branch 0.2.3`; until the install, a command that
    writes the console's settings, a device's SNMP settings or `config devices`
    writes the 0.2.5 form again, and a second `--apply` converts it. (The real
    0.2.3 release, built from its tag, is run against the state before and after
    in the test suite.)

17. **Test builds only: `tacctl _fake-device` and two knobs.** A `-tags
    testknobs` build (`make build`) has a hidden verb that runs the fake device
    of `internal/devssh/fakedev` on loopback, and `TACCTL_TEST_DEVICE_DIAL` (a
    loopback `host:port` every device is dialled at) and
    `TACCTL_TEST_DEVICE_PASSWORD` (the password a pull logs in with); the bats
    files of the device configuration verbs run against them. The installed
    binary has neither the verb, the fake device nor the variables' names.

18. **A device's own SNMP credentials count only while the device has an `snmp:`
    map.** The map gates the file `snmp/devices/<name>.yaml`: a file with no map
    beside it (what a rollback to 0.2.3 leaves, or a stray) is ignored by the
    lookups, the walkthroughs, `device show`, `device check`, the pull's
    expected configuration and `scope snmp show`, and is not parsed. `device show`
    and `device snmp <name> show` say once that it is present and ignored, with
    `clear` as the way out; giving the device settings brings it into force
    again and the verb says so, and `community` and `v3-user` replace it
    instead of carrying its other half. A device that has a v3 user in an ignored
    file under a v2c scope is therefore read with the scope's settings, not with
    its own credentials under the scope's version.

19. **`tacctl uninstall` removes the device records of `/var/lib/tacctl`.** The
    seen cache (`devices-seen.json`), the records of the configuration pulls
    (`devices-config.json`, `device-config/`) and their lock files go with the
    rest, so the directory itself is removed when nothing of anyone else's is in
    it; they held excerpts of each device's configuration (secret values elided).

20. **The Junos walkthrough writes the management filter's deny terms as plain
    `set` statements.** The terms that log and drop (`deny-mgmt`, and
    `deny-snmp` under SNMPv3) were printed as `then { log; discard; }`, which
    is the brace form of a hierarchy, not a `set` line a device takes. They are
    now `set firewall family inet filter <name> term deny-mgmt then log` and
    `... then discard` (and the same for `deny-snmp`). The pull's expected
    configuration is built from the same lines.

21. **A `legacy-ssh` device also gets the CBC ciphers old IOS offers.** Old IOS
    (12.4) offers only `aes128-cbc`, `aes192-cbc`, `aes256-cbc` and `3des-cbc`,
    which neither OpenSSH nor the built-in client has by default, so `tacctl
    ssh` and a pull failed with `no matching cipher found` after the key
    exchange and the host key had been accepted. `legacy-ssh` now appends
    `Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc` to the options of
    `tacctl ssh` and to the `Host` blocks of `device ssh-config`, and the
    built-in client of the device reader appends `aes128-cbc` and `3des-cbc`
    (the CBC ciphers it implements) to its own list. The strong ciphers stay
    first, so a modern device still negotiates them.

22. **`device add` and the host-key re-scans read the key of a `legacy-ssh`
    device with the built-in client.** OpenSSH 9's `ssh-keyscan` cannot do the
    `diffie-hellman-group1-sha1` key exchange or the CBC ciphers an old IOS
    unit offers, so it printed no key and `device add --legacy-ssh` was
    refused (`No ssh host key could be read`) until `--no-host-key` or `device
    hostkey <name> set SHA256:<fp>` was used. When `ssh-keyscan` reads no key
    from a `legacy-ssh` device, tacctl now tries its own ssh client, which
    negotiates the legacy algorithms and stops at the host key, before
    authentication: no password is ever sent. It asks for each key type the
    device offers and pins them like `ssh-keyscan`'s, with the same `SHA256:`
    fingerprints. It applies to `device add`, `device hostkey <name> accept`,
    the re-scans of `device scan` and `device check`, and the mismatch report of
    `tacctl ssh`. The refusal still appears when both reads fail, and now says
    so.

23. **A pull of a legacy IOS router compares what IOS stores with what was
    typed.** Read from a lab router (IOS 12.4(15)SW), `show running-config`
    prints the typed lines of tacctl's configuration in forms the first
    comparison listed as differences. The `privilege exec level N <words>` line
    IOS stores for the words it knows, when it does not know the last ones
    (`privilege exec all level 7 monitor capture` is stored as `privilege exec
    level 7 monitor`: the image has no `capture`), is no longer an extra line
    of `roles`, and `snmp-server queue-length 100`, which the image prints
    beside the first community, is no longer an extra line of `snmp` when
    tacctl renders a community. A line of another level or mode, a different
    queue length and a device-side `all` are still extra, and the command the
    image did not store (`monitor capture`) is still missing, so `roles` of
    such a device stays `differs`.

24. **The Cisco comparison reads how the console and VTY lines log in, and
    whether the device has an `enable` secret.** The `aaa` section of a Cisco
    device now holds the login method of `line con 0` and of every `line vty`
    range, which the walkthrough prints as `login authentication default`
    (the rendered `aaa` of every Cisco variant, IOS-XE, IOS 12.x and RADIUS,
    ends with those lines). A router whose VTY lines still say `login local`
    shows `+ line vty 0 4 > login local` and `- line vty 0 15 > login
    authentication default`. IOS does not print `login authentication
    default` under a line (the lab router, IOS 12.4(15), has `aaa new-model`
    on and only the access class under its VTY lines), so with `aaa new-model`
    on the device a line that has no `login` statement counts as `login
    authentication default`, as does one that prints it; a rendered `line vty
    0 15` is satisfied when the device's ranges (`line vty 0 4`, `line vty 5
    15`) with that method cover it, and the ranges that are in order are not
    listed. A router without `aaa new-model` has no method on a line with no
    `login` statement, and one that has nothing of AAA but `login local` on
    its lines is `missing`, the lines listed all the same. The extraction also
    records whether the device sets an `enable` secret or password for level
    15 (by presence, never the value, as one statement of `aaa` in the
    sections file), and a device with none gets one note under `aaa` when the
    rendering turns AAA on: with the server unreachable a local user of
    privilege 15 is then the only way to level 15. A record made by an older
    tacctl says nothing about the lines or the secret: it is not compared on
    the lines (a note says so) and gets no note about the secret until the
    next pull. A rendered `privilege exec [all] level N ...` line that the
    device stores shortened (`monitor capture` as `monitor`) stays missing,
    now with a note that names the line the device holds instead; it is not
    read as equal, since a device on which the line was removed and its
    parent left looks the same.

25. **A Cisco device's configuration syntax is a setting of its own:
    `tacctl device config-syntax <name> [auto|ios12|modern]`.** Two lab
    devices that need `legacy-ssh` (IOSv 15.6, CSR1000v IOS-XE 16.7) speak the
    modern `tacacs server NAME` syntax, but the comparison rendered the IOS 12.x
    syntax for every device with the flag, so `device config pull --diff` read
    both as `aaa differs`, while `device config show` printed the modern syntax;
    one flag carried two facts. The syntax is now a per-device fact, written to
    `devices.yaml` as `config_syntax: ios12|modern` only when set (`auto`, the
    default, is the absence of the key). The verb prints the setting with no
    word, and is an Engineer verb for the devices of the engineer's own scopes
    (sudoers `device config-syntax *`, the tier tables and the completion
    lists); it refuses a device that is not a Cisco device. `device add
    --config-syntax auto|ios12|modern` sets it on registering (with `--vendor
    cisco`). `device show` has a `Config syntax` row for a Cisco device
    (`auto (modern, from the pull of 2026-10-10)`, `ios12`; the resolution is
    part of the configuration state the read-only tier is not shown), and
    `device show --json`, `device list --json` and `device export` carry
    `config_syntax` (and, for `show` and `list`, `syntax` and `syntax_source`).
    `device import` of the registry's YAML carries the key; a CSV row, and a
    YAML file that has none (a registry exported by an earlier tacctl), say
    nothing of it, so a merge keeps the registered one. One resolution decides
    the syntax for the comparison (`device config pull`, `diff` and `list`) and
    for the walkthroughs (`device config show`, and `config cisco --name` of a
    registered device): the explicit `ios12` or `modern`, else the syntax the
    last pull derived from the device's version line, else (walkthrough only)
    the modern syntax with one line, `# syntax: modern (no pull yet; set
    'tacctl device config-syntax <name> ios12' for IOS 12.x, or pull the device
    once)`, after the data block of `device config show` and on standard error
    of `config cisco --name`. `--legacy` of `config cisco` and `device config
    show` stays an explicit IOS 12.x override for that run. A scope served over
    RADIUS has one syntax, as before. The setting is a Cisco setting
    everywhere: a registry file, an import and a save refuse `config_syntax` on
    a device of another vendor, and `device vendor <name> <other>` removes the
    setting and says so. A setting that contradicts the image the last pull
    read (`modern` on a device whose pull read `Version 12.4`: the lock-out
    direction) is not refused (the setting wins) and is no longer silent:
    `device config pull` ends the device's line with `warning: config-syntax is
    modern but the device says IOS 12.4(15)T14 (ios12 syntax)` and `--json`
    carries `syntax_conflict`, `image_syntax` and `os`; `device show` and
    `device config-syntax <name>` say `modern (the pull of 2026-10-10 read IOS
    12.4(15)T14, which is ios12 syntax, not modern: check the setting)`
    (`syntax_conflict` and `image_syntax` in `--json`); `device config list`
    names it in the DETAIL column and `--json`; the walkthrough prints one
    `# warning:` line; and `device config-syntax <name> <word>` says it when
    the setting is made. For a device that was pulled by a build that kept no
    image line, `device config show` says `the last pull holds no image line:
    run device config pull <name>` instead of `no pull yet`.

26. **`legacy-ssh` is the ssh algorithms and nothing else.** The flag adds the
    SHA-1 key exchange, the CBC ciphers and `ssh-rsa` to the ssh login, the
    host-key scan and `tacctl ssh`; it no longer decides which syntax a
    device is rendered or compared in (item 25). The help of `device
    legacy-ssh` and `device add --legacy-ssh`, the README and the manual page
    no longer say "old IOS" or "rendering" for it, and the hint a failed
    handshake prints names the algorithms.

27. **`device config pull` of a Cisco device records the image and the syntax
    it says.** The Cisco read gains `show version | include Version` after
    `terminal length 0` and before `show running-config`; the first line that
    names the image (`Cisco IOS Software, ... Version 15.6(2)T`, `Cisco IOS XE
    Software, Version 16.07.01`) is kept on the record as `os`, and the syntax
    derived from it as `syntax`: `Version 12.` is `ios12`; `Version 15.2` to
    `15.9`, `16.`, `17.` and `IOS-XE` or `IOS XE` are `modern`; **any other
    line has no syntax and is never guessed modern**: IOS 11.x, IOS 15.0 and
    15.1 (the `tacacs server NAME` syntax is believed to start at 15.2, which
    is not verified for those, so they take the setting), an ASA registered as
    cisco and IOS XR. The loader's `ROM:` and `BOOTLDR:` lines name no image
    and are ignored, so a device that answers only those has no version line.
    The comparison of the pull is made in the syntax the device says now unless
    the setting says otherwise (an upgraded device is not compared in the
    syntax it had), and `pull --json` carries `syntax` and `os`. A device
    that answers no image line, or one that maps to no syntax, is not an error
    of the read; if it has no setting (and, for no line at all, its record has
    no syntax either), the pull is refused with `tacctl device config-syntax
    <name> ios12|modern`, and nothing is recorded: the pull's own output is
    where the reason is, and `device config list` is unchanged. Under a
    setting the pull is compared as set and a record that read no line keeps
    no image.

28. **A Cisco device whose syntax is unknown is `pull`, not guessed either
    way.** Nothing in the registry is rewritten by the upgrade, and a record
    made before item 27 (by a build that did not read the version line) has no
    version line: a Cisco device whose setting is `auto`
    and whose last good pull recorded no syntax is `needs pull (syntax
    unknown)` in `device config list`, `pull` in its state column and in the
    CONFIG column of `device list`, and `--stale` selects it (so does `device
    config pull --stale`). `device config diff` of it says `needs pull
    (syntax unknown)`. One `tacctl device config pull --vendor cisco` after the
    upgrade makes every such device known; an operator who knows a device sets
    `ios12` or `modern` and compares it without that pull (the 12.4 router is
    one `device config-syntax <name> ios12`). A record whose version line maps
    to no syntax is in the same state. A device of a RADIUS scope is never in
    this state.

29. **`tacctl rollback` removes the `config_syntax` key.** A release before
    0.2.5 refuses a `devices.yaml` with a device key it does not know
    (`device 'x': unknown key 'config_syntax'`), so the rollback plan lists
    each device that has one under the devices step, warns that the older
    release compares a `legacy-ssh` Cisco device as IOS 12.x again, and
    `--apply` removes the keys in the one write that removes the SNMP maps,
    after the snapshot. The records' `os` and `syntax` fields stay: the older
    release ignores them.

30. **`config cisco` and `device config show` print the standard Cisco block,
    and the managed `aaa` section is that block.** One set of lines, in one
    order, for every Cisco device (the three templates `cisco`,
    `cisco-legacy` and `cisco-radius`, rewritten, and the managed sections
    built from the same builders): `aaa new-model` first (nothing under
    `aaa` exists on IOS until it is set, so a group and its `server` leaf
    typed before it are rejected); the server block and its group;
    `ip tacacs source-interface <interface>` when the scope sets one (item
    33); `aaa authentication login default <methods>` and
    `aaa authentication login CONSOLE local`; `aaa authorization exec default
    <methods>`; `aaa authentication enable default group <G> enable`;
    `aaa accounting exec ...` and `aaa accounting commands <level> ...` per
    level in use; `aaa session-id common`; the `privilege exec level` lines;
    SNMP; the VTY access list; the NETCONF step (commented); `line con 0` with
    `login authentication CONSOLE` and `line vty 0 15` with `login
    authentication default`. The command authorization (`aaa authorization
    commands <level> ...` per level in use and `aaa authorization
    config-commands`) is a Step 2 of its own, after a check: the session
    that pastes is a local user the server does not know, and a server that
    answers `fail` for such a name is final and never falls through to
    `local`, so a device whose TACACS+ path is not proven could end with no
    session able to run a command. The walkthrough says to open a new
    session with your own account, run `show privilege`, and only then type
    Step 2. From `aaa new-model` until the login lists are typed a new
    TACACS+ login would fail (a local user still gets in): the walkthrough
    says to paste the block in one go from a session that stays open. RADIUS gets the same where RADIUS has it (no command
    authorization; `ip radius source-interface`); its `aaa authentication
    enable default group <G> enable` is not rendered or compared (item 31).
    `--legacy` (the IOS 12.x syntax) differs from the modern output in the
    server block (the global `tacacs-server host ... single-connection
    timeout 5 key ...` line and `server <ip>` under the group), the local
    enable secret line (`enable secret <PASSWORD>`, not `enable
    algorithm-type scrypt secret <PASSWORD>`), the hashes of the break-glass
    accounts (type 5, not type 9), the NETCONF step (a comment: IOS 12.x has
    none) and the Type 6 note (not available on 12.x); the `aaa` lines, the
    `privilege exec level` lines, SNMP and the access list are the same.
    Everything the walkthrough pastes is ASCII (the remark of the access list
    and the privilege headings had a dash that was not).

31. **The console has a login list of its own, `CONSOLE`, and `enable` asks
    the server first.** `aaa authentication login CONSOLE local` and
    `login authentication CONSOLE` under `line con 0`: a local user can
    always log in on the console, since the `default` list asks the server
    first and a reject from the server does not fall through to local. With
    the server up that user lands at privilege 1: the standard does not set
    `aaa authorization console` and must not (it would put the console under
    the `default` lists, server first, and defeat `CONSOLE`; the walkthrough
    says so where it used to suggest uncommenting it), and `enable` asks the
    server first, which refuses a name it does not know and does not fall
    through, so the local console is a way to privilege 15 only while no
    server answers. `aaa authentication enable default group <G> enable`
    makes `enable` ask the server first: a TACACS+ user lands at the level
    the server's `priv-lvl` gives, so nobody types `enable` while the server
    is up (an operator who does is refused by the server, by design: levels
    come from groups, not from a shared password), and only when no server
    answers does the keyword fall through to the local enable secret. There
    is no enable password in the login path. For RADIUS what a server answers
    to IOS's enable request is not verified: with a reachable server that
    does not answer enable requests positively `enable` fails, and the local
    enable secret is used only when no server answers, so the RADIUS
    walkthrough carries the line commented out with that note and neither
    renders nor compares it (a device that has it is not told it is extra).
    The comparison reads the console's leaf as any other: a console that
    prints no `login authentication` leaf is on the default list, which is
    not `CONSOLE`, so it shows `- line con 0 > login authentication CONSOLE`
    and `+ line con 0 > login authentication default` (the vty lines on the
    default list with no leaf stay what they were).

32. **`aaa session-id common` is rendered and compared.** It was only
    tolerated (never an extra, never missing); it is now a statement of the
    `aaa` section like the others, and where a rendering has none (an
    operator's own template, an old record) a device's line is still no
    extra.

33. **`tacctl config cisco source-interface <scope> <interface>|none`
    sets the interface a scope's Cisco devices take their server requests'
    source address from.** Stored as `cisco.source_interface.<scope>` in
    `tacctl.yaml` (the full interface name as IOS prints it, with its capitals:
    `Loopback0`, `GigabitEthernet0/0/1`, `TenGigabitEthernet`,
    `FortyGigabitEthernet`, `FastEthernet`, `Ethernet`, `Serial`, `Vlan`,
    `Port-channel`, `Tunnel`, `BVI`, `Management` and the other long type
    names the verb's help lists; an abbreviation such as `lo0` or `gi0/1` is
    refused, because IOS stores the long form and the device would compare
    different for ever; checked by the schema; unset by default; moved by
    `scope rename`, dropped with the scope, removed by `rollback 0.2.3`),
    rendered as `ip tacacs source-interface <interface>` (`ip radius
    source-interface` for RADIUS), compared like any statement, and listed
    by `config show` when a scope sets one. Without arguments the verb lists
    every scope's setting, with a scope it shows it; setting or unsetting is
    the superuser's, an engineer reads their own scopes' (the tier gate sees
    `config cisco`, which an engineer may run for the walkthrough, so the
    verb decides). **Unset, nothing is rendered or compared** (never a
    placeholder in a statement): the walkthrough prints the line commented
    with the command, and a source interface a device already has is left
    alone, not an extra.

34. **The names are the ones tacctl has always rendered; nothing is renamed
    and nothing migrates.** The server block `TACACS`, its group
    `TACACS-GROUP` (`scope tacacs-group` sets another), `VTY-ACL`,
    `TACCTL-SNMP`; the one new name is the console's list `CONSOLE`. A device
    configured by an earlier walkthrough needs no rename. The forms it may
    still carry (a global `tacacs-server host` on a modern image, a
    `radius-server host` beside a `radius server` block, a server group of
    another name) are listed by `device config pull --diff` and `device
    config diff` as extras (`+` lines), never as satisfied lines, and the
    standard's lines as missing (`-` lines); the walkthrough removes none of
    them (`device config plan` replaces or removes them, items 39 and 50).
    The README gives the steps to replace an old `tacacs-server host` entry
    from the console (the old entry out, the named block in, each group
    that held its address pointed at the named block, then a check): the
    groups keep their names, so the method lists that name them keep
    resolving (when no group holds the old address, because the lists use
    `group tacacs+`, the standard group is created and the lists keep using
    `group tacacs+`), and with command authorization on a TACACS+ session
    must not be the one that removes the entry. A device that also has
    `aaa authorization console` cannot take the four steps as they are (the
    group has no server after the old entry goes, command authorization
    falls to `local`, and a TACACS+ user is not in the local database): the
    README and the manual page put a step 0 first, `no aaa authorization
    console`, typed while the TACACS+ user's commands still pass (the
    standard never sets it and it is not put back).

35. **The walkthrough starts with Step 0, a commented hardening checklist and
    the local enable secret.** `hostname`, `ip domain name`, `no ip domain
    lookup`, `service password-encryption`, `service timestamps debug|log
    datetime msec localtime`, `no service pad`, `no ip source-route`, `no ip
    http server`, `no ip http secure-server`, `ip ssh version 2`, `ip ssh
    time-out 60`, `ip ssh authentication-retries 3`, `transport input ssh`,
    `exec-timeout` and `logging synchronous` on the lines, then `no enable
    password` and `enable algorithm-type scrypt secret <PASSWORD>` (`enable
    secret <PASSWORD>` for IOS 12.x), followed by the scope's break-glass
    accounts, which moved there from the end so that the local user exists
    before AAA is turned on. Everything in it is comments: site policy, never
    compared, never part of the managed sections.

36. **A Cisco device configured from an earlier walkthrough.** It reads as
    missing the lines of items 30 and 31 and, for its console, as `login
    authentication default` where the standard has `CONSOLE`; nothing is
    rewritten by the upgrade and a pull of the device shows exactly that. A
    record pulled before this release holds no `aaa session-id common` in its
    `aaa` section (it was not read then), so it shows as missing until the
    next pull. The break-glass step of the walkthrough is now Step 0 and says
    the CONSOLE list takes the same accounts. `rollback 0.2.3` removes the
    `cisco.source_interface.<scope>` keys (a 0.2.3 binary refuses a key it does
    not know).

37. **`tacctl device config plan` prints what to paste to make a device match
    what tacctl renders.** Per device, from the last pull: a box naming the
    device, the irregularity report in plain words, ONE region between `PASTE
    FROM HERE` and `PASTE TO HERE`, the check and the one line to type
    yourself afterwards, and the back-out as comments. Nothing is written to a
    device, and nothing is read from one unless `--pull` says so (it is the
    pull of `device config diff --pull`, with the pull's options; its progress
    goes to standard error). The devices are named (`<name>[,<name>...]`) or
    selected with `--all`, `--scope`, `--vendor` and `--stale`, as for `pull`
    and `diff`; `--section aaa,roles,mgmt-acl,snmp` limits the plan (the
    report still names the others; `netconf` and `breakglass` are never
    planned and are a wrong argument). The report has one numbered item per
    finding of the comparison (missing, different, out of order, extra, a
    secret not visible, not plannable for this login), its section, the
    statement in words with the line (a secret's value elided), its severity
    (`ACCESS`, `MONITORING`, `COSMETIC`) and what the paste does about it
    (`Fixed by region line 3`, `Left alone`, `Not fixable by this login`).
    The region holds only statements the device takes as they stand, the
    wrapper lines and one label comment per section; the report, the check,
    the follow-up and the back-out are comment lines outside it. A device that
    was never pulled, was pulled more than `stale-days` ago, whose last pull
    failed, whose Cisco syntax is not known (`needs pull`), a WTI unit, or one
    whose plan has nothing to paste because a section was refused (a
    statement a Junos group applies, the lock-out guards of the Cisco `aaa`
    unit) cannot be planned: exit 1, one line on standard error and, with
    several devices, the cover page. Exit status 0 (the outputs were made, a
    consistent device included), 1, 2 (wrong arguments; with `--exit-code` also
    a device that needs a change and none that could not be planned), 130.
    Every device is logged (`auth.info device config plan user= device=
    status= sections= converge= secrets= out=`, never a value).

38. **A plan is safe when pasted whole, and its follow-up is never in it.** On
    Junos the region is `configure private`, the statements, `show | compare
    | no-more`, `commit check` and the confirmed commit `commit confirmed N
    comment "tacctl plan <device> <time> by <user>"`: without the one word
    `commit`, typed by hand after the check, the switch undoes the paste by
    itself in N minutes. A `configure private` that another session's
    uncommitted work refuses leaves every later line an unknown command, and
    the report says so. On IOS the region is `configure terminal`, the lines
    and `end`: the change is live at `end` and nothing rolls it back by itself
    (the report says so twice and asks for a second privilege-15 session until
    the end); there is no revert timer, because on IOS 15.x it reverts only
    while the session that armed it stays open, which is not the case that
    matters, a paste that cuts the technician's own session. `write memory`
    is typed by hand after the check. The region never holds a plain
    `commit`, `exit`, `rollback`, `write memory`, `configure confirm`, `copy`,
    `delete /force` or `reload`, nor `breakglass`, `netconf`, the application
    of the management filter on `lo0`, the `access-class` binding, `system
    root-authentication`, `system services ssh`, groups, `username`, `enable
    secret` or a `line` header; every region is checked to be printable ASCII
    and of an owned shape before it is printed. **`tacctl config devices
    confirm-timeout [<minutes>]`** sets N (1-60, default 5; the key
    `device.config.confirm_timeout` of `tacctl.yaml`, which `rollback`
    removes).

39. **`--converge` adds a cleanup region for the extras.** A statement in a
    standard hierarchy that the standard does not have is reported with its
    severity and the exact line that removes it, and left alone by the plan's
    region. `--converge` makes the region that removes the old servers and the
    like, between `CLEANUP FROM HERE` and `CLEANUP TO HERE`, for a device that
    has nothing else to paste (item 46): on IOS another `tacacs server` block
    or `tacacs-server host` line of the scope's protocol, an old `aaa group
    server` (its entries first, the group before the server it names), another
    `snmp-server community`; on Junos another `system tacplus-server` (a
    `system radius-server` on a RADIUS scope: only the scope's own protocol,
    item 53), another `snmp community`, the entries of another `snmp
    client-list`, a login class no user uses. Never a login, a line, the enable
    secret, a method list, another ACL, the other protocol's servers and
    groups, a server or group that a statement which stays names (item 47);
    never a line that holds the address given with `--from` (the address you
    are logged in from), and without `--from` no client-list entry; the whole
    cleanup is refused while the standard's server is missing and the plan does
    not put it there; a section the pull's login could not see completely is
    not cleaned. The cleanup ends as the plan does (`commit confirmed`, or
    `end`), has its own follow-up, and each item of the report says which
    cleanup line removes it.

40. **`--backout` prints the back-out region alone.** From the last pull: the
    statements that put back what the pull showed, for the sections the plan
    changed, between `BACK-OUT FROM HERE` and `BACK-OUT TO HERE`, with the
    same wrapper as the plan's region. On IOS the `no` lines in reverse
    order, with the console and VTY login leaves typed again and never a `no
    line`; a secret tacctl does not hold is a comment that says to type it
    again. A pull made after the paste replaces what the back-out is computed
    from: the plan keeps its back-out beside the record, and `--backout` prints
    that one then (item 48); `--out-dir` also writes it beside the plan, at
    plan time, as `<name>.backout.txt`.

41. **`--plain`, `--json`, `--out`, `--out-dir`, `--force` and the cover
    page.** `--plain` is the statements of one device, no wrapper line, no
    comment, no banner (for `load set <file>` on Junos; with `--converge` a
    device that has a cleanup makes two files, `--out` and
    `<name>.cleanup.set`); `--plain` of several devices
    needs `--out-dir`, and `--plain --no-secrets` is refused. `--json` is an
    array with one object per device (`name`, `address`, `scope`, `vendor`,
    `based_on`, `status` `consistent`, `needs-change`, `left-alone` or
    `cannot-plan`, `reason`, `irregularities`, `region`, `after`, `backout`,
    `extras`, `skipped`, `withheld`, `warnings`, `confirm_timeout`, and with
    `--converge` `cleanup`, `cleanup_after`, `cleanup_deferred`,
    `cleanup_refused`, `cleanup_left`); a secret's value is never in it. `--out <file>` writes one
    device's output; `--out-dir <dir>` one file per device (`<name>.txt`,
    `.set` with `--plain`, `.json` with `--json`), each plan's
    `<name>.backout.txt` and, for several devices, `COVER.txt`. The files are
    0600 in a 0700 directory (an existing directory open to others is
    refused), written as the user who ran sudo (the verb runs as root, and a
    path a lower tier names is never written with root's rights), and an
    existing file is refused, all of them before any is written, unless
    `--force`. Several devices print the cover page first: one line per
    device (`consistent`, `needs change: 2 irregularities fixed by the paste,
    1 left (1 ACCESS), 1 extra`, `NOT consistent, nothing to paste`, `cannot
    be planned: <why>`) and the totals, then the outputs separated by a rule.

42. **A plan types a secret only where the device lacks it.** A server key or
    community the device lacks is typed in its line, and the output says so:
    `THIS OUTPUT HOLDS THE TACACS+ KEY OF SCOPE lab` is the first line of the
    report and is repeated on standard error, so a redirected output carries
    it. A secret the device has, or one the pull's login could not see, is
    neither printed nor changed unless `--secrets`, which types every secret
    statement of the planned sections again (the way to rotate a key).
    `--no-secrets` leaves each as a comment line, `# VALUE NEEDED, then remove
    this mark: ...`, so a paste as it stands cannot set the literal
    `<SECRET>`. The values are the ones `device config show` prints for the
    same caller; an engineer's print logs `secret-read`.

43. **A Cisco plan follows the standard block, and holds command
    authorization back until the server is proven.** The region is the
    standard's order: `aaa new-model`, the server block or host line, the
    group, the method lists with `aaa authorization exec` directly after the
    login list, accounting, `roles`, `snmp`, `mgmt-acl`, then the console and
    VTY login leaves. The `aaa authorization commands <level>` and
    `config-commands` lines are in the paste only when the pulled
    configuration already uses the scope's server (its address in a server
    block or host line and a login or exec list that names the group);
    otherwise the report says `command authorization is not in this paste: log
    in on a new session with your own account and check 'show privilege', then
    plan again; it is the one group of lines left`, and the first plan puts
    everything else (once the commands list names the server every further
    command of the pasting session and of its back-out is asked of it, and
    the server answers FAIL for a user it does not know and never falls
    through). A device that has no local user at privilege 15 and no `aaa
    new-model` is refused for `aaa`. The syntax is the one resolution of
    `device config-syntax` and the pull's version line (item 25), never the
    ssh flag. The unset `cisco.source_interface.<scope>` is a warning of the
    report, never a line. The report says `Checked on a device: IOS 12.4(15) (a
    7200 emulator), IOS 15.6(2)T and IOS-XE 16.7.1; other trains are written
    from the references`.

44. **Who may plan, and what a login's class cannot commit.** `device config
    plan` is an Engineer verb for the devices of the engineer's own scopes (the
    tier tables, the completion lists and the sudoers rule `device config plan
    *`; a superuser sees all; an operator is refused). The Junos login class of
    the caller's group, as the rendering gives it, decides what is planned: a
    section it cannot commit (for `EN-CLASS`: the server, accounting, `login`,
    `snmp`) is not in the region and the report says `Not fixable by this
    login: EN-CLASS cannot change 'system tacplus-server' (ask a superuser)`,
    in one line. `plan --pull` shares the pull's password handling, so the
    shell's and the console's password cache serve it too (the
    `TACCTL_ASKPASS` alias names it).

45. **A Junos pull also reads the plain view.** After the inheritance view,
    the same session reads `show configuration | display set` (best effort: a
    device that does not answer it is still pulled) and keeps it, in the form
    of the sections file, as `/var/lib/tacctl/device-config/<name>.plain`
    (0600, stamped with the time of the pull it belongs to, so a view of
    another pull is ignored; `device config forget` and `device rename` carry
    it). The plan
    compares the two to tell a statement of the device's own from one a group
    supplies: a statement that a group applies is never changed, its section is
    refused. A record without a plain view says so in the report (`pull the
    device again to read it`).

46. **A device with something to paste gets no cleanup beside it.** A
    technician who copies a whole output runs every region in it: the old
    server would go in the paste that adds the new one, and on Junos the second
    `commit check` would confirm the first region's pending `commit confirmed`
    unverified. `--converge` therefore makes the cleanup region only for a
    device whose first region is empty (the plan after the paste and the
    verifying pull, `tacctl device config pull <name> --diff`); the cleanup is
    then the whole output, between `CLEANUP FROM HERE` and `CLEANUP TO HERE`
    (never the first region's `PASTE TO HERE`). A device with a first region
    gets that region and one line in the report: `cleanup comes after this
    region is pasted and verified: pull the device, then plan --converge
    again` (`cleanup_deferred` in `--json`); `--plain --converge` makes the
    cleanup file only for a device that has one.

47. **The cleanup never removes what a statement that stays names.** An IOS
    cleanup removes only the scope's own protocol's servers and groups (a
    TACACS+ scope never touches `radius server`, `radius-server host` or `aaa
    group server radius`, which may serve 802.1X or another list; a RADIUS
    scope never touches TACACS+); never a group that an `aaa ... group <name>`
    line which stays names, nor the servers that group names (the report says
    which statement names it); no server at all while a staying list uses
    every server of the protocol (`group tacacs+`, `group radius`); and no
    named `aaa authorization commands` list, because the pull does not say
    which line uses a named list: it is left, with its `no` line in the report
    to type when you know it is not in use. The order is the group entries,
    then the groups, then the servers, so an entry is gone before its group
    and a group before the server it names, and a RADIUS group's `server name
    X` names a RADIUS block.

48. **A plan keeps its back-out, and `--backout` prints it after the check
    pull.** The check the after-steps ask for is `device config pull <name>
    --diff`, and that pull is the new baseline: a back-out computed from it
    would be "nothing to back out". Every plan that has changes now saves its
    back-out beside the device's record (`/var/lib/tacctl/device-config/<name>.backout`,
    0600, stamped with the pull it was computed from, carried by `device config
    forget` and `device rename`): the text the plan printed, with a line that
    holds a secret's value turned into a note to type it with its own value.
    `plan <name> --backout` prints the kept one, with a first comment line
    that says which plan and pull it undoes (the latest plan with changes
    replaces it, item 51); with none kept it computes it from the pull, and
    with no plan to undo it says `nothing to back out: no plan was made from an
    earlier pull of <name>` (exit 0). `--backout --pull` is refused (exit 2): a
    pull replaces the picture a back-out is computed from.

49. **The files of a plan are named and checked more strictly.** The name of a
    device's cleanup file (`<name>.cleanup.set`) is reserved in a run, so the
    plain file of a device called `<name>.cleanup` is not the same file and
    `--force` cannot let one replace the other; `COVER.txt` is reserved only
    when a cover is written; `--plain --out` of a device that cannot be planned
    writes no file, as `--out-dir` already did, and says so on standard error;
    the `out=` of the audit line is quoted when a path holds a space. Writing
    as the user who ran sudo proves each change of the thread's file-system
    identity (a refused change is an error, never a write as root), and a
    directory that only a supplementary group of the user may write is
    refused. A plan reads the record, its sections and its plain view under
    the store's lock, so a pull running at the same time cannot mix two pulls.

50. **A server entry of another name at the standard's address is replaced,
    in an order that keeps the session.** IOS silently refuses a second
    server entry with the same address and key, so a device that already
    holds the standard's server under another form (a named `tacacs server
    <OTHER>` block, the shape every earlier walkthrough produced, or the
    legacy `tacacs-server host` line on a modern image) could not take
    `tacacs server TACACS` beside it: the plan as first built typed the
    standard block (refused), then `server name TACACS` into the group and
    removed the old entry, and the group named a block that did not exist
    (TACACS+ dead, local fallback only). Now the region (a) takes the
    command-authorization lists that name the group off first, typed while
    the server still answers (`no aaa authorization config-commands`, then
    each `no aaa authorization commands <level> ...`), (b) removes the
    group's `server name <OTHER>` or `server <address>` entry and then the
    old block or `no tacacs-server host`, (c) adds the standard block, the
    group's `server name TACACS` and the rest in the standard's order, and
    (d) types the lists again last. A group of another name that held the old
    entry is pointed at the standard block by its own name, so the method
    lists that name it keep resolving. The back-out is the inverse (the old
    block and entry back, the old key a note to type yourself, the lists
    last) and starts by taking command authorization off. The report says
    which entry is replaced and why. A `radius server <OTHER>` block at the
    standard's address and ports is replaced the same way (RADIUS has no
    command authorization). The refusal with the steps by hand
    (`this device runs the legacy server form with command authorization`)
    remains only for a device that authorizes commands and shows no server in
    use (no login or exec list names a group): nothing then proves that the
    pasting session is a TACACS+ user. On `ios12` the host line is the
    standard and nothing of this applies. The old entry is removed by the
    region only when the plan types the standard block's address or key; a
    block that has both leaves the old one an extra for `--converge`.

51. **The kept back-out is the device's and says what it covers.** It is
    stamped with the pull, the device's address and the sections it undoes.
    A narrower plan from the same pull (`plan <name>` of `aaa` and `snmp`,
    then `plan <name> --section snmp`) no longer replaces it: the narrower one
    would be labelled as undoing the plan of that pull. A later plan with
    changes replaces it and the report says so (`this plan replaces the kept
    back-out of the plan from the pull of <time> (UTC); print it first with
    'tacctl device config plan <name> --backout'`); a plan with changes and no
    line tacctl can type to undo them removes it (an earlier plan's back-out
    would be printed for it) and says so. `--backout` prints the kept one
    whenever one exists, whatever pull it was made from (it is what was
    pasted), with a first comment line that names the sections and the pull;
    it prints it even when the plan itself cannot be made (a stale record, a
    rendering that fails), with one line on standard error; and for a name
    whose address changed since the plan it says `nothing to back out: the
    kept back-out is for another device address` (exit 0). The after-steps
    say it is kept `until the next plan with changes`.

52. **A file of an earlier plan is not left beside a new one.** A plain plan
    after the verifying pull writes `<name>.set` and `<name>.cleanup.set`; when
    the device changed and `--force` wrote the new `<name>.set`, the old
    cleanup file stayed and could be loaded beside the new statements. A
    `--plain` run that writes a device's file now removes that device's cleanup
    file (`<out>.cleanup.set` for `--out`) when it does not write one itself,
    and a text `--out-dir` run removes `<name>.backout.txt` when the plan has
    no back-out to write; each says so on standard error (`Removed <path> (a
    file of an earlier plan that this plan does not make)`). `--plain --converge`
    says on standard error why a device has no cleanup file: the cleanup is
    deferred to after the first region, refused as a whole, or there is
    nothing to remove.

53. **The Junos cleanup follows the scope's protocol.** On a TACACS+ scope it
    removed `system radius-server <X>` too, which may serve accounting or
    another login method; on a RADIUS scope it removed `system tacplus-server`.
    It now removes only other servers of the scope's own protocol, as the IOS
    cleanup does, and keeps one that a statement staying on the device names
    (`system accounting destination <protocol> server <address>`). Items 39
    and 47 read that way, and the order of an IOS cleanup is the group
    entries first, then the groups, then the servers. The README and the
    manual page list `snmp-server community` and `snmp community` among what
    the cleanup removes.

54. **The report agrees with the region it prints, and the Junos cleanup
    asks for the pending commit.** A device with an empty first region, a
    refused section (a management ACL the `--from` address is not permitted
    by) and a cleanup said `CANNOT BE PLANNED ... Nothing is pasted for this
    device` and then printed the cleanup region; it now says the cleanup
    region is the only paste and names the refused section as left alone. The
    check pull of a Junos plan is taken before its `commit`, so a plan made
    from it reads as applied while the `commit confirmed` may still be
    pending: the report of a Junos cleanup and its follow-up now say to check
    that `show system commit` shows no pending `commit confirmed` (type the
    plan's `commit` first).

55. **Smaller corrections of the plan.** A kept back-out turns a line that
    holds a value into a note whether or not its elided form is known. A group
    entry `server 192.0.2.5` names the `radius-server host 192.0.2.5 auth-port
    ... acct-port ...` the device stores, so the cleanup that removes the host
    removes the entry with it and a host a staying entry names stays.
56. **An operator can no longer interrupt service, even intermittently.**
    The rule the shipped `operator` rules and privileges are now written to:
    nothing an operator (or the `readonly` viewer) may run can drop or reset a
    connection, a session or an adjacency, change forwarding, or load a device
    enough to degrade forwarding or management, with any arguments the server
    permits. The engineer is the escalation. Out of the operator's command
    rules (`commands.operator`) and out of `privileges.operator`: `monitor
    capture ...` (the control plane takes the matched packets and `export`
    writes or sends them off the box), and the `clear` forms `counters` (it
    erases the evidence of an escalation; no service impact, but the operator
    reads counters, the engineer resets them), `line <n>` (ends another
    session at once), `ip arp <address>` and `arp-cache <name>` (a
    re-resolution, a brief interruption for the host, a whole interface or
    table with the arguments the device accepts) and `mac address-table
    dynamic ...` (every frame to an unlearned address floods, a port or a
    VLAN with it). The operator has no `clear` or `monitor` rule at all
    afterwards (the catch-all denies them). `ping` and `traceroute` stay, as
    the one-line extended forms with every number inside a bound the rule
    checks (one rule per command, in front of it a deny of the interactive
    forms): `ping [vrf <name>] [ip|ipv6] <host>` and, in any order, `source
    <addr|if>`, `size 1-9999`, `df-bit`, `repeat 1-1000`, `timeout 1-10`,
    `data <hex>`, `validate`; `traceroute [vrf <name>] [ip|ipv6] <host>` and,
    in any order, `source <addr|if>`, `numeric`, `probe 1-10`, `ttl 1-255
    [1-255]`, `timeout 1-10`; `mpls ipv4|pseudowire <target> [<vc-id>]` for
    both. A value past a bound (`repeat 1001`, `repeat 2147483647`, `timeout
    0`, `size 10000`, `probe 11`, `ttl 256`), `sweep` (its one-line syntax is
    not verified here: a lab item; MTU testing is `size` with `df-bit`),
    another keyword and anything after the options are denied. The
    interactive dialog is denied: a bare `ping` or `traceroute`, or a
    protocol keyword with no host (`ping ip`, `ping ipv6`, `ping vrf MGMT
    ip`, `ping mpls`, `ping clns`, `traceroute ip`, ...), makes IOS ask its
    questions (repeat count, timeout, sweep range) at the device, where the
    server neither authorizes nor accounts what is typed, while the one-line
    forms carry the same choices as arguments the rule checks and the
    accounting records. A broadcast or multicast address as the host is a
    residual risk no regex can close; the engineer runs every form,
    unbounded. `privileges.operator` is `undebug all` alone: `exec all:
    ping`, `exec all: traceroute` and `exec all: monitor capture` are gone,
    so on a device the level-1 `ping` and `traceroute` are what a user below
    level 15 runs, and with the server unreachable (the `local` fallback) or
    over RADIUS, which carries no command rules, an operator has IOS's own
    basic `ping` and `traceroute` and nothing beyond them: lowering them would
    hand every form to every user whenever the server does not answer, which
    the user ruled out (the strict side of the trade-off, decided). The `vrf`
    and `mpls` forms, which `exec all:` lowered, are expected to be level 15
    again, the engineer's, however the server rule reads (a lab item);
    whether an image accepts `repeat` or `timeout` at level 1 is not
    something tacctl can change, and the README says so. `undebug all` (it
    only stops a debug, which relieves load) and `terminal` (a session's own
    settings) stay. The invariant is stricter and has no exception left:
    every shipped privilege entry is permitted by the group's rules bare and
    with any arguments its own keywords leave to it (a keyword child with a
    level of its own, `show running-config view full`, keeps it;
    `TestPrivilegesArePermitted`, whose `localFallbackExceptions` is gone).
    The role preset's operator and viewer rules follow the shipped ones, and
    its operator `show` deny gains `tech-support` (the level already stopped
    it). `config cisco` and `device config show` render `privilege exec
    level 1 show running-config` and `privilege exec level 7 undebug all` and
    nothing else; the engineer permits every removed command (rules and level
    15), which `tests/tools/permcheck-baseline.txt` proves live. An operator
    on a WTI unit keeps the `User` level: it can end a console session on a
    port the Default User Access list grants (`/D`), which is the point of
    it, and the README says so. `rollback 0.2.3` leaves the rendered files as
    they are, and the shipped rules of 0.2.3 permit the commands again, so an
    installation on the shipped rules is told by `config validate` of 0.2.3
    that its rendered configuration is out of date until `tacctl config
    render` there brings the permits back.

57. **A Junos operator has no `clear` bit, and the preset's deny sets are
    narrower for it.** `OP-CLASS` is `network trace view view-configuration`
    (no `clear`): the bit reached every `clear` family that needs only it
    (`clear bgp|ospf|isis|... neighbor`, `clear security flow session`,
    `clear arp`, `clear ethernet-switching table`, the counter resets), which
    the preset's deny set could not list within 241 bytes, so this holds with
    no preset, over RADIUS and whatever the server sends. The `config
    juniper` summary says `local: network/trace/view + view-configuration`
    for the operator and `operator bits + clear, reset, ...` for the engineer
    (whose `EN-CLASS` bits are unchanged, `clear` among them; `engineer` may
    run every removed command). The role preset's `deny-commands` follow: the
    operator denies `clear` whole in place of the family list and `monitor
    traffic` whole in place of `monitor traffic ... write-file` (a capture on
    the routing engine, unbounded without a `count`; `monitor start|stop|list`
    and `monitor interface` stay), and the viewer's and the operator's both
    deny `ping ... rapid` and `ping ... interval` (they send at the reply
    rate or at a chosen one; `count`, `size` and the default pace stay).
    The sets are 136, 133 and 219 of 241 bytes (viewer, operator, engineer).
    A device configured from an earlier Step 1 keeps `clear` in `OP-CLASS`
    until Step 1 is pasted again: `device config plan` for a pulled device
    prints `delete system login class OP-CLASS permissions clear`. Stored
    deny sets of the 0.2.3 preset keep working as before until `tacctl group
    reset operator --preset` and `tacctl group reset readonly --preset` bring
    the new ones (item 58 names them). A shipped Junos deny set that applies
    to every install, without the preset, is a mechanism of its own and is
    not part of this change: without the preset (or sets of your own, or
    the RADIUS `Juniper-Deny-Commands` attribute) nothing denies `ping
    ... rapid`, `ping ... interval` or an unbounded `monitor traffic`; the
    bit removal is the protection every install has, and those three are
    denied only where the deny sets are sent. Which bit `test interface
    restart-auto-negotiation` needs is an open lab item.

58. **Moving from 0.2.3's operator rules to this release.** A stored value
    is a choice, so `tacctl upgrade` drops only the one that is not: a
    `privileges.operator`, `commands.operator` or `commands.readonly` in
    `tacctl.yaml` that is exactly what 0.2.3 shipped (`group privilege add`
    seeds the shipped list into the override first, so an installation that
    ever added an entry holds the nine lines) is removed, with an info line
    each, and the shipped values of this release apply, on every install
    whichever backend is enabled (a RADIUS-only one included); the same exact
    match is dropped when `tacquito.yaml` of an installation without a store
    is migrated. Any other stored value is kept, and the upgrade ends with a
    red notice that names each setting with the removed entries
    (`privileges.operator (exec all: ping, clear line)`, `commands.operator
    (clear, monitor, ping, traceroute)`, `commands.readonly (ping,
    traceroute)`, `junos operator deny-commands` for the 0.2.3 preset's
    value) and the command that replaces each: `tacctl group privilege reset
    operator` and `tacctl group commands reset <group>` for a list somebody
    stored (the shipped value), and, for what 0.2.3's `group preset roles`
    stored (its `show` deny and the Junos deny sets, which the shipped
    rules do not carry), `tacctl group reset <group> --preset --only
    commands,junos` (`--only junos` for the Junos set alone), which puts the
    preset's current value back and loses no deny (each takes `--dry-run`).
    `tacctl config validate` prints the same as a warning, `Operator
    policy:`, which does not fail the validation. Devices pasted earlier
    keep their `privilege exec level 7 ...` lines (and, on Junos, `clear`
    in `OP-CLASS`) whatever `tacctl.yaml` holds, so until a device is
    re-pasted its operators keep the old reach when the server does not
    answer, and always over RADIUS. The first upgrade onto this release says
    so, on every install, with the lines to remove (on Cisco `no privilege
    exec all level 7 ping`, `no privilege exec all level 7 traceroute`, `no
    privilege exec all level 7 monitor capture`, `no privilege exec level 7
    clear counters`, `clear line`, `clear ip arp`, `clear arp-cache`, `clear
    mac address-table dynamic`; on Junos `delete system login class
    OP-CLASS permissions clear`) and the way to get exactly the lines a
    device needs: `tacctl device config pull <device>` and `tacctl device
    config plan <device>`, which prints them, parents included, in its
    paste region. It says so once (the marker `operator-policy-noted` in
    `/var/lib/tacctl`, which a fresh install writes at once and `tacctl
    uninstall` removes) and again at each upgrade while a stored setting
    still carries a removed entry. `tacctl group privilege reset operator`
    prints the removal lines only for entries a stored list holds that the
    shipped one does not; for an install on the shipped list it says the
    group is already canonical and prints none.

59. **`group commands seed` writes the shipped rules.** The recovery verb
    wrote a broader legacy set that gave the operator `clear`, `test`,
    `monitor` and `enable`, and `ping` and `traceroute` with any arguments;
    it now writes the shipped rules of the built-in groups (what `group
    commands reset` writes), so it cannot hand an operator what item 56
    removed. Its verb description says so.

60. **A privilege line IOS added for a command that is gone is extra too.**
    `device config pull` and `device config plan` took the `privilege exec
    level N <words>` lines IOS adds for the words leading to a command
    ('privilege exec level 7 clear' for 'privilege exec level 7 clear
    counters') as part of that command even when nothing rendered was left
    beneath them, so a device pasted with a removed command kept the parents
    after the plan's `no` lines and a second plan was needed. A parent is the
    image's own line only while a rendered command is beneath it; otherwise
    it is extra and the plan removes it with the command (whenever a
    rendering is given, a rendered `privilege` line or none).

61. **The privilege lines IOS 15.x leaves behind are the image's own and are
    not reported.** On IOS 15.x and IOS-XE, `no privilege exec level N
    <command>` does not remove the line: the image keeps `privilege exec
    level <the command's own level> <command>` (`level 15 clear counters`,
    `level 15 monitor capture`, `level 1 ping`, and the words leading to
    them: `level 15 clear ip`, `level 15 monitor`, `level 1 clear`, `level 1
    show`). Nobody can remove such a line, so a device that ever had one
    removed read `roles differs` forever, `device config pull --diff` showed
    the lines as `+`, and `device config plan` listed them as irregularities
    it could not fix. A line `privilege exec level L <words>` is now the
    image's own, and neither compared nor reported, when `<words>` is one of
    the commands tacctl lowers or has lowered (`ping`, `traceroute`, `monitor
    capture`, `clear counters`, `clear line`, `clear ip arp`, `clear
    arp-cache`, `clear mac address-table dynamic`, `undebug all`, `show
    running-config`, and the words leading to them), `L` is that command's
    own level, it has no `all`, and the rendering has no line for that
    command. A line at any other level is still an extra, a rendered line the
    device lacks is still missing, and the back-out's comment about the
    lines is unchanged.

70. **`tacctl breakglass hold <device> --reason "<text>"` makes the server
    stop answering one device, so its local accounts can be used while the
    server is up; `release <device>` answers it again.** The standard Cisco
    block (items 30 and 31) and the Junos `authentication-order` use a
    device's local accounts only while no server answers it, so the way in
    for a locked-out technician was a cable or a hand-edited firewall on the
    server. A hold is the superuser's, for one registered device, for an
    exceptional case, and is shown until it is released: there is no timer and
    no automatic release, and no whole-scope form. It asks for the device's
    name typed back at a terminal (no `--yes`), says in a paragraph that the
    act is for one device in exceptional circumstances and which local
    accounts (`scope breakglass <scope> list`) are the only way in, and
    prints one report: the record, what was rendered (`192.0.2.0/24 of scope
    'lab' answers as 8 prefixes without 192.0.2.21`), the backends that
    restarted, the way in for the device's vendor (Cisco: ssh as a local
    account, the console's local `CONSOLE` login and `enable` with the local
    secret; Junos: a local `system login user`; WTI: Fallback Local), that its
    accounting goes to a server that does not answer it, `Held now:` with every
    hold that stands and `When done: tacctl breakglass release <device>`. It
    is refused, with nothing changed, for a device that is not registered (an
    enrolled Linux host is not one), has no address, is held already, is at a
    loopback address, an address a listener of either backend binds or the
    recorded address of an enrolled host (the server's own logins come from
    `127.0.0.1`), or that no scope covers (`already unanswered`). `--reason`
    is required, 1 to 256 characters. The record is
    `breakglass_hold.<device>.address|since|by|reason` in `tacctl.yaml` (a
    device name's dots are written `~` in the key), so every snapshot holds
    it and `backup diff` shows it; `release` removes it from the record alone,
    so a device removed from `devices.yaml` by hand is still released.

71. **A hold is carved out at render time; the store is never changed.** Both
    renderers replace every prefix of every scope, and every tagged address of
    `scope devices` for RADIUS, by itself minus the held addresses: a `/24`
    that holds the address becomes the eight prefixes `/25` to `/32` that do
    not, a prefix equal to the address is gone, an IPv6 `/64` is sixty-four
    prefixes, several holes in one prefix are taken out in turn, and a prefix
    that holds none is written as it was. A piece sorts where the prefix it
    came from did (and, in `clients.conf`, falls on the longest stored
    prefix's client), so every address that is not held is answered by the scope
    that answered it before. The read-back of the rendered `tacquito.yaml`
    compares the file with the same carved model, so it keeps passing while a
    hold stands. `tacquito.yaml` and `clients.conf` get a comment block that
    names each held address, its device and the prefixes it was carved from
    (only where something was carved), never the reason. `hold` then `release`
    renders the original bytes, byte for byte; each is one restart of each
    backend whose file changed, and a release that changes nothing (the device
    was uncovered meanwhile: `breakglass list` says `no scope covers it now`)
    restarts nothing. `scope rename`, `scope prefixes` and `scope remove` are
    neither refused nor changed: the record names no scope, the carve-out
    applies to every scope that covers the address.

72. **A held device is shown as held wherever it is shown.** `breakglass list
    [--json]` (device, address, scope, since, how long, by whom, why);
    `status` (`Break-glass:        none held`, or one red line per hold);
    `device show` (a `Break-glass` row: `HELD since 2026-10-10 14:02 (2 h 14
    min) by alice: <reason>; the server does not answer 192.0.2.21`) and `device
    list` (`BREAK-GLASS` in the STATE column and a footer) and `device show
    --json`, `device list --json` and `device check --json` (a `breakglass`
    object with `held`, `address`, `since`, `by` and `reason`); `device check`
    (a note on the Scope row); `device scan` (a refusal of the address reads
    `(break-glass held)` in place of `(no scope)`); `scope routing` (one line
    per hold under the stored rows), `scope show` (`Break-glass held:` under
    the prefixes), `scope list` (`(1 break-glass hold)`) and `scope lookup`
    (`NOT ANSWERED: break-glass held on <device> since ...`, and a note for a
    range that holds a held address); `config validate` (a warning per hold,
    red when the device is not registered). `device list --unconfigured` does
    not list a held device. An engineer sees the holds of the devices of their
    own scopes only.

73. **What a hold changes for other verbs.** `device address` and `device
    remove` (and `device import` that would move or remove it) of a held device
    are refused (`break-glass is held on <name>: release it first`), because
    the hold is on the address the server sees; `device rename` moves the
    record with the device and renders the comment again, restarting nothing.
    `device config pull`, `diff --pull` and `plan --pull` of a held device are
    refused up front, and a batch (`--all`, `--scope`, `--vendor`, `--stale`)
    skips it with that line instead of failing on it, because the device does
    not authenticate your login; `device config plan` of the last pull works,
    puts `BREAK-GLASS HELD on this device since ... by ...: the server does not
    answer it, so the check below ("a NEW ssh session as yourself") cannot pass
    until it is released` before its items and marks the device on the cover
    page (`[break-glass held]`; `breakglass_held` in `--json`). `tacctl ssh` of
    a held device warns and connects. The three after-steps comment lines of a
    plan (`Locked out ... A superuser runs: tacctl breakglass hold <name>
    --reason "..."`, the local login, `... tacctl breakglass release <name>`)
    end every Cisco and Junos region's after-steps, the cleanup's and the
    back-out's, whether or not the device is held, and Step 0 of the Cisco
    walkthrough has one commented line after the accounts: `To use these
    accounts while the server is up: tacctl breakglass hold <device> --reason
    "..." (a superuser); release when done`. `tacctl backup restore` is a
    render like any other: a hold comes back with a snapshot of a
    `tacctl.yaml` that has it and goes with one that lacks it, and the
    restore says which devices are held now and which will be held after
    (before the question, and again at the end) whenever that set changes.

74. **Tiers and the log.** `hold` and `release` are the superuser's (the tier
    table has no row for them, as for every change of what the scopes
    answer); `list` is an engineer row with its sudoers line (`breakglass
    list`, read-only, the devices of the engineer's own scopes). Both verbs
    log `auth.info breakglass hold device=<name> addr=<ip> reason="<text>"
    by=<user>` and `breakglass release device=<name> addr=<ip> held=<duration>
    by=<user>` (the reason is logged: it is where the why outlives the
    release) and take the snapshot every change takes first. `tacctl.yaml`
    carries no credential and the reason never reaches a backend file.

75. **`tacctl rollback` is refused while a hold stands.** In the dry run and
    with `--apply` alike: the older release has no such record, so the device
    would stay unanswered until the older release's first render and then be
    answered without anyone releasing the hold. The refusal names each held
    device with its address, who held it and since when, and
    `tacctl breakglass release <device>`; nothing is changed.
    `breakglass_hold.*` is in the keys a rollback strips when none stands.

76. **The break-glass texts say how to use the local console while the server
    is up.** The README and the manual page already said the console's local
    login and `enable` work only while no server answers; they now add that
    `tacctl breakglass hold <device>` is how to make that happen on purpose for
    one device (a "Holding break-glass" subsection with the procedure per
    vendor, the `enable` design paragraph's last sentence, and the
    `scope breakglass` verb's description: the accounts a hold makes usable).

77. **The hold report says plainly what is carved, and warns when the server
    has not seen that address.** A hold takes out the one address the device
    is registered at (its management address). A device that sends its AAA
    from another address (a Cisco `ip tacacs source-interface`, which
    `cisco.source_interface.<scope>` sets, a NAT, an IPv6 address) is still
    answered, and the report said HELD all the same. It now has a `Carved:`
    line after `Rendered:` that says so (`only 192.0.2.21, the address
    registered for sw-lab-1. A device that sends its AAA from another address
    (a source interface, a NAT) is still answered.`), and, when the seen data
    (`device scan`) hold no request from the registered address, a
    `Warning:` line: either that the server has seen the device from no
    address at all (no request from it, none that identifies as its name), or
    that another address identifies as the device's name and is most likely
    where it sends from, and in both that it is still answered, with where to
    learn the address: `tacctl device config pull <device>` (its source
    interface) or `show tacacs` and the device's own log. With no seen data
    nothing is added. The hold itself does not change: it still carves the
    registered address only.

78. **A hand-written key with a dot in it is released from where it is
    stored, and `config validate` names every entry that is not a usable
    hold.** `breakglass_hold: {sw.lab: {address: ...}}` is read, listed and
    carved (the schema's own check of the leaf path does not accept a name
    with a dot, which `config validate` already reported), but `release` and
    the rename carry removed the key tacctl would have written (`sw~lab`), so
    the report said RELEASED while the record stayed and the device stayed
    unanswered. A release now removes every entry of the device under the key
    it is stored under, whichever spelling, and renders again. `config
    validate` names, in red, `breakglass_hold.<key>` for a key with a dot in
    it (still carved: `release` removes it), an entry with no address, an
    address that is not one IPv4 or IPv6 address (a prefix included: it is
    not carved, so a hand-written `10.0.0.0/8` silences nothing) and an entry
    that is not a record; the last three carve nothing and are not listed by
    `breakglass list`, `tacctl breakglass release <name>` removes them (`Break-glass
    record REMOVED for <name>: the entry ...`, nothing restarts), and an entry
    with no address makes `config validate` exit 1.

79. **A restart that failed is reported as not restarted, and the hold or
    release exits 1.** A service restart that failed printed its warning and
    the report said `tacacs restarted`, so a hold that was not in force looked
    as if it was. The report now says `tacacs NOT restarted: the running server
    still answers 192.0.2.21 until it is restarted (run: sudo systemctl restart
    tacquito)` for a hold, and `still does not answer` for a release, naming
    the command the warning names, and exits 1 after the whole report with
    the line `The hold is recorded and the rendered files are kept, but it is
    not in force until the backend named under Rendered is restarted` (a
    release: `The record is removed and the rendered files are kept, ...`).
    Nothing is undone: the record and the files are what the next restart
    serves, and `release` takes the hold back. The backends' restart now
    returns that failure to its caller, which `StoreApply` carries in its
    result; every other caller still goes on as it did, except `backend
    enable`, which now takes a restart that failed as the backend not having
    come up (it undoes the change, as for a service that is not active).

80. **Two superusers cannot both hold one device.** The check for a hold that
    was made while the name was typed ran before `tacctl.yaml` was locked, so
    two holds could both pass it and the second overwrote the first one's
    `since`, `by` and `reason`. The check is now made under the file's lock,
    on the file as it is, in the same step as the write; the second hold is
    refused as `already held` (`Break-glass is already held on '<device>'
    (<address>) since ... by ...: another hold was made while the name was
    typed. Nothing was changed.`) and the first record is as it was.

81. **A hold applies to a device only while the device is registered at the
    record's address; any other record is an orphan.** Holds were matched to
    devices by name, so a device removed from `devices.yaml` by hand and
    another registered under the same name took over the old record: it
    showed as held, `device address` was refused and the pulls skipped it,
    while the address that was carved was the old one. A record now holds the
    device of its name only while that device's registered address is the
    record's. Any other record (no device of that name is registered, or the
    one that is stands at another address) is an orphan: `breakglass list`
    shows `<device> (orphan)` with its address, since, by and reason and says
    why, `--json` has `orphan: true`, `status` says `ORPHAN record <device>
    ...`, and `config validate` says `<device> is an orphan record: ...; it
    still silences <address>` (red, as it was for a device that is not
    registered). The address stays carved until `tacctl breakglass release
    <device>` removes it. The device itself is not shown as held, is not
    refused `device address`, `device remove` or `device import`, is pulled,
    and `device rename` leaves the record under the old name; `breakglass hold
    <device>` of such a device is refused (`A break-glass record named
    '<device>' stands at <address>, not at the address the device is
    registered at ...`) until the record is released, rather than written
    over. An engineer sees only the records that hold a device of their own
    scopes. A rename of a device that is held still carries the record.


## 0.2.3 (2026-10-09)

### What changed

1. **A fourth tacctl tier, `engineer`, between operator and superuser.** A
   group's tier is the one set on it in `tacctl.yaml` (`tier.<group>`), else
   its priv-lvl band as before (below 7 readonly, 7-14 operator, 15
   superuser), so a group at priv-lvl 15 on the devices can be engineers in
   tacctl. An engineer may do what an operator may, and for the
   devices of their own scopes also: `device add`, `remove`, `rename`,
   `address`, `hostname`, `vendor`, `port`, `description`, `legacy-ssh`,
   `hostkey` and `import`, `scope devices`, `config cisco|juniper|wti`
   (with `--staging`, never at an address another scope answers). Another
   scope's device is not found; a change that would touch one, or a device
   at an address no scope of theirs answers, is refused (`Scope '<name>' is
   not one of yours`, exit 1), and `device remove --all` removes their own
   devices only. Beyond those an engineer reads the secret of a scope of
   their own (`scope secret <scope> show`; `scope show <scope>` shows the
   scope and the secret's length only) and
   lists and shows the hosts and the staging addresses of their scopes
   (`host list`, `host show`, `scope staging list`; item 20) and the SNMP
   settings of those scopes (item 21); the rules that keep the tier away
   from root and from the global settings are items 3 to 19. Linux
   host deployment (`host enroll`, `sync`, `move`, `target`, `provisioner`,
   `unenroll`, `default-method`) is the superuser's (item 26). Users,
   groups, scopes and the change of any secret, backends, backups,
   upgrades and every global setting (the default host method, the
   console's settings, `tacctl.yaml` in general) stay the superuser's.
   The tiers sudoers drop-in gains the
   engineer rows (`TACCTL_EN`) and `%tac-engineer ALL=(root) NOPASSWD:
   TACCTL_RO, TACCTL_OP, TACCTL_EN` (superusers get `TACCTL_EN` without a
   password too); engineers never get more than tacctl through sudo on the
   tacctl server. `console tiers` and `console show` list the `engineer`
   tier (always on, item 5), and `console system-shell tiers` and `console
   forwarding tiers` refuse `engineer`. `console check` asks sudo (`sudo -l -U`) what each member of
   `tac-engineer` may run and warns in red, exit 1, when it is anything but
   tacctl. On Linux hosts engineers are in a new group `tac-engineer` (GID
   80005, the range's first number + 5, on every host) instead of
   `tac-superuser`; a host's first sync after the group's tier is set to
   `engineer` moves them (`'<user>': moved from tac-superuser to tac-engineer`). On a host other
   than the tacctl server, its sudoers drop-in gives `tac-engineer` every
   command with their own password (`%tac-engineer ALL=(ALL:ALL) ALL`), or
   the commands `tacctl config linux engineer-sudo
   all|<command>[,<command>...]` names (absolute paths, checked with
   `visudo`, kept as `linux.engineer_sudo`); a sync now rewrites an
   installed drop-in when it differs, so the setting reaches each host at
   its next sync. The client script speaks protocol 6 (`TAC_ENGINEER_SUDO`
   in its header); a script of protocol 5 and this body refuse each other
   before changing anything.

2. **`group show` prints the Junos patterns to every tier.** Under its
   `Junos rules` row it lists the `deny-commands` and `deny-configuration`
   patterns themselves, one per line, beside the byte counts it printed
   before, so the read-only tier can see them. `group junos` stays the
   superuser's, and the `tacctl group junos <group> list` hint is printed
   only to a tier that may run it.

3. **A `tacctl.yaml` that cannot be read no longer makes an engineer a
   superuser.** The tier of a group comes from `tier.<group>` in
   `tacctl.yaml`; when the file could not be read the setting was lost and a
   group at priv-lvl 15 was a superuser, who could then sync this server
   and join `tac-superuser`. Now, while the file cannot be read, no tacctl
   user is trusted above the operator tier (a priv-lvl 15 user becomes an
   operator for the time; `config validate` and `console check` stay open
   to diagnose it), and the denial says why: `'tacctl host sync' is not
   permitted: /etc/tacctl/tacctl.yaml cannot be read (<problem>), so no
   tacctl user is trusted above the operator tier until it is fixed
   (tacctl config validate).` (logged `reason=conf-problem`; root and
   callers outside `tac-users` are not affected). `host enroll` and `host
   sync` refuse for everyone, and `group edit <group> tier` when the file
   cannot be read (it could not write it), with
   `/etc/tacctl/tacctl.yaml cannot be read (<problem>); accounts and tiers
   are not synced until it is fixed.` The same holds, with the same
   messages, when the file reads but a tier setting is not a tier: a
   `tier.<group>` that is a mapping, a list, null, empty or a number, or a
   `tier` that is not a mapping at all (`'tier.<group>' must be one of
   readonly, operator, engineer, superuser`). Such a group counts as
   readonly, never as its priv-lvl band (a name that is a string but not a
   tier, such as `Engineer`, also counts as readonly). A missing or empty
   file, or one that lost its `tier` section, is not a problem of the file
   but of the groups it should describe: item 7. For a file that reads
   but holds a setting that is not a tier, `group edit <group> tier <tier>`
   run by root writes the setting that repairs it (a managed superuser is
   held at the operator tier meanwhile, so it is root's verb then), and
   `group show` says when a group's setting is not a tier (`invalid setting
   '<x>'; treated as readonly`). The warning that
   tells root the file could not be parsed no longer suggests removing it
   (`fix the file; 'tacctl config validate' checks it`).

4. **An engineer keeps the console's lockdown even when `tacctl.yaml` cannot be
   read.** The console asks the server for its policy with the hidden
   `_console-policy`. With the file unreadable (item 3) the gate's cap makes
   an engineer an operator, and `console system-shell tiers operator` or
   `console forwarding tiers operator` would then have given that engineer a
   system shell (a bash on the server) and forwarding. The policy line now
   treats a caller as the engineer tier whenever its tier without the cap is
   engineer or the account is in `tac-engineer`: `tier=engineer
   system_shell=no forward=no`, and the console login, whatever the settings
   and the cap. The gate itself still permits what the capped tier permits.

5. **An engineer has the console or no login on the tacctl server.** The
   engineer tier's console switch is always on: `console tiers engineer
   disable` and `console user <engineer> disable` are refused (`The
   engineer tier has the console or no login on this server; it cannot be
   disabled. To keep a user off this server, remove its scope from the
   user.`), a stored `disable` for the tier or for a user is ignored and
   `console tiers` and `console show` say so, and an engineer whose
   console cannot be provisioned (the `tacctl-console` link is missing)
   gets `/usr/sbin/nologin`, with a warning, instead of `/bin/bash`. An
   account whose tier is none gets `/usr/sbin/nologin` too, no longer a
   real shell. sshd gets a drop-in of its own for the engineers,
   `/etc/ssh/sshd_config.d/00-tacctl-engineer.conf`, with a `Match Group
   tac-engineer` block that closes forwarding and tunnels for engineers
   whatever shell they have (agent forwarding follows `console
   agent-forwarding`). The name sorts before `tacctl-console.conf`: sshd
   reads the drop-ins in name order and takes the first value of a keyword
   across all `Match` blocks, so an engineer who is also in a group that
   `console forwarding tiers` lets forward (a stale `tac-superuser`) keeps
   forwarding closed (item 6). It is written at every `host sync` and `host
   enroll --local` of this server and by `console install`, with or
   without the console installed (so `ssh -N -D` fails for an engineer
   even when the `tacctl-console` link is missing), refreshed or created by
   `tacctl upgrade` for an install that has the console's drop-in, left in
   place by `console remove` and removed by `tacctl uninstall`; the
   console's own drop-in `tacctl-console.conf` no longer holds an engineer
   block, so there is one source. `console check` checks the file on its
   own (`sshd drop-in <path>: missing | present, differs from this release's
   | present, current`, red and exit 1 unless current). The file has no
   `ForceCommand`: the console's drop-in sets one for the members of
   `tac-console`, which engineers with the console are, and an engineer
   without it has `/usr/sbin/nologin`; authentication is left alone. `console
   check` also checks the engineers: each member of `tac-engineer` has the
   console or a nologin shell (red, exit 1, otherwise), and sshd closes
   forwarding for the first of them.

6. **The engineer's sshd drop-in sorts before the console's.** The file was
   `tacctl-engineer.conf`, which sshd reads after `tacctl-console.conf`; the
   first value of a keyword wins across `Match` blocks, so with `console
   forwarding tiers superuser` an engineer who was also in `tac-console`
   and, through a failed `gpasswd -d` or an NSS group, still in
   `tac-superuser`, got `DisableForwarding no` and `AllowTcpForwarding yes`
   from the console's tier block. It is `00-tacctl-engineer.conf` now.
   `console install`, `host sync` of the server and `console remove` write
   the new file and then remove the old one; `tacctl upgrade` renames an
   installed one (`Removed: sshd drop-in <old> (renamed to ...)`, checked
   with `sshd -t`); `uninstall` removes both; `console check` flags the old
   file and a name that sorts after the console's. A test builds both
   drop-ins and checks the order, and runs `sshd -T` on them where sshd is
   installed.

7. **A custom group at priv-lvl 15 always has an explicit tier, and one
   that lost it holds back only its own members.** The band cannot say
   whether a group at priv-lvl 15 other than the built-in `superuser` is a
   superuser group or an engineer group whose `tier.<group>` was lost (an emptied or
   restored `tacctl.yaml`; item 3 had made a missing file cap every managed
   caller, which locked a superuser out of `group edit <g> tier` and every
   other verb until root acted, and missed an empty file or one without a
   `tier` section). Now: `group add <name> 15 <class>` without `--tier`
   writes `tier.<name>: superuser` (and says so), `group edit <name>
   priv-lvl <n>` does the same when it raises a group into the band, removes
   a `superuser` setting that only recorded the band when it lowers the
   group out of it (an `engineer` setting stays), and `group edit <name>
   tier auto` at priv-lvl 15 records `superuser`; the first `tacctl
   upgrade` to 0.2.3 writes `tier.<group>: superuser` for every such group
   that has no setting, which is what 0.2.2 treated them as, one line each
   (`Group '<g>' (priv-lvl 15): tier recorded as superuser in <file> (what
   0.2.2 treated it as; change it with: tacctl group edit <g> tier
   <tier>)`), after a snapshot, and then never again (item 13); `store
   import` (and a `backup restore --legacy`) do the same for the groups the
   import brought, not for the ones the store already had. A group at
   priv-lvl 15 that has no setting anyway is ambiguous: its members are held
   at the operator tier (`'tacctl <cmd> <sub>' is not permitted: your group
   '<g>' is at priv-lvl 15 or more and has no tier setting in <file> (it was
   lost) ...`, logged `reason=group-ambiguous`), a `host enroll` or `host
   sync` gives them the operator tier on the hosts and prints one red line
   per such group naming `tacctl group edit <g> tier <tier>` (item 9), and
   `group show` says `NOT SET`. The members of the built-in `superuser`
   group and everyone else are not affected, so a managed superuser who is
   not a member repairs it. The special case of a missing file is gone.

8. **A built-in `readonly` or `operator` group at priv-lvl 15 is ambiguous
   too.** Item 7 exempted every built-in group from the rule that a group
   at priv-lvl 15 has an explicit tier, so `group edit operator tier
   engineer` and `group edit operator priv-lvl 15` followed by a lost
   `tacctl.yaml` made the members of `operator` superusers again. Only the
   built-in `superuser` group is exempt now: `group edit operator priv-lvl
   15` records `tier.operator: superuser` when the group has no setting and
   lowering it takes that record away again, a lost setting holds the
   members at the operator tier (item 9), and the upgrade records
   `readonly` or `operator` at 15 as `superuser`, what 0.2.2 treated them as.

9. **A sync is not refused because a group lost its tier.** While a group at
   priv-lvl 15 had no setting every `host sync` and `host enroll` was
   refused, including the sync that `user remove`, `user move` and `group
   edit ... priv-lvl` run to take rights away, so a removed user kept
   `tac-superuser`. They run now: the members of an ambiguous group get the
   operator tier on the hosts (the cap the gate applies to the same users;
   no `tac-superuser`, no `tac-engineer`), and one red line per group says
   `Group '<g>' (priv-lvl 15) has no tier setting in <file>, so its members
   are synced as operators (no tac-superuser, no tac-engineer) until:
   tacctl group edit <g> tier <tier>`. A `tacctl.yaml` that cannot be read
   still stops them (item 3). `host show` and `console show` list such a
   member as an operator.

10. **A legacy install has no ambiguous groups.** An install without a store
    keeps no tier settings, so none can have been lost, and `group edit ...
    tier` needs a store: its groups at priv-lvl 15 are superusers as in 0.2.2
    (the gate no longer holds their members at the operator tier) until
    `tacctl store import`.

11. **Lowering a group's priv-lvl below 15 removes its `superuser` setting.**
    The setting written for a group at 15 (item 7) is the same word as one
    chosen with `--tier superuser`, and lowering the group out of the band
    removes either, so the lower band decides again (`engineer`, `operator`
    and `readonly` settings stay). The usage of `group edit` and the README
    say so; set the tier again after lowering when a superuser group below 15
    is wanted.

12. **`group show` words a tier that is not one.** A `tier.<group>` that is a
    string but not a tier (`Engineer`, say) was shown as `Engineer (set;
    auto would be ...)` although the group counts as readonly. It is
    `readonly (invalid setting 'Engineer'; treated as readonly; fix: tacctl
    group edit <g> tier <tier>)`.

13. **The tier migration of the upgrade runs once.** `tacctl upgrade` used to
    write `tier.<group>: superuser` for every group at priv-lvl 15 without a
    setting on every run, so an `engineer` group whose setting was lost
    later (an old `tacctl.yaml` copied back, a hand edit) became a superuser
    group at the next routine upgrade. The migration now runs at the first
    upgrade only and leaves the marker `/var/lib/tacctl/tier-pinned` (outside
    `tacctl.yaml`, which is what gets lost); a fresh install writes it at
    once, and `tacctl uninstall` removes it. When `tacctl.yaml` cannot be
    read or written, or the snapshot fails, nothing is written and no marker
    is left, so the next upgrade tries again. `store import` and `backup
    restore --legacy` pin only the groups that were not in the store before
    the import.

14. **Lowering a tier syncs this server's accounts at once.** `group edit
    <group> tier <tier>|auto`, `group edit <group> priv-lvl <n>`, `user move
    <user> <group>`, `user rename <old> <new>` (the old account goes), `user
    disable`, `user remove`, `user scope <user>
    remove|replace|remove --all` (a user who is no longer in the server's
    scope is none), `group remove` and `group preset roles --force` take the
    tier of every user with an account on the tacctl server (the users of
    the scope it is enrolled in; every user when it is not enrolled) before
    they write and after, and when any is lower (for example superuser to
    engineer) run the
    sync of the enrolled server (`tacctl host sync <server>`, local) and say
    so, so the user does not keep the old tier's groups, `tac-superuser`
    among them, until somebody syncs. When the sync fails, or no server is
    enrolled, a red line says `Members of '<group>' keep their old groups on
    this server until: tacctl host sync <server>` (`'<user>' keeps the groups
    of the old tier ...` for `user move`; exit 1 for a failed sync). A raise,
    or a change that leaves every tier, syncs nothing. `store import`,
    `store rollback` and `backup restore` replace the state wholesale and
    cannot say whose tier fell: when the server is enrolled they print the
    red line `Users whose tier is lower now keep their old groups on this
    server until: tacctl host sync <server>`, and a model that cannot be read
    before or after a change prints its red line too. `console check` reports
    every member of `tac-superuser` that is a tacctl account and not a
    superuser-tier tacctl user (`<user> is an engineer but is still in
    tac-superuser here (stale membership ...)`, `<user> is operator, not a
    superuser, but ...`, or `<user> is no tacctl user (removed?) but ...` for
    an account whose UID is in tacctl's range; root is not named); an account
    outside that range, a local administrator added by hand, is only
    mentioned (item 15).

15. **`console check` does not flag a local administrator.** A member of
    `tac-superuser` that is not a tacctl account (its UID is outside
    `linux.uid_min`..`linux.uid_max`, for example an administrator added by
    hand) made the check exit 1 for good. It is listed now as `<user>: in
    tac-superuser, not a tacctl account (a local administrator?); tacctl host
    sync <server> takes it out of tacctl's groups` and the check stays green;
    a tacctl user who is not a superuser, and an account in the range whose
    user was removed, are still red.

16. **`console check` asks sudo in the C locale.** The `sudo -l -U` that
    checks what the engineers may run is run with `LC_ALL=C`, `LANGUAGE=C`
    and `COLUMNS=4096`, and a rule sudo wrapped onto continuation lines is
    read as one rule, so a translated or wrapped answer can no longer hide
    a command.

17. **An engineer imports devices from standard input only.** `device
    import` by an engineer must be `tacctl device import - [--check|
    --replace] < file`; a file name (or a flag before `-`) is refused (`The
    engineer tier imports from standard input only: tacctl device import -
    [--check|--replace] < file`), and the tiers sudoers rows for it are
    `device import -` and `device import - *`, so sudo refuses a file name
    before tacctl runs; until now `device import /some/file` read any file
    as root for an engineer.

18. **`config cisco|juniper|wti --staging --name <device>` refuses a device
    of another scope.** An engineer naming a registered device of a scope
    that is not theirs is told `Device '<name>' not found.` and nothing
    is staged; a device registry that cannot be read refuses the command
    instead of skipping the check.

19. **A host is not a device to an engineer, and nothing an engineer runs
    can make a host sync necessary.** The device verbs that write the
    registry (`rename`, `remove`, `address`, `hostname`, `vendor`, `port`,
    `description`, `location`, `legacy-ssh`, `import`) and `device hostkey`
    (which pins a host's ssh keys) answer `Device '<name>' not found.` for
    an enrolled host, one of their own scope's included; `config
    cisco|juniper|wti --staging <address>` refuses an address an enrolled
    host holds (`--staging: <address> is not available for staging.`) and
    `--name` of a host; `scope devices <scope> set|unset` refuses an address
    or range that contains an enrolled host's address (`<range> is not
    available for tagging.`); and the sweep that ends a staging address
    after a device moved leaves the staging address of a host alone for an
    engineer. A test now runs every command line an Engineer row opens and
    compares, before and after, everything a sync is built from (the script
    it would send for each registered host: users, tiers, UIDs, shells, the
    console policy of this server's own entry, `TAC_ENGINEER_SUDO`, the
    server address, the scope's secret and method; the host registry, the
    host pins and recorded addresses of `devices.yaml`, the `linux.*`,
    `host.*` and `tier.*` settings, and the scope and prefix that answer
    each host's address); any difference fails with the command line and the
    field.

20. **Engineers read the secrets of their own scopes and see their hosts.**
    An engineer may run `scope secret <scope> show` (the read of the value,
    logged) and `scope show <scope>` (the scope and the secret's length only,
    no read of the value and nothing logged) for the scopes they are a member
    of (another scope is `Scope '<name>' does not exist.`); `scope secret <scope> set`, `generate` and
    the usage are refused (`The engineer tier reads a scope's secret:
    tacctl scope secret <scope> show. Changing it is the superuser's.
    Nothing was changed.`). Every read of a secret by an engineer, the
    walkthroughs `config cisco|juniper|wti` included, is logged `secret-read
    kind=scope name=<scope> by=<user>` (auth.info, never the value). The
    engineer also gets `host list` and `host show` (their scopes' hosts
    only; `host show --check` logs in to the host over ssh and is refused:
    `'host show --check' logs in to the host over ssh, which is the
    superuser's`) and `scope staging list` (their scopes' addresses;
    `remove` stays the superuser's and a restricted list does not sweep).
    The tiers sudoers drop-in has the matching rows (`host list`, `host
    show *`, `scope staging`, `scope staging list`, `scope secret *`, `scope
    show *`). Nothing an engineer can run
    changes a global setting: `tacctl.yaml`, `console.yaml` and the SNMP
    files stay as they are (a test walks the whole tier table).

21. **Engineers read the SNMP settings of the scopes of their own.**
    `scope snmp <scope> show [--reveal]` (with the plain reads of version,
    port, timeout, contact and `clients list`) is open to the engineer tier
    for the scopes they are a member of, and says whether each value is the
    scope's or the default's; another scope is `Scope '<name>' does not
    exist.`. Every setter, `clear` and `test` is refused (`The engineer tier
    reads a scope's SNMP settings ... Changing them is the superuser's.
    Nothing was changed.`), and so is `config snmp show --reveal`: the
    default is the superuser's. A `--reveal` by an engineer, and a
    walkthrough that prints the credentials, is logged `secret-read
    kind=snmp name=<scope> by=<user>` (auth.info, never the value). The tiers
    sudoers drop-in gains the rows `scope snmp *` and `device location *`.

22. **`host show` and `host show --check` know the engineer tier.** `host
    show` lists an engineer's account in `tac-users` and `tac-engineer` on a
    host (a superuser's in `tac-users` and `tac-superuser`), and takes the
    tier from the group's `tier` setting as the sync does, not from the
    priv-lvl band alone. `--check` expects `tac-engineer` on every host (GID
    the range's first number + 5; `group tac-engineer is missing` until a
    sync makes it), reads who is in `tac-superuser` and `tac-engineer`, and
    reports an engineer still in `tac-superuser` (`<user> is an engineer but
    is still in tac-superuser`, fixed by `tacctl host sync <name>`). A host
    that ran client script protocol 5 is still reported by the existing
    difference.

23. **`config linux engineer-sudo` warns about commands that give root a
    shell, and the client script checks each command.** A shell, an
    interpreter, an editor, `su`, `sudo`, `find`, `env` and the like is
    accepted with `<command> gives root a shell; engineers on those hosts
    are then superusers in all but name.` The client script refuses a
    `TAC_ENGINEER_SUDO` command that `engineer-sudo` would refuse (`..`,
    `.`, `//` or a trailing `/`, more than 255 characters) with `is not a
    clean command path`, before anything changes.

24. **A machine that runs tacctl gets no engineer sudo line, and this
    server is enrolled with `--local` only.** The script a host runs is now
    told whether it is the server (`TAC_LOCAL`) by the registry entry, not
    by the accounts' shells, and its sudoers step writes no `%tac-engineer`
    line, with a warning, on a machine that has `/usr/local/bin/tacctl` or
    the tiers drop-in but was not enrolled as the server. The address
    `0.0.0.0` (and `0`, which resolves to it) counts as this machine, and
    `host enroll` of an address of this machine without `--local` is
    refused, for everyone, with `'<target>' is this server; enroll it with
    --local`, so no entry that is not the server's own reaches the script
    without `TAC_LOCAL`.

25. **`tacctl host` no longer forwards your ssh agent or any port to a
    host.** Every ssh of `host enroll`, `sync`, `move`, `target`, `show
    --check` and `unenroll` carries `-o ForwardAgent=no -o
    ClearAllForwardings=yes`, which beat the ssh config of the person who
    runs it.

26. **Linux host deployment is the superuser's; engineers read hosts.** `host
    enroll`, `host sync`, `host move`, `host target`, `host provisioner`,
    `host unenroll` and `host default-method` have no engineer row (and no
    row in the tiers sudoers drop-in): an engineer is refused at the gate
    (`'tacctl host sync' is not permitted for the engineer tier.`), in the
    shell and the console too, and nothing is written. An engineer keeps
    `host list` and `host show`, which show the hosts of their own scopes
    only (another scope's host is `No enrolled host named '<name>'`).
    Engineers still get their accounts and their sudo on the hosts of their
    scopes through a superuser's sync (`tac-engineer`, `linux.engineer_sudo`,
    client script protocol 6 and `TAC_REVOKE_ENGINEER` are as before).
    Every ssh of
    `tacctl host` still carries `-o ForwardAgent=no -o
    ClearAllForwardings=yes`.

27. **`host show <name> --check` is the superuser's.** It opens an ssh
    session as the invoking user, so an engineer, who may read `host show`,
    is refused with `'host show --check' logs in to the host over ssh, which
    is the superuser's; 'tacctl host show <name>' shows what tacctl
    recorded of it.` before anything runs. The family's help lists the
    note under `host`.

28. **`tacctl host provisioner <name> rotate <user> (--key <file>|--password)
    [--remove-old [--remove-home]] [--dry-run] [--yes]` switches the account
    tacctl logs in to a host with, without ever locking tacctl out.** In this
    order: the arguments are checked locally and nothing has changed (the
    host is enrolled and not this server's own `--local` entry; the new
    account is not `root`, the login in use or a tacctl user; exactly one of
    `--key` and `--password`, the latter on a terminal; `--remove-old` only
    for a registry target of the form `user@host`, because without a user
    the "old account" would be your own username); the new account is
    created over the login in use by a small script of its own, never the
    client script; a fresh ssh login in a NEW connection (no shared
    connection, the new account's credentials only) must run `sudo id -u`
    and get `0`, with ssh trusting the host's pinned keys and no others
    (item 35; the probe's `sudo-password` answer, which a login that
    cannot sudo gives too, is not enough);
    only then does the registry change, as `host target` does it (after a
    snapshot; scope, server and method kept; `Target` becomes
    `<user>@<host>`; the identity is the key file, or cleared for
    `--password`); the old login is recorded in the host's record. With
    `--remove-old` the old account is removed last, over the new one
    (item 30). A new `host provisioner` line in the usage, the completion,
    the README and the manual page.

29. **The new account, and where its secrets are.** It is created below
    tacctl's UID range from the start (`useradd -K UID_MAX=<first of the
    range - 1>`, out of the ranges the server used before and out of
    20000-29999; a system-range number when none is free), with `useradd -m
    -U -s /bin/bash -c 'tacctl provisioning account'`; that comment is not
    the one `host sync` gives and manages, and is for display only: a
    re-run adopts an account only when root's record says tacctl made it
    (item 31), any other existing account of that name is refused, and so
    is an adopted one whose UID is inside tacctl's range. Its sudoers line is
    in its own file, `/etc/sudoers.d/tacctl-provisioner` (one line per
    provisioning account, checked with `visudo -cf`; never `tacctl-host`,
    which each sync rewrites). With `--key` the account has a locked
    password, `NOPASSWD: ALL` and only the public key in
    `~/.ssh/authorized_keys` (modes 0700 and 0600, `restorecon` where
    SELinux is on); a missing key file is made by `ssh-keygen -t ed25519`
    (it asks for the passphrase, empty is your choice) and its path becomes
    the registry identity, as `host target --identity` does; every access to
    the key file (existence, owner and mode, the public key, the
    fingerprint) runs as the invoking user, never as root. With `--password`
    the account has `ALL` with a password that you type into the host's own
    `passwd` over the ssh terminal; it never passes through tacctl, an
    argument, the environment, a file, a log or the audit line (the proof
    types it into ssh and sudo on your terminal the same way). A host whose
    sshd has `PasswordAuthentication no` always fails a `--password` proof;
    `--dry-run` says so.

30. **Failures, `--remove-old`, `--dry-run` and the audit line.** If creating
    the account fails the script takes back its own steps: the account it
    made, the sudoers line it wrote (item 36 states what can remain). If
    the proof fails, what the run did is taken back over the login in use
    (an account this run created is removed with its sudoers line, an
    adopted one is never deleted, item 33), the registry is left alone and
    `auth.warning host provisioner rotate name= old= new= auth= step=prove
    by=` is logged; if that removal fails too the output names what is
    left. A run interrupted before the
    registry changed is repeated with the same command, which adopts the
    account; one interrupted after it is finished by the same command with
    `--remove-old`, which reads the old login from the host's record.
    `--remove-old` runs last, as the new account: `pkill -u <old>`,
    `userdel`, the old account's line in the provisioner sudoers file, taken
    out first (other sudoers files that name it, and the groups it was in,
    are reported and left), and its home moved to `/home/.tacctl-removed/<name>-<time>`, root
    owned and 0700, or deleted with `--remove-home` (a terminal is asked when
    neither is given), by the rules of `host sync` for removed users. It is
    refused when the old and new accounts are the same, the old one is
    `root` or a tacctl user, an account with a number in tacctl's UID range,
    or when the registry does not point at the new account yet. `--dry-run`
    prints the plan (the `useradd` line, the sudoers line, the key's
    fingerprint, the registry line before and after) and runs only a test
    login to the current target, a look at whether the account exists there
    and the host's `sshd -T` value of `passwordauthentication`; it changes
    nothing. Every completed rotation logs `host provisioner rotate name=
    old= new= auth=key|password by=` and every removal of the old account
    `host provisioner remove-old name= old= new= by=`, never a secret.

31. **Adoption trusts root's record, not the account's comment.** A re-run of
    `host provisioner ... rotate` adopts an existing account only when it is
    in `/etc/passwd` itself (not an sssd or LDAP account) and a record the
    create script wrote under `/var/lib/tacctl-provisioner/<account>`
    (a directory of root's alone, 0700, file 0600; the account name, its UID,
    whether `~/.ssh` was made by the script) agrees with it, written at once
    after `useradd`. The comment field (`tacctl provisioning account`) is the
    account's own to change where `CHFN_RESTRICT` lets it, and a directory
    supplies it, so it decides nothing and is kept for display. Any other
    account of that name is refused with nothing changed.

32. **The sudoers line is written last, and the key is written by the
    account.** The create script sets the key (or runs `passwd`) first and
    gives the account its `NOPASSWD: ALL` or `ALL` line only after every other
    step has succeeded; a failure after the line takes that line out again
    (an adopted account that had another line gets it back), an account the
    run created is removed with it. `authorized_keys` is written as the
    account (`runuser`, else `sudo -u`) with `umask 077` instead of by root in
    a directory the account owns, so a link planted in `~/.ssh` cannot make
    root write elsewhere, and `~/.ssh` is refused when it is a link, belongs to
    somebody else or is writable by its group or others. An adopted account
    is adopted only when its `~/.ssh` was made by the script, and that
    directory is emptied first (`rc`, `authorized_keys2` and anything else a
    former user of the account left); the rest of its home (dotfiles, cron,
    user units) is not scanned, so an account that has been in use is better
    removed and made again.

33. **A failed proof never deletes an account it did not create.** The
    create script says on a status line whether it created or adopted the
    account, and whether it added, changed or left its sudoers line. After a
    failed proof the command removes (with the home) only an account the run
    created; for an adopted account it takes out only the line this run
    added, leaves the account, and says what is left; when the script said
    nothing, nothing is deleted and the output names what may be there.
    Two operators rotating to the same name no longer leave the registry
    pointing at a deleted account.

34. **One rotation of a host at a time.** The command holds an exclusive lock
    for the host (`/etc/tacctl/locks/host-provisioner-<name>.lock`) from its
    first check to its last step, and a second run fails at once with
    `Another rotation of '<name>' is running` and changes nothing (`--dry-run`
    changes nothing and takes no lock). The host's record is changed under a
    lock too, and the registry entry is read again just before it is
    rewritten: a `host move` that ran during the proof is kept, a change of
    how the host is reached (`host target`) stops the rotation. On the host,
    both scripts change the shared sudoers file under `flock` on
    `/etc/sudoers.d/.tacctl-provisioner.lock` (a lock directory where `flock`
    is missing), so two scripts at once lose no line.

35. **The proof's ssh trusts the pinned keys, not whoever answers.** The keys
    the new login prints were never proof of the host: a machine that answers
    can print the pinned ones. The proof now runs ssh with a temporary
    known_hosts made from the host's pinned keys and `UserKnownHostsFile=<it>`,
    `GlobalKnownHostsFile=/dev/null`, `StrictHostKeyChecking=yes`,
    `HostKeyAlias=<name>` and `UpdateHostKeys=no`, so ssh itself refuses
    another machine; the keys the login reads are still compared with the
    pins (the comparison `host target` uses, which also logs `auth.warning
    host provisioner hostkey-mismatch name=`). A host with no pinned keys has
    nothing to trust: `--password` is refused (the password would be typed to
    an unauthenticated peer) and `--key` goes on only after the keys the host
    answered with are listed and confirmed (`--yes` confirms); ssh then goes
    by your own known_hosts. The proof's options are a stricter set than a
    later login's (`IdentitiesOnly`, `PreferredAuthentications=publickey`, no
    GSSAPI or host-based logins), so a proof that holds is not undone by what
    `host sync` adds. The temporary known_hosts is readable by the user whose
    ssh runs the proof whatever umask tacctl runs with (it was closed to that
    user under a restrictive umask, and the proof then failed with "No ED25519
    host key is known").

36. **Creating the account takes back what it did.** A `useradd` that fails
    after it made part of the account no longer leaves it: what it made is
    removed. The scripts run on a terminal on the host even when tacctl has
    none (`ssh -tt`), so an interrupted or dropped connection hangs the script
    up and its rollback runs; they also end on a closed pipe. What can still
    remain: a host that loses power or whose shell is killed outright during
    the run, a removal that itself fails (the output names it), and an
    adopted account's emptied `~/.ssh`, which is not brought back.

37. **Removal details.** The remove script takes the account's sudoers line
    out first, before ending processes and `userdel` (a `userdel` that fails
    leaves the account expired and without sudo); its group is removed only
    when it is the account's own (its number is the account's UID or primary
    group, as `host sync` checks), and the account's record goes with it. The
    account's group is created below tacctl's range too (`-K GID_MAX`), and
    a group number inside the range is refused like an account number.

38. **`--dry-run` reads root's record.** It reports whether the host's record
    names the existing account and agrees with its UID ("the rotation adopts
    it and empties its `~/.ssh`"), or that nothing shows tacctl made it and the
    rotation would refuse it.

39. **A space at the prompt of the shell and the console works as on a
    Junos device.** This changes how typing behaves for existing console
    users at the upgrade; `tacctl console space-completion off` brings the
    old typing back for everyone: it turns off the refusal of repeated
    blanks and the completion. A
    space is refused (nothing is inserted) where it would be a second one: at the start of
    the line, right after a space and right before one. At the end of a word
    that is a command, a sub-command, a fixed choice (such as
    `enable|disable`) or a flag name, a space completes the word when
    exactly one such word starts with what is typed and adds the blank (`de`
    and a space give `device `).
    When several do, they are listed once, as `?` lists them but without the
    question for a long list and without paging, and nothing is inserted;
    more candidates than `list_max` print nothing. A word that is complete
    already (`user` while `user-x` exists), a name of the store (a user, a
    group, a scope, a host, a device, a backup, a file), free text, a typo,
    a space inside a word and a space inside quotes or after a backslash get
    the space as typed. Tab, `?` and the Ctrl-R search keep their meaning,
    and `-c` and batch input are not affected. Pastes are unchanged from
    0.2.2, with the setting on or off, with one addition: a paste that
    reaches the editor while the long-list question (`Show all <n> ...?`)
    or the pager is waiting for a key ends it (it counts as `q`) and is then
    read as a paste.

40. **`tacctl console space-completion [on|off]` and `tacctl shell
    --space-completion on|off`.** The console setting is server-wide and on
    by default; without an argument the verb prints the current value, and
    `console show` has a `space-completion` row. It is stored in
    `console.yaml` as `settings.space_completion`, and only while it is off;
    a `console.yaml` without the key reads as on. Each console
    session reads it when it starts, from a new `space_completion=yes|no`
    field on the `_console-policy` line (an older tacctl ignores a field it
    does not know). Plain `tacctl shell` takes `--space-completion on|off`,
    default on. A `console.yaml` written by 0.2.3 is not read by a 0.2.2
    binary even when the setting was never turned off, because the engineer
    tier's switch is written with it too: `tacctl rollback 0.2.2 --apply`
    (item 84) removes both keys before the older release is installed.

41. **The shell and the console list only what the caller's tier can run.**
    In `tacctl shell` and the login console, Tab, `?`, a typed space and the
    top-level `help` no longer name the commands and sub-commands that the
    caller's tier would be refused: a readonly user does not see `store`,
    `install` or `user add`, an operator does not see `host`, an engineer does
    not see `group junos`, and a superuser and a caller outside `tac-users`
    see everything as before. The lists are read from the same table as the
    sudoers drop-in (`tier.Rules`), so they cannot differ from what the gate
    allows, and a test walks every verb of the completion tree for every tier.
    This is display only: the gate and sudo are still the check, and a
    command typed by hand is refused as before. The usage stays complete:
    `help <command>` describes every verb and now ends with the tier each
    needs, with a note for the verbs whose sub-verbs the code splits (`scope
    secret`, `scope staging`, `scope snmp`, `host show`, `device import`), and
    `?` after a verb the tier cannot run shows its usage with `Needs the
    <tier> tier.`, after a family it cannot run at all (`store ?` for a
    readonly user) `Needs the <tier> tier. help <family> describes it.` The
    top-level `help` ends its command list with `Shown: the commands the
    <tier> tier can run` and leaves out the examples it would not let you run.
    A caller whose tier cannot be learned (the root side does not answer, or
    has not yet) sees the read-only commands only, never more; a caller the
    root side answered has no tier (item 45) sees none. The rows that are
    listed keep their full description, which can name a verb of the family
    that is not listed (`user <subcommand>` ends with its list of verbs).
    `tacctl` with no arguments, `tacctl <command>`, the man page and the
    README are not filtered.

42. **`tacctl shell` learns the caller's tier from the root side, and
    `_console-policy` can name the gate's tier.** A `tac-users` member's
    shell asks `sudo -n tacctl _console-policy` (as the console does) when it
    starts, in the background (item 43); a caller outside `tac-users` is not
    asked and sees everything. The answer already
    carried `tier=`, the console's own view of the caller (an engineer stays
    an engineer there, item 4). When the tier the gate enforces differs, as
    for an engineer that an unreadable `tacctl.yaml` caps to operator, the
    line also carries `gate=<tier>`, and the lists follow it, so they show
    what the gate will run. An older tacctl ignores the field, and a shell
    that finds none uses `tier=`.

43. **`tacctl shell` never waits for the root side to learn the tier.** The
    question to `sudo -n tacctl _console-policy` ran on the editor's own
    thread, with no limit, the first time Tab, `?` or a typed space needed
    the tier; if sudo's PAM step waited out a server timeout, typing stalled
    (Ctrl-C does not reach a raw terminal), and one failure was kept for the
    session. The interactive shell now asks when it starts, in the
    background, giving up after 3 seconds. Until the answer is in, or when
    there was none, the lists show the read-only commands. After a failure
    the next Tab, `?` or space asks again once 30 seconds have passed. A
    shell without a terminal (`-c`, a script) asks on first use and waits for
    the answer, for at most 3 seconds.

44. **`?` after a command the tier cannot run says what it needs.** `store ?`
    for a readonly user, `config ?` for a readonly one and `host ?` for an
    operator printed `No valid completions`; they now print `Needs the
    <tier> tier. help <family> describes it.` The note for `scope staging`
    joins those of `scope secret` and `scope snmp` in `help scope` (those of
    `host show` and `device import` are in `help host` and `help device`): an engineer's `scope staging` runs `list` only, but the
    sudoers rows grant only that, and the shell used to offer `remove`
    without a word. A test compares the notes with the sudoers rows
    narrower than `<verb> *`, so a new split verb fails until it has its
    note. `?` after `scope staging` no longer prints `Next: [list`.

45. **A disabled tacctl user's shell lists no command.** When the root side
    answers that the caller has no tier (`tier=none`: the account is
    disabled), the shell used to list the read-only commands, `passwd` and
    `user list` among them, though the gate refuses them. It now lists none
    and its top-level `help` says that the account has no tier; `help`,
    `exit` and `quit` remain. An answer that cannot be read, or has no tier
    field, still lists the read-only commands.

46. **The plain shell's tier lookup is logged as `shell policy`.** It was
    logged as `console policy ... session=` like a console login; a lookup
    without the console's `TACCTL_CONSOLE` marker is now `auth.info shell
    policy user=<user> tier=<tier>`.

47. **`help scope` for an engineer notes `scope snmp`.** The verbs of a
    family that the gate cannot tell apart carry a note in the shell's and the
    console's help of the family; `scope snmp` had
    none, so an engineer saw it listed without being told that only the reads
    of a scope of their own are theirs: `scope snmp: an engineer may read the
    settings of a scope of their own (show [--reveal], version, port, timeout,
    contact, clients list); every setter, clear and test needs the superuser
    tier.` The manual's TIERS section prints the same note, from the same
    place.

48. **Every command-rule regex is rendered whole, `^(?:regex)$`; a rule with a
    bare alternation now matches what it says.** tacquito adds `^` and `$`
    only where they are missing, so a stored `crypto|trace` was tested as
    `^crypto|trace$`: a prefix match on the first branch and a suffix match
    on the last (`show ip trace` and `show foo trace` matched, `show crypto
    pki` did not). tacctl now wraps each stored regex when it writes
    `tacquito.yaml`, so the regex has to match the whole arguments string and
    its alternation stays together. A rule with a top-level `|` and no
    anchors, or one that ended in a prefix form tacquito closed with `$`,
    matches differently after the upgrade: what it was meant to match now
    matches, and what only the old reading matched no longer does. Review
    `tacctl group commands list <group>` for such rules; `tacctl upgrade`
    re-renders and restarts tacquito. A rule without a `match`, the shipped
    rules before this release and any regex with one pair of anchors and no
    top-level `|` mean what they meant. The read-back and the legacy importer
    undo the wrapper, so a rendered file imports back to the same rules.

49. **`group commands add` and `config validate` check the rules they write
    and hold.** `--match` is now also refused when it is empty (tacquito
    skips an empty regex, so the rule would match nothing); an invalid regex
    (Go's RE2, as tacquito), a comma and a regex that begins with the
    command word (it can never match: the arguments are tested without it)
    were refused already. After the rule is added, a warning follows for a prefix form without
    `( .*)?` and without a closing `$` (`^crypto` matches the exact argument
    `crypto` only: write `^crypto( .*)?$`), and for a rule that can never be
    reached because an earlier rule of the same name has no `--match`, or the
    `*` catchall comes first. `config validate` prints the same findings for
    the stored rules as `Command rules:` warnings; they do not make the
    validation fail.

50. **The baseline command rules and privileges of the four roles.** Shipped,
    for every install and every group without an override of its own, and
    permit-only (nothing that denies what a role could do before): `readonly`
    is the account for monitoring and backup systems (SolarWinds NCM) and
    keeps `show`, `ping`, `traceroute`, and gains `dir`, `terminal length|width`
    (so a screen-scraper's `terminal length 0` is no longer denied), `exit`
    and `logout`; `operator` gains `dir`, `ssh`, `telnet`, `undebug`, `exit`,
    `logout`, `monitor capture`, and the `clear` forms `counters`, `line`,
    `ip arp <address>`, `arp-cache <name>` and `mac address-table dynamic
    <argument>` (single entries; never the whole table, `clear ip route`, a
    hard `clear ip bgp`, `debug`, `copy`, `test`). Roles nest: what readonly
    may run, operator may run. Privileges (`privilege exec ...` on the
    device): `readonly` lowers `show running-config` to level 1, so a
    monitoring account backs up the configuration its level may see (IOS
    filters it to what level 1 could enter; `show running-config view full`
    is unfiltered, shows every key and is not lowered, and `show startup-config`
    is not lowered pending a lab check); `operator`'s list is now `exec all:
    ping`, `exec all: traceroute`, `exec all: monitor capture`, `clear
    counters`, `clear line`, `clear ip arp`, `clear arp-cache`, `clear mac
    address-table dynamic` and `undebug all` (IOS levels are cumulative, so
    operator inherits readonly's line). The old list (`show running-config`,
    `show startup-config`, `show tech-support`, `show archive`, `show
    access-list`, `show ip route`) gave an operator little or nothing useful
    (a level-7 `show running-config` is almost empty) and `show access-list`
    and `show ip route` are level 1 already; the new list moves nothing up.
    **On the devices:** the rules reach the server at the upgrade's re-render,
    but the new `privilege` lines reach a device only when you paste the
    output of `tacctl config cisco` again, and the old lines stay until you
    remove them: for each of `show running-config`, `show startup-config`,
    `show tech-support`, `show archive`, `show access-list` and `show ip route`
    that a device carries at level 7, enter `no privilege exec level 7 <command>`
    (`show running-config` needs none: the new `privilege exec level 1 show
    running-config` replaces its mapping). Until the re-paste an operator cannot yet `clear
    counters` or `clear line` (the device's level gate), and a readonly user
    reads the unfiltered level-1 output only. A SolarWinds backup of a Cisco
    device is therefore a **filtered** configuration; before pointing NCM at
    a fleet check what it stores. Pre-existing overrides are untouched.

51. **The role preset's Cisco content, rewritten.** `tacctl group preset roles`
    now also writes, for the viewer (`readonly`) and the operator, a `show`
    deny in front of their shipped rules for the secret-bearing, unfiltered
    sub-trees (viewer: `running-config view full`, `tech-support`,
    `startup-config`, `derived-config`, `key chain`, `snmp community|user`,
    `crypto`, `archive log`; operator: the same without `tech-support` and
    with `crypto isakmp key|key`); every other `show` falls through to the
    shipped permit. The engineer's Cisco rules are 34 rules, written whole
    (item 48), and **Cisco configuration mode is not restricted for
    engineers**: an engineer can change AAA, the TACACS+ and RADIUS servers
    and keys, lines, privilege levels, SNMP, logging and the management ACL,
    so a mistake can lock a device out (tacctl's own push, 0.2.5, protects
    itself with its revert timer; a site that wants a boundary adds rules with
    `tacctl group commands add`). What stays denied is exec-level only and
    hides nothing: `reload`, `delete`/`erase`/`format`/`fsck`/`rename`/`mkdir`/
    `rmdir`, `request`/`install`/`software`/`upgrade`/`issu`, `write erase`,
    `archive` other than `archive config`, `copy` into running-config or
    flash (saving to startup-config, flash or a URL and exporting a file are
    permitted), `configure network|memory` and `configure replace <url>`,
    `tclsh`/`guestshell`/`app-hosting`/`iox`/`scripting`, `hw-module`,
    `redundancy`, `switch`, `test aaa`, `debug all|aaa|tacacs|radius`, `clear
    aaa|logging|archive`, and the matching `do` forms. The preset no longer
    takes the management ACL's name into account.

52. **The role preset's Junos deny sets, and no `deny-configuration`.**
    `deny-commands` per role: viewer (112 of 241 bytes) denies `ssh`,
    `telnet`, `file`, `request`, `restart`, `start`, `load`, `op`, `test`,
    `monitor`, `configure`, `edit`, `clear` and `show system rollback`;
    operator (226) denies `file`, `request`, `restart`, `start`, `load`, `op`,
    `test`, `configure`, `edit`, the hard protocol clears (`clear bgp|ospf|
    ospf3|isis|ldp|rsvp|mpls|pim|igmp|msdp|bfd|vrrp|lacp|dhcp`), `clear
    system|security|network-access|log`, `monitor traffic ... write-file` and
    `show system rollback`; engineer (219) denies `request system|chassis
    routing-engine|vmhost|security`, `start`, `op`, `file copy|delete|
    delete-directory|rename|archive|show|change-owner|change-permission`,
    `clear system login|log` and `restart chassis|management`. `load` is not
    denied for the engineer: Junos tests a pattern against a command's
    keywords with each argument replaced by a placeholder, so no pattern can
    allow `load set terminal` (pasting set-lists) and refuse `load set
    <file>`; an engineer has no shell and cannot `file copy`, so the files a
    load reads are the ones the box holds. The dead `show configuration .*(...)`
    clauses of 0.2.2 are gone (the lab showed they never matched). **No role
    has a `deny-configuration`**: the viewer and the operator read the whole
    configuration with secrets redacted (`SECRET-DATA`; their classes have no
    `secret` bit), the engineer must not hide what they can see, and the
    engineer's set, which 0.2.2 wrote and which contained `snmp`, is no longer
    part of the preset (engineers may configure SNMP). With the canonical
    settings **a Junos engineer's `EN-CLASS` bits are the only limit on
    configuration**: an engineer can edit `system login`, `tacplus-server` and
    the management filter, where on Cisco the rules (item 51) are the only
    limit; that asymmetry is accepted. A site that wants a Junos boundary sets
    `group junos engineer deny-configuration` itself (README, Default
    Groups). `group preset roles` clears an engineer `deny-configuration` left
    by 0.2.2 only with `--force` (otherwise it reports it as kept), and its
    `--mgmt-filter` option is gone, since there is no `deny-configuration`
    left to put the filter in. The deny sets are sent by the server and take
    effect at the next login; the classes' permission bits are the ceiling
    on the device (item 107).

53. **Lab check of per-command authorization: `tests/tools/permcheck.py`.** A
    small RFC 8907 client that asks a lab TACACS+ server for the decision on
    every `user|cmd|args|expected` line of a file and reports the differences
    (no server is started by the repository; it takes a host, port and secret
    and fake secrets only in its examples). `tests/tools/permcheck-baseline.txt`
    holds the baseline's sample corpus as the preset decides it. See
    `tests/README.md`.

54. **The engineer role preset of 0.2.2 did not hold, and `tacctl upgrade`
    says so.** Of the Cisco denies that `tacctl group preset roles` wrote on
    0.2.2, most did not work: the regexes were prefix forms (`^config-key`,
    `^(http|ssh|...)`, `trustBoundary`, the `do` list), and tacquito matches
    the whole arguments string, so only the exact one-word argument was
    denied. `no aaa new-model`, `no tacacs server X`, `no username x`,
    `no line vty 0 4`, `enable secret ...`, `ip ssh ...`, `ip http server`,
    `key config-key ...`, `test aaa ...`, `clear aaa ...`, `do copy tftp:
    running-config` and `do reload in 5` were permitted, and the `copy`
    permit let `copy running-config bootflash:packages.conf` through while it
    denied `copy running-config tftp://...`. The test of that preset passed
    because it did not anchor the regexes the way tacquito does; the tests
    now decide with an emulator of tacquito's authorizer. The
    preset's values are overrides, which an upgrade never touches, so an
    install that ran it keeps them: `tacctl upgrade` compares
    `commands.engineer` and the two Junos sets of `engineer` with the text of
    0.2.2's preset and, when they are identical, ends with a red notice that
    names `tacctl group reset engineer` (look first with `--dry-run`; item 55).
    Nothing in the shipped defaults was affected.

55. **The upgrade notice names the new verb.** An install that still carries
    0.2.2's engineer role preset is told to run `tacctl group reset engineer
    --dry-run` and then `tacctl group reset engineer`, in place of `group
    preset roles --force`, which also rewrote every other role.

56. **`tacctl group reset <group> [--preset] [--only settings,commands,privileges,junos]
    [--dry-run] [--yes]` puts a group back to its canonical state.** It shows
    the difference first and asks `Apply these changes to group '<group>'?
    [y/N]` (`--yes` answers for you; without a terminal and without `--yes`
    it changes nothing and exits 1; `--dry-run` prints the difference and
    stops; a group that already is canonical says so and exits 0 without
    asking). Superuser only: the gate, the tiers sudoers and the shell's and
    the console's lists give a lower tier, the engineer included, no `group
    reset` (an engineer changes no global setting). `--only` limits the reset
    to the sections named; it never changes the group's name, users or
    built-in flag. Where `group commands reset <group>` drops only the
    command overrides, this reverts everything a group carries in one
    reviewed step.

57. **What canonical means.** For `readonly`, `operator` and `superuser`: what
    a fresh install gives them, read from the same sources the install uses
    (the shipped command rules and Cisco privileges, priv-lvl 1, 7 and 15,
    Junos class `RO-CLASS`, `OP-CLASS` and `RW-CLASS`), with no setting of
    their own for the tier, the WTI level or the Junos sets. With `--preset`:
    the role preset's values (items 51, 52), so a built-in group can be set
    back to its role. For `engineer`, which is not built-in until 0.3.0: the
    preset's engineer (priv-lvl 15, `EN-CLASS`, tier `engineer`, WTI
    `superuser`, its Junos `deny-commands`, no `deny-configuration`, its Cisco
    rules), written through the same setters as `group preset roles`, so
    `group reset engineer` equals `group preset roles --force` for that one
    group (and creates the group when it is absent). Any other group is
    refused: `Group 'x' is not a built-in or role group, so it has no
    canonical defaults; group commands reset x drops its command overrides.`

58. **The difference.** Four sections, each `unchanged` or the lines that
    change: `settings` (priv-lvl, Junos class, tier and WTI level as
    `current -> canonical`, the tier and level saying whether the current
    value is set or automatic), `commands` (rules removed `-`, added `+`,
    moved `~`, and the default action), `privileges` (lines `-` and `+`) and
    `junos` (each deny set with its size in bytes, its patterns `-` and
    `+`). It is computed before anything is written. A priv-lvl change warns
    `Cisco logins and the per-level authorization lines change; re-paste
    tacctl config cisco`, a class change `re-paste tacctl config juniper Step
    1`, and a tier that falls names the users whose tier falls. When the
    group ends with command rules, the groups at its priv-lvl that have none
    get a `*` permit rule first, as `group commands add` does (the lockout
    guard of `aaa authorization commands <level>`), and the diff says which.

59. **Writes, the audit line and the server's accounts.** The reset takes the
    usual pre-change snapshot, writes in one apply, renders and restarts the
    backends once, and logs `group reset name=<group> sections=<changed
    sections> by=<user>`. Every group at priv-lvl 15 other than `superuser`
    keeps an explicit tier setting (a reset to the preset's `engineer` writes
    `tier.engineer: engineer`). A reset that lowers a tier syncs this
    server's accounts at once, or says `Members of '<group>' keep their old
    groups on this server until: tacctl host sync <server>`, as `group edit
    tier` does (item 14).

60. **Removed: `tacctl group privilege clear <group>` and `tacctl group
    commands clear <group>`.** Both answer like any unknown subcommand
    (`Unknown subcommand: 'clear'` and the usage, exit 1) and are gone from
    the usage, the completion, the README and the manual page; item 61
    replaces them. `group privilege clear` wrote an empty list
    (`privileges.<group>: []`), which hid the shipped default instead of
    removing the override, so a built-in group that was cleared lost its
    shipped mappings (`readonly`'s `show running-config`, `operator`'s
    `ping` and `clear` entries) without saying so; `group commands clear`
    dropped the rules after a bare confirmation, with no look at what would
    change. A `privileges.<group>: []` that a `clear` left in
    `tacctl.yaml` is not touched by the upgrade; `group privilege reset
    <group>` shows it as a change to the shipped default and removes it.

61. **New: `tacctl group privilege reset <group> [--dry-run] [--yes]` and
    `tacctl group commands reset <group> [--dry-run] [--yes]`.** Each puts
    one group's Cisco priv-exec mappings (`privileges.<group>`) or command
    rules (`commands.<group>`) back to the shipped default, with the
    difference and the confirmation of `group reset`, and gives the same
    difference and result as `tacctl group reset <group> --only privileges`
    or `--only commands` for a built-in group. The shipped default is
    `defaults.yaml`'s list for `readonly`, `operator` and `superuser`; any
    other group, a custom group or `engineer`, has none shipped, so the reset
    removes its override (a true removal: the group has none afterwards, and
    an empty list is never stored). Neither takes `--preset`: the role
    preset's values come with `group reset <group> --preset`. The difference
    lists the entries or rules removed (`-`), added (`+`) and moved (`~`), and
    for the rules the default action; `already canonical` exits 0 without
    asking. It then asks `Apply these changes to the privileges of group
    '<group>'? [y/N]` (`... to the command rules of group ...`); `--yes`
    answers for you, without a terminal and without `--yes` it changes
    nothing and exits 1, `--dry-run` stops after the difference. A snapshot is
    taken first, the backends render and restart once, and the audit line is
    `group privilege reset name=<group> by=<user>` (`group commands reset
    ...`). `group privilege reset` warns that devices keep the `privilege
    exec level N ...` lines they were pasted with, and lists the exact `no
    privilege <mode> level N <command>` lines for the entries it removes, to
    paste before re-pasting `tacctl config cisco`. `group commands reset`
    keeps the lockout guard of `group reset`: a group at the same priv-lvl
    without rules gets a `*` permit rule first, and a group left without any
    rules is warned about (`tacctl config cisco` leaves its `aaa
    authorization commands` line commented out). Both are superuser only, the
    engineer included, like the other `group privilege` and `group commands`
    verbs. `group privilege list|add|remove|seed` and `group commands
    list|default|add|remove|seed` are unchanged.

62. **New: `tacctl scope snmp <scope> show [--reveal] | version | community
    | v3-user | clients | contact | port | timeout | clear | test`.** SNMP
    is now a setting of the scope; `tacctl config snmp` keeps meaning the
    default beneath it. A value comes from the scope, else the default
    (`snmp.*` and `snmp.yaml`), else the built-in, and `show` labels each
    one `(scope)`, `(default)` or `(built-in)`; the v3 user and its two
    passphrases are taken together from one level. The scope's non-secret
    settings are `snmp_scope.<scope>.{version,port,timeout,v3.auth,v3.priv,
    contact,clients}` in `tacctl.yaml`, written only when set; its community
    or v3 passphrases are the file `/etc/tacctl/snmp/<scope>.yaml` (0600 in
    a 0700 directory, the format of `snmp.yaml`, which is unchanged: a
    `snmp.yaml` of 0.2.2 loads as it did, and 0.2.2 ignores the new
    directory). `community` and `v3-user` ask twice without echo (`--stdin`
    reads them) and make the scope's version v2c or v3. A scope's rename
    moves its settings and file; its removal (also `scope prefixes remove
    --all`) deletes them. The sysName lookup of `device add` and `device
    check` now uses the credentials of the device's scope, the one that
    answers its address (a device in no scope uses the default);
    `scope snmp <scope> test <address|device>` tries the scope's,
    `config snmp test` the default's. A message that says SNMP is not
    configured names `tacctl config snmp` for a scope that has set nothing
    of its own and `tacctl scope snmp <scope>` for one that has begun. A
    credentials file that cannot be read leaves the SNMP step out of a
    walkthrough with a warning and fails the lookup with its reason.

63. **The allowed SNMP clients and the contact of a scope:
    `scope snmp <scope> clients list|add|remove <cidr>[,<cidr>...]` and
    `contact [<text>|--clear]`.** The ranges are IPv4 networks in canonical
    form, kept in the order given (the order of the access list), at most
    32, none twice, and never `0.0.0.0/0` (`would allow every address:
    0.0.0.0/0 is the restrict tacctl always renders last, and is never
    stored`); IPv6 is refused. An overlap of two ranges is a note, not an
    error (`10.0.0.0/8 already contains 10.1.0.0/16 (both stay)`). A scope
    with no ranges allows the tacctl server only, and the walkthrough says
    so. The contact is up to 120 characters, with no control character and
    no `?` (a device CLI reads a pasted `?` as a request for help).
    `tacctl.yaml` is held to the same rules: `config validate` reports a
    hand-edited list or contact that breaks them.

64. **`config snmp show --reveal` prints the default's credentials.** Plain
    `show` still says only whether they are set.

65. **New: `tacctl device location <name> [<text>|clear]` and `device add
    --snmp-location <text>`.** A device may have a location, the SNMP
    location its walkthrough renders (120 characters, no control character,
    no `?`). `devices.yaml` gets a `location:` line only for a device that
    has one, so a registry without any is the bytes it was; `device show`
    prints it and `device export --json` carries it (the CSV columns do not).
    A CSV import keeps the location of a device it updates. An empty text
    clears it. An engineer may set it for the devices of their own scopes.

66. **`config cisco`, `config juniper` and `config wti` end with an SNMP
    step.** Every walkthrough (the TACACS+ and RADIUS forms, and Cisco's
    legacy IOS 12.x form) gains a `${SNMP_BLOCK}` step that lets the device
    answer the tacctl server's reads and nobody else's. The allowed clients
    are, in this order, the tacctl server's own address as a /32 (always;
    the address its route to the devices uses, or `--source`, item 68),
    the scope's ranges in the order given (item 63), then `0.0.0.0/0`
    refused, which is always rendered and never stored. Cisco gets the
    standard access list `TACCTL-SNMP` (a /32 as `permit host`, wildcard
    masks for the rest, ending in `deny any`) bound to `snmp-server
    community <community> RO TACCTL-SNMP`, or for v3 a view, the group
    `TACCTL-GROUP` (`v3 priv read ... access TACCTL-SNMP`) and `snmp-server
    user ... v3 auth sha|sha256 ... priv aes 128 ...`, with `snmp-server
    location` and `contact`. Junos gets `set snmp client-list TACCTL-SNMP`
    with the ranges and `0.0.0.0/0 restrict`, the community `authorization
    read-only` with `client-list-name`, or the v3 `usm local-engine` user
    with its `vacm` group and view, and `set snmp location|contact|
    description`. WTI gets the unit's SNMP menu in the walkthrough's style
    (version, community or v3 user, location, contact) as Step 6, with the
    client restriction written as the list of clients for the unit's IP
    Tables (Step 5 is the unit's firewall check). The
    values are the scope's effective ones (item 62), the credentials are
    printed for superusers and for engineers of the scope (item 21), and a
    line says whether they are the scope's own or inherited from the
    default. A value that is not set (the scope's contact, a device's
    location) is a commented placeholder, never text a paste would apply,
    and the output ends with `Unfilled SNMP values: contact (tacctl scope
    snmp <scope> contact '<text>'), location (tacctl device location <name>
    '<text>')`; with no SNMP version in the scope or the default the step is
    a comment saying SNMP is not configured in tacctl, and nothing is
    listed. The step is built by one function per vendor over one input
    value (version, credentials, clients, contact, location, sysName,
    description) that reads no terminal, file or clock, so the text can be
    rendered per device later and reused by a push. **The Cisco and Junos
    lines are live, not comments:** pasted on a device that already has SNMP
    they bind an existing community to a list that allows only the server and
    the scope's ranges and overwrite the location and contact, so pollers and
    NCM using that community lose access; add them first with `tacctl scope
    snmp <scope> clients add <cidr>`, or leave the step out. **Not verified
    on a device:** the SNMP syntax of the three vendors, the SHA-256 keywords on
    Cisco and Junos, that a Junos client list does not restrict a v3 user
    (the output says so), and the WTI menu names and client restriction
    (the unit may have an SNMP access menu of its own). An operator's copy
    of a template without `${SNMP_BLOCK}` renders as before, without the
    step and without the `Unfilled` line. The shipped templates, their
    golden files and `.shipped.sha256` change.

67. **The WTI walkthrough has one more step.** The SNMP step is Step 6, so
    Save is Step 7, the test from a second session Step 8 and the debug
    step Step 9, in the TACACS+ and RADIUS forms; the notes and the verify
    lines name the new numbers. A template of your own keeps its numbers.

68. **`config cisco|juniper|wti` take `--name`, `--server`, `--source` and
    `--snmp-location`.** `--server <address|name>` is the address the
    devices are told to authenticate against (the TACACS+ or RADIUS server
    lines, the ping step), for devices that reach this server through a
    translating firewall; a host name must resolve to an IPv4 address, and
    it replaces the address a RADIUS listener is bound to too.
    `--source <address>` is the address tacctl itself reaches the devices
    from: the first SNMP client, and the address the ssh permit of the Cisco
    VTY-ACL and of the Junos management filter and the server's /32 of the
    WTI IP Tables list allow in addition to the scope's ranges, so a paste
    from behind the firewall does not lock tacctl out. When they differ
    the output says which address plays which role (`Two server addresses:`).
    Neither is stored, and both combine with `--staging`. `--name <device>`
    now also names a registered device without `--staging` (it was refused
    with `--name goes with --staging`): its location, description and sysName
    fill the SNMP step, and a device of another scope is refused;
    `--snmp-location <text>` gives the location for one paste. The usage
    line names the new flags.

69. **A commented NETCONF step in the Junos and Cisco walkthroughs.**
    Junos: `set system services netconf ssh` with the optional
    `connection-limit` and `rate-limit`, the check `ssh -p 830 -s
    <user>@<device> netconf` (expect a `<hello>`) and `show system
    connections | match "\.830 "`; the management filter, whenever it is
    rendered, says that it permits tcp port 830 next to ssh (it did), and
    without a filter the step says to permit it when one is added. Cisco: a
    commented `netconf-yang` with its prerequisite (exec authorization),
    for superusers; an engineer's walkthrough says to ask a superuser (the
    engineer's command rules no longer deny `netconf-yang`, but this step
    stays a superuser's); the legacy IOS 12.x walkthrough says there is no
    NETCONF. The WTI notes say the unit has none. Nothing is enabled by
    tacctl. **Not verified on a device.**

70. **`config wti` renders the unit's IP Tables list for the scope.** Step 5
    (both protocols) keeps its caution about loopback and replies and now
    follows it with the whole list, numbered in the unit's order, from data
    tacctl already holds: the scope's management permit list (`scope
    mgmt-acl`, else the global `config mgmt-acl`, the list the Cisco
    VTY-ACL and the Junos filter read), the tacctl server's address (the
    route to the devices, or `--source`; never `--server`) and the scope's
    SNMP clients. The rules: `-i lo`; `-m conntrack --ctstate
    ESTABLISHED,RELATED` (older builds: `-m state --state
    ESTABLISHED,RELATED`; it covers the replies of the unit's own TACACS+,
    RADIUS, DNS and NTP queries); `-p tcp -s <cidr> --dport 22` and `--dport
    443` for the server's /32 and each permitted range; `-p udp -s <cidr>
    --dport 161` for the SNMP clients (the server first, then the scope's
    ranges in order). Telnet and http are not rendered; the notes say how to
    add them. IPv4 only: an IPv6 or malformed entry is skipped with a note.
    Nothing new is stored and there is no new verb, so rolling back to
    0.2.2 has nothing to clear.

71. **The final DROP is a separate last step, never applied by the
    walkthrough.** `iptables -A INPUT -j DROP` is not in the Step 5 list;
    Step 11 gives it as the next numbered line, says plainly that the
    walkthrough does not apply it, and tells you to keep the serial session
    open, to paste it yourself as the last line and to test a login from a
    permitted address before saving. A scope with no management permit list
    (none of its own, none global, or only IPv6 entries) gets the loopback,
    established and server rules and a commented DROP with the reason: the
    DROP would lock out every administrator but tacctl. An unknown server
    address also leaves it commented, and the output ends with `Unfilled
    SNMP values: tacctl server address (pass --source <address>)`.

72. **The WTI walkthroughs end with two more steps.** Break-glass local
    accounts, which shared Step 9 with the debug step, are Step 10, and the
    final DROP is Step 11; Step 1 says to keep the serial session open until
    Step 11 is done when the DROP is added. The templates gain the
    variables `IPTABLES_BLOCK` and `IPTABLES_DROP_BLOCK`; a template of your
    own keeps its numbers and lacks the list until you add them.

73. **The WTI SNMP step points at the IP Tables list.** Its client
    restriction (the server, the scope's ranges, everything else refused) is
    now the udp port 161 lines of Step 5, unless the unit has an SNMP access
    menu of its own, where the same clients go; the text no longer says the
    restriction depends on a list not yet written.

74. **The mgmt-acl usage and the README name WTI.** `config mgmt-acl` and
    `scope mgmt-acl` describe the permits as those of the Cisco VTY-ACL, the
    Junos lo0 filter and the WTI IP Tables; the README's "Management ACL"
    section and the manual page describe the list, the guards and the final
    DROP.

75. **Not lab-verified.** The list is built from WTI's documents and the
    user's description of the unit. How the real unit takes the lines (the
    menu under `/N`, whether a changed list applies on entry or on save,
    whether `-m conntrack` or the older `-m state` is accepted, and that the
    TACACS+ login and the `sysName` read still work with the DROP in place)
    is for the user to confirm on the lab unit; the output says "Not
    verified on a unit".

76. **`tacctl scope breakglass <scope> list | add <name> [--role
    admin|operator|readonly] | remove <name>` records a scope's break-glass
    local users.** These are the accounts a scope's devices keep for the day
    the server cannot be reached; until now the walkthroughs only advised
    keeping one. Only the name and the role are recorded (`admin` by
    default), in `tacctl.yaml` as `breakglass_scope.<scope>.users`, a list
    of `name:role`, written only when set, moved by `scope rename` and
    removed with the scope. **tacctl never stores a password or a hash for
    them.** A name must be a device-safe user name (a letter, then up to 31
    letters, digits, `_` and `-`), is refused when it is a tacctl user of the
    scope (the device's local account would shadow the server's), when it is
    `root`, `tacquito` or the Junos account `remote` (item 80), or when it
    collides with a template-user or class
    name of the Juniper walkthrough (`RW-CLASS`, `OP-CLASS`, `RO-CLASS`, any
    other group's class, `super-user`, `operator`, `read-only`,
    `unauthorized`), and a scope records at most 16. Each change is logged
    (`auth.info scope breakglass add|remove`). It is superuser-only, as the
    other settings of a scope are: an engineer's `scope breakglass` is
    refused, while the walkthroughs of their own scopes show the accounts
    (item 77). The tier table has no row for it and `permits.psv` pins that.

77. **`config cisco|juniper|wti` render the scope's break-glass accounts,
    with a placeholder where the credential goes.** A new last step of every
    template (`${BREAKGLASS_BLOCK}`: the end of the Cisco configs, Step 7 of
    the Juniper ones, with Commit as Step 8, and Step 10 of
    the WTI walkthroughs, for TACACS+ and RADIUS) holds one line per account. Cisco: `username <name> privilege <15|7|1>
    secret 9 <TYPE9-HASH>` (the type 9 hash itself, as `show
    running-config` prints it; `--legacy`, IOS 12.x, has no type 9 and gets
    `secret 5 <HASH>`; item 79), next to the `aaa authentication login`
    line that follows the scope's `aaa-order`. Junos: `set system
    login user <name> class <class> authentication encrypted-password
    '<HASH>'`, the class being the local class of the built-in `superuser`,
    `operator` or `readonly` group for the roles `admin`, `operator` and
    `readonly`, never a template user. WTI: a local account of the matching
    access level (`admin` is Administrator, or the level the group's
    `wti-level` sets; item 82) in a menu step. The lines are
    commented out, so a paste cannot create an account with the placeholder
    as its password, and the output ends with an `Unfilled break-glass
    credentials` line naming every recorded account (tacctl cannot see
    whether you put in a credential, so the line stays while the account is
    recorded). A scope without break-glass users gets the existing advice and
    a notice with the command that records one. An operator's own copy of a
    template does not get the step (`tacctl upgrade` leaves the new template
    beside it as `<name>.template.new`); the `Unfilled` line is printed
    anyway. Creating, rotating and removing the account on the device stays
    with the operator.

78. **`config validate` warns about a scope with no break-glass user, and
    `scope show` says so.** `config validate` prints one `Break-glass:`
    warning naming the scopes with none (a lockout risk when the server is
    unreachable; the exit status is unchanged) and one for each recorded name that is also a
    tacctl user of the scope, and reports a `breakglass_scope.*` key that was
    hand edited into a shape the setter refuses. `scope show` has a
    `Break-glass:` line with the accounts and roles, or `none`.

79. **The Cisco break-glass line carries the hash, in the form IOS takes.**
    The line had the hash after `algorithm-type scrypt secret`, but that
    keyword takes a plaintext password and hashes it: a pasted `$9$...` hash
    would have become the password, literally. It is now `username <name> privilege <N> secret 9
    <TYPE9-HASH>` (`secret 5 <HASH>` with `--legacy`), and the comment above
    it says the hash is meant, not the password. Output of the walkthroughs,
    the README and the man page change with it.

80. **Break-glass names: `remote` is reserved and case does not count.**
    `remote` is the Junos template account every remote user without a
    local-user-name is mapped to; a local `remote` of the `admin` role would
    have put them all in the superuser class, so `scope breakglass add`
    refuses it (as `root`). Duplicate, member and reserved-name checks, and
    `remove <name>`, compare without regard to case, as the template names
    always did; `config validate` reports two entries that differ only in
    case.

81. **`user add`, `user scope add|replace` and `user rename` refuse a name
    that is a break-glass account.** The check ran only from the break-glass
    side. A tacctl user named like a break-glass account of a scope they are
    in (or would be in) gets the local account's class on Junos, and on
    Cisco with `aaa-order local-first`. The verbs now refuse it, naming
    `tacctl scope breakglass <scope> remove <name>` as the way out.

82. **The WTI break-glass level follows the group's `wti-level`.** The
    account line used the group's priv-lvl band and ignored a `wti-level`
    set on the group, so it could disagree with the mapping table of the same
    walkthrough. The placeholder in the WTI step is `<PASSWORD>` (it is
    typed on the unit, not a hash). The comments above the Cisco and Junos
    accounts now say what the scope's `aaa-order` does: the local accounts
    are tried first with `local-first`, otherwise only when no server
    answers.

83. **Smaller changes in `scope breakglass`.** `scope breakglass <scope>
    remove <name>` completes the recorded names. `config validate` prints
    one warning line naming the scopes without a break-glass user instead of
    one per scope. `add` no longer says the account is unfilled "until you
    put in your own", which tacctl cannot tell.

84. **New: `tacctl rollback <version> [--apply] [--yes] [--hosts]` prepares
    the state for the release before this one.** Run on 0.2.3, before the
    older release is installed (item 88 described the manual steps; this
    does them). It is a dry run unless `--apply` is given: the dry run lists
    every step and every warning and changes nothing (not a byte, not a
    snapshot). The one target is `0.2.2`; `0.2.1` and older are refused
    with the reason (0.2.2's own changes, the per-group `junos`, `wti_level`
    and `tier` settings, the SNMP name hint and the host facts, are not
    covered: restore a snapshot with `tacctl backup restore`), and so is
    `0.2.3`, a newer release or any other word. Superuser only: the tier
    table has no row for it (`permits.psv` pins that), so an engineer, an
    operator and a readonly user are refused by the gate. The command ends
    with the exact next step, `tacctl upgrade --branch 0.2.2` (which
    switches the clone to the tag, builds it and re-executes it), and the
    fallback that needs no tool: `tacctl backup restore <id>` of the entry
    you noted in `tacctl backup list` before the upgrade to 0.2.3 (snapshots
    are taken before every change; the upgrade adds one only when it records
    a tier). A new
    `rollback` entry in the usage, the completion (`--apply`, `--yes`,
    `--hosts`, and `0.2.2`), the README (Rolling back, under Upgrading) and
    the manual page.

85. **What `rollback --apply` converts, in this order, after a snapshot.**
    `tacctl.yaml`: removes `linux.engineer_sudo`, `snmp_scope.*` and
    `breakglass_scope.*`, the key families 0.2.3 added, and any other key a
    0.2.2 binary does not know (0.2.2's `config validate` reports them and
    its `backup restore` refuses a snapshot that has one; every
    `tier.<group>` setting stays, 0.2.2 has the key and the value
    `engineer`). The families are one table, `conf.Known022` and
    `conf.Added023`, and a test fails when `schema.go` gains a key family
    that is in neither (and, where the 0.2.2 tag is in the repository, when
    `Known022` is not that tag's schema). `console.yaml`: removes
    `tiers.engineer` and `settings.space_completion`, which 0.2.2's parser
    rejects, and writes the file the way 0.2.2 reads it; every other setting
    stays. `devices.yaml`: removes the `location` of every device (0.2.2's
    parser answers `unknown key 'location'` and the registry cannot be
    read). Each file is written once, atomically; a file this release
    cannot read stops the rollback before anything is changed. It moves the
    `snmp/` directory (the scopes' credential files, which 0.2.2 never looks
    at; the snapshot holds them too) aside, and removes the marker
    `/var/lib/tacctl/tier-pinned`, so that a later upgrade to 0.2.3 records
    the tiers again. It leaves, and lists, the host records (the
    `provisioner` entry is ignored by 0.2.2's JSON
    decoder) and the engineer sshd drop-in `00-tacctl-engineer.conf` (a
    `Match Group tac-engineer` block that only closes forwarding; 0.2.2
    neither knows nor removes it, and removing it means an sshd reload in
    the middle of a rollback).
    `store.yaml` is not touched (0.2.3 did not change its format; a test
    compares the bytes). It then re-renders the enabled backends through
    `config render`: nothing it removed reaches `tacquito.yaml`, so this is a
    check, and the file stays as 0.2.3 renders it (the shipped command rules
    of item 50, every regex wrapped as `^(?:regex)$`), which tacquito reads;
    0.2.2's `config validate` says `Rendered config ... is out of date`
    until the upgrade (or its `config render`) renders 0.2.2's form. A
    second `--apply` changes nothing and takes no snapshot.

86. **Warnings that need a human, and `--yes`.** The dry run lists them and
    `--apply` refuses, changing nothing, while one applies and `--yes` is
    missing. *Engineers become superusers under 0.2.2*: 0.2.2 takes a user's
    tier from the priv-lvl of the group alone, so a group at priv-lvl 15
    (an engineer group, or one given a lower tier, or one whose setting was
    lost) makes its users superusers; the users are named, for this server
    (the scope of its `--local` entry: superusers of tacctl there, and
    members of `tac-superuser`) and for each other host (they join
    `tac-superuser` at the next 0.2.2 sync, `--hosts` or not). *Groups
    change tier*: every group whose `tier.<group>` differs from its priv-lvl
    band, with its tier now and under 0.2.2. *Settings 0.2.2 cannot use are
    dropped*: the engineer sudo list, the per-scope SNMP settings (the
    credential files are moved aside, mode 0600, and named; the snapshot
    holds them), the
    break-glass users (no longer rendered; they exist only in the snapshot),
    the device locations. An install without a store has no snapshot to
    take, which is a warning too. A note (no `--yes`) lists the command
    rules with a top-level `|` in a regex, which match differently again
    when 0.2.2 renders them unwrapped (item 48). A model that cannot be
    read is a warning of its own.

87. **`rollback --hosts` takes the engineers' sudo off the enrolled Linux
    hosts: the client script's `TAC_REVOKE_ENGINEER=1`.** 0.2.2's sync never
    removes the `%tac-engineer` line from a host's sudoers drop-in, nor
    the engineers from `tac-engineer`, and gives an engineer at priv-lvl 15
    `tac-superuser`. After the files are converted, `--hosts` syncs every
    enrolled host but this server's own entry (listed as not synced) through
    `host sync` (the scope rules, the prompt for removed users' homes, the
    host's record) with a new header field, `TAC_REVOKE_ENGINEER=1`, added
    only for this run (the protocol stays 6; an ordinary sync has no such
    line). The script then writes no `%tac-engineer` line in the sudoers
    drop-in and takes the accounts of the engineer tier out of
    `tac-superuser` and `tac-engineer` (`'<user>': engineer sudo revoked
    (removed from tac-engineer).`), so the engineers have no sudo on the
    host until the next 0.2.2 sync, which puts an engineer at priv-lvl 15 in
    `tac-superuser` again (item 86): take engineer groups out of those scopes
    or lower their priv-lvl first. Every other account, and the groups
    themselves, are left alone.
    The tacctl server's own script ignores the field (engineers there have
    tacctl's sudo rows only, which the older release replaces). A host that
    fails is named, the others are still synced and the exit status is 1;
    run the same command again once the cause is fixed.

88. **Rolling back to 0.2.2 by hand.** `tacctl rollback 0.2.2 --apply`
    (item 84) does what follows. A `tacctl.yaml` that carries `snmp_scope.*`
    is reported as `unknown config key` by 0.2.2 and makes its `backup
    restore` refuse a snapshot, and a `devices.yaml` with `location:` is
    refused by its parser (`unknown key 'location'`). Without the tool,
    clear them before going back: `tacctl scope snmp <scope> clear` for every scope (it
    removes the settings, the ranges, the contact and the credentials
    file), and `tacctl device location <name> clear` for every device that
    has one (`tacctl device export` shows them); `tacctl scope breakglass
    <scope> remove <name>` for every recorded break-glass name; `tacctl
    config linux engineer-sudo all`, which unsets `linux.engineer_sudo`; and
    remove `tiers.engineer` and `settings.space_completion` from
    `console.yaml` by hand (`console tiers engineer disable` is refused: the
    engineer tier is always on). The directory
    `/etc/tacctl/snmp/` is ignored by 0.2.2 and may stay.

89. **The manual page is checked against the code.** `man/tacctl.1` is still
    written by hand and still shows everything, whatever the caller's tier,
    but `make lint` now runs the Man tests of `internal/cli` and `groff -k -ww`
    on it (`make lint-man`), so no change passes with a stale page. The tests
    fail naming the missing item and the part of the page to edit: every
    command of the tree has an entry and none that is gone is named (also the
    removed `group privilege clear` and `group commands clear`); every flag of
    every command, in every spelling, is in its command's entry; every key of
    `tacctl.yaml` and `console.yaml` is under CONFIGURATION KEYS with its type
    and default; every path of `internal/paths` is under FILES (or in a short
    list of directories whose files are listed, each with the reason); every
    environment variable the code reads is under ENVIRONMENT (the variables
    that move paths or set the clock for the test suite are listed with the
    reason in `manEnvExempt`); every exit status the tests pin is under EXIT
    STATUS; every row of the tier table is under TIERS in the tier it is open
    to. Whatever can be derived from the code is generated, so it cannot
    drift: `make man` rewrites the blocks between `.\" BEGIN GENERATED:
    <name>` and `.\" END GENERATED: <name>` (the TIERS table, the two key
    lists, and for each command its tier line and flag list, with the flags
    described as the usage describes them), and a test compares them byte for
    byte. The prose around them stays hand-written. See `tests/README.md`.

90. **Four new sections of the manual page, and a tier line in every entry.**
    TIERS says who is held to a tier and how it is decided, and lists, from
    the same table the gate and the sudoers drop-in use, the verbs each tier is
    the lowest for, with the notes for the verbs the code splits further
    (`scope staging`, `scope secret`, `scope snmp`, `host show`, `device
    import -`). CONFIGURATION KEYS lists every key of `tacctl.yaml` (the
    families `privileges.<group>`, `snmp_scope.<scope>.*`,
    `breakglass_scope.<scope>.users`, `tier.<group>` and the rest included)
    and every setting of `console.yaml`, each with its type, default, what it
    is for and the verb that sets it. EXIT STATUS documents 0, 1, 2, 3, 126,
    127 and 130. ENVIRONMENT documents the variables tacctl reads
    (`SUDO_USER`, `SUDO_UID`, `SUDO_GID`, `HOME`, `USER`, `LOGNAME`,
    `SSH_CLIENT`, `SSH_TTY`, `SSH_CONNECTION`, `SSH_AUTH_SOCK`, `DISPLAY`,
    `TACCTL_CONSOLE`, `TACQUITO_SRC`). Every command's entry ends with a
    `Requires: <tier>` line and, when the command has flags, an `Options:`
    list of them.

91. **Gaps the new tests found, filled.** Flags that no entry named:
    `backend enable|disable --yes`, `config juniper|wti --staging`,
    `config linux script|remove-script -o`, `device hostkey|import|remove
    --yes`, `device ssh -X -Y -g -L -R -D`, `host enroll --staging`,
    `log tail|search|failures|accounting|clear --backend` and `log clear
    --yes`. Paths FILES did not list: `/etc/tacctl/hosts/` (the per-host
    records), `/usr/local/go/`, `/etc/login.defs`, `/etc/ssh/ssh_host_*_key.pub`,
    the archives `uninstall` leaves in `/root/` and the FreeRADIUS package's
    daemon, module directory, system dictionary and pid file.
92. **The completion helper no longer names what a verb of the caller's tier
    would not list.** `_completion-names breakglass-users <scope>` answered any
    tier with the break-glass account names of any scope; it now answers
    nothing to a caller below the superuser (the verb it completes, `scope
    breakglass`, is the superuser's). `_completion-names backups` answers
    nothing to the readonly tier, whose verbs do not list backups (`backup
    list` is an operator row). The other kinds (users, groups, scopes,
    backends, listeners, hosts, devices) are what `user list`, `group list`,
    `scope list`, `backend list|status`, `ssh` and `device list` already show
    that tier.
93. **A setting left behind by a group is not taken over by a new group of the
    same name.** `tier.<group>`, `wti_level.<group>` and `junos.<group>` stay
    in `tacctl.yaml` when a store import, a restore or a hand edit drops the
    group, and `group add` used to let a leftover `tier: superuser` raise a
    new group at priv-lvl 5 above its band. `group add` now clears those three
    settings of the name (it says which) unless `--tier` or `--wti-level` sets
    them again; `commands` and `privileges` overrides are not touched.
    `config validate` warns, never errors, of a tier, WTI level or Junos
    setting for a group that does not exist, and so do `store import` and
    `backup restore --legacy`, which replace the store and keep `tacctl.yaml`.
94. **The upgrade says when accounts on the tacctl server still hold root.**
    On an install where 0.2.2's `group preset roles` wrote `tier.engineer:
    engineer`, the group is engineer-tier from the upgrade while its accounts
    on this server stay in `tac-superuser` until a sync. When this server is
    enrolled, the last lines of `tacctl upgrade` now name the members of
    `tac-superuser` that are tacctl users below the superuser tier, in red,
    with `tacctl host sync <server>`. The upgrade does not run the sync itself
    (it prompts and rewrites accounts), as `console check` does not.
95. **`rollback --apply` removes the tier-pin marker and moves the SNMP
    credentials aside.** The marker `/var/lib/tacctl/tier-pinned` left in
    place made the upgrade to 0.2.3 that follows 0.2.2 skip the pin, so a
    group at priv-lvl 15 made or raised under 0.2.2 stayed at the operator
    tier; it is removed (the dry run lists it: "remove the tier-pin marker so
    the next upgrade pins again"). `snmp/` is moved to
    `snmp.rolled-back-<timestamp>/` beside it (mode 0600 kept), not left live
    for a new scope of the same name to pick up. The rollback's next steps no
    longer say the upgrade took a snapshot: they say to note the newest entry
    of `tacctl backup list` before upgrading.
96. **Snapshots hold the SNMP credentials.** `snmp.yaml` and the per-scope
    files of `snmp/` (0600, the directory 0700) are part of a snapshot, and
    `backup restore` brings them back (a snapshot with a credentials
    directory makes the live one match it; one without leaves the live files
    alone). A scope removed with its credentials can be recovered.
97. **`scope add` and `scope rename` do not take over a credentials file.** A
    new scope, or a scope renamed to the name, whose SNMP credentials file
    already exists (kept by a rollback, restored by hand) is refused with the
    file's path; `snmpcred.RenameScope` no longer overwrites it.
98. **The Junos walkthroughs number break-glass before the commit.** Step 7 is
    the break-glass users and Step 8 the commit, in both Junos templates (it
    was Step 7 Commit, then a second Step 6 after the `commit`); the step no
    longer says "commit again". The WTI break-glass step (Step 10) ends with
    "Save as in Step 7."
99. **SNMP credentials are checked against device syntax.** A community, v3
     user or passphrase with a blank, `?`, `"` or a control or non-ASCII
     character, or longer than 32 (community, user) or 64 (passphrase)
     characters, is refused when it is set. A value already stored that a CLI
     would misread is rendered as a commented NOT SET line with the command
     that sets it again. `device description` and `--description` refuse `?`
     the way the location does (a description is pasted into `set snmp
     description`); one stored with a `?` is rendered commented.
100. **The Junos management filter restricts udp port 161.** When a
     management ACL is rendered and SNMP is configured, the filter gets a
     `permit-snmp` term (the server's /32, then the scope's SNMP client
     ranges) and a `deny-snmp` term, for udp port 161 only, ahead of the
     `default-accept`. The Step 5 text promised a source restriction under
     SNMPv3 that the client list does not give; the filter is it, once applied
     to lo0, and the text says so (and says v3 is unrestricted when no filter
     is rendered).
101. **The server's own address is the first permit of the Cisco access list
     and of the Junos filter.** `--source` (else the detected address) heads
     the VTY ACL and the management filter as a /32 whenever the block is
     rendered, once, so `access-class` cannot cut off tacctl's own ssh; the
     note under "Two server addresses" is now true for the three vendors.
102. **`show running-config view full` is denied by the shipped readonly and
     operator rules.** A `show` deny with `^(running-config view full)( .*)?$`
     stands in front of the `show` permit (it was only the role preset's).
     The three operator `clear` privilege lines (`ip arp`, `arp-cache`, `mac
     address-table dynamic`) are documented as the one exception to "the
     `local` fallback gives no more than the server": the device lowers the
     verb with any arguments, the server permits the single-entry forms only;
     a test names the three. The engineer preset's note says what tacquito
     cannot do: tell exec from configuration mode, so `archive`, `switch`,
     `redundancy`, `hw-module`, `iox`, `app-hosting`, `scripting`, `software`
     and a bare `configure` are refused there too.
103. **A typed space after `-` or `--` is a space.** At the shell's prompt `device
     import -` followed by a space listed the flags, and `log search --` became
     `log search --backend`; a word of dashes only now keeps the blank as
     typed. The setting's usage says space completion assumes bracketed paste.
104. **The legacy importer reads back what 0.2.3 writes.** A command rule with
     an escaped quote, a `\uNNNN` escape or a `]` in its regex was scraped by
     pattern and came back wrong or not at all; the `match:` list is read by
     the YAML loader. `^(?:...)$` is taken off a regex only where what remains
     has its parentheses paired and compiles, so a pre-0.2.3 `^(?:a)|(?:b)$` is
     left alone instead of becoming `a)|(?:b`.
105. **The console policy line logs only a session id.** `session=` in the log
     line of `_console-policy` was the caller-controlled `TACCTL_CONSOLE`
     (passed through `env_keep`); anything that is not a session id is logged
     as `-`.
106. **The rotation scripts do not read a test switch from the environment.**
     The scripts the provisioner runs as root took `TACCTL_ROTATE_TEST=1` from
     the environment of the ssh session, which moved the sudoers and passwd
     paths and skipped the root check. The script now sets `ROTATE_TEST=0` on a
     line of its own; the test suite rewrites that line in its copy.

107. **The role preset's engineer class is `EN-CLASS`.** `tacctl group preset
     roles` creates `engineer` with the Junos class `EN-CLASS`, `tacctl config
     juniper` writes its template user and the engineer permission bits for
     any group that uses it, and `group reset engineer` restores it. The other
     classes are unchanged (`RO-CLASS`, `OP-CLASS`, `RW-CLASS`). A group
     created earlier keeps the class it holds; set it with `tacctl group edit
     <group> juniper-class EN-CLASS` after the devices have the template user.
     The permission bits of the classes are final: the
     viewer's `RO-CLASS` gains `network` (ping and traceroute; `ssh` and
     `telnet` stay denied by its server-sent set) and `OP-CLASS` loses `reset`
     (the operator's set already denied `restart` and `request`). Paste Step 1
     of `tacctl config juniper` again to bring a device up to date. What an
     engineer or operator may do beyond the bits is decided by the server-sent
     deny sets, which need no change on the devices.

108. **`tacctl device show` always names the location, and the walkthroughs do
     not list it as unfilled.** The Location row is `-` when none is set. The
     location belongs to one device, so a walkthrough no longer ends with an
     `Unfilled SNMP values: location (...)` line for it; the commented
     placeholder in the SNMP step still names `tacctl device location <name>
     '<text>'`. The contact, the credentials and the server address are listed
     as before.

109. **`tacctl device config show <name>` prints a registered device's
     walkthrough.** It prints the device's data (name, address, hostname,
     vendor, the scope that covers it and the prefix, description, location),
     then the walkthrough `tacctl config <vendor> --scope <its scope> --name
     <name>` prints, from the same code, with the device's location,
     description and name in the SNMP step. `--protocol tacacs|radius`,
     `--legacy` (Cisco only), `--server` and `--source` are those of `config
     <vendor>`. Only a cisco, juniper or wti device has one: a vendor `other`
     is refused with `tacctl device vendor <name> cisco|juniper|wti`, an
     enrolled Linux host with `tacctl host show <name>`, and a device no
     scope's prefixes cover with `tacctl scope prefixes <scope> add <cidr>`; a
     refusal prints no data block. `tacctl device config` alone prints the
     usage. The row is the engineer's, like `config cisco|juniper|wti`: an
     engineer gets the devices of their own scopes (another scope's device is
     "not found"), an operator is refused, and completion offers the device
     names after `device config show`.
110. **The device's own location is read by SNMP.** `tacctl device add` reads
     the device's `sysLocation.0` next to its `sysName.0` (same credentials,
     timeout and retry) unless `--snmp-location` or `--no-lookup` is given,
     and stores a non-empty answer as the device's location: `Location: <text>
     (read from the device)`. A value the registry does not accept is shown and
     not stored. A device that reports none gets the line `Location not set:
     tacctl device location <name> '<text>'`; at a terminal the add offers to
     enter one instead (blank skips). The add never fails because of it, and a
     device that does not answer says nothing more than the name hint did.
     `tacctl device check` gains a `Location` row (match, differs with both
     values, registry only, device only, or why there is no reading) and
     `syslocation`, `syslocation_match` and `syslocation_error` in `--json`; it
     writes nothing and stays the operator's. `tacctl device location <name>
     --from-device [-y]` reads it now and stores it: an empty answer is
     refused with the reason, and a different registered location is shown
     beside the device's and replaced after a `y` at a terminal, or with `-y`
     (without either it is refused).

## 0.2.2 (2026-10-07)

### What changed

1. **A release install leaves nothing in root's home.** The bootstrap shim
   downloads Go and the release binaries with `wget --no-hsts`, so wget no
   longer writes its HSTS cache (`/root/.wget-hsts`) on the server; found
   by the 0.2.1 release check (`tests/containers/fresh/run.sh --release`).

2. **A device name may be a fully qualified host name of up to 253
   characters.** `tacctl device add sw1.site-a.example <address>` was
   already accepted; the limit was 63 characters for the whole name, and is
   now 253, each dotted part 1 to 63 characters (no empty part, no trailing
   dot): `Invalid device name '<name>'. Use letters, digits, '.', '_' or '-',
   starting with a letter or digit; at most 253 characters, each dotted part
   at most 63.` The `name-mismatch` notice no longer fires when a device
   registered as `sw1.site-a.example` sends `sw1` as its NAS-Identifier (the
   registry name's first label). The `ambiguous-nas-id` notice's remedy says
   that a fully qualified host name tells the devices apart. Enrolled host
   names are unchanged, because a host's name also names its scope
   (`linux-<name>`).

3. **An account whose primary group is `tac-users` is no longer listed in
   it a second time.** 0.2.0 put every account tacctl manages in
   `tac-users` as a supplementary group, and 0.2.1 made `tac-users` the
   primary group but kept the old entry, so `getent group tac-users` still
   listed them. A sync now takes each managed account whose primary group
   is `tac-users` out of the group's member list (`gpasswd -d`) and says so
   once per account; it no longer adds `tac-users` as a supplementary group
   either, except to an account whose primary group could not be changed
   yet. Other accounts in the group are left to the existing cleanup.
   `client-remove.sh` now finds tacctl's accounts by their primary group as
   well when it reports those left without a way to log in.

4. **`group commands remove` no longer drops several rules of a name at
   once, and `group commands add` can place a rule.** When more rules than
   one share the name, `remove` refuses (`[ERROR] Group 'operator' has 2
   rules named 'show'; select one with --match/--action (see 'tacctl group
   commands list operator'), or pass --all.`, exit 1) unless `--match` (the
   rule's regexes, all of them, in order) and `--action` narrow them to one;
   `--all` removes them all, as `remove` did before. A removal names the
   rule it took: `Removed rule #3 'show' (deny, match=[^crypto( .*)?]) from
   group 'operator'.` The name is now compared literally, so `remove
   operator 'sh.w'` warns that there is no such rule. `add --before <name>`
   puts the rule before the first rule of that name (`No rule named 'x' in
   group 'operator'.`, exit 1, when there is none) and `add --first` puts it
   first; without them it goes before the catchall as before. `group
   commands list` gains a `#` column with each rule's position, and the
   `group commands` usage says how tacquito tests a `--match` (anchored at
   both ends, against the arguments joined by spaces).

5. **`config cisco`, `config juniper` and `config wti` say what the server
   now sends and what stays on the device.**
   - **Cisco:** `aaa accounting commands <level>` is printed for every
     privilege level a group uses, not for 1, 7 and 15 only. Once any group
     has command rules, `aaa authorization commands <level>` follows for
     every level in use, with `aaa authorization config-commands` and a
     commented `aaa authorization console` to uncomment for the console
     line. A level where a group has no rules gets its line commented out,
     naming the group and the fix (`tacctl group commands default <group>
     permit`), since the server would deny that group every command. The
     notes say that a group at priv-lvl 15 is kept apart from the
     superusers only by the server's rules, so the `local` fallback lets it
     run everything while the server is unreachable. The shipped
     `cisco.template` and `cisco-legacy.template` take the accounting lines
     from the new `${ACCT_COMMANDS_BLOCK}`; a template copied to
     `/etc/tacctl/templates` before 0.2.2 keeps the 1/7/15 lines it has
     (`tacctl upgrade` writes this release's version beside it as
     `<name>.template.new`). Re-paste the AAA block on Cisco devices.
   - **Junos:** Step 3 no longer turns the `group commands` rules, which
     are Cisco's, into class `allow-commands`/`deny-commands` lines. It is
     a read-only summary of what the server sends per class at login: the
     group's `deny-commands` and `deny-configuration` values with their
     sizes against the 241 and 236 byte limits, or `none`, over TACACS+ and
     over RADIUS (`Juniper-Deny-Commands`, `Juniper-Deny-Configuration`).
     The classes keep their permission bits, and Step 3 lists the `delete
     system login class <class> allow-commands` lines that remove what an
     earlier walkthrough put there. A group whose class is `ENG-CLASS` gets
     the engineer permission bits and its template user. The verify list
     gains `show cli authorization`, and the group summary shows each set's
     size.
   - **WTI:** the Service Name is the factory `wti` again, which per-group
     WTI levels need. A unit set to `shell` by an earlier walkthrough still
     logs every group in at its priv-lvl band but ignores the WTI levels set
     on groups until its Service Name is set back to `wti`. The summary
     shows a group's level set with `wti-level` next to its band
     (`priv-lvl 15 → SuperUser (wti-level override; auto: Administrator)`),
     over TACACS+ and RADIUS, and the hint for an empty SuperUser band
     points at `tacctl group edit <group> wti-level superuser`.
   - The `group commands` usage says that Junos devices do not use these
     rules.

6. **`tacctl group privilege` entries may name a mode.** An entry may start
   with `exec:` (the default when there is none), `exec all:`, `configure:`
   or `configure all:` (`tacctl group privilege add operator 'configure:
   router bgp','exec all: show ip'`); `config cisco` renders it as
   `privilege <mode> [all] level <N> <command>`. `group privilege list`
   shows each mapping's mode in a column, and an unknown mode is refused
   (`Unknown privilege mode 'config' in 'config: router bgp'.`). Entries
   stay in `privileges.<group>` of `tacctl.yaml`. A 0.2.1 binary reports an
   entry with a mode as invalid in `config validate` and prints it after
   `privilege exec level <N>` as it is, so remove such entries before
   rolling back.

7. **`tacctl host show <name> [--all] [--json] [--check]` shows one
   enrolled host in full.** Its connection, its scope and the scope that
   answers its address today (with the drift warning of `host list` and a
   pending staging /32), its address history, pinned keys, sightings,
   notices, the accounts the next sync makes there, and two new records:
   the last enroll or sync (when, by whom, the result or why it failed, the
   client script protocol, the accounts created, updated and removed) and
   the host's facts read over that run's session (OS, sshd version, PAM
   module and version, `useradd`'s UID range). They are kept in
   `/etc/tacctl/hosts/<name>.json`, written by every `host enroll` and
   `host sync` (a failed sync too) and removed by `host unenroll`, and are
   only ever shown; a host not synced since this release shows `not
   recorded (before 0.2.2)`. `--check` logs in read-only and compares the
   host with what tacctl would make it (groups and GIDs, each account's
   UID, primary group and home mode, the PAM files, the client script
   protocol, the host keys against the pins), one line per difference with
   the command that fixes it, exit 1 when there is one. For it the client
   script now records on the host the protocol it ran and the checksums of
   the PAM files it writes (`/var/lib/tacctl-client/protocol` and
   `pam.sha256`; the removal script deletes them). Same tier as `host list`.

8. **`tacctl device add` says what the device calls itself.** With SNMP set
   up, it reads the device's `sysName.0` next to the host-key scan and prints
   `The device calls itself '<sysName>' (SNMP sysName).`; when that is not the
   name given, its `--hostname`, or the first label of either, a warning
   names the fixes (`add --hostname <sysName>, or register it as <name>`) and
   the add goes ahead. A device that does not answer within the timeout (2 s
   by default, one retry), an empty sysName, or no SNMP set up is one info
   line (`No SNMP answer from <address>; no name hint.`), and a NAS-Identifier
   a scan recorded for the address is shown in its place, labelled as such;
   `--no-lookup` skips it. `tacctl device add <address>` with no name offers
   the sysName, lowercased, and takes it after a `y` at a terminal; without a
   terminal or an answer, or for a generic sysName such as a WTI unit's `WTI`,
   it is refused with the usage line. `device check` gains an `SNMP name` row
   (`match` or `differs`) and a `--json` option with a `sysname` field.
   SNMP is v2c or v3 at authPriv (SHA or SHA-256, AES-128), spoken by tacctl
   itself: `tacctl config snmp community|v3-user <user>` asks for the secrets
   without echo (or reads them with `--stdin`) and keeps them in
   `/etc/tacctl/snmp.yaml` (0600, never printed); `config snmp show`, `port`,
   `timeout`, `clear` and `test <address>` complete it, with `snmp.version`,
   `snmp.port`, `snmp.timeout`, `snmp.v3.auth` and `snmp.v3.priv` in
   `tacctl.yaml`. `config snmp` is for administrators only. Nothing of the
   hint is stored.

9. **Each group carries its own device settings, sent by the server at
   login.** `tacctl group junos <group> deny-commands|deny-configuration
   list|add|remove|clear` keeps a group's Junos deny patterns; the server
   sends them, joined into one value, with the group's login class over
   TACACS+ (`junos-exec`) and RADIUS (`Juniper-Deny-Commands`,
   `Juniper-Deny-Configuration`, only where `Juniper-Local-User-Name` is
   sent). A set may not exceed 241 bytes (deny-commands) or 236
   (deny-configuration), the TACACS+ argument limit: `add` refuses a
   pattern that would make it longer, and the render refuses a hand-edited
   one. `tacctl group edit <group> wti-level viewonly|user|superuser|
   administrator|auto` gives a group its own WTI access level instead of
   its priv-lvl band, sent as a `wti` service over TACACS+ (WTI units need
   their factory Service Name `wti`) and as `WTI-Super` over RADIUS.
   `group add` takes `--wti-level`; `group show <group>` prints every
   setting of a group and where it comes from, and is open to the
   read-only tier; `group remove` drops the group's settings. `tacctl
   group preset roles [--dry-run] [--force] [--mgmt-filter <name>]` writes
   starting values for viewer (`readonly`), operator, engineer (created at
   priv-lvl 15 with class `ENG-CLASS` when absent) and superuser: their WTI
   levels, the Junos deny sets of the first three and engineer's Cisco
   command rules; a value already there and different is kept unless
   `--force`, and no user is moved. The settings live in `tacctl.yaml`
   (`junos.<group>`, `wti_level.<group>`). A model without them renders
   `tacquito.yaml` as 0.2.1 did; the RADIUS configuration gains the
   post-auth and reject lines for the new attributes on every install.
   Until the engineer tier (0.2.3), a group's tacctl tier still comes from
   its priv-lvl, so an engineer group at 15 is a superuser on the tacctl
   server: keep engineers out of the server's own scope.

## 0.2.1 (2026-10-07)

### What changed

1. **`tacctl config linux uid` and `config linux uid <user>` only read.** The
   listing and the lookup leave `/etc/tacctl/linux-uids` as it is (a missing
   file stays missing); only `config linux uid <user> <uid>` writes it.
2. **`help`, `-h` and `--help` are open to the read-only and operator tiers.**
   A tier user gets the usage (exit 1, as for everyone) instead of a denial;
   the tiers sudoers rules grant `tacctl help`, `tacctl -h` and
   `tacctl --help`. A word after them is still denied.
3. **`install`, `upgrade` and `uninstall` refuse an argument they do not
   know**, and a `--branch` with no value, before doing anything:
   `Unknown argument: '<x>'` and the usage line (`Usage: tacctl install
   [--branch <name>] [-y|--yes]`, `Usage: tacctl upgrade [--branch <name>]`,
   `Usage: tacctl uninstall [-y|--yes]`), exit 1. `upgrade` has no `-y`
   (it does not ask).
4. **`tacctl upgrade` refreshes the tiers sudoers rules** when
   `/etc/sudoers.d/tacctl-tiers` is installed and differs from this
   release's rules: the file is rewritten after `visudo -cf` accepts the new
   rules (`  Updated: tiers sudoers`, else `  Unchanged: tiers sudoers`).
   The file is never created by an upgrade; when `visudo` refuses the new
   rules the old file stays, a warning names it, and the upgrade goes on.
5. **The `tacctl config` usage lists `mgmt-acl cisco-name [name]` and
   `mgmt-acl juniper-name [name]`.**
6. **The top-level usage lists `device`, `ssh`, `shell` and `completion`.**
   `tacctl` with no command (and `tacctl help`) now shows the verbs a user
   types every day next to `host` and `hash`: `device <subcommand>`, `ssh
   <name|address> [-p <port>]`, `shell [--idle <min>] [-c <line>]` and
   `completion bash|zsh|fish`. They were reachable only from the README and
   the manual page.
7. **`group commands add … --match` refuses a regex with a comma**: `A comma
   cannot be used in --match (the rule line form splits on it); use \x2c`,
   exit 1. A comma used to be split into two matches the next time the rules
   were written.
8. **`user verify` refuses a stored hash with a bcrypt cost above 16**, before
   asking for the password: `bcrypt cost 31 exceeds the verify limit (16);
   tacquito still authenticates it`, exit 1. Such a hash (tacctl writes 10 to
   14) made the check run for hours or days.
9. **`config linux script` and `host enroll` report what stopped them.**
   `config linux script -o <file>` that cannot write the file prints
   `[ERROR] Cannot write <file>: <reason>` and exits 1 (it said `Wrote …` and
   exited 0); without `--server`, a failing `ip route` lookup prints `[ERROR]
   Could not determine this server's address (ip route failed); pass --server
   <address>`, exit 1. `host enroll <host>` prints `[ERROR] Cannot resolve
   '<host>'` for a name that does not resolve and `[ERROR] Could not determine
   this server's address for <host> (ip route failed); pass --server
   <address>` when the route lookup fails, exit 1; both used to end silently
   with the tool's status.
10. **The store migration's stop message no longer names `timeout`**: `the
   daemon load-smoke cannot run (<tacquito binary> is missing), so the
   rendered config cannot be proven to load`.
11. **`tacctl install` over an existing store names a backend whose
    configuration step failed**: `[WARN] <backend>: configuration step failed
    (see above); run 'tacctl upgrade' after the install`, and the install
    goes on.
12. **The upgrade summary keeps the TACACS+ unit note**: `Units: NOT updated —
    the previous unit files are in place (see 'Unit update stopped' above)`
    when the unit update stopped.
13. **`tacctl install --branch <bash release>` stops before building** with
    `[ERROR] '<branch>' is a release of the bash era; install it with its own
    installer: sudo /opt/tacctl/bin/tacctl.sh install`, exit 1, instead of a
    build failure.
14. **The sudoers drop-ins keep the agent socket, and the tiers rules gain
    rows for `ssh` and `device`.** Both files (`config sudoers install` and
    `config sudoers tiers install`) carry `Defaults!/usr/local/bin/tacctl
    env_keep += "SSH_AUTH_SOCK"`, so a `SSH_AUTH_SOCK=… tacctl host …` line
    keeps the agent socket through sudo; the grants stay plain `NOPASSWD:`, so
    a caller cannot hand tacctl another `SUDO_USER`, and tacctl also refuses
    a `SUDO_USER` that is not the account of `SUDO_UID` (`getent passwd
    <uid>`): `SUDO_USER '<name>' is not the account of SUDO_UID <uid>, so
    tacctl access is denied.`, exit 1, logged as `tier DENY user=<name>
    uid=<uid> reason=sudo-user-mismatch`. The read-only tier gets `ssh
    <name>`, `device ssh <name>`, `device list`, `device show`, `device
    notices` and `device ssh-config`; the operator tier also `device check`,
    `scan`, `discover` and `export`. `tacctl upgrade` rewrites an installed tiers file that
    differs (item 4), which is how an installed host picks the rows up.
15. **`host sync <TAB>` and `host unenroll <TAB>` complete the enrolled host
    names** (a read-only or operator user is offered the hosts of its own
    scopes).
16. **Release binaries.** A release tag publishes `tacctl-<tag>-linux-amd64`,
    `tacctl-<tag>-linux-arm64`, `SHA256SUMS` and `SHA256SUMS.sig` (an
    `ssh-keygen -Y` signature by the release key, whose public half is
    `release/allowed_signers`). When the clone is exactly at a release tag,
    the bootstrap shim, `tacctl install` and `tacctl upgrade` download the
    binary for the host, verify the signature, the checksum and the commit
    the binary was built from, and install it (`Installing the <tag> release
    binary (linux/<arch>, verified)`); when any of that fails they print
    `Release binary for <tag> not used (<reason>); building from source.` and
    build as before. A branch never downloads. `docs/releasing.md` is the
    release procedure (`make release-assets`, `make release-verify`).
17. **arm64 hosts.** The bootstrap shim installs the Go toolchain for the
    host's architecture (`go<version>.linux-arm64.tar.gz` on aarch64, amd64
    on x86_64); on any other architecture it cannot download Go, and says so
    naming the architecture.
    `bin/tacctl.sh --build <out> --goarch <arch>` cross-builds.
18. **The tacquito authentication lines name the device.** A new source patch
    (`patches/0003-authen-log-conn-remote-addr.patch`, applied by `install`
    and `upgrade`) makes tacquito log `accepting user [<user>] from [<address>]
    using a bcrypt password` and `failed to validate the user [<user>] from
    [<address>] using a bcrypt password`; `tacctl log search <user>` and
    `tacctl log failures` lines gain `from [address]`, the address the device
    connected from (`unknown` when the server has none).
19. **`tacctl completion zsh` and `tacctl completion fish`** print the zsh and
    fish completion scripts (`tacctl completion bash|zsh|fish`; other shells
    are refused with that usage line). They are print-only: `install` and
    `upgrade` still write only the bash script. The words and the live names
    are the same as bash's.
20. **New: `tacctl device`, the device registry.** It names the network devices
    that authenticate against the server (`device list|show|add|remove|rename`,
    the field getter/setters `address|hostname|vendor|port|description`,
    `legacy-ssh`, `stale-days`, `notice`, `notices`, `import`, `export`) in
    `/etc/tacctl/devices.yaml` (0600, `version: 1`, own lock, atomic write). It
    never touches `store.yaml`: scope, state (`configured`/`unconfigured`) and
    vendor tag are looked up per display. A device is found by name or by its
    registered address; enrolled Linux hosts appear read-only as `linux`
    entries in one namespace. Writes are administrator-only and take a
    snapshot first; snapshots, `backup diff` and `backup restore` include the
    file. `list` and `show` (read-only tier and up) and `export` (operator
    tier and up) show a tier user only the entries of its own scopes.
21. **Device and host names are checked for duplicates and generic names.**
    `device add` and `device rename` refuse a name already taken (compared
    without regard to case, across the registry and the enrolled hosts) or an
    address already registered, and a generic name (`switch`, `router`,
    `cisco`, `ubuntu`, `ip-10-0-0-1`, ...) with the command that names the
    device and the same `device add` line with `--allow-generic` (every other
    flag as given); `--allow-generic` registers it anyway and the device
    carries a `generic-name` notice (`device notices`, `device notice <name> ack|unack
    <kind>`). `host enroll` refuses a name that is a registered device or a
    generic name (give another `--name`); a host enrolled under a generic name
    earlier is not refused and carries the notice.
22. **New: `tacctl shell [--no-history] [--idle <min>] [-c <line>]`**, an
    interactive prompt (`tacctl> `) where each line is a tacctl command
    without the `tacctl`. It runs as the invoking user and runs each line as
    `sudo [-n] tacctl <words>` with the terminal attached (`-n` for tier
    users), so sudo's policy and log and the tier gate apply per line. Lines
    are split with quotes and backslash only (no pipes, redirections,
    variables or separators); `help [<command>]`, `history`, `exit`/`quit`
    are the shell's own words. `help` prints the usage of `tacctl` (with a
    Shell section for the keys), `help <command>` the block `tacctl <command>`
    prints. Tab completes commands, flags and live names; a second Tab lists the
    matching words alone, alphabetical, in columns that fit the terminal
    (as bash does), without the shell's own words; `shell` is not offered
    inside the shell, and typing it says so. `?` inserts nothing and shows
    help for the cursor's position (Junos style): where words can come,
    `Possible completions:` with one row per word, alphabetical, with its
    argument column and description (commands as the rows of `help`, a
    family's verbs as its usage rows, flags with their description from the
    usage, device and host names with `<vendor> <address> <scope>` from
    `_completion-names <kind> --desc`, filtered to the caller's scopes as
    the names are); after a command that takes arguments, its usage lines,
    its options not yet on the line, and what comes next (`Next: <username>
    <group>`, `Next: <Enter> to run`). Inside quotes, or after a backslash
    (`\?`), `?` is typed as a character. A list of more than 40 entries (Tab's or `?`'s) asks first, as bash
    does: `Show all 45 devices? [y/N]` (the kind of the entries: devices,
    hosts, users, scopes, commands, options, choices, ...); `y` shows it,
    any other key or Ctrl-C prints how to narrow it (`type more letters to
    narrow it (e.g. core0…<Tab>)`) and gives the line back. Help from `?`
    taller than the terminal is paged inside the shell (no external pager):
    a screenful, then `-- more (Space: page, Enter: line, q: quit) --`;
    `q` or Ctrl-C stops and gives the prompt and the line back. Tab's
    column lists are not paged. Lists and help start below the
    line typed (the line stays, as in bash) and the prompt comes back with
    it; flags are completed only after a `-`. When a tier user's line is
    refused by the tier, the shell prints the tier denial without sudo's
    own `a password is required` line. Ctrl-R
    searches the history,
    Esc-b/Esc-f move by word, Ctrl-C cancels the line or the running command,
    Ctrl-Z is ignored. The history is `~/.local/state/tacctl/history` (0600,
    1000 lines), with secrets redacted (`scope secret lab set …(redacted)`).
    With stdin not a terminal (`tacctl shell < file`) the lines run in order
    and the first non-zero status stops the run and is the exit status.
23. **Host keys are pinned.** `device add` reads the device's ssh host keys
    (`ssh-keyscan -T 5 -p <port> -t ed25519,ecdsa,rsa <address>`, as root),
    pins them in `devices.yaml` (`host_keys:`) and prints each `SHA256:`
    fingerprint with the console command that shows it on the device. A
    device that does not answer is refused (`No ssh host key could be read
    from <address> port <port> (ssh-keyscan); nothing was changed.`) unless
    `--no-host-key` is given, which registers it unpinned with a
    `hostkey-unpinned` notice. `--host-key SHA256:<fp>` registers only when
    the device offers a key with that fingerprint, and pins that key alone.
    `host enroll` and `host sync` pin an enrolled host's keys once, from the
    keys both the host's own `/etc/ssh/ssh_host_*_key.pub` (read over the
    enrolment's authenticated ssh connection) and an `ssh-keyscan` of the
    target hold; a key type the two disagree on pins nothing (both sets
    printed, `host hostkey-mismatch` logged), a type only one has is
    reported, unreadable key files or a host that does not answer pin
    nothing (with a warning; the enrolment succeeds); `--local` is not
    pinned. A later sync compares the key files with the pin: a difference
    is reported and the pin stays.
    `host unenroll` drops the host's pins. An import never changes an
    existing pin.
24. **New: `tacctl device hostkey <name> [show|accept [-y]|set SHA256:<fp>]`**
    (administrators only) shows the pinned fingerprints, or re-pins: `accept`
    re-scans and pins every offered key after confirmation, `set` pins only
    the key with that fingerprint. Both work for devices and enrolled hosts,
    and log `device hostkey accept|set name=<name> keys=<n> by=<user>` to
    syslog. Nothing else changes a pin.
25. **`/var/lib/tacctl/ssh/known_hosts` is generated** (root, 0644, in a
    0755 directory) from the pinned keys on every registry write and after
    `backup restore`: one `<name> <type> <key>` line per key, for ssh's
    `HostKeyAlias` lookup. `/var/lib/tacctl` is 0711 (every user may pass
    through it, only root may list it): `install`, `upgrade`, the first
    write of `known_hosts` and the Linux build cache set it. `uninstall`
    removes the file and its directory.
26. **New: `tacctl ssh <name|address> [-p <port>] [-- <ssh args>]`** (`device
    ssh` is the same) opens an ssh session to a registered device or an
    enrolled host as the invoking user, never root. Only an active tacctl
    user (in the store, not disabled) whose scopes include the entry's may
    connect, at every tier, superusers included; a local account that is not
    a tacctl user (`'<user>' is not a tacctl user; …`), a caller outside the
    scope (`'<user>' has no access to scope '<scope>' (device <name>)`) and
    an entry in no configured scope are refused, each logged as `ssh DENY
    user= device= scope= reason=` (auth.warning). A disabled user has no
    tier, so the tier gate refuses it first (`'<user>' has no active tacctl
    user, so tacctl access is denied.`, logged as `tier DENY user=<user>
    tier=none cmd=ssh <name>`); a disabled superuser, whom no tier gate
    stops, is refused by `tacctl ssh` itself (`ssh DENY … reason=disabled`). The
    session is logged (`ssh user=<user> device=<name> addr=<address>`,
    auth.info), and ssh runs through `sudo -u <user> -H` with the terminal,
    logging in as the invoking user, by password only: no agent socket, no
    key, no identity, no other login, and no way to name one; an enrolled
    host's enrolment account is never used. Its exit status is tacctl's. Every
    session gets `-o ConnectTimeout=10 -o PubkeyAuthentication=no -o
    PreferredAuthentications=keyboard-interactive,password` (`wti`:
    `PreferredAuthentications=password`); `legacy-ssh` devices the SHA-1 key
    exchanges and `ssh-rsa`; pinned devices `-o
    UserKnownHostsFile=/var/lib/tacctl/ssh/known_hosts -o
    GlobalKnownHostsFile=none -o StrictHostKeyChecking=yes -o
    HostKeyAlias=<name> -o UpdateHostKeys=no`. An unpinned device prints its
    `hostkey-unpinned` notice first. Run by root itself it refuses (`tacctl
    ssh runs ssh as the user who invoked it; run it from your own account,
    not as root`), without a terminal too (`a terminal is required`); an
    unregistered address is refused with the `device add` command. After an
    ssh exit 255 on a pinned device whose key changed, tacctl prints the
    pinned and offered fingerprints, the vendor's console command and
    `tacctl device hostkey <name> accept|set`. `tacctl ssh <TAB>` completes
    the device names of the caller's scopes.
27. **New: `tacctl device ssh-config`** prints an `ssh_config` fragment (one
    `Host` block per device and enrolled host the caller may see, with
    `PubkeyAuthentication no`, the password methods, the legacy algorithms
    and, for a pinned entry, the same `UserKnownHostsFile`,
    `GlobalKnownHostsFile none`, `StrictHostKeyChecking yes`, `HostKeyAlias`
    and `UpdateHostKeys no` lines; no `User` line, so ssh logs in with the
    local username) and on stderr how to Include it from `~/.ssh/config`.
    Print-only; open to the read-only and operator tiers, filtered to their
    scopes.
28. **The host provisioning account must not be a tacctl user.** `host
    enroll` refuses a target whose ssh login (the `user@` of the target, else
    the invoking user's name) is a tacctl user: enrolment uses a local
    account that does not authenticate through tacctl. `host sync` warns
    about an existing enrolment that uses one.
29. **New: `tacctl device scan [--full] [--since <dur>] [--backend <id>]`**
    (operator tier and up) reads which devices talked to the server into the
    seen cache `/var/lib/tacctl/devices-seen.json` (0600, derived, not
    snapshotted): the tacquito journal (`journalctl <units> -o json
    --output-fields=MESSAGE`, resuming after its cursor; the patched
    `accepting user`/`failed to validate the user … from [address]` lines,
    `bad secret detected for ip`, `has no secret providers` (no scope covers
    the address), and at log level 30 `prefix secret provider matches
    remote`) and FreeRADIUS's `tacctl-auth.log` with
    its rotations (resuming by inode and offset, following copytruncate and
    gzip). The first scan reads the last `stale-days` days, `--full`
    everything the logs hold, `--since` that stretch. It prints each
    backend's window, re-scans the pinned host keys (never re-pinning), and
    lists the open notices. Records unseen for twice `stale-days` are dropped.
30. **New: `tacctl device discover [--all] [--backend <id>]`** scans, then
    lists the addresses that authenticated without being registered (scope,
    vendor tag, first/last seen, count, last user, outcome, NAS-Identifier)
    with a ready `tacctl device add <name> <address>` line each; `--all`
    adds the addresses only ever refused.
31. **New: `tacctl device check <name>|--all`**: scope, vendor tag, last seen,
    reachability (a 3-second TCP connect to the ssh port) and the offered host
    keys against the pin, then the notices.
32. **`device list` and `device show` print the seen data**: LAST SEEN (`<time>`,
    `rejected <time> (bad secret)`, `never`), BY, VIA, `stale` after
    `stale-days`, and `seen data as of <time> (tacctl device scan to refresh)`;
    `--json` gains a `seen` object. `list --scan` scans first, `list --probe`
    adds a REACH column (operator tier and up).
33. **Scan-time device notices**: `ambiguous-nas-id`, `generic-nas-id`,
    `name-mismatch`, `duplicate-address`, `identity-changed`, and from the
    host-key re-scan `hostkey-changed` (not acknowledgeable; only `device
    hostkey accept|set` clears it), `hostkey-added` and `hostkey-unreachable`.
    They appear in the scan output, `device list|notices|show` and a new
    `Device notices: <n> (tacctl device notices)` section of `tacctl status`
    (the first five; `none` when every notice is acknowledged; no section
    without registered devices or enrolled hosts).
34. **No `login failure` lines after a successful Linux login.** tacquito no
    longer sends a server message with a failed TACACS+ authentication (source
    patch 0004). sshd could not show it during password login and printed one
    `login failure` per wrong password after the next successful login.
35. **Linux UIDs come from 80000-89999 only** (they were given out from
    20000 up, inside local `useradd`'s default range). 80000-89999 is above
    the distributions' `useradd` range (`UID_MAX 60000` on Debian, Ubuntu
    and the RHEL family) and systemd's reserved numbers (60001-60513,
    61184-65519, 65534/65535), inside the range systemd leaves unused
    (65536-524287) and below the usual `/etc/subuid` start (100000). tacctl
    gives out UIDs (and the matching primary GIDs) from that range, after
    the highest one given so far; a removed user's number stays reserved and
    is never reused. Existing numbers are moved once (item 52). Past 89999
    the script is refused: `[ERROR] No UID left for '<user>': every number
    of 80000-89999 has been given out (UIDs are never reused).` and `Give it
    a free number of the range by hand: tacctl config linux uid <user>
    <uid>`, exit 1. `config linux uid <user> <uid>` refuses any other value:
    `UID must be a number from 80000 to 89999: tacctl gives out UIDs (and
    the matching GIDs) in that range only.` (it took 1000 and up). An entry
    of `/etc/tacctl/linux-uids` outside the range is listed as `outside
    80000-89999: not used on hosts`, and its user is left out of the scripts
    with `Skipping '<user>': its UID <uid> is outside 80000-89999, so no host
    gets an account for it.` `--allow-uid-mismatch` takes the highest number
    of the range that is free on the host (it took the host's next free UID,
    outside any range).
36. **The client script manages an account only when it created it and its
    UID is in 80000-89999.** Before any change it reads the account's UID on
    the host. Any other account (one tacctl did not create, or one it created
    whose UID is outside the range) is never created, expired, deleted or
    otherwise changed, with one exception: it is taken out of tacctl's own
    groups (`tac-users`, `tac-readonly`, `tac-operator`, `tac-superuser`,
    `tac-console`) with `gpasswd -d`, and nothing else on it changes (UID,
    home, password, shell, expiry, full name): `'<user>': removed from
    tacctl's groups (tac-users, tac-<tier>); it is a plain local account
    again.` An out-of-range account tacctl created is reported (`'<user>' has
    UID <uid>, outside 80000-89999: tacctl changes nothing on it but its
    membership in tacctl's groups, although it created it.`); one it created
    in 20000-29999 is renumbered first (item 52).
37. **`--adopt` is gone** (`host enroll`, `host sync` and the client script:
    `Unknown option: '--adopt'`). A local account named like a tacctl user
    that tacctl did not create no longer stops the install or sync: that user
    gets no account on that host (`'<user>': this host has a local account of
    that name that tacctl did not create, so '<user>' gets no TACACS+
    account here. The local account is left as it is.`), and the rest goes
    on. Accounts an earlier release adopted are reported once (`Accounts an
    earlier tacctl adopted are no longer tracked: <names>. Only their
    membership in tacctl's groups is removed.`) and, in that same run, taken
    out of tacctl's groups (item 36); they are not tracked after that. The
    summary counts the accounts tacctl manages on the host and names the
    users it refused there: `<host>: synced (4 users; 1 refused: carl).` and
    `Host '<host>' enrolled (4 users; 1 refused: carl).` (with none refused,
    `synced (<n> users).`, and `1 user` for one), read from the script's last line `[INFO]
    Accounts: <n> managed by tacctl here[; refused: <names>].`
38. **Removed users' accounts are deleted.** `host sync`, `host enroll` and
    the client script delete (`userdel`) the accounts tacctl created for
    users no longer in the host's scope or no longer tacctl users, and their
    per-user group when it is now empty: `Deleted account '<user>': no longer
    a TACACS+ user here (its UID <uid> stays reserved on the tacctl server,
    never reused).` (they were expired). Accounts expired that way by an
    earlier release are deleted at the first sync. A disabled user's account
    is still only expired (`'<user>' has no TACACS+ login here now
    (disabled): account expired, files kept.`) and re-activated when the
    user is enabled; so are the accounting sink's. A user still logged in is
    expired and deleted at the next sync (`Could not delete '<user>' (userdel
    failed; still logged in?): …`).
39. **Home directories of removed users: asked, forced or kept.** On a
    terminal, `host sync` and `host enroll` read the host's `getent passwd`
    over the same ssh connection before anything runs there (read-only, no
    sudo), print `<host>: removed users with an account there (deleted by
    this run): <users>` and ask `Delete /home/<user> of removed user
    '<user>'? [y/N] ` for each; `--remove-home` (both verbs, and the client
    script) deletes them without asking; with no terminal and no flag
    nothing is asked. A home that is kept is moved out of reach of a later
    local account with the same UID: to `/home/.tacctl-removed/<user>-<YYYYmmdd-HHMMSS>`
    (`/home/.tacctl-removed` is root's, 0700; the moved tree is made
    root:root with `chown -hR`, never following a link, its top 0700), and
    the host prints `home kept: /home/.tacctl-removed/<user>-<time>`. The
    host deletes or moves a home only when it is a directory directly under
    `/home`, not a symbolic link, owned by the account and no other account's
    home (else `home kept in place: <home> (<reason>)`), and never follows a
    link inside it; a home on another file system than `/home`, or a
    `/home/.tacctl-removed` that is not a real directory, keeps it in place
    with a warning.
40. **The install script's header has a protocol.** After `TAC_USERS` it sets
    `TAC_INACTIVE` (the scope's disabled users and the accounting sink),
    `TAC_REMOVE_HOMES` (names, or `*`), the UID range (item 53) and
    `TAC_PROTOCOL=4`; the script body refuses a header of another protocol
    before changing anything (`This script's header speaks protocol <n> and
    its body protocol 4: they were not written by the same tacctl. …`).
    `TAC_USERS` lines are `name:tier:uid` for every host, and
    `name:tier:uid:shell` for the tacctl server's own accounts (item 55).
41. **Enrolled hosts have a recorded address.** `host enroll` and `host
    sync` record the address the enrolment's ssh connection reached (the
    host's side of sshd's `SSH_CONNECTION`, read over the same connection
    after the script) in `devices.yaml`'s `hosts:` section (`address:`),
    cross-checked with what the target's name resolves to (`<host>: the
    enrolment session reached <a>, but '<name>' resolves to <b>; recorded <a>
    …` when they differ; the resolution is recorded when sshd reports
    nothing); `--local` records `127.0.0.1`, the address its own logins
    reach the server from. The device registry uses it: `device add` and
    `device address` refuse it (`<address> belongs to the enrolled host
    '<name>'.`), `device show <address>` and `tacctl ssh <address>` find the
    host, sightings (TACACS+ `from [address]`, RADIUS clients) are attributed
    to it, and `device discover` no longer lists it as unregistered. A sync
    that finds another address records it, logs `host address-changed name=
    old= new=` (auth.warning), says `<host>: its address changed from <old>
    to <new>; …` and raises the `address-changed` notice (with the scope
    prefix to add when the host's scope does not cover the new address),
    which `device notice <host> ack address-changed` acknowledges.
    `host unenroll` forgets the address with the pins.
42. **`host enroll` and `host sync` warn when the host's local `useradd` can
    give out tacctl's UIDs**: they read `/etc/login.defs` (`UID_MIN`,
    `UID_MAX`; read-only, over the same connection) and, when the range
    overlaps 80000-89999 (the default `UID_MAX 60000` does not; one raised
    to 80000 or more does), print `<host>: local useradd there gives out
    UIDs <min>-<max> (/etc/login.defs UID_MIN/UID_MAX), which overlaps
    tacctl's 80000-89999:` and suggest keeping `UID_MAX` below 80000, once
    per host and run. tacctl never edits the file.
43. **An upgrade that changed nothing says so**: when no file was updated,
    no unit, binary or config changed and no backend has a note, the summary
    head is `Already Up to Date (source unchanged at <commit>)` instead of
    `Scripts Updated (source unchanged at <commit>)`.
44. **`host enroll` and `host sync` on a terminal no longer end each host
    with ssh's `Shared connection to <host> closed.`** (the script run uses
    `-o LogLevel=ERROR`; ssh's errors still show).
45. **New: `tacctl host target <name> [<[user@]host>] [--port <n>]
    [--identity <file>|--no-identity]`** (administrators only). With only a
    name it shows how the enrolled host is reached: target, port, identity,
    server address, recorded address, scope and method. A change is tested
    before anything is written: tacctl logs in to the new target as `host
    enroll` and `host sync` do (the invoking user's ssh, agent, port and
    key), checks that the login is root or may use sudo (sudo that asks for
    a password is refused without a terminal, and warned about with one),
    reads the host's ssh keys over that session and compares them with the
    pinned ones (`The host reached is not '<name>' as pinned: its ssh keys
    differ; nothing was changed.`, with both fingerprint sets), and records
    the address it reached (item 41). A login that is a tacctl user is
    refused as at enrollment, and a host enrolled with `--local` has no
    target (`'<name>' is this server (enrolled with --local); …`). Then the
    registry line is rewritten in place (scope, server and method kept)
    after a snapshot, and `host target name= target= port= by=` is logged
    (auth.info). No script runs on the host. `host target <TAB>` completes
    the enrolled names.
46. **New: `tacctl console show|tiers|user|idle-timeout|agent-forwarding|
    ssh-escape|system-shell`** with `/etc/tacctl/console.yaml` (0600,
    snapshotted, in `backup diff` and `restore`; absent means the defaults:
    the console on for every tier, `system-shell` for superusers only,
    `/bin/bash`, idle timeout 30 minutes, agent forwarding and ssh escape
    off). `show` (operator tier and up) prints the switch per tier, the
    settings, a table of each user of this server's scope with its tier,
    effective shell and why (`user override`, `tier readonly disabled`), and
    the server's pieces: the `tacctl-console` symlink, the `/etc/shells`
    line, sshd's drop-in and what `sshd -T -C user=<user>` reports, with a
    red warning when the drop-in is missing or sshd still allows TCP
    forwarding for a console user. Changes to the tier switches, a user
    override and agent forwarding print `Apply to the accounts: tacctl host
    sync <name>`; the commands change `console.yaml` only. The top-level
    usage lists `console`. New paths:
    `TACCTL_SSHD_DROPIN` (default
    `/etc/ssh/sshd_config.d/tacctl-console.conf`) and `TACCTL_SHELLS_FILE`
    (default `/etc/shells`).
47. **Tiers sudoers:** rows `_console-policy` (every tier: the console
    reads its settings with it), `console show` and `console check`
    (operator); the `Defaults!` line is now `env_keep += "SSH_AUTH_SOCK
    TACCTL_CONSOLE"` in both generated sudoers files (the console's
    session marker). Picked up by `tacctl upgrade` (item 4);
    administrators using the opt-in drop-in re-run `tacctl config sudoers
    install`.
48. **New: the login console `tacctl-console`.** Started under that name
    (a symlink to `tacctl`; as a login shell, `-tacctl-console`) tacctl is
    `tacctl shell` with a `<host>> ` prompt and a banner, runs each line as
    `sudo [-n] TACCTL_CONSOLE=<session> /usr/local/bin/tacctl <words>`,
    starts nothing else, and discards the login environment but `TERM`,
    `LANG`/`LC_*`, `HOME`, `USER`, `LOGNAME` and `SSH_CONNECTION`,
    `SSH_CLIENT`, `SSH_TTY` (`PATH=/usr/local/bin:/usr/bin:/bin`). It asks
    the server for its settings once per session (`_console-policy`).
    `-c '<line>'` (sshd's remote command: `ssh <server> 'user list'`) runs
    one tacctl line; `scp`, `sftp`, `rsync` and every other program are
    refused with `the tacctl console does not run programs; file transfer
    is not available`, exit 126, and any other argument with `the tacctl
    console takes no options`. Standard input that is not a terminal runs
    as a batch. The session ends after the idle timeout at the prompt
    (`tacctl console idle-timeout`, default 30 minutes). Sessions and
    refusals are logged to syslog (tag `tacctl-console`: `console start`,
    `console end … reason= lines= status=`, `console DENY … first=`), each
    line in sudo's log as well. The test knob `TACCTL_TEST_CONSOLE_ENV=1`
    (`-tags testknobs` builds) keeps `TACCTL_*` and `PATH` for the test
    sandbox.
49. **New console word `system-shell`:** starts the user's system shell
    (`/bin/bash`, `console system-shell path`) as themselves, without
    arguments, with the console's environment and `SHELL=<path>`, logged
    with start, end, status and duration (`console system-shell
    start|end`); superusers only by default (`console system-shell tiers
    <csv>|none`); refused for other tiers with the command that enables it
    (`console system-shell DENY`); not available through `-c` or in a
    batch (exit 126); the idle timer does not run while it does; `help`
    and Tab name it only in the console.
50. **`tacctl ssh` inside a console session** runs ssh with `-F /dev/null`
    (no `~/.ssh/config` or `/etc/ssh/ssh_config`), `-o
    PermitLocalCommand=no -o ControlMaster=no -o ClearAllForwardings=yes -o
    ForwardAgent=no`, `-o EscapeChar=none` (`console ssh-escape enable`
    keeps `~.`/`~C`), and the target after `--`, so words after the name's
    `--` are only the remote command (one starting with `-` is refused); it
    refuses a device or host with no pinned host key (`'<name>' has no
    pinned host key, so the console does not connect to it; an
    administrator pins it: tacctl device hostkey <name> accept`, logged
    `reason=unpinned`). Every `tacctl ssh` now also logs `ssh end user=
    device= status= duration=` when the session ends; from a console
    session its log lines end with `console=<session>`.
51. **`tacctl shell`: a superuser's lines run `sudo` without `-n`**, so
    sudo asks for the network password on the terminal when a line needs
    it (once; sudo's cache applies) and superusers' write verbs work from
    the shell and the console; readonly and operator lines (and those of a
    `tac-users` member in no tier group) keep `-n`.
52. **UIDs given out from 20000 up are renumbered once to 80000-89999**, at
    the same offset (20005 becomes 80005). On the server, the first `config
    linux uid`, `config linux script`, `host enroll` or `host sync` rewrites
    every entry of `/etc/tacctl/linux-uids` in 20000-29999 (users and
    removed users alike), keeps the old file as
    `linux-uids.pre-renumber-<UTC time>`, replaces it by a rename, prints
    `Renumbered <n> entries of /etc/tacctl/linux-uids from 20000-29999 to
    80000-89999 (the same offset; the old file is kept as …).` and logs
    `uid-map renumbered <n> entries from=20000-29999 to=80000-89999
    backup=<file>` (auth.info); after that there is nothing left to do and
    nothing is said. A number that is already another name's refuses it,
    nothing changed: `Cannot renumber /etc/tacctl/linux-uids from
    20000-29999 to 80000-89999: '<user>' (<old>) would become <new>, which
    is already assigned to '<other>'. Nothing was changed.` and `Give
    '<other>' another number first: tacctl config linux uid <other> <uid>`
    (exit 1 for the commands that write a script; a warning for `config
    linux uid`, so it can make that change). On a host, the next enroll or
    sync renumbers each account tacctl created there with a UID in
    20000-29999, listed, disabled or removed (a removed user's account is
    then deleted as before): `usermod -u <new>` (which re-owns the home
    directory tree), `groupmod -g <new>` for its own group (named like it,
    GID the old UID, no other member), `usermod -g <new>` when the primary
    GID still is the old one, and the home's files that kept only the old
    group follow it: `'<user>': renumbered <old> -> <new> (home re-owned)`
    (`(home not fully re-owned)`, with the `chown -hR --from=<old> <new>
    <home>` to finish it, when usermod changed the UID but failed on the
    home).
    Files outside the home that keep the old UID or GID are listed, never
    changed (a scan of `/home`, `/tmp`, `/var/tmp`, `/var/spool/cron` and
    `/var/mail`, at most 20 paths): `'<user>': these files still carry its
    old number <old> and were left as they are (chown -h <new>:tac-users <file>
    gives them back):`. The account is left exactly as it is for that run,
    and named as refused in the summary, when the new UID or GID belongs to
    another account or group there (`'<user>': not renumbered from <old> to
    <new>: UID <new> belongs to '<other>' here. …`) or the user has
    processes (`… processes run as UID <old> (still logged in?). The account
    is left as it is until the next sync.`; `pgrep -u`, or `/proc` without
    pgrep). Accounts in 20000-29999 that tacctl did not create are never
    touched. The summaries count them: `<host>: synced (3 users; 1
    renumbered).`, from the script's `[INFO] Accounts: <n> managed by tacctl
    here; <k> renumbered[; refused: <names>].` Kept homes under
    `/home/.tacctl-removed` are root's already and stay as they are.
53. **New: `tacctl config linux uid-range [<min>-<max>]`**, and hosts that
    cannot hold the range are refused. The UID range is `linux.uid_min` and
    `linux.uid_max` in `tacctl.yaml` (default 80000-89999, one range for all
    hosts). `uid-range` with no argument prints `Linux UID range:
    <min>-<max> (default|tacctl.yaml; one range for all hosts)` and the
    range `linux-uids` is numbered for. A new range is refused, nothing
    changed, when it holds fewer than 1000 numbers, starts below 1000, ends
    above 4294967293, or overlaps systemd's reserved numbers (60001-60513,
    61184-65519, 65534-65535, 524288 and up): `Cannot use UID range
    <range>: <reason>.`, exit 1; one that overlaps `useradd`'s default
    1000-60000 is accepted with a warning. A change moves every entry of
    `linux-uids` by the offset between the two starts (the old file kept as
    `linux-uids.pre-renumber-<UTC time>`, `uid-map renumbered <n> entries
    from= to= backup=` logged as in item 52) and logs `uid-range set
    from=<old> to=<new>` (auth.info); it is refused, nothing changed, when
    the new range overlaps one the file was numbered for (`… it overlaps
    <range>, a range the file was numbered for (hosts may still have
    accounts there). Nothing was changed.`), when an entry would land past
    its end, or when a number is another name's. A range grown or shrunk at
    the same start moves nothing. `linux-uids` records its range in a first
    line `# range <min>-<max>` and the earlier ones in `# previous <min>-<max>
    …`; a file without the record is taken as numbered for 20000-29999 when
    it has entries there, else for 80000-89999 when it has entries there.
    A range set by hand in `tacctl.yaml` is applied by the next command
    that reads the file, and one that cannot be used stops those commands:
    `The Linux UID range in tacctl.yaml (<range>) cannot be used: <reason>.`
    The script header carries the range (`TAC_UID_FIRST`, `TAC_UID_LAST`)
    and the earlier ones (`TAC_UID_PREVIOUS`); the script refuses a header
    without a valid range (`The header has no valid UID range …`) and
    moves accounts it created in any earlier range by offset (item 52's
    rules), an account whose new number would fall outside the range being
    left as it is and refused. Before anything runs on a host, `host
    enroll` and `host sync` read its `/proc/self/uid_map` and `gid_map`
    (this server's for `--local`) and refuse a host whose user namespace
    cannot hold the range: `'<host>' cannot hold UIDs <range>: its user
    namespace maps only <ranges> (an unprivileged container). Give it an
    ID map that covers <range>, run it privileged, or choose a range it can
    hold: tacctl config linux uid-range <min>-<max> (one range for all
    hosts).` (`Enrollment of <host> refused; nothing was changed.`; a sync
    leaves that host alone and exits 1). `host target` warns about such a
    host. The test knob `TACCTL_TEST_PROC` (`-tags testknobs` builds)
    stands for `/proc/self`.
54. **List tables: rules as wide as the table; `user list` shows the UID.**
    Every list (`user`, `group`, `scope`, `backend`, `backup`, `host`,
    `device` lists, `device discover`, `console show`'s users,
    `config linux uid` and `builds`, `group commands list`, `scope devices`)
    is one table: the title, a rule as wide as the table, the column header,
    a rule as wide as the table, the rows. Column widths follow the content;
    no line ends in a space. `user list` has a UID column after USERNAME, read
    from `/etc/tacctl/linux-uids` (`-` for a user with none; a listing never
    assigns one), and `user show <user>` has a `UID:` line. A detail view's
    underline is 44 dashes, or the width of its title when that is longer.
55. **The login console is provisioned on the tacctl server.** `host
    enroll --local` and `host sync` of that host give each tacctl user of
    its scope the login shell `console.yaml` decides (`useradd -s`, `usermod
    -s`: `'<user>': login shell is now the tacctl console.` or `… now
    /bin/bash.`) and put console users in `tac-console` (taken out of it
    when they get bash); the summary counts them (`authsrv: synced (3 users;
    2 with the console).`). Before the script runs, when any user gets the
    console, `/etc/shells` gets the line `/usr/local/bin/tacctl-console` and
    sshd gets the drop-in `/etc/ssh/sshd_config.d/tacctl-console.conf`
    (`Match Group tac-console`: `ForceCommand /usr/local/bin/tacctl-console`,
    `DisableForwarding yes` (left out, with `AllowAgentForwarding yes`, under
    `console agent-forwarding enable`), `AllowTcpForwarding no`,
    `AllowStreamLocalForwarding no`, `X11Forwarding no`, `PermitTunnel no`,
    `PermitTTY yes`, `PubkeyAuthentication no`, `ClientAliveInterval 300`,
    `ClientAliveCountMax 2`), each reported `Installed:`, `Updated:` or
    `Unchanged:`. Every change of the drop-in is checked with `sshd -t`;
    when sshd refuses it the previous file comes back (`sshd refused the
    console's drop-in; … was put back as it was:` and sshd's words), else
    sshd is reloaded (`systemctl reload ssh.service`, or `sshd.service`).
    After the script the check of `console check` runs. Without
    `/usr/local/bin/tacctl-console` nobody gets the console (`… is missing,
    so no account gets the login console now`). Every other host, and
    `config linux script`, keep three fields and never touch a shell.
    `host unenroll` of the server gives tacctl's accounts `/bin/bash` back
    (the remove script, for every account it created with the console
    shell; any other account with that shell is named and left) and removes
    the drop-in and the `/etc/shells` line. With `ForceCommand` every login,
    remote command and subsystem of a console user (sftp and
    `internal-sftp` included) reaches the console as `tacctl-console -c
    /usr/local/bin/tacctl-console`; the console takes the client's command
    from `SSH_ORIGINAL_COMMAND` (none: a login) and the `-c` guard decides
    it as before. New: `tacctl console install` (the pieces, then the
    check), `console remove` (refused while an account has the console:
    `These accounts still have the console as their login shell: … Nothing
    was removed.`) and `console check` (operator tier and up: the drop-in
    present and current, `/etc/ssh/sshd_config` including
    `sshd_config.d/*.conf`, and `sshd -T` for a console user; exit 1 with
    the red warning). `console show` and `console check` also report
    `forcecommand` and `pubkeyauthentication` and warn when sshd does not
    force the console or allows key logins. `install` makes the symlink
    `/usr/local/bin/tacctl-console`, `upgrade` refreshes it (`Updated:
    /usr/local/bin/tacctl-console -> /usr/local/bin/tacctl`) and rewrites an
    installed drop-in that differs from the release's (`Updated:|Unchanged:
    sshd drop-in`; never creates one), and `uninstall` first gives every
    account whose shell is the console `/bin/bash` (`Login shell /bin/bash
    restored for: …`), then removes the drop-in, the `/etc/shells` line and
    the symlink. Nothing changes for anyone at the upgrade itself: the
    accounts follow at the next `host sync` of the server.
56. **Usage: one line per option, and `?` describes every flag.** The usage
    blocks that named a command's flags only in its row or in running text
    (`install`, `upgrade`, `uninstall`, `ssh`, `shell`, `version`, `config
    render|restore|listen|cisco|juniper|wti`, `config linux script|remove-script`,
    `scope add|remove|prefixes`, `group commands add|seed`, `group privilege
    seed`, `host sync|unenroll`, `backend enable|disable`, `store show|import`,
    `log`, `backup restore`, and `device`'s verbs) have an indented line per
    option with its description. In `tacctl shell` (and the console), `?`
    after a dash now shows a description for every flag: option lines
    indented deeper than a row were not read, and a line naming two flags
    (`--port <n>, --identity <file>`) described only the first.
57. **`host enroll` checks that the scope answers the host.** tacquito and
    FreeRADIUS pick a scope by the address a request comes from; this
    server's own logins come from 127.0.0.1. `host enroll --local --scope
    <scope>` with a scope that does not cover 127.0.0.1 is refused before
    anything changes: `Scope '<scope>' does not cover 127.0.0.1, the address
    this server's own logins reach TACACS+ and RADIUS from (<scope '<other>'
    answers it (prefix …)|no scope covers it>), so every login of '<host>'
    would be refused.`, with `tacctl scope prefixes <scope> add
    127.0.0.1/32` and the alternative of enrolling without `--scope`, exit
    1. For another host the same finding for the address its name resolves
    to is a warning (`If its requests come from that address, its logins are
    refused.`); `host sync` of this server warns when its scope no longer
    covers 127.0.0.1. The install script passes the server's UID range to
    `useradd` for that call (`-K UID_MIN=<first> -K UID_MAX=<last>`), so a
    host whose `/etc/login.defs` stops at 60000 prints no `useradd warning:
    … outside of the UID_MIN … range` line; `login.defs` is not changed.
58. **`scope aaa-order|exec-timeout|tacacs-group|radius-group <scope>`
    print the scope on a line of its own** (`  Scope 'lab'`, then `  Cisco
    aaa-group-server name: TACACS-GROUP`, then `  Source: …`) instead of
    one line `  Scope 'lab' Cisco aaa-group-server name: …`.
59. **`config wti` says which ports User- and ViewOnly-level logins
    reach.** A WTI unit lets those logins reach only the serial ports (and,
    on a power unit, the plugs and plug groups) turned On under Default User
    Access, and none from the factory: an operator (priv-lvl 7, User) logged
    in and saw no ports. Step 3 of both walkthroughs (TACACS+ and RADIUS) now
    sets Port Access, Plug Access and Plug Group Access with the rest of
    Default User Access, and a new "Port access" section names the groups
    those lists apply to (or says no group needs them). Administrator and
    SuperUser logins reach every port, as before.
60. **Superusers may forward X11 and TCP ports through the login console.**
    A new setting, `tacctl console forwarding tiers [<csv>|none]`
    (`forwarding_tiers` in console.yaml, default `superuser`), names the
    tiers that may:
    - sshd's drop-in gives the console users of those tiers (`Match Group
      tac-console Group tac-<tier>`, before the console's own block)
      `X11Forwarding yes` and `AllowTcpForwarding yes`, so `ssh -X`, `-L`,
      `-R`, `-D` and `-J` through the server work for them, still into the
      console and by password only; everyone else stays closed, and agent,
      stream-local and tunnel forwarding are unchanged. `console check` and
      `console show` expect TCP forwarding for those users only. An
      installed drop-in is refreshed by `upgrade` or the next sync.
    - `tacctl ssh` (and `device ssh`) take `-X`, `-Y`, `-L`, `-R` and `-D`;
      the log line names them (`forward=x11,local,...`). `-X` uses the
      display of an `ssh -X` login to the server: the console hands
      `DISPLAY` on, and both sudoers files keep it for tacctl
      (`env_keep += "SSH_AUTH_SOCK TACCTL_CONSOLE DISPLAY"`). In a console
      session other tiers are refused (`ssh DENY ... reason=forward`).
    - `_console-policy` reports `forward=yes|no`; `console show` lists the
      forwarding tiers.
61. **A RADIUS Linux host names itself, not the PAM service.**
    pam_radius_auth sends the PAM service's name (`sshd`, `sudo`) as its
    NAS-Identifier unless it is given `client_id=`, so `device scan` saw an
    enrolled host as `sshd`, then `sudo` (`identity-changed`,
    `name-mismatch`). The client script now passes `client_id=<the host's
    fully qualified name>` (`hostname -f`; left out when the name cannot be
    one PAM argument) on the auth and session lines. A RADIUS host still
    sending a service's name gets one `name-mismatch` notice that says to
    enrol it again; a host enrolled with pam_tacplus sends no
    NAS-Identifier, so a name recorded from an earlier RADIUS enrolment no
    longer raises notices for it.
62. **Fixed tacctl groups; `tac-users` is every account's primary group.**
    tacctl's groups now have the same GID on every host, the first numbers
    of the UID range: `tac-users` 80000, `tac-console` 80001,
    `tac-superuser` 80002, `tac-operator` 80003, `tac-readonly` 80004 (they
    follow `config linux uid-range`). A host has only the groups it uses:
    every host `tac-users` (the PAM gate) and `tac-superuser` (sudo); the
    tacctl server itself also `tac-readonly`, `tac-operator` (its tiers
    sudoers) and `tac-console` (sshd's console drop-in). New accounts get
    `tac-users` as primary group instead of a group of their own, and their
    home is made 0700. The next enroll or sync of a host moves what an
    earlier release made: each managed account's primary group becomes
    `tac-users` (`usermod -g`, which re-groups the files in its home) and
    its own group goes when it is empty; the groups move to their fixed
    GIDs (`groupmod -g`; files in the managed homes that carried
    `tac-users`' old number follow it); the tier and console groups of a
    host other than the server go when only tacctl's accounts are in them.
    A fixed GID that another group holds is left to it, with a warning.
    UID checks no longer look at GIDs. The script header gains
    `TAC_LOCAL=1` for the server's own script; `TAC_PROTOCOL` is 5.
63. **`host enroll` uses the host's scope; it no longer makes one.**
    Without `--scope`, enroll created a `linux-<name>` scope for the host's
    address as a `/32`, even when a scope already covered the address, and
    on a re-enroll even when the host was registered in another scope. The
    `/32` answered first, so the host left its scope, and its users' accounts
    there were deleted as removed users. Now, without `--scope`: a
    registered host stays in the scope it is registered in; any other host
    goes into the scope that answers its address, named with the prefix
    (`192.0.2.22 (dev.example.net) is answered by scope 'lab' (prefix
    10.0.0.0/8); enrolling dev there`); a host whose address no scope covers
    is refused before anything changes, with the commands that add the
    address to a scope or make the host a scope of its own (`tacctl scope
    add linux-<name> --prefixes <address>/32 --secret generate`). A host's
    own scope from an earlier release is still opened to both protocols
    for a method switch and narrowed afterwards.
64. **A host whose scope no longer answers it is reported, never moved.**
    `host sync` (each host), `host list` and `config validate` compare an
    enrolled host's registered scope with the scope that answers the
    address recorded at its last enroll or sync, and warn when they differ
    (a prefix change, a new address, the wrong scope at enroll): its logins
    are checked against the other scope's users and secret and refused. The
    warning gives the enroll that moves it. Re-enrolling without `--scope`
    says the same, with `--scope <the answering scope>`. An enroll naming
    another scope for a registered host is a move: it says so, names the
    users whose accounts the move deletes, and asks on a terminal (`[y/N]`);
    without one it stops, nothing changed, unless given the new `--yes`.
65. **`log tail -f` follows the logs.** `-f` was taken for the line count:
    the TACACS+ section passed it to `journalctl -n` and the RADIUS one
    stopped with `tail: invalid number of lines: '-f'`. `log tail [-f|
    --follow] [n]` now prints each backend's tail, then follows every
    enabled backend at once (`journalctl -f` for tacquito's units, `tail -F`
    on the RADIUS auth and daemon logs), each line behind its backend's id
    when more than one is enabled, until Ctrl-C, which ends it normally.
66. **Moving hosts and prefixes between scopes.** `host move <name>
    [<scope>]` moves an enrolled host to another scope: an enroll with its
    registered target, port, identity, server and method, into the scope
    named or, without one, the scope that answers its address; it names the
    users whose accounts the move deletes and asks first (`--yes` without a
    terminal). `host move --all` moves every host another scope answers.
    `scope prefixes <scope> move <cidr>[,<cidr>...] <other>` moves prefixes
    in one change (the same checks as remove and add) and names the
    enrolled hosts that then belong elsewhere, with `host move`; none is
    moved. `scope remove` (and `scope prefixes <scope> remove --all`) refuse
    a scope that enrolled hosts use, `--force` or not, since they hold its
    secret. The warnings of item 64 now give `tacctl host move <name>`.
67. **Off-site provisioning (`--staging`).** `host enroll ... --scope
    <scope> --staging` and `config cisco|juniper|wti --scope <scope>
    --staging <bench-ip> [--name <device>]` provision a host or device at a
    bench address its scope does not cover: the address joins the scope as
    a `/32`, so the scope's own secret and users answer it there and nothing
    changes on the device once it is installed in the scope's prefixes. The
    staging addresses are recorded (`StateDir/staging`; `tacctl scope
    staging` lists them) and each is removed once its host (enroll, sync,
    `host target`) or registered device (`device add`, `device address`) is
    seen at another address the scope covers; `scope staging remove
    <address>` removes one by hand. A device configuration's own output
    stays clean: the staging lines go to stderr.
68. **One machine, one registration.** `host enroll` checked only the
    name, so a host enrolled as `rett@dev.example.net` could be enrolled again
    by its address (as `h192-0-2-22`): two registrations, two scopes'
    secrets and users fighting over one machine. Enroll now refuses a new
    name whose address another enrolled host reaches (its recorded address
    or its target's resolution, on the same ssh port; for this server, any
    of its own addresses), naming the host and the two ways out
    (re-enroll under its registered name, or `host target`). `host target`
    refuses to point a host at another's address.
69. **Accounting from accounts tacctl does not know is recorded (tacquito
    patch 0005).** tacquito refused accounting for a user the device's
    scope does not know, so a device's local account (a Junos `admin`
    logging in or committing) or a daemon got an error reply and the device
    discarded the record (Junos: `AUDITD_TACPLUS_START_NO_RESPONSE:
    Discarded Accounting-Request message; no positive response from
    TACACS+ servers`). The patch records it through the scope's accounter
    (`root`, the accounting sink, when the scope has it, else any of its
    users: they share one), keeping the user the device sent, and replies
    success. Authentication and authorization of unknown users are
    unchanged. `tacctl upgrade` rebuilds tacquito with it. Verified live
    on a Junos device: a local `admin` login and commit are recorded and
    answered with success, as are a tacctl user's.
70. **`scope rename` carries enrolled hosts.** A rename updated the users of
    the scope but left the host registry (and staging addresses) naming the
    old one, so the hosts kept working on the unchanged secret but were
    reported against a scope that no longer existed. The rename now updates
    them and says how many; a host still registered in a scope that is gone
    is reported as such (`registered in scope 'x', which no longer exists`)
    with the `host move` that fixes it. The client script's GID messages
    after a reorder name the GID a group had (`now GID 80002 (was 80003)`),
    not the spare one it waited on.
71. **`console show` and `console check` ask sshd about a user of each
    kind.** They asked only about the first console user, often a superuser
    who may forward, and compared TCP forwarding only: a setting read before
    the drop-in (sshd keeps the first value, so a global `X11Forwarding yes`
    or `AllowTcpForwarding yes` there beats every tier block) left the other
    tiers open unnoticed. Now the first user of a tier that may not forward
    and the first of one that may are both checked, `x11forwarding` too
    (`disableforwarding yes` closes all), and an open non-forwarding tier is
    warned with the likely cause and where to look. Verified on the dev
    server: the operator's `ssh -L` is refused, the superuser's works.
72. **Acknowledged notices are out of the way, and `--all` shows them.**
    `device show` listed acknowledged notices with their full text, including
    the check to make and the `tacctl device notice … ack …` command already
    run. It now lists only the open notices and counts the acknowledged ones
    (`1 acknowledged notice not shown: tacctl device show dev --all`).
    `--all` on `device show` and on `device notices` lists them too, marked
    `(acknowledged)`, with only what happened (`address-changed
    (acknowledged): the address of 'dev' changed from 10.0.0.1 to 10.0.0.2
    (<time>, seen by host enroll or sync)`). `--json` is unchanged.
73. **Gateway ports for the forwarding tiers, and loopback for everyone
    else.** `tacctl console forwarding gateway-ports enable` (default
    disabled) lets the tiers of `console forwarding tiers` open forwarded
    ports on other addresses than loopback: their blocks in sshd's drop-in
    set `GatewayPorts clientspecified`, so an `ssh -R 0.0.0.0:8080:host:80`
    to the server listens on every address, and the console's `tacctl ssh`
    takes `-g` (new) and a bind address on `-L` and `-D`. Disabled, the
    console's `tacctl ssh` now refuses `-g` and an `-L` or `-D` bind address
    other than loopback (`0.0.0.0:…`, `*:…` or an empty one, which ssh binds
    on every address even without `-g`; `ssh DENY … reason=gateway`): until
    now a superuser could open a port on every address of the server that
    way. The console's block of the drop-in sets `GatewayPorts no`, `console
    show` lists the setting, and `console show`/`console check` print
    sshd's `gatewayports` for each user they probe and warn when it is
    anything but `no` for a user it is not meant for.
74. **Completion lists what each flag does.** `tacctl <verb> -<Tab><Tab>`
    listed bare flag names (`-c  --idle  --no-history`); bash, zsh and fish
    now show each with the value it takes and its description, the text the
    shell's `?` shows (`--idle  (<min>: End the session after this many idle
    minutes at the prompt)`). `tacctl shell -c <Tab>` offers the commands.
    The `user` usage lists `scope <user> remove --all`, and `device show
    --all` is described as what it does there.
75. **A device's own `root` sessions stay out of the accounting log
    (tacquito patch 0005).** Junos opens short `root` CLI and junoscript
    sessions with no terminal for its process and health checks, several a
    minute, and every login and logout of them filled the accounting log.
    tacquito now answers a `root` record with no terminal (port `non-tty`,
    which Junos sends for them, `unknown`, or empty) with success and does
    not record it; a `root` login on the console or over ssh (port `0` or a
    tty name) is recorded as before, its commands included. Verified live on
    a Junos device: its `non-tty` root sessions are no longer recorded, and
    a `root` ssh login and its commands are. The device still logs
    `AUDITD_TACPLUS_MSG_SENT` for each record it sends; only its syslog
    configuration can drop that line. `tacctl upgrade` rebuilds tacquito.

## 0.2.0 (2026-10-04)

tacctl is now a single Go program, `/usr/local/bin/tacctl`, built on the server
from the repository clone in `/opt/tacctl` (dependencies are vendored there;
nothing is downloaded to build it). The command line, the output, the exit
codes, the files tacctl writes and every state format are unchanged: users,
groups, scopes, `store.yaml`, `tacctl.yaml`, snapshots, the registry of Linux
hosts and every generated file are byte-for-byte what 0.1.18 reads and writes,
so going back to 0.1.18 needs nothing to be converted. What differs is listed
here, and nothing else.

### What changed

1. **`tacctl version --long`** prints the commit, build date and Go version of the
   installed binary, and `test knobs: off`. `tacctl version` prints the same
   first line as before (`tacctl 0.2.0`).
2. **tacctl runs no helper programs for its own work any more**: not `python3`,
   `openssl`, `date`, `sha256sum`, `envsubst`, `awk`/`sed`/`grep`, `curl`,
   `timeout`, `gzip`, `sleep`, and not `chown`, `chmod`, `cp`, `mv` or `install`
   (except `install` for the sudoers drop-ins). Hashing, YAML, rendering, file
   handling and checksums are done by the binary itself.
3. **Device configs name the built-in template** when `/etc/tacctl/templates/`
   has no copy of it: the `Notes:` line of `config cisco|juniper|wti` then reads
   `  - Using template: built-in cisco.template` instead of a path under
   `/opt/tacctl/config/templates/`. `install` and `upgrade` put the shipped
   templates in `/etc/tacctl/templates/`, so on an installed server the line
   names that copy, as before.
4. **Python is not needed.** The preflight no longer checks that Python's
   `bcrypt` module imports.
5. **`user move` usage line** now reads `Usage: tacctl user move <user> <group>`;
   the word `user` was missing.
6. **Install dependencies.** `python3`, `python3-yaml` and `python3-bcrypt` are
   no longer installed or required (`git` and `wget` stay: the repository and the
   Go toolchain download). Nothing is uninstalled from hosts that have them.
   `tacctl hash commands` still prints the Python recipe, for operators who
   generate a hash on their own machine.
7. **Shell completion is generated by the binary.** `tacctl completion bash`
   prints the script; `install` and `upgrade` write the bash script to
   `/etc/bash_completion.d/tacctl` (the upgrade says `Updated:` or `Unchanged:
   bash completion`, and rewrites the file only when it differs). The words are
   the same as before and live names still come from `sudo -n tacctl
   _completion-names`. `completion` and `__complete` run without sudo. Only bash
   is supported; zsh and fish are not offered.
8. **New options for non-interactive use.**
   `tacctl config render --dry-run --out <dir>` renders every enabled backend
   into a new, empty directory at the files' live paths and touches nothing
   else (no render record, no restart); `tacctl install -y|--yes` and
   `tacctl uninstall -y|--yes` skip the confirmation (the prompts stay the
   default). `uninstall -y` answers *no* to the two "preserve" questions, so
   nothing is archived.
9. **The `tacctl.yaml` write path takes the store's precautions** (the file and
   its directory are synced, and a lock is held while it is rewritten); the
   bytes written are unchanged.
10. **Passwords longer than 72 bytes are refused** with a message. Before, the
    bcrypt library silently used only the first 72 bytes.
11. **`tacctl upgrade` rebuilds the binary** whenever the Go sources of the
    clone changed, and `tacctl upgrade --branch <name>` onto a release of the
    bash era hands the host over to that release's own upgrade (see "Rolling
    back").
12. **Test knobs.** The `TACCTL_TEST_NOW`, `TACCTL_TEST_RANDOM`, `TACCTL_FAULT`
    and `TACCTL_TEST_ROOT` variables used by the test suite work only in a binary
    built with `-tags testknobs`; the installed binary ignores them.
13. **A stored value that is not valid UTF-8 is refused** (for example a secret
    passed as raw bytes): `tacctl store: cannot write scopes.<s>.secret: the value
    is not valid UTF-8 or contains control characters; nothing was written`.
    Such a value was stored in a form tacquito could not reproduce, so no working
    configuration changes.
14. **Command-rule regexes are checked with Go's RE2**, the engine tacquito uses,
    not Python's `re`. Python-only syntax (lookarounds, backreferences) is
    refused when you enter it, and the `invalid regex (<reason>)` text is Go's.
    This applies to `group commands add --match` and to `commands.<group>[].match`
    in `tacctl.yaml`.
15. **YAML constructs tacctl never writes are refused in `store.yaml` and
    `tacctl.yaml`**: anchors and aliases, merge keys, non-string keys,
    `!!set`/`!!omap`/`!!pairs`/`!!binary`, timestamps with a time of day and
    integers beyond 64 bits. The message is `line L, column C: ... is not supported
    in this file`; setters refuse, readers warn and use the defaults, as for any
    `tacctl.yaml` that does not parse.
16. **Inputs that used to end in a Python traceback** (invalid tagged scalars such
    as `!!int abc`, impossible dates, out-of-range `\U` escapes, a date value in
    `tacctl.yaml`) are reported as a parse problem with its position, or read
    normally (the date).
17. **A store that cannot be loaded is reported once** and the command stops
    there; before, the error could print several times and be followed by a
    misleading "does not exist". `status` and `config validate` print it once and
    carry on with zero counts.
18. **`config validate` with a `tacquito.yaml` that does not parse** (legacy
    mode) prints the first lines of the YAML error, finishes the report and
    exits 1; it died with exit 120 and a traceback fragment. A failed `config
    sudoers [tiers] install` no longer leaves a temporary file behind.
19. **`group commands add <group> <name> --match` with no value** exits 1
    silently instead of dying with bash's `unbound variable`, and `group commands
    remove <group> 'sh['` ends without stray `grep`/`python` messages.
20. **WTI secret warnings** classify characters the same way whatever your locale
    (C.UTF-8 rules). Under a locale such as `en_US.UTF-8`, an accented letter used
    to suppress the punctuation warning.
21. **`host enroll x --scope`** (a value flag at the end of the line) exits 1
    instead of looping forever, and `config linux uid <user> 09999` no longer
    prints a `value too great for base` line (the value is accepted as before).
22. **A `tacquito.yaml` that is not valid YAML** is reported in the YAML library's
    words (for example by `store rollback` with a broken pre-store file), and one
    that is not UTF-8 makes the migrations skip it silently instead of ending in a
    Python traceback.
23. **`tacctl install` no longer downloads Go.** The bootstrap script
    (`bin/tacctl.sh`) installs it when it is missing; `install` needs
    `/usr/local/go/bin/go` and says `Go <version> already installed, skipping.`.
24. **The upgrade's `tacquito.bak` keeps the binary's mode**, so a binary restored
    after a failed build or restart can be started by the `tacquito` user. (This
    is the 0.1.17 fix, listed because it is part of the baseline.)
25. **`/usr/local/bin/tacctl` is a real binary**, built from the clone, not a link
    to `bin/tacctl.sh`. `install` and `upgrade` print `Building /usr/local/bin/tacctl
    from /opt/tacctl...`, and `upgrade` no longer relinks the command. `uninstall`
    lists the Go build cache (`/root/.cache/go-build`) among what it does not
    remove, instead of the `python3-bcrypt` package.
26. **Go is installed only after its download is verified.** `bin/tacctl.sh` fetches
    Go 1.26.2 from `https://dl.google.com/go/` with its published SHA-256 and
    refuses to install it if the checksum cannot be fetched or does not match.
    (The same rule shipped in 0.1.18.)
27. **`upgrade` rebuilds and re-executes whenever the installed binary was not built
    from the clone's current commit**, so a pull that changes only documentation
    also causes one (cached, so quick) rebuild. The version the binary reports
    therefore always matches the clone. 0.1.x re-executed only when `bin/` or `lib/`
    changed.
28. **`config defaults` and `config dump` headers** say the defaults are built into
    tacctl (`it is generated by tacctl config defaults`, `Defaults:  built into tacctl`)
    instead of naming `lib/conf.sh`, which no longer exists. Comment lines only; the
    data is unchanged.

29. **Completion candidates differ in form from the hand-written script's.** Words
    come in command order rather than hand-ordered, a lone candidate is shell-quoted
    (`lab\,prod` is the word `lab,prod`), `scope prefixes <scope> remove` offers
    `--force` beside `--all`, and `config get` completes only the shipped top-level
    keys.
30. **The usage text shows the current options**: `install [--branch <name>]
    [-y|--yes]`, `uninstall [-y|--yes]`, `version [--long]`, and `config render
    --dry-run --out <dir>`.
31. **A restart is no longer refused by systemd's start limit.** Before every
    start or restart of tacquito (and its listener instances) or FreeRADIUS,
    tacctl runs `systemctl reset-failed` on the unit. systemd refuses a sixth
    start within ten seconds, so a quick series of changes, each ending in a
    restart, could leave the service stopped (`start-limit-hit`) until someone
    ran `systemctl reset-failed` by hand. The units themselves are unchanged.
32. **Going back to a bash release installs the packages it needs first.**
    `tacctl upgrade --branch <bash release>` checks for `python3`,
    `python3-yaml` and `python3-bcrypt` (0.1.x cannot start without them, and a
    server installed with 0.2.0 does not have them) and installs any that are
    missing before it hands over (`Installing packages the bash release needs:
    ...`). If they cannot be installed it does not hand over: the installed
    command stays as it was, the clone goes back to the branch it was on, and
    the message gives the command to run:
    `sudo apt-get install -y python3 python3-yaml python3-bcrypt && sudo tacctl upgrade --branch <name>`.

### Upgrading from 0.1.18

Run `sudo tacctl upgrade` as always. Servers on 0.1.16 and 0.1.17 cross over the same
way; for anything older, upgrade to 0.1.18 first. On a 0.1.18 server this happens:

1. The 0.1.18 `tacctl upgrade` rebuilds tacquito if its sources or the patch
   overlay changed, pulls the new tree and, because `bin/` and `lib/` changed,
   re-executes `bin/tacctl.sh upgrade`, which is now the bootstrap script.
2. The bootstrap checks for a Go toolchain at `/usr/local/go/bin/go` that is new
   enough for the tree. A 0.1.x server has one, since tacquito is built with it;
   if it is missing or older it installs Go 1.26.2, after verifying the published
   checksum, and never replaces a newer one.
3. It builds the binary from the vendored sources with `GOTOOLCHAIN=local` and no
   network, prints `Building /usr/local/bin/tacctl from /opt/tacctl...`, replaces
   the old link `/usr/local/bin/tacctl` in one rename and runs `tacctl upgrade` with
   the new binary.
4. The Go upgrade continues where the bash one stopped: state migration, tacquito
   "up to date" (a tacquito rebuilt just before is restarted, and can be rolled
   back, exactly as in 0.1.18), packages, the config phase, then system files: the
   completion is regenerated (`Updated: bash completion`, once), the manual page,
   templates you have not customised, logrotate, and finally one restart of what
   changed. Running `tacctl upgrade` again afterwards changes nothing.

If the build fails (full disk, no usable Go), the installed command is left as it
was and the bootstrap prints

    [ERROR] tacctl could not be built (see above). The installed command is unchanged.
    [ERROR] Fix the cause and run the command again, or go back to the bash release:
    [ERROR]   sudo git -C /opt/tacctl checkout 0.1.18 && sudo tacctl config branch <previous branch>

Every later `tacctl` command runs the bootstrap again and repeats the message until
the cause is fixed or the way back is taken.

### Rolling back to 0.1.18

Nothing in `/etc/tacctl` has to change: the files 0.2.0 writes are the files 0.1.18
reads. Either let `tacctl` do it:

    sudo tacctl upgrade --branch 0.1.18

(the Go upgrade checks out the tag, installs `python3`, `python3-yaml` and
`python3-bcrypt` if they are missing, which is the case on a server installed
with 0.2.0, prints `Target branch is a bash release of tacctl; handing over.`,
turns `/usr/local/bin/tacctl` back into a link to `/opt/tacctl/bin/tacctl.sh` and
runs that release's `upgrade`). The clone then stays on the tag: `sudo tacctl
upgrade` keeps it there, and `sudo tacctl upgrade --branch master` makes the
server follow `master` again. Or by hand, which works without a working binary
(on a server installed with 0.2.0, first
`sudo apt-get install -y python3 python3-yaml python3-bcrypt`):

    sudo git -C /opt/tacctl fetch --tags --force origin
    sudo git -C /opt/tacctl checkout 0.1.18
    sudo ln -sf /opt/tacctl/bin/tacctl.sh /usr/local/bin/tacctl
    sudo tacctl upgrade

The 0.1.18 upgrade reinstalls its own completion and manual page. The Go build cache
(`/root/.cache/go-build`) stays behind, as the tacquito build cache does.

### Cost of building on the host

A first build compiles the standard library and the vendored dependencies: about 13
seconds of wall time (54 s of CPU) on an eight-core development machine, leaving about 129 MB
in the Go build cache; the binary is 10.9 MB. An unchanged tree builds again in under a
second.

## 0.1.18 (2026-10-03)

- **Installing on a server without Go works again.** `tacctl install` downloads Go and its published checksum from `dl.google.com`, and installs Go only after the download is verified: a checksum that cannot be fetched, or a failed download, stops the install with an error.

## 0.1.17 (2026-10-03)

- **Upgrade rollback works again for the tacquito binary.** The backup `tacctl upgrade` takes before rebuilding tacquito keeps the binary's permissions, so a binary restored after a failed build or a failed restart can be started by the `tacquito` service user.

## 0.1.16 (2026-10-03)

- **Membership lists use `replace` and `remove --all`.** `tacctl user scope <user> replace <scopes>` replaces a user's scopes and `user scope <user> remove --all` removes them all; `tacctl scope prefixes <scope> remove --all [--force]` removes every prefix (and with them the scope). `set` and `clear` on these two lists now fail with a message naming the new verb; update any scripts that call them.
- **`scope show` no longer prints the scope secret**; it shows whether one is set and its length. `tacctl scope secret <scope> show` prints it.
- **Customised templates survive upgrades.** A template you edited in `/etc/tacctl/templates/` is kept and the shipped version is written beside it as `<name>.template.new`; see the README section "Custom Templates".
- **Upgrades restart a service only when it has something new to read**, and a failed restart rolls tacquito back to the previous binary. `tacctl upgrade --branch <name>` runs the new branch's own upgrade when tacctl's code differs.
- **A `tacctl.yaml` that does not parse is never overwritten**: settings changes refuse with the parse error, and other commands warn and use the defaults.
- RADIUS-only installs no longer need `tacquito.yaml`.

## 0.1.15 (2026-10-02)

This is a large release; read the notes below before running `tacctl upgrade` on an existing server.

- **A canonical store.** Users, groups, scopes and connection filters live in `/etc/tacctl/store.yaml`; `tacquito.yaml` is generated from it on every change and is no longer the source of truth. Hand edits of a generated file are detected (drift) and never silently overwritten. See the README section "The store and generated configs".
- **`/etc/tacctl`** holds everything tacctl owns (store, `tacctl.yaml`, snapshots, templates, the Linux host registry). `/etc/tacquito` is the TACACS+ daemon's directory again.
- **Backups are snapshots** of `store.yaml` and `tacctl.yaml`, taken before every change; `backup restore` re-renders every backend.
- **Backends.** TACACS+ (tacquito) and RADIUS (FreeRADIUS) behind one contract: `tacctl backend list|status|enable|disable`; `status`, `log` and `config validate` report per backend. See the README section "Backends".
- **RADIUS**, opt-in: `tacctl backend enable radius`. PAP against the same bcrypt hashes, the same scopes and secrets, `config cisco|juniper|wti --protocol radius`, per-scope vendor attributes. See the README section "RADIUS".
- **Listeners** in `tacctl.yaml` (`listeners.<backend>.<name>`), from which the systemd drop-ins are rendered; further TACACS+ listeners run as `tacquito@<name>` instances.
- **Linux hosts over RADIUS**: `tacctl host enroll --method radius` (pam_radius_auth), `host default-method`, switching a host between methods; Rocky Linux joins the tested hosts.
- **Per-scope settings**: `scope protocols`, `scope auth-method`, `scope vendor-attrs`, `scope devices`, `scope radius-group`; every per-scope `tacctl.yaml` key now follows `scope rename` and is removed by `scope remove`.
- Confirmation prompts no longer exit silently when standard input is closed; `config validate` exits 1 when it finds structure or scope errors.

### Upgrading to 0.1.15

The first `tacctl upgrade` from 0.1.14 or earlier runs the old release's upgrade, which pulls 0.1.15 and re-executes it; 0.1.15 then does the following on its own. Nothing needs to be prepared, and RADIUS stays off (`tacctl backend enable radius` afterwards, if wanted).

1. **State directory.** `tacctl.yaml`, `linux-hosts`, `linux-uids`, `backups/` and `templates/` move from `/etc/tacquito` to `/etc/tacctl` (0700 root). Each old path becomes a symlink to the new one, for one release, so the previous release still finds its files after a rollback. This runs on every upgrade: if older code has meanwhile replaced a symlink with a regular file, the newer content wins and the other copy is kept under `/etc/tacctl/backups/legacy/`.
2. **Units.** `tacquito.service` and the template `tacquito@.service` are installed. The listen address, log level and metrics address of the old hand-managed drop-in `tacquito.service.d/tacctl-overrides.conf` are imported once into `tacctl.yaml` (`listeners.tacacs.default`, `backends.tacacs.level`, `backends.tacacs.metrics_address`), the drop-in is replaced by the rendered `tacctl.conf`, and the old file is kept under `backups/legacy/`. The running daemon is not touched until the one restart at the end; if the unit does not come up then, the unit files, drop-ins, `tacctl.yaml` and the binary are restored together.
3. **The store, behind a gate.** The legacy migrations of `tacquito.yaml` run as in every upgrade, then `tacctl store import --check` with the newly built binary: import (nothing unrepresentable), render, equivalence of what tacquito would load from the two files, and a load test of the rendered file on a loopback port. Only when all of that passes is `/etc/tacctl/store.yaml` written, the old file kept as `/etc/tacctl/backups/legacy/tacquito.yaml.pre-store.<timestamp>`, `tacquito.yaml` rendered from the store (and compared once more with the file it replaced), and tacquito restarted. The summary says `Store: migrated from tacquito.yaml`.

**When the gate stops**, the upgrade still completes: the code is installed, `tacquito.yaml` and the running daemon are left exactly as they were, and tacctl runs in **legacy read-only mode** (read commands work, changes are refused). The report says why: content the store cannot hold (another service on a group, a non-bcrypt authenticator, an unknown top-level key, …), a render that is not equivalent (the differences are printed), the tacquito binary or `timeout` missing. The upgrade **never forces either through**. To proceed, either fix what `tacctl store import --check` lists in `tacquito.yaml` and run `tacctl upgrade` again, or accept the difference yourself: `tacctl store import` (`--force` drops what the store cannot hold, listing each item), then `tacctl config render --force`.

**Rollback.** `tacctl store rollback` returns to the kept pre-store `tacquito.yaml` and legacy read-only mode under 0.1.15 (refused while RADIUS is enabled: `tacctl backend disable radius` first). Run it before putting the previous release's code back (`git -C /opt/tacctl checkout 0.1.14`): that release edits `tacquito.yaml` directly, and with the store still in place its edits would be drift to 0.1.15. It finds `tacctl.yaml`, `linux-*`, `backups` and `templates` through the symlinks in `/etc/tacquito`, and a later upgrade moves whatever it wrote and runs the gate again. Its `config listen|loglevel|metrics` write the old `tacctl-overrides.conf` drop-in, which the rendered `tacctl.conf` beside it overrides (systemd reads drop-ins in name order); remove `tacctl.conf` from `tacquito.service.d` after going back if you change those settings there.

After the upgrade: `tacctl status`, `tacctl config validate` (store, rendered config, drift), and `tacctl backup list` (the pre-store file is under the old-style backups).

---
