# Junos management access: best practices

[Documentation](../README.md) › [Network devices](README.md)

How to protect the routing engine of many Junos devices with filters of your own, and how to roll a change of who may reach them out with tacctl without locking anybody out. Each part is the advice, why, and an example. The reference stays where it is: the `policy-options`, `firewall` and `snmp` blocks, the `absent` lines and the lock-out guard are in [Device configuration](configuration.md), plan and apply in [Planning a device's change](planning.md), tacctl's own management filter in [Management ACL](../security/management-acl.md).

What tacctl does here, and what it leaves to you:

- It states **entries of prefix lists** (`policy-options`), **terms of filters** you name (`firewall`) and **clients of an SNMP community** (`snmp`), for every Junos device of a scope, and types only what a device lacks.
- It **never attaches a filter**: no statement, flag or plan line puts a filter on `lo0`, a management port or any other interface. Attaching is a manual, per-device step (below).
- It **types only what it has proved safe**: a change of a filter, or of a list a filter reads, is typed when it is proved not to stop the login from the address tacctl reaches the device from or the answers of the TACACS+ and RADIUS servers, and is held back, with the reason, when it is not or when that cannot be told (section 7, *What the lock-out guard does*).
- Names of lists, filters and terms are yours, and any number of each. `mgmt-hosts`, `snmp-pollers` and `protect-re` below are examples: tacctl gives no name a meaning, and the guards follow the references the device really has, not a name. One name is taken: the name of tacctl's own management filter (section 5).

The blocks on this page are checked by a test (`tacctl scope block <scope> juniper check` passes on each), and every `tacctl` command was run against a test box (a fake Junos device that keeps a configuration, `tests/integration/junos_management_access.bats`). What is said of Junos itself is taken from Juniper's documentation, named in [What was checked](#what-was-checked), and part of it was checked on a vMX with Junos 14.1R1.10 in a lab (the same section says which); what nobody has tried on a real device is marked *not checked on a device*.

## 1. One named prefix list per purpose

**Advice.** Give each purpose its own prefix list: the managers (`mgmt-hosts`), the SNMP pollers (`snmp-pollers`), the AAA servers (`aaa-servers`), NTP (`ntp-servers`), DNS (`dns-servers`) and the routing peers (`bgp-peers`, `ospf-neighbors`, `vrrp-peers`, `bfd-peers`). The filter's terms read the lists. To change who may reach a device, change a list, not a term. The tacctl server belongs in the managers list (and in the AAA and SNMP lists when it is your TACACS+ server and it polls).

**Why.** An entry of a list is the one change tacctl makes at scale, with guards: the `policy-options` block adds it on every device of a scope, and an `absent` line removes it. The terms then stay as they are, and nobody reasons about their order again. A list for each purpose keeps a poller added for SNMP from getting ssh, and a list read by an accept term and by a discard term at once turns an addition into a blocked address (see [what adding an address does](configuration.md)). The tacctl server is in `mgmt-hosts` because `device config apply` logs in from it, and a fresh login from it is the proof of every change; it is in `aaa-servers` because the replies of its TACACS+ listener have to come back.

```junos-block policy-options lists
# One list for each purpose. The filter reads the lists; an address goes into a list.
set policy-options prefix-list mgmt-hosts 192.0.2.10/32
set policy-options prefix-list mgmt-hosts 10.0.0.0/24
set policy-options prefix-list snmp-pollers 192.0.2.10/32
set policy-options prefix-list snmp-pollers 198.51.100.0/24
set policy-options prefix-list aaa-servers 192.0.2.10/32
set policy-options prefix-list ntp-servers 192.0.2.123/32
set policy-options prefix-list dns-servers 192.0.2.53/32
set policy-options prefix-list bgp-peers 203.0.113.1/32
set policy-options prefix-list ospf-neighbors 10.0.1.0/30
set policy-options prefix-list vrrp-peers 10.0.1.2/32
set policy-options prefix-list bfd-peers 10.0.1.2/32
```

`tacctl scope block lab juniper edit policy-options` opens a block like it (`set policy-options --file <file>` for a script, `adopt <device> policy-options` to start from what a device holds), and `check` names a mistake with its line: host bits set, no prefix length, `0.0.0.0/0`, a name outside letters, digits, `-`, `_` and `.`. State the list as it should be, not only the new entry: a device that holds an entry is not changed, and a new device gets the whole list.

## 2. The order of a routing-engine filter

**Advice.** Put the specific accepts first, one term for each thing the device must let in, and an explicit last term that counts, logs and discards.

**Why.** A filter is read term by term in the order it is configured, the first term that matches decides, and a new term is added at the end (the `insert` command moves it). A packet that matches no term is discarded: every filter ends in an implicit discard, so a filter with one accept term drops everything else, routing and AAA included. The last term makes that discard visible: `count` gives a counter, `log` fills `show firewall log`. Its `discard` is not optional: a term with only `count` and `log` accepts the packet, since a nonterminating action carries an implicit accept.

```junos-block firewall filter
# The whole filter, in the order the device reads it.
set firewall family inet filter protect-re term allow-ssh from source-prefix-list mgmt-hosts
set firewall family inet filter protect-re term allow-ssh from protocol tcp
set firewall family inet filter protect-re term allow-ssh from destination-port ssh
set firewall family inet filter protect-re term allow-ssh then accept
set firewall family inet filter protect-re term allow-netconf from source-prefix-list mgmt-hosts
set firewall family inet filter protect-re term allow-netconf from protocol tcp
set firewall family inet filter protect-re term allow-netconf from destination-port 830
set firewall family inet filter protect-re term allow-netconf then accept
set firewall family inet filter protect-re term allow-snmp from source-prefix-list snmp-pollers
set firewall family inet filter protect-re term allow-snmp from protocol udp
set firewall family inet filter protect-re term allow-snmp from destination-port snmp
set firewall family inet filter protect-re term allow-snmp then accept
set firewall family inet filter protect-re term allow-tacacs from source-prefix-list aaa-servers
set firewall family inet filter protect-re term allow-tacacs from protocol tcp
set firewall family inet filter protect-re term allow-tacacs from source-port tacacs
set firewall family inet filter protect-re term allow-tacacs from tcp-established
set firewall family inet filter protect-re term allow-tacacs then accept
set firewall family inet filter protect-re term allow-ntp from source-prefix-list ntp-servers
set firewall family inet filter protect-re term allow-ntp from protocol udp
set firewall family inet filter protect-re term allow-ntp from source-port ntp
set firewall family inet filter protect-re term allow-ntp then accept
set firewall family inet filter protect-re term allow-dns from source-prefix-list dns-servers
set firewall family inet filter protect-re term allow-dns from protocol udp
set firewall family inet filter protect-re term allow-dns from source-port domain
set firewall family inet filter protect-re term allow-dns then accept
set firewall family inet filter protect-re term allow-bgp from source-prefix-list bgp-peers
set firewall family inet filter protect-re term allow-bgp from protocol tcp
set firewall family inet filter protect-re term allow-bgp from port bgp
set firewall family inet filter protect-re term allow-bgp then accept
set firewall family inet filter protect-re term allow-ospf from source-prefix-list ospf-neighbors
set firewall family inet filter protect-re term allow-ospf from protocol ospf
set firewall family inet filter protect-re term allow-ospf then accept
set firewall family inet filter protect-re term allow-icmp from protocol icmp
set firewall family inet filter protect-re term allow-icmp then accept
set firewall family inet filter protect-re term discard-rest then count re-discarded
set firewall family inet filter protect-re term discard-rest then log
set firewall family inet filter protect-re term discard-rest then discard
```

What each accept term is for, and the list it reads:

| Term | Lets in | List |
| --- | --- | --- |
| `allow-ssh` | the ssh logins of people and of tacctl | `mgmt-hosts` |
| `allow-netconf` | NETCONF over ssh (tcp 830), where it is enabled | `mgmt-hosts` |
| `allow-snmp` | SNMP polling | `snmp-pollers` |
| `allow-tacacs` | the answers of the TACACS+ servers | `aaa-servers` |
| `allow-ntp` | the answers of the NTP servers | `ntp-servers` |
| `allow-dns` | the answers of the name servers | `dns-servers` |
| `allow-bgp`, `allow-ospf` | the routing protocols | `bgp-peers`, `ospf-neighbors` |
| `allow-icmp` | ping and the ICMP errors the device needs | none |
| `discard-rest` | nothing: counts, logs and discards what no term accepted | none |

Take out the terms for what the device does not run, and add a term for what it does (VRRP and BFD: the example of section 4). `tacctl scope block lab juniper check firewall --file filter.txt` prints a note for every term that has no `insert` line. That is for a device that holds the filter already: it needs a place for each new term, see [the rollout](#7-rolling-it-out). A device that lacks the filter gets it whole, in this order, and tacctl says the filter filters nothing until you attach it.

## 3. An accept says protocol and port

**Advice.** Every accept term names the protocol and the port of what it lets in (`from protocol tcp`, `from destination-port ssh`), not only the source. For the answers of a server, name the source port it answers from, and for TACACS+ add `tcp-established`, which is every tcp packet but the first of a connection.

**Why.** A term with `from source-prefix-list mgmt-hosts` and `then accept` and nothing else lets in every protocol and port from those sources: telnet if someone enables it, the web interface, NETCONF, SNMP, anything the device listens on now or will after the next change. One compromised or misconfigured manager reaches all of it. A term with protocol and port lets in the service and nothing else. `tcp-established` does not check the protocol by itself, so the term names `protocol tcp` too; with it a new connection that starts from port 49 is not let in, only the packets of the connections the device opened.

```junos
# Too wide: every protocol and port from the managers
set firewall family inet filter protect-re term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter protect-re term allow-mgmt then accept

# Right: ssh from the managers, and only ssh (allow-ssh above)
set firewall family inet filter protect-re term allow-ssh from source-prefix-list mgmt-hosts
set firewall family inet filter protect-re term allow-ssh from protocol tcp
set firewall family inet filter protect-re term allow-ssh from destination-port ssh
set firewall family inet filter protect-re term allow-ssh then accept
```

Write the name Junos prints (`ssh`, not `22`; `tcp`, not `6`): a number that has a name is an error in a block. A block cannot say everything a filter can (an ICMP type, a fragment, a flag other than the two above, a rate limit other than a policer the device has): `block check` refuses what is outside its table, and such a term is typed by hand on the device. Juniper warns that a filter evaluates every fragment, including those that carry no header information to match, and that a filter that does not accommodate them discards all but the first fragment of a fragmented packet.

## 4. What a loopback filter must not cut

**Advice.** Before a filter goes on `lo0`, list what the device needs from outside and give each a term: the routing protocols (BGP, OSPF; VRRP and BFD where used), the answers of the TACACS+ or RADIUS servers (RADIUS answers come from udp source ports `radius` and `radacct`), NTP and DNS answers, ICMP, SNMP, ssh and NETCONF. Then find where the filter is attached, and what else the device has that takes management traffic.

**Why.** A filter on `lo0` is read by every packet the routing engine receives or sends, so everything that is not in a term is discarded, and what stops first is what nobody logs in to see: a BGP session that drops, a TACACS+ server whose reply never arrives, a clock that drifts. Juniper's own example of a filter for the routing engine accepts ssh and BGP and discards the rest, and its check is `show route summary`, which must then list no protocol but Direct, Local, BGP and Static: it shows what the filter cuts.

- **Where it is attached.** `show configuration | display set | match protect-re` on the device lists every statement that names the filter: `set interfaces lo0 unit 0 family inet filter input protect-re`, or `input-list [ ... ]` for a list of up to 16 filters, which are read in order. A filter that is attached nowhere protects nothing, and tacctl warns when a plan creates or reads one. Only one input filter or one input list can be applied to a unit of an interface.
- **What `lo0` covers.** Juniper says the filter on `lo0` evaluates the local packets that the routing engine receives and sends. Whether it also sees the packets that arrive on a dedicated management port (`fxp0`, `em0`) depends on the platform: *not checked on a device*, read your platform's documentation and test from a host on that port. A device that takes management on a port of its own may need a filter on that port as well. One filter per attachment point, and each judged by tacctl as it stands.
- **Another family.** A filter of `family inet` sees IPv4 only; IPv6 management needs a `family inet6` filter of its own (the block states either family).

```junos-block firewall routing-extra
# VRRP and BFD, where the device uses them: each reads the list of its neighbours, as the
# other terms do, and BFD names udp and the port of single-hop control packets (RFC 5881).
set firewall family inet filter protect-re term allow-vrrp from source-prefix-list vrrp-peers
set firewall family inet filter protect-re term allow-vrrp from protocol vrrp
set firewall family inet filter protect-re term allow-vrrp then accept
set firewall family inet filter protect-re term allow-bfd from source-prefix-list bfd-peers
set firewall family inet filter protect-re term allow-bfd from protocol udp
set firewall family inet filter protect-re term allow-bfd from destination-port 3784
set firewall family inet filter protect-re term allow-bfd then accept
insert firewall family inet filter protect-re term allow-vrrp before term discard-rest
insert firewall family inet filter protect-re term allow-bfd before term discard-rest
```

Both terms follow the advice of section 3: a source list, a protocol and, for BFD, a port. The example leaves out, on purpose, what a device that uses it needs a term of its own for: the echo packets of single-hop BFD (udp port 3785, RFC 5881), which only a session with the echo function uses and which may not carry an address of your neighbour list (which address an echo packet carries is *not checked on a device*), and multihop BFD (udp port 4784, RFC 5883). The ports are taken from the RFCs, not from Juniper's pages, and the example is not checked on a device.

## 5. tacctl's management filter, or your own

tacctl renders a management filter of its own (`MGMT-ACL` unless `tacctl config mgmt-acl juniper-name` says otherwise) from the permit list of a scope (`tacctl scope mgmt-acl lab add <cidr>`; see [Management ACL](../security/management-acl.md)). It is the `mgmt-acl` section, and it is stated whole by tacctl: its terms come from the permit list, not from a block.

| | tacctl's filter (`ssh-only`) | tacctl's filter (`strict`) | your own filter |
| --- | --- | --- | --- |
| Source | one permit list for the scope | the same list | one list for each purpose |
| Lets in | ssh and NETCONF only from the list (SNMP too, when the scope has SNMP clients); everything else from anyone (`default-accept`) | every protocol from the list, and nothing from anyone else | what its terms say |
| Needs | the list | every neighbour and server in the list | the terms of section 2 |
| Cuts | those services from sources outside the list, nothing else | routing, AAA, NTP and DNS from sources not in the list | whatever no term accepts |

Use tacctl's `ssh-only` filter where restricting who may log in is all you need and the rest of the device's traffic is somebody else's business. Use `strict` or your own where the device should drop what nobody asked for; your own is the one that says what is let in and why. Do not use both on one interface without reading the result:

- A unit takes **one input filter or one input list**. Setting `input MGMT-ACL` where `input protect-re` stood replaces it.
- In an `input-list` the filters are read in order until a term terminates the packet, and a packet that matches no term of any filter is discarded (Juniper's example of a list of three filters that each accept one port). A filter that ends in a catch-all decides for everything after it: yours ends in `discard-rest`, tacctl's `ssh-only` filter ends in `default-accept`, and whichever comes first, the second filter is dead code. tacctl's `strict` filter has no catch-all, so what its sources do not match goes on to the next filter and the accepts of the two add up (*not checked on a device*). tacctl does not combine the filters of a list: it judges each on its own, so it cannot tell what the others of the list let in.
- **Names.** The name of tacctl's filter is reserved. `block check`, `set` and `edit` refuse a `firewall` block that states terms of a filter named like it (`MGMT-ACL`, or what `tacctl scope mgmt-acl <scope> juniper-name` or `tacctl config mgmt-acl juniper-name` says; the scope's own name wins), at a scope and at a device, whether or not the scope has a permit list yet: `the firewall block names the filter MGMT-ACL, which is the management filter tacctl renders for scope 'lab' (the mgmt-acl section): name your own filter differently, or leave this one to tacctl`. The two commands that name tacctl's filter refuse a name that a `firewall` block of the scope, or of a device of it, already states terms of, and change nothing. Name your own `protect-re`, or anything else that is not tacctl's. A store that already has such a block (set before the name was reserved) is not made unpullable by it: while the management filter is rendered (the scope has a permit list, or the strict mode) the block's statements of that filter are left out of the walkthrough, the comparison and every plan, the block's other filters are planned as usual, the plan carries a warning that names the filter (`... its statements are left out of the plan and of the comparison; name your own filter differently (edit the block), or leave this one to tacctl`), and `scope block <scope> juniper list` says `names the management filter, left out of every plan`. Rename your filter in the block (`edit firewall`) to get its terms planned again.

## 6. SNMP

**Advice.** Read-only, v3 where the pollers speak it, and for v2c a client list, always. Let the client list and the filter read the same prefix list. Use `add` to put one poller on every device and `set` only where tacctl is to own the community.

**Why.** Junos communities are read-only by default; `authorization read-write` is a choice. A community with no `clients` statement answers every address, so the first client you add closes it to the others, which is why tacctl holds that line back (state the community with `set`, or add the client by hand). Juniper says SNMPv3 does not use a client list at all: only the filter stands between a v3 user and the world, so `allow-snmp` is not optional. A `client-list-name` may name a prefix list, which gives one list for both: the filter's `allow-snmp` term reads `snmp-pollers` and the community lists the same `snmp-pollers`, and an address you add is let in by both or neither. Juniper requires that a client list and a prefix list do not share a name.

- **`add snmp community <string> clients <prefix>`** states one client and owns nothing: the device's other clients, its authorization and its client list stay. This is the form to roll a new poller out to a fleet whose communities differ. A community the device lacks is created, read-only.
- **`set snmp community ...`** owns the community whole: the plan sets what the block states and removes what it does not state. Use it for the community tacctl is to define everywhere.
- **A community that uses `client-list-name`.** `add` is held back (the line is typed nowhere): put the address in the list. If the list is a prefix list, the `policy-options` block does it, and the filter's term reads it too.

```junos-block snmp own-community
# tacctl owns this community: read-only, and the clients are the one list the filter reads.
set snmp community example-ro authorization read-only
set snmp community example-ro client-list-name snmp-pollers
```

A community string is a secret: `show`, `check` and the plans print it as `<secret:N>`, and the scope's walkthrough (`tacctl config juniper`) prints it only to a superuser or an engineer of the scope. The pollers' addresses are not secret. See [SNMP and NETCONF in the walkthroughs](walkthroughs.md) for the v2c and v3 settings tacctl uses itself.

## 7. Rolling it out

The task: a new poller network, `203.0.113.0/24`, must be let in on every Junos device of the scope `lab`: an entry of the list `snmp-pollers`, a term of the filter `protect-re` that reads the list (a device that has the term is not changed), and a client of the community `example-ro`. The devices are `jsw1` and its peers; tacctl's server is `192.0.2.10`. Do it block by block, and roll it out with `--blocks`: the plan, the check, the apply and the proof then cover the statements of the three blocks and nothing else. `--section policy-options,firewall,snmp` would also plan and prove what tacctl renders for `snmp` beyond the block (the location, the contact and its own community), and so send more than the new poller.

**1. Look at one device first.** On `jsw1`, as you would before any change:

```junos
show configuration firewall | display set | match protect-re
show configuration policy-options | display set | match snmp-pollers
show configuration snmp | display set | match example-ro
show configuration | display set | match "interfaces lo0"
```

You want the filter attached on `lo0`, the list that holds the pollers, the community's clients, and the term (if any) that reads the list. Add the new address to the list the term you mean reads, never to one that a discard term reads.

**2. State the list entry.** `tacctl scope block lab juniper edit policy-options` and state the list as it should be:

```junos-block policy-options recipe
set policy-options prefix-list snmp-pollers 192.0.2.10/32
set policy-options prefix-list snmp-pollers 198.51.100.0/24
set policy-options prefix-list snmp-pollers 203.0.113.0/24
```

**3. State the term, and where it stands.** `tacctl scope block lab juniper edit firewall`. A term the device lacks needs its place: it is typed before `discard-rest`, and only when `discard-rest` is on the device (a term at the end of the filter would stand behind the last term and never match).

```junos-block firewall recipe
set firewall family inet filter protect-re term allow-snmp from source-prefix-list snmp-pollers
set firewall family inet filter protect-re term allow-snmp from protocol udp
set firewall family inet filter protect-re term allow-snmp from destination-port snmp
set firewall family inet filter protect-re term allow-snmp then accept
insert firewall family inet filter protect-re term allow-snmp before term discard-rest
```

**4. State the community client.** `tacctl scope block lab juniper edit snmp`, with the community's real string:

```junos-block snmp recipe
add snmp community example-ro clients 203.0.113.0/24
```

**5. Check and list.** Each edit checks the text before it is installed; `check` does it alone, `list` shows the blocks in force:

```
$ tacctl scope block lab juniper check firewall --file firewall.txt

The firewall block of scope 'lab' (juniper): the file firewall.txt, 417 bytes
-----------------------------------------------------------------------------
  line 5: note: term allow-snmp is placed relative to term discard-rest, which this block
  does not state: a device that lacks term discard-rest withholds it

  Owned by tacctl once in force: 1 filter, 1 term
  Statements that carry a secret: none
  No file in force: every statement is new.
  Against the file in force, elided (...):
    + set firewall family inet filter protect-re term allow-snmp from source-prefix-list ...
    ...
    + insert firewall family inet filter protect-re term allow-snmp before term discard-rest

  ok.

$ tacctl scope block lab juniper list

Configuration blocks of scope 'lab' (juniper)
---------------------------------------------
  snmp           in force                       53 B      1 community added to (not owned)
  policy-options in force                       177 B     1 prefix list, 3 entries
  firewall       in force                       417 B     1 filter, 1 term
```

The note is not an error: the block says where the term stands, and a device that lacks `discard-rest` is told so when it is planned. Long lines of the outputs on this page are wrapped or cut with `...`. The outputs of steps 5 to 9 are those of the recipe run on the test box (`JMA_OUT=<dir>` makes the bats test write each one to a file), with the dates and the ids of the changes made generic.

**6. Pull and plan one device.** The plan connects to nothing. `--blocks` plans the statements of the blocks, `--from` is the address you log in from, which the lock-out guard needs (an `apply` knows its own):

```
$ tacctl device config pull --scope lab
  jsw1  ok, differs in aaa,roles,snmp,policy-options,firewall via netconf

  1 differ

$ tacctl device config plan jsw1 --blocks --from 192.0.2.10
##### jsw1  192.168.1.20  scope lab  juniper (TACACS+) #####
# Based on the pull of 2026-10-12 13:11 by alice over netconf (less than a minute ago; ...
# BLOCKS ONLY (--blocks): this plan compares, plans and proves the statements of the scope's and the
# device's configuration blocks, and nothing else of what tacctl renders.
# blocks only: 14 other differences left (not planned, and not proved by an apply).
...
# What is irregular on jsw1 (3 items; the paste fixes 3, leaves 0):
#  1. snmp           MONITORING missing: a community of the SNMP block of scope 'lab': clients
#                               203.0.113.0/24 (set snmp community <secret:1> clients
#                               203.0.113.0/24).
#                               Fixed by region line 4.
#  2. policy-options ACCESS     missing: the prefix list snmp-pollers has 203.0.113.0/24 (set
#                               policy-options prefix-list snmp-pollers 203.0.113.0/24). Fixed by
#                               region line 7.
#  3. firewall       ACCESS     missing: the firewall filter protect-re: 4 statements (e.g. set
#                               firewall family inet filter protect-re term allow-snmp from
#                               source-prefix-list snmp-pollers). Fixed by region lines 10-13.
# Not planned: netconf, breakglass (walkthrough Steps 6 and 7).
# Kept: snmp 2 statements of the device's own (communities): left alone, listed by ...
# Kept: firewall 26 statements of the device's own (terms, matches and actions of ...
# Not selected (--blocks): roles, aaa, mgmt-acl.
...
##### PASTE FROM HERE: jsw1 #####
configure exclusive
# snmp: the clients the add lines of the SNMP block of scope 'lab' state (set where ...
# from scope block lab juniper snmp
set snmp community example-ro clients 203.0.113.0/24
# policy-options: the prefix list entries of the policy-options block of scope 'lab'
# from scope block lab juniper policy-options
set policy-options prefix-list snmp-pollers 203.0.113.0/24
# firewall: the filter protect-re (inet) is applied on lo0 unit 0 family inet input
# from scope block lab juniper firewall
set firewall family inet filter protect-re term allow-snmp from source-prefix-list snmp-pollers
set firewall family inet filter protect-re term allow-snmp from protocol udp
set firewall family inet filter protect-re term allow-snmp from destination-port snmp
set firewall family inet filter protect-re term allow-snmp then accept
insert firewall family inet filter protect-re term allow-snmp before term discard-rest
show | compare | no-more
commit check
commit confirmed 5 comment "tacctl plan jsw1 2026-10-12T13:11Z by alice"
##### PASTE TO HERE: jsw1 #####
...
```

The plan says what it left alone: `blocks only: 14 other differences left` counts what tacctl would still change on this device outside the blocks (here its roles, its AAA and its own SNMP settings, which this rollout neither types nor proves; `plan jsw1` without `--blocks` lists them). Every other device of the scope has its own number. The region is the order the device needs: the client, the list entry, then the term that reads the list, then its place. The line `the filter protect-re (inet) is applied on lo0 unit 0 family inet input` is what the pull found: the filter the term goes into is the one that guards the device.

**7. Check the scope.** `apply --check` loads the change in an exclusive session on every device, runs the device's own `commit check` and discards it; nothing is committed:

```
$ tacctl device config apply --scope lab --blocks --check
  jsw1  checked: shape 876bacd6d9aa (new) (snmp, policy-options, firewall: 6 set, 0 delete,
  1 insert); kept 28; check ok; blocks only: 14 other differences left

  1 checked, 1 with other differences left (blocks only)
  Nothing was committed: --check ends after the device's own commit check.
```

**8. Apply to one device, with the console open.** Keep a console or a second session on `jsw1` open: if the change cuts you off, the console is the way in, and the confirmed commit undoes the change by itself when its window ends (10 minutes by default). `apply` shows the change once, asks for the device's name, commits under `commit confirmed`, logs in again as you and confirms:

```
$ tacctl device config apply jsw1 --blocks
  jsw1  checked: shape 876bacd6d9aa (new) (snmp, policy-options, firewall: 6 set, 0 delete,
  1 insert); kept 28; check ok; blocks only: 14 other differences left

Shape 876bacd6d9aa, 1 device (jsw1), not confirmed yet:
  snmp     the clients the add lines of the SNMP block of scope 'lab' state (set where ...
    set snmp community <secret:1> clients 203.0.113.0/24
  policy-options the prefix list entries of the policy-options block of scope 'lab'
    set policy-options prefix-list snmp-pollers 203.0.113.0/24
  firewall the filter protect-re (inet) is applied on lo0 unit 0 family inet input; ...
    set firewall family inet filter protect-re term allow-snmp from source-prefix-list ...
    ...
    insert firewall family inet filter protect-re term allow-snmp before term discard-rest
  blocks only (--blocks): the statements of the blocks; what else tacctl renders is neither ...
  kept: 28 statements of the managed sections that the plan leaves alone
    ...

Apply to jsw1 under commit confirmed 10 and kept only after a fresh login as alice works and
what landed is what the check showed?
  jsw1  shape 876bacd6d9aa (new), 6 set, 0 delete, 1 insert
  Type the device name to apply to jsw1: jsw1
  jsw1  committed, verifying ...
  jsw1  confirming ...
  jsw1  applied (snmp,policy-options,firewall: 6 set, 0 delete, 1 insert)
  [tacctl-20261012T131120Z-219e]; blocks only: 14 other differences left

  1 applied, 1 with other differences left (blocks only)
```

The fresh login proves one thing: that **the tacctl server's own path** works (ssh from the server to the device, and what landed is what the check showed). It proves nothing about your workstation, the pollers, NTP, the AAA servers or the routing neighbours. From where the change matters, check by hand before you go on: log in from a manager, `snmpwalk` from a poller, `show ntp associations`, `show bgp summary`. `--hold` makes the apply wait for you to log in with an account of each class and type `OK` before it keeps the change.

**9. Apply to the scope.** The shape of the change is now confirmed, so the rest of the scope can take it unattended; `--max` caps the devices of one run (5 by default, run it again for the rest). `jsw1` is done and reads `no change`, with the number of what the blocks leave alone; every other device of the shape is applied without a question, as `jsw1` was:

```
$ tacctl device config apply --scope lab --blocks --confirmed --yes --max 20
  jsw1  no change; blocks only: 14 other differences left

  1 no change, 1 with other differences left (blocks only)
```

**What "with changes held back" means.** A device where a guard held something back, or where a term has no place, still ends as applied, and the run still exits 0: a held-back change is no failure, and the summary counts the devices with something held back beside the rest. Here the device's filter ends in a term that is not called `discard-rest`, so the list entry went in and the term did not:

```
$ tacctl device config apply jsw1 --blocks
  jsw1  checked: shape 5fad089c858d (new) (policy-options: 1 set, 0 delete); kept 24; check ok;
  held back, not typed: the firewall filter protect-re (inet): the term allow-snmp of the
  firewall filter protect-re (inet) has no place: it is to stand before the term discard-rest,
  which the device's filter lacks: 'set firewall family inet filter protect-re term allow-snmp
  from source-prefix-list snmp-pollers', ...; blocks only: 14 other differences left
...
  jsw1  applied (policy-options: 1 set, 0 delete) [tacctl-20261012T131803Z-05b9]; held back,
  not typed: the firewall filter protect-re (inet): the term allow-snmp of the firewall filter
  protect-re (inet) has no place: ...; blocks only: 14 other differences left

  1 applied, 1 with changes held back, 1 with other differences left (blocks only)
```

Read the line of every such device after the run. It names what was not typed and why, and until you fix the cause (the term's place: change the `insert` line to a term the device has, or put the term in by hand) the poller is on the list and not let in by the filter. `tacctl device config pull --scope lab` and `tacctl device config diff --scope lab --blocks` show what each device still lacks. The same holds for the lock-out guard, which the next paragraphs describe.

**What the lock-out guard does.** A change of a filter, or of a prefix list a filter reads, is typed only when it is *proved* not to stop what must keep passing, and is held back, with the reason, when it is not. What must keep passing is your login from the address `--from` names (an `apply` takes the address of its own connection) and the answers of the TACACS+ and RADIUS servers, those of tacctl's configuration and those the device itself has. The guard takes the filters and lists as the last pull recorded them, applies every line the plan types to them, and asks, for each filter the plan touches (directly or through a list it reads), in each place the filter is applied (`lo0`, a management port, a data interface; an `input-list`; a filter that another filter calls). A change is proved harmless when one of four things holds:

1. **It only widens what the filter accepts:** a new term that states `then accept` and no policer, an address added to a list that only accepting terms read, an address taken from a list that only discarding terms read. This needs no model of the packet, so it holds for any login and any place.
2. **The packet does not meet the change:** the terms that are new, changed or read a changed list certainly do not match it, before and after.
3. **The filter certainly accepts the packet afterwards.**
4. **The filter certainly did not accept it before, and it alone decides there:** no other filter in the same direction, none nested in another, so there was nothing to lose.

So a new term for the pollers, a new poller address and the swap of an address for a range that still covers you are typed on `lo0`, on a management port, in an `input-list` and in a nested filter alike, and a discard ahead of the term that lets you in is not. What the guard cannot tell is held as undecided, and counts against the change: only what only widens, or is certain, is typed. That is the case with:

- a login whose class is not shown the interfaces: the guard does not know where a filter stands (a class that is not shown `firewall` has the section withheld and adds no address to a list);
- a filter of a family the guard does not evaluate (it evaluates `inet`, `inet6` and `any`);
- a filter the device writes in the older form (`firewall filter <name>`, without a family): tacctl reads it and never changes it;
- a term that uses a policer the device does not have, or that reads a list it lacks;
- a match it does not model (a fragment, a tcp flag, an ICMP type), and a list with no entry.

Where the read does not show which authentication servers the device uses, the plan says so, and the filters were checked for the servers of tacctl's own configuration only. Without `--from` a plan checks the servers only and says so, and an `apply` with no address withholds every change of an attached filter but one that only widens. When one change alone stands in the way, only that change is held back, with the flow and the term named, and the others are typed; two changes that are harmless alone and cut the login off together are held back together.

What the independent review of the guard changed: a `count` or a `policer` that a term of the block states replaces the device's (a term holds one of each: the plan says so in a warning and the back-out puts the old name back); the clients a plan holds back are named, and the removal of the last client of a community waits for a plan made once the device has an entry of its list; and the back-out of a filter the plan created whole is one `delete`, after a comment that says it takes every term added since and that the commit fails while the filter is attached to an interface.

**Attaching a filter, by hand.** tacctl creates a filter whole where a device lacks it, and says it filters nothing until it is attached. Attaching is yours, on one device at a time, with the console open and the list checked first:

```junos
show configuration policy-options prefix-list mgmt-hosts
configure exclusive
set interfaces lo0 unit 0 family inet filter input protect-re
show | compare
commit check
commit confirmed 5
```

Then, in a second session from a manager, ssh in and check each service from section 4 before you type `commit`; if the second session fails, wait: the device rolls the change back by itself after five minutes. Juniper: any `commit` or `commit check` confirms a pending `commit confirmed`, so type nothing else in the first session until you mean it.

**Retiring an address.** An address leaves a list with an `absent` line, after its replacement is rolled out and checked. The recipe: add the new address, roll it out (steps 2 to 9), log in from it, then state the old one absent and roll out again:

```junos-block policy-options retire
set policy-options prefix-list mgmt-hosts 192.0.2.10/32
set policy-options prefix-list mgmt-hosts 10.0.2.0/24
absent policy-options prefix-list mgmt-hosts 10.0.0.0/24
```

`tacctl scope block lab juniper check policy-options --against jsw1` shows the section of that device from its last pull, and the plan shows removals under a heading of their own. The guard of the previous paragraphs judges them with every other change of the plan. Once no device holds the entry (`tacctl device config diff --scope lab` shows nothing required absent), take the line out of the block: left in, it deletes the entry from any device that gets it again. The plan refuses a removal, for that device alone and with the reason, while the others go on, where:

- it would leave a prefix list with no entry while a statement uses it, or may (a word of that name);
- an attached filter would stop accepting the login from `--from` (ssh, the registry's port, NETCONF's 830 where used) or the answers of a TACACS+ or RADIUS server;
- it would remove the last permit client of an SNMP community, which would then answer every address;
- it cannot tell: a list the pull did not read, a section the login cannot see, an entry or list that a configuration group supplies, a deactivated entry, list or hierarchy, a masked read, a record from before the line.

The plan of the block above (`10.0.2.0/24` is the new network, `10.0.0.0/24` the old one):

```
$ tacctl device config plan jsw1 --blocks --from 192.0.2.10
...
# What is irregular on jsw1 (2 items; the paste fixes 2, leaves 0):
#  1. policy-options ACCESS     missing: the prefix list mgmt-hosts has 10.0.2.0/24 (set
#                               policy-options prefix-list mgmt-hosts 10.0.2.0/24). Fixed by region
#                               line 4.
#  2. policy-options ACCESS     extra: the prefix list mgmt-hosts has 10.0.0.0/24 (the block
#                               requires it absent) (set policy-options prefix-list mgmt-hosts
#                               10.0.0.0/24). Fixed by region line 5.
...
configure exclusive
# policy-options: the entries the absent lines of the scope 'lab' require absent ...
# from scope block lab juniper policy-options
set policy-options prefix-list mgmt-hosts 10.0.2.0/24
delete policy-options prefix-list mgmt-hosts 10.0.0.0/24
show | compare | no-more
commit check
...
```

And one the guard refuses. This line would take the tacctl server's own address out of the list that lets its login in, and the plan says so and types nothing:

```junos-block policy-options refused
absent policy-options prefix-list mgmt-hosts 192.0.2.10/32
```

```
$ tacctl device config plan jsw1 --blocks --from 192.0.2.10
...
#  1. policy-options ACCESS     extra: the prefix list mgmt-hosts has 192.0.2.10/32 (the block
#                               requires it absent) (set policy-options prefix-list mgmt-hosts
#                               192.0.2.10/32). Not removed: the firewall filter protect-re (applied
#                               on lo0 unit 0 family inet input) accepts tcp from 192.0.2.10 to port
#                               22 (opening a connection) by its term allow-ssh and would not after
#                               this plan: the address you are logged in from (192.0.2.10) reaching
#                               tcp port 22 could be cut off (lo0 filters all the traffic to the
#                               routing engine) (judged with every change of this plan to the filter
#                               and the prefix lists it reads).
# Nothing to paste: everything above is left alone or cannot be fixed by this login.
...
```

Without `--from` a plan checks the servers' answers only and says the login was not checked; an `apply` always has the address of its own connection.

Three things stay manual. tacctl removes no term, so a term that goes is deleted on each device by hand (`delete firewall family inet filter protect-re term allow-bfd`). It does not move a term that exists, so a term in the wrong place is moved with `insert` by hand. And it does not import a filter: `adopt` of the `firewall` block is refused, so a filter you already have is stated in a block by hand. An `absent` line never removes a whole list or community.

## 8. Checklist

- [ ] One list for each purpose; the tacctl server is in the managers list, and in the AAA and SNMP lists where it is a server and a poller.
- [ ] The filter reads the lists; no accept term is source only; each names a protocol and a port.
- [ ] Terms for the routing protocols, the answers of AAA, NTP and DNS, ICMP and SNMP, before the last term.
- [ ] The last term counts, logs and **discards**.
- [ ] You know where the filter is attached (`show configuration | display set | match <filter>`), and that the platform's management port is covered.
- [ ] One filter on each interface unit; your filter is not named like tacctl's.
- [ ] SNMP: read-only, a client list, v3 where possible, and the same prefix list in the filter and the community.
- [ ] `pull`, `plan --blocks --from <your address>`, `apply --blocks --check`.
- [ ] One device first, console open, `commit confirmed`; checked from a manager and a poller before the scope.
- [ ] `--blocks --confirmed --yes --max <n>` for the rest; every "held back" line read.
- [ ] A retired address goes with an `absent` line after its replacement is checked; the line is dropped once no device has the entry.

## What was checked

Checked against Juniper's documentation (page titles; the pages are on juniper.net, Junos OS):

- *How Standard Firewall Filters Evaluate Packets*: terms are read in order, the first match decides, a packet that matches no term is discarded (implicit discard), and Juniper recommends a final term that explicitly discards or rejects.
- *Guidelines for Configuring Firewall Filters*: new terms are added at the end and `insert` reorders them; a nonterminating action alone (`count`, `log`) carries an implicit accept.
- *Guidelines for Applying Standard Firewall Filters*, *Understanding How to Use Standard Firewall Filters*: a filter on `lo0` evaluates the local packets of the routing engine; one input filter or one input list per interface unit; at most 16 filters in a list.
- *Understanding Multiple Firewall Filters Applied as a List*: a list is read in order until a terminating action or the implicit discard.
- *Firewall Filter Match Conditions for IPv4 Traffic*: the names `ssh`, `snmp`, `tacacs`, `radius`, `radacct`, `ntp`, `domain`, `bgp` and the protocols `tcp`, `udp`, `icmp`, `ospf`, `vrrp`; `tcp-established` is every tcp packet but the first and does not check the protocol itself.
- *Example: Configuring a Stateless Firewall Filter to Accept Traffic from Trusted Sources*: the filter that accepts ssh and BGP from trusted sources and logs and discards the rest, applied to `lo0`.
- *Firewall Filters Overview*: a filter evaluates fragments, and one that matches a port discards the later fragments.
- *SNMP Communities*, *client-list-name*: read-only by default, no `clients` statement means every client, `client-list-name` takes a client list or a prefix list, which must not share a name. *Configure SNMPv3*: v3 does not support a client list.
- *commit*: `commit confirmed` takes 1 to 65535 minutes, defaults to 10, and a `commit` or `commit check` confirms it.
- *show firewall log*: it displays the log kept by the `log` action.
- RFC 5881 (BFD for IPv4 and IPv6, single hop): control packets go to udp port 3784 and echo packets to udp port 3785; RFC 5883 (multihop): udp port 4784. These ports are from the RFCs, not from Juniper's pages.

Checked on a device, a vMX with Junos 14.1R1.10 in a lab:

- In the candidate configuration, with `show | compare`, rolled back: a second `count` in a term replaces the first, a second `policer` replaces the first, a `three-color-policer` replaces a `policer` (a term holds one of the two), and `set ... source-address X` on a term that has `X except` changes nothing.
- By a real run of tacctl (the pull over NETCONF, `device config plan --blocks --from`, `apply --blocks --check`, and `apply --blocks` under `commit confirmed 10`, with the check of the fresh login and the confirm): a filter of one term that accepts from a source prefix list, applied on `lo0`, with the implicit discard; an entry of a list, a second list and a new accepting term placed with `insert ... after term` were typed and committed exactly as the plan showed them; the first client of a community that had none was held back; an `absent` entry of another address was typed and committed; the entry of the login's own address was held back; and a wrong `--from` held both removals back, with the warning that the device sees the login from another address.

Not checked on a device: whether a filter on `lo0` covers packets that arrive on `fxp0` or `em0` on every platform, the BFD and VRRP terms and ports of section 4 (the ports are the RFCs', the terms are checked by `block check` only), the permission bits that a login class needs for each hierarchy, NETCONF and the command line on releases other than 14.1, the `show ntp` and `show bgp` checks, and the output of `show firewall log`. What else on this page about Junos was taken from the documentation above. tacctl's own commands were also run against the test box, which is a fake Junos device: its answers to a real device's `commit` are as the project's captures describe them, not a new capture.
