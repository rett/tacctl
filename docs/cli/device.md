# Device Commands — `tacctl device`

[Documentation](../README.md) › [CLI reference](README.md)

The device registry gives names to the network devices that authenticate here. It lives in `/etc/tacctl/devices.yaml` and never touches `store.yaml`: a device's scope and vendor tag are looked up from the store when shown, so registering a device renders nothing and restarts nothing. Every write takes a snapshot first.

```
device list [<word>] [--name <text>] [--ip <addr|cidr|text>] [--vendor <v>] [--scope <s>] [--stale]
            [--unconfigured] [--differs] [--scan] [--probe] [--json]

    Registered devices sorted by name (the enrolled hosts are listed by `host list`); `--name`
    (names containing the text), `--ip` (an address, a CIDR or a text the address contains),
    `--vendor` and `--scope` narrow the list (one value or a comma list, any of them; the options
    must all match) and a bare word matches a name, an address, a vendor or a scope. The heading
    counts the devices (`Registered devices (1), of 5` when narrowed; `None match.` when none is
    left). Scope, STATE (configured: a scope's prefixes cover the address; unconfigured; stale;
    BREAK-GLASS while the device is held), last seen / by / via
    from the seen cache, CONFIG (the state of the last configuration pull: `ok`, `differs`,
    `never`, `failed`, `pull` for a Cisco device whose syntax is unknown; `-` for a vendor `other`
    and a device in no scope; the operator tier's: a read-only user's list has no such column),
    open notices; --scan scans first, --probe adds REACH (TCP connect to the ssh port, 3 s).
    --differs keeps the devices whose last pull differs from what tacctl renders now, computed
    from the pull records with no login, as `device config list --differs` does (the operator
    tier's; an engineer gets their own scopes' devices); the CONFIG column then says `differs`
    and `--json` has `config: "differs"` and `differs_in`, the sections that differ (a block the
    pull has not read counts, see `device config list`). `--stale`
    here is the devices not seen for stale-days; `config list --stale` is the devices never read,
    failed or differing

device show <name|address> [--all] [--json]

    One entry in full (scope and routing prefix, shadowed scopes, vendor tag, pinned keys, sightings
    and NAS-Identifier, the SNMP settings it is read with and where each comes from, the
    configuration of the last pull and the state of each section, then the `Release:`, `Model:` and
    `Serial:` rows that pull read from the device (left out when empty; all of this for the operator
    tier and up), a `Chassis members:` table (`ID`, `ROLE`, `MODEL`, `SERIAL`, `RELEASE`,
    `STATUS`, `PRIORITY`; `members` in `--json`) when that pull found a Junos virtual chassis or a
    Cisco stack, the open notices and how many are acknowledged; --all lists the acknowledged ones
    too, marked)

device add [<name>] <address>

    Register a device (writes devices.yaml: superusers, and engineers for their own scopes); no
    name: the SNMP sysName is offered at a terminal, lowercased, and a terminal is asked for the
    name when the device gives none that can be offered (without a terminal: refused). The vendor
    the device names by SNMP (sysObjectID and sysDescr) is printed; a `--vendor` that disagrees
    is warned about, never refused; without `--vendor` a terminal is asked one y/N to register
    with it (see The SNMP name hint (devices/snmp-name-hint.md))

    --vendor cisco|juniper|wti|other
        Default other; drives the ssh profile, never tags the address in the scope
    --hostname <dns>, --port <n>, --description <text>
    --legacy-ssh
        SHA-1 key exchange, CBC ciphers and ssh-rsa for the ssh login (the ssh algorithms only)
    --ios-syntax auto|ios12|modern
        The Cisco configuration syntax (default auto: the pull's version line says); `--vendor
        cisco` only
    --snmp-location <text>
        Its place (120 characters), the SNMP location the walkthroughs render; without it the
        device's own sysLocation is read and stored (see The SNMP name hint
        (devices/snmp-name-hint.md))
    --host-key SHA256:<fp>
        Register only if the device offers a key with this fingerprint; pin that key alone
    --no-host-key
        Register without scanning: unpinned, with a hostkey-unpinned notice
    --no-lookup
        Do not read the device's own name, location and vendor by SNMP (sysName, sysLocation,
        sysObjectID, sysDescr)
    --pull
        After registering, read its configuration as `device config pull` does, for this device, as
        you; needs a vendor cisco, juniper or wti (`--vendor`, or the one the device names and
        the question takes) and a scope that covers the address (else it is registered and not
        pulled, with the commands that fix it); a failed pull leaves it registered
    --allow-generic
        Register a generic name (switch, router, cisco, ubuntu, ...) anyway

device onboard <address> --login <local-user> [--name <name>] [--host-key SHA256:<fp>]
               [--legacy-ssh] [--check] [--section <list>] [--json]

    Engineers, Junos devices: bring a blank device reached with one of its local accounts under
    tacctl in one run: the one host key that would be pinned (ed25519 first, then ECDSA, then RSA)
    shown with the Junos console command that shows it and accepted before any login by typing the
    device's name (`--name`, else its SNMP sysName, else the name to register it as, checked by the
    name rules; Enter or any other answer sends nothing; `--host-key` names the key instead;
    without a terminal only `--host-key --check` runs), the pre-flight as the local account (no
    pending commit, no TACACS+ or RADIUS server already, no local account of your own name), the
    registration through `device add` with that key pinned (the others offered are shown, not
    pinned; the device's own location and description fill the empty fields; never the hostname),
    the pull and the device's own check of the first-time plan as the local account (`--check`
    stops there), the review (the device's name typed back), then your own password and the commit
    as the local account, proven by your own fresh TACACS+ login (the template user of your group's
    class) and confirmed; see Onboarding a blank device (devices/planning.md, "Onboarding a blank
    device")

device collect <address>... | --discovered [--login <local-user>] [--host-key SHA256:<fp>]
               [--register [--yes]] [--json]

    Engineers, Junos devices: log in once to each address nobody registered and read what it is:
    address by address and before any login, the one host key that would be pinned (ed25519 first,
    then ECDSA, then RSA) shown with the Junos console command that shows it and accepted by typing
    the address back (with `--register`, the device's SNMP sysName when it gives one that is not
    taken, not generic and valid; else the address, with a line that says why); Enter skips the
    address, any other answer refuses it, and nothing is sent to either (`--host-key` names the key
    of one address instead; without a terminal it is needed); then `show version` and the pull's
    read command in one session, nothing else, as one table (address, host name, model, release,
    authentication order, servers, EN-CLASS, NETCONF, lo0 filter, legacy ssh); your own password,
    or with `--login` a local account's, asked once and never kept or cached; the first refusal
    ends the run; `--register` registers each through `device add` under the name it reports, with
    the key accepted pinned (one question, `--yes` without a terminal; `--yes` answers only that
    question, never a key's) and keeps the read as its first pull record; `--json` lists under
    `host_keys` only the key accepted (none for a skipped or refused address); a registered address
    is refused; see Collecting from addresses nobody registered (devices/planning.md, "Collecting
    from addresses nobody registered")

device enroll <address>... | --discovered [--host-key SHA256:<fp>]
              [--vendor cisco|juniper|wti|other] [--name <name>] [--legacy-ssh] [--json]

    Engineers: the chain from an address to a plan, per address and in the order given
    (`--discovered`: the addresses `device discover` lists). Refused before any question: an
    address registered already, one no scope covers, one in a scope you are not a member of, a
    held one, one that offers no host key. The one key that would be pinned (ed25519 first, then
    ECDSA, then RSA) is shown with the console command that shows it; compare them and type the
    device's name (its SNMP sysName, or the name to register it as when SNMP gives none) to
    accept it; Enter skips the device, any other answer refuses it. The vendor the device names
    by SNMP is taken, else asked (`other` registers the device and ends its chain, exit 0); one
    y/N; the device is registered at once through `device add` with that key pinned (the others
    are shown as offered, not pinned); one snapshot for the run. Then your password, once, the
    pull of every device registered with a vendor tacctl reads, the registry rename to the name
    the device is configured with when a name was typed or given (Junos `host-name`, IOS
    `hostname`, a WTI unit's Site ID; kept, with the reason and the `device rename` line, when
    that name is taken, generic, not a valid name or the device is held; nothing is written to
    the device), the plan, printed as `device config plan --no-secrets` prints it (each secret a
    marked line; `device config plan <name>` prints the region to paste), and for Junos devices
    whose plan has a change one question that runs the apply review (each device's name typed
    back; a device whose plan has none says `nothing to apply`). Without a terminal:
    `--host-key` for one address, with `--vendor` and `--name` where SNMP reads none; `--json`
    and no terminal end at the plan. A device registered stays registered when a later stage
    fails; the table under the run (ADDRESS NAME VENDOR KEY PULL PLAN RESULT) gives each one's
    next step. Exit 0 every address went as far as its vendor allows, 1 one was refused, skipped
    or failed, 2 wrong arguments or no terminal, 130 interrupted; see Enrolling a device
    (devices/planning.md, "Enrolling a device")
    --discovered
        The unregistered addresses that authenticated (the seen cache); no address with it
    --host-key SHA256:<fp>
        Pin this key of ONE address, read on its console: no question (the only form without a
        terminal)
    --vendor cisco|juniper|wti|other
        The vendor of ONE address (default: the one it names by SNMP, else asked); a vendor the
        device names otherwise is a warning
    --name <name>
        The name of ONE address (default: its SNMP sysName, else typed at the key's question)
    --legacy-ssh
        Scan and register every device of the run with the legacy ssh algorithms (a device that
        answers only those is found so without it)
    --json
        The pull's lines and the plan's objects, then one object of the run, on standard output;
        the questions, the progress and the table on standard error

device sync <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> [--apply] [--overwrite]
            [--json] [--yes]

    Engineers: fill the registry's empty hostname, location and description from what each Junos
    device's last pull record says of itself (no login; a reported host name is filled only when it
    resolves to the device's registered address and no other): the preview first, `--apply` writes
    in one registry write after one question (`--yes`), `--overwrite` also replaces a field that is
    set and shows the old value; control characters and values the registry would not accept are
    refused; see Filling the registry from the records (devices/planning.md, "Filling the registry
    from the records")

device support-bundle <name> [--vendor cisco|juniper|wti] [--login <local-user>] [--out <name>]

    Engineers: log in once to a registered device and collect what a developer needs to make tacctl
    read that kind of device (fixed, read-only commands; no configuration), scrubbed and written as
    a directory of text files: names, users, classes, addresses, serial numbers, locations,
    contacts and time zones become the standard example values, comments and secrets are removed.
    `--out` is the bundle's name, not a path (default `<device>-<UTC time>`): the bundle is
    `support-bundles/<name>` in your home, created with mode 0700 when the folder is missing, and
    tacctl does not expand `~` or variables. What was replaced is kept in
    `support-bundles/<name>.map` (mode 0600), beside the directory, never in it.
    `--vendor` reads the device as another vendor for this run only; `--login` is a Junos local
    account's one-shot password, as for a pull; see Support bundles (devices/support-bundle.md)

device clone <name> <new> --staging <bench-ip> [--allow-generic]

    Engineers: register <new> as a copy of the device <name>, at the address
    the new device has on the bench. Copied: the registry's settings (vendor,
    ssh port, description, location, legacy-ssh, ios-syntax), the SNMP
    settings and credentials file (the community and the pool of v3 users,
    the default included), the NETCONF settings, the timing scale and the
    configuration blocks with their list in `tacctl.yaml`. Not copied: the
    address, the name, the DNS name (it names the original), the pinned host
    keys, the acknowledged notices, a break-glass hold and the configuration
    record. `--staging` is required: the registry holds one device for each
    address. The bench address is added to the scope of <name> as a /32
    before the registry is written, as `config <vendor> --staging` does (an
    address the scope answers needs no /32 and gets a staging entry without one,
    which `device rename --replace` ends and which lasts until the device is seen
    at another address or a superuser removes it: a clone that is removed later
    leaves it; an address already staged for a host or another device is refused (an entry
    with no name, from `config <vendor> --staging <ip>` without `--name`, is this
    device's and takes the new name);
    an engineer is refused one another scope answers; every such refusal comes
    before the snapshot); a device no scope answers is refused. The new name is
    lower case and not taken, and not a generic name unless `--allow-generic`
    is given. One snapshot is taken first and a write that fails takes the
    copy back whole. An engineer clones the devices of their own scopes, the
    SNMP credentials included. Once the copy is installed, `device rename
    <new> <name> --replace` puts it where the original is. Audit: `device
    clone from= to= address= scope= snmp_users= block_files= count=1`

device remove <name>[,<name>...] | --all [--yes]

    Remove from the registry (confirms; hosts, scopes and vendor tags are not touched)

device rename <old> <new> [--allow-generic]

    Rename a device; the device's own host name is unchanged and not planned by tacctl, and the verb
    says so. The new name is lower case; changing only the spelling to lower case
    (`device rename Core-SW1 core-sw1`) is how a name from before is fixed. A staging address of the
    device (`config <vendor> --staging`, `scope staging list`) follows the new name, so it ends as
    before once the device is registered at an address its scope covers

device rename <replacement> <name> --replace [--yes]

    Put a device that was registered at a bench address (`device clone`, or `config <vendor>
    --staging --name`) where the device it replaces is. The first name is the replacement, the
    second the original, which is removed with its files: its SNMP credentials file, its
    configuration blocks and their list, its configuration record and its acknowledged notices. The
    replacement takes the original's name and address, keeps its own pinned host keys and settings,
    and takes the original's DNS name when it has none. It is answered by the scope of its new
    address (the plan says when that is not the scope of its bench address), and its staging /32
    ends in the scope that holds it. A break-glass hold on the original is cleared as `breakglass
    release` does and is never moved to the replacement. The replacement must have a staging entry
    (the /32 of its bench address, or, for a clone at an address its scope answered already, the
    entry alone), and no hold of its own. The original's own staging entries stay. The plan lines
    come first, then one question; a terminal-less run answers no and `--yes` is the only way to
    skip it. One snapshot covers the steps. A file of the original that cannot be removed, or of the
    replacement that cannot take the name, makes the verb exit 1 and names it. An engineer replaces
    within their own scopes; a hold on the original needs the superuser, and an engineer is refused
    naming it. Audit: `device replace old= new= address= hold_cleared= snmp_files= block_files=
    notices= count=1`, `scope staging done` and, for a hold, `breakglass release`

device address|hostname|vendor|port|description|location <name> [<value>|clear]

    Show, set or clear one field (`location`: the SNMP location of the walkthroughs; an empty text
    clears it too). A vendor change marks the last pull `needs pull (vendor changed)`: `config
    diff`, `plan` and `sync` say to pull again instead of reading it in the new vendor's shape

device vendor <name> --from-device [--yes]

    Read the vendor the device names by SNMP now (as `device add` does), show it beside the
    registered one and set it after a `y` at a terminal, or with `--yes`; a read that names no
    vendor, no answer and SNMP not set up are refused with the reason and change nothing

device address|description|location <name> <value> --apply

    After the value is stored, run `device config apply` for the device in the same command: the
    same review, answered by typing the device's name back, and the confirmed commit; superusers,
    Junos devices, at a terminal (anything else is refused before the registry changes); a value
    that is already set applies nothing; the exit status is the apply's

device address <name> <address> [--yes]

    On a device with a break-glass hold the hold moves with the address (superuser; an engineer
    is refused). The new address must pass what a new hold passes: not a loopback address, not
    one a listener of either backend binds, not an enrolled host's, not held by another record,
    covered by a scope. One line names both addresses and asks to confirm (`--yes` skips it); the
    registry and the record are written together, rendered once, and each backend whose file
    changed is restarted once (a restart that fails is reported as `NOT restarted`, exit 1; both
    stay on the new address). A refused address changes nothing. `--apply` is refused for a held
    device. `device remove` and `device import` of a held device are still refused

device location <name> --from-device [--yes]

    Read the device's own location (SNMP sysLocation) now and store it; an empty answer is refused;
    a different registered one is shown beside it and replaced after a `y` at a terminal, or with
    `--yes`

device legacy-ssh <name> [enable|disable]

    Opt in to the legacy ssh algorithms (SHA-1 key exchange, CBC ciphers, ssh-rsa); the
    configuration syntax is `ios-syntax`

device ios-syntax <name> [auto|ios12|modern [--apply]]

    Show or set the Cisco configuration syntax the walkthrough and the comparison use: `ios12`,
    `modern`, or `auto` (the last pull's version line says; no pull yet: modern in the walkthrough,
    `needs pull` in the comparison); an engineer's for the devices of their own scopes; Cisco
    devices only (a device that stops being Cisco through `device vendor` loses the setting, and the
    verb says so); one that the last pull's image contradicts is shown as such; `--apply` as for the
    fields above (the apply writes to Junos devices only in this release, so it is refused here
    before the setting changes); Tab offers the Cisco devices

device netconf <name> [show|enable|disable|leave|clear] [--connection-limit <n>|none]
               [--rate-limit <n>|none] [--apply]

    Superuser, Junos devices: show or set the device's own NETCONF service setting over its scope's
    (`scope netconf`): `enable` (with the limits, 1 to 250; one not given is the scope's),
    `disable`, `leave` (the device is left alone whatever its scope says) or `clear` (the scope's
    decides again). With no word, or `show`, it prints the setting and where each value comes from;
    `device show` has a `NETCONF` row, and `--json` a `netconf` object, when a Junos device's
    setting is not the default. A device that stops being Junos through `device vendor` loses the
    setting, and a registry file or an import that gives one to another vendor is refused; `--apply`
    as for the fields above; Tab offers the Junos devices

device timeout-scale <name> [<n>|clear]

    Superuser. The device's own timing scale, 1 to 10: it multiplies each network timing used to
    reach the device (the connect and handshake of the sessions and of `tacctl ssh`, the host-key
    scans, the SNMP timeout up to its maximum, the per-device time of a pull or an apply within its
    bounds), for a device behind a long round trip or with a slow CPU. `<n>` sets it, `clear`
    removes it (its scope's, `scope timeout-scale`, then the server's, `config devices
    timeout-scale`, applies again). With no value it prints the scale in force, where it comes from
    and what it makes of each timing. `device show` has a `Timeout scale` row, and `--json` a
    `timeout_scale` object (`scale` and `from`: `device`, `scope` or `global`), when the scale in
    force is not 1. An enrolled Linux host has none of its own. See "Slow or distant devices" in the
    connecting page. Stored as `timeout_scale` in `devices.yaml`, only when set; Tab offers the
    devices

device stale-days [<n>]

    Days without a sighting after which a device is stale (default 30)

device notice list [<name>] [--all]

    The open notices, each with the command that fixes or acknowledges it (--all: the acknowledged
    ones too, marked); every tier, filtered to the caller's scopes

device notice <name> ack|unack <kind>

    Acknowledge or reopen a notice; the superuser's (three words are this form, so a device named
    `list` takes it too)

device import [--check] [--replace] [--allow-generic] [--yes] <file|->

    CSV (name,address[,vendor[,port[,description]]]) or the registry's YAML; a file is existing
    data (so is the CSV of `device export --csv`) and loads its names as they are (a line says how
    many have upper case); merges by default,
    `--replace` removes the devices the file does not name together with their configuration records
    and SNMP credentials, as `remove` does; a CSV row, and a YAML file with no `ios_syntax`,
    leave a device's registered configuration syntax alone (an engineer imports from standard input
    only, `-` first)

device export [--csv|--json]

    The registry (YAML by default), only the devices of your own scopes below the administrator tier

device hostkey <name> [show]

    The pinned ssh host-key fingerprints of a device or enrolled host (administrators)

device hostkey <name> accept [--yes]

    Re-scan and pin every key it offers, after confirmation (verify on the console first)

device hostkey <name> set SHA256:<fp>

    Re-scan and pin only the key with this fingerprint

    The scan behind `device add`, `device hostkey accept|set` and the rest is one `ssh-keyscan`
    for ed25519, ecdsa and rsa together. A device that accepts the connection but gives no key to
    that (one that limits the simultaneous connections ssh-keyscan opens, or drops its long
    offer) is asked again one key type at a time, ed25519, ecdsa, rsa (and ssh-rsa with
    `--legacy-ssh`), each with `-T 3`; the keys of every type that answers are returned, and a
    type that fails does not fail the scan. If that reads nothing either, tacctl's own ssh client
    reads the keys (any device, not only `--legacy-ssh` ones; no credential is sent). A device
    whose name does not resolve is not asked again (ssh-keyscan prints that failure and no other: a
    refused connection, a filtered address and a server slow to greet all print nothing). A
    device it reads nothing from and prints nothing about (ssh-keyscan gives up after 5 seconds,
    plain `ssh` waits longer) goes straight to tacctl's own ssh client, once and without the
    one-type retry; the connect is bounded by 3 seconds, so that a refused device costs nothing
    more and a filtered or powered-off address 3 seconds, and the handshake by 10. The keys are
    read one type after the other, so a device that is slow to greet can take several seconds.
    `device enroll`, `device collect`, a `--legacy-ssh` device and the diagnosis after a failed
    `tacctl ssh` are as before.

    When no read gives a key from a device that accepted the connection, the refusal names the
    reads that were made ("ssh-keyscan, then one key type at a time (ed25519, ecdsa, rsa), and
    tacctl's own ssh client") and gives the command to see the key by hand,
    `ssh-keyscan -t ed25519 <address>` (with `-p <port>` for another port; also `-t ecdsa`,
    `-t rsa`), and the ways to accept a key by its fingerprint: `--host-key SHA256:<fp>` for
    `device add`, `enroll`, `collect` and `onboard`, `device hostkey <name> set SHA256:<fp>` for a
    registered device. For a device ssh-keyscan printed nothing about, the refusal names
    "ssh-keyscan, and tacctl's own ssh client" and gives the same command with `-T 30` (more
    time to greet) and the same two ways to accept a key. Nothing is written;
    `--no-host-key` registers the device unpinned.

device ssh <name|address> [--login <local-user>] [-p <port>] [-X|-Y] [-g]
           [-L|-R|-D <spec>]... [-- <ssh args>]

    Same as tacctl ssh
    --login <local-user>
        Log in as this local account of the device instead of as you (a break-glass account, or any
        other): ssh runs with `-l <local-user>`. Registered devices only, of any vendor (an enrolled
        host is refused: hosts are reached as you), and only a device with a pinned host key (the
        key is checked strictly against the pin, as for a plain session); the engineer tier and
        up, for a device in one of your scopes. The device asks for the account's password
        itself: tacctl never asks for it, caches it or stores it, and the password cache is not
        used for the line. The session's log lines carry `login=<local-user>` (after the device
        and address fields; `from=` and `console=` follow; no password field). A hold on the
        device only warns: it is what the account is for. The words after `--` stay the remote
        command in the console.

device client-config

    Print an ssh_config Include for your devices (Host blocks with the vendor options and the pin)

device scan [--full] [--since <dur>] [--backend <id>] [--sources]

    Read the backends' logs into the seen cache from where the last scan stopped; re-scan pinned
    host keys (never re-pins); print each log's window and the notices. --sources then tests the
    AAA source addresses of the devices as `device check --sources` does, device by device, and
    names a device that could not be tested; it is refused with --if-stale and --quiet

device discover [--all] [--snmp] [--backend <id>]

    Scan, then list the addresses that authenticated unregistered, each with a ready 'tacctl device
    add' line; --all adds those only refused; --snmp reads each address's sysName and vendor by
    SNMP (its scope's credentials) and puts them in the line (`--vendor` when the device names
    one; what was not used as a `# SNMP:` comment). Without --snmp it contacts nothing

device check <name>|--all [--sources] [--json]

    Checklist: scope, vendor tag, last seen, reachable (TCP connect, 3 s), host key against the pin,
    SNMP (the settings the device is read with and where each comes from; a credential only as set
    or not), SNMP name (sysName, match or differs), Location (sysLocation against the registry's:
    match, differs, registry only, device only; writes nothing), Vendor (the vendor the device
    names by SNMP against the registered one: match, differs, or unknown with what was read),
    NETCONF (a Junos device: what the last pull's probe found, `hello ok`, `port closed`, `no
    hello`, or `not probed`; the row keeps the probe's word only, the reason for a `no hello` is in
    the pull's line; a check logs in to nothing), notices; --all ends with the devices
    registered as other that name a vendor; --json: the rows, with sysname, syslocation,
    vendor_detected (vendor_reason, vendor_error) and netconf.
    --sources also tests the source addresses of the device's TACACS+ and RADIUS clients (read from
    its last pull; see [Device configuration](../devices/configuration.md)):
    each but the registered address is connected to (at most eight per device), its ssh host key
    read without logging in and compared with the pin. An address that does not answer
    (`source-address <address> is unreachable from this server; it may be unreachable by design`)
    or that presents another key (`source-address <address> presents another SSH host key
    (<fingerprint>), the device's is <fingerprint>: the address may belong to another device`) is a
    warning (the registered device that holds the address is named when there is one; an address
    from an IOS source interface is `source-interface <name> (<address>)`); one info line sums up
    the device. Not compared, with the reason: a device with no pinned key, and an address that
    presents only a key type that is not pinned. Skipped: loopback, link-local, unspecified,
    multicast and broadcast addresses, and an interface whose addresses are not recorded, not
    visible to the login or learned dynamically. About 8 seconds per unanswered address, devices 8
    at a time (the timing scale of the device multiplies it). Nothing is pinned, recorded or
    changed, no difference is counted, and the audit line (`sources tested=N unreachable=N
    mismatched=N`) names no address; --json adds a `sources` array (address, interface, result
    `ok`, `unreachable`, `mismatch` or `skipped`, fingerprint, pinned, device, source, reason)

device snmp <name> [show [--reveal [<user>]]]

    The device's SNMP settings as it is read with: version, port, timeout, credentials (set or not;
    `--reveal` prints them, `--reveal <user>` one user's passphrases, an engineer's own scopes'
    devices only, logged: one `secret-read` line for each level a printed secret comes from, with
    the user's name) and allowed clients, each with where it comes from:
    `(device)`, `(scope <scope>)`, `(default)` or `(built-in)`. A setting the device does not set
    comes from its scope, then the default, then the built-in

device snmp <name> version [v2c|v3]

    Show or set the device's own SNMP version (superusers); `community` sets v2c

device snmp <name> port [<n>]

    Show or set the device's own agent port (1-65535)

device snmp <name> timeout [<seconds>]

    Show or set the device's own wait for an answer (1-10 seconds)

device snmp <name> clients list|add|remove [<cidr>[,<cidr>...]]

    The ranges allowed to query this device: its own list replaces its scope's (IPv4, at most 32,
    never `0.0.0.0/0`); removing the last gives the scope's back

device snmp <name> community [--stdin]

    Set the device's own v2c community (asked twice, not echoed; `--stdin`: one line); the device's
    version becomes v2c

device snmp <name> v3-user add <user> [--default] [--stdin]
device snmp <name> v3-user remove <user>
device snmp <name> v3-user default [<user>|--none]
device snmp <name> v3-user list

    The device's own pool of v3 users and its default (the protocols are the scope's or the
    default's). A device uses its own default user, else its scope's, else the config's; `default
    <user>` may name a user of its own pool, its scope's or the config's. Adding a user changes
    nothing but the pool; a name stands for one user across the three pools. A chosen user that is
    missing or has no passphrase is an error that names the command that fixes it, never another
    user

device snmp <name> clear

    Remove everything the device sets of its own (its map and its credentials file, which is removed
    without being read): its scope's settings apply again

device block <name> list

    The device's own configuration blocks, as `scope block ... list`, with the scope's blocks
    beneath named, and the device's orphans (a vendor directory that is not the device's, a device
    that is not registered)

device block <name> show <block> [--effective] [--reveal]

    The device's block elided (or as stored with `--reveal`); `--effective` is the block as it is
    rendered for the device (the scope's with the device's laid over it) with a comment per object
    that says which layer it comes from

device block <name> check <block> [--file <path>|-] [--against]

    As `scope block ... check`, for the device's own block; `--against` plans this device with the
    text in force. A device's `set snmp community` replaces the scope's object of that string
    whole, its `add` lines included; its own `add` lines are added to the scope's clients of that
    community

device block <name> set <block> (--file <path>|-) [--yes]

    Superuser; as `scope block ... set`. Only a Junos or an IOS device in a scope has blocks, and
    `policy-options` and `firewall` are Junos blocks: an IOS device refuses the name (and every
    verb that names it) before anything is written. The device's entries are added to the scope's

device block <name> remove <block> [--yes]

    Superuser; as `scope block ... remove` (also for a device that has left every scope)

device block <name> edit <block> [--yes]

    Superuser, at a terminal; as `scope block ... edit`. A new block opens with the scope's objects
    as `# set ...` lines to uncomment where the device differs

device block <name> adopt <block> [--yes]

    Superuser, at a terminal; as `scope block ... adopt`, from this device, minus what the scope's
    block states with the same statements

device config show <name> [--protocol tacacs|radius] [--legacy] [--server <address|name>]
                   [--source <address>]

    The device's data (name, address, hostname, vendor, scope and prefix, description, location),
    the `Chassis members:` table of its last pull when it has one, then the walkthrough
    `tacctl config <vendor> --scope <its scope> --name <name>` prints, with the device's own values
    in the SNMP step (engineers: their own scopes' devices; a vendor `other`, an enrolled host or a
    device no scope covers is refused with the command that fixes it)

device config pull <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale
                   | --differs | --name <text> | --ip <addr|cidr|text>

    Log in to the devices as you and read each one's configuration: the managed sections (`aaa`,
    `roles`, `mgmt-acl`, `snmp`, `netconf`, `breakglass`; a WTI unit's are `aaa`, `mgmt-acl`,
    `snmp`, `breakglass`) are extracted, compared with what tacctl renders for that device and
    recorded; one line per device, a summary, exit 0 (differences are not failures), 1 (a device
    failed), 2 (wrong arguments), 130 (interrupted); names and `--all` stand alone, the filters
    combine (see Selecting devices, below)

    --stale --differs --name <text> --ip <addr|cidr|text>
        Filters of the selection, each below; they also select for `diff`, `plan` and `apply`
    --transport auto|netconf|ssh
        NETCONF where the device answers and the vendor reads over it (Junos; `auto`, the default),
        NETCONF only, or the ssh command line only
    --concurrency <n>, --timeout <seconds>, --max-failures <n>
        At most n devices at once (never above `device.config.max_concurrency`), the time one may
        take (10-600, default `device.config.timeout`), stop starting devices after n failures
    --timing
        After the summary, where each device's time went: its phases in the order they happened
        (`connect`, `login`, `session`, `read`, `compare`, `record`), each with its time, and the
        total, then the slowest device; a phase the device did not reach is left out, and a device
        that failed shows the time it was in when it did. With `--json`, each device's line has a
        `timings` object (`total_ms` and `steps`, each `step` with its `ms`) and the summary names
        the slowest device (`timings.slowest`, `timings.slowest_ms`). Nothing is stored (see
        Where the time goes (devices/configuration.md, "Where the time goes"))
    --diff --json
        Print the differences after the summary; one JSON line per device, then the summary
    --server <address|name>, --source <address>
        As for `config <vendor>`: the addresses the expected configuration is rendered with (not
        stored)
    --login <local-user>
        Engineers (`pull`, `diff --pull`, `plan --pull`): log in to one named, registered Junos
        device with a pinned key as that local account instead of you (any local account, a
        break-glass one included; only `root` is handled apart: only on a device never read as you);
        the password is asked once on the terminal and never kept or cached, the record says
        `login=local:<account>`; a device on which break-glass is held is refused (release it first)
        (see Onboarding a blank device (devices/planning.md, "Onboarding a blank device"))

device config diff <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale
                   | --differs | --name <text> | --ip <addr|cidr|text>

    The last pull against what tacctl renders now, per section: `-` a statement the device lacks,
    `+` one it has in a managed hierarchy that tacctl does not render, `!` a reordering, `?` a
    secret the login could not see, `=` a secret present (its value is never compared or shown); a
    section in which nothing rendered is missing or different and the extras are only statements of
    the device's own, kept by rule, reads `ok (+N unmanaged)`; a source of the AAA client that
    names no address or interface of the device is a `+` line with its reason and `differs`

    --pull
        Read the devices first (with the options of `pull`, `--timing` included: the timing of the
        pull follows the summary, and with `--json` each device's object has `timings`, the
        slowest device's saying `"slowest": true`)
    --section <list>, --json, --exit-code
        Only those sections; JSON; exit 2 when a device differs (none failed)
    --blocks
        Only the statements a scope's or a device's block states, in every section that has a
        block (`snmp` lines the block states, `system`, `policy-options`, `firewall`; Cisco:
        `snmp` and `system`): the rest of what tacctl renders (aaa, roles, mgmt-acl, tacctl's own
        SNMP settings) is not compared, and the device's heading says `blocks only: N other
        differences left` (the JSON has `blocks_only` and `other_differences`); a section is
        missing only when a block statement is (a device with no `snmp` statement and no `snmp`
        block is ok there). `--section` narrows it further and must name a section with a block;
        `--differs` with it selects the devices whose blocks differ, and keeps one whose block the
        pull has not read whole (a block, a list or a filter added after the pull); not for a WTI
        unit

device config plan <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale
                   | --differs | --name <text> | --ip <addr|cidr|text>

    What to paste to make each device match what tacctl renders, from the last pull: the report in
    plain words (each irregularity, its severity, what the paste does about it), one region between
    `PASTE FROM HERE` and `PASTE TO HERE` that is safe to paste whole (Junos ends it at `commit
    confirmed`, IOS at `end`), the check, the one line to type yourself afterwards and the back-out;
    a WTI unit has no region: its plan is a numbered checklist of menu steps to type and one
    `<iptables>` block for its IP tables list. The device's own statements (the `unmanaged` ones
    of `diff`) are no irregularity: one `Kept:` line per section says how many, and `--json` has
    the `kept` list. A cover page for several devices. Reads no device
    unless `--pull`; writes to none. A device never pulled, pulled more than `stale-days` ago, whose
    last pull failed or whose Cisco syntax is unknown cannot be planned (exit 1). Engineers: their
    own scopes' devices

    --pull
        Read the devices first (with the options of `pull`; with `--timing` its timing goes to
        standard error, standard output staying the plan: with `--json` one `{"timings": ...}` line
        there, with every device and the slowest)
    --section <list>
        Only aaa, roles, mgmt-acl, snmp, system, policy-options, firewall, netconf (the report still
        names the others)
    --blocks
        Only the statements a scope's or a device's block states, as for `diff --blocks`: they are
        planned, guarded, backed out and proved, and nothing else of what tacctl renders is. A
        device whose blocks are right but that differs elsewhere reads `CONSISTENT: nothing to
        paste; blocks only: N other differences left`. The back-out kept from the plan says it
        covers the blocks only. On a device that has the management filter, when its
        `permit-snmp` term (it carries the clients of an SNMP block too) would change and the plan
        types something of SNMP, `--blocks` leaves it and warns, naming `--section mgmt-acl`; an
        SNMP client that a filter of the device on `lo0` or a management port may turn away after
        the plan is warned of as without `--blocks`
        (devices/configuration.md, "The SNMP pollers"). Not with `--converge` or `--backout`, not
        for a WTI unit; `--section` must name a section with a block
    --converge
        Add the cleanup of a device with nothing else to paste: the region that removes the old
        servers and the like (a device with a first region gets that and a line to plan again after
        the paste)
    --secrets --no-secrets
        Type the secrets of the planned sections also where the device has them; leave each secret
        as a marked line to fill in
    --plain --json, --backout
        The statements of one device alone (for `load set`); one object per device; the back-out
        region alone (the one kept from the plan once a later pull replaced the picture; not with
        `--pull`)
    --out <file>, --out-dir <dir>, --force
        Write one device's output, or one file per device with `COVER.txt` and each back-out (0600,
        0700 directory), inside your home (tacctl does not expand `~` or variables; a path outside
        the home is refused); replace what exists
    --from <address>, --exit-code
        The address you are logged in from (the cleanup keeps it; a Junos management filter that the
        device applies to `lo0` must permit it, or its section is refused, in either filter mode);
        exit 2 when a device needs a change. It is also the address the guards of an `absent` line
        keep reachable: a removal that would take its ssh login (and NETCONF) away from a term of
        a filter applied on the device is refused (without it, or with something that is not an
        address, the plan warns and checks only the authentication servers; `apply` uses the
        address of its connection and does not type the removal without it). A filter on `lo0`
        or a management port that does not accept the address means the device sees your login
        from another address (a NAT, a VPN, a container): the plan warns, judges the login for
        any address and says to plan with `--from <the address the device sees>`
    --restore-point[=<fs>]
        (IOS and IOS-XE only) A restore point before the region, in a banner pair of its own: `copy
        running-config <fs>tacctl-<device>-<time>.cfg` on the file system named (`flash:`,
        `bootflash:`, `disk0:`) or, bare, `archive config` where the last pull read an `archive`
        with a `path`; the back-out names `configure replace` with it (a file, not a timer; the plan
        marks these lines as not checked on a device; not with `--plain` or `--backout`)

device config apply <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale
                    | --differs | --name <text> | --ip <addr|cidr|text> [--pull]

    Engineers, Junos devices: type the plan into the devices themselves, under a confirmed commit
    that is kept only when the change is proved. A shape is the same change on several devices; the
    review shows it once per shape and set of notes (usually one heading: devices of one shape whose
    warnings, sections left out or kept statements differ get a heading each), and the first device
    of each shape (the canary) is applied before the rest of it (devices/planning.md, "Applying a
    plan": a rollout in five steps, what a shape is, canary and confirmed). A run checks each
    device's plan on the device (exclusive configure session,
    the device's own `commit check`, the candidate discarded), shows the devices that need a change
    grouped by shape with every secret elided, asks for each device in turn (its line, then its name
    typed back, spaces and tabs around it ignored: anything else, another case, a carriage return,
    Enter or the end of input declines it, with no second try and no answer for several devices;
    all are asked before the first commit), then commit each approved
    device under `commit confirmed`, prove it with a fresh login as you, the landed change and a
    read of the planned sections, and confirm it; a failed proof rolls it back, a device whose state
    could not be read is `PENDING until <time>`; `--transport auto|cli|netconf` (default `config
    devices apply-transport`, `cli`) chooses the command line or NETCONF per device, and a change to
    the NETCONF service is always made over the command line.
    Exit 0 every device applied, was checked or had no change, 1 a device failed, was rolled back or
    is pending, a device was declined at the review (the others approved are still applied; JSON
    `"stop":"not-approved"`) or none was applied (every one skipped), 2 wrong arguments, 130
    interrupted (a Ctrl-C at a question of the review, or before the first commit, applies
    nothing). The audit lines of the
    review, the approval and each device's apply carry `mode=attended`, or `mode=scripted` for
    `--confirmed --yes`

    --check
        Stop after the device's own commit check: nothing is committed, and the device's shape (the
        hash of its change, secrets removed and per-device values masked) is filed as `new` unless
        it is already known (`--exit-code`: exit 2 when a device needs a change)
    --confirmed
        Apply only confirmed shapes and skip the others: a shape is confirmed once an apply of one
        device was proved (a fresh login and the landed change), or `shapes seed` filed it on a
        person's word. The one form `--yes` answers the review of (every device's question, no
        terminal needed; the lines say `mode=scripted`)
    --blocks
        Compare, plan and prove only the statements of the blocks, as `plan --blocks`: a device
        that differs elsewhere stays different, the read-back after the commit judges the block
        statements alone, and the lines say `blocks only: N other differences left` (a device
        whose blocks are right prints `no change; blocks only: N other differences left`). The
        shape of the change is the hash of its own lines. Cisco devices stay refused
    --max <n>, --pause <seconds>, --no-canary
        At most n devices of a run, after `--confirmed` and in registry order (default 5; the rest
        are skipped, run it again); wait that long from one device's end to the next one's start
        (0-3600, default `device.apply.pause`); start a shape's devices together instead of its
        first device (the canary) alone, the rest of the shape following only when it applied
    --hold
        After the fresh login keep the change only when you log in with one account of each class
        and type `OK` (needs a terminal; not with `--json`). A line typed after the device before
        was answered or timed out, and before the question for this one, is dropped; one typed
        ahead of the first question is its answer
    --section <list>
        Only these sections, as `plan --section` names them
    --pull
        Read the selected Junos devices first, as `pull` does (its lines,
        records and audit lines, over `device.config.transport`: `--transport`
        is how the apply writes), with the run's one password. A device whose
        pull fails is a failed row and is not checked; a pull that stops
        (interrupted, a refused password, `--max-failures`) ends the run with
        nothing checked. `--stale` and `--differs` then select from the fresh
        records (the others are `skipped ...: pulled, and the fresh pull
        matches what tacctl renders` (`the blocks of the fresh pull match
        what tacctl renders` with `--blocks`), JSON `left_out.match_after_pull`, or,
        when a device cannot be compared, `could not be compared ...`, JSON
        `left_out.not_compared_after_pull`; neither is checked), so `--pull
        --differs` applies to the devices that differ now; without them every
        device pulled is checked. `--pull --differs` with no other selector
        pulls every Junos device you can see; the apply is still capped by
        `--max` and reviewed as any apply. With `--json` each pull object
        carries `"phase":"pull"`; a named Cisco device or WTI unit's refused
        row comes before them, and a device whose pull failed has only its
        pull object (the summary counts it failed)
    --concurrency <n>, --timeout <seconds>, --max-failures <n>, --server <address|name>,
                  --source <address>
        As for `pull` (an apply runs one device at a time unless `--concurrency`; `--max-failures`
        defaults to 1, so a canary that failed also stops the run: the rest of its shape is skipped
        and every device not yet started, of any shape, is `not started`)
    --timing
        After the summary, where each device's time went over the whole run (the pull of `--pull`,
        the check and the apply added up): `connect`, `login`, `session`, `preflight`, `read`,
        `load`, `check`, `commit`, `verify`, `confirm` and `record`, those the device reached, each
        with its time, and the total, then the slowest device. With `--json`, each device's object
        of a phase has a `timings` object and the summary names the slowest device
        (`timings.slowest`). Nothing is stored (devices/configuration.md, "Where the time goes")
    --json --yes
        One object per device and phase, then the summary (the review goes to standard error; each
        device's answer is an object with `"phase":"review"`, `"status":"approved"|"declined"` and
        `"mode":"attended"|"scripted"`; a declined device has only that object, no `"phase":"apply"`
        one; a review cut short by Ctrl-C ends with `"phase":"review","status":"interrupted"`);
        answer the review (with `--confirmed`)

device config shapes [list [--show <hash>] [--json] | seed <name>[,<name>...] [--yes]]

    Superusers: list the shapes of the changes `apply` has seen, and file a shape as confirmed on
    your word (devices/planning.md, "Applying a plan": what a shape is, canary and confirmed). A
    shape is the same change on several devices; it is `new` when only a check has seen it,
    `confirmed` once a verified apply of one device went through, and `seeded` once a person said so
    with `seed`. The list gives each shape's state, how many devices are at each now (`NOW`:
    `49 devices`, `1 device`, `-`) and, for a new one, the nearest confirmed shape. The names of
    the devices at each shape follow the table under `At a shape now (last check or apply):`, one
    entry per shape wrapped at 80 columns (no block when no shape has a device). `--show` prints
    one shape's statements and wraps its `at this shape now` line the same way; `--json` lists
    every device of every shape. `seed` files the shape of a device's last check or apply as
    confirmed on your word, for a device applied and verified by hand (one question; `--yes`
    answers it). Contacts no device

device config list [--stale] [--never] [--failed] [--differs] [--name <text>]
                   [--ip <addr|cidr|text>] [--transport netconf|ssh|none]
                   [--scope <scope>] [--vendor <vendor>] [--json]

    Each device's state (`ok`, `differs`, `never`, `failed`, and `pull`: a Cisco device whose syntax
    is unknown, `needs pull (syntax unknown)`, or a device whose vendor changed since its last
    pull, `needs pull (vendor changed)`; a failed pull's DETAIL is its result: `denied` and
    `unsupported` for a WTI unit among the others), computed against today's rendering, with the
    release the last good pull read (`RELEASE`, `release` in `--json`; `-` when none), when it was
    read, by whom, over what, the NETCONF probe and the sections that differ (an `ok` device that
    holds statements of its own, which the plan keeps by rule, shows `snmp +N unmanaged`, and
    `--json` has the `unmanaged` map of section to count; a WTI unit's DETAIL and `--json` `unit`
    add its command menu version, Site ID and how many other sessions it had at the last pull);
    a device whose pull has not read a block of its scope (set after the pull, a list or a
    filter the block gained, or a `policy-options` hierarchy its login could not see) is
    `differs` too, and its DETAIL says `policy-options (not read)` or `(not visible)` (`--json`:
    `unread_in`, section to `not read` or `not visible`, and the section is also in `differs_in`):
    a pull settles `not read`, only a pull by a login that sees the hierarchy settles
    `not visible`;
    `--stale` is never, failed, differs and pull together; `--name` and `--ip` narrow the list as
    they do for the other verbs. The state words (`--stale`, `--never`, `--failed`, `--differs`)
    are alternatives here, but `pull`, `diff`, `plan` and `apply` require both when given both,
    so `list --stale --differs` shows more devices than they would select; the DETAIL of a device
    whose `ios-syntax` contradicts its pulled image says so (`syntax_conflict` in `--json`)

device config forget <name>[,<name>...] | --all

    Delete the pull records and stored sections (derived data: a pull makes them again);
    administrators

device reports generate --type inventory|members|software|config [--scope <scope>]
                        [--vendor cisco|juniper|wti|other] [--format text|csv|json|pdf]
                        [--name <name>] [--stdout] [--pull]

    Make a dated report of the registered devices from what is stored (no device is contacted) and
    keep it as `~/reports/devices/<name>.<txt|csv|json|pdf>` of your home, mode 0600, with a `.meta`
    file beside it; the name is `<type>-<yyyymmdd>` (`-2`, `-3` for a second one the same day) or
    `--name`. `inventory` has a row per device (address, vendor, scope, model, serial number,
    release, number of chassis members, location, description, date of the pull), `members` one per
    chassis member (a standalone device is one row), `software` one per device (model and release)
    and `config` one per device (the state `device config list` shows, the pull and the apply). A
    device never pulled is a row with empty facts and `never` in all but `members`, which lists the
    devices that have a model or a serial number. Below the operator tier the model, serial number,
    release and chassis members are left out as `device show` leaves them (`members` has no rows).
    The report holds the devices of your scopes (a superuser's: all); `--scope` and `--vendor`
    narrow it. `--format pdf` makes a letter landscape PDF with `weasyprint` (`sudo apt-get install
    -y weasyprint fonts-dejavu-core`; without it the command refuses before it reads anything) and,
    being binary, is not printed to a terminal. `--stdout` prints it and stores nothing.
    `--pull` reads the devices first as `device config pull` does, with your own password (engineer
    tier); a device that fails keeps its last facts and the exit status is 1. A
    report over the size or the count limit is refused (see `config reports`). See
    [Device reports](../devices/reports.md)

device reports list [--json] [--user <name> | --all-users]

    Your reports, newest first (name, type, format, size, when); a file you put in the directory is
    `other`. A superuser: `--user` and `--all-users` list other users' (a USER column; audited)

device reports show <report> [--content]

    When, by whom and with what command the report was made, its filters, the date of its oldest
    datum, its size and the `scp` line that fetches it (the console serves it only if file transfer
    is enabled for you); `--content` adds its first 200 lines (a PDF is binary: it says `binary
    PDF, <n> bytes: use export`). A report is its name, or its file name when two files share a
    name; a superuser names another user's as `<user>/<report>` (audited)

device reports export <report> [--out <file>] [--force]

    Print the report, or write it to a file (made as you, mode 0600, inside your home: tacctl does
    not expand `~` or variables and refuses a path outside the home; an existing file needs
    `--force`). A PDF is never printed to a terminal: use `--out` or redirect

device reports rename <report> <new>

    Rename a report and its metadata file; a name in use is never overwritten

device reports remove <report> [--yes]

    Remove a report and its metadata file after confirmation; a file tacctl did not make is kept

device reports prune --older-than <n>h|<n>d|<n>w [--user <name> | --all-users] [--dry-run] [--yes]

    Remove your reports made longer ago than the age (the `generated` date of the metadata file;
    no default), after listing them and one confirmation; `--dry-run` only lists. Files without
    metadata are never removed. A superuser: `--user` and `--all-users` (one audit line for each
    other user whose directory is read, written before it is read)
```

New device names are lower case: `device add`, `rename` and the
registrations of `device onboard` and `device collect --register` refuse a
name with upper case (`Names are lower case: use 'core-sw1'. Nothing was
changed.`); a name a device reports, or `device discover` suggests, is
lowercased. `device import` loads the names of a file (a CSV from
`device export --csv` too) as they are, so a server can be rebuilt from its
export. A name that exists with upper case keeps working, is found in any
case, and is listed by `tacctl config validate` with the `device rename` that
fixes it.

A device is found by name (any case) or by its registered address; an unregistered address is not found, even when a scope covers it. An address is registered once. A device name is letters, digits, `.`, `_` and `-`, starting with a letter or digit, at most 253 characters with each dotted part at most 63, so a fully qualified host name (`sw1.site-a.example`) is one. An enrolled host's name is the same, starting with a letter; `host enroll` borrows the short name from the target (`alice@sw1.example.net` is `sw1`), and a fully qualified name is given with `--name` or `host rename`. Enrolled Linux hosts share the namespace and `show` (and the other verbs that take a device, which do not change a host) takes one by name, as a `linux` entry, read-only; `list` shows devices only, and `host list` the hosts. `list`, `show`, `notice list`, `client-config` and `tacctl ssh` are open to the read-only and operator tiers, limited to the entries of their own scopes (`tacctl ssh` is limited so for every tier; its `--login` is the engineer's); `export` is operator-level, filtered the same way. `device reports` is open to every tier for its own reports (made from stored data and limited to the user's own scopes); `generate --pull` is the engineer's, and another user's reports (`--user`, `--all-users`, `<user>/<report>`) the superuser's (see [Device reports](../devices/reports.md)).

A name that is a factory or image default is refused with the command that names the device on the device itself (`hostname`, `set system host-name`, ...); a host already enrolled under such a name is not refused and carries a `generic-name` notice. `host enroll --name` follows the same rules. Add your own patterns with `generic_names:` (regular expressions, whole-name, case-insensitive) in `devices.yaml`.

**Seen data.** `device scan` reads what the daemons logged about each device into `/var/lib/tacctl/devices-seen.json` (0600, a cache: never snapshotted, `--full` rebuilds it): the tacquito journal (`journalctl -u tacquito … -o json`, resuming at its cursor; the `accepting user [u] from [address]` / `failed to validate the user [u] from [address]` lines, `bad secret detected for ip [address:port]`, `remote [address:port] has no secret providers` (no scope covers the address), and at log level 30 `prefix secret provider matches remote [address]`) and FreeRADIUS's `tacctl-auth.log` with its rotations (`client=`, `nas=`, `user=`, resuming by inode and offset). The first scan reads the last `stale-days` days; `--full` everything the logs hold, `--since 7d` that stretch. Per address it keeps the first and last sighting, the count, the last user, outcome and backend and the NAS-Identifier; records unseen for twice `stale-days` are dropped. `list` and `show` read the cache only (`seen data as of <time>`). An interactive session of the console or of `tacctl shell` (operator tier and up) starts `device scan --if-stale --quiet` in the background as it opens, so the logins are in by the time the list is looked at and nothing waits for it: it does nothing when the cache is younger than five minutes or another scan holds it (sessions that start together run one), reads a device's host keys again only when that device's last scan is a day old, goes on after the session ends, and prints nothing. Seen data an hour old or more is said so, with the command to run, in the footer of `list` and in the `Last seen` line of `show` (a read-only caller is told that an operator can run it); LAST SEEN is `rejected <time> (bad secret)` when the last exchange was refused. `check` and `list --probe` connect to the ssh port: the server often has no route to management ports, so a timeout may be a false alarm. `scan`, `discover` and `check` are operator-level.

**Selecting devices.** `device config pull`, `diff`, `plan` and `apply`
take device names, or `--all`, or filters that combine (a device must pass
every one given): `--scope`, `--vendor`, `--stale` (never read, last read in
failure, differing, or needs a pull), `--differs`, `--name <text>` and
`--ip <addr|cidr|text>`. Names and `--all` stand alone: naming a device and
a filter, or `--all` and a filter, is a usage error (exit 2), and so is a
filter given with no value (`--scope=`, `--name ""`). `--differs` keeps the
devices whose last good pull differs from what tacctl renders today, as
`device config list --differs` shows them; it is decided from the records and
the rendering, so no device is contacted and no password is asked. A device
that needs a pull, never was read, failed its last pull or whose stored
sections cannot be read is `--stale` but not `--differs`; a device whose last pull
has not read a block of its scope (set after the pull, a list or a filter it gained, a
hierarchy its login could not see) differs. With both, a device must be both. `--name` keeps the devices whose name contains the text, in any
case; `--ip` keeps those whose address equals the address, lies inside the
prefix, or contains the text (`10.20.`); each takes a comma list, and any
item may match, as in `device list`. Because both match text, select the
devices of an `apply` by exact names, a full address or a CIDR: `--ip 10.1.1`
also matches 172.10.1.x and 10.1.10-19.x, and `--name sw1` also matches
`sw10`. A filter simply drops the devices that do not pass it. A device the
selection picks but cannot read (vendor `other`, no scope, a scope that is not
yours, a break-glass hold) is counted and named in the note that follows the
run; that note is made before `--stale` and `--differs` are applied, so it can
name a device those two would have left out anyway. An `apply` checks every
selected device on the device itself first, so a stale record can select a
device that then has no change, never a change nobody reviewed. `apply
--pull` pulls the devices the other selectors pick first and applies
`--stale` and `--differs` to the records that pull wrote; a `policy-options`
hierarchy that login could not see is not a difference there (the same login pulls it
unseen again) and the device is `could not be compared` after the pull.

Each change also writes a line of its own to the audit log, beside the `cmd start` and `cmd end` pair: `device add`, `device clone`, `device remove`, `device rename`, `device replace`, `device import`, `device set name= field= from= to=` for the setters and `device sync` with the devices written, `device reports generate|rename|remove|prune` for a user's own reports and `device reports access` for a superuser's access to another user's; a shown SNMP secret is `secret-read kind= name=` for every caller, and `device config show|plan` and the walkthroughs log the secret they read the same way ([Audit log](../security/audit.md#detail-lines)).
