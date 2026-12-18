# User Commands — `tacctl user`

[Documentation](../README.md) › [CLI reference](README.md)

```
user list

    List all users (name, group, status, pw age, scopes)

user show <name>

    Show user details incl. scope membership, last login and, when the user
    has one, the email address and the own limits of the stored reports (no
    password prompt)

user add <name> <group>

    Add a new user; lands in default scope. The name is lower case (`Names are lower case: use
    'alice'.`) and starts with a letter: a lower-case letter (a to z), then lower-case letters,
    digits, `_` and `-`. A period is refused (`Username must
    contain only letters, numbers, underscores and hyphens (a period cannot be part of a Linux
    account name).`). A name is at most 32 characters, the longest a Linux account name can be: a
    longer one is refused with its length (`Username '<name>' is 33 characters; a user name is at
    most 32 (the longest a Linux account name can be).`; see "A name of more than 32 characters").
    A first character that is not a letter is refused (`Username '1alice' must start with a
    letter (a to z): every new user gets a Linux account, and a name that starts with a digit or
    '-' is no account name (a new name does not start with '_' either).`), so that every new user
    has an account on the tacctl server and on a host; see "A new name starts with a letter".
    Reserved names `root` and
    `tacquito` are rejected (they collide with OS accounts tacquito resolves locally). A new user
    must change the password at the first login to this server (see "A required password
    change").

user add <name> <group> --no-change-required

    Skip the required password change

user add <name> <group> --scopes <name>[,name...]

    Grant specific scopes at creation

user add <name> <group> --email <address>

    Record an email address for the user (see "An email address")

user add <name> <group> --hash <hash>|-

    Add user with pre-generated bcrypt hash (`-`: read it from standard input)

user email <name>

    Print the user's email address, or say that there is none

user email <name> <address>

    Set the email address (an address belongs to one user)

user email <name> clear

    Remove the email address

user reports-limit <name> [max-size|max-count] [<value>|clear]
user reports-limit <name> clear

    Show, set or clear a user's own limits of the stored reports (see "Report limits"): `max-size`
    is the largest report, in bytes or with the suffix `Ki`, `Mi` or `Gi`, from 0 to 1Gi;
    `max-count` the most reports the user keeps, from 0 to 100000; 0 is no cap. With the name
    alone, or one limit, it shows what holds and where it comes from. `clear` after a limit
    removes it, after the name removes both. Superuser

user remove <name>

    Remove a user (with confirmation); the user's `console system-shell user`, `console
    file-transfer` (the switch, the quota and the rate) and `console password-cache` settings, if
    any, are dropped and the command says so. Refused, with nothing changed, while console.yaml
    cannot be read (so that no setting is left for the next user of the name); the same holds for
    `user add` and `user rename`

user passwd <name>

    Change password (with confirmation); the reset requires a password change of the user, as a
    new user does (see "A required password change")

passwd

    Change your own password (asks for the current one, which the new one must differ from; all
    tiers); it lifts a password change that was required

user passwd <name> --hash <hash>|-

    Change password with pre-generated bcrypt hash (`-`: read it from standard
    input)

user passwd <name> --no-change-required

    Skip the required password change (lifts one that stands)

user require-password-change <name> [on|off]
user require-password-change --all [on|off]

    Require (on, the default) or lift (off) a password change, of one user or every user

user disable <name>

    Disable (preserves hash for re-enable)

user enable <name>

    Re-enable a disabled user

user rename <old> <new>

    Rename a user; the new name is lower case, starts with a letter, is at most 32 characters, and
    follows the rules of `user add` (the old name can be any name a user has). The user's
    `console system-shell user` setting and its `console file-transfer` settings (the switch, the
    quota and the rate) move to the new name, and the command says so. Changing only the spelling
    (`user rename Alice alice`) fixes a name from before. Devices match the
    typed login name exactly, so the rename changes what the person types at the device. The user
    keeps the Linux UID: the line of the old name in `linux-uids` becomes the new name's, in
    place, and the command says `UID <uid> follows the rename (linux-uids).` With enrolled hosts
    that list the user it also warns that the next `host sync` of them renames the account there by
    its UID, home kept where it is (and offers to sync them on a terminal). A user with no line is
    renamed as before. A new name that already has a line keeps its own number, the ledger is left
    alone and a warning says that hosts remove the old account and create the new one. If the
    ledger cannot be written after the rename, the
    command names the snapshot to restore and exits 1. The move is made under the ledger's lock: a
    `host sync` builds its script from the ledger under the same lock, so it sends the names as
    they were before the rename or after it, never a mix; an account created under the old name is
    renamed at that host's next sync. If the ledger is locked by another command for 30 seconds,
    the rename stops at the snapshot with nothing changed (see [Consistent UIDs and
    GIDs](../hosts/ids-and-groups.md)).

user move <name> <group>

    Move user to a different group (keeps password)

user verify <name>

    Show user details and verify password

user scope <name>

    List the user's scopes (orphan refs flagged red)

user scope <name> add <s>[,s...]

    Grant one or more scopes

user scope <name> remove <s>[,s...]

    Revoke one or more scopes

user scope <name> replace <s>[,s...]

    Replace the full scope list

user scope <name> remove --all

    Revoke every scope (with confirmation)
```

**Scopes and this server.** A user's scopes are where the user logs in to
devices and enrolled hosts. Every user also logs in to the tacctl server and
its console, unless disabled or of tier none, without a scope for it: the
listings and Tab do not offer one, and a scope list that is empty means no
device. A user kept off the server is disabled (`user disable`) or in a group
of tier none. When a command next writes a user's record, a stored copy of the
server's own scope (from an install before 0.2.21) is dropped from it.

**Report limits.** `tacctl device reports generate` keeps a report in the user's home if it is
no larger than the user's largest report (`max-size`) and the user keeps no more reports than
`max-count`. The server has one value of each (`config reports`, 10 MiB and 100 reports by
default), and `user reports-limit` gives a user a value of their own that wins over it, for one limit
or both; the other limit stays the server's. 0 is no cap, so an own `0` lifts the server's limit for
that user, and `clear` returns the user to the server's. The limits are the user's fields
`reports_max_size` (bytes) and `reports_max_count` in `store.yaml`, written only when set, so a store
without one is unchanged; `user rename` carries them and `store import --replace` keeps them (a
rendered or legacy file cannot hold them). `user show` prints a `Report max-size:` and a `Report
max-count:` line for a user who has an own limit, to every tier that can run `user show`; the
accounting sink takes none. Setting a limit renders and restarts nothing and takes a snapshot, like
any change of the store, and writes the detail line `user reports-limit name= key=max-size|max-count
op=set|clear value=`. A release before 0.2.26 refuses the fields, so every `tacctl rollback` target before 0.2.26
(0.2.25 and older; `rollback 0.2.26`, `rollback 0.2.27`, `rollback 0.2.28`, `rollback 0.2.29`, `rollback 0.2.30` and `rollback 0.2.31` keep them) removes them after a snapshot, needs `--yes` while a user has one and names the users (see
[Rolling back](../install/upgrading.md#rolling-back)).

```
$ tacctl user reports-limit carol max-size 1Mi
[INFO] The max-size of 'carol' set to 1 MiB.
$ tacctl user reports-limit carol

  Report limits of carol
  max-size:  1 MiB   (own limit; the server's setting is 20 MiB)
  max-count: 100 reports   (the server's setting)
```

**An email address.** A user may have an email address, for the people who
look after the accounts. It is `users.<name>.email` in `store.yaml`, written
only when set, so a store without one is unchanged. No mail is sent to it.

- *Form.* A plain address, `alice@example.net`: exactly one `@`, a local
  part, a domain of at least two dot-separated labels, at most 254
  characters, and no spaces, angle brackets, quotes or control characters.
  It is kept as typed. `user email <name> clear` removes it; `clear` is not an
  address.
- *One user each.* An address belongs to one user, compared without regard
  to case. `user add --email`, `user email` and the store itself refuse an
  address another user holds, and name that user.
- *Who sets it, who sees it.* `user add --email` and `user email` are the
  superuser's. `user show` prints an `Email` line for a user who has one, to
  every tier that can run `user show`; `user list` does not show it, and
  `store show --json` carries it. The accounting sink takes none.
- *Kept.* `user rename` carries it, and `store import --replace` keeps the
  one an existing store has (a rendered or legacy file cannot hold one).
  Nothing is rendered or restarted when it changes.
- *Not logged.* The address is in no audit line: the `--email` value and the
  address of `user email` are written as `<redacted>` in `args=`, the `user
  email` line says `op=set` or `op=clear`, and no message repeats the address,
  nor does a word with an `@` typed in the place of a name in another `user`
  verb (see [Audit log](../security/audit.md#secrets-on-the-command-line)).
  The history of `tacctl shell` keeps the line up to the address, the
  `--email` value, the address of `user email` or the first word with an `@`
  in any other `user` verb, and `…(redacted)` in place of the rest. Like any
  word on a command line it is in sudo's own log.
- *Older releases.* A release before 0.2.23 refuses the key, so every `tacctl
  rollback` target but 0.2.31, 0.2.30, 0.2.29, 0.2.28, 0.2.27, 0.2.26, 0.2.25, 0.2.24 and 0.2.23 (which read it) removes it after a
  snapshot that it keeps, and names the users; `backup recover` puts the addresses back (see
  [Rolling back](../install/upgrading.md#rolling-back)).

**A name with a period.** A user name is letters, digits, `_` and `-`. A period cannot be part of a
Linux account name, and a user whose name is not one has no account on the tacctl server, so every
`user` verb, `passwd` and `config linux uid` refuse a name with a period with `Username must contain only letters, numbers,
underscores and hyphens (a period cannot be part of a Linux account name).` 0.2.20 and 0.2.21 allowed
periods: `tacctl upgrade` renames each user a store of theirs still holds, replacing every period with
`_` (`alice.smith` becomes `alice_smith`), with the user's record, UID line and console settings,
after a snapshot it names; it prints `renamed user alice.smith to alice_smith` for each and asks you to
tell the people to log in with the new name. If the new name is taken (by a user, by another renamed name or by a break-glass local user of the
user's scopes) the user gets `_` and four random letters or digits after it
(`alice_smith_k3x9`; `renamed user alice.smith to alice_smith_k3x9 (alice_smith was taken)`),
and `tacctl user rename` gives another name afterwards (see [Upgrading](../install/upgrading.md)). Until the
upgrade runs, a store that still holds such a name fails every write with `user 'alice.smith':
invalid name` and says that `tacctl upgrade` renames it.

**A new name starts with a letter.** Every new user gets a Linux account, on the tacctl server
and on the enrolled hosts, and a name that starts with a digit or `-` is no account name (Linux
itself takes a leading `_`, but a new name does not start with one, so that every new name is
an account name everywhere). So `user add` and the new name of `user rename` take a lower-case
letter, `a` to `z`, as the first character and refuse a digit, `-` and `_` with `Username '1alice'
must start with a letter (a to z): every new user gets a Linux account, and a name that starts
with a digit or '-' is no account name (a new name does not start with '_' either).` and change
nothing. The checks run in this order, and the first that fails is the answer: the shape (letters,
digits, `_` and `-`; no period), the reserved names, upper case (`Names are lower case: use
'alice'.`), the length (at most 32) and the first character. The lower-case spelling is suggested
only when it passes the other checks, so the retry is accepted: `Alice` is told `alice`, while
`1Alice` and `_Alice` are told at once that the name must be lower case and start with a letter
(`Username '1Alice' must be lower case and start with a letter (a to z): ...`), `Root` and
`Tacquito` that `root` and `tacquito` are reserved, and an upper-case name over 32 characters its
length and that names are lower case as well. Only a new name is checked: a user from an earlier
release named `9dave`, `_svc` or `-x` keeps working. A name that starts with `-` is typed as an
ordinary word (`tacctl user show -x`, `tacctl user remove -x`); `--` is not an end-of-options marker
of the user verbs and would be read as the user name. The user is shown, listed, changed, renamed away to a name that passes the rules, removed and restored by
`backup restore` as before, and `tacctl upgrade` carries it unchanged. A name that starts with a
digit or `-` has no account on the tacctl server or on a host, so `config validate` warns of it
under `Names:` with `tacctl user rename <name> <new-name>`; a name that starts with `_` has an
account and is not warned of (see [config](config.md)).

**A name of more than 32 characters.** A Linux account name is at most 32 characters, so `user add`
and the new name of `user rename` refuse a longer one, and change nothing, with the length and the
limit: `Username '<name>' is 33 characters; a user name is at most 32 (the longest a Linux account
name can be).` A name of exactly 32 is accepted. Only a new name is checked: an earlier release
took any length, and a user it stored with a longer name keeps working. It is shown, listed,
changed, renamed away to a shorter name and removed as before, and `backup restore` and
`tacctl upgrade` carry it unchanged (neither refuses or drops it), but it has no account on the tacctl
server or on a host, so it gets none at a sync and cannot make a report (see
[Upgrading](../install/upgrading.md)). Rename it with `tacctl user rename <name> <shorter name>`.
The length is not the only reason a user has no account: a name with upper case letters, and a
name that starts with a digit or `-`, have none either (`user add` refuses a new one of them).

**This server's accounts.** `user add`, `remove`, `rename`, `move`, `enable`,
`disable`, `scope add|remove|replace|remove --all` and
`require-password-change` end by syncing this server's own accounts when the
server is enrolled (`host enroll --local`). It is the accounts-only sync of
`host sync <name of this server>`, run once the change is stored and the
service restarted, and it takes no snapshot of its own. A new user has its
account and its UID at once, so it can log in here to change the password.
One line says what was done: `This server's accounts were synced: 1 created
(UID 80000).` It counts the accounts created, updated, renamed and removed
and names no other user; the sync's own lines are not shown, but its warnings
are. A sync that fails is a warning with the retry command (`tacctl host sync
<name>`) with what the script said as plain lines under it; the change stays and
the command exits 0. A server that is not
enrolled gets no sync and no word about one. `user passwd` syncs only when it
enables a disabled user, and `user list`, `show`, `email` and `verify` never
do. A change of several users (`require-password-change --all`) syncs once. The sync writes
its own `host sync` line to the audit log, as `host sync` does.

The other enrolled hosts a change reaches (those whose account of the user the
change alters: the user is in their scope before or after it, and the account
is not already as the change leaves it, as an expired one of a user who must
change the password stays when the user is disabled) get one warning with their count and the
command, such as `The group of 'bob' changes on 2 enrolled hosts at each
host's next sync: tacctl host sync web1 web2` (`--all` for more than four
hosts); their accounts follow at their next sync, as they always did. On a
terminal the verb then asks `Sync these hosts now? [y/N]`: the default is no,
the answer is never taken from `--yes` or any other option, and with no
terminal (a script, a pipe) the warning is all. Yes runs `host sync` of just
those hosts, one after the other, and says `2 enrolled hosts were synced.`, or
warns with the same command when one failed. The notices follow one rule: INFO
says what was done (the change, the restart, the sync), WARN says that
something failed or that the operator has to act (a sync that failed, hosts
left to sync, a device that still accepts a user who must change the
password), and a fact is said once.

**A required password change.** A user who must change the password can log in to the tacctl
server only: every device refuses the user, as it refuses an unknown user, and every other enrolled
Linux host has the account expired from its next `host sync`, until the password is changed (a
device in a scope shared with the server excepted: see *Devices* below; sshd's drop-in also closes
every port forwarding through the server for the user's new connections, in any tier; a connection already open keeps what it had until it closes: [Console](console.md)). `user add` and `user passwd` (an
administrator's reset, as opposed to the user's own `tacctl passwd`) require it by default and
`--no-change-required` skips it; `user require-password-change <name>|--all [on|off]` flags or
clears users on demand. An existing user is
not flagged by an upgrade. The flag is the user's `password_change_required` in `store.yaml`, written
only when set.

- *Superusers are never held to it.* The tier of the user's group decides each time the flag is used
  (a render, a login, a command), not when it is set: a flagged user moved into a superuser group is
  exempt from then on, and one moved out must change the password. `user add`, `user passwd` and
  `require-password-change on` do not set it for a superuser and say so, and `on` ends with `Flagged
  N, skipped M, already required K.`
- *A reset keeps what stands.* Only `user passwd --no-change-required`, the user's own `tacctl
  passwd`, `require-password-change off` and a superuser's reset clear the flag. A reset that cannot
  require a change for another reason (no login on the server, the host registry cannot be read) leaves
  a flagged user flagged and says so with the reason; for an unflagged user it says the change could not
  be required.
- *Accounts are made by the sync.* The account of a new (or renamed) user exists on the server only
  after its sync, which these verbs run at once (see "This server's accounts"); if that sync fails the
  user can neither log in nor change the password until `tacctl host sync <name>`.
- *A user must be able to change it.* The flag is not set, and the verb says why, for a user with no
  login on this server: the server is not enrolled (`host enroll --local`), the name is no Linux
  account name (it has upper case), the user is disabled, the group has no priv-lvl, or,
  for a server still registered in a scope it shares with devices, the user is not in that scope.
  `off` clears the flag of the user or of every user who has it, a superuser's included.
- *Devices.* The TACACS+ and RADIUS configuration put the user in the scope this server is enrolled
  in (`host enroll --local`) and in no other, and only in the protocol of the method it is enrolled
  with; in the other protocol the user is not rendered at all, so a catch-all scope of that protocol
  does not keep its devices open. The login at tacctl, which comes from the server, works and a
  device finds no scope the user is in. The server's logins come from `127.0.0.1`, and from the
  server address (`server.addresses`, set by `host enroll --local`), and the server's own login
  answers both. The stored scopes are not changed, and clearing the flag puts the user back. A change
  of the flag restarts the backend whose file changed (see [Service restart](conventions.md)). An
  install from before 0.2.21 whose server is still registered in a scope it shares with devices
  (until `host enroll --local`) keeps the devices of that scope accepting the user, and the verbs
  that flag warn and name the prefixes.
- *Enrolled hosts.* On every enrolled Linux host but this server (`host enroll --local`), the next
  `host sync` expires the account of a user who must change the password, as it expires a disabled
  user's (a password and an SSH key both fail; the files are kept), and the sync after the change
  opens it again. The server's own sync keeps the account: the password is changed there. Until a
  host is synced it is as it was, so `require-password-change` and `user passwd` warn, and `tacctl
  passwd` informs, naming the hosts of the user's scopes and the `tacctl host sync` that syncs them.
- *A flagged user must be able to log in.* A user who must change the password and has no login on
  the server (the server's own login no longer answers its addresses, the backend of the server's
  own logins is not enabled, the server not enrolled) could change nothing and enter
  nothing, so a change that would leave one is refused with nothing changed, with the command that
  lifts the requirement first (`user require-password-change <name> off`):
  - before anything is written: `user scope` removing the scope or replacing the list, `scope
    prefixes` removing a prefix, `scope protocols`;
  - by the guard of every other write of the store or `tacctl.yaml`, under the apply lock, put back
    before anything is rendered (after the pre-change snapshot): `scope add` of a scope that answers
    the server's address more closely than its own, `group edit <group> tier` or `priv-lvl` (or
    another group write) that newly holds a member with no login on the server, `backend disable` of
    the backend of the server's own logins;
  - `host forget` and `host unenroll` of this server, and `host enroll --local` with another method
    than the registered one, while any user is flagged (the backends' files are rendered from the
    server's registration, so it is changed with the requirement lifted). `host enroll --local` with
    the registered method is not refused, also for a server registered in a scope it shares with
    devices: it gives the server the managed scope, which every user is a member of, so a flagged
    user keeps a login on the server, and the devices of the old scope stop accepting the old
    password (this is what the shared-scope warning asks for). It is refused only when it would
    leave a flagged user with no login on the server.

  `scope rename` renames the registration with the scope, before the backends render.
- *Commands.* While a password change is required of the caller, and the caller is no superuser,
  every command but `passwd`, `version` and `help` is refused with one message and exit status 1
  (`A password change is required of '<user>': ...`). This covers a plain shell and `ssh <server>
  tacctl ...`; root, a superuser and a local administrator who is no tacctl user are not affected.
  The refusal is logged as `password-change DENY` ([Audit log](../security/audit.md#refusals)); the live names that Tab asks for in a plain shell are refused without a message or a line.
- *Listing.* `user list` marks the date of a user who must change the password with `(change
  required)`, `user show` has a `Password change` line, and `status` counts the users pending. A
  flagged user who cannot log in to change it is marked `flagged, cannot log in to change it` (with
  the reason in `user show`), and one whom devices of a shared scope still accept `flagged, devices in
  a scope shared with the server still accept the password`; `status` names both groups.
- *Older releases.* A release before 0.2.20 refuses the key, so every `tacctl rollback` target
  but 0.2.31 to 0.2.20 (which read it) removes it after a snapshot and warns which users get their device access back (see
  [Rolling back](../install/upgrading.md#rolling-back)).

**A hash kept off the command line.** `--hash -` reads the hash from one line
of standard input (typed without echo at a terminal; a control character in
it is refused), so it is not on the command line: sudo's log records the whole command line and `ps` shows it
while the command runs. `--hash <hash>` works as well.

Each change also writes a line of its own to the audit log, beside the `cmd
start` and `cmd end` pair: `user add name= group= scopes=`, `user passwd name=
source=prompt|hash|generated`, `user rename from= to= uid=`, `user email name=
op=set|clear`, `user scope name= op= scopes=` and the like, and `user
password-change name= state=required|cleared via=require|add|passwd|self` when
a requirement is set or lifted, never a password or a hash ([Audit
log](../security/audit.md#detail-lines)).
