# Conventions and top-level commands

[Documentation](../README.md) › [CLI reference](README.md)

## Command Conventions

These patterns apply across every subcommand family:

- **No arguments** — dispatcher commands (`user`, `group`, `config`, `scope`, `host`, `device`, `console`, `backend`, `store`, `log`, `backup`, `hash`, and nested dispatchers like `scope prefixes` / `scope secret` / `scope aaa-order` / `scope exec-timeout` / `scope tacacs-group` / `scope radius-group` / `scope auth-method` / `scope vendor-attrs` / `scope devices` / `scope mgmt-acl` / `scope snmp` / `scope block` / `user scope` / `group privilege` / `config linux`) print their own usage and exit without side effects. Scalar getter/setters (`config loglevel`, `server listen`, `server metrics`, `config password-age`, `config bcrypt-cost`, `config password-min-length`, `config secret-min-length`, `config branch`, `scope default`, `host default-method`, `device address|hostname|vendor|port|description|location|legacy-ssh|stale-days`, `console idle-timeout|agent-forwarding|ssh-escape`) print the current value when called with no arguments.
- **Help** — `-h` or `--help` as the last word after the words of a command (`tacctl user --help`, `tacctl user add -h`, `tacctl device config pull --help`) prints the help of that command: the text `?` prints in [the shell and the console](shell.md), from the same code. A command with sub-commands lists each with its arguments and description; any other prints its usage lines, its options with their values and descriptions, and what comes next (`Next: <username> <group>`). It exits 0, runs as you (no `sudo`, no password) and lists no live names (`user show --help` is the usage of `show`, not the users). On a terminal the help is in colour; piped, with `NO_COLOR` set or with `TACCTL_COLOR=never` it is plain. No verb has a flag of its own named `-h` or `--help`. `tacctl --help` alone is the top-level usage (below), and the word is a value after `--` or as the value of a flag.
- **Unknown command** — a first word that is no command (`tacctl enroll`) prints one error line naming it, the commands it may have meant (the verbs of that name, `device enroll` and `host enroll`, or a command within two letters of it, `devce` → `device`) and `Run 'tacctl' for the commands.` on standard error, and exits 1. It is answered before `sudo` runs, so it never asks for a password (typed on the command line, in `tacctl shell` or at the console). `tacctl`, `tacctl help`, `-h` and `--help` print the top-level usage and exit 1.
- **Unknown sub-command** — a word below the first that is none of the sub-commands of its command (`tacctl device config seed jr1`; `tacctl user lst`; `tacctl scope secret lab shwo`, where the verbs come after a name) prints on standard error one error line naming it, the commands it may have meant, and `Run 'tacctl <command> -h' for usage.`, and exits 1; the usage page is not printed. The hint names the sub-commands of that command within two letters of the word (`lst` → `tacctl scope list`), or, when the word is a verb further down, the commands that have it (`seed` → `tacctl device config shapes seed`); in `tacctl shell` and the console only the commands the tier can run. It is answered before `sudo` runs, like an unknown command, so it asks for no password (on the command line, in `tacctl shell` or at the console), when the word is a sub-command of a command that has fixed sub-commands (`tacctl device config seed jr1`, `tacctl user lst`): `tacctl` walks the command tree with the words typed and stops at the first command with sub-commands that is given a word that is none of them. A word that follows a name or a value (`tacctl scope secret lab shwo`: `lab` is a scope), a flag and its value, a verb of another family and a verb the tier cannot run are left to `sudo`, which asks for the password first; the command then answers as above, or the tier check refuses. No word, `help`, `-h` and `--help` still print the usage of the command where it has them (`host` has no `help` word: it is an unknown sub-command like any other).
- **Filters and opt-ins** — a setting that narrows something down is a *filter*: its verbs are `set` and `clear`, and empty (cleared) means everything (`scope protocols`, `config allow`, `config deny`). A setting that turns something on is an *opt-in*: its verbs are `enable` and `disable`, and nothing is on until it is enabled (`backend enable|disable`, `scope vendor-attrs`). An opt-in has no verb that could read as "empty means all".
- **Membership lists** — a list that names exactly what is in is a *membership list*, and empty means nothing, not everything (`user scope`, the scopes a user can authenticate from: none means nowhere; `scope prefixes`, the clients a scope serves: emptying it removes the scope). Its verbs are `add` and `remove`: `remove --all` empties it, and `user scope` replaces its whole list with `replace`.
- **Multi-item input** — every `add` / `remove` that takes a CIDR, a scope name, or a Cisco exec command accepts either a single value or a comma-separated list (`a,b,c`). Every input is validated first; a bad entry aborts the entire operation without writing anything.
- **CIDR semantics** — every CIDR-list subcommand (`scope prefixes`, `config allow`, `config deny`, `config mgmt-acl`, `scope mgmt-acl`) canonicalizes input before storage (a management ACL entry may carry services after the CIDR, `10.0.0.0/8:tcp/22,udp/161`, and is canonicalized as a whole; see [Management ACL](../security/management-acl.md)): `10.1.5.5/24` becomes `10.1.5.0/24`, `2001:DB8::/32` becomes `2001:db8::/32`. Exact duplicates (after canonicalization) are rejected as no-ops on `add`. Overlapping CIDRs of different prefix lengths coexist (`10.0.0.0/8` and `10.99.0.0/16` can both be present). Stored order is by broadcast-address ascending (IPv4 before IPv6): disjoint ranges sort by their end address, and an overlapping subnet falls immediately above its containing supernet (the subnet's range ends before the supernet's). This puts overlapping CIDRs most-specific first, so a narrower scope wins tacquito's first-match lookup over a broader scope that contains it.
- **Scope prefix invariants** — every CIDR belongs to **exactly one** scope after canonicalization. Adding a prefix already claimed by a different scope is rejected with a message naming the owner; you must `tacctl scope prefixes <owner> remove <cidr>` before re-adding it elsewhere. Overlapping prefixes *across* scopes are allowed and routed correctly (e.g. `10.5.0.0/16` in `staging` coexists with `10.0.0.0/8` in `lab`). In the rendered `tacquito.yaml` a scope with N prefixes becomes N `secrets:` entries sharing the same `name:` and `secret.key`, sorted globally by prefix specificity (v4 before v6, smaller broadcast first), so tacquito's slice-ordered walk picks the narrowest scope. The CLI shows the logical one-bundle-per-scope view.
- **`clear` and `remove --all`** — `clear` and `remove --all` subcommands always prompt with `[y/N]` and print a warning describing the resulting posture (e.g. "no clients can connect" or "fails open"). Every prompt cancels, with a message, when standard input is closed.
- **Service restart** — changes to the store, and to the `tacctl.yaml` settings a backend renders (command rules, listeners, `backends.*`), re-render every enabled backend and restart the ones whose files changed. Settings only device configs read (mgmt-acl permits + names, priv-exec mappings, per-scope AAA order, exec timeout, group labels) and tacctl's own tunables (bcrypt cost, password age, …) restart nothing.
- **Notices** — INFO says what was done: the change, the service restart, a sync. WARN says that something failed or that the operator has to act: a sync that failed (with the command to retry it), hosts left to sync (with the command), a device that still accepts a user who must change the password. A fact is said once, at one level. A `user` verb that changes an account syncs this server's own accounts at once and names the other enrolled hosts it reaches in one warning; on a terminal it asks `Sync these hosts now? [y/N]` (the default is no and `--yes` does not answer it); see [User Commands](user.md).
- **Flags** — long-form flags (`--hash`, `--scopes`, `--scope`, `--prefixes`, `--secret`, `--protocols`, `--vendor-attrs`, `--match`, `--action`, `--branch`, `--protocol`, `--method`, `--backend`, `--listener`, `--out`) take a single argument; `--default`, `--force`, `--legacy`, `--check`, `--replace`, `--json`, `--local`, `--all`, `--dry-run`, `--long`, `--apply`, `--hosts` and `--yes` take none. Required positional args come before flags.
- **Paths you name to write** — a flag that names a file or directory tacctl writes (`--out` and `--out-dir` of `device config plan`, `--out` of `device reports export` and of `config render --dry-run`, `--output` (`-o`) of `config linux script` and `remove-script`) is checked first: the path must be inside your home, the home of the person who ran `sudo` (else of the user running tacctl) as the account database gives it, never `$HOME`. Your shell expands `~` and variables before tacctl sees them; tacctl itself expands neither, so a path that still starts with `~` or holds a `$` or a backtick, an empty path, a path that leaves the home through `..` or through a symbolic link, and the home itself are refused with the one-sentence rule (`tacctl does not expand ~ or variables; name a path inside your home, relative to the current directory`) and nothing is written. A relative path is taken from the current directory. `device support-bundle --out` takes a name, not a path, and writes under `support-bundles` in your home ([Support bundles](../devices/support-bundle.md)). Files tacctl writes as you (`device config plan`, `device reports export`, `device support-bundle`) keep the protections they had: new files only, a link never followed, `--force` where it exists to replace. Two commands write as root: `config render --dry-run` makes its directory and files root-owned (0700, 0600), through a handle on the directory so that a link planted in it is not followed out, and into a directory that is new or empty only; `config linux script` and `remove-script` make the file as root (0600, 0644), hand it to the person who ran `sudo`, replace a file of that name without `--force`, and refuse a directory (or a link to one) as the name. A home directory of `/` is refused for all of these. On an NFS export with `root_squash` root is mapped to an unprivileged account. The three commands that write as you (`device config plan`, `device reports export`, `device support-bundle`) check the path as you too, so a home that others may not search (0700, 0750) is no obstacle to them. The two commands that write as root check the path as root, so a home that others may not search is refused by the check itself, with `<flag> '<path>' cannot be resolved (Permission denied)` (the cause the system gives, with the path; the refusal about `~` and variables is not repeated for it). In a home that others may search the check passes, and the two commands that write as root cannot write there: they write nothing, leave no half-made file (a file of that name that was there stays as it was), say so in one line that names the path and the cause (`Cannot write <path>: Permission denied`, `Cannot create '<path>': Permission denied` or `install: cannot create regular file '<path>': Permission denied`) and exit with status 1. Write the file somewhere that is not root-squashed (the local disk of the host) and copy it to your home as yourself.

## Top-Level Commands

```
tacctl install [--branch name] [--server ip] [--yes]

    Install tacctl and the TACACS+ backend from scratch (--yes: no confirmation), and set up this
    machine's own login, so that every user can log in to the server and its console (--server:
    the address devices and hosts reach this server at); see install/installing.md

tacctl upgrade [--branch name]

    Pull latest source, rebuild, update system files and every enabled backend, and repair this
    machine's own login (set it up when it is asked for on a terminal); see install/upgrading.md

tacctl uninstall [--yes]

    Remove tacctl, its backends' services and all associated files (--yes: no confirmation, keeps no
    archive)

tacctl rollback <version> [--apply] [--yes] [--hosts]

    Prepare the state for the release before this one (0.2.31), for 0.2.30, 0.2.29,
    0.2.28, 0.2.27, 0.2.26, 0.2.25, 0.2.24, 0.2.23, 0.2.22, 0.2.21, 0.2.20, 0.2.19,
    0.2.18, 0.2.17, 0.2.16, 0.2.9 or for 0.2.3: a dry run unless --apply; see install/upgrading.md,
    "Rolling back"

tacctl status

    Service health, stats, errors, password age warnings (per backend)

tacctl passwd

    Change your own password (asks for the current one; all tiers)

tacctl user <subcommand>

    User management (incl. per-user scope membership)

tacctl group <subcommand>

    Group management

tacctl scope <subcommand>

    Scope management (CIDR+secret bundles)

tacctl host <subcommand>

    Linux hosts: enroll, sync, unenroll, default-method

tacctl device <subcommand>

    Device registry: names, addresses and notices for the devices that authenticate here

tacctl breakglass <subcommand>

    Break-glass hold: make the server stop answering one device or host (hold, release, list); see
    devices/break-glass.md, "Holding break-glass"

tacctl emergency <subcommand>

    Emergency measures (lockdown: refuse the logins of groups on a scope); see emergency.md

tacctl server <subcommand>

    This server's settings (show, name, addresses, listen, metrics); see server.md

tacctl ssh <name|address> [--login local-user] [-p port] [-X|-Y] [-g]
          [-L|-R|-D spec]... [-- ssh args]

    ssh session to a registered device or enrolled host, as you, by password (never root),
    or as a local account of a device with --login

tacctl console <subcommand>

    Login console: its settings

tacctl backend <subcommand>

    Backends: list, status, enable, disable

tacctl store <subcommand>

    The canonical store: show, import, rollback

tacctl config <subcommand>

    Configuration

tacctl log <subcommand>

    Log viewer

tacctl backup <subcommand>

    Backup management

tacctl hash

    Show usage

tacctl hash generate

    Prompt + print a bcrypt hash

tacctl hash commands

    Print OS-specific client-side recipes

tacctl version [--long]

    Print tacctl version (--long: the project, licence and copyright, then commit, build date, Go
    version); `tacctl --version` and `-v` print it too

tacctl completion bash|zsh|fish

    Print the completion script of a shell (install and upgrade place the bash one)

tacctl man [--path] [word...]

    Open the manual page in a pager, at a command or topic; --path says which page is shown and
    where one is installed (see [Manual page](shell.md#manual-page--tacctl-man))

tacctl shell [--no-history] [--idle min] [--space-completion on|off] [--password-cache] [-c line]

    Interactive prompt: one tacctl command per line (runs as you; sudo per line)
```

Run any command without arguments for detailed help.
