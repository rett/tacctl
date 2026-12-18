# Plans

What is not done yet. A plan, handoff, lab sheet or spike of work that is
implemented is removed in the release that ships it; its decisions (`D<n>`),
work packages and lab findings stay in git, and the code and tests cite them
by number and file name.

| File | What it is |
|---|---|
| `backlog.md` | The roadmap (section 0) and the open items |
| `apply-deferred.md` | NETCONF apply and rollback, deferred (D77-D93) |
| `asa-deferred.md` | Cisco ASA, deferred |
| `wti-interface.md` | The WTI units' menus and levels (a reference) |

## Removed plans

Every removed plan is in the `0.2.18` tag. Read one with, for example:

```
git show 0.2.18:docs/plans/0.2.17-plan.md
```

The 0.2.23 plan (`D296` to `D315`) is in commit `e73f8e90`:
`git show e73f8e90:docs/plans/0.2.23-plan.md`.

The 0.2.26 plan (`D316` to `D334`) is in commit `c28f0090`:
`git show c28f0090:docs/plans/0.2.26-plan.md`.

The 0.2.31 plan (`D335` to `D344`) is in commit `ef82d0ed`:
`git show ef82d0ed:docs/plans/0.2.31-plan.md`. The code cites its decisions by
number; they now live in the CHANGELOG items (`## 0.2.31`) and the pages:

| Decision | What it decided | Where it lives |
|---|---|---|
| `D335` | The `policy-options` block, add-only | CHANGELOG items 6 and 7; `docs/devices/configuration.md` |
| `D336` | `add snmp community ... clients`, a client without owning the community | CHANGELOG item 4; `docs/devices/configuration.md`, `docs/devices/planning.md` |
| `D337` | Removal only by an `absent` line of one entry, with guards | CHANGELOG item 9; `docs/devices/configuration.md`, `docs/devices/planning.md` |
| `D338` | The rollback to 0.2.30 | CHANGELOG items 1 and 5; `docs/install/upgrading.md` (Rolling back) |
| `D339` | The `firewall` block: terms added and changed | CHANGELOG items 10, 11, 17 and 19; `docs/devices/configuration.md` |
| `D340` | tacctl never attaches or detaches a filter | CHANGELOG item 10; `docs/devices/junos-management-access.md` |
| `D341` | Names of lists, filters and terms are free | CHANGELOG items 6, 10 and 15 |
| `D342` | `--blocks` | CHANGELOG item 14; `docs/devices/planning.md` (Roll out only the blocks) |
| `D343` | The lock-out guard: type only what is proved harmless | CHANGELOG items 9 to 12; `docs/devices/junos-management-access.md`; the guard's commits 546a5157 and c36f7de4 cite it as D342 (the number was changed when `--blocks` took D342) |
| `D344` | A block the pull has not read makes a device differ | CHANGELOG item 16; `docs/devices/configuration.md` |

The release plans `0.2.3` to `0.2.18` (`D29` to `D277`), their handoffs, lab
sheets and spikes, `0.2.3-baseline-design.md`, `0.2.9-conversion.md`,
`0.2.9-execution.md`, `0.2.16-options.md`, `enroll-workflow.md` and
`vendor-detection.md` are there. The earlier ones (`0.2.2-plan.md`, the
`go-rewrite*.md` set, `operator-console*.md`, `pluggable-backends.md`) are in
the `0.2.7` tag.
