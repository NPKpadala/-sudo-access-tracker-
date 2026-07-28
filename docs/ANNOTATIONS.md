# The sudoers annotation convention

`/etc/sudoers` has no field for who approved a grant, why it exists, or when it
should be removed. This document defines the comment convention
`sudo-access-tracker` reads to recover that.

## Why comments

Because they are **inert**. sudo ignores everything after `#`, so adding these
lines to a live production host cannot change who can do what. There is no
parser to upgrade, no schema migration, no risk of a typo locking out an
operations team at 3am. The worst case for a malformed annotation is that this
tool reports "could not parse @expires" — sudo itself is unaffected.

That property is why the convention is comments rather than a sidecar database:
an access-review scheme nobody dares deploy is worth nothing.

## Syntax

A block of comment lines directly above a rule:

```
# @granted-to:  payments application team
# @granted-by:  s.kulkarni
# @approver:    change-board
# @granted-on:  2026-06-01
# @expires:     2026-08-10
# @ticket:      CHG-4471
# @reason:      restart the payments service during the ledger migration
%payments ALL=(root) NOPASSWD: /bin/systemctl restart payments
```

Accepted forms, all equivalent:

```
# @expires: 2026-08-10
#@expires 2026-08-10
# @expires = 2026-08-10
```

## Scope rules

1. **A block applies to the paragraph below it.** Consecutive rules with no
   blank line between them share the annotation block above them.
2. **A blank line ends the paragraph.**
3. **A block at the top of a file, before any rule, is a file-level default**
   for every rule in that file. This suits the one-file-per-request layout that
   `/etc/sudoers.d` encourages — put the header at the top of
   `/etc/sudoers.d/40-payments-migration` and it covers the whole request.
4. **A rule's own block overrides the file-level default**, field by field.

## Keys

| Canonical | Meaning | Also accepted |
|---|---|---|
| `@granted-by` | who **made the change** to sudoers | `grantor`, `implemented-by`, `added-by`, `changed-by` |
| `@approver` | who **authorised** it | `approved-by`, `authorised-by`, `sign-off`, `change-board` |
| `@granted-on` | when access started | `granted`, `valid-from`, `since`, `start` |
| `@expires` | when it should be removed | `expiry`, `valid-until`, `until`, `review-by`, `revoke-on` |
| `@ticket` | change/incident reference | `chg`, `inc`, `jira`, `rfc`, `change-request` |
| `@reason` | why the access exists | `purpose`, `justification`, `why` |
| `@owner` | team accountable for it | `team`, `owning-team`, `service-owner` |
| `@granted-to` | free-text description of the recipient | `requester`, `requested-by` |
| `@reviewed-on` | date of the last access review | `last-reviewed`, `reviewed` |

`@granted-by` and `@approver` are **deliberately separate**. In a
change-managed estate the engineer who edits the file and the board that
authorised the change are different parties, and collapsing them destroys the
audit trail — that separation is the whole reason to write it down.

Unrecognised `@keys` are preserved and shown in the JSON output rather than
discarded, so you can carry your own fields (`@cost-centre`, `@risk-accepted-by`)
without patching the tool.

## Dates

Use ISO: `YYYY-MM-DD`. Also parsed: `2026/08/10`, `10-08-2026`, `10 Aug 2026`,
`Aug 10, 2026`, `20260810`, and ISO with a time component. Anything else is
reported as a malformed-annotation finding rather than silently ignored.

## Declaring permanence

```
# @expires: never
```

Also accepts `permanent`, `indefinite`, `none`, `n/a`.

This matters more than it looks. Without it, a platform team's legitimate
standing access and a two-week contractor grant that everyone forgot are
**indistinguishable** — both are just rules with no date. `@expires: never`
is the difference between "permanent by decision" and "temporary, then
abandoned", and the report scores them differently: declared-permanent grants
are not flagged as undated.

## Rolling it out

You do not need to annotate everything at once, and you should not try.

1. Run the tool. The `GRANT_NO_APPROVER` and `GRANT_NO_EXPIRY` findings are
   your backlog, already sorted by how much privilege each grant carries.
2. Annotate new grants from today. Add the block to your change template so it
   costs nothing.
3. Work backwards through existing grants worst-first — full-root and
   `NOPASSWD` rules earn their annotation before a `check_disk` plugin does.
4. Gate new changes in CI with `--fail-on high` once the backlog is small
   enough that the gate will actually pass.

Every edit goes through `visudo`, as always. This tool never writes to sudoers.

## Worked example

```
## /etc/sudoers.d/40-payments-migration
##
## File-level defaults: apply to every rule below.
# @owner:      payments-engineering
# @approver:   change-board
# @ticket:     CHG-4471
# @granted-on: 2026-06-01
# @expires:    2026-08-10
# @reason:     ledger migration window

# The app team restarts the service during cutover.
%payments ALL=(root) NOPASSWD: /bin/systemctl restart payments, \
                               /bin/systemctl status payments

# The vendor engineer needs read access to the migration logs only.
# @granted-by: s.kulkarni
# @expires:    2026-07-01
vendor_eng ALL=(root) /usr/bin/journalctl -u payments
```

`%payments` inherits everything from the file header. `vendor_eng` inherits the
owner, approver and ticket but overrides `@expires` with an earlier date — and
after 1 July it shows up in the Expiry tab as expired-but-still-active, which
is precisely the state that this convention exists to make visible.
