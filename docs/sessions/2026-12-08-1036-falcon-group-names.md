# 2026-12-08 — the group change reader says which group changed

The `falcon_logon_events` reader now says which group a membership change
touched.

**What changed** (in `src/takestock/readers/falcon_logon_events.py`, the new
`src/takestock/readers/_windows_groups.py`, `docs/COLLECTORS.md` and the
reader's tests):

- A group is read from its number as the sensor writes it (eight hexadecimal
  digits, `00000220` is 544, or any value after `0x`) or from a name column.
  A shorter run of digits is not guessed: it is counted as unreadable until
  `settings: group_number_base` says `hex` or `decimal`.
- Numbers are named from Microsoft's list of well-known security identifiers
  (45 groups: the built-in local groups and the well-known domain groups).
  Each name was compared with the page when the table was written. A number
  the page gives no group name for stays a number.
- The `Local group membership changes` row says how many additions and
  removals touched Administrators (544) and on how many machines, the same
  for each other documented group, and how many rows name a group with no
  documented name. The note says a number does not show whether the group is
  the machine's own or a domain's.
- Where only some rows name a group, the row and a second gap say how many do
  not. An export with no group column reads exactly as before.

**Checked.** The reader's tests, written first and failing for the right
reason, pass. A test holds that an export with no group column keeps its row's
name, role, flags and `extra` keys, and the gap it had. ruff and mypy are
clean on the changed files, and the guard is clean.

**Left.** Nothing.
