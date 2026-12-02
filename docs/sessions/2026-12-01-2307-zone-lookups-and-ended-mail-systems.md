# 2026-12-01 — Zone lookups without dig, and mail systems no longer in use

**Done.** Two changes, each through the commit hooks and each read for
meaning by a second reader before it was committed.

- **`dns_zones`: no lookup claimed when `dig` is missing** (`87558f9`).
  Without `dig` the zone-file reader's scope row said its alias, mail and
  service records were looked up and none pointed at a missing name, while
  the run's coverage gap said nothing was looked up. The row now says NOT
  LOOKED UP and why, carries the informational flag
  `dns-zone-targets-not-looked-up:<n>`, and records no lookup time and no
  dangling count. A run with `dig` is byte-identical. This closes the item
  the previous session left.
- **`mailpath`: routes through a system no longer in use** (`d29ea6e`). A
  mail system may carry `in_use_until` and `replaced_by`. Each route, trace
  row and platform row through it is judged against its own last date:
  historical, used after its end date, or undated. The page draws historical
  routes greyed after the current ones and leaves them out of the headline
  counts; `mailpath.json` gains a `state` per row and `ended_systems`; and
  `report.render(result, ended=...)` draws an earlier reading again under
  declarations made since.

**Checked.** Each change's own tests on synthetic data (reserved names,
documentation addresses, invented dates): `tests/test_dns_zones.py` and
`tests/test_mailpath_history.py`, with the neighbouring mailpath modules;
ruff and mypy clean on the changed files.

**Left.** Nothing owed from these two changes.
