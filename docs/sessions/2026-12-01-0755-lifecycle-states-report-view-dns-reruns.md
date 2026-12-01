# 2026-12-01 — Lifecycle states, the report view, the graded share, DNS re-run commands

**Done.** Five changes, each through the commit hooks and each read for
meaning by a second reader before it was committed.

- **`ipam`: lifecycle states for sites and subnets** (`5db8c60`). Sites and
  subnets share one vocabulary: planned, live, retiring, retired. A subnet
  carries `status`, `status_since` and `status_note`; a subnet only a source
  declares is held under the plan file's new `subnet_states`. The build lists
  `state_changes`: an address or listing seen on a retiring or retired subnet
  on or after its date is noisy, a subnet no plan entry holds is noisy, and a
  planned subnet seen in use is reported as now live. Nothing stops the build.
  The CSV gains three columns; a site's `in use` is read as `live`.
- **`rejudge` and `report_view`** (`a237b9f`). `takestock.rejudge` applies
  the readings in force to a stored observation, in memory, in a fixed order.
  `takestock.report_view` writes `report-view.json`: the re-judged
  observation with its staged report, evidence, comparison and vocabularies,
  in a documented format (`docs/REPORT-VIEW.md`) checked by a bundled JSON
  Schema. Paths under the inbox, the workspace and the home directory are
  written relative to them, and a view still holding one is refused.
  `takestock view` writes the file.
- **`lenses`: the graded share over the facts the control applies to**
  (`7abe291`). A fact whose verdict is `n/a` is counted apart
  (`not_applicable`, `applies`), never as graded; `graded` counts the
  verdicts on the scale and `graded_share` is graded over applies.
- **`cmdb`: lifecycle states people state** (`3083a79`). A profile's
  `cmdb.states` names items with a state, its date, a note and who states it.
  Each named item takes the state as a declared fact; `state_changes` reports
  a retiring, retired or disposed item a later source still describes
  (noisy), a planned item seen and a stated name no item carries (notes). The
  CSV, workbook and Jira Assets import gain three columns after
  `lifecycle_state`.
- **`evidence`: re-run commands for the DNS record rows** (`4569de4`). The
  CAA, DANE and DNSSEC rows are probes, each with the `dig` commands its
  collector sent, built by the collector's own `dig_command`. The zone-file
  reader's rows get a kind each (`ROW_KIND`, `kind_of`); its scope row gets
  none, since it reports lookup totals beside the zone reading.

**Checked.** Each change's own tests on synthetic data (documentation
addresses and example names): `tests/test_ipam.py`, `tests/test_ipam_view.py`,
`tests/test_rejudge.py`, `tests/test_report_view.py` (including an offline
observation of the sample checked against the schema), `tests/test_lenses.py`,
`tests/test_cmdb_states.py` and `tests/test_evidence_dns.py`, with the
neighbouring modules each touched; ruff and mypy clean on the changed files.

**Left.** When `dig` is not on the path, the zone-file reader's scope row
still says its pointers were looked up, and sets `looked_up_at` and
`pointers_looked_up`, though no lookup ran: owed a fix. A stated state held
inline in a profile, rather than in a file, records no source file for the
fact. `docs/REPORT-VIEW.md` has one line past the usual wrap width.
