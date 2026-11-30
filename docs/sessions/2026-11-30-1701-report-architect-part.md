# 2026-11-30 — A staged report's architect part, and all three parts together

**Done.** `takestock.stages` now builds the architect part of a staged report
and assembles all three parts, through the commit hooks.

- **`architect`** gathers, in a fixed order: the estate picture's content
  (no coordinates) and its context, from `takestock.architecture`; how to
  read the part; rows per data state with verdict counts; the families of
  judgement flags (informational flags left out); the lifecycle and agility
  summaries; the units of work per track; the remediation view; the
  profile's declared infrastructure and third parties, as given; the
  no-control section; shared keys; the conformance table; and every recorded
  information flow, named.
- **`standards_conformance`** reads the rows for the email domains given and
  returns `{}` when there are none. A not-measured row is kept as its own
  count and rows, never folded into a pass or a fail.
- **`by_requirement`** collapses the rows of one status to one entry per
  requirement, carrying every subject. A reason, source, citation or detail
  is stated only when every subject that gives one gives the same; a
  disagreement over a reason, citation or detail is flagged, while a
  disagreement over a source only leaves it blank. A detail is read only
  from a not-measured row, where it explains what could not be seen.
- **`information_sharing_detail`** is the information-sharing join with the
  organisations, purposes and measured assets kept. Its counts by evidence
  state partition the flows (every state present, zeros kept), so a figure
  can state its total; the channel table marks that its rows add to more
  than the flows. The register's own grouping column is read only when the
  caller names it.
- **`cmdb_stage`** counts a configuration register's classes by state
  (populated, nothing feeding it, a named source that gave nothing; the two
  empty states never merged), and sizes by family and class.
- **`build`** returns the executive, architect and engineer parts, and the
  census only when a register is given.
- **Replaceable parts.** New `Wording` fields carry the data-state labels,
  the reading guide, the flow table's column, facet and matrix words and its
  fill-ins, and the census labels. A caller may pass its own remediation view
  and no-control section, the picture's spec, words and context, the
  conformance reader's arguments and the grouping column; a `voice` callable
  rewrites the text of the agility block and the conformance table.

**Checked.** `tests/test_stages.py` on synthetic assets, rows and payloads:
requirement grouping (subjects, agreeing and differing reasons, a subject
giving no value, gap detail and its label, evidence never used as a pass
row's detail, level order),
the conformance table (absent without domains, its keys, unmeasured rows
counted, the voice reaching rows and groups alike), the named flow table
(absent without flows, fill-ins, uncertain classifications, data requests,
the grouping column, the state partition, the channel table's total, the
organisations nothing measured reaches), the architect part (its keys in
order, rows per state with an unknown state kept, informational flags left
out, declarations carried, a caller's own plan and no-control section, new
words leaving the structure unchanged), the census (both empty states apart,
zero families kept) and `build`'s parts. The full suite passed before the
commit. A second reader read the change for meaning before it was committed.

**Left.** Nothing in this module. A document describing a whole report view
for renderers, and a command that writes one, are not built yet.
