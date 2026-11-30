# 2026-11-30 — Comparing two observations

**Done.** A new module, `takestock.diff`, and a `takestock diff` command,
through the commit hooks:

- **The comparison** (`compare`, `diff_observations`). Two observations are
  matched component by component on `bom-ref` through their
  `bom.cdx.json`, with the run record read from `summary.json`. The result is
  a JSON-ready dict: added and removed components, verdict and flag changes,
  and every changed component with one of eight kinds. The kind reads the
  instrument first (a `source_class` crossing `unknown` means an instrument
  started or stopped reading the component, whatever the grade did), then the
  grade. Flags are split into findings and readings.
- **Lost coverage** (`coverage_lost`). A collector that produced components
  in the earlier run and, in the later one, produced none or failed (however
  many it still produced) is named, and the components it no longer reports
  are listed apart from the removals.
- **Regressions and the exit code** (`regressions`, `exit_code`): 1 for a
  change for the worse, 2 when coverage was lost, 0 otherwise. Regressions
  read the verdict, new-component and flag lists, not the kinds.
- **Writers.** `render_markdown` (`changes.md`) and, from `trend`,
  `render_what_changed` and `write_what_changed` (`what-changed.md`). Every
  sentence comes from a `Wording` dataclass whose defaults are plain, so a
  caller can pass its own words without changing the structure.
- **Choosing a baseline** (`find_previous_observation`, `is_usable_baseline`):
  the latest earlier observation that finished and is not degraded, over a
  listing and a reader the caller may replace.
- **Other layouts.** `index_components` reads properties under whichever
  namespaces it is given, and `side_from_bom` builds a side from an
  inventory dict and a run record, so a tool that lays its observations out
  differently can still use the comparison.
- **The command.** `takestock diff <before> <after>` prints Markdown (or JSON
  with `--format json`) and writes `changes.md` in the later observation,
  never replacing one whose content differs unless given `--force`;
  `--no-write` skips it. README, `docs/ARCHITECTURE.md` and the changelog
  say so.

**Checked.** `tests/test_diff.py` on synthetic observations: added, removed
and changed with their counts; every branch of `change_kind`; findings and
readings; a standards reading changing alone; lost coverage from a silent
collector and from a failed one that still produced; a comma-separated
failed-collector list; namespaces and collisions; regressions and exit
codes; the baseline choice skipping degraded and unfinished runs; the
Markdown's order, wording hooks and singular counts; the what-changed
summary; and the command's printing, writing, refusal to overwrite, JSON,
`--no-write`, and an observation that is missing, has no inventory or has an
unreadable summary. The full suite passed before the commit.
A second reader read the change for meaning before it was committed.

**Left.** Nothing calls `write_what_changed` from the command line; it is a
library function.
