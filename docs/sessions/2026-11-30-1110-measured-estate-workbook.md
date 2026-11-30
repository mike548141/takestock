# 2026-11-30 — The measured-estate workbook

**Done.** A new module, `takestock.workbook`, writes an observation's graded
rows and its summary as a workbook (`write`, or `build` for the unsaved
book):

- **Sheets.** `Read me`, `Inventory`, a control-readings sheet (only when a
  row is marked against a MUST-level control), `Summary` and
  `Data dictionary`, in that order. The four fixed names are module
  constants; the readings sheet's name is wording.
- **The inventory.** One row per asset in the columns of `COLUMNS`, with
  a frozen header row and a filter on every column.
  Three columns come from the dispensation assessment: the controls not met,
  the opening clause of each reading (`reading_lead`, `reading_cell`), and
  the dispensation state, with a note where a row breaches no MUST of the
  manual but is non-conformant against another standard. Verdict,
  decided-disposition and adverse-dispensation cells are styled from a
  `Palette`; a proposed disposition is set in italics. Every sheet's
  column widths come from a `Layout` (by default `WIDTHS` for the
  inventory).
- **The Read me.** Paragraphs are templates over facts measured off the rows
  (`readme_facts`, `FACTS`), each written only when its `when` fact holds:
  counts, the collection window and how much of it is recent, marked rows,
  and acceptances with and without a review date.
- **Summary and data dictionary.** Verdict counts, top flags and every
  coverage gap grouped by kind with its impact, kind of impact, nature and
  what would close it; then every column's meaning and every coded value
  (verdict, evidence depth, readiness and why there is none, disposition,
  support status). A retired track is listed only while a row carries it.
- **Wording and hooks.** Every word comes from a `Wording` with plain
  defaults; `cell_text` is applied to every text cell before saving,
  `row_hook` sees each inventory row's values before it is written, and
  `after_write` runs on the saved file. The changelog and
  `docs/ARCHITECTURE.md` describe it.

**Checked.** `tests/test_workbook.py` on synthetic assets and a synthetic
baseline: sheet order with and without marked rows; columns, joined lists,
the dispensation columns and the not-applicable note; palette fills and
fonts, including a verdict outside the palette; the row hook; reading leads
and cells; one readings row per distinct reading with its count; the facts
over one date, a whole span and a partial span, and acceptances; Read me
paragraphs, conditions and styles; the default wording's completeness;
summary counts, flags, gaps and their placeholders; the dictionary's
columns, value blocks and retired tracks; every label following the
wording; widths following the layout; `cell_text` on every sheet;
`after_write`; an empty observation.
The full suite passed before the commit. A second reader read the change
for meaning before it was committed.

**Left.** No command writes the workbook yet; it is a library function.
