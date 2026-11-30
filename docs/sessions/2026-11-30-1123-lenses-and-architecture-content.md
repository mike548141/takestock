# 2026-11-30 — Three lenses, and an architecture view's content

**Done.** Two new library modules, through the commit hooks:

- **`takestock.lenses`.** Which of three questions each observed fact
  answers: encryption, endpoint management or privileged access.
  `lenses_of` reads a fact's `data_state`, `source` and flags; `summarise`
  returns one row per lens in a fixed order (never sorted by size), a lens
  with no facts included, each with its graded share (`n/a` counts as
  graded; only an empty verdict and `unknown` do not) and its count graded
  `weak`. The lenses overlap on purpose, so the counts are not a
  partition. The rules are a `Rules` dataclass naming the states and sources
  takestock's readers emit; `Rules.with_sources` adds a caller's own readers.
  The label and question for each lens come from a `Wording` with plain
  defaults, and a lens a caller's wording leaves out falls back to them.
- **`takestock.architecture`.** The content of an architecture view, with no
  coordinates, so any renderer lays it out its own way. `picture` turns a
  declared estate (bands, boxes with selectors, edges, an overlay and
  caveats) into boxes whose state, unless the caller declares it, is derived
  by counting the observation through each selector: holding, below the
  baseline, or unmeasured, which never reads as passed. A box carries how
  many rows its selector found, how many were measured (a `pqc` grade
  included) and how many fail; an ungraded row carrying a failing flag fails
  without being measured, so the failing count can exceed the measured one.
  `context` splits the weak findings by hardware and software binding
  (`binding.binding_of`) and echoes a declared risk trajectory and the
  partners that operate parts of the estate. `keep_and_change` counts, from
  one set of rules, the measured rows of each kind that usually holds (with
  their verdicts, weak ones included) and the assets carrying each gap's
  flag (or, for one row, with no grade), with its unit and denominator
  (every asset, the declared asset classes or the third parties), dropping
  rows that count zero. The legend, the glosses for how an edge is known
  (three of the register's evidence strengths), the binding caveat and every
  row's evidence and unit come from a `Wording`.

**Checked.** `tests/test_lenses.py` and `tests/test_architecture.py` on
synthetic assets: every lens rule, overlaps, prefix flags with values, a
caller's reader joining the rules, empty and ordered summaries, shares
(`n/a` counted as graded) and below-baseline counts, partial wording; box states (declared, failing by
verdict or flag, measured including `pqc`, unmeasured), selector clauses, the picture's keys
and the absence of coordinates, edge glosses and blanks, the glosses against
the register's evidence strengths, context, and the keep-and-change units,
denominators and zero rows. The full suite passed before the commit. A
second reader read the change for meaning before it was committed.

**Left.** Laying the picture out (coordinates, wrapping, fitting a frame) is
not in takestock; a renderer does it.
