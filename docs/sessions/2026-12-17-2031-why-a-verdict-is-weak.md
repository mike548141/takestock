# 2026-12-17 — why a verdict is weak

The change is in `CHANGELOG.md`: the workbook's Inventory sheet says, beside
each verdict below acceptable, why it is what it is and what would have to
change. The new module `verdict_reasons.py` works the causes out from the
row, asking the same baseline that graded it, so a changed baseline changes
the reasons too. `roles.operator_of` reads the provider back out of a
provider-operated service's role, so the change can name who has to make it.

**Checked.** The new tests, the workbook's tests, ruff, mypy and the guard.
The tests ask for words for every weak token in the bundled baseline, every
finding the module lists and every platform control the Zero Trust reader
grades, and check that the grade a change promises is the grade the changed
row gets. The sample organisation's two weak rows were read in full.

**Left.**

- A finding that gets no words here is named by its code. Nothing yet checks
  that a new reader's weak finding has been added to `FINDINGS`.
- The `entra_signins` note on a `ropc` row says every check attached to the
  sign-in page is skipped. A policy that requires a second factor blocks the
  flow instead, so the note should say so.
- The reasons are in the workbook only. The report view and the register do
  not carry them.
