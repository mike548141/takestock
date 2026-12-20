# 2026-12-20 — type checks under mypy 2.5

CI installs mypy without a version, so it picked up mypy 2.5 when that was
released, and the type step failed on main in every job, on code that had
passed under 2.4. Three places gave mypy too little to go on, and each now
says what it holds:

- `cmdb._as_states`: the tuple made from a sequence of states or mappings is
  `tuple[Any, ...]`. mypy 2.5 inferred `tuple[str | Any, ...]` and refused
  to return it as states.
- `nocontrol.build`: the list of supplier rows is `list[dict[str, Any]]`.
  mypy 2.5 typed every value as the union of all the values the row literal
  holds, so the sort key's `.get` and unary minus were refused.
- `readers.falcon_zta._checked`: the list of each machine's assessments is
  `list[dict[str, Any]]`.

Annotations only: no code runs differently.

**Checked.** mypy 2.5 and the older 2.3 both pass on `src`, and the
whole `make check` passed under 2.5, run from a fresh virtualenv on this
tree.

**Not done.** The dev extra still installs mypy without a version. Pinning it
would stop a new release turning CI red with no change to the code, at the
cost of falling behind mypy's own fixes; that choice is still open.

**Release 0.1.1, recorded here because its own session added no record.**
0.1.1 is the security release described in `CHANGELOG.md`: unpacking an
archived observation, and writing a report into an observation folder, no
longer reach outside the folder. Its changelog also says what it did not
fix: a plain (unarchived) observation folder is read as it stands, so a link
inside one is followed and the file it points at is read. That is the next
piece of work.
