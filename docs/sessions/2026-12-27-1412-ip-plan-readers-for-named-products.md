# 2026-12-27 — IP plan readers for named products

The IP address plan now reads eight more kinds of export by itself. What each
reads, needs and says is in `docs/IPAM.md` § *Readers*, and `CHANGELOG.md` lists
them. They are in the new module `ipam_readers.py`; what a reader fills in moved
to `ipam_harvest.py`, so that a reader can be loaded without the builder.
`takestock.ipam` still gives those types under the same names.

**Choices worth knowing.**

- The readers take from the readers library what it already knows: the check that
  a file holds what it must, PRTG's table and its limits, the name of the
  vSphere Client's machine list and how its files are found, an RVTools sheet's shape, and the sign-in log's limit and way of
  telling one sign-in from another.
- A segment's subnet is never guessed from its name. `subnet_in_name:` says how
  names state it, for whoever's names do.
- Two readers offered for one kind stop the build, as two plug-ins of one name
  are not run. The alternative, letting the package's win with a warning, would
  let installing a package change what a plan reads.

**Checked.** The new tests, the plan's and the PRTG reader's own tests, ruff,
mypy and the guard. Each reader is tested on a whole export, on files it must
refuse, on files it can read only in part, and on a formula where an address
belongs.

**Left.**

- RVTools' IPv6 columns and the sensor's IPv6 field are not read. The guide says
  so; nothing in the plan's own output does.
- A name that begins with `=` is carried into the plan's CSV as the export wrote
  it, as every takestock CSV does. A spreadsheet opening that file may treat it
  as a formula.
- `falcon-host-inventory` reads one set of field names. A query that renames them
  has to be changed, since the source cannot name other headings.
