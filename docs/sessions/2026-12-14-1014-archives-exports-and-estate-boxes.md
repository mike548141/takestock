# 2026-12-14 — archives, files cut short, errors in a table, and merges

Each is in `CHANGELOG.md`:

- **Store-once archives.** `archive_past` and `repack` read an archive back
  before anything is deleted on its strength, and none rests on an archive
  that is a link. Unpacking an archive from a supplied folder cannot write or
  delete outside that folder.
- **Reader files.** A CSV file whose last row has fewer cells than its headings
  and than every other row, rows with nothing under a needed column, and a
  column whose loss changes the rows each give a coverage gap. The
  documentation says what a file with no gap does not show.
- **`openshift_export` and estate boxes.** An error `oc` printed after a table
  is no row of it, a count is empty where the file or column it rests on was not
  read, and the declaration check passes a caller's own `x-` keys over at every
  level, with a warning where one is a name in use.
- **The configuration register** keeps a merge's date and reason in the key
  ledger, and gives a certificate the earliest date any source read it.

**Checked.** The test modules for each change, ruff, mypy and the guard
passed. For each of the four, tests fail against the code before it.

**Left.**

- The Zero Trust export's CSV form is not checked for a cut last row or for
  blank cells. The documentation says so.
- Two runs that write one archive folder at once are not kept apart: there is
  no lock.
- The archive manifest's `schema` version is written and not looked at when it
  is read.
- An archive found damaged beside a sound folder of the same observation is
  named and not written again, and no function retires an archive others hold
  members in.
- A held file comes back with the unpacking user's default permissions, not
  the ones it had.
- With no `OWNERKIND` column, an owner whose name has the form a workload
  gives its own cannot be told from it. The documentation says so.
