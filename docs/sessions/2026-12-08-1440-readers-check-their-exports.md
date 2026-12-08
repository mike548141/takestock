# 2026-12-08: the readers check that an export is whole

**What changed.**

- `readers/_table.py` has one declaration for a file (`ReadSpec`) and one check
  (`read_checked`; `open_checked` for a file too large to hold, `objects_checked`
  for JSON objects and workbook rows). Every library reader that opens a file
  declares it in `READS`.
- A file that lacks what the answer rests on is not read. Rows and cells that
  cannot be read are counted in one gap. A file that stops exactly on a published
  limit may be short.
- A `general` plug-in that is given an input and returns nothing gets a gap.
- `tests/test_readers_declare_what_they_read.py` damages each declared file in
  turn and fails for a reader that stays silent, or that opens a file and
  declares nothing.

**Decided.**

- A needed column is one without which the answer would be wrong. One that only
  makes it thinner is optional, with a sentence on what is then not known.
- One file with one fault gives one gap, whatever number of columns it touches.
- A row count on a limit never proves a file short, so the gap says *may be*.
- Only limits with a publisher's page behind them are declared. The round counts
  the Microsoft Entra readers guessed at are gone.
- Headings with no rows under them are refused unless none is a plain answer: an
  export that failed looks the same.
- Readers of workbooks, JSON, zips and fixed-width tables keep a check of their
  own and meet the same test.
- The host does not check that a reader's second files were given. Each reader
  reports its own, and a second gap for the same fault would say nothing more.

**Checked.** The limits, against the LogScale, Microsoft Entra, Azure Resource
Graph and Microsoft Graph pages. The tests use invented files and were seen to
fail before the code changed.

**Left.** The built-in collectors that read a file do not use the check. A file
cut at a row count nobody publishes still looks whole.
