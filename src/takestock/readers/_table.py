"""Reading a CSV export, and saying what was not read: shared by the library's CSV readers.

An administrator's export is often saved by hand, so its headings vary in
case and in how words are joined (``DB_NAME``, ``db name``, ``Db-Name``).
A row is keyed by its headings normalised (:func:`heading`), and
:func:`value` looks a field up under any of the names it may carry.

**The check.** A column under another name reads as blank, a count that is
not a number reads as nothing, and a file cut at an export's limit looks like
a whole one. None of those may pass as an answer, so a reader declares what
each of its files must hold (:class:`ReadSpec`, in its module's ``READS``) and
reads the file with :func:`read_checked`, or :func:`open_checked` for one too
large to hold. Both return a :class:`Reading`:

* ``problem`` says why the file was not read: it is absent, empty or not
  UTF-8, it has no rows, or a needed column is missing or holds nothing that
  can be read in any row. There are then no rows, and the reader files a gap.
* ``gaps()`` gives what was not read of a file that was: one gap when it may
  stop short, one for the rows and cells left out or blank, and one for the
  optional columns it lacks.

A row is left out when it lacks a cell of a needed column, has more values
than there are headings, or has a blank cell in a ``keys`` column. Rows with
no value at all are ignored and not counted: they hold nothing to lose. A
count that cannot be read adds nothing to a total (:func:`count`), and the gap
says how many were left out. A row with nothing under another needed column is
kept, and the gap says how many there were.

The last row with a value in it is taken as cut, and left out, when it has
fewer cells than the heading row and than every row before it, or lacks a cell
of a needed column. Where no row reaches the last heading, the longest stands
for the heading row. Some writers drop the blanks that end a row. So where an
earlier row is as short as the last, the last is kept, and where one is longer
the gap says that the file may stop there. A whole file from such a writer
whose last row is the shortest is taken as cut and loses that row: the two
cannot be told apart, and the gap says why the row was left out.

**No gap means that nothing was found wrong, not that the file is whole.** A
file that ends at the end of a row, on a count that is no limit its
declaration knows, looks like a whole one. So does one cut inside the last
cell of a row, unless the cell is quoted, and one where no row reaches the
last heading, cut where its last row has as many cells as the longest. Only a
total from the source can show that rows are missing.
"""

from __future__ import annotations

import csv
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import chain
from pathlib import Path
from typing import Any

from .. import coverage

_JOIN = re.compile(r"[\s\-]+")
#: A whole number as an export writes it, with or without commas between thousands.
_NUMBER = re.compile(r"\d+|\d{1,3}(?:,\d{3})+")
#: Cells that hold nothing: ``--`` is what a console writes for an empty one.
BLANK = frozenset({"", "--"})
#: How many of a file's own headings a gap lists.
HEADINGS_SHOWN = 12
#: How much of each, since a first row taken for headings may hold data.
HEADING_LENGTH = 40
#: Handed to the csv module after the file's last line. It comes back as a row of its own
#: unless the file ended inside a quoted cell. It starts with a private-use character, so that no
#: cell of a real export ends with it.
END = "\ue000end of file"


def heading(name: str) -> str:
    """A column heading in the form lookups use: lower case, words joined by ``_``."""
    return _JOIN.sub("_", (name or "").strip().lower())


def brief(name: str) -> str:
    """A file's own heading as a gap repeats it: its first :data:`HEADING_LENGTH` characters."""
    name = " ".join(name.split())
    return name if len(name) <= HEADING_LENGTH else name[:HEADING_LENGTH].rstrip() + "..."


def value(row: Mapping[str, str], *names: str) -> str:
    """The value under the first of ``names`` the row has a column for ("" if none).

    The first name present wins even when its value is empty, so a column
    left blank is read as blank rather than filled from a later synonym.
    """
    for name in names:
        key = heading(name)
        if key in row:
            return row[key]
    return ""


def number(text: str) -> int | None:
    """A whole number (``1000`` or ``1,000``), or None when the cell does not hold one."""
    t = (text or "").strip()
    return int(t.replace(",", "")) if t.isascii() and _NUMBER.fullmatch(t) else None


def count(text: str) -> int:
    """What a count cell adds to a total: its number, or nothing when it cannot be read.

    Only for a column the file's :class:`ReadSpec` names in ``counts`` or
    ``numbers``, so that the reading's gap says how many were left out.
    """
    return number(text) or 0


# ── what a file must hold ───────────────────────────────────────────────────

@dataclass(frozen=True)
class Limit:
    """A row count an export stops on.

    ``what`` completes *"it holds exactly 500 rows, ..."*, ``source`` is the
    publisher's page that gives the number, and ``past`` says how to get an
    export the limit does not cut.
    """

    rows: int
    what: str
    source: str
    past: str


#: Said of a file no published limit is known for, so that it is said and not forgotten.
NO_LIMIT_KNOWN: tuple[Limit, ...] = ()

#: A field, or several of which any one will do.
Fields = str | tuple[str, ...]


def _group(fields: Fields) -> tuple[str, ...]:
    return (fields,) if isinstance(fields, str) else fields


@dataclass(frozen=True)
class ReadSpec:
    """What one export must hold for its reader's answer to be true.

    Fields are the reader's own names; the headings they are read from are
    given when the file is read, since a target profile can name others.

    * ``what``: the export, as a gap names it (*"CrowdStrike Falcon account
      export"*).
    * ``limits``: the row counts it may stop on, or :data:`NO_LIMIT_KNOWN`.
    * ``needed``: the fields without which the answer would be wrong, not
      merely thinner. Each needs a column, and a value that can be read in at
      least one row. Rows of a table where it is blank are counted and said.
    * ``may_be_blank``: the needed fields whose column must be there though
      every cell in it may be blank, because a blank is an answer.
    * ``says_blank``: the needed fields whose blank cells the reader counts in a
      gap or a row of its own.
    * ``keys``: the fields a row is about nothing without. A row with a blank
      one is left out and counted.
    * ``counts``: columns holding a number in every row.
    * ``numbers`` and ``dates``: columns that may be blank, and otherwise hold
      a whole number or a date.
    * ``forms``: columns that may be blank, and otherwise hold a value of a form
      of their own, each with the function that reads a cell of it and gives
      nothing for one it cannot read.
    * ``optional``: each field the answer is thinner without, and what is then
      lost, as a sentence.
    * ``also``: columns read as well whose absence the reader reports itself, or
      loses nothing by.
    * ``lost``: for a second file, what the reader lacks without it, as a
      sentence.
    * ``every_column``: whether rows carry every column of the file, for a
      reader that hands them on. Otherwise they carry the declared ones only,
      so that nothing is read unchecked.
    * ``utf16``: whether the publisher writes the file as UTF-16, with or without
      a byte-order mark; UTF-8 is read as well.
    * ``empty_is_an_answer``: whether headings with no rows under them are a
      plain *none*. Otherwise such a file is not read: it cannot be told from
      an export that failed.
    """

    what: str
    limits: tuple[Limit, ...]
    needed: tuple[Fields, ...]
    may_be_blank: tuple[Fields, ...] = ()
    says_blank: tuple[Fields, ...] = ()
    keys: tuple[Fields, ...] = ()
    counts: tuple[str, ...] = ()
    numbers: tuple[str, ...] = ()
    dates: tuple[str, ...] = ()
    forms: Mapping[str, Callable[[str], object]] = field(default_factory=dict)
    optional: Mapping[Fields, str] = field(default_factory=dict)
    also: tuple[str, ...] = ()
    lost: str = ""
    every_column: bool = False
    utf16: bool = False
    empty_is_an_answer: bool = False

    def fields(self) -> list[str]:
        """Every field the declaration names, each once."""
        named = (*self.needed, *self.keys, *self.counts, *self.numbers, *self.dates,
                 *self.forms, *self.optional, *self.also)
        return list(dict.fromkeys(f for g in named for f in _group(g)))


def _listed(parts: Sequence[str], last: str = "and") -> str:
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} {last} {parts[-1]}"


def _rows(n: int, noun: str = "row") -> str:
    return f"{n:,} {noun}{'' if n == 1 else 's'}"


def _utf16(path: Path) -> str:
    """The codec for a file that may be UTF-16: text in it has a zero byte beside each Latin letter."""
    with path.open("rb") as fh:
        start = fh.read(2)
    if start in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    return ("utf-16-le" if start[1:] == b"\0" else "utf-16-be" if start[:1] == b"\0" else
            "utf-8-sig")


# ── one file, read against it ───────────────────────────────────────────────

class Reading:
    """One file read against its :class:`ReadSpec`: its rows, and what it lacks.

    Iterating reads the rows one at a time. ``problem`` is settled as far as
    the headings go before the first row, and finally after the last, so a
    reader that iterates looks at it again when it has finished.
    """

    def __init__(self, path: Path | None, spec: ReadSpec,
                 headings: Mapping[str, Any] | None = None, *,
                 date: Callable[[str], object] | None = None,
                 key: Callable[[str], str] = heading) -> None:
        self.path = path
        self.spec = spec
        self.rows: list[dict[str, str]] = []
        #: The same for a file that is not a table (:func:`objects_checked`).
        self.objects: list[Mapping[str, Any]] = []
        self.problem = ""
        self.header: list[str] = []
        #: Rows with a value in them, those left out included.
        self.held = 0
        #: Rows read.
        self.given = 0
        #: Rows left out because their cells do not line up with the headings.
        self.misshapen = 0
        #: Rows kept although an optional column's cell is missing.
        self.padded = 0
        self.keyless: dict[str, int] = {}
        #: Rows kept although nothing is under a needed column, by its headings.
        self.blank: dict[str, int] = {}
        self.unreadable: dict[str, int] = {}
        #: Why the file is taken to stop part-way through a row, or "".
        self.cut = ""
        #: Why it may, where a whole file can look the same, or "".
        self.may_be_cut = ""
        #: The cells in a last line that holds only blank ones, or 0.
        self._blank_end = 0
        #: What the file calls a field: a JSON export has properties, not columns.
        self.part = "column"
        if spec.dates and date is None:
            raise ValueError(f"the {spec.what} names date columns, so date= must say how to read one")
        self._encoding = "utf-8-sig"
        self._date = date
        self._key = key
        #: Whether the reader's headings can be changed, so that a gap may say so.
        self._renames = headings is not None
        if headings is None:
            headings = {f: f for f in spec.fields()}
        self._names = {f: [key(str(h)) for h in (hs if isinstance(hs, (list, tuple)) else [hs])
                           if str(h or "").strip()] for f, hs in headings.items()}
        self._shown = {f: [str(h).strip() for h in (hs if isinstance(hs, (list, tuple)) else [hs])
                           if str(h or "").strip()] for f, hs in headings.items()}
        self._columns: dict[str, list[int]] = {}
        if path is not None:
            self._open(path)

    # ── the headings ──

    def _open(self, path: Path) -> None:
        if not path.exists():
            self.problem = f"{path.name} was named and not found"
            return
        try:
            if self.spec.utf16:
                self._encoding = _utf16(path)
            with path.open(newline="", encoding=self._encoding) as fh:
                self.header = next(csv.reader(fh), [])
        except (OSError, UnicodeError, csv.Error) as exc:
            self._failed(exc)
            return
        if not any(h.strip() for h in self.header):
            self.problem = f"{path.name} is empty: it has no heading row"
            return
        at: dict[str, int] = {}
        for i, h in enumerate(self.header):
            at.setdefault(self._key(h), i)
        self._columns = {f: [at[n] for n in names if n in at] for f, names in self._names.items()}
        missing = [self._heads(f) for f in self.spec.needed if not self.has(f)]
        if len(missing) > HEADINGS_SHOWN:
            missing = [*missing[:HEADINGS_SHOWN], f"{len(missing) - HEADINGS_SHOWN:,} more"]
        if missing:
            self.problem = (f"{path.name} has no {_listed(missing, 'and no')} {self.part}"
                            + self._own_headings())

    def _failed(self, exc: Exception) -> None:
        name = self.path.name if self.path else ""
        codecs = "UTF-8 or UTF-16" if self.spec.utf16 else "UTF-8"
        why = (f"it is not {codecs} text" if isinstance(exc, UnicodeError)
               else getattr(exc, "strerror", None) or exc)
        self.problem = f"{name} could not be read ({why})"

    def _own_headings(self) -> str:
        # With no heading recognised, the first row may be data, which a gap must not repeat.
        if not any(self._columns.values()):
            return ", and none of its headings is one the reader knows"
        own = [brief(h) for h in self.header if h.strip()]
        more = len(own) - HEADINGS_SHOWN
        return (f" (it has {', '.join(own[:HEADINGS_SHOWN])}"
                + (f" and {more:,} more" if more > 0 else "") + ")")

    def _heads(self, fields: Fields) -> str:
        return " or ".join(dict.fromkeys(
            h for f in _group(fields) for h in (self._shown.get(f) or [f])))

    def has(self, fields: Fields) -> bool:
        """Whether the file has a column for the field, or for any of several."""
        return any(self._columns.get(f) for f in _group(fields))

    # ── the rows ──

    def _cell(self, raw: list[str], name: str) -> str:
        for i in self._columns.get(name, ()):
            v = raw[i].strip() if i < len(raw) else ""
            if v not in BLANK:
                return v
        return ""

    def _readable(self, name: str, text: str) -> bool:
        """Whether a cell holds what its column should; a blank one only where that is allowed."""
        if name in self.spec.counts:
            return number(text) is not None
        if not text:
            return True
        if name in self.spec.numbers:
            return number(text) is not None
        if name in self.spec.forms:
            return bool(self.spec.forms[name](text))
        return self._date is None or name not in self.spec.dates or bool(self._date(text))

    def __iter__(self) -> Iterator[dict[str, str]]:
        if self.problem or self.path is None:
            return
        old = csv.field_size_limit()
        csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
        try:
            with self.path.open(newline="", encoding=self._encoding) as fh:
                yield from self._read(csv.reader(chain(fh, [END])))
        except (OSError, UnicodeError, csv.Error) as exc:
            self._failed(exc)
        finally:
            csv.field_size_limit(old)

    def _held(self, reader: Any) -> Iterator[tuple[list[str], bool]]:
        """Each row with a value in it, and whether the file ends with that row."""
        waiting: list[str] | None = None
        line, opened = reader.line_num, False
        for raw in reader:
            first, line = line + 1, reader.line_num
            if raw and raw[-1].endswith(END):
                if raw != [END]:
                    opened = True
                    self.cut = (f"a quoted cell that opens in the row at line {first:,} is never "
                                "closed, so nothing from there on was read")
                break
            if any(c.strip() for c in raw):
                if waiting is not None:
                    yield waiting, False
                waiting, self._blank_end = raw, 0
            elif raw:
                self._blank_end = len(raw)
        if waiting is not None:
            yield waiting, not opened
        self.held += opened

    def _read(self, reader: Any) -> Iterator[dict[str, str]]:
        next(reader, None)
        spec, width = self.spec, len(self.header)
        read = (range(width) if spec.every_column else
                sorted(i for cols in self._columns.values() for i in cols))
        keep: dict[str, int] = {}
        for i in read:
            keep.setdefault(self._key(self.header[i]), i)
        must = [[i for f in _group(g) for i in self._columns.get(f, ())] for g in spec.needed]
        # A row reaches far enough when it has a cell for at least one column of each needed field.
        reach = max((min(cols) for cols in must if cols), default=-1)
        named = max((i for cols in self._columns.values() for i in cols), default=-1)
        checked = [f for f in (*spec.counts, *spec.numbers, *spec.dates, *spec.forms)
                   if self.has(f)]
        unseen = [g for g in spec.needed if g not in spec.may_be_blank]
        # A blank key leaves the row out and a blank count is one that cannot be read, so both are
        # said already.
        filled = [g for g in unseen if g not in (*spec.keys, *spec.says_blank)
                  and not all(f in spec.counts for f in _group(g))]
        full = max((i for i, h in enumerate(self.header) if h.strip()), default=-1) + 1
        longest, shortest = 0, full
        for raw, last in self._held(reader):
            self.held += 1
            cells = len(raw)
            if last and (cells <= reach or cells < min(shortest, longest or full)):
                self.cut = ("its last row " + (
                    "ends before a column the reader needs" if cells <= reach else
                    f"has fewer cells than the {'longest row' if 0 < longest < full else 'headings'}")
                    + ", so it was taken as cut part-way and left out")
                break
            if last and cells < min(full, longest):
                self.may_be_cut = ("its last row has fewer cells than others, which is how a cut "
                                   "file ends, and also a whole one whose last cells are blank")
            longest, shortest = max(longest, cells), min(shortest, cells)
            if cells <= reach or any(c.strip() for c in raw[width:]):
                self.misshapen += 1
                continue
            blank = next((g for g in spec.keys
                          if self.has(g) and not any(self._cell(raw, f) for f in _group(g))), None)
            if blank is not None:
                shown = self._heads(blank)
                self.keyless[shown] = self.keyless.get(shown, 0) + 1
                continue
            if cells <= named:
                self.padded += 1
            for f in checked:
                if not self._readable(f, self._cell(raw, f)):
                    self.unreadable[f] = self.unreadable.get(f, 0) + 1
            for g in filled:
                if not any(self._cell(raw, f) for f in _group(g)):
                    shown = self._heads(g)
                    self.blank[shown] = self.blank.get(shown, 0) + 1
            if unseen:
                unseen = [g for g in unseen if not any(
                    (text := self._cell(raw, f)) and self._readable(f, text) for f in _group(g))]
            self.given += 1
            yield {k: raw[i].strip() if i < cells else "" for k, i in keep.items()}
        if 1 < self._blank_end < min(full, longest or full):
            self.may_be_cut = ("its last line holds only blank cells, and fewer than a row has, so "
                               "it may be the start of a row")
        self._finish(unseen)

    def _finish(self, unseen: list[Fields]) -> None:
        name = self.path.name if self.path else ""
        if not self.held:
            if not self.spec.empty_is_an_answer:
                self.problem = (f"{name} holds no rows under its headings, so either nothing "
                                "matched or the export failed, and the file does not say which")
        elif self.cut and self.held == 1:
            self.problem = f"nothing was read of {name}: {self.cut}"
        elif unseen or not self.given:
            self.problem = (f"no row of {name} has a value that can be read under "
                            f"{_listed([self._heads(f) for f in unseen])}" if unseen else
                            f"none of the {_rows(self.held)} of {name} could be read"
                            ) + (f", and {self.cut}" if self.cut else "")

    # ── what to say ──

    @property
    def was_read(self) -> bool:
        """Whether a file was named and its rows can be used."""
        return self.path is not None and not self.problem

    @property
    def limit(self) -> Limit | None:
        """The published limit the file's row count is exactly on, or None."""
        return next((x for x in self.spec.limits if x.rows == self.held), None)

    def gaps(self, *, says_limit: bool = False) -> list[coverage.Gap]:
        """What was not read of this file: nothing when nothing was found wrong, or none was named.

        No gap does not show the file to be whole (see the module's description).

        A second file that was not read at all is one gap; a main file's is the
        reader's own to file, with ``problem`` as the reason. ``says_limit`` is
        for a reader whose own gap says the file stopped on its ``limit``.
        """
        if self.path is None:
            return []
        if self.problem:
            return [self._not_read()] if self.spec.lost else []
        return [g for g in (self._short(says_limit), self._left_out(), self._thin()) if g is not None]

    @property
    def _label(self) -> str:
        return f"the {self.spec.what} {self.path.name if self.path else ''}"

    def _not_read(self) -> coverage.Gap:
        return coverage.gap(
            coverage.NOT_COLLECTED, f"the {self.spec.what} was not used: {self.problem}",
            impact_kind=coverage.CHANGES_CONCLUSION, impact=self.spec.lost,
            harvest=("Export it again as docs/COLLECTORS.md describes"
                     + (" or, where only a heading differs, name the heading in the reader's "
                        "settings." if self._renames else ".")),
            nature=coverage.NO_DATA)

    def _short(self, says_limit: bool) -> coverage.Gap | None:
        limit = None if says_limit else self.limit
        if self.cut:
            said = f"{self._label} stops short: {self.cut}"
        elif limit:
            said = f"{self._label} may be short: it holds exactly {_rows(limit.rows)}, {limit.what}"
        elif self.may_be_cut:
            said = f"{self._label} may stop short: {self.may_be_cut}"
        else:
            return None
        return coverage.gap(
            coverage.EXTENT_UNKNOWN, said, impact_kind=coverage.CHANGES_CONCLUSION,
            impact=("Every count from it may be too low, and something it does not list is not "
                    "shown to be absent."),
            harvest=(limit.past if limit and not self.cut else
                     "Export it again in one piece, and check the new file's last row."),
            nature=coverage.LOW_FIDELITY)

    def _left_out(self) -> coverage.Gap | None:
        out, noun = [], "row" if self.part == "column" else "object"
        if self.misshapen:
            out.append(f"{_rows(self.misshapen, noun)} " + (
                "whose cells do not line up with the headings" if self.part == "column" else
                "not in the form the reader knows"))
        out += [f"{_rows(n, noun)} with nothing under {shown}" for shown, n in self.keyless.items()]
        said = [f"{_listed(out)} {'was' if sum((self.misshapen, *self.keyless.values())) == 1 else 'were'} "
                "left out"] if out else []
        # Blanks alone lose no row and no value, so the gap must not say one was left out;
        # a file cut short has lost its last row, and the gap beside this one says so.
        lost = bool(out or self.unreadable or self.cut)
        for f, n in self.unreadable.items():
            kind, read_as = (("date", "read as no date") if f in self.spec.dates else
                             ("value", "left out") if f in self.spec.forms else
                             ("number", "added to no total"))
            said.append(f"{n:,} cell{'' if n == 1 else 's'} under {self._heads(f)} "
                        f"{'does' if n == 1 else 'do'} not hold a {kind} that can be read, and "
                        f"{'was' if n == 1 else 'were'} {read_as}")
        said += [f"{_rows(n)} {'has' if n == 1 else 'have'} nothing under {shown}"
                 for shown, n in self.blank.items()]
        if self.padded:
            said.append(f"{_rows(self.padded)} stopped before the last column the reader uses, "
                        "and the missing cells were read as blank")
        if not said:
            return None
        return coverage.gap(
            coverage.NOT_MEASURED,
            f"{self._label} {'was not read in full' if lost else 'has blank cells'}: "
            f"of its {_rows(self.held, noun)}, {'; '.join(said)}",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact=(("The figures from this file do not include what was left out." if lost else
                     "Every row was read.")
                    + (" A row with a blank there may be counted as one it is not."
                       if self.blank else "")),
            harvest=(f"Look at those {noun}s in the file, and export it again if they were damaged "
                     "on the way."),
            nature=coverage.LOW_FIDELITY)

    def _thin(self) -> coverage.Gap | None:
        missing = {f: lost for f, lost in self.spec.optional.items() if not self.has(f)}
        if not missing:
            return None
        return coverage.gap(
            coverage.NOT_MEASURED,
            f"{self._label} has no {_listed([self._heads(f) for f in missing], 'and no')} {self.part}",
            impact_kind=coverage.NARROWS_CONFIDENCE, impact=" ".join(dict.fromkeys(missing.values())),
            harvest=(f"Export it again with the {self.part}"
                     + (" or, where it is there under another heading, name the heading in the "
                        "reader's settings." if self._renames else ".")),
            nature=coverage.LOW_FIDELITY)


def objects_checked(path: Path, spec: ReadSpec, objects: Sequence[Mapping[str, Any]],
                    held: int, part: str = "property") -> Reading:
    """A JSON export's objects, or a workbook's rows, already parsed, against ``spec``.

    ``held`` is how many the file holds, those the reader could not parse
    included. A property may be in some objects and not in others, so only
    one that no object has is missing. ``part`` is what the file calls one.
    ``objects`` in the reading are those with a value for each of the ``keys``.
    A sheet's rows (``part`` is ``column``) with nothing under another needed
    column are counted as a CSV's are. Other values are not checked: they are
    the reader's to judge.
    """
    reading = Reading(None, spec)
    reading.path, reading.part = path, part
    reading.held, reading.misshapen = held, held - len(objects)
    for o in objects:
        lacks = next((g for g in spec.keys if not any(str(o.get(f) or "").strip()
                                                      for f in _group(g))), None)
        if lacks is None:
            reading.objects.append(o)
        else:
            shown = " or ".join(_group(lacks))
            reading.keyless[shown] = reading.keyless.get(shown, 0) + 1
    reading.given = len(reading.objects)
    for g in spec.needed if part == "column" else ():
        if g not in (*spec.keys, *spec.may_be_blank, *spec.says_blank):
            n = sum(all(str(v).strip() == "" for f in _group(g) if (v := o.get(f)) is not None)
                    for o in reading.objects)
            if n:
                reading.blank[" or ".join(_group(g))] = n
    blank = {f for g in spec.may_be_blank for f in _group(g)}
    present = {k for o in objects for k, v in o.items() if k in blank or v not in (None, "", {}, [])}
    reading._columns = {f: [0] for f in spec.fields() if f in present}
    reading.header = sorted({str(k) for o in objects for k in o})
    missing = lacking([{k: 1 for k in present}], spec)
    if not held:
        reading.problem = f"{path.name} holds no rows"
    elif not objects:
        reading.problem = f"none of the {_rows(held)} of {path.name} could be read"
    elif missing:
        reading.problem = (f"{path.name} has no {_listed(missing, 'and no')} {part}"
                           + reading._own_headings())
    return reading


def lacking(objects: Sequence[Mapping[str, Any]], spec: ReadSpec) -> list[str]:
    """The needed properties that no object has, for a reader of JSON that checks its own file.

    A property may be in some objects and not in others, so only one missing
    from all of them shows the file to be of another kind, or its names to
    have changed.
    """
    return [" or ".join(_group(g)) for g in spec.needed
            if objects and not any(f in o for f in _group(g) for o in objects)]


def open_checked(path: Path | None, spec: ReadSpec,
                 headings: Mapping[str, Any] | None = None, *,
                 date: Callable[[str], object] | None = None,
                 key: Callable[[str], str] = heading) -> Reading:
    """``path`` ready to be read one row at a time against ``spec``.

    ``headings`` maps each of the reader's fields to its heading, or to a list
    of them; left out, each field the declaration names is its own heading.
    ``date`` reads a cell of the ``dates`` columns, returning nothing
    for one it cannot. ``key`` gives the form of a heading that rows are keyed
    by. With no ``path`` the reading is empty and has nothing to say.
    """
    return Reading(path, spec, headings, date=date, key=key)


def read_checked(path: Path | None, spec: ReadSpec,
                 headings: Mapping[str, Any] | None = None, *,
                 date: Callable[[str], object] | None = None,
                 key: Callable[[str], str] = heading) -> Reading:
    """``path`` read whole against ``spec``; its ``rows`` are empty when there is a ``problem``."""
    reading = open_checked(path, spec, headings, date=date, key=key)
    rows = list(reading)
    reading.rows = [] if reading.problem else rows
    return reading
