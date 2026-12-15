"""Reading a CSV against its declaration: what is refused, what is left out, and what is said."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from takestock import coverage
from takestock.readers import _table

LIMIT = _table.Limit(3, "the number the example stops at", "https://example.com/limits",
                     "Ask for more rows.")
SPEC = _table.ReadSpec("example export", (LIMIT,), needed=("name", "seen", ("id", "serial")),
                       keys=("name",), counts=("seen",), numbers=("spare",), dates=("when",),
                       optional={"when": "The date is not known.", "spare": "Spares are unknown."})
HEADS = {"name": "Name", "seen": ["Times Seen", "times"], "id": "ID", "serial": "Serial",
         "when": "When", "spare": "Spare", "unnamed": ""}
HEADER = "Name,Times seen,ID,Serial,When,Spare"


def _date(text: str) -> str:
    return text if text.startswith("20") else ""


def _read(tmp_path: Path, *lines: str, header: str = HEADER,
          spec: _table.ReadSpec = SPEC) -> _table.Reading:
    path = tmp_path / "x.csv"
    path.write_text("\n".join([header, *lines]), encoding="utf-8")
    return _table.read_checked(path, spec, HEADS, date=_date)


@pytest.mark.parametrize(("text", "number"), [
    ("12", 12), (" 12 ", 12), ("0", 0), ("1,000", 1000), ("1" + ",000" * 2, 10**6), ("", None),
    ("1,2", None), ("12,34", None), ("1.5", None), ("-1", None), ("many", None), ("٣", None)])
def test_number(text, number):
    assert _table.number(text) == number
    assert _table.count(text) == (number or 0)


def test_a_whole_file_is_read_and_says_nothing(tmp_path):
    got = _read(tmp_path, "a,1,i1,,2030-01-01,", 'b,"1,000",,s2,--,4')
    assert got.was_read and got.held == 2 and got.gaps() == []
    assert [r["times_seen"] for r in got.rows] == ["1", "1,000"]


def test_blank_lines_and_trailing_commas_are_not_faults(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,,,", "", ",,,,,", "b,2,i2,,,")
    assert got.held == 2 and len(got.rows) == 2 and got.gaps() == []


def test_no_file_named_is_nothing_to_say():
    got = _table.read_checked(None, SPEC, HEADS, date=_date)
    assert not got.was_read and got.problem == "" and got.gaps() == []


def test_a_missing_needed_column_is_named_beside_the_headings_there_are(tmp_path):
    got = _read(tmp_path, "a,1,x", header="Name,Number,Colour")
    assert got.rows == [] and not got.was_read
    assert got.problem == ("x.csv has no Times Seen or times and no ID or Serial column "
                           "(it has Name, Number, Colour)")


def test_a_long_list_of_headings_is_cut(tmp_path):
    got = _read(tmp_path, "a", header="Name," + ",".join(f"c{n}" for n in range(20)))
    assert got.problem.endswith("c10 and 9 more)")


def test_a_first_row_that_may_be_data_is_not_repeated(tmp_path):
    got = _read(tmp_path, "b,2,i2,,,", header="person@example.com,1,i1,,,")
    assert "person" not in got.problem and "none of its headings" in got.problem


@pytest.mark.parametrize("line", ["a,,i1,,,", "a,many,i1,,,", "a,1,,,,"])
def test_a_needed_column_with_nothing_readable_is_as_good_as_missing(tmp_path, line):
    got = _read(tmp_path, line)
    assert got.rows == [] and got.problem.startswith("no row of x.csv has a value")


def test_headings_alone_are_an_answer_only_where_the_reader_says(tmp_path):
    assert "holds no rows" in _read(tmp_path).problem
    none = _table.ReadSpec("example list", _table.NO_LIMIT_KNOWN, needed=("name",),
                           empty_is_an_answer=True)
    got = _read(tmp_path, spec=none)
    assert got.was_read and got.rows == [] and got.gaps() == []


def test_rows_left_out_and_cells_not_read_are_one_gap(tmp_path):
    got = _read(tmp_path, "a,1,i1,,2030-01-01,1", "b", "c,2,i3,,,,extra", ",3,i4,,,",
                "d,some,i5,,soon,few", "e,5,i6", "f,6,i7,,,")
    assert [r["name"] for r in got.rows] == ["a", "d", "e", "f"] and got.held == 7
    gaps = got.gaps()
    assert len(gaps) == 1 and gaps[0].kind == coverage.NOT_MEASURED
    assert gaps[0] == (
        "the example export x.csv was not read in full: of its 7 rows, 2 rows whose cells do not "
        "line up with the headings and 1 row with nothing under Name were left out; 1 cell under "
        "Times Seen or times does not hold a number that can be read, and was added to no total; "
        "1 cell under Spare does not hold a number that can be read, and was added to no total; "
        "1 cell under When does not hold a date that can be read, and was read as no date; 1 row "
        "stopped before the last column the reader uses, and the missing cells were read as blank")


def test_a_file_on_a_limit_may_be_short_and_one_past_it_is_not(tmp_path):
    rows = [f"n{n},1,i{n},,," for n in range(4)]
    gap, = _read(tmp_path, *rows[:3]).gaps()
    assert gap.kind == coverage.EXTENT_UNKNOWN and gap.harvest == LIMIT.past
    assert gap == ("the example export x.csv may be short: it holds exactly 3 rows, the number "
                   "the example stops at")
    assert _read(tmp_path, *rows).gaps() == [] == _read(tmp_path, *rows[:2]).gaps()


def test_a_file_that_stops_in_a_row_is_short(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,", "b")
    gap, = got.gaps()
    assert len(got.rows) == 1
    assert "stops short: its last row ends before a column the reader needs, so it was taken" in gap


@pytest.mark.parametrize("last", ["d,4,i4", "d,4,i4,", "d,4,i4,,2030-01-04", "d,4,i4,,2030-01-04,9,ok"])
def test_a_last_row_cut_after_the_last_needed_column_is_left_out_and_said(tmp_path, last):
    """Wherever the cut falls: in a needed column, an optional one, or one no reader declares."""
    got = _read(tmp_path, "a,1,i1,,,,x,y", "b,2,i2,,,,x,y", last, header=f"{HEADER},Note,Updated")
    gap, = got.gaps()
    assert [r["name"] for r in got.rows] == ["a", "b"] and got.held == 3
    assert ("stops short: its last row has fewer cells than the headings, so it was taken as cut "
            "part-way and left out") in gap
    assert gap.kind == coverage.EXTENT_UNKNOWN


def test_a_cut_count_is_in_no_total(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,", "b,12", spec=dataclasses.replace(
        SPEC, needed=("name", "seen"), optional={}))
    assert [r["times_seen"] for r in got.rows] == ["1"] and "stops short" in got.gaps()[0]


def test_where_no_row_reaches_the_last_heading_the_longest_stands_for_it(tmp_path):
    spec = dataclasses.replace(SPEC, optional={})
    header = f"{HEADER},Note"
    whole = _read(tmp_path, "a,1,i1,,,4", "b,2,i2,,,5", header=header, spec=spec)
    assert len(whole.rows) == 2 and whole.gaps() == []
    cut = _read(tmp_path, "a,1,i1,,,4", "b,2,i2,", header=header, spec=spec)
    assert len(cut.rows) == 1
    assert "stops short: its last row has fewer cells than the longest row" in cut.gaps()[0]


@pytest.mark.parametrize(("lines", "said"), [
    (("a,1,i1,,,4", "b,2,i2", "c,3,i3"), True),
    (("a,1,i1", "b,2,i2,,,4", "c,3,i3,"), True),
    (("a,1,i1", "b,2,i2,,", "c,3,i3"), True),
    (("a,1,i1", "b,2,i2,,", "c,3,i3,,"), False),
    (("a,1,i1", "b,2,i2", "c,3,i3"), False),
])
def test_a_last_row_no_shorter_than_one_before_it_is_kept_and_may_be_cut(tmp_path, lines, said):
    """A writer that drops the blanks ending a row gives short rows anywhere, the last included."""
    got = _read(tmp_path, *lines, spec=dataclasses.replace(SPEC, limits=(), optional={}))
    assert [r["name"] for r in got.rows] == ["a", "b", "c"]
    short = [g for g in got.gaps() if g.kind == coverage.EXTENT_UNKNOWN]
    assert len(short) == said
    if said:
        assert "may stop short: its last row has fewer cells than others" in short[0]


def test_a_whole_file_whose_last_row_alone_lost_its_blanks_is_taken_as_cut(tmp_path):
    """The cost the module states: such a file and a cut one are the same bytes."""
    got = _read(tmp_path, "a,1,i1,,,4", "b,2,i2,,,5", "c,3,i3")
    assert [r["name"] for r in got.rows] == ["a", "b"] and "stops short" in got.gaps()[0]


def test_where_the_only_row_is_taken_as_cut_that_is_the_reason_given(tmp_path):
    got = _read(tmp_path, "a,1,i1")
    assert got.rows == [] and got.problem == (
        "nothing was read of x.csv: its last row has fewer cells than the headings, so it was "
        "taken as cut part-way and left out")


@pytest.mark.parametrize(("row", "why"), [
    (",1,i1,,,4", "no row of x.csv has a value that can be read under Name"),
    ("a,1,i1,,,4,more", "no row of x.csv has a value that can be read under Name, "),
])
def test_a_cut_row_does_not_hide_why_the_others_were_not_read(tmp_path, row, why):
    got = _read(tmp_path, row, row, "b,2,i2")
    assert got.rows == [] and got.problem.startswith(why)
    assert "fewer cells than the headings" in got.problem


def test_a_cut_row_is_named_beside_a_column_with_nothing_in_the_others(tmp_path):
    got = _read(tmp_path, "a,,i1,,,", "b,2,i2")
    assert got.problem.startswith("no row of x.csv has a value that can be read under Times Seen or")
    assert got.problem.endswith(", and its last row has fewer cells than the headings, so it was "
                                "taken as cut part-way and left out")


@pytest.mark.parametrize(("end", "said"), [(",,", True), (",,\n", True), (",,,,,", False), (" ", False)])
def test_a_last_line_of_blank_cells_may_be_the_start_of_a_row(tmp_path, end, said):
    got = _read(tmp_path, "a,1,i1,,,4", "b,2,i2,,,5", end)
    assert len(got.rows) == 2 and len(got.gaps()) == said
    if said:
        assert "may stop short: its last line holds only blank cells" in got.gaps()[0]


def test_headings_that_are_blank_at_the_end_do_not_make_a_row_short(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,", "b,2,i2,,,", header=f"{HEADER},,")
    assert len(got.rows) == 2 and got.gaps() == []


def test_a_file_cut_at_the_end_of_a_row_is_not_seen_to_be(tmp_path):
    """The limit the module states: nothing in such a file differs from a whole one."""
    assert _read(tmp_path, "a,1,i1,,,", "b,2,i2,,,").gaps() == []


def test_rows_with_nothing_under_a_needed_column_are_kept_and_counted(tmp_path):
    rows = ("a,1,i1,,,", "b,2,,,,", "c,3,,s3,,", "d,4,,--,,")
    got = _read(tmp_path, *rows)
    gap, = got.gaps()
    assert len(got.rows) == 4 and gap.kind == coverage.NOT_MEASURED
    assert gap == ("the example export x.csv has blank cells: of its 4 rows, 2 rows have nothing "
                   "under ID or Serial")
    assert gap.impact == ("Every row was read. A row with a blank there may be counted as one it "
                          "is not.")
    lost, = _read(tmp_path, *rows, "e,some,i5,,,").gaps()
    assert " was not read in full: " in lost and "do not include what was left out" in lost.impact
    short, blanks = _read(tmp_path, *rows, "e,5").gaps()
    assert " stops short: " in short and "Every row was read" not in blanks.impact
    blank = dataclasses.replace(SPEC, may_be_blank=(("id", "serial"),))
    assert _read(tmp_path, *rows, spec=blank).gaps() == []


def test_a_long_heading_is_cut_where_a_gap_repeats_it(tmp_path):
    got = _read(tmp_path, "a", header="Name,paused by " + "someone " * 20)
    assert got.problem.endswith("(it has Name, paused by someone someone someone someon...)")


def test_a_quote_never_closed_is_not_one_long_cell(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,", '"b,2,i2,,,', "c,3,i3,,,", "d,4,i4,,,")
    gap, = got.gaps()
    assert len(got.rows) == 1
    assert "opens in the row at line 3 is never closed, so nothing from there on was read" in gap


def test_a_missing_optional_column_says_what_is_lost(tmp_path):
    gap, = _read(tmp_path, "a,1,i1", header="Name,times,ID").gaps()
    assert gap == "the example export x.csv has no When and no Spare column"
    assert gap.impact == "The date is not known. Spares are unknown."


def test_a_second_file_not_read_is_a_gap_of_its_own(tmp_path):
    second = _table.ReadSpec("example list", _table.NO_LIMIT_KNOWN, needed=("name",),
                             lost="Nothing is compared.")
    gap, = _table.read_checked(tmp_path / "gone.csv", second).gaps()
    assert gap == "the example list was not used: gone.csv was named and not found"
    assert gap.impact == "Nothing is compared." and gap.kind == coverage.NOT_COLLECTED


def test_reading_a_row_at_a_time_settles_the_problem_at_the_end(tmp_path):
    path = tmp_path / "x.csv"
    path.write_text(f"{HEADER}\na,none,i1,,,\n", encoding="utf-8")
    got = _table.open_checked(path, SPEC, HEADS, date=_date)
    assert got.problem == "" and len(list(got)) == 1
    assert got.problem.startswith("no row of x.csv")


def test_date_columns_need_a_way_to_read_them():
    with pytest.raises(ValueError, match="date="):
        _table.read_checked(None, SPEC, HEADS)


def test_a_cell_that_says_end_of_file_is_not_the_end_of_the_file(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,", 'b,2,i2,,,"reads past the end of file"', "c,3,i3,,,",
                "d,4,i4,,,", header=HEADER.replace("Spare", "Note"),
                spec=dataclasses.replace(SPEC, numbers=(), optional={}))
    assert len(got.rows) == 4 and got.gaps() == []


PLAIN = _table.ReadSpec("example list", _table.NO_LIMIT_KNOWN, needed=("name",))


def test_rows_carry_the_declared_columns_only_unless_the_reader_hands_them_on(tmp_path):
    lines, header = ("a,red,x",), "Name,Colour,Other"
    also = dataclasses.replace(PLAIN, also=("unnamed", "id"))
    assert _read(tmp_path, *lines, header=header, spec=also).rows == [{"name": "a"}]
    every = dataclasses.replace(PLAIN, every_column=True)
    assert _read(tmp_path, *lines, header=header, spec=every).rows == [
        {"name": "a", "colour": "red", "other": "x"}]


def test_a_value_of_a_form_of_its_own_is_checked_and_may_be_blank(tmp_path):
    spec = dataclasses.replace(PLAIN, needed=("name", "id"),
                               forms={"id": lambda text: text.startswith("i")})
    got = _read(tmp_path, "a,1,i1,,,", "b,2,,,,", "c,3,x3,,,", spec=spec)
    gap, = got.gaps()
    assert len(got.rows) == 3
    assert "1 cell under ID does not hold a value that can be read, and was left out" in gap
    assert _read(tmp_path, "a,1,x1,,,", spec=spec).problem.startswith("no row of x.csv")


def test_a_needed_column_may_be_declared_one_that_can_be_blank(tmp_path):
    spec = dataclasses.replace(PLAIN, needed=("name", "id"), may_be_blank=("id",))
    assert _read(tmp_path, "a,1,,,,", spec=spec).was_read
    assert "no ID column" in _read(tmp_path, "a", header="Name", spec=spec).problem


def test_no_row_that_can_be_read_is_not_a_file_with_none(tmp_path):
    got = _read(tmp_path, "a,1,i1,,,,extra", "b,2,i2,,,,extra",
                spec=dataclasses.replace(SPEC, needed=("name",), may_be_blank=("name",)))
    assert got.problem == "none of the 2 rows of x.csv could be read"


def test_a_reader_that_says_the_limit_itself_is_not_repeated(tmp_path):
    got = _read(tmp_path, *(f"n{n},1,i{n},,," for n in range(3)))
    assert got.limit == LIMIT and got.gaps(says_limit=True) == []


@pytest.mark.parametrize("codec", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"])
def test_utf_16_is_read_where_the_publisher_writes_it(tmp_path, codec):
    path = tmp_path / "x.csv"
    path.write_bytes("Name,ID\nāb,1\n".encode(codec))
    heads = {"name": "Name"}
    both = dataclasses.replace(PLAIN, utf16=True)
    assert _table.read_checked(path, both, heads).rows == [{"name": "āb"}]
    assert _table.read_checked(path, PLAIN, heads).was_read is codec.startswith("utf-8")


def _objects(objects: list[dict], held: int | None = None, **over: Any) -> _table.Reading:
    spec = dataclasses.replace(PLAIN, keys=("name",), optional={"when": "The date is not known."},
                               **over)
    return _table.objects_checked(Path("x.json"), spec, objects,
                                  len(objects) if held is None else held)


def test_objects_are_held_to_the_same_declaration():
    whole = [{"name": "a", "when": "2030"}, {"name": "b"}]
    assert _objects(whole).gaps() == [] and _objects(whole).objects == whole
    gap, = _objects([*whole, {"when": "2030"}], held=4).gaps()
    assert gap.endswith("of its 4 objects, 1 object not in the form the reader knows and 1 object "
                        "with nothing under name were left out")
    gap, = _objects([{"name": "a"}]).gaps()
    assert gap == "the example list x.json has no when property"


@pytest.mark.parametrize(("objects", "held", "why"), [
    ([], 0, "x.json holds no rows"), ([], 2, "none of the 2 rows of x.json could be read"),
    ([{"title": "a", "when": "2030"}], 1, "x.json has no name property (it has title, when)"),
    ([{"name": "", "when": "2030"}], 1, "x.json has no name property (it has name, when)")])
def test_objects_that_cannot_be_used_are_refused(objects, held, why):
    assert _objects(objects, held).problem == why


def test_a_property_that_may_be_blank_has_only_to_be_there():
    over = {"needed": ("name", "id"), "may_be_blank": ("id",)}
    assert _objects([{"name": "a", "id": None}], **over).problem == ""
    assert "no id property" in _objects([{"name": "a"}], **over).problem


def test_lacking_names_what_no_object_has():
    spec = dataclasses.replace(PLAIN, needed=("name", ("id", "serial")))
    assert _table.lacking([{"name": "a"}, {"serial": "1"}], spec) == []
    assert _table.lacking([{"name": "a"}], spec) == ["id or serial"]
    assert _table.lacking([], spec) == []
