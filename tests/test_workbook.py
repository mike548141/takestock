"""The measured-estate workbook: its sheets, columns, styles, wording and hooks."""

from __future__ import annotations

from dataclasses import replace

import pytest
from openpyxl import load_workbook  # type: ignore[import-untyped]

from takestock import config, coverage, dispensation, workbook
from takestock.model import CryptoAsset

# A synthetic baseline: two controls a row can breach, and one row that cites
# the first without breaching.
BASELINE = {
    "authorities": {"EXAMPLE": {"title": "Example Manual", "publisher": "Example Body",
                                "version": "1.0", "date": "2000-01"}},
    "compliance_levels": {"EXAMPLE": {
        "7.1.C.01": {"level": "must", "text": "Systems MUST use the sample cipher."},
        "7.2.C.01": {"level": "must", "text": "Systems MUST NOT use the dated hash."},
    }},
    "sample_table": {"dated-cipher": "weak", "dated-hash": "weak", "sample": "strong"},
    "citations": {"sample_table": {"tokens": {
        "dated-cipher": [{"authority": "EXAMPLE", "control": "7.1.C.01", "breaches": True,
                          "commentary": "Settled. The cipher is not the sample cipher."}],
        "dated-hash": [{"authority": "EXAMPLE", "control": "7.2.C.01", "breaches": True,
                        "commentary": "Open to two readings: the hash may be in use."}],
        "sample": [{"authority": "EXAMPLE", "control": "7.1.C.01"}],
    }}},
}


@pytest.fixture(autouse=True)
def _bundled_data_only(tmp_path):
    """Read the bundled ladder and baseline, never a data/ directory nearby."""
    config.set_workspace(tmp_path)


def asset(name: str, **kw) -> CryptoAsset:
    base = {"name": name, "data_state": "in-transit", "protocol": "tls",
            "host": f"{name}.example.test", "port": "443", "verdict": "strong",
            "collected_at": "2030-03-05"}
    base.update(kw)
    return CryptoAsset(**base)


MARKED = asset("web-01", verdict="weak", citations=["sample_table/dated-cipher"],
               disposition="wave-2", disposition_basis="decided",
               flags=["weak-cipher", "old-protocol"], protocol_versions=["TLSv1.2", "TLSv1.3"])
PROPOSED = asset("web-02", citations=["sample_table/sample"], disposition="no-action",
                 disposition_basis="proposed")
PLAIN = asset("app-03", verdict="unknown", collected_at="2030-01-02")

SUMMARY = {
    "by_verdict": {"weak": 1, "strong": 1, "unknown": 1},
    "top_flags": [["weak-cipher", 1], ["old-protocol", 1]],
    "gaps": ["No export of the firewall rules was supplied.",
             "Two hosts did not answer the scan."],
    "gap_kinds": [coverage.NOT_COLLECTED, coverage.COULD_NOT_TEST],
    "gap_impacts": ["Rules on the edge are unread.", ""],
    "gap_impact_kinds": [coverage.CHANGES_CONCLUSION, coverage.IMPACT_UNWRITTEN],
    "gap_harvests": ["Export the rule base.", ""],
    "gap_natures": [coverage.NO_DATA, coverage.NATURE_UNSTATED],
}


def write(tmp_path, assets=(MARKED, PROPOSED, PLAIN), summary=SUMMARY, **kw):
    path = tmp_path / "estate.xlsx"
    kw.setdefault("baseline", BASELINE)
    workbook.write(path, list(assets), summary, **kw)
    return load_workbook(path)


def argb(colour: str) -> str:
    return "FF" + colour.lstrip("#").upper()


def values(ws) -> list[tuple]:
    return list(ws.iter_rows(values_only=True))


# ── sheets ──────────────────────────────────────────────────────────────────


def test_the_sheets_come_in_reading_order(tmp_path):
    wb = write(tmp_path)
    assert wb.sheetnames == ["Read me", "Inventory", "Control readings", "Summary",
                             "Data dictionary"]


def test_no_control_readings_sheet_when_nothing_is_marked(tmp_path):
    wb = write(tmp_path, assets=(PROPOSED, PLAIN))
    assert "Control readings" not in wb.sheetnames
    assert wb.sheetnames == ["Read me", "Inventory", "Summary", "Data dictionary"]


# ── the inventory ───────────────────────────────────────────────────────────


def test_one_row_per_asset_in_the_declared_columns(tmp_path):
    ws = write(tmp_path)["Inventory"]
    rows = values(ws)
    assert len(rows) == 4
    assert len(rows[0]) == len(workbook.COLUMNS)
    assert rows[0][workbook.COLUMNS.index("must_breach")] == "Must Breach"
    first = dict(zip(workbook.COLUMNS, rows[1], strict=True))
    assert first["host"] == "web-01.example.test"
    assert first["flags"] == "weak-cipher, old-protocol"
    assert first["protocol_versions"] == "TLSv1.2 TLSv1.3"
    assert first["must_breach"] == "7.1.C.01"
    assert first["must_reading"] == "Settled"
    assert first["dispensation"] == dispensation.STATE_LABEL[dispensation.NO_DISPENSATION]
    assert ws.freeze_panes == "A2"
    assert ws.auto_filter.ref == f"A1:AP{ws.max_row}"
    assert ws.column_dimensions["A"].width == workbook.WIDTHS["data_state"]
    assert ws.column_dimensions["D"].width == workbook.DEFAULT_WIDTH


def test_cells_carry_the_palette(tmp_path):
    palette = workbook.Palette(track_fill={"wave-2": "#123456"}, adverse_ink="#654321")
    ws = write(tmp_path, palette=palette)["Inventory"]
    col = {c: i for i, c in enumerate(workbook.COLUMNS, 1)}
    weak = ws.cell(row=2, column=col["verdict"])
    assert weak.fill.fgColor.rgb == "FF" + palette.verdict_fill["weak"].lstrip("#").upper()
    assert weak.font.bold
    decided = ws.cell(row=2, column=col["disposition"])
    assert decided.fill.fgColor.rgb == "FF123456" and decided.font.bold
    assert ws.cell(row=2, column=col["disposition_basis"]).font.bold
    assert ws.cell(row=2, column=col["dispensation"]).font.color.rgb == "FF654321"
    proposed = ws.cell(row=3, column=col["disposition"])
    assert proposed.font.italic and proposed.fill.fill_type is None
    basis = ws.cell(row=3, column=col["disposition_basis"])
    assert basis.font.italic and basis.font.color.rgb == argb(palette.proposed_ink)
    other = ws.cell(row=4, column=col["verdict"])
    assert other.fill.fgColor.rgb == "FF" + palette.verdict_fill["unknown"].lstrip("#").upper()
    odd = write(tmp_path, assets=(asset("x-01", verdict="unrated"),),
                palette=palette)["Inventory"]
    assert odd.cell(row=2, column=col["verdict"]).fill.fgColor.rgb == argb(palette.other_fill)


def test_a_not_applicable_row_that_misses_another_standard_says_so(tmp_path):
    other = replace(PROPOSED, standards_verdict="non-conformant")
    rows = values(write(tmp_path, assets=(other, PROPOSED))["Inventory"])
    i = workbook.COLUMNS.index("dispensation")
    label = dispensation.STATE_LABEL[dispensation.NOT_APPLICABLE]
    assert rows[1][i] == f"{label} {workbook.Wording().dispensation_elsewhere}"
    assert rows[2][i] == label
    renamed = workbook.Wording(dispensation_labels={dispensation.NOT_APPLICABLE: "None"})
    assert values(write(tmp_path, assets=(PROPOSED,), wording=renamed)["Inventory"])[1][i] == (
        "None")
    silent = workbook.Wording(dispensation_elsewhere="")
    assert values(write(tmp_path, assets=(other,), wording=silent)["Inventory"])[1][i] == label


def test_the_row_hook_sees_each_row_before_it_is_written(tmp_path):
    seen = []

    def hook(a, row):
        seen.append(a.name)
        row["effort_group"] = "shared-" + a.name

    rows = values(write(tmp_path, row_hook=hook)["Inventory"])
    assert seen == ["web-01", "web-02", "app-03"]
    assert rows[1][workbook.COLUMNS.index("effort_group")] == "shared-web-01"


# ── control readings ────────────────────────────────────────────────────────


def test_reading_lead_and_cell():
    assert workbook.reading_lead("Settled. More.") == "Settled"
    assert workbook.reading_lead("Open to two readings: the hash") == "Open to two readings"
    long = "y" * 90
    assert workbook.reading_lead(long) == long
    one = [{"control": "7.1.C.01", "commentary": "Settled. A."}]
    assert workbook.reading_cell(one) == "Settled"
    two = one + [{"control": "7.2.C.01", "commentary": "Open: B."}]
    assert workbook.reading_cell(two) == "7.1.C.01: Settled  ·  7.2.C.01: Open"
    same = one + [{"control": "7.2.C.01", "commentary": "Settled. C."}]
    assert workbook.reading_cell(same) == "Settled"
    assert workbook.reading_cell([]) == ""
    assert workbook.reading_cell([{"control": "7.1.C.01", "commentary": ""}]) == ""


def test_each_distinct_reading_is_one_row_with_its_count(tmp_path):
    second = asset("web-03", verdict="weak", citations=["sample_table/dated-cipher",
                                                        "sample_table/dated-hash"],
                   disposition="wave-2", disposition_basis="decided")
    ws = write(tmp_path, assets=(MARKED, second))["Control readings"]
    rows = values(ws)
    assert rows[0] == ("Control", "Reading", "The reading in full", "Assets")
    assert rows[1:] == [
        ("7.1.C.01", "Settled", "Settled. The cipher is not the sample cipher.", 2),
        ("7.2.C.01", "Open to two readings", "Open to two readings: the hash may be in use.",
         1)]
    assert ws.freeze_panes == "A2" and ws.auto_filter.ref == "A1:D3"


# ── the read me ─────────────────────────────────────────────────────────────


def test_the_facts_are_measured_off_the_rows():
    rows = dispensation.payload([MARKED, PROPOSED, PLAIN], BASELINE)["rows"]
    facts = workbook.readme_facts([MARKED, PROPOSED, PLAIN], rows, workbook.COLUMNS,
                                  title="Estate", audience="Technical")
    assert set(facts) == workbook.FACTS
    assert facts["assets"] == 3 and facts["hosts"] == 3 and facts["columns"] == len(workbook.COLUMNS) == 42
    assert (facts["first"], facts["last"]) == ("2030-01-02", "2030-03-05")
    assert facts["span_part"] and not facts["span_whole"]
    assert (facts["fresh"], facts["counted"]) == (2, 3)
    assert facts["marked"] == 1 and facts["audience_lower"] == "technical"
    near = replace(PLAIN, collected_at="2030-02-01")
    facts = workbook.readme_facts([MARKED, near], rows[:2], ())
    assert facts["span_whole"] and not facts["span_part"] and facts["no_title"]
    facts = workbook.readme_facts([MARKED], rows[:1], ())
    assert facts["one_date"] and not facts["span_whole"]


def test_acceptances_and_their_review_dates_are_counted():
    a = asset("a-01", disposition="accept-no-alternative")
    b = asset("a-02", disposition="accept-no-alternative", disposition_review="2030-06-01")
    rows = [{"breaches": []}] * 2
    assert workbook.readme_facts([a, a], rows, ())["all_undated"]
    facts = workbook.readme_facts([a, b], rows, ())
    assert facts["some_dated"] and facts["undated"] == 1 and not facts["all_undated"]


def test_the_read_me_writes_each_paragraph_whose_fact_holds(tmp_path):
    wording = workbook.Wording(read_me=(
        workbook.Paragraph("{title}", "title", "title"),
        workbook.Paragraph("Untitled", "title", "no_title"),
        workbook.Paragraph("Rows", "heading"),
        workbook.Paragraph("{assets} rows, {marked} marked."),
    ))
    ws = write(tmp_path, wording=wording, title="The estate")["Read me"]
    assert [r[0] for r in values(ws)] == ["The estate", "Rows", "3 rows, 1 marked."]
    assert ws["A1"].font.size == 16 and ws["A1"].font.bold
    assert ws["A2"].font.size == 13 and ws["A2"].font.bold
    assert ws["A3"].font.size == 11 and not ws["A3"].font.bold


def test_the_default_wording_is_complete():
    w = workbook.Wording()
    assert set(w.column_meanings) == set(workbook.COLUMNS)
    assert set(w.vocabulary_headings) == set(workbook.VOCABULARIES)
    for p in w.read_me:
        assert p.when is None or p.when in workbook.FACTS
        assert p.style is None or p.style in workbook.STYLES
    facts = dict.fromkeys(workbook.FACTS, 1)
    for p in w.read_me:
        p.text.format_map(facts)


# ── summary and dictionary ──────────────────────────────────────────────────


def test_the_summary_carries_counts_flags_and_every_gap(tmp_path):
    rows = values(write(tmp_path)["Summary"])
    assert rows[:4] == [("Verdict", "Count", None, None, None, None),
                        ("weak", 1, None, None, None, None),
                        ("strong", 1, None, None, None, None),
                        ("unknown", 1, None, None, None, None)]
    assert ("Top flags", "Count", None, None, None, None) in rows
    assert ("weak-cipher", 1, None, None, None, None) in rows
    gaps = [r for r in rows if not r[0] and str(r[1] or "").startswith(("No ", "Two "))]
    assert gaps[0][2:] == ("Rules on the edge are unread.",
                           coverage.IMPACT_LABELS[coverage.CHANGES_CONCLUSION][0],
                           coverage.NATURE_LABELS[coverage.NO_DATA][0],
                           "Export the rule base.")
    assert gaps[1][2:] == (coverage.IMPACT_UNWRITTEN_TEXT,
                           coverage.IMPACT_LABELS[coverage.IMPACT_UNWRITTEN][0],
                           coverage.NATURE_UNSTATED_TEXT, "Not yet stated")
    assert (coverage.LABELS[coverage.NOT_COLLECTED][0],
            coverage.LABELS[coverage.NOT_COLLECTED][1], None, None, None, None) in rows


def test_gap_headings_can_be_reworded(tmp_path):
    wording = workbook.Wording(gap_labels={coverage.NOT_COLLECTED: ("Missing", "Not given.")})
    rows = values(write(tmp_path, wording=wording)["Summary"])
    assert ("Missing", "Not given.", None, None, None, None) in rows
    assert (coverage.LABELS[coverage.COULD_NOT_TEST][0],
            coverage.LABELS[coverage.COULD_NOT_TEST][1], None, None, None, None) in rows


def test_the_dictionary_names_every_column_and_value(tmp_path):
    rows = values(write(tmp_path)["Data dictionary"])
    assert rows[0] == ("Column", "What it holds")
    assert [r[0] for r in rows[1:43]] == [workbook.Wording().header(c)
                                          for c in workbook.COLUMNS]
    headings = [r[0] for r in rows if r[1] == "What the value in that column means"]
    assert headings == [workbook.VOCABULARY_HEADINGS[k] for k in workbook.VOCABULARIES]
    keys = {r[0] for r in rows}
    assert {"weak", "ready", "not-probed", "supported", "no-action"} <= keys
    assert ("evidence_depth" in workbook.VOCABULARIES
            and any(str(r[1]).startswith("Exists. ") for r in rows))


def test_a_retired_track_is_listed_only_while_a_row_carries_it(tmp_path):
    wording = workbook.Wording(track_labels={"now": "Now", "old": "Old track"},
                               retired_tracks=frozenset({"old"}))
    keys = [r[0] for r in values(write(tmp_path, wording=wording)["Data dictionary"])]
    assert "now" in keys and "old" not in keys
    held = replace(PLAIN, disposition="old")
    keys = [r[0] for r in values(write(tmp_path, assets=(held,),
                                       wording=wording)["Data dictionary"])]
    assert "old" in keys


# ── wording and hooks ───────────────────────────────────────────────────────


def test_every_label_follows_the_wording(tmp_path):
    wording = workbook.Wording(
        headers={"verdict": "Grade"}, readings_sheet="Readings",
        readings_header=("C", "R", "F", "N"), dictionary_header=("Col", "Holds"),
        values_header="Means", vocabulary_headings={"verdict": "Grades"},
        summary_verdicts=("G", "N"), summary_flags=("F", "N"),
        closure_unstated="Open")
    wb = write(tmp_path, wording=wording)
    assert values(wb["Inventory"])[0][workbook.COLUMNS.index("verdict")] == "Grade"
    assert values(wb["Readings"])[0] == ("C", "R", "F", "N")
    dictionary = values(wb["Data dictionary"])
    assert dictionary[0] == ("Col", "Holds")
    assert ("Grades", "Means") in dictionary and ("Evidence depth", "Means") in dictionary
    summary = values(wb["Summary"])
    assert summary[0][:2] == ("G", "N") and any(r[5] == "Open" for r in summary)


def test_cell_text_reaches_every_text_cell_of_every_sheet(tmp_path):
    wb = write(tmp_path, wording=workbook.Wording(cell_text=str.upper), title="Estate")
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            for v in row:
                if isinstance(v, str):
                    assert v == v.upper(), (ws.title, v)
    assert wb.sheetnames[0] == "Read me"


def test_after_write_runs_on_the_saved_file(tmp_path):
    seen = []
    path = workbook.write(tmp_path / "estate.xlsx", [PLAIN], {}, baseline=BASELINE,
                          after_write=lambda p: seen.append((p, p.stat().st_size > 0)))
    assert seen == [(path, True)]


def test_an_empty_observation_still_writes(tmp_path):
    wb = write(tmp_path, assets=(), summary={})
    assert values(wb["Inventory"])[0][0] == "Data State"
    assert wb["Inventory"].max_row == 1


def test_column_widths_follow_the_layout(tmp_path):
    layout = workbook.Layout(inventory={"host": 33}, default_width=9, read_me=80,
                             readings=(1, 2, 3, 4), summary=(5, 6, 7, 8, 9, 10),
                             dictionary=(11, 12))
    wb = write(tmp_path, layout=layout)
    inv = wb["Inventory"]
    assert inv.column_dimensions["E"].width == 33 and inv.column_dimensions["A"].width == 9
    assert wb["Read me"].column_dimensions["A"].width == 80
    assert [wb["Control readings"].column_dimensions[c].width for c in "ABCD"] == [1, 2, 3, 4]
    assert [wb["Summary"].column_dimensions[c].width for c in "ABCDEF"] == [5, 6, 7, 8, 9, 10]
    assert [wb["Data dictionary"].column_dimensions[c].width for c in "AB"] == [11, 12]


# ── why a verdict is below acceptable ───────────────────────────────────────


def test_a_weak_row_says_why_and_what_would_change_it(tmp_path):
    weak = asset("web-04", verdict="weak", flags=["drive-unencrypted"], data_state="at-rest")
    ws = write(tmp_path, assets=(weak, PROPOSED, PLAIN))["Inventory"]
    at = {c: i for i, c in enumerate(workbook.COLUMNS)}
    assert at["verdict_reason"] == at["verdict"] + 1 and at["verdict_change"] == at["verdict"] + 2
    first, *others = values(ws)[1:]
    assert first[at["verdict_reason"]].startswith("The drive is not encrypted.")
    assert first[at["verdict_change"]].startswith("Turn on drive encryption")
    for row in others:
        assert not row[at["verdict_reason"]] and not row[at["verdict_change"]]
