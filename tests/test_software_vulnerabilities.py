"""A vulnerability export joined to an extract of the exploited-vulnerabilities catalogue.

Every machine, product, identifier, score and date is invented.
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from takestock import cli, config, software_census
from takestock import software_vulnerabilities as sv
from takestock.readers import software_support
from takestock.software_census_readers import (
    VULNERABILITY_HEADINGS,
    CensusError,
    Said,
    VulnerabilityExport,
)

DATED, AS_OF, DOWNLOADED = "2031-05-20", "2031-06-15", "2031-06-16"
FIELDS = ("machine", "os", "os_build", "status", "cve", "severity", "score", "exploit", "kev",
          "kev_due", "product", "versions", "created")
ROWS = [
    ("ash", "Example Linux 5", "", "open", "CVE-2099-73101", "HIGH", "8.1", "Seen in attacks", "true",
     "2031-06-01", "teasel", "teasel 1.2-3", "2031-05-02"),
    ("elm", "Example Linux 5", "", "open", "CVE-2099-73101", "HIGH", "8.4", "", "true",
     "2031-06-01", "burr", "burr 7, burr 8", "2031-05-03"),
    ("elm", "Example Linux 5", "", "closed", "CVE-2099-73202", "LOW", "", "", "false", "", "teasel",
     "teasel 1.2-3", "2031-01-01"),
    ("fir", "Lantern OS", "9.1", "Open", "cve-2099-73202", "CRITICAL", "9.0", "", "", "", "teasel",
     "teasel 1.2-3", "2031-05-04"),
    ("fir", "Lantern OS", "9.1", "open", "CVE-2099-73303", "LOW", "0.0", "", "false", "", "sorrel", "",
     "2031-05-04"),
]
ENTRIES = [
    # The catalogue files the first under a product the export names for another defect.
    {"cveID": "CVE-2099-73101", "vendorProject": "Orrery", "product": "sorrel",
     "vulnerabilityName": "Orrery sorrel flaw", "dateAdded": "2031-05-11", "dueDate": "2031-06-01",
     "knownRansomwareCampaignUse": "Known", "notes": "not kept"},
    {"cveID": "CVE-2099-73303", "vendorProject": "Fernway", "product": "sorrel",
     "vulnerabilityName": "Fernway sorrel flaw", "dateAdded": "2031-05-29", "dueDate": "2031-06-19",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2098-0001", "vendorProject": "Elsewhere", "product": "other",
     "vulnerabilityName": "in no export", "dateAdded": "2030-01-01", "dueDate": "2030-01-22",
     "knownRansomwareCampaignUse": "Unknown"}]


#: A lifecycle line for something no export here names.
OTHER_LINE = {"id": "other", "match": [{"kind": "os", "product": "Elsewhere OS"}], "variants": [
    {"name": "Elsewhere OS", "source": "f", "after": "end-of-life",
     "phases": [{"band": "supported", "until": "2040-01-01"}]}]}


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path):
    for name in ("inbox", "targets"):
        (tmp_path / name).mkdir()
    config.set_workspace(tmp_path)


def export(tmp_path: Path, rows: list[tuple] = ROWS, drop: str = "", **block: Any) -> dict[str, Any]:
    keep = [i for i, f in enumerate(FIELDS) if f != drop]
    with (tmp_path / "inbox" / "defects.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([VULNERABILITY_HEADINGS[FIELDS[i]] for i in keep])
        w.writerows([[r[i] for i in keep] for r in rows])
    return {"export": "inbox/defects.csv", "dated": DATED, "as_of": AS_OF,
            "exploit_in_use": ["seen in"], "kev_extract": "extract.json", "products_output": "p.csv",
            "kev_output": "k.csv", **block}


def scan(block: dict[str, Any]) -> tuple[dict, dict, list[tuple[str, str]]]:
    said = Said("vulnerabilities")
    products, defects = sv.scan(VulnerabilityExport(block), said)
    return products, defects, said.lines


def changed(row: tuple, **values: str) -> tuple:
    return tuple(values.get(f, v) for f, v in zip(FIELDS, row, strict=True))


def catalogue(tmp_path: Path, **more: Any) -> Path:
    path = tmp_path / "catalogue.json"
    path.write_text(json.dumps({"catalogVersion": "2031.05.30", "dateReleased": "2031-05-30T00:00:00Z",
                                "count": len(ENTRIES), "vulnerabilities": ENTRIES, **more}))
    return path


def manifest(tmp_path: Path, block: dict[str, Any]) -> Path:
    path = tmp_path / "targets" / "fair.software-census.yaml"
    path.write_text(yaml.safe_dump({"output": "fair.csv", "vulnerabilities": block}))
    return path


def written(tmp_path: Path, name: str) -> list[dict[str, str]]:
    with (tmp_path / "targets" / name).open(newline="") as fh:
        return list(csv.DictReader(fh))


# ── the export ──

def test_only_open_rows_count_against_a_product_and_version(tmp_path):
    products, defects, said = scan(export(tmp_path))
    assert not said
    assert {k: (sorted(p.hosts), sorted(p.defects)) for k, p in products.items()} == {
        ("teasel", "1.2-3"): (["ash", "fir"], ["CVE-2099-73101", "CVE-2099-73202"]),
        ("burr", "7"): (["elm"], ["CVE-2099-73101"]), ("burr", "8"): (["elm"], ["CVE-2099-73101"]),
        ("sorrel", ""): (["fir"], ["CVE-2099-73303"])}
    teasel = products["teasel", "1.2-3"]
    assert (teasel.worst.severity, teasel.worst.score, teasel.in_use) == (
        "CRITICAL", 9.0, {"CVE-2099-73101"})
    assert (defects["CVE-2099-73202"].open, defects["CVE-2099-73202"].closed) == ({"fir"}, {"elm"})
    # A score of nought is a score.
    assert products["sorrel", ""].worst.score == 0.0


def test_spellings_that_differ_by_case_are_one_product(tmp_path):
    rows = [ROWS[0], changed(ROWS[4], machine="oak", product="Teasel", versions="TEASEL 1.2-3")]
    products, defects, _ = scan(export(tmp_path, rows))
    [p] = products.values()
    assert (p.product, p.version, p.hosts) == ("teasel", "1.2-3", {"ash", "oak"})
    assert p.defects == {"CVE-2099-73101", "CVE-2099-73303"}
    assert defects["CVE-2099-73303"].products == {"Teasel"}


@pytest.mark.parametrize(("cell", "ids", "what"), [
    ("CVE-2099-73101, cve-2099-73202", ["CVE-2099-73101", "CVE-2099-73202"], []),
    ("CVE-2099-73101;CVE-2099-73202", ["CVE-2099-73101", "CVE-2099-73202"], []),
    ("CVE-2099-73101 (see advisory)", ["CVE-2099-73101"], ["gap"]), ("EX-7", ["EX-7"], ["note"]),
    # The same number, its parts joined in other ways.
    ("CVE 2099 73101", ["CVE-2099-73101"], []), ("cve_2099_73101", ["CVE-2099-73101"], []),
    ("CVE:2099-73101", ["CVE-2099-73101"], []), ("CVE\u20112099\u201173101", ["CVE-2099-73101"], []),
    ("CVE 2099 73101 CVE_2099_73202", ["CVE-2099-73101", "CVE-2099-73202"], []),
    # What could be one, and cannot be told for certain.
    ("2099-73101", ["2099-73101"], ["gap"]), ("CVE-2099-73", ["CVE-2099-73"], ["gap"]),
    ("CVE209973101", ["CVE209973101"], ["gap"]),
    *((c, [c.upper()], ["gap"]) for c in (
        "(2099-73101)", "[2099-73101]", "2099-73101.", "2099-73101 (advisory)", "ID 2099-73101",
        "2099-73101 2099-73202", "2099-73101 and 2099-73202")),
    ("2099-73101\n2099-73202", ["2099-73101 2099-73202"], ["gap"]),
    # Another publisher's numbering, and a date.
    ("EXSA-2099:73101", ["EXSA-2099:73101"], ["note"]),
    ("EXSA-2099-73101", ["EXSA-2099-73101"], ["note"]), ("2031-05-20", ["2031-05-20"], ["note"])])
def test_a_cell_of_several_identifiers_counts_for_each(tmp_path, cell, ids, what):
    products, defects, said = scan(export(tmp_path, [changed(ROWS[0], cve=cell)]))
    assert list(defects) == ids and [w for w, _ in said] == what
    assert products["teasel", "1.2-3"].defects == set(ids) == products["teasel", "1.2-3"].in_use


def test_a_machine_nobody_knows_is_not_one(tmp_path):
    products, _, said = scan(export(tmp_path, [*ROWS, changed(ROWS[0], machine="Unknown")]))
    assert products["teasel", "1.2-3"].hosts == {"ash", "fir"} and len(said) == 1


def test_a_status_the_settings_do_not_name_is_neither_open_nor_closed(tmp_path):
    rows = [*ROWS, changed(ROWS[0], machine="yew", status="reopened")]
    products, defects, said = scan(export(tmp_path, rows))
    assert "yew" not in products["teasel", "1.2-3"].hosts | defects["CVE-2099-73101"].closed
    assert len(said) == 1 and "1 cell under status" in said[0][1]
    products, _, said = scan(export(tmp_path, rows, open_statuses=["open", "reopened"]))
    assert "yew" in products["teasel", "1.2-3"].hosts and not said


@pytest.mark.parametrize("field", ["machine", "status", "cve", "product", "kev"])
def test_an_export_without_a_column_the_answer_rests_on_is_refused(tmp_path, field):
    with pytest.raises(CensusError, match=rf"defects\.csv has no {VULNERABILITY_HEADINGS[field]}"):
        scan(export(tmp_path, drop=field))


@pytest.mark.parametrize("field", ["versions", "severity", "score", "exploit", "kev_due"])
def test_an_export_without_another_column_is_read_and_said(tmp_path, field):
    _, _, said = scan(export(tmp_path, drop=field))
    assert [what for what, _ in said] == ["gap"] and VULNERABILITY_HEADINGS[field] in said[0][1]
    # Named in the manifest, the same column is one that has to be there.
    with pytest.raises(CensusError, match="which the manifest names"):
        scan(export(tmp_path, drop=field, columns={field: VULNERABILITY_HEADINGS[field]}))


def test_blank_and_unreadable_cells_are_counted(tmp_path):
    _, defects, said = scan(export(tmp_path, [
        *ROWS, changed(ROWS[0], machine=""), changed(ROWS[0], cve=""),
        changed(ROWS[0], product="", machine="yew"), changed(ROWS[0], severity="dire", score="high")]))
    text = " ".join(t for _, t in said)
    for part in ("1 row with nothing under host_info.hostname", "1 row with nothing under cve.id",
                 "1 cell under cve.severity", "1 cell under cve.base_score",
                 "open rows that name no product, whose defect is in no product's count: 1"):
        assert part in text
    assert "yew" in defects["CVE-2099-73101"].open and "" not in defects["CVE-2099-73101"].open


# ── the catalogue ──

def test_the_extract_holds_the_exports_identifiers_and_says_which_copy_it_was_cut_from(tmp_path):
    copy = catalogue(tmp_path)
    got = sv.extract(copy, ["CVE-2099-73101", "CVE-2099-73202"], sv.CATALOGUE_URL, DOWNLOADED)
    assert [e["cveID"] for e in got["vulnerabilities"]] == ["CVE-2099-73101"]
    assert set(got["vulnerabilities"][0]) == set(sv.CATALOGUE_FIELDS)
    assert got["copy_sha256"] == hashlib.sha256(copy.read_bytes()).hexdigest()
    assert (got["copy_count"], got["matched_count"], got["identifiers_count"], got["downloaded"],
            got["catalogVersion"]) == (3, 1, 2, DOWNLOADED, "2031.05.30")


@pytest.mark.parametrize(("more", "message"), [
    ({"count": 900}, "says it holds 900 entries, and it holds 3"), ({"vulnerabilities": []}, "no list of"),
    ({"vulnerabilities": [{"id": "CVE-2099-73101"}]}, "each have a `cveID`")])
def test_a_catalogue_that_is_not_whole_is_refused(tmp_path, more, message):
    with pytest.raises(CensusError, match=message):
        sv.extract(catalogue(tmp_path, **more), [], "", DOWNLOADED)


def test_an_extract_made_for_other_identifiers_is_said_to_be(tmp_path):
    path = manifest(tmp_path, export(tmp_path))
    with pytest.raises(CensusError, match=r"extract\.json was not found"):
        sv.run(path)
    [said] = sv.run(path, catalogue=catalogue(tmp_path), downloaded=DOWNLOADED).said
    assert not said.lines
    assert not sv.run(path).said[0].lines
    # A copy older than the day the join is read on cannot hold what was listed in between.
    older = sv.run(path, catalogue=catalogue(tmp_path), downloaded="2031-06-14").said[0].lines
    assert [w for w, _ in older] == ["gap"] and "was downloaded on 2031-06-14, before" in older[0][1]
    sv.run(path, catalogue=catalogue(tmp_path), downloaded=DOWNLOADED)
    export(tmp_path, [*ROWS, changed(ROWS[0], cve="CVE-2099-73404")])
    [(what, text)] = sv.run(path).said[0].lines
    assert what == "gap" and "made for other identifiers than the export now names" in text
    extract = tmp_path / "targets" / "extract.json"
    doc = json.loads(extract.read_text())
    extract.write_text(json.dumps({k: v for k, v in doc.items() if k != "identifiers_sha256"}))
    assert "does not say which identifiers" in sv.run(path).said[0].lines[0][1]
    extract.write_text(json.dumps({**doc, "vulnerabilities": doc["vulnerabilities"][:1]}))
    with pytest.raises(CensusError, match="says it holds 2 entries, and it holds 1"):
        sv.run(path)


# ── the join ──

def joined(tmp_path: Path, rows: list[tuple] = ROWS, **block: Any) -> tuple[dict, dict]:
    sv.run(manifest(tmp_path, export(tmp_path, rows, **block)), catalogue=catalogue(tmp_path),
           downloaded=DOWNLOADED)
    return ({(r["product"], r["version"]): r for r in written(tmp_path, "p.csv")},
            {r["cve"]: r for r in written(tmp_path, "k.csv")})


def test_the_join_is_on_the_identifier_and_never_on_a_product(tmp_path):
    products, kev = joined(tmp_path)
    detail = "CVE-2099-73101 (added 2031-05-11, due 2031-06-01)"
    assert products["teasel", "1.2-3"]["kev_detail"] == detail == products["burr", "7"]["kev_detail"]
    # The catalogue names sorrel for it; the export's sorrel rows gain only their own defect.
    assert products["sorrel", ""]["kev_detail"] == "CVE-2099-73303 (added 2031-05-29, due 2031-06-19)"
    row = kev["CVE-2099-73101"]
    assert (row["export_products"], row["catalogue_vendor"], row["catalogue_product"]) == (
        "burr; teasel", "Orrery", "sorrel")
    assert (row["sources_agree"], row["hosts_open"], row["hosts_closed"]) == ("yes", "2", "0")
    assert (row["past_due_on_export_date"], row["past_due_on_as_of"]) == ("no", "yes")
    assert set(kev) == {"CVE-2099-73101", "CVE-2099-73303"}


def test_where_the_two_sources_differ_the_row_says_how(tmp_path):
    rows = [changed(ROWS[0], kev_due="2031-06-08"), *ROWS[1:],
            changed(ROWS[4], cve="CVE-2099-73505", kev="true")]
    _, kev = joined(tmp_path, rows)
    assert kev["CVE-2099-73101"]["sources_agree"] == (
        "no: due dates differ: catalogue 2031-06-01, export 2031-06-01/2031-06-08")
    assert kev["CVE-2099-73303"]["sources_agree"] == (
        "no: the catalogue lists it and the export does not flag it")
    assert kev["CVE-2099-73505"]["catalogue_listed"] == "no"
    assert "extract does not list it" in kev["CVE-2099-73505"]["sources_agree"]


def test_a_flag_in_words_nobody_gave_is_not_read_and_never_no(tmp_path):
    rows = [changed(r, kev="Listed" if r[4] == "CVE-2099-73303" else r[8]) for r in ROWS]
    _, kev = joined(tmp_path, rows)
    row = kev["CVE-2099-73303"]
    assert (row["export_flags_kev"], row["sources_agree"]) == (
        "not read", "not compared: the export's flag was not read")
    [gap] = written(tmp_path, "p-gaps.csv")
    assert "1 cell under cve.cisa_info.is_cisa_kev" in gap["said"]
    _, kev = joined(tmp_path, rows, kev_true=["true", "listed"])
    assert kev["CVE-2099-73303"]["export_flags_kev"] == "yes"


def test_one_flag_that_could_not_be_read_leaves_no_no(tmp_path):
    rows = [*ROWS[:4], changed(ROWS[4], kev=""), changed(ROWS[4], machine="oak", kev="Listed")]
    assert joined(tmp_path, rows)[1]["CVE-2099-73303"]["export_flags_kev"] == "not read"
    rows.append(changed(ROWS[4], machine="yew", kev="true"))
    assert joined(tmp_path, rows)[1]["CVE-2099-73303"]["export_flags_kev"] == "yes"


def test_a_refused_join_leaves_the_extract_as_it_was(tmp_path):
    joined(tmp_path)
    extract = tmp_path / "targets" / "extract.json"
    before = extract.read_bytes()
    path = manifest(tmp_path, export(tmp_path, [
        *ROWS, changed(ROWS[0], product="job password=" + "x" * 12, versions="")]))
    with pytest.raises(CensusError, match="shaped like a credential"):
        sv.run(path, catalogue=catalogue(tmp_path), downloaded="2031-07-01")
    assert extract.read_bytes() == before


def test_words_that_are_not_words_are_refused_and_true_is_one(tmp_path):
    assert joined(tmp_path, kev_true=True)[1]["CVE-2099-73101"]["export_flags_kev"] == "yes"
    for bad in ([""], {"yes": 1}):
        with pytest.raises(CensusError, match="kev_true must be a word"):
            scan(export(tmp_path, kev_true=bad))


# ── what the register's reader makes of both commands' files ──

def register(tmp_path: Path, rows: list[tuple] = ROWS, entries: list[dict] = ENTRIES,
             lines: list[dict] | None = None) -> tuple[dict[str, dict], list]:
    """The releases ``software_support`` writes from a real census and a real join of one export."""
    line = {"id": "lantern", "match": [{"kind": "os", "product": "Lantern OS"}], "variants": [
        {"name": "Lantern OS", "source": "f", "after": "end-of-support",
         "phases": [{"band": "supported", "until": "2031-04-30"}]}]}
    table = {"sources": {"f": {"url": "https://fernway.example.org/support", "read": DATED}},
             "lines": [line] if lines is None else lines}
    (tmp_path / "lines.yaml").write_text(yaml.safe_dump(table))
    path = tmp_path / "targets" / "fair.software-census.yaml"
    path.write_text(yaml.safe_dump({
        "output": "fair.csv", "sources": [{"id": "defects", "reader": "vulnerabilities"}],
        # Kinds no row here has, so that the support file holds graded rows alone.
        "support": {"as_of": AS_OF, "output": "s.csv", "lifecycle": "lines.yaml",
                    "unmatched_kinds": ["hypervisor"]},
        "vulnerabilities": export(tmp_path, rows)}))
    copy = catalogue(tmp_path, vulnerabilities=entries, count=len(entries))
    assert cli.main(["census", str(path)]) == 0
    assert cli.main(["vulnerabilities", str(path), "--catalogue", str(copy),
                     "--downloaded", DOWNLOADED]) == 0
    found, gaps = software_support.collect({"_path": str(tmp_path / "targets" / "fair.yaml")}, table)
    return ({r.name: r.extra["software_release"] for r in found if "software_release" in r.extra}, gaps)


def test_releases_carry_both_commands_answers(tmp_path):
    releases, gaps = register(tmp_path)
    assert not gaps
    assert {n: (r["exploited"] or {}).get("identifiers") for n, r in releases.items()} == {
        "Lantern OS": None, "teasel 1.2-3": ["CVE-2099-73101"], "burr 7": ["CVE-2099-73101"],
        "burr 8": ["CVE-2099-73101"], "sorrel": ["CVE-2099-73303"]}
    [covered] = releases["teasel 1.2-3"]["covered"]
    assert [(p["count"], p["unit"]) for p in covered["populations"]] == [(2, "hosts")]
    assert releases["Lantern OS"]["support"]["band"] == "end-of-support"


def test_a_defect_reaches_the_register_through_a_second_spelling_and_an_unknown_version(tmp_path):
    rows = [ROWS[0], changed(ROWS[4], machine="oak", cve="CVE-2099-73909", product="Teasel",
                             versions="Teasel 1.2-3"),
            changed(ROWS[1], versions="burr unknown")]
    releases, gaps = register(tmp_path, rows)
    assert not gaps and set(releases) == {"Lantern OS", "teasel 1.2-3", "burr"}
    assert [(p["count"], p["unit"]) for p in releases["burr"]["covered"][0]["populations"]] == [
        (1, "hosts")]


def test_a_defect_survives_a_support_file_with_no_rows(tmp_path):
    releases, gaps = register(tmp_path, lines=[{**OTHER_LINE}])
    assert releases["teasel 1.2-3"]["exploited"]["identifiers"] == ["CVE-2099-73101"]
    assert len(gaps) == 1 and "support file has no rows" in str(gaps[0])


def test_a_catalogue_entry_with_no_due_date_still_names_its_defect(tmp_path):
    entries = [{**ENTRIES[0], "dueDate": None}, *ENTRIES[1:]]
    releases, _ = register(tmp_path, entries=entries)
    got = releases["teasel 1.2-3"]["exploited"]
    assert (got["identifiers"], got["past_due_at_export"]) == (["CVE-2099-73101"], 0)
    [gap] = written(tmp_path, "p-gaps.csv")
    assert "gives CVE-2099-73101 no date added or no due date" in gap["said"]


def test_a_gap_names_only_so_many_identifiers(tmp_path):
    rows = [changed(ROWS[0], cve=f"CVE-2099-{73101 + n}") for n in range(8)]
    entries = [{**ENTRIES[0], "cveID": r[4], "dueDate": ""} for r in rows]
    register(tmp_path, rows, entries)
    [gap] = written(tmp_path, "p-gaps.csv")
    assert gap["said"].count("CVE-") == 5 and "and 3 more no date added" in gap["said"]


def test_an_exploit_status_nobody_explained_is_a_blank_and_not_a_nought(tmp_path):
    products, _ = joined(tmp_path)
    assert products["teasel", "1.2-3"]["cves_labelled_exploited"] == "1"
    assert products["burr", "7"]["cves_labelled_exploited"] == "0"
    products, _ = joined(tmp_path, exploit_in_use=[])
    assert {p["cves_labelled_exploited"] for p in products.values()} == {""}
    assert [r["what"] for r in written(tmp_path, "p-gaps.csv")] == ["note"]


# ── the census of the same export, and the command ──

def test_the_census_reads_the_same_export_by_the_same_columns(tmp_path):
    rows, said = software_census.build({
        "sources": [{"id": "defects", "reader": "vulnerabilities"}], "vulnerabilities": export(tmp_path)})
    assert not said[0].lines
    assert {(r["kind"], r["product"], r["version"], r["population"], r["version_state"], r["source_date"])
            for r in software_census.census_records(rows)} == {
        ("os", "Example Linux 5", "", 2, "in-name", DATED), ("os", "Lantern OS", "9.1", 1, "exact", DATED),
        ("application", "teasel", "1.2-3", 2, "exact", DATED),
        ("application", "burr", "7", 1, "exact", DATED), ("application", "burr", "8", 1, "exact", DATED),
        ("application", "sorrel", "", 1, "absent", DATED)}
    with pytest.raises(CensusError, match="give no `path:` here"):
        software_census.build({"sources": [{"id": "d", "reader": "vulnerabilities", "path": "x"}],
                               "vulnerabilities": export(tmp_path)})
    with pytest.raises(CensusError, match="needs an `export:`"):
        software_census.build({"sources": [{"id": "d", "reader": "vulnerabilities"}]})


def test_the_command_makes_the_extract_and_then_needs_no_catalogue(tmp_path, capsys):
    path = str(manifest(tmp_path, export(tmp_path)))
    assert cli.main(["vulnerabilities", path, "--catalogue", str(catalogue(tmp_path))]) == 2
    assert "given together" in capsys.readouterr().err
    assert cli.main(["vulnerabilities", path, "--catalogue", str(catalogue(tmp_path)),
                     "--downloaded", DOWNLOADED]) == 0
    first = (tmp_path / "targets" / "k.csv").read_bytes()
    (tmp_path / "catalogue.json").unlink()
    assert cli.main(["vulnerabilities", path]) == 0
    assert (tmp_path / "targets" / "k.csv").read_bytes() == first
    assert "3 identifiers, 4 products and versions with one open, 2 identifiers in the catalogue" in (
        capsys.readouterr().out)


@pytest.mark.parametrize(("block", "message"), [
    ({"as_of": None}, "as_of must be a date"), ({"dated": "soon"}, "dated must be a date"),
    ({"columns": {"host": "Host"}}, "unknown key host"), ({"kev_extract": "x.csv"}, "must end .json"),
    ({"closed_statuses": ["open"]}, "open cannot be both"), ({"status": "open"}, "unknown key status")])
def test_a_block_that_is_not_right_is_refused(tmp_path, block, message):
    with pytest.raises(CensusError, match=message):
        sv.run(manifest(tmp_path, export(tmp_path, **block)))
