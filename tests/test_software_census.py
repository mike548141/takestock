"""The software census: what each reader takes from an export, and what a build writes.

Every export is composed in the test that reads it. Every machine, product,
publisher, version and date is invented.
"""

from __future__ import annotations

import csv
import json
import re
import zipfile
from pathlib import Path
from typing import Any

import openpyxl  # type: ignore[import-untyped]
import pytest
import yaml

from takestock import cli, config, obsarchive, software_census, software_census_readers
from takestock.readers import software_support, vsphere_lists
from takestock.software_census_readers import CensusError, Said, day, publisher, stated_versions

DATED = "2031-05-20"


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path):
    for name in ("inbox", "targets"):
        (tmp_path / name).mkdir()
    config.set_workspace(tmp_path)


def table(path: Path, *rows: list[Any], encoding: str = "utf-8") -> Path:
    with path.open("w", newline="", encoding=encoding) as fh:
        csv.writer(fh).writerows(rows)
    return path


def built(*sources: dict[str, Any], **manifest: Any) -> tuple[list[dict], list[tuple[str, str]]]:
    """The census rows of a manifest, and what was said, as (what, text)."""
    rows, said = software_census.build({"sources": list(sources), **manifest})
    return software_census.census_records(rows), [line for s in said for line in s.lines]


def only_row(rows: list[dict], **has: Any) -> dict:
    [row] = [r for r in rows if all(r[k] == v for k, v in has.items())]
    return row


KIOSKS = [["Kiosk", "System", "System release", "Image", "Image level", "Image maker", "Set up",
           "Last heard"],
          ["K-1", "Lantern OS 9", "", "Lobby shell", "6.2", "Fernway Ltd.", "2029-08-01",
           "2031-05-01T04:00:00Z"],
          ["k-1", "Lantern OS 9", "", "lobby  shell", "6.2", "Fernway", "2029-07-14", "2031-05-02"],
          ["K-2", "Lantern OS 9", "", "Lobby shell", "6.3", "Fernway", "2030-01-09", "2030-11-30"],
          ["K-3", "Tidewater", "12b", "Lobby shell", "n/a", "Fernway", "", ""],
          ["K-4", "Tidewater", "12b", "Till shell", "1.0", "", "", "2031-05-19"]]


def kiosks(tmp_path: Path, rows: list[list[Any]] = KIOSKS, **changed: Any) -> dict[str, Any]:
    table(tmp_path / "inbox" / "kiosks.csv", *rows)
    return {"id": "kiosks", "reader": "table", "path": "inbox/kiosks.csv", "dated": DATED,
            "unit": "kiosks", "member": "Kiosk", "first_seen": "Set up", "last_seen": "Last heard",
            "software": [{"kind": "os", "product": "System", "version": "System release"},
                         {"kind": "application", "product": "Image", "version": "Image level",
                          "vendor": "Image maker"}], **changed}


# ── a table ──

def test_a_table_counts_members_and_names_what_it_does_not_know(tmp_path):
    rows, said = built(kiosks(tmp_path))
    assert not said
    first = only_row(rows, product="Lobby shell", version="6.2")
    assert (first["population"], first["population_unit"], first["source_lines"]) == (1, "kiosks", 2)
    assert (first["vendor"], first["first_seen"], first["last_seen"]) == (
        "Fernway", "2029-07-14", "2031-05-02")
    assert first["seen_within_90_days"] == 1 and first["version_state"] == "exact"
    assert only_row(rows, version="6.3")["seen_within_90_days"] == 0
    unknown = only_row(rows, product="Lobby shell", version="")
    assert (unknown["version_state"], unknown["population"], unknown["seen_within_90_days"]) == (
        "absent", 1, "")
    assert only_row(rows, product="Lantern OS 9")["version_state"] == "in-name"
    assert only_row(rows, product="Tidewater")["version"] == "12b"


def test_with_no_date_for_the_source_nothing_is_said_to_be_recent(tmp_path):
    rows, _ = built(kiosks(tmp_path, dated=None))
    assert {r["seen_within_90_days"] for r in rows} == {""} and {r["source_date"] for r in rows} == {""}


@pytest.mark.parametrize("heading", KIOSKS[0])
def test_a_table_without_a_column_the_manifest_names_is_refused(tmp_path, heading):
    changed = [["Renamed" if h == heading else h for h in KIOSKS[0]], *KIOSKS[1:]]
    with pytest.raises(CensusError, match=rf"kiosks\.csv has no {heading}\b"):
        built(kiosks(tmp_path, changed))


def test_one_of_two_headings_tried_in_order_cannot_go_missing_quietly(tmp_path):
    source = kiosks(tmp_path, member=["Asset", "Kiosk"])
    with pytest.raises(CensusError, match="no Asset column, which the manifest names"):
        built(source)
    table(tmp_path / "inbox" / "kiosks.csv", [*KIOSKS[0], "Asset"], [*KIOSKS[1], "A-7"],
          [*KIOSKS[3], ""])
    rows, _ = built(source)
    assert only_row(rows, product="Lantern OS 9")["population"] == 2


@pytest.mark.parametrize("damage", ["absent", "empty", "headings only", "utf-16", "no product"])
def test_a_table_that_cannot_be_used_is_refused_by_name(tmp_path, damage):
    source, path = kiosks(tmp_path), tmp_path / "inbox" / "kiosks.csv"
    if damage == "absent":
        path.unlink()
    elif damage == "empty":
        path.write_text("")
    elif damage == "headings only":
        table(path, KIOSKS[0])
    elif damage == "utf-16":
        table(path, *KIOSKS, encoding="utf-16")
    else:
        table(path, KIOSKS[0], *[[r[0], "", *r[2:]] for r in KIOSKS[1:]])
    with pytest.raises(CensusError, match=r"kiosks\.csv"):
        built(source)


def test_a_file_cut_part_way_is_read_and_said_to_be_short(tmp_path):
    source, path = kiosks(tmp_path), tmp_path / "inbox" / "kiosks.csv"
    text = path.read_text()
    path.write_text(text[:text.rindex(",Till")])
    _, said = built(source)
    assert [what for what, _ in said] == ["gap"] and "stops short" in said[0][1]


def test_rows_with_a_blank_are_counted_and_never_become_a_member(tmp_path):
    rows, said = built(kiosks(tmp_path, [*KIOSKS, ["", "Tidewater", "12b", "", "", "", "", ""],
                                         ["K-5", "unknown", "", "Till shell", "1.0", "", "", ""]]))
    assert only_row(rows, product="Tidewater")["population"] == 2
    assert only_row(rows, product="Tidewater")["source_lines"] == 3
    assert set(said) == {
        ("gap", "kiosks.csv: rows with no application named under Image, so none is read from "
                "them: 1"),
        ("gap", "kiosks.csv: rows with no os named under System, so none is read from them: 1"),
        ("gap", "kiosks.csv: rows that name nothing under Kiosk, whose software is listed and is in no "
                "population: 1")}


@pytest.mark.parametrize("word", ["n/a", "Unknown", "--", " none "])
def test_a_word_for_unknown_is_not_a_member(tmp_path, word):
    rows, said = built(kiosks(tmp_path, [*KIOSKS, [word, "Tidewater", "12b", "Till shell", "1.0", "",
                                                   "", ""]]))
    assert only_row(rows, product="Tidewater")["population"] == 2
    assert [text for what, text in said if what == "gap"] == [
        "kiosks.csv: rows that name nothing under Kiosk, whose software is listed and is in no "
        "population: 1"]


def test_a_date_that_cannot_be_read_is_said(tmp_path):
    late = [*KIOSKS[4][:7], "last Tuesday"]
    rows, said = built(kiosks(tmp_path, [*KIOSKS[:4], late, KIOSKS[5]]))
    [(what, text)] = said
    assert what == "gap" and "1 cell under Last heard" in text and len(rows) == 6


def test_when_unless_and_given_choose_rows_and_count_the_rest(tmp_path):
    path = table(tmp_path / "inbox" / "apps.csv", ["Title", "Type", "Edition", "Board", "On"],
                 ["Quill", "Add-on (browser)", "", "", "n1"], ["Quill", "Program", "Pro", "B4", "n1"],
                 ["Sorrel", "Program", "", "", "n2"])
    rows, said = built({
        "id": "apps", "reader": "table", "path": str(path), "unit": "notebooks", "member": "On",
        "software": [
            {"kind": "browser_extension", "product": "Title", "when": {"Type": "add-on"}},
            {"kind": "application", "product": "Title", "edition": "Edition",
             "unless": {"Type": "ADD-ON"}},
            {"kind": "firmware", "name": "Mainboard", "maker": "Orrery GmbH", "version": "Board",
             "given": "Board"}]})
    assert {(r["kind"], r["product"], r["vendor"], r["version"]) for r in rows} == {
        ("browser_extension", "Quill", "", ""), ("application", "Quill (Pro)", "", ""),
        ("application", "Sorrel", "", ""), ("firmware", "Mainboard", "Orrery GmbH", "B4")}
    assert {(what, text.rpartition(" of ")[2]) for what, text in said} == {
        ("note", "browser_extension: 2"), ("note", "application: 1"), ("note", "firmware: 2")}


def test_a_column_of_counts_is_installs_and_never_a_population(tmp_path):
    path = table(tmp_path / "inbox" / "totals.csv", ["Program", "Release", "Copies"],
                 ["Sorrel", "4", "1,160"], ["Sorrel", "4", "35"], ["Quill", "2", "many"])
    rows, said = built({"id": "totals", "reader": "table", "path": str(path), "installs": "Copies",
                        "software": [{"kind": "package", "product": "Program", "version": "Release"}]})
    row = only_row(rows, product="Sorrel")
    assert (row["installs"], row["population"], row["population_unit"]) == (1195, "", "")
    assert only_row(rows, product="Quill")["installs"] == ""
    assert len(said) == 1 and "under Copies" in said[0][1]


def test_a_list_of_count_columns_is_tried_in_order(tmp_path):
    path = table(tmp_path / "inbox" / "totals.csv", ["Program", "Copies", "Estimate"],
                 ["Sorrel", "n/a", "35"], ["Quill", "4", "90"], ["Burr", "", "n/a"])
    rows, said = built({"id": "totals", "reader": "table", "path": str(path),
                        "installs": ["Copies", "Estimate"],
                        "software": [{"kind": "package", "product": "Program"}]})
    assert {r["product"]: r["installs"] for r in rows} == {"Sorrel": 35, "Quill": 4, "Burr": ""}
    assert said == [("gap", "totals.csv: rows with no count under Copies or Estimate, counted as "
                            "none: 1")]


def workbook(path: Path, **sheets: list[list[Any]]) -> Path:
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for name, rows in sheets.items():
        ws = wb.create_sheet(name)
        for row in rows:
            ws.append(row)
    wb.save(path)
    return path


SYSTEMS = [["Our systems"], [], ["Service ", "Runs on", "Release", "Ends", "Row"],
           ["Bookings", "Sorrel Server", 11, "2033-02-28", 1], ["Rosters", "tba", None, "mid 2034", 2],
           ["Parking", "=UPPER(\"x\")", 2.5, None, 3], [None, None, None, None, 4]]


def systems(path: Path, **changed: Any) -> dict[str, Any]:
    return {"id": "systems", "reader": "table", "path": str(path), "sheet": "List", "header_row": 3,
            "unit": "services", "member": "Service", "support_end": "Ends",
            "software": [{"kind": "system", "product": ["Runs on", "Service"], "version": "Release"}],
            **changed}


def test_a_workbooks_sheet_is_read_as_a_table(tmp_path):
    rows, said = built(systems(workbook(tmp_path / "s.xlsx", List=SYSTEMS)))
    server = only_row(rows, product="Sorrel Server")
    assert (server["version"], server["declared_support_end"]) == ("11", "2033-02-28")
    # A word for unknown falls through to the next column named, and a date in words is kept.
    assert only_row(rows, product="Rosters")["declared_support_end"] == "mid 2034"
    # A formula nobody calculated has no value, and its text is not taken for one.
    assert only_row(rows, product="Parking")["version"] == "2.5"
    assert said == [("note", "s.xlsx: rows with nothing under any column the manifest names, passed "
                             "over: 1")]


@pytest.mark.parametrize(("changed", "message"), [
    ({"sheet": "Other"}, "no sheet 'Other' .it has List"), ({"sheet": None}, "name one in `sheet:`"),
    ({"header_row": 2}, "no heading"), ({"header_row": 40}, "no heading"),
    ({"header_row": "3"}, "must be a row number"), ({"member": "Services"}, "no Services column")])
def test_a_sheet_that_is_not_as_described_is_refused(tmp_path, changed, message):
    with pytest.raises(CensusError, match=message):
        built(systems(workbook(tmp_path / "s.xlsx", List=SYSTEMS), **changed))


def misstated(path: Path, sheet: str, size: str) -> Path:
    """The same workbook, with one sheet saying it is another size than it is."""
    with zipfile.ZipFile(path) as z:
        files = {n: z.read(n) for n in z.namelist()}
    text = files[sheet].decode()
    changed = re.sub(r'<dimension ref="[^"]*"', f'<dimension ref="{size}"', text)
    assert changed != text
    with zipfile.ZipFile(path, "w") as z:
        for name, held in files.items():
            z.writestr(name, changed if name == sheet else held)
    return path


def test_a_sheet_is_read_to_its_end_whatever_size_it_says_it_is(tmp_path):
    whole, said = built(systems(workbook(tmp_path / "s.xlsx", List=SYSTEMS)))
    short = misstated(tmp_path / "s.xlsx", "xl/worksheets/sheet1.xml", "A1:B4")
    assert built(systems(short)) == (whole, said)
    rv = {"id": "rv", "reader": "rvtools", "path": str(workbook(tmp_path / "rv.xlsx", **RVTOOLS))}
    whole, said = built(rv)
    misstated(tmp_path / "rv.xlsx", "xl/worksheets/sheet1.xml", "A1:C2")
    assert built(rv) == (whole, said)


def test_a_damaged_workbook_and_a_sheet_of_a_csv_are_refused(tmp_path):
    (tmp_path / "s.xlsx").write_bytes(b"PK\x03\x04 not a workbook")
    with pytest.raises(CensusError, match=r"s\.xlsx could not be read"):
        built(systems(tmp_path / "s.xlsx"))
    with pytest.raises(CensusError, match="are for a workbook"):
        built(kiosks(tmp_path, sheet="List"))


def test_the_one_csv_in_a_zip_file_is_read(tmp_path, monkeypatch):
    source, inner = kiosks(tmp_path), tmp_path / "inbox" / "kiosks.csv"
    whole, _ = built(source)
    path = tmp_path / "inbox" / "kiosks.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.write(inner, "export/kio\x07sks.csv")
        z.writestr("read me.txt", "hello")
    source["path"] = "inbox/kiosks.zip"
    assert built(source)[0] == whole
    monkeypatch.setattr(software_census_readers, "UNPACKED_MOST", 10)
    with pytest.raises(CensusError, match="over 10 bytes"):
        built(source)
    with zipfile.ZipFile(path, "a") as z:
        z.write(inner, "second.csv")
    with pytest.raises(CensusError, match="holds 2 CSV files"):
        built(source)
    path.write_text("not a zip file")
    with pytest.raises(CensusError, match=r"kiosks\.zip could not be unpacked"):
        built(source)


@pytest.mark.parametrize(("changed", "message"), [
    ({"sofware": []}, "unknown key sofware"), ({"software": []}, "needs a `software:` list"),
    ({"unit": ""}, "needs a `unit:`"), ({"member": None}, "`member:`.*or `installs:`"),
    ({"installs": "Kiosk"}, "not both"), ({"kinds": ["gadget"]}, "kinds must be a list"),
    ({"dated": "20 May"}, "dated must be a date"), ({"path": None}, "needs a `path:`"),
    ({"software": [{"kind": "gadget", "product": "System"}]}, "kind must be one of"),
    ({"software": [{"kind": "os"}]}, "`product:`.*or `name:`"),
    ({"software": [{"kind": "os", "name": "X", "vendor": "Image maker", "maker": "Y"}]}, "`maker:`"),
    ({"software": [{"kind": "os", "name": "X", "when": {"System": ""}}]}, "`when:` maps"),
    ({"reader": "spreadsheet"}, "unknown reader 'spreadsheet'"), ({"id": ""}, "needs an `id:`")])
def test_a_source_that_is_not_described_properly_is_refused(tmp_path, changed, message):
    with pytest.raises(CensusError, match=message):
        built(kiosks(tmp_path, **changed))


# ── files with a shape of their own ──

def test_a_bill_of_materials_counts_applications(tmp_path):
    path = tmp_path / "inbox" / "bom.json"
    doc: dict[str, Any] = {"bomFormat": "CycloneDX", "metadata": {"component": {
        "name": "Ticket desk", "version": "3"}}, "components": [
            {"name": "larkspur", "version": "0.4", "group": "org.example"},
            {"name": "teasel", "components": [{"name": "burr", "version": "7"}]}]}
    path.write_text(json.dumps(doc))
    source = {"id": "bom", "reader": "cyclonedx", "path": "inbox/bom.json"}
    rows, said = built(source)
    assert {(r["product"], r["version_state"], r["vendor"], r["population_unit"]) for r in rows} == {
        ("larkspur", "exact", "org.example", "applications"), ("teasel", "absent", "", "applications"),
        ("burr", "exact", "", "applications")}
    assert not said
    path.write_text(json.dumps({**doc, "components": [*doc["components"], "teasel 2"]}))
    [(what, text)] = built(source)[1]
    assert what == "gap" and "1 object not in the form the reader knows" in text
    for damaged in ({**doc, "bomFormat": "other"}, {**doc, "components": []}, []):
        path.write_text(json.dumps(damaged))
        with pytest.raises(CensusError, match=r"bom\.json was not used"):
            built(source)


RVTOOLS: dict[str, list[list[Any]]] = {
    "vInfo": [["VM", "Template", "SRM Placeholder", "OS according to the configuration file",
               "OS according to the VMware Tools"],
              ["ash", "False", "False", "Example Linux (64-bit)", "Example Linux 5"],
              ["elm", False, False, "Example Linux (64-bit)", None],
              ["oak", "True", "False", "Example Linux (64-bit)", None],
              ["yew", "False", "True", None, None], ["fir", "False", "False", None, None]],
    "vTools": [["VM", "Template", "SRM Placeholder", "Tools", "Tools Version"],
               ["ash", "False", "False", "toolsOk", 51], ["oak", "True", "False", "toolsOk", 51],
               ["elm", "False", "False", "toolsNotInstalled", 0]],
    "vHost": [["Host", "ESX Version", "BIOS Version", "Vendor"],
              ["rack-a", "Example Hypervisor 2 build-5", "F.10", "Orrery Inc."],
              ["rack-b", "Example Hypervisor 2 build-5", None, "Orrery Inc."]],
    "vSource": [["Name", "Product name", "Version", "Build", "VI SDK Server", "Vendor"],
                ["m", "Example Manager", "2.1", "77", "manager.example.org", "Orrery, Inc."]]}


def test_an_rvtools_workbook_keeps_machines_hosts_and_servers_in_their_own_units(tmp_path):
    source = {"id": "rv", "reader": "rvtools", "path": str(workbook(tmp_path / "rv.xlsx", **RVTOOLS))}
    rows, said = built(source)
    assert {(r["kind"], r["product"], r["version"], r["population"], r["population_unit"])
            for r in rows} == {
        ("os", "Example Linux 5", "", 1, "virtual machines"),
        ("os", "Example Linux (64-bit)", "", 1, "virtual machines"),
        ("agent", "VMware Tools", "51", 1, "virtual machines"),
        ("hypervisor", "Example Hypervisor 2 build-5", "", 2, "hosts"),
        ("firmware", "BIOS", "F.10", 1, "hosts"),
        ("hypervisor", "Example Manager", "2.1 build 77", 1, "management servers")}
    assert ("gap", "rv.xlsx: machines whose operating system is not recorded: 1") in said
    assert ("gap", "rv.xlsx: hosts whose firmware version is not recorded: 1") in said
    assert ("note", "rv.xlsx: vInfo rows that are templates or placeholders, not machines: 2") in said
    firmware, said = built({**source, "kinds": ["firmware"]})
    assert [r["kind"] for r in firmware] == ["firmware"]
    assert not any("vInfo" in text or "vTools" in text for _, text in said)


def test_an_rvtools_workbook_that_could_count_what_is_no_machine_is_refused(tmp_path):
    for heading in ("Template", "SRM Placeholder", "VM"):
        rows = [[f"{h}s" if h == heading else h for h in RVTOOLS["vInfo"][0]], *RVTOOLS["vInfo"][1:]]
        path = workbook(tmp_path / "rv.xlsx", **{**RVTOOLS, "vInfo": rows})
        with pytest.raises(CensusError, match=heading):
            built({"id": "rv", "reader": "rvtools", "path": str(path)})
    without = {k: v for k, v in RVTOOLS.items() if k != "vHost"}
    _, said = built({"id": "rv", "reader": "rvtools",
                     "path": str(workbook(tmp_path / "rv.xlsx", **without))})
    assert any(what == "gap" and "no vHost rows" in text for what, text in said)
    with pytest.raises(CensusError, match="nothing in any sheet"):
        built({"id": "rv", "reader": "rvtools", "path": str(workbook(tmp_path / "x.xlsx", Other=[["a"]]))})


def test_the_vsphere_clients_lists_are_told_by_name(tmp_path):
    machines = table(
        tmp_path / f"{vsphere_lists.VM_LIST} North.csv",
        ["Name", "Managed By", "Guest OS", "VMware Tools Version Status"],
        ["ash", "", "Example Linux 5", "guestToolsCurrent|51"],
        ["elm", "", "", "guestToolsNotInstalled|0"], ["fir", "", "Example Linux 5", "running"],
        ["oak", "Site Recovery Manager", "Example Linux 5", ""])
    hosts = table(tmp_path / f"{vsphere_lists.HOST_LIST} North.csv", ["Name", "Version"],
                  ["rack-a", "2.0"], ["rack-b", "2.0"])
    rows, said = built({"id": "m", "reader": "vsphere-list", "path": str(machines)},
                       {"id": "h", "reader": "vsphere-list", "path": str(hosts)})
    assert {(r["product"], r["version"], r["population"], r["population_unit"]) for r in rows} == {
        ("Example Linux 5", "", 2, "virtual machines"), ("VMware Tools", "51", 1, "virtual machines"),
        ("VMware ESXi", "2.0", 2, "hosts")}
    assert sorted(what for what, _ in said) == ["gap", "gap", "note", "note"]
    with pytest.raises(CensusError, match="not named as the vSphere Client names a list"):
        built({"id": "m", "reader": "vsphere-list",
               "path": str(machines.rename(tmp_path / "machines.csv"))})


def test_an_observations_rows_are_kept_apart_and_never_promoted(tmp_path):
    folder = tmp_path / "observations" / "2031-01-02T0304Z"
    folder.mkdir(parents=True)
    file = folder / "assets.json"
    file.write_text(json.dumps([
        {"source": "ssh_audit", "software": "exampled", "version": "3", "host": "ash.example.org"},
        {"source": "software_inventory", "software": "exampled", "version": "3", "hosts_count": 2,
         "extra": {"installed_on": ["ash", "elm"]}},
        {"source": "software_inventory", "software": "larkd", "hosts_count": 6},
        {"source": "other", "software": "odd", "hosts_count": "six"}, {"source": "tls"}, "stray"]))
    source = {"id": "observation-january", "reader": "observation",
              "path": "observations/2031-01-02T0304Z"}
    rows, said = built(source)
    assert {(r["source"], r["kind"], r["population"], r["installs"]) for r in rows} == {
        ("observation-january:ssh_audit", "observed", 1, ""),
        ("observation-january:software_inventory", "observed", 2, ""),
        ("observation-january:software_inventory", "observed", "", 6)}
    assert len(said) == 2 and {what for what, _ in said} == {"gap"}
    file.write_text(json.dumps([{"source": "s", "software": "larkd", "hosts_count": 5,
                                 "extra": {"installed_on": ["ash", "elm"]}}]))
    [row], said = built(source)
    assert row["population"] == 2 and [w for w, _ in said] == ["gap"]
    assert "count more hosts than they name" in said[0][1]
    assert all(software_support._FROM_OBSERVATION.match(r["source"]) for r in rows)
    with pytest.raises(CensusError, match="begins `observation-`"):
        built({**source, "id": "january"})
    for text in ("[]", "{}", "["):
        file.write_text(text)
        with pytest.raises(CensusError, match="observation-january"):
            built(source)


def test_an_observation_archived_since_is_read_from_its_archive(tmp_path):
    root = tmp_path / "observations"
    for stamp in ("2031-01-02T0304Z", "2031-02-02T0304Z"):
        (root / stamp).mkdir(parents=True)
        (root / stamp / "assets.json").write_text(json.dumps(
            [{"source": "ssh_audit", "software": "exampled", "host": "ash.example.org"}]))
    (root / "latest").symlink_to("2031-02-02T0304Z")
    source = {"id": "observation-january", "reader": "observation",
              "path": "observations/2031-01-02T0304Z"}
    before = built(source)
    assert obsarchive.archive_past(root, say=lambda m: None)[0] == ["2031-01-02T0304Z"]
    assert not (root / "2031-01-02T0304Z").exists()
    assert built(source) == before and before[0]
    with pytest.raises(CensusError, match="observation-january"):
        built({**source, "path": "observations/2030-12-01T0000Z"})


def test_a_hand_read_row_counts_documents(tmp_path):
    row = {"source": "stall-notes", "kind": "os", "vendor": "Fernway Limited", "product": "Lantern OS 9",
           "document": "Set-up notes", "dated": "2030-06-01"}
    rows, _ = built(manual=[row, {**row, "document": "Repair notes"}])
    [r] = rows
    assert (r["population"], r["population_unit"], r["version_state"], r["vendor"]) == (
        2, "documents", "in-name", "Fernway")
    for lacks in ("source", "kind", "product", "document"):
        with pytest.raises(CensusError, match=f"manual row 1 needs `{lacks}:`"):
            built(manual=[{k: v for k, v in row.items() if k != lacks}])
    with pytest.raises(CensusError, match=r"quotation marks. Without them it was read as 9\.1, and"):
        built(manual=[{**row, **yaml.safe_load("version: 9.10")}])
    for written_as, read_as in (("9", "9"), ("2031-05-20", "2031-05-20"), ("yes", "True")):
        with pytest.raises(CensusError, match=f"was read as {read_as}, and not as text"):
            built(manual=[{**row, **yaml.safe_load(f"version: {written_as}")}])
    assert built(manual=[{**row, "version": "9.10"}])[0][0]["version"] == "9.10"
    with pytest.raises(CensusError, match="nothing to take a census of"):
        built()


#: What the readers of a fixed format cannot do without. Written out, so that loosening a
#: declaration is a change in two places.
NEEDED = {
    "vInfo": ("VM", "Template", "SRM Placeholder"),
    "vTools": ("VM", "Template", "SRM Placeholder", "Tools"), "vHost": ("Host",),
    "vSource": (("Product name", "Name"),),
    vsphere_lists.VM_LIST: ("Name", "Managed By"), vsphere_lists.HOST_LIST: ("Name", "Version")}


def test_what_the_fixed_formats_need_is_pinned():
    specs = {**{k: s for k, (_, s) in software_census_readers._RVTOOLS.items()},
             **software_census_readers._VSPHERE}
    assert {k: s.needed for k, s in specs.items()} == NEEDED


# ── text ──

@pytest.mark.parametrize(("written", "read"), [
    ("Example Tools, Inc.", "Example Tools"), ("Orrery Holdings Pty. Ltd", "Orrery Holdings"),
    ("  Fernway\u00a0 s.r.o. ", "Fernway"), ("Limited", "Limited"), ("Coastline", "Coastline"),
    ("(none)", ""), ("", "")])
def test_a_publisher_loses_only_its_legal_form(written, read):
    assert publisher(written) == read


@pytest.mark.parametrize(("written", "read"), [
    ("2031-05-20", "2031-05-20"), ("2031-05-20T23:59:59Z", "2031-05-20"), ("1937001600", "2031-05-20"),
    ("1937001600000", "2031-05-20"), ("20310520", ""), ("2031-02-30", ""), ("20/05/2031", ""),
    ("", "")])
def test_a_day_is_read_only_from_a_form_that_can_mean_one_thing(written, read):
    assert day(written) == read


@pytest.mark.parametrize(("product", "cell", "read"), [
    ("teasel", "teasel 1.2-3, Teasel 1.4", ["1.2-3", "1.4"]), ("teasel", "teasel", [""]),
    ("teasel", "", [""]), ("teasel", "thistle 9", ["thistle 9"]),
    ("teasel", "teasel Unknown", [""]), ("teasel", "n/a", [""]),
    ("Lark, Pro", "Lark, Pro 2, Lark, Pro 3", ["2", "3"])])
def test_stated_versions_lose_the_products_own_name(product, cell, read):
    assert stated_versions(product, cell) == read


# ── what a build writes ──

LIFECYCLE = {"sources": {"f": {"url": "https://fernway.example.org/support", "read": DATED}}, "lines": [
    {"id": "lantern-9", "match": [{"kind": "os", "product": "Lantern OS 9"}], "variants": [
        {"name": "Lantern OS 9", "source": "f", "after": "end-of-support",
         "phases": [{"band": "supported", "until": "2031-04-30"}]}]}]}


def manifest(tmp_path: Path, *sources: dict[str, Any], **more: Any) -> Path:
    (tmp_path / "lines.yaml").write_text(yaml.safe_dump(LIFECYCLE))
    path = tmp_path / "targets" / "fair.software-census.yaml"
    path.write_text(yaml.safe_dump({
        "output": "fair.csv", "sources": list(sources),
        "support": {"as_of": "2031-05-31", "output": "fair-support.csv", "lifecycle": "lines.yaml"},
        **more}))
    return path


def written(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_a_build_writes_its_files(tmp_path, capsys):
    path = manifest(tmp_path, kiosks(tmp_path), products_output="fair-products.csv")
    assert cli.main(["census", str(path), "--workspace", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 matched a lifecycle line" in out and "fair-support.csv" in out
    targets = tmp_path / "targets"
    assert tuple(written(targets / "fair.csv")[0]) == software_census.CENSUS_COLUMNS
    support = written(targets / "fair-support.csv")
    [graded] = [r for r in support if r["line"]]
    assert (graded["band_at_source_date"], graded["band_at_as_of"], graded["population"]) == (
        "end-of-support", "end-of-support", "2")
    # An operating system no line covers is a row, not only a count.
    assert [r["product"] for r in support if not r["line"]] == ["Tidewater"]
    # A build that lost nothing leaves a gaps file that says so.
    assert (targets / "fair-gaps.csv").read_text() == "source,what,said\n"


def test_a_system_no_lifecycle_line_covers_is_listed_and_an_application_is_counted(tmp_path):
    records = [{"source": "s", "source_date": DATED, "kind": kind, "product": f"Unlisted {kind}",
                "version": ""} for kind in ("system", "platform-service", "hypervisor", "application")]
    block = {"as_of": DATED, "lifecycle": "lines.yaml"}
    manifest(tmp_path)
    said = Said("support")
    graded, counts = software_census.support_records(records, block, said)
    assert {r["kind"] for r in graded} == {"system", "platform-service", "hypervisor"}
    assert counts["unmatched"] == 4
    graded, _ = software_census.support_records(
        records, {**block, "unmatched_kinds": ["application"]}, said)
    assert {r["kind"] for r in graded} == {"application"} and not said.lines


def test_an_alias_grades_its_spelling_and_one_that_matches_nothing_is_said(tmp_path):
    alias = {"source": "kiosks", "product": "tidewater", "version": "12B", "line": "lantern-9"}
    support = {"as_of": DATED, "output": "s.csv", "lifecycle": "lines.yaml"}
    path = manifest(tmp_path, kiosks(tmp_path), support={**support, "aliases": [
        alias, {**alias, "version": "13"}]})
    [said] = [s for s in software_census.run(path).said if s.lines]
    assert said.lines == [("gap", "support: alias 2 matches no census row, so it gives no support "
                                  "date: tidewater 13, from kiosks")]
    assert [r["matched_by"] for r in written(tmp_path / "targets" / "s.csv")
            if r["product"] == "Tidewater"] == ["alias"]
    assert [r["source"] for r in written(tmp_path / "targets" / "fair-gaps.csv")] == ["support"]
    for changed, message in (({"version": 13}, "quotation marks"), ({"line": ""}, "needs `line:`"),
                             ({"lines": "x"}, "unknown key lines")):
        path = manifest(tmp_path, kiosks(tmp_path), support={**support, "aliases": [{**alias, **changed}]})
        with pytest.raises(CensusError, match=message):
            software_census.run(path)


def test_grading_again_gives_the_same_support_file_without_the_exports(tmp_path):
    path = manifest(tmp_path, kiosks(tmp_path))
    software_census.run(path)
    support = tmp_path / "targets" / "fair-support.csv"
    first = support.read_bytes()
    (tmp_path / "inbox" / "kiosks.csv").unlink()
    support.unlink()
    assert software_census.run(path, grade_only=True).paths == [support]
    assert support.read_bytes() == first
    census = tmp_path / "targets" / "fair.csv"
    census.write_text(census.read_text()[:-30])
    with pytest.raises(CensusError, match="was not graded again"):
        software_census.run(path, grade_only=True)
    assert support.read_bytes() == first


def test_a_build_that_is_refused_writes_nothing(tmp_path, capsys):
    absent = {**kiosks(tmp_path), "id": "later", "path": "inbox/absent.csv"}
    path = manifest(tmp_path, kiosks(tmp_path), absent)
    assert cli.main(["census", str(path)]) == 2
    assert "inbox/absent.csv was named and not found" in capsys.readouterr().err
    assert [p.name for p in (tmp_path / "targets").iterdir()] == [path.name]


def test_what_was_lost_is_printed_and_kept(tmp_path, capsys):
    path = manifest(tmp_path, kiosks(tmp_path, [*KIOSKS, ["K-9", "", "", "Till shell", "", "", "", ""]]),
                    gaps_output="lost.csv")
    assert cli.main(["census", str(path)]) == 0
    err = capsys.readouterr().err
    assert "coverage gap: kiosks: kiosks.csv: rows with no os named" in err and "1 coverage gap" in err
    [row] = written(tmp_path / "targets" / "lost.csv")
    assert (row["source"], row["what"]) == ("kiosks", "gap")


def test_the_products_file_never_counts_a_member_twice_or_adds_across_sources(tmp_path):
    other = table(tmp_path / "inbox" / "b.csv", ["Till", "Program", "Level"],
                  ["K-1", "Lobby shell", "6.2"], ["T-1", "Lobby shell", ""])
    second = {"id": "tills", "reader": "table", "path": str(other), "unit": "tills", "member": "Till",
              "software": [{"kind": "application", "product": "Program", "version": "Level"}]}
    upgraded = [*KIOSKS, ["K-1", "Lantern OS 9", "", "Lobby shell", "6.3", "Fernway", "", ""]]
    rows, _ = software_census.build({"sources": [kiosks(tmp_path, upgraded), second]})
    [p] = [r for r in software_census.product_records(rows) if r["product"] == "Lobby shell"]
    assert p["sources"] == "kiosks=3 kiosks; tills=2 tills"
    assert (p["largest_population"], p["largest_population_unit"]) == (3, "kiosks")
    assert (p["distinct_versions"], p["versions"], p["version_absent"]) == (
        2, "6.3=2 kiosks; 6.2=1 tills", "1 tills")


def test_the_products_file_puts_publishers_together_and_says_what_has_no_version(tmp_path):
    path = table(tmp_path / "inbox" / "p.csv", ["On", "Program", "Level", "Maker"],
                 ["n1", "Quill", "2", "Orrery"], ["n2", "Quill", "2", "Fernway"], ["n1", "Quill", "2",
                                                                                  "Fernway"])
    totals = table(tmp_path / "inbox" / "t.csv", ["Program", "Copies"], ["Quill", "33"])
    software = [{"kind": "application", "product": "Program", "version": "Level", "vendor": "Maker"}]
    rows, _ = software_census.build({"sources": [
        {"id": "p", "reader": "table", "path": str(path), "unit": "notebooks", "member": "On",
         "software": software},
        {"id": "t", "reader": "table", "path": str(totals), "installs": "Copies",
         "software": [{"kind": "application", "product": "Program"}]}]})
    [q] = software_census.product_records(rows)
    assert (q["versions"], q["version_absent"], q["sources"]) == (
        "2=2 notebooks", "33 installs", "p=2 notebooks; t=33 installs")
    assert (q["largest_population"], q["largest_population_unit"]) == (2, "notebooks")


def test_a_cell_shaped_like_a_credential_stops_the_write_and_is_not_repeated(tmp_path):
    secret = "password=" + "x" * 12
    path = manifest(tmp_path, kiosks(tmp_path, [*KIOSKS, ["K-9", "Tidewater", "12b", f"job {secret}",
                                                         "", "", "", ""]]))
    with pytest.raises(CensusError, match="under product, something shaped like a credential") as refused:
        software_census.run(path)
    assert "xxx" not in str(refused.value)
    assert not (tmp_path / "targets" / "fair.csv").exists()


@pytest.mark.parametrize(("more", "message"), [
    ({"outputs": "x"}, "unknown key outputs"), ({"output": None}, "names no `output:`"),
    ({"output": "fair.txt"}, "must end .csv"), ({"gaps_output": "fair.csv"}, "two outputs one name"),
    ({"support": {"output": "s.csv"}}, "as_of must be a date"),
    ({"support": {"asof": DATED}}, "unknown key asof")])
def test_a_manifest_that_is_not_right_is_refused(tmp_path, more, message):
    with pytest.raises(CensusError, match=message):
        software_census.run(manifest(tmp_path, kiosks(tmp_path), **more))


def test_two_sources_cannot_share_an_id(tmp_path):
    with pytest.raises(CensusError, match="kiosks is taken"):
        built(kiosks(tmp_path), kiosks(tmp_path))


def test_a_manifest_is_not_taken_for_a_profile(tmp_path):
    (tmp_path / "targets" / "fair.yaml").write_text("name: fair\n")
    manifest(tmp_path, kiosks(tmp_path))
    assert [p.name for p in config.target_profiles()] == ["fair.yaml"]
