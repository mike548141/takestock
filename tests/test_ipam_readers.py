"""The IP plan's readers for named products' exports.

Every export here is composed in the test that reads it, under the headings and
property names the product uses. Every machine, address and name is synthetic:
documentation addresses, ``example.org`` names and dates in 2030.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import openpyxl  # type: ignore[import-untyped]
import pytest

from takestock import ipam, ipam_readers
from takestock.ipam import Harvest, IpamError
from takestock.readers import prtg_sensors


def table(path: Path, *rows: list[str], encoding: str = "utf-8") -> Path:
    with path.open("w", newline="", encoding=encoding) as fh:
        csv.writer(fh).writerows(rows)
    return path


def read(kind: str, *paths: Path, **source: Any) -> Harvest:
    h = Harvest()
    ipam_readers.READERS[kind]({"id": "s", "kind": kind, **source}, list(paths), h)
    return h


def gaps(h: Harvest) -> list[str]:
    return [n for n in h.notes["s"] if n.startswith("coverage gap: ")]


def seen(h: Harvest) -> list[tuple[str, str, str, str]]:
    return [(s.ip, s.name, s.seen, s.name_is) for s in h.sightings]


# ── what holds for every reader ──

CSV_FILES: dict[str, dict[str, str]] = {
    "falcon-host-detail": {
        "Hostname": "desk-{n}", "Last Seen": "2030-01-0{n}T08:00:00Z", "Type": "Workstation",
        "OS Version": "Example OS 3", "Local IP": "192.0.2.{n}", "External IP": "203.0.113.7",
        "MAC Address": "02-00-00-00-00-0{n}", "Host Groups": "Pilot"},
    "falcon-host-inventory": {
        "ComputerName": "desk-{n}", "LocalAddressIP4": "192.0.2.{n}", "LastSeen": "2030-01-0{n}",
        "ProductType": "1", "Version": "Example OS 3", "MAC": "02-00-00-00-00-0{n}",
        "MachineDomain": "example.org"},
    "falcon-ip-history": {
        "Hostname": "desk-{n}", "IP address history": "192.0.2.{n}, 198.51.100.{n}",
        "OS version": "Example OS 3", "Manufacturer": "Example Ltd"},
    "prtg-devices": {
        "ID": "10{n}", "Object": "Printer {n}", "Host": "192.0.2.{n}", "Group": "Printers",
        "Probe": "Local probe", "Status": "Up"},
    "entra-signins": {
        "Date (UTC)": "2030-01-0{n}T08:00:00Z", "Request ID": "r{n}", "IP address": "203.0.113.{n}"},
}
#: The column each reader takes addresses from.
ADDRESS = {"falcon-host-detail": "Local IP", "falcon-host-inventory": "LocalAddressIP4",
           "falcon-ip-history": "IP address history", "prtg-devices": "Host",
           "entra-signins": "IP address"}


def three(kind: str, **changed: str) -> list[list[str]]:
    row = CSV_FILES[kind]
    cells = [[v.format(n=n) for v in row.values()] for n in (1, 2, 3)]
    for heading, value in changed.items():
        cells[1][list(row).index(heading)] = value
    return [list(row), *cells]


def test_every_kind_is_registered_and_every_declaration_belongs_to_one():
    assert set(ipam_readers.READERS) < set(ipam.READERS)
    assert {k.partition(":")[0] for k in ipam_readers.READS} == set(ipam_readers.READERS)
    assert all(ipam.reader_for(k).fn is fn for k, fn in ipam_readers.READERS.items())


@pytest.mark.parametrize("kind", CSV_FILES)
def test_a_whole_file_leaves_no_gap(tmp_path, kind):
    h = read(kind, table(tmp_path / "x.csv", *three(kind)))
    assert gaps(h) == [] and len(h.sightings) >= 3


@pytest.mark.parametrize("kind", CSV_FILES)
def test_a_file_without_its_address_column_is_refused_by_name(tmp_path, kind):
    rows = three(kind)
    rows[0][rows[0].index(ADDRESS[kind])] = "Renamed"
    with pytest.raises(IpamError, match=r"(?i)x\.csv.*" + re.escape(ADDRESS[kind])):
        read(kind, table(tmp_path / "x.csv", *rows))


@pytest.mark.parametrize(("kind", "damage"), [
    (k, d) for k in CSV_FILES for d in ("empty", "headings only", "utf-16", "no address in any row")
    # A sign-in log may carry no address: that is an answer, tested below.
    if (k, d) != ("entra-signins", "no address in any row")])
def test_a_file_that_cannot_be_used_is_refused_by_name(tmp_path, kind, damage):
    path, rows = tmp_path / "x.csv", three(kind)
    if damage == "empty":
        path.write_text("")
    elif damage == "headings only":
        table(path, rows[0])
    elif damage == "utf-16":
        table(path, *rows, encoding="utf-16")
    else:
        at = rows[0].index(ADDRESS[kind])
        table(path, *[r if i == 0 else [*r[:at], "", *r[at + 1:]] for i, r in enumerate(rows)])
    with pytest.raises(IpamError, match=r"x\.csv"):
        read(kind, path)


@pytest.mark.parametrize("kind", CSV_FILES)
def test_a_value_that_is_not_an_address_is_counted(tmp_path, kind):
    changed = {ADDRESS[kind]: "store.example.org"}
    h = read(kind, table(tmp_path / "x.csv", *three(kind, **changed)))
    [said] = gaps(h)
    assert "x.csv" in said and said.endswith("not an address, left out: 1")
    assert "store" not in said


@pytest.mark.parametrize("kind", CSV_FILES)
def test_a_formula_in_an_address_cell_is_text_and_not_an_address(tmp_path, kind):
    changed = {ADDRESS[kind]: '=HYPERLINK("https://example.org","192.0.2.2")'}
    h = read(kind, table(tmp_path / "x.csv", *three(kind, **changed)))
    assert len(gaps(h)) == 1 and "192.0.2.2" not in {s.ip for s in h.sightings}


@pytest.mark.parametrize("kind", CSV_FILES)
def test_a_file_cut_part_way_says_so(tmp_path, kind):
    path = table(tmp_path / "x.csv", *three(kind))
    whole = path.read_text().rstrip()
    path.write_text(whole[:whole.rindex("\n") + 4])
    assert any("x.csv" in g for g in gaps(read(kind, path)))


@pytest.mark.parametrize(("kind", "column"), [
    (k, c) for k, row in CSV_FILES.items() for c in row
    if c not in (ADDRESS[k], "Hostname", "ComputerName", "ID", "Object", "OS version")])
def test_a_column_the_plan_is_thinner_without_is_one_gap(tmp_path, kind, column):
    rows = three(kind)
    at = rows[0].index(column)
    h = read(kind, table(tmp_path / "x.csv", *[r[:at] + r[at + 1:] for r in rows]))
    [said] = gaps(h)
    assert column.lower() in said.lower()


@pytest.mark.parametrize(("kind", "limit"), [("entra-signins", 100_000), ("prtg-devices", 500)])
def test_a_file_that_ends_on_a_published_limit_may_be_short(tmp_path, kind, limit):
    row = CSV_FILES[kind]
    first = next(iter(row)) if kind == "prtg-devices" else "Request ID"
    rows = [[str(n) if h == first else v.format(n=1) for h, v in row.items()] for n in range(limit)]
    assert any(f"exactly {limit:,}" in g for g in gaps(read(
        kind, table(tmp_path / "x.csv", list(row), *rows))))
    assert gaps(read(kind, table(tmp_path / "x.csv", list(row), *rows[1:]))) == []


# ── CrowdStrike Falcon ──

def test_falcon_host_detail_gives_each_machine_and_where_they_leave_from(tmp_path):
    h = read("falcon-host-detail", table(tmp_path / "x.csv", *three("falcon-host-detail")))
    assert seen(h) == [
        ("192.0.2.1", "desk-1", "2030-01-01", "machine"), ("192.0.2.2", "desk-2", "2030-01-02", "machine"),
        ("192.0.2.3", "desk-3", "2030-01-03", "machine"),
        ("203.0.113.7", "internet egress for 3 sensored machines", "", "label")]
    assert h.sightings[0].detail == {"type": "Workstation", "os": "Example OS 3",
                                     "mac": "02-00-00-00-00-01", "host_groups": "Pilot"}
    assert h.sightings[-1].detail == {"role": "egress", "machines": ["desk-1", "desk-2", "desk-3"]}
    assert h.notes["s"] == ["newest machine reading in the report: 2030-01-03"]


def test_a_machine_in_two_host_lists_leaves_from_an_address_once(tmp_path):
    one = table(tmp_path / "one.csv", *three("falcon-host-detail"))
    two = table(tmp_path / "two.csv", *three("falcon-host-detail", Hostname="desk-9"))
    h = read("falcon-host-detail", one, two)
    [egress] = [s for s in h.sightings if s.name_is == "label"]
    assert egress.name == "internet egress for 4 sensored machines"
    assert egress.detail["machines"] == ["desk-1", "desk-2", "desk-3", "desk-9"]


def test_falcon_host_inventory_reads_the_sensors_own_fields(tmp_path):
    rows = three("falcon-host-inventory", LastSeen="1893801600000", MachineDomain="--")
    h = read("falcon-host-inventory", table(tmp_path / "x.csv", *rows))
    # A count of milliseconds since 1970 is a day too.
    assert [s.seen for s in h.sightings] == ["2030-01-01", "2030-01-05", "2030-01-03"]
    assert h.sightings[0].detail == {"type": "Desktop", "os": "Example OS 3",
                                     "mac": "02-00-00-00-00-01", "domain": "example.org"}
    assert "domain" not in h.sightings[1].detail and gaps(h) == []


def test_a_count_of_seconds_since_1970_is_a_day_too(tmp_path):
    rows = three("falcon-host-inventory", LastSeen="1893801600")
    assert read("falcon-host-inventory", table(tmp_path / "x.csv", *rows)).sightings[1].seen == "2030-01-05"


@pytest.mark.parametrize("text", ["yesterday", "20300105", "18938016000"])
def test_a_last_seen_that_is_no_date_is_said(tmp_path, text):
    rows = three("falcon-host-inventory", LastSeen=text)
    h = read("falcon-host-inventory", table(tmp_path / "x.csv", *rows))
    [said] = gaps(h)
    assert "LastSeen" in said and h.sightings[1].seen == ""


def test_falcon_ip_history_names_past_holders_over_several_lists(tmp_path):
    managed = table(tmp_path / "managed.csv", *three("falcon-ip-history"))
    unmanaged = table(tmp_path / "unmanaged.csv", ["Discovered asset name", "Manufacturer",
                                                   "IP address history"],
                      ["kiosk", "Example Ltd", "192.0.2.77"])
    h = read("falcon-ip-history", managed, unmanaged)
    assert len(h.sightings) == 7 and {s.name_is for s in h.sightings} == {"history"}
    assert (h.sightings[-1].name, h.sightings[-1].detail) == (
        "kiosk", {"manufacturer": "Example Ltd", "report": "unmanaged.csv"})
    # A list of assets with no sensor has no operating system column, and is whole without it.
    assert gaps(h) == []


# ── VMware ──

MASK = str(ipaddress.ip_network("192.0.2.0/24").netmask)
RVTOOLS: dict[str, list[list[Any]]] = {
    "dvPort": [["Port", "Switch", "VLAN"], ["users", "core", 20], ["core-DVUplinks-9", "core", None],
               ["carrier", "core", None]],
    "vPort": [["Host", "Port Group", "Switch", "VLAN"], ["esx-1.example.org", "backup", "vSwitch0", 30],
              ["esx-2.example.org", "backup", "vSwitch0", 30]],
    "vNetwork": [["VM", "Powerstate", "Network", "Mac Address", "IPv4 Address", "Annotation", "Cluster",
                  "Host", "OS according to the configuration file", "OS according to the VMware Tools"],
                 ["till-1", "poweredOn", "users", "02:00:00:00:00:01", "192.0.2.21, 192.0.2.22",
                  "Front\n  desk", "Main", "esx-1.example.org", "Example OS", "Example OS 3"]],
    "vSC_VMK": [["Host", "Port Group", "Mac Address", "DHCP", "IP Address", "Subnet mask", "Gateway"],
                ["esx-1.example.org", "backup", "02:00:00:00:00:02", False, "198.51.100.5",
                 MASK, "198.51.100.1"]],
}


def workbook(path: Path, **sheets: list[list[Any]] | None) -> Path:
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for name, rows in {**RVTOOLS, **sheets}.items():
        if rows is not None:
            ws = wb.create_sheet(name)
            for r in rows:
                ws.append(r)
    wb.save(path)
    return path


def test_rvtools_gives_segments_and_the_addresses_on_them(tmp_path):
    h = read("rvtools", workbook(tmp_path / "x.xlsx"), site="shop")
    assert [(g.site, g.name, g.vlan, g.subnet, g.switch, g.mode, g.detail) for g in h.segments] == [
        ("shop", "users", 20, None, "core", "", {"switch_type": "distributed"}),
        ("shop", "carrier", None, None, "core", "", {"switch_type": "distributed"}),
        ("shop", "backup", 30, None, "vSwitch0", "", {"switch_type": "standard"})]
    assert seen(h) == [("192.0.2.21", "till-1", "", "machine"), ("192.0.2.22", "till-1", "", "machine"),
                       ("198.51.100.5", "esx-1.example.org", "", "machine")]
    assert h.sightings[0].detail == {
        "portgroup": "users", "vlan": 20, "mac": "02:00:00:00:00:01", "power": "poweredOn",
        "os": "Example OS 3", "annotation": "Front desk", "cluster": "Main",
        "vm_host": "esx-1.example.org"}
    assert h.sightings[-1].detail == {
        "portgroup": "backup", "vlan": 30, "mac": "02:00:00:00:00:02", "gateway": "198.51.100.1",
        "role": "hypervisor host interface", "mask": MASK, "dhcp": "False"}
    assert h.notes["s"] == []


@pytest.mark.parametrize(("sheet", "column"), [
    ("vNetwork", "Annotation"), ("vNetwork", "Cluster"), ("vNetwork", "Host"),
    ("vSC_VMK", "Mac Address"), ("vSC_VMK", "DHCP"), ("vSC_VMK", "Gateway")])
def test_a_workbook_column_the_plan_is_thinner_without_is_one_gap(tmp_path, sheet, column):
    at = RVTOOLS[sheet][0].index(column)
    rows = [r[:at] + r[at + 1:] for r in RVTOOLS[sheet]]
    [said] = gaps(read("rvtools", workbook(tmp_path / "x.xlsx", **{sheet: rows})))
    assert f"no {column} column" in said


def test_either_operating_system_column_of_a_workbook_is_enough(tmp_path):
    rows = RVTOOLS["vNetwork"]
    one = read("rvtools", workbook(tmp_path / "x.xlsx", vNetwork=[r[:-1] for r in rows]))
    assert gaps(one) == [] and one.sightings[0].detail["os"] == "Example OS"
    [said] = gaps(read("rvtools", workbook(tmp_path / "x.xlsx", vNetwork=[r[:-2] for r in rows])))
    assert "No machine's operating system is read" in said


def test_a_workbook_with_no_networks_of_a_kind_is_whole(tmp_path):
    assert gaps(read("rvtools", workbook(tmp_path / "x.xlsx", vPort=RVTOOLS["vPort"][:1]))) == []


def test_a_column_that_is_there_and_blank_is_not_called_missing(tmp_path):
    rows = [RVTOOLS["vSC_VMK"][0], [*RVTOOLS["vSC_VMK"][1][:6], None]]
    h = read("rvtools", workbook(tmp_path / "x.xlsx", vSC_VMK=rows))
    assert gaps(h) == [] and "gateway" not in h.sightings[-1].detail


@pytest.mark.parametrize(("sheets", "said"), [
    ({"vSC_VMK": None}, "no vSC_VMK sheet"),
    ({"dvPort": [["Port", "Switch"], ["users", "core"]]}, "no VLAN column"),
    ({"dvPort": [["Port", "Switch", "VLAN"], ["users", "core", "many"], ["b", "core", 4096]]},
     "values under VLAN on the dvPort sheet that are not a VLAN number, left out: 2"),
    ({"dvPort": [["Port", "Switch", "VLAN"], ["users", "core", "=19+1"]]}, "not a VLAN number, left out: 1"),
    ({"vNetwork": [*RVTOOLS["vNetwork"], ["till-2", "poweredOn", "users", "", "=A1"]]},
     "values under IPv4 Address that are not an address, left out: 1"),
    ({"vPort": [["Port Group", "Switch", "VLAN"], ["users", "a", 21]]},
     "1 standard port group has the name of a distributed one"),
    ({"vPort": [["Port Group", "Switch", "VLAN"], ["backup", "a", 30], ["backup", "a", 31]]},
     "1 port group is listed with more than one VLAN"),
])
def test_a_workbook_read_in_part_says_what_was_left_out(tmp_path, sheets, said):
    found = gaps(read("rvtools", workbook(tmp_path / "x.xlsx", **sheets)))
    assert len(found) == 1 and said in found[0] and "x.xlsx" in found[0]


@pytest.mark.parametrize(("sheets", "why"), [
    (dict.fromkeys(RVTOOLS) | {"vInfo": [["VM"], ["a"]]}, "none of the sheets the plan reads"),
    ({"vNetwork": RVTOOLS["vNetwork"][:1]}, "no rows"),
    ({"vNetwork": [["VM", "Address"], ["a", "192.0.2.4"]]}, "no IPv4 Address column"),
    ({"vNetwork": [["VM", "IPv4 Address"], ["a", None]]}, "no row has a value under IPv4 Address"),
    ({"vPort": []}, "no heading row"),
])
def test_a_workbook_the_plan_cannot_use_is_refused_by_name(tmp_path, sheets, why):
    with pytest.raises(IpamError, match=why) as refused:
        read("rvtools", workbook(tmp_path / "x.xlsx", **sheets))
    assert "x.xlsx" in str(refused.value) and "could not be read" not in str(refused.value)


def test_a_damaged_workbook_is_refused_by_name(tmp_path):
    import zipfile
    path = tmp_path / "x.xlsx"
    path.write_bytes(b"not a workbook")
    with pytest.raises(IpamError, match=r"x\.xlsx could not be read"):
        read("rvtools", path)
    # A workbook that opens and holds a sheet that does not parse.
    whole = workbook(tmp_path / "whole.xlsx")
    with zipfile.ZipFile(whole) as old, zipfile.ZipFile(path, "w") as new:
        for item in old.namelist():
            data = old.read(item)
            new.writestr(item, data[:len(data) // 2] if item.endswith("sheet3.xml") else data)
    with pytest.raises(IpamError, match=r"x\.xlsx could not be read"):
        read("rvtools", path)


def lists(folder: Path, label: str = "East", **changed: list[list[str]] | None) -> Path:
    folder.mkdir(exist_ok=True)
    for name, rows in ({
            "vmsForDatacenter_Name": [
                ["Name", "State", "Host", "Cluster", "Guest OS", "IP Address", "MAC Address", "DNS Name",
                 "Notes"],
                ["till-1", "Powered On", "esx-1.example.org", "Main", "Example OS 3",
                 "192.0.2.21, 2001:db8::21", "02:00:00:00:00:01", "till-1.example.org", "Front desk"]],
            "dvpgForVCenter_Name": [
                ["Name", "Distributed Switch", "VLAN ID"], ["users", "core", "VLAN access: 20"],
                ["carrier", "core", "VLAN trunk: 10, 20-29"],
                ["core-DVUplinks", "core", "VLAN trunk: 0-4094"]],
            "stdnwsForVCenter_Name": [["Name", "Type"], ["backup", "Network"]]} | changed).items():
        if rows is not None:
            table(folder / f"{name}{f' {label}' if label else ''}.csv", *rows, encoding="utf-8-sig")
    return folder


def test_the_vsphere_lists_give_segments_and_every_address_a_guest_reports(tmp_path):
    h = read("vsphere-export", lists(tmp_path), vcenter="East", site="shop")
    assert [(g.site, g.name, g.vlan, g.switch, g.mode, g.trunk_vlans, g.detail["switch_type"])
            for g in h.segments] == [
        ("shop", "users", 20, "core", "access", "", "distributed"),
        ("shop", "carrier", None, "core", "trunk", "10, 20-29", "distributed"),
        ("shop", "backup", None, "standard switch (per host)", "", "", "standard")]
    assert [s.ip for s in h.sightings] == ["192.0.2.21", "2001:db8::21"]
    assert h.sightings[0].detail == {
        "mac": "02:00:00:00:00:01", "power": "Powered On", "os": "Example OS 3",
        "dns_name": "till-1.example.org", "annotation": "Front desk", "cluster": "Main",
        "vm_host": "esx-1.example.org"}
    assert h.notes["s"] == []


def test_a_source_takes_one_vcenters_lists(tmp_path):
    lists(tmp_path, "")
    assert len(read("vsphere-export", tmp_path).segments) == 3
    lists(tmp_path, "East")
    with pytest.raises(IpamError, match="2 exports that could be dvpgForVCenter_Name.csv.*vcenter"):
        read("vsphere-export", tmp_path)
    assert len(read("vsphere-export", tmp_path, vcenter="East").segments) == 3
    with pytest.raises(IpamError, match="holds no dvpgForVCenter_Name West.csv"):
        read("vsphere-export", tmp_path, vcenter="West")


@pytest.mark.parametrize("name", ["vmsForDatacenter_Name", "dvpgForVCenter_Name", "stdnwsForVCenter_Name"])
def test_a_missing_vsphere_list_is_refused(tmp_path, name):
    with pytest.raises(IpamError, match=name):
        read("vsphere-export", lists(tmp_path, **{name: None}), vcenter="East")


VSPHERE_NEEDS = {"vmsForDatacenter_Name": "IP Address", "dvpgForVCenter_Name": "VLAN ID",
                 "stdnwsForVCenter_Name": "Name"}


@pytest.mark.parametrize(("name", "column"), VSPHERE_NEEDS.items())
def test_a_vsphere_list_that_cannot_be_used_is_refused_by_name(tmp_path, name, column):
    path = lists(tmp_path) / f"{name} East.csv"
    whole = path.read_text(encoding="utf-8-sig")
    for text, encoding in ((whole.replace(column, "Renamed", 1), "utf-8"), (whole, "utf-16"), ("", "utf-8")):
        path.write_text(text, encoding=encoding)
        with pytest.raises(IpamError, match=re.escape(f"{name} East.csv")):
            read("vsphere-export", tmp_path, vcenter="East")


@pytest.mark.parametrize("name", ["vmsForDatacenter_Name", "dvpgForVCenter_Name"])
def test_a_vsphere_list_cut_part_way_says_so(tmp_path, name):
    path = lists(tmp_path) / f"{name} East.csv"
    whole = path.read_text(encoding="utf-8-sig").rstrip()
    path.write_text(whole + "\n" + whole[whole.rindex("\n") + 1:][:4])
    assert any(f"{name} East.csv" in g for g in gaps(read("vsphere-export", tmp_path, vcenter="East")))


def test_a_formula_in_a_vsphere_or_azure_address_is_text_and_not_an_address(tmp_path):
    formula = '=HYPERLINK("https://example.org","192.0.2.2")'
    (tmp_path / "vc").mkdir()
    rows = [["Name", "State", "Host", "Cluster", "Guest OS", "IP Address", "MAC Address", "DNS Name",
             "Notes"],
            *[[name, "", "", "", "", ip, "", "", ""] for name, ip in (("till-1", "192.0.2.21"),
                                                                     ("till-2", formula))]]
    h = read("vsphere-export", lists(tmp_path / "vc", vmsForDatacenter_Name=rows), vcenter="East")
    assert [s.ip for s in h.sightings] == ["192.0.2.21"]
    assert any("under IP Address that are not an address" in g for g in gaps(h))
    (tmp_path / "az").mkdir()
    h = read("azure-network", azure(tmp_path / "az", public_ips=[{"name": "a", "ipAddress": formula}]))
    assert "192.0.2.2" not in {s.ip for s in h.sightings} and any("under ipAddress" in g for g in gaps(h))


def test_a_vlan_cell_that_cannot_be_read_is_said(tmp_path):
    rows = [["Name", "Distributed Switch", "VLAN ID"], ["users", "core", "VLAN access: 20"],
            ["odd", "core", "VLAN access: 10,20"], ["other", "core", "Private VLAN"]]
    h = read("vsphere-export", lists(tmp_path, dvpgForVCenter_Name=rows), vcenter="East")
    [said] = gaps(h)
    assert "2 cells under VLAN ID" in said
    assert {g.name: g.vlan for g in h.segments} == {"users": 20, "odd": None, "other": None,
                                                    "backup": None}


def test_a_subnet_is_read_from_a_segments_name_only_when_the_plan_says_how(tmp_path):
    def subnets(names: list[str], **rule: Any) -> tuple[list[str | None], list[str]]:
        rows = [["Name", "Distributed Switch", "VLAN ID"], *[[n, "core", "VLAN access: 5"] for n in names]]
        lists(tmp_path, dvpgForVCenter_Name=rows, stdnwsForVCenter_Name=[["Name"]])
        h = read("vsphere-export", tmp_path, vcenter="East", **rule)
        return [g.subnet for g in h.segments], gaps(h)

    names = ["users (192.0.2.64/26)", "spare"]
    assert subnets(names) == ([None, None], [])
    whole = r"\((?P<network>[\d.]+)/(?P<prefix>\d+)\)"
    assert subnets(names, subnet_in_name={"pattern": whole}) == (["192.0.2.64/26", None], [])
    # A name may give only the octets that matter; the rest are zero.
    part = r"net (?P<network>[\da-f.:]+)"
    assert subnets(["users net 198.51.100"], subnet_in_name={
        "pattern": part, "prefix_length": 24}) == (["198.51.100.0/24"], [])
    assert subnets(["users net 2001:db8::"], subnet_in_name={
        "pattern": part, "prefix_length": 32}) == (["2001:db8::/32"], [])
    found, said = subnets(["users (192.0.2.999/26)"], subnet_in_name={"pattern": whole})
    assert found == [None] and "that give no network, left out: 1" in said[0]


@pytest.mark.parametrize(("rule", "why"), [
    ("192", "needs a `pattern:`"), ({"prefix_length": 24}, "needs a `pattern:`"),
    ({"pattern": "("}, "cannot be read"), ({"pattern": "x", "prefix_length": 24}, "named `network`"),
    ({"pattern": "(?P<network>x)"}, "prefix length once"),
    ({"pattern": "(?P<network>x)(?P<prefix>y)", "prefix_length": 24}, "prefix length once"),
    ({"pattern": "(?P<network>x)", "prefix_length": "24"}, "whole number"),
    ({"pattern": "(?P<network>x)", "prefix_length": 24, "site": "a"}, "unknown keys site"),
])
def test_a_rule_for_subnets_in_names_is_checked(tmp_path, rule, why):
    with pytest.raises(IpamError, match=f"source s: subnet_in_name.*{why}"):
        read("vsphere-export", lists(tmp_path), vcenter="East", subnet_in_name=rule)


# ── PRTG ──

def test_the_prtg_device_table_labels_the_address_each_device_is_watched_at(tmp_path):
    h = read("prtg-devices", table(tmp_path / "x.csv", *three("prtg-devices")))
    assert seen(h)[0] == ("192.0.2.1", "Printer 1", "", "label")
    assert h.sightings[0].detail == {"group": "Printers", "probe": "Local probe", "status": "Up"}


def test_the_prtg_device_table_is_read_as_xml_and_a_short_one_says_so(tmp_path):
    def xml(total: int) -> Path:
        path = tmp_path / "x.xml"
        path.write_text(f'<devices totalcount="{total}"><item><objid>7</objid><device>Door</device>'
                        "<host>192.0.2.9</host><group>Site</group><probe>Local</probe>"
                        "<status>Up</status></item></devices>")
        return path
    assert seen(read("prtg-devices", xml(1))) == [("192.0.2.9", "Door", "", "label")]
    assert gaps(read("prtg-devices", xml(1))) == []
    [said] = gaps(read("prtg-devices", xml(4)))
    assert "holds 1 of the 4 objects" in said
    (tmp_path / "x.xml").write_text("<devices><item>")
    with pytest.raises(IpamError, match=r"x\.xml was not used"):
        read("prtg-devices", tmp_path / "x.xml")


def test_the_prtg_limits_are_the_library_readers_own():
    assert ipam_readers.READS["prtg-devices"].limits is prtg_sensors.ITEM_LIMITS


# ── Azure ──

VNET = "/subscriptions/x/resourceGroups/g/providers/Microsoft.Network/virtualNetworks/"
AZURE: dict[str, Any] = {
    "vnets.json": [{
        "name": "shop", "addressSpace": {"addressPrefixes": ["192.0.2.0/24"]},
        "subnets": [{"name": "tills", "addressPrefix": "192.0.2.0/26"},
                    {"name": "both", "addressPrefixes": ["192.0.2.64/26", "2001:db8::/64"]}],
        "virtualNetworkPeerings": [{"remoteVirtualNetwork": {"id": VNET + "head-office"},
                                    "remoteAddressSpace": {"addressPrefixes": ["198.51.100.0/24"]},
                                    "useRemoteGateways": True}]}],
    "nics.json": [
        {"name": "till-nic", "macAddress": "02-00-00-00-00-01",
         "virtualMachine": {"id": "/x/virtualMachines/till-1"}, "ipConfigurations": [
             {"privateIPAddress": "192.0.2.4", "privateIPAllocationMethod": "Dynamic",
              "subnet": {"id": VNET + "shop/subnets/tills"}}]},
        {"name": "store-nic", "privateEndpoint": {"id": "/x/privateEndpoints/store"},
         "ipConfigurations": [{"privateIPAddress": "192.0.2.5"}]}],
    "public-ips.json": [
        {"name": "front", "ipAddress": "203.0.113.4", "publicIPAllocationMethod": "Static",
         "ipConfiguration": {"id": "/x/providers/Microsoft.Network/loadBalancers/lb"}},
        {"name": "front-v6", "ipAddress": "2001:db8:1::4"}, {"name": "unused"}],
    "local-gateways.json": [{"name": "depot", "gatewayIpAddress": "203.0.113.9",
                             "localNetworkAddressSpace": {"addressPrefixes": [
                                 "198.51.100.7/32", "198.51.100.128/25"]}}],
    "route-tables.json": [{"name": "out", "routes": [
        {"addressPrefix": "0.0.0.0/0", "nextHopIpAddress": "192.0.2.70"},
        {"addressPrefix": "192.0.2.0/24", "nextHopType": "VnetLocal"}]}],
    "dns-resolver-endpoints.json": [{"name": "in", "properties": {
        "ipConfigurations": [{"privateIpAddress": "192.0.2.71"}]}}],
}


def azure(folder: Path, **changed: Any) -> Path:
    """The export with files replaced (by the name before ``.json``), or left out with ``...``."""
    for name, doc in (AZURE | {f"{k.replace('_', '-')}.json": v for k, v in changed.items()}).items():
        (folder / name).unlink(missing_ok=True)
        if doc is not ...:
            (folder / name).write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return folder


def test_the_azure_lists_declare_ranges_and_place_addresses(tmp_path):
    h = read("azure-network", azure(tmp_path), public_site="edge")
    assert {c: d["name"] for c, d in h.declared.items()} == {
        "192.0.2.0/24": "virtual network shop", "192.0.2.0/26": "subnet tills in shop",
        "192.0.2.64/26": "subnet both in shop", "2001:db8::/64": "subnet both in shop",
        "198.51.100.0/24": "address space of peered network head-office (gateway transit)",
        "203.0.113.4/32": "public IP resource front", "2001:db8:1::4/128": "public IP resource front-v6"}
    assert h.declared["203.0.113.4/32"]["site"] == "edge" and "site" not in h.declared["192.0.2.0/24"]
    assert [(s.ip, s.name, s.name_is, s.detail.get("role", "")) for s in h.sightings] == [
        ("192.0.2.4", "till-1", "machine", ""), ("192.0.2.5", "store", "alias", ""),
        ("203.0.113.4", "front", "alias", "public IP resource"),
        ("2001:db8:1::4", "front-v6", "alias", "public IP resource"),
        ("203.0.113.9", "depot", "label", "VPN peer defined in Azure"),
        ("198.51.100.7", "depot", "label", "prefix Azure routes to this VPN peer"),
        ("192.0.2.70", "next hop in route table out", "label", "route next hop"),
        ("192.0.2.71", "DNS resolver in", "label", "DNS resolver endpoint")]
    assert h.sightings[0].detail == {"interface": "till-nic", "allocation": "Dynamic",
                                     "azure_subnet": "tills", "mac": "02-00-00-00-00-01"}
    assert [s.detail["attached_to"] for s in h.sightings[2:4]] == [
        "Microsoft.Network/loadBalancers/lb", "nothing"]
    assert h.notes["s"] == []


def test_a_peered_network_the_list_holds_is_named_as_itself(tmp_path):
    peer = {"name": "head-office", "addressSpace": {"addressPrefixes": ["198.51.100.0/24"]}, "subnets": []}
    h = read("azure-network", azure(tmp_path, vnets=[*AZURE["vnets.json"], peer]))
    assert h.declared["198.51.100.0/24"]["name"] == "virtual network head-office"


def test_the_first_source_to_declare_a_range_names_it(tmp_path):
    h = Harvest()
    h.declared["192.0.2.0/24"] = {"source": "first", "name": "shop floor"}
    ipam_readers.read_azure_network({"id": "s"}, [azure(tmp_path)], h)
    assert h.declared["192.0.2.0/24"] == {"source": "first", "name": "shop floor"}


def test_an_azure_resource_may_be_printed_with_its_properties_nested(tmp_path):
    def nested(o: dict[str, Any]) -> dict[str, Any]:
        o = {k: [nested(x) for x in v] if isinstance(v, list) and v and isinstance(v[0], dict) else v
             for k, v in o.items() if k != "properties"} | {
                 k: v for k, v in o.get("properties", {}).items()}
        return {"name": o.pop("name", ""), "properties": o}
    flat = read("azure-network", azure(tmp_path))
    deep = read("azure-network", azure(tmp_path, **{
        k.removesuffix(".json"): [nested(o) for o in v] for k, v in AZURE.items()}))
    assert (deep.sightings, deep.declared) == (flat.sightings, flat.declared)
    assert gaps(deep) == []


@pytest.mark.parametrize("name", AZURE)
def test_an_azure_list_may_be_empty_or_missing_and_is_refused_when_damaged(tmp_path, name):
    key = name.removesuffix(".json")
    assert gaps(read("azure-network", azure(tmp_path, **{key: []}))) == []
    [said] = gaps(read("azure-network", azure(tmp_path, **{key: ...})))
    assert name in said and "is not in" in said
    for bad in ("", "{}", "not json", "[" * 200_000, '["a"]', '[{"other": 1}]'):
        with pytest.raises(IpamError, match=re.escape(name)):
            read("azure-network", azure(tmp_path, **{key: bad}))


def test_a_folder_with_none_of_the_azure_lists_is_refused(tmp_path):
    with pytest.raises(IpamError, match="holds none of the Azure lists"):
        read("azure-network", tmp_path)


@pytest.mark.parametrize(("changed", "said"), [
    ({"vnets": [{"name": "a", "addressSpace": ["x"], "subnets": []}]}, "under addressSpace"),
    ({"vnets": [{"name": "a", "addressSpace": {"addressPrefixes": ["wide", 7]}, "subnets": "none"}]},
     "under addressPrefixes not in the form the reader knows, left out: 2"),
    ({"nics": [{"ipConfigurations": ["x", {"privateIPAddress": "192.0.2.4"}]}]},
     "under ipConfigurations not in the form the reader knows, left out: 1"),
    ({"public_ips": [{"name": "a", "ipAddress": "soon"}]}, "under ipAddress"),
    ({"route_tables": [{"name": "a", "routes": [{"nextHopIpAddress": ["192.0.2.1"]}]}]},
     "under nextHopIpAddress"),
    ({"route_tables": ["x", *AZURE["route-tables.json"]]}, "1 object not in the form"),
    ({"public_ips": [{"name": "a"}]}, "no ipAddress property"),
])
def test_an_azure_value_of_another_form_is_left_out_and_said(tmp_path, changed, said):
    found = gaps(read("azure-network", azure(tmp_path, **changed)))
    assert any(said in g for g in found), found


# ── Microsoft Entra ──

SIGNIN = ["Date (UTC)", "Request ID", "Status", "IP address"]


def test_sign_ins_become_one_count_for_each_address(tmp_path):
    one = table(tmp_path / "one.csv", SIGNIN, ["2030-01-02T00:00:00Z", "a", "Success", "203.0.113.4"],
                ["2030-01-05T00:00:00Z", "b", "Success", "203.0.113.4"],
                ["2030-01-03T00:00:00Z", "c", "Failure", "2001:db8::4"])
    h = read("entra-signins", one)
    assert seen(h) == [("203.0.113.4", "internet egress seen in 2 sign-ins", "2030-01-05", "label"),
                       ("2001:db8::4", "internet egress seen in 1 sign-in", "2030-01-03", "label")]
    assert h.sightings[0].detail == {"role": "sign-in source address", "sign_ins": 2}
    # Two downloads of overlapping periods hold some sign-ins twice.
    two = table(tmp_path / "two.csv", SIGNIN, ["2030-01-05T00:00:00Z", "b", "Success", "203.0.113.4"],
                ["2030-01-06T00:00:00Z", "d", "Success", "203.0.113.4"])
    h = read("entra-signins", one, two)
    assert h.sightings[0].detail["sign_ins"] == 3 and h.sightings[0].seen == "2030-01-06"
    assert h.notes["s"] == ["two.csv: sign-ins an earlier file holds too, counted once: 1"]


def test_a_sign_in_log_that_carries_no_address_is_said_and_stops_nothing(tmp_path):
    some = table(tmp_path / "some.csv", SIGNIN, ["2030-01-02", "a", "Success", "203.0.113.4"])
    none = table(tmp_path / "none.csv", SIGNIN, ["2030-01-02", "b", "Success", ""],
                 ["2030-01-02", "c", "Success", ""])
    h = read("entra-signins", some, none)
    [said] = gaps(h)
    assert "2 of the 2 rows of none.csv have no address" in said and "no row has one" in said
    assert len(h.sightings) == 1


# ── in a plan ──

def test_a_plan_reads_them_with_nothing_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(ipam, "_installed", [])
    lists(tmp_path / "vc")
    (tmp_path / "az").mkdir()
    azure(tmp_path / "az")
    cfg = {"sites": [{"id": "shop", "ranges": ["192.0.2.0/24"]}],
           "sources": [{"id": "vc", "kind": "vsphere-export", "path": "vc", "vcenter": "East",
                        "site": "shop", "as_of": "2030-01-02"},
                       {"id": "az", "kind": "azure-network", "path": "az", "as_of": "2030-01-03"}]}
    plan = ipam.build(cfg, ipam.harvest(cfg, tmp_path))
    tills = next(s for s in plan["subnets"] if s["cidr"] == "192.0.2.0/26")
    assert [(a["ip"], a["machine_names"], a.get("assignment")) for a in tills["addresses"]] == [
        ("192.0.2.4", ["till-1"], "dynamic"), ("192.0.2.5", [], None),
        ("192.0.2.21", ["till-1"], None)]
    carrier = next(s for s in plan["segments"] if s["name"] == "carrier")
    assert (carrier["mode"], carrier["trunk_vlans"]) == ("trunk", "10, 20-29")
