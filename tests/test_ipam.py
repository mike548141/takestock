"""The IP address plan: reading sources, placing addresses, the checks, and the outputs."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest
import yaml

from takestock import config, ipam
from takestock.ipam import Harvest, IpamError, Segment, Sighting

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "example-widgets"
SAMPLE = SAMPLE_DIR / "targets" / "example-widgets.ipam.yaml"
EXPORTS = SAMPLE_DIR / "exports"


@pytest.fixture(scope="module")
def sample() -> dict:
    return ipam.build_plan(SAMPLE, EXPORTS, built_on="2030-03-02")


def subnet(plan: dict, cidr: str) -> dict:
    return next(s for s in plan["subnets"] if s["cidr"] == cidr)


def address(plan: dict, ip: str) -> dict:
    return next(a for s in plan["subnets"] for a in s["addresses"] if a["ip"] == ip)


def write_plan(tmp_path: Path, doc: dict, files: dict[str, str] | None = None) -> Path:
    exports = tmp_path / "exports"
    exports.mkdir(exist_ok=True)
    for name, text in (files or {}).items():
        (exports / name).parent.mkdir(parents=True, exist_ok=True)
        (exports / name).write_text(text, encoding="utf-8")
    path = tmp_path / "plan.ipam.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


def minimal(**extra) -> dict:
    doc = {"sites": [{"id": "lab", "name": "Lab", "kind": "lab", "ranges": ["192.0.2.0/24"]}],
           "subnets": [{"cidr": "192.0.2.0/25", "site": "lab", "purpose": "Benches"}],
           "sources": [{"id": "inv", "kind": "csv", "label": "Inventory", "path": "inv.csv",
                        "as_of": "2030-01-01", "columns": {"ip": "ip", "name": "host"}}]}
    doc.update(extra)
    return doc


# --- the sample organisation ---------------------------------------------------

def test_the_sample_counts_sites_by_the_kinds_its_plan_gives_them(sample):
    c = sample["counts"]
    assert c["sites"] == 4
    assert c["sites_by_kind"] == {"internet-facing": 1, "office": 2, "warehouse": 1}
    assert c["sites_planned"] == 1


def test_every_address_is_classed_by_the_strongest_evidence_for_it(sample):
    c = sample["counts"]
    assert (c["addresses_seen_in_use"], c["addresses_named_only"],
            c["addresses_documented_only"]) == (11, 2, 2)
    assert c["addresses"] == 15
    # DNS names it and the asset register sees it: seen in use wins, both are kept.
    app = address(sample, "192.0.2.10")
    assert app["evidence"] == ["observed", "named"]
    assert app["last_observed"] == "2030-02-27"
    assert "app-01.example.test" in app["names"]
    # Only DNS names it.
    assert address(sample, "203.0.113.9")["evidence"] == ["named"]
    # Only a dated document names it.
    doc = address(sample, "192.0.2.193")
    assert doc["evidence"] == ["documented"] and doc["last_documented"] == "2030-02-10"


def test_addresses_go_to_the_most_specific_subnet_with_their_source(sample):
    assert [a["ip"] for a in subnet(sample, "192.0.2.0/26")["addresses"]] == [
        "192.0.2.10", "192.0.2.11", "192.0.2.12"]
    v6 = subnet(sample, "2001:db8:10:1::/64")
    assert [a["ip"] for a in v6["addresses"]] == ["2001:db8:10:1::10"]
    assert v6["usable"] == 2 ** 64


def test_a_roaming_source_cannot_found_a_subnet_and_says_why_each_sighting_was_set_aside(sample):
    aside = sample["set_aside"]["laptop-checkins"]
    assert aside == {
        "loopback": 1,
        "unspecified": 1,
        "inside a machine: container bridge on staff laptops": 1,
        "outside every subnet in the plan (a roaming source)": 1,
        "inside Warehouse, but not an address Asset register export holds": 1,
        "inside 192.0.2.192/27, which only Network diagram, Asset register export may populate": 1,
    }
    # Its one sighting inside a subnet at a site with no authoritative source is kept.
    assert address(sample, "192.0.2.70")["sources"] == ["laptop-checkins"]
    assert not any(s["cidr"].startswith("2001:db8:99") for s in sample["subnets"])


def test_the_checks_are_found_in_the_data(sample):
    ch = sample["checks"]
    assert [(i["ip"], i["name_conflict"]) for i in ch["name_conflicts"]] == [
        ("192.0.2.130", ["print-01", "print-02"])]
    assert ch["vlan_conflicts"] == [{"site": "warehouse", "vlan": 40,
                                     "subnets": ["198.51.100.64/26", "198.51.100.192/27"]}]
    assert [(i["ip"], i["site_stated"]) for i in ch["site_disagreements"]] == [
        ("198.51.100.20", ["Head office"])]
    assert [(i["ip"], i["not_in_authoritative_source"])
            for i in ch["not_in_authoritative_source"]] == [("198.51.100.193", "Asset register export")]
    assert [i["ip"] for i in ch["only_in_superseded"]] == ["192.0.2.12"]
    assert ch["no_addresses_found"] == ["203.0.113.16/28"]
    assert ch["documented_only"] == ["203.0.113.16/28"]


def test_a_dual_stack_vlan_is_not_a_conflict(sample):
    # VLAN 10 at the head office carries one IPv4 and one IPv6 subnet.
    assert not any(c["site"] == "head-office" for c in sample["checks"]["vlan_conflicts"])
    assert "head-office:10" in subnet(sample, "2001:db8:10:1::/64")["vlans"]


def test_a_superseded_source_gives_previous_names(sample):
    db = address(sample, "192.0.2.11")
    assert db["machine_names"] == ["db-01"]
    assert db["previous_names"] == ["file-01"]
    assert "only_in_superseded" not in db


def test_the_mirror_pairs_subnets_by_position(sample):
    (m,) = sample["mirrors"]
    assert m["left"]["label"] == "Head office" and m["right"]["label"] == "Warehouse"
    assert [(r["position"], r["left"], r["right"]) for r in m["rows"]] == [
        ("+0 /26", "192.0.2.0/26", "198.51.100.0/26"),
        ("+64 /26", "192.0.2.64/26", "198.51.100.64/26"),
        ("+128 /27", "192.0.2.128/27", None),
        ("+192 /27", "192.0.2.192/27", "198.51.100.192/27"),
    ]
    assert (m["both"], m["left_only"], m["right_only"]) == (3, 1, 0)


def test_sources_carry_their_notes_and_evidence_class(sample):
    by_id = {s["id"]: s for s in sample["sources"]}
    assert by_id["dns"]["evidence_class"] == "named"
    assert by_id["network-diagram"]["evidence_class"] == "documented"
    assert "1 value in the address column was not an address and was skipped" in (
        by_id["asset-register"]["notes"])


def test_a_declared_scope_overrides_the_computed_one(sample):
    assert subnet(sample, "203.0.113.0/28")["scope"] == "public"
    assert subnet(sample, "192.0.2.0/26")["scope"] == "private"


# --- the plan file never asserts an address ---------------------------------------

def test_a_subnet_entry_cannot_list_addresses(tmp_path):
    doc = minimal()
    doc["subnets"][0]["addresses"] = ["192.0.2.1"]
    path = write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"})
    with pytest.raises(IpamError, match="cannot list addresses"):
        ipam.build_plan(path, tmp_path / "exports")


@pytest.mark.parametrize("source", ["inv", "nowhere"])
def test_a_documented_address_must_name_a_document_source(tmp_path, source):
    doc = minimal(documented_addresses=[{"ip": "192.0.2.5", "name": "x", "source": source}])
    path = write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"})
    with pytest.raises(IpamError, match="must be a declared source of kind"):
        ipam.build_plan(path, tmp_path / "exports")


def test_an_unknown_site_or_source_is_refused(tmp_path):
    doc = minimal()
    doc["subnets"][0]["site"] = "nowhere"
    with pytest.raises(IpamError, match="unknown site"):
        ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")
    doc = minimal()
    doc["subnets"][0]["evidence"] = ["nothing"]
    with pytest.raises(IpamError, match="unknown source"):
        ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")


# --- readers -------------------------------------------------------------------------

def test_the_csv_reader_names_a_missing_column(tmp_path):
    path = write_plan(tmp_path, minimal(), {"inv.csv": "address,host\n192.0.2.1,a\n"})
    with pytest.raises(IpamError, match="has no column 'ip'"):
        ipam.build_plan(path, tmp_path / "exports")


def test_the_csv_reader_refuses_an_unknown_column_key(tmp_path):
    doc = minimal()
    doc["sources"][0]["columns"]["colour"] = "c"
    path = write_plan(tmp_path, doc, {"inv.csv": "ip,host,c\n"})
    with pytest.raises(IpamError, match="unknown column keys colour"):
        ipam.build_plan(path, tmp_path / "exports")


def test_the_csv_reader_reads_several_addresses_a_delimiter_and_optional_columns(tmp_path):
    doc = minimal()
    doc["sources"][0].update(delimiter=";", columns={"ip": "addr", "name": "host",
                                                      "date": "when", "mac": "hw"})
    text = ("host;addr;when;hw\n"
            "bench-01;192.0.2.1, 192.0.2.2 | 2001:db8::1;2030-01-02T03:04:05;02:00:00:00:00:01\n")
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": text}), tmp_path / "exports")
    a = address(plan, "192.0.2.2")
    assert a["names"] == ["bench-01"] and a["last_observed"] == "2030-01-02"
    assert a["sightings"][0]["mac"] == "02:00:00:00:00:01"
    assert plan["set_aside"]["inv"] == {"outside every subnet in the plan": 1}


def test_a_missing_export_is_an_error_not_a_silent_gap(tmp_path):
    path = write_plan(tmp_path, minimal())
    with pytest.raises(IpamError, match="missing"):
        ipam.build_plan(path, tmp_path / "exports")


def test_source_paths_default_to_the_workspace_inbox(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "inv.csv").write_text("ip,host\n192.0.2.9,bench-09\n", encoding="utf-8")
    path = write_plan(tmp_path, minimal())
    config.set_workspace(tmp_path)
    plan = ipam.build_plan(path)
    assert address(plan, "192.0.2.9")["names"] == ["bench-09"]


def test_the_dns_reader_reads_zone_files_and_private_zone_exports(tmp_path):
    zone = ("$ORIGIN example.test.\n@ IN TXT \"v=spf1 ip4:192.0.2.7 ip4:192.0.2.64/26 -all\"\n"
            "web IN A 192.0.2.5\nweb IN AAAA 2001:db8::5\n")
    private = json.dumps([{"fqdn": "db.example.test.", "type": "A",
                           "ttl": 300, "aRecords": [{"ipv4Address": "192.0.2.6"}]}])
    doc = minimal(sources=[{"id": "dns", "kind": "dns-zones", "path": "dns"}])
    path = write_plan(tmp_path, doc, {"dns/example.test.zone": zone,
                                      "dns/private/example.test.json": private})
    plan = ipam.build_plan(path, tmp_path / "exports")
    names = {a["ip"]: (a["names"], a["sightings"][0]["name_is"])
             for s in plan["subnets"] for a in s["addresses"]}
    assert names == {"192.0.2.5": (["web.example.test"], "alias"),
                     "192.0.2.6": (["db.example.test"], "alias"),
                     "192.0.2.7": (["authorised mail sender for example.test"], "label")}
    assert plan["set_aside"]["dns"] == {"outside every subnet in the plan": 1}


# --- the reader registry -------------------------------------------------------------

@pytest.fixture()
def clean_registry(monkeypatch):
    monkeypatch.setattr(ipam, "READERS", dict(ipam.READERS))
    monkeypatch.setattr(ipam, "_installed", [])
    monkeypatch.setattr(ipam, "_loaded", {})


class EntryPoint:
    """An installed package's offer of a reader, as package metadata gives it."""

    def __init__(self, name: str, value: str, note: str = "") -> None:
        self.name, self.value, self._note = name, value, note

    def load(self):
        if not self._note:
            raise ImportError("no such module")

        def read(src, paths, h):
            h.notes[src["id"]].append(self._note)
        return read


def installed(monkeypatch, *offers: EntryPoint) -> None:
    monkeypatch.setattr(ipam, "_installed", None)
    monkeypatch.setattr(ipam.metadata, "entry_points",
                        lambda group: list(offers) if group == ipam.ENTRY_POINT_GROUP else [])


def notes_of(tmp_path: Path, **source) -> list[str]:
    """The notes a plan with one source of these keys gives it."""
    doc = minimal(sources=[{"id": "p", "path": "p.csv", **source}])
    files = {"p.csv": "ip,host\n192.0.2.10,bench-01\n"}
    plan = ipam.build_plan(write_plan(tmp_path, doc, files), tmp_path / "exports")
    return plan["sources"][0]["notes"]


def test_an_organisation_can_plug_in_its_own_reader(tmp_path, clean_registry):
    def read_switches(src: dict, paths: list[Path], h: Harvest) -> None:
        for line in paths[0].read_text().splitlines():
            vlan, cidr, name = line.split(",")
            h.segments.append(Segment(src["id"], "lab", name, int(vlan), cidr, "sw-01"))
        h.declared["198.51.100.0/24"] = {"source": src["id"], "name": "management range"}
        h.sightings.append(Sighting("192.0.2.200", "sw-01", src["id"], "2030-01-03", {}, "machine"))

    ipam.register_reader("switch-export", read_switches)
    doc = minimal(sources=[{"id": "sw", "kind": "switch-export", "label": "Switch export",
                            "path": "sw.txt", "as_of": "2030-01-03"}])
    text = "10,192.0.2.128/25,users\n20,192.0.2.128/25,voice\n"
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"sw.txt": text}), tmp_path / "exports")
    users = subnet(plan, "192.0.2.128/25")
    assert users["origin"] == "declared by a source" and users["site"] == "lab"
    assert [s["name"] for s in users["segments"]] == ["users", "voice"]
    assert [a["ip"] for a in users["addresses"]] == ["192.0.2.200"]
    assert subnet(plan, "198.51.100.0/24")["purpose"] == "Management range"
    assert subnet(plan, "198.51.100.0/24")["site"] == ipam.NO_SITE
    assert plan["counts"]["segments"] == 2


def test_a_subnet_a_source_declares_is_as_strong_as_that_source(tmp_path, clean_registry):
    # A reading of a running system lists its networks: measured, like its addresses.
    def read_platform(src: dict, paths: list[Path], h: Harvest) -> None:
        h.declared[{"live": "198.51.100.0/26", "names": "198.51.100.64/26"}[src["id"]]] = {
            "source": src["id"], "name": "network"}
        if src["id"] == "live":
            h.segments.append(Segment("live", "lab", "users", 20, "198.51.100.128/26", "sw-01"))

    ipam.register_reader("platform-export", read_platform)
    doc = minimal(sources=[{"id": "live", "kind": "platform-export", "path": "pf.txt"},
                           {"id": "names", "kind": "platform-export", "path": "pf.txt",
                            "evidence": "named"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"pf.txt": ""}), tmp_path / "exports")
    assert subnet(plan, "198.51.100.0/26")["confidence"] == "measured"
    assert subnet(plan, "198.51.100.128/26")["confidence"] == "measured"
    assert subnet(plan, "198.51.100.64/26")["confidence"] == "declared"
    assert {subnet(plan, c)["origin"] for c in ("198.51.100.0/26", "198.51.100.64/26")} == {
        "declared by a source"}


def test_a_segment_only_a_replaced_source_lists_is_not_counted(tmp_path, clean_registry):
    def read_switches(src: dict, paths: list[Path], h: Harvest) -> None:
        for line in paths[0].read_text().splitlines():
            vlan, cidr, name, kind = line.split(",")
            h.segments.append(Segment(src["id"], "lab", name, int(vlan), cidr or None, "sw-01",
                                      {"segment_kind": kind}))

    ipam.register_reader("switch-export", read_switches)
    old = "10,192.0.2.128/26,users,shared\n10,192.0.2.192/26,retired,shared\n30,,local,host\n"
    new = "10,192.0.2.128/26,users,shared\n"
    sources = [{"id": "old", "kind": "switch-export", "label": "Old switch list",
                "path": "old.txt", "as_of": "2030-01-01"},
               {"id": "new", "kind": "switch-export", "label": "New switch list",
                "path": "new.txt", "as_of": "2030-02-01", "supersedes": ["old"]}]
    files = {"old.txt": old, "new.txt": new, "none.txt": ""}
    plan = ipam.build_plan(write_plan(tmp_path, minimal(sources=sources), files), tmp_path / "exports")
    rows = {s["name"]: s for s in plan["segments"]}
    assert rows["retired"]["superseded_by"] == "New switch list"
    assert rows["local"]["superseded_by"] == "New switch list"
    assert "superseded_by" not in rows["users"]
    assert (plan["counts"]["segments"], plan["counts"]["segments_superseded"]) == (1, 2)
    assert plan["counts"]["vlans"] == 1
    # Two subnets on VLAN 10 only while the retired segment is counted.
    assert plan["checks"]["vlan_conflicts"] == []
    # The older source's statement that the subnet existed is still kept, with its date.
    assert subnet(plan, "192.0.2.192/26")["evidence"] == ["old"]

    # A newer source that would never list host-local segments cannot retire one.
    sources[1]["cannot_see"] = {"segment_kind": ["Host"]}
    plan = ipam.build_plan(write_plan(tmp_path, minimal(sources=sources), files), tmp_path / "exports")
    rows = {s["name"]: s for s in plan["segments"]}
    assert "superseded_by" not in rows["local"] and rows["retired"]["superseded_by"]

    # A newer source that lists no segments at all says nothing about them.
    sources[1].pop("cannot_see")
    sources[1]["path"] = "none.txt"
    plan = ipam.build_plan(write_plan(tmp_path, minimal(sources=sources), files), tmp_path / "exports")
    assert not any(s.get("superseded_by") for s in plan["segments"])
    assert plan["counts"]["segments"] == 3


def test_a_declared_site_range_outranks_the_site_a_source_reports(tmp_path, clean_registry):
    # A platform export taken at one site reports networks that live at another.
    def read_platform(src: dict, paths: list[Path], h: Harvest) -> None:
        h.segments.append(Segment(src["id"], "lab", "shared", 30, "198.51.100.0/26", "sw-01"))
        h.segments.append(Segment(src["id"], "lab", "nowhere", 40, "203.0.113.0/26", "sw-01"))
        h.declared["198.51.100.64/26"] = {"source": src["id"], "name": "storage", "site": "lab"}
        h.declared["203.0.113.64/26"] = {"source": src["id"], "name": "edge", "site": "lab"}

    ipam.register_reader("platform-export", read_platform)
    doc = minimal(sources=[{"id": "pf", "kind": "platform-export", "path": "pf.txt",
                            "as_of": "2030-01-03"}])
    doc["sites"].append({"id": "branch", "name": "Branch", "ranges": ["198.51.100.0/24"]})
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"pf.txt": ""}), tmp_path / "exports")
    assert subnet(plan, "198.51.100.0/26")["site"] == "branch"
    assert subnet(plan, "198.51.100.64/26")["site"] == "branch"
    # No declared range holds these, so the source's own site stands.
    assert subnet(plan, "203.0.113.0/26")["site"] == "lab"
    assert subnet(plan, "203.0.113.64/26")["site"] == "lab"
    # The segment keeps the site its source reported.
    assert {s["name"]: s["site"] for s in plan["segments"]}["shared"] == "lab"


def test_the_registry_refuses_a_duplicate_a_document_kind_and_an_unknown_kind(tmp_path, clean_registry):
    with pytest.raises(ValueError, match="already registered"):
        ipam.register_reader("csv", ipam.read_csv)
    with pytest.raises(ValueError, match="document kind"):
        ipam.register_reader("document", ipam.read_csv)
    doc = minimal(sources=[{"id": "x", "kind": "no-such-kind", "path": "x"}])
    with pytest.raises(IpamError, match="no reader for kind 'no-such-kind'"):
        ipam.build_plan(write_plan(tmp_path, doc), tmp_path / "exports")


def test_readers_are_found_through_entry_points(tmp_path, clean_registry, monkeypatch):
    installed(monkeypatch, EntryPoint("from-plugin", "acme.readers:read", "read by acme"))
    assert notes_of(tmp_path, kind="from-plugin") == ["read by acme"]


def test_a_kind_takestock_and_a_package_both_read_is_not_settled_in_silence(tmp_path, clean_registry,
                                                                           monkeypatch):
    installed(monkeypatch, EntryPoint("csv", "acme.readers:read", "read by acme"))
    columns = {"ip": "ip", "name": "host"}
    with pytest.raises(IpamError, match="source p: more than one reader is offered for 'csv'.*"
                                        "module: acme.readers, module: takestock"):
        notes_of(tmp_path, kind="csv", columns=columns)
    assert notes_of(tmp_path, kind="csv", module="acme.readers") == ["read by acme"]
    assert notes_of(tmp_path, kind="csv", columns=columns, module="takestock") == ["1 row read"]
    with pytest.raises(IpamError, match="no reader for 'csv' is offered by module 'other'"):
        notes_of(tmp_path, kind="csv", module="other")
    # A kind only one of them reads needs no choice.
    installed(monkeypatch, EntryPoint("other-kind", "acme.readers:read", "read by acme"))
    assert notes_of(tmp_path, kind="csv", columns=columns) == ["1 row read"]


def test_two_packages_offering_one_kind_is_not_settled_in_silence(tmp_path, clean_registry,
                                                                  monkeypatch):
    first = EntryPoint("badge-log", "acme.readers:read", "read by acme")
    installed(monkeypatch, first, EntryPoint("badge-log", "globex:read", "read by globex"))
    with pytest.raises(IpamError, match="module: acme.readers, module: globex"):
        notes_of(tmp_path, kind="badge-log")
    assert notes_of(tmp_path, kind="badge-log", module="globex") == ["read by globex"]
    # The same reader offered twice is one offer.
    installed(monkeypatch, first, first)
    assert notes_of(tmp_path, kind="badge-log") == ["read by acme"]


def test_a_reader_registered_in_code_is_the_one_used(tmp_path, clean_registry, monkeypatch):
    installed(monkeypatch, EntryPoint("csv", "acme.readers:read", "read by acme"))
    ipam.register_reader("csv", lambda src, paths, h: h.notes[src["id"]].append("in code"),
                         replace=True)
    assert notes_of(tmp_path, kind="csv") == ["in code"]
    assert notes_of(tmp_path, kind="csv", module="acme.readers") == ["read by acme"]


def test_a_package_whose_reader_does_not_load_stops_the_build(tmp_path, clean_registry, monkeypatch):
    installed(monkeypatch, EntryPoint("badge-log", "acme.readers:read"))
    with pytest.raises(IpamError, match="'badge-log' in module 'acme.readers' could not be loaded: "
                                        "ImportError"):
        notes_of(tmp_path, kind="badge-log")
    # It is loaded only when a source needs it.
    assert notes_of(tmp_path, kind="csv", columns={"ip": "ip"}) == ["1 row read"]


# --- placement rules on small plans --------------------------------------------------

def test_two_names_on_a_dynamic_subnet_are_not_a_conflict(tmp_path):
    doc = minimal()
    doc["subnets"].append({"cidr": "192.0.2.128/25", "site": "lab", "addressing": "dynamic"})
    text = "ip,host\n192.0.2.1,a\n192.0.2.1,b\n192.0.2.129,c\n192.0.2.129,d\n"
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": text}), tmp_path / "exports")
    assert [i["ip"] for i in plan["checks"]["name_conflicts"]] == ["192.0.2.1"]


def test_an_address_history_names_past_holders_without_a_conflict(tmp_path):
    doc = minimal()
    doc["sources"].append({"id": "past", "kind": "csv", "label": "Address history",
                           "path": "past.csv", "as_of": "2030-01-02", "name_is": "history",
                           "columns": {"ip": "addresses", "name": "device"}})
    files = {"inv.csv": "ip,host\n192.0.2.5,bench-05\n",
             "past.csv": "device,addresses\nbench-07,192.0.2.5 192.0.2.6\nbench-08,192.0.2.5\n"}
    plan = ipam.build_plan(write_plan(tmp_path, doc, files), tmp_path / "exports")
    held = address(plan, "192.0.2.5")
    assert held["names"] == ["bench-05", "bench-07", "bench-08"]
    assert held["machine_names"] == ["bench-05"]
    assert "name_conflict" not in held and not plan["checks"]["name_conflicts"]
    only_past = address(plan, "192.0.2.6")
    assert only_past["machine_names"] == [] and only_past["evidence"] == ["observed"]


def test_each_address_carries_how_it_was_given_out_and_its_vlans(tmp_path, clean_registry):
    def read_hosts(src: dict, paths: list[Path], h: Harvest) -> None:
        h.sightings.append(Sighting("192.0.2.3", "hv-01", src["id"], "", {"dhcp": False, "vlan": 30}))
        h.sightings.append(Sighting("192.0.2.4", "hv-02", src["id"], "", {"dhcp": "true"}))

    ipam.register_reader("host-settings", read_hosts)
    doc = minimal()
    doc["sources"][0]["columns"].update(assignment="alloc", vlan="vlan")
    doc["sources"].append({"id": "hosts", "kind": "host-settings", "label": "Host settings",
                           "path": "hosts.txt"})
    text = ("ip,host,alloc,vlan\n192.0.2.1,bench-01,Static,20\n192.0.2.2,bench-02,,\n"
            "192.0.2.4,hv-02,Static,\n")
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": text, "hosts.txt": ""}),
                           tmp_path / "exports")
    one = address(plan, "192.0.2.1")
    assert (one["assignment"], one["assignment_basis"], one["vlans"]) == (
        "static", ["Inventory: allocation static"], [20])
    assert "assignment" not in address(plan, "192.0.2.2") and "vlans" not in address(plan, "192.0.2.2")
    hv = address(plan, "192.0.2.3")
    assert (hv["assignment"], hv["assignment_basis"], hv["vlans"]) == (
        "static", ["Host settings: DHCP off"], [30])
    disputed = address(plan, "192.0.2.4")
    assert disputed["assignment"] == "disputed"
    assert disputed["assignment_basis"] == ["Host settings: DHCP on", "Inventory: allocation static"]


def test_a_mirror_needs_two_prefixes_of_one_size(tmp_path):
    doc = minimal(mirrors=[{"name": "m", "left": {"prefix": "192.0.2.0/24"},
                            "right": {"prefix": "198.51.100.0/25"}}])
    with pytest.raises(IpamError, match="same size"):
        ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")


def test_the_plan_file_is_an_overlay_not_a_profile():
    assert config.is_overlay(Path("example.ipam.yaml"))


# --- internet registry lookups -------------------------------------------------------

CYMRU = """AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name
64496   | 203.0.113.5      | 203.0.113.0/24      | ZZ | examplenic | 2030-01-01 | EXAMPLE-AS, ZZ
NA      | 203.0.113.16     | NA                  |    | other    |            | NA
"""

RDAP = {"objectClassName": "ip network", "handle": "EX-1", "name": "EXAMPLE-NET",
        "startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "country": "ZZ",
        "cidr0_cidrs": [{"v4prefix": "203.0.113.0", "length": 24}],
        "entities": [{"roles": ["registrant"],
                      "vcardArray": ["vcard", [["fn", {}, "text", "Example Widgets Ltd"]]]}]}

BOOTSTRAP = {"services": [[["203.0.113.0/24"], ["http://rdap.example.test/", "https://rdap.example.test/"]],
                          [["203.0.113.0/28"], ["https://rdap-narrow.example.test"]]]}


def test_cymru_and_rdap_replies_parse_to_the_fields_an_engineer_reads():
    got = ipam.parse_cymru(CYMRU)
    assert got["203.0.113.5"]["asn"] == "64496"
    assert got["203.0.113.5"]["as_name"] == "EXAMPLE-AS, ZZ"
    assert got["203.0.113.16"]["asn"] == "NA"
    assert ipam.parse_rdap(RDAP) == {
        "registered_range": "203.0.113.0 – 203.0.113.255",
        "registered_cidrs": ["203.0.113.0/24"], "network_name": "EXAMPLE-NET",
        "handle": "EX-1", "registrant": "Example Widgets Ltd", "registered_country": "ZZ"}


def test_the_rdap_bootstrap_takes_the_longest_match_and_prefers_https():
    assert ipam.rdap_base("203.0.113.5", BOOTSTRAP) == "https://rdap-narrow.example.test/"
    assert ipam.rdap_base("203.0.113.200", BOOTSTRAP) == "https://rdap.example.test/"
    assert ipam.rdap_base("198.51.100.1", BOOTSTRAP) == ""


def test_lookups_are_saved_and_read_back_onto_public_addresses(tmp_path):
    asked: list[tuple[str, list[str]]] = []
    fetched: list[str] = []

    def query(host, ips):
        asked.append((host, ips))
        return CYMRU

    def fetch(url):
        fetched.append(url)
        return BOOTSTRAP if url in ipam.RDAP_BOOTSTRAP.values() else RDAP

    folder = tmp_path / "exports" / "asn"
    n = ipam.lookup_asn(["203.0.113.5", "203.0.113.0"], folder, "2030-01-05",
                        whois_host="whois.example.test", query=query, fetch=fetch)
    assert n == 2 and asked == [("whois.example.test", ["203.0.113.0", "203.0.113.5"])]
    assert "https://rdap-narrow.example.test/ip/203.0.113.5" in fetched
    # A second run asks nothing.
    assert ipam.lookup_asn(["203.0.113.5"], folder, "2030-01-06", query=query, fetch=fetch) == 0

    doc = minimal(subnets=[{"cidr": "203.0.113.0/28", "site": "lab", "scope": "public"}],
                  sources=[{"id": "inv", "kind": "csv", "path": "inv.csv", "columns": {"ip": "ip"}},
                           {"id": "asn", "kind": "asn-lookups", "path": "asn"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip\n203.0.113.5\n"}),
                           tmp_path / "exports")
    pub = subnet(plan, "203.0.113.0/28")
    assert pub["internet_registry"]["registrant"] == "Example Widgets Ltd"
    assert pub["addresses"][0]["internet_registry"]["asn"] == "64496"
    assert ipam.public_addresses(plan) == ["203.0.113.0", "203.0.113.5"]


def test_an_asn_source_with_nothing_saved_is_a_note_not_an_error(tmp_path):
    doc = minimal(sources=[{"id": "asn", "kind": "asn-lookups", "path": "asn"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc), tmp_path / "exports")
    assert plan["sources"][0]["notes"] == ["nothing saved yet at asn"]


# --- writing ----------------------------------------------------------------------

def test_outputs_drop_local_paths_and_refuse_a_credential(sample, tmp_path):
    clean = ipam.for_writing(sample)
    assert all("path" not in s for s in clean["sources"])
    bad = {**sample, "summary": ["password = hunter2-example"]}
    with pytest.raises(IpamError, match="shaped like a credential"):
        ipam.write_outputs(bad, tmp_path)
    assert not list(tmp_path.iterdir())


def test_write_outputs_writes_json_csv_and_html(sample, tmp_path):
    paths = ipam.write_outputs(sample, tmp_path)
    assert sorted(p.name for p in paths.values()) == [
        "example-widgets.csv", "example-widgets.html", "example-widgets.json"]
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["counts"] == sample["counts"]
    with paths["csv"].open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(sample["subnets"])
    first = rows[0]
    assert first["subnet"] == "192.0.2.0/26" and first["site_name"] == "Head office"
    assert first["evidence"].startswith("Asset register export (exported 2030-03-01)")


def test_the_command_line_builds_the_sample_and_reports_errors(tmp_path, capsys):
    assert ipam.main([str(SAMPLE), str(tmp_path / "out"), "--exports", str(EXPORTS)]) == 0
    assert (tmp_path / "out" / "example-widgets.html").is_file()
    assert ipam.main([str(SAMPLE), str(tmp_path / "out"), "--exports", str(tmp_path)]) == 2
    assert "missing" in capsys.readouterr().err


def test_segment_codes_say_what_a_segment_name_means(tmp_path, clean_registry):
    def read_switches(src: dict, paths: list[Path], h: Harvest) -> None:
        h.segments.append(Segment(src["id"], "lab", "lab-app-db-prd-110", 110,
                                  "192.0.2.128/26", "sw-01"))
        h.segments.append(Segment(src["id"], "lab", "plain-users", 120, None, "sw-01"))

    ipam.register_reader("switch-export", read_switches)
    doc = minimal(segment_codes={"lab": {}, "app-db": {"meaning": "Application databases"},
                                 "PRD": {"meaning": "production", "environment": "production"},
                                 "users": "Staff devices"},
                  sources=[{"id": "sw", "kind": "switch-export", "label": "Switch export",
                            "path": "sw.txt", "as_of": "2030-01-03"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"sw.txt": ""}), tmp_path / "exports")
    by_name = {s["name"]: s for s in plan["segments"]}
    assert by_name["lab-app-db-prd-110"]["meaning"] == ["Application databases", "production"]
    assert by_name["lab-app-db-prd-110"]["environment"] == "production"
    assert by_name["plain-users"]["meaning"] == ["plain", "Staff devices"]
    assert "environment" not in by_name["plain-users"]
    declared = subnet(plan, "192.0.2.128/26")
    assert declared["purpose"] == "Network segment lab-app-db-prd-110: Application databases, production"
    assert declared["environment"] == "production"
    assert plan["segment_codes"]["users"] == {"meaning": "Staff devices", "environment": ""}


def test_without_segment_codes_a_segment_carries_no_meaning(tmp_path, clean_registry):
    def read_switches(src: dict, paths: list[Path], h: Harvest) -> None:
        h.segments.append(Segment(src["id"], "lab", "users", 10, "192.0.2.128/26", "sw-01"))

    ipam.register_reader("switch-export", read_switches)
    doc = minimal(sources=[{"id": "sw", "kind": "switch-export", "path": "sw.txt"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"sw.txt": ""}), tmp_path / "exports")
    assert "meaning" not in plan["segments"][0]
    assert subnet(plan, "192.0.2.128/26")["purpose"] == "Network segment users"


def _switch_lists(rows_by_file: dict[str, list[Segment]]):
    """A reader that hands back the segments listed for the file a source names."""
    def read(src: dict, paths: list[Path], h: Harvest) -> None:
        for seg in rows_by_file[paths[0].name]:
            h.segments.append(Segment(src["id"], seg.site, seg.name, seg.vlan, seg.subnet,
                                      seg.switch, dict(seg.detail), seg.mode, seg.trunk_vlans))
    return read


def _two_switch_lists(tmp_path: Path, old: list[Segment], new: list[Segment], **extra) -> dict:
    ipam.register_reader("switch-list", _switch_lists({"old.txt": old, "new.txt": new}),
                         replace=True)
    sources = [{"id": "old", "kind": "switch-list", "label": "Old switch list",
                "path": "old.txt", "as_of": "2030-01-01"},
               {"id": "new", "kind": "switch-list", "label": "New switch list",
                "path": "new.txt", "as_of": "2030-02-01"}]
    doc = minimal(sources=sources, **extra)
    return ipam.build_plan(write_plan(tmp_path, doc, {"old.txt": "", "new.txt": ""}),
                           tmp_path / "exports")


def test_a_segment_the_newest_source_gives_no_vlan_keeps_an_older_stated_one(tmp_path,
                                                                             clean_registry):
    old = [Segment("", "lab", "users", 20, "192.0.2.128/26", "sw-01"),
           Segment("", "lab", "voice", 30, None, "sw-01"),
           Segment("", "lab", "uplink", 40, None, "sw-01"),
           Segment("", "lab", "spare", 60, None, "sw-01", mode="trunk")]
    new = [Segment("", "lab", "users", None, "192.0.2.128/26", "sw-02"),
           Segment("", "lab", "voice", 31, None, "sw-02"),
           Segment("", "lab", "uplink", None, None, "sw-02", mode="trunk"),
           Segment("", "lab", "spare", None, None, "sw-02")]
    plan = _two_switch_lists(tmp_path, old, new)
    rows = {s["name"]: s for s in plan["segments"]}
    # The newest list names the segment but states no VLAN: the older statement stands, marked.
    assert (rows["users"]["vlan"], rows["users"]["vlan_source"]) == (20, "old")
    assert rows["users"]["source"] == "new" and rows["users"]["switch"] == "sw-02"
    assert subnet(plan, "192.0.2.128/26")["vlans"] == ["lab:20"]
    # A VLAN the newest list states is never replaced.
    assert rows["voice"]["vlan"] == 31 and "vlan_source" not in rows["voice"]
    # A trunk carries many VLANs, so an older single VLAN is not given to it.
    assert rows["uplink"]["vlan"] is None and "vlan_source" not in rows["uplink"]
    # Nor is the VLAN an older source gave a trunk (its native VLAN at most) kept.
    assert rows["spare"]["vlan"] is None and "vlan_source" not in rows["spare"]
    assert plan["counts"]["vlans"] == 2


def test_a_segment_carries_its_access_or_trunk_mode(tmp_path, clean_registry):
    new = [Segment("", "lab", "users", 20, None, "sw-01", mode="access"),
           Segment("", "lab", "uplink", None, None, "sw-01", mode="trunk", trunk_vlans="10,20,30-39"),
           Segment("", "lab", "spare", 50, None, "sw-01")]
    plan = _two_switch_lists(tmp_path, [], new)
    rows = {s["name"]: s for s in plan["segments"]}
    assert rows["users"]["mode"] == "access" and "trunk_vlans" not in rows["users"]
    assert (rows["uplink"]["mode"], rows["uplink"]["trunk_vlans"]) == ("trunk", "10,20,30-39")
    assert "mode" not in rows["spare"]
    for bad, why in ((Segment("", "lab", "odd", 20, None, "sw-01", mode="hybrid"), "mode 'hybrid'"),
                     (Segment("", "lab", "odd", 20, None, "sw-01", trunk_vlans="10-19"),
                      "mode is not trunk")):
        with pytest.raises(IpamError, match=why):
            _two_switch_lists(tmp_path, [], [bad])


def test_a_name_prefix_can_be_read_as_where_a_segment_is_defined(tmp_path, clean_registry):
    # Here a cluster named "ops" shares its name with a purpose code.
    codes = {"ops": "operations", "tools": "tooling",
             "prd": {"meaning": "production", "environment": "production"}}
    new = [Segment("", "lab", "ops.ops-tools-prd", 20, "192.0.2.128/26", "sw-01"),
           Segment("", "lab", "CL2.web-prd", 30, None, "sw-01"),
           Segment("", "lab", "users-50", 50, None, "sw-01")]
    # Read without the option, the leading cluster name is read as a purpose.
    plan = _two_switch_lists(tmp_path, [], new, segment_codes=codes)
    rows = {s["name"]: s for s in plan["segments"]}
    assert rows["ops.ops-tools-prd"]["meaning"] == ["operations", "operations", "tooling",
                                                    "production"]

    location = {"separator": ".", "names": {"Cl2": "the second cluster"}}
    plan = _two_switch_lists(tmp_path, [], new, segment_codes=codes, segment_location=location)
    rows = {s["name"]: s for s in plan["segments"]}
    first = rows["ops.ops-tools-prd"]
    assert first["meaning"] == ["operations", "tooling", "production"]
    assert first["location"] == "ops" and "location_meaning" not in first
    assert first["environment"] == "production"
    second = rows["CL2.web-prd"]
    assert (second["location"], second["location_meaning"], second["meaning"]) == (
        "CL2", "the second cluster", ["web", "production"])
    assert "location" not in rows["users-50"] and rows["users-50"]["meaning"] == ["users"]
    assert subnet(plan, "192.0.2.128/26")["purpose"] == (
        "Network segment ops.ops-tools-prd: operations, tooling, production")

    # Without codes the location is still recorded.
    plan = _two_switch_lists(tmp_path, [], new, segment_location={"separator": "."})
    rows = {s["name"]: s for s in plan["segments"]}
    assert rows["CL2.web-prd"]["location"] == "CL2"
    assert "location_meaning" not in rows["CL2.web-prd"] and "meaning" not in rows["CL2.web-prd"]

    for bad, why in (({"separator": ""}, "must be some text"), ({"sep": "."}, "unknown keys sep"),
                     (".", "must be a mapping"),
                     ({"separator": ".", "names": ["cl2"]}, "must map each location")):
        with pytest.raises(IpamError, match=why):
            _two_switch_lists(tmp_path, [], new, segment_location=bad)


def test_split_location_needs_text_before_the_separator():
    assert ipam.split_location("cl2.web-prd", ".") == ("cl2", "web-prd")
    assert ipam.split_location(".web-prd", ".") == ("", ".web-prd")
    assert ipam.split_location("web-prd", ".") == ("", "web-prd")
    assert ipam.split_location("cl2.web-prd", "") == ("", "cl2.web-prd")


def test_a_summary_item_may_carry_a_heading(tmp_path):
    files = {"inv.csv": "ip,host\n"}
    doc = minimal(summary=[{"heading": "What this covers", "text": "The bench network."},
                           {"text": "Read the checks first."}, "A plain paragraph."])
    plan = ipam.build_plan(write_plan(tmp_path, doc, files), tmp_path / "exports")
    assert plan["summary"] == [{"heading": "What this covers", "text": "The bench network."},
                               {"heading": "", "text": "Read the checks first."},
                               "A plain paragraph."]
    for bad, why in (([{"heading": "No text"}], "summary item 1: needs `text:`"),
                     (["fine", {"text": "x", "colour": "red"}], "summary item 2: unknown keys colour"),
                     ([["a", "b"]], "summary item 1: must be a paragraph")):
        with pytest.raises(IpamError, match=why):
            ipam.build_plan(write_plan(tmp_path, minimal(summary=bad), files), tmp_path / "exports")


def test_an_exposure_chain_names_a_declared_source_and_real_addresses(tmp_path):
    chain = {"name": "Public web service", "source": "design",
             "hops": [{"label": "public address", "address": "203.0.113.5"},
                      {"label": "load balancer", "address": "192.0.2.10", "name": "lb-01"}]}
    doc = minimal(audience="Network engineers", exposure_chains=[chain])
    doc["sources"].append({"id": "design", "kind": "document", "label": "Service design",
                           "as_of": "2030-01-04"})
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")
    assert plan["audience"] == "Network engineers"
    (got,) = plan["exposure_chains"]
    assert got["as_of"] == "2030-01-04" and got["hops"][1] == {
        "label": "load balancer", "address": "192.0.2.10", "name": "lb-01"}
    for bad, why in (({**chain, "source": "nowhere"}, "not a declared source"),
                     ({**chain, "hops": chain["hops"][:1]}, "at least two hops"),
                     ({**chain, "hops": [{"address": "lb"}, chain["hops"][0]]}, "not an address")):
        doc["exposure_chains"] = [bad]
        with pytest.raises(IpamError, match=why):
            ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")


def test_an_exposure_chain_hop_may_be_a_network_of_machines(tmp_path):
    chain = {"name": "Public web service", "source": "design",
             "hops": [{"label": "load balancer", "address": "192.0.2.10"},
                      {"label": "web workers", "address": "192.0.2.64/27"},
                      {"label": "one address as a network", "address": "192.0.2.9/32"}]}
    doc = minimal(exposure_chains=[chain])
    doc["sources"].append({"id": "design", "kind": "document", "label": "Service design",
                           "as_of": "2030-01-04"})
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")
    hops = plan["exposure_chains"][0]["hops"]
    assert hops[1] == {"label": "web workers", "network": "192.0.2.64/27"}
    assert hops[2] == {"label": "one address as a network", "address": "192.0.2.9"}
    for junk in ("192.0.2.70/27", "192.0.2.0/33", "workers", "192.0.2.0-192.0.2.31"):
        doc["exposure_chains"] = [{**chain, "hops": [chain["hops"][0], {"label": "x", "address": junk}]}]
        with pytest.raises(IpamError, match="not an address or a network"):
            ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")


def test_an_unknown_addressing_value_is_listed_and_read_as_static(tmp_path):
    doc = minimal()
    doc["subnets"][0]["addressing"] = "dyanmic"
    text = "ip,host\n192.0.2.1,a\n192.0.2.1,b\n"
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": text}), tmp_path / "exports")
    assert plan["checks"]["unknown_addressing"] == [{"subnet": "192.0.2.0/25", "addressing": "dyanmic"}]
    assert [i["ip"] for i in plan["checks"]["name_conflicts"]] == ["192.0.2.1"]
    doc["subnets"][0]["addressing"] = "static"
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": text}), tmp_path / "exports")
    assert plan["checks"]["unknown_addressing"] == []


def test_a_newer_source_is_not_blamed_for_what_it_cannot_see(tmp_path):
    doc = minimal()
    doc["sources"] = [
        {"id": "inv", "kind": "csv", "label": "Inventory", "path": "inv.csv", "as_of": "2030-02-01",
         "columns": {"ip": "ip", "name": "host"}, "supersedes": ["inv-old"],
         "cannot_see": {"device_kind": ["Printer"]}},
        {"id": "inv-old", "kind": "csv", "label": "Inventory (old)", "path": "old.csv",
         "as_of": "2030-01-01", "columns": {"ip": "ip", "name": "host", "kind": "type"}}]
    files = {"inv.csv": "ip,host\n192.0.2.9,pc-09\n",
             "old.csv": "ip,host,type\n192.0.2.7,print-07,printer\n192.0.2.8,pc-08,Computer\n"}
    plan = ipam.build_plan(write_plan(tmp_path, doc, files), tmp_path / "exports")
    assert [i["ip"] for i in plan["checks"]["only_in_superseded"]] == ["192.0.2.8"]
    del doc["sources"][0]["supersedes"]
    with pytest.raises(IpamError, match="cannot_see needs supersedes"):
        ipam.build_plan(write_plan(tmp_path, doc, files), tmp_path / "exports")


def test_a_subnet_only_a_record_vouches_for_is_documented_only(tmp_path):
    doc = minimal()
    doc["sources"].append({"id": "ticket", "kind": "record", "label": "Change record",
                           "as_of": "2030-01-05"})
    doc["subnets"].append({"cidr": "192.0.2.128/26", "site": "lab", "evidence": ["ticket"]})
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")
    assert "192.0.2.128/26" in plan["checks"]["documented_only"]


# --- lifecycle states -----------------------------------------------------------

def lifecycle_plan(tmp_path: Path, subnets: list[dict], rows: str, **extra) -> dict:
    """A plan of one site, ``subnets``, and an inventory export dated 2030-06-01."""
    doc = minimal(subnets=subnets, **extra)
    doc["sources"][0]["as_of"] = "2030-06-01"
    doc["sources"][0]["columns"] = {"ip": "ip", "name": "host", "date": "seen"}
    return ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host,seen\n" + rows}),
                           tmp_path / "exports")


def changes(plan: dict, kind: str) -> list[dict]:
    return [c for c in plan["state_changes"] if c["kind"] == kind]


def test_sites_and_subnets_share_one_vocabulary_and_default_to_live(tmp_path):
    doc = minimal(sites=[{"id": "lab", "name": "Lab", "ranges": ["192.0.2.0/24"]},
                         {"id": "old", "name": "Old", "status": "in use"},
                         {"id": "new", "name": "New", "status": "Planned"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}),
                           tmp_path / "exports")
    assert [s["status"] for s in plan["sites"]] == ["live", "live", "planned"]
    sub = subnet(plan, "192.0.2.0/25")
    assert (sub["status"], sub["status_since"], sub["status_note"]) == ("live", "", "")
    assert plan["counts"]["subnets_by_status"] == {"live": 1}
    assert plan["state_changes"] == []


@pytest.mark.parametrize("entry, message", [
    ({"status": "decommissioned"}, "is not one of planned, live, retiring, retired"),
    ({"status": "retiring"}, "needs `status_since:`"),
    ({"status": "retired", "status_since": "June 2030"}, "is not a date written YYYY-MM-DD"),
])
def test_a_state_the_build_cannot_act_on_is_refused(tmp_path, entry, message):
    doc = minimal(subnets=[{"cidr": "192.0.2.0/25", "site": "lab", **entry}])
    with pytest.raises(IpamError, match=message):
        ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")


def test_a_retiring_subnet_is_noisy_about_every_address_seen_on_or_after_its_date(tmp_path):
    retiring = {"cidr": "192.0.2.0/25", "site": "lab", "purpose": "Old benches",
                "status": "retiring", "status_since": "2030-05-15",
                "status_note": "Every bench has gone; the gateway goes next."}
    rows = ("192.0.2.1,gw-01,2030-05-20\n"      # the gateway, after: noisy
            "192.0.2.20,bench-20,2030-05-15\n"  # on the day: noisy
            "192.0.2.21,bench-21,2030-04-30\n"  # before: history, quiet
            "198.51.100.5,other,2030-05-20\n")  # outside the subnet
    plan = lifecycle_plan(tmp_path, [retiring], rows)
    seen = changes(plan, "seen-while-retiring")
    assert [(c["ip"], c["names"], c["seen"], c["noisy"]) for c in seen] == [
        ("192.0.2.1", ["gw-01"], "2030-05-20", True),
        ("192.0.2.20", ["bench-20"], "2030-05-15", True)]
    assert seen[0]["message"] == (
        "192.0.2.1 on 192.0.2.0/25 is still seen by Inventory (2030-05-20), and 192.0.2.0/25 "
        "is being retired since 2030-05-15. Find what still uses it, or update its state.")
    # The history stays in the plan; the row carries its state and note.
    sub = subnet(plan, "192.0.2.0/25")
    assert "192.0.2.21" in [a["ip"] for a in sub["addresses"]]
    assert (sub["status"], sub["status_since"]) == ("retiring", "2030-05-15")
    assert ipam.state_change_lines(plan)[0].startswith("warning: 192.0.2.1 on 192.0.2.0/25")


def test_a_retired_subnet_with_nothing_seen_after_its_date_is_quiet(tmp_path):
    retired = {"cidr": "192.0.2.0/25", "site": "lab", "status": "retired",
               "status_since": "2030-05-15"}
    plan = lifecycle_plan(tmp_path, [retired], "192.0.2.20,bench-20,2030-05-14\n")
    assert plan["state_changes"] == []


def test_a_document_or_a_name_counts_as_the_retirement_rule_says(tmp_path):
    # DNS still naming an address on a retired subnet is reported; a dated
    # document written about the retirement is not.
    retired = {"cidr": "192.0.2.0/25", "site": "lab", "status": "retired",
               "status_since": "2030-05-15"}
    zone = "$ORIGIN example.test.\n@ 3600 IN SOA ns hostmaster 1 2 3 4 5\nold 3600 IN A 192.0.2.30\n"
    doc = minimal(subnets=[retired],
                  sources=[{"id": "dns", "kind": "dns-zones", "label": "DNS", "path": "z.zone",
                            "as_of": "2030-06-01"},
                           {"id": "memo", "kind": "document", "label": "Memo",
                            "as_of": "2030-06-02"}],
                  documented_addresses=[{"ip": "192.0.2.31", "name": "bench-31",
                                         "source": "memo"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"z.zone": zone}), tmp_path / "exports")
    assert [c["ip"] for c in changes(plan, "seen-while-retiring")] == ["192.0.2.30"]


def test_a_retiring_subnet_a_source_still_lists_is_noisy(tmp_path, clean_registry):
    def read_switches(src: dict, paths: list[Path], h: Harvest) -> None:
        h.segments.append(Segment(src["id"], "lab", "old-benches", 30, "192.0.2.0/25", "sw-01"))

    ipam.register_reader("switch-export", read_switches)
    doc = minimal(subnets=[{"cidr": "192.0.2.0/25", "site": "lab", "status": "retiring",
                            "status_since": "2030-05-15"}],
                  sources=[{"id": "sw", "kind": "switch-export", "label": "Switch export",
                            "path": "sw.txt", "as_of": "2030-06-01"}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"sw.txt": ""}), tmp_path / "exports")
    [listed] = changes(plan, "seen-while-retiring")
    assert (listed["ip"], listed["sources"], listed["seen"]) == ("", ["sw"], "2030-06-01")
    assert listed["message"].startswith("the subnet itself on 192.0.2.0/25 is still seen by "
                                        "Switch export (2030-06-01)")


def test_a_planned_subnet_seen_in_use_is_the_expected_change(tmp_path):
    planned = {"cidr": "192.0.2.128/25", "site": "lab", "purpose": "New benches",
               "status": "planned"}
    plan = lifecycle_plan(tmp_path, [planned], "192.0.2.130,bench-30,2030-05-20\n")
    [live] = changes(plan, "planned-now-live")
    assert (live["subnet"], live["noisy"], live["sources"]) == ("192.0.2.128/25", False, ["inv"])
    assert live["message"] == ("192.0.2.128/25 is now live, as planned: Inventory saw it in use "
                               "(2030-05-20). Move its state to live.")
    assert ipam.state_change_lines(plan) == ["note: " + live["message"]]


def test_a_planned_subnet_only_named_or_seen_before_its_date_is_quiet(tmp_path):
    planned = {"cidr": "192.0.2.128/25", "site": "lab", "status": "planned",
               "status_since": "2030-05-15"}
    plan = lifecycle_plan(tmp_path, [planned], "192.0.2.130,bench-30,2030-05-01\n")
    assert plan["state_changes"] == []


def test_a_subnet_no_plan_entry_holds_is_an_unexpected_change(tmp_path, clean_registry):
    def read_platform(src: dict, paths: list[Path], h: Harvest) -> None:
        h.declared["198.51.100.0/26"] = {"source": src["id"], "name": "known network"}
        h.declared["198.51.100.64/26"] = {"source": src["id"], "name": "new network"}

    ipam.register_reader("platform-export", read_platform)
    doc = minimal(sources=[{"id": "pf", "kind": "platform-export", "label": "Platform export",
                            "path": "pf.txt", "as_of": "2030-06-01"}],
                  subnet_states=[{"cidr": "198.51.100.0/26", "status": "live",
                                  "status_note": "Our build network."}])
    plan = ipam.build_plan(write_plan(tmp_path, doc, {"pf.txt": ""}), tmp_path / "exports")
    known, new = subnet(plan, "198.51.100.0/26"), subnet(plan, "198.51.100.64/26")
    assert (known["status"], known["status_note"]) == ("live", "Our build network.")
    assert new["status"] == ""
    [unexpected] = changes(plan, "not-in-plan")
    assert (unexpected["subnet"], unexpected["noisy"]) == ("198.51.100.64/26", True)
    assert unexpected["message"] == (
        "198.51.100.64/26 is not in the plan file, and Platform export shows it (2030-06-01): "
        "an unexpected change. Add it to the plan file with its state.")
    assert plan["counts"]["subnets_by_status"] == {"live": 2, "": 1}


def test_subnet_states_holds_only_subnets_the_plan_file_does_not_describe(tmp_path):
    doc = minimal(subnet_states=[{"cidr": "192.0.2.0/25", "status": "retired",
                                  "status_since": "2030-01-01"}])
    with pytest.raises(IpamError, match="its state goes on its entry under `subnets:`"):
        ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")
    doc = minimal(subnet_states=[{"cidr": "198.51.100.0/24", "state": "live"}])
    with pytest.raises(IpamError, match="unknown keys state"):
        ipam.build_plan(write_plan(tmp_path, doc, {"inv.csv": "ip,host\n"}), tmp_path / "exports")


def test_a_sighting_is_history_only_when_it_is_known_to_come_first():
    assert ipam._before("2030-05-14", "2030-05-15")
    assert not ipam._before("2030-05-15", "2030-05-15")
    assert ipam._before("2030-04", "2030-05-15")
    assert not ipam._before("2030-05", "2030-05-15")      # same month: cannot tell
    assert not ipam._before("", "2030-05-15")             # undated: cannot tell


def test_each_row_and_the_command_line_carry_the_state(tmp_path, capsys):
    retiring = {"cidr": "192.0.2.0/25", "site": "lab", "status": "retiring",
                "status_since": "2030-05-15", "status_note": "Being retired."}
    doc = minimal(subnets=[retiring])
    doc["sources"][0]["as_of"] = "2030-06-01"
    path = write_plan(tmp_path, doc, {"inv.csv": "ip,host\n192.0.2.1,gw-01\n"})
    assert ipam.main([str(path), str(tmp_path / "out"), "--exports",
                      str(tmp_path / "exports")]) == 0
    assert "warning: 192.0.2.1 on 192.0.2.0/25 is still seen by Inventory" in (
        capsys.readouterr().err)
    with (tmp_path / "out" / "plan.csv").open(newline="", encoding="utf-8") as f:
        row = next(csv.DictReader(f))
    assert (row["status"], row["status_since"], row["status_note"]) == (
        "retiring", "2030-05-15", "Being retired.")
    data = json.loads((tmp_path / "out" / "plan.json").read_text(encoding="utf-8"))
    assert data["state_changes"][0]["ip"] == "192.0.2.1"
