"""The register's names and the profile's suppliers against the profile's scan lists.

Every name is invented.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from takestock import cli, scan_coverage
from takestock.scan_coverage import NAME, SUPPLIER

PROFILE: dict[str, Any] = {
    "name": "fair",
    "scan_targets": {
        "tls_443": ["Tickets.example.org."], "ssh_22": ["drop.example.org:2222"],
        "vpn_gateways": [{"host": "gate.example.org", "ip": "192.0.2.9"}],
        "saas_443": [{"host": "fair.ropes.example.net", "vendor": "Ropes and Pegs"},
                     {"host": "shop.awnings.example.net"}],
        "smtp_25": [{"host": "mx.example.net", "vendor": "Orrery Mail Ltd"}]},
    "third_party": [{"name": "Ropes and Pegs (Fernway group)"}, {"name": "Orrery Mail"},
                    {"name": "Sorrel Awnings", "domains": ["awnings.example.net"]},
                    {"name": "Orrery Payments"}, {"name": "Teasel Print"}],
    "scan_coverage": {"exempt": {"Teasel Print": "a paper contract, with no online ordering",
                                 "queue.example.org": "switched on for one weekend a year"}}}


def name(label: str, stack: str = "dual-stack") -> dict[str, Any]:
    return {"class": "DNS Name", "name": label, "attributes": {
        "ip_stack": {"value": stack, "absent": ""} if stack else {"value": None,
                                                                  "absent": "not-collected"}}}


#: A name that is scanned, for a check of something else.
HOST = name("tickets.example.org")


def unread(*names: dict[str, Any], **profile: Any) -> list[tuple[str, str]]:
    found = scan_coverage.check(list(names), {**PROFILE, **profile})
    return [(u.kind, u.name) for u in found.unread]


def test_a_name_in_no_list_is_listed_whether_or_not_it_is_known_to_resolve():
    assert unread(name("map.example.org"), name("Lost.example.org", "")) == [
        (NAME, "lost.example.org"), (NAME, "map.example.org"), (SUPPLIER, "Orrery Payments")]


def test_what_is_listed_exempt_unresolved_or_no_host_is_not():
    names = [name(n) for n in ("tickets.example.org", "drop.example.org", "GATE.example.org",
                               "queue.example.org", "key._domainkey.example.org", "_sip.example.org")]
    assert unread(*names, name("gone.example.org", "unresolved"), third_party=[]) == []


def test_a_supplier_is_matched_by_its_whole_name_or_its_domains():
    # Each of the first three shares words with a supplier that is scanned, and is another one.
    names = ("Orrery Payments", "Orrery", "Ropes", "Orrery Mail Ltd.", "ORRERY MAIL (north)")
    assert unread(HOST, third_party=[{"name": n} for n in names]) == [
        (SUPPLIER, "Orrery Payments"), (SUPPLIER, "Orrery"), (SUPPLIER, "Ropes")]
    declared = [{"name": n, "domains": [d]} for n, d in (
        ("A", "awnings.example.net"), ("B", "nings.example.net"), ("C", "example.org"))]
    assert unread(HOST, third_party=declared) == [(SUPPLIER, "B"), (SUPPLIER, "C")]
    # One domain can be written without a list.
    assert unread(HOST, third_party=[{"name": "A", "domains": "awnings.example.net"}]) == []
    assert unread(HOST, third_party=[{"name": "D", "domains": "example.org"}]) == [(SUPPLIER, "D")]
    with pytest.raises(ValueError, match="third_party: E: domains must be a domain"):
        unread(HOST, third_party=[{"name": "E", "domains": {"awnings.example.net": 1}}])


def test_an_exemption_needs_a_reason_and_one_that_matches_nothing_is_said():
    found = scan_coverage.check([name("tickets.example.org")], PROFILE)
    assert found.idle == ("queue.example.org",) and found.checked == 6
    with pytest.raises(ValueError, match="no reason is given for map.example.org"):
        unread(scan_coverage={"exempt": {"map.example.org": " "}})
    with pytest.raises(ValueError, match="must map each name"):
        unread(scan_coverage={"exempt": ["map.example.org"]})


def test_a_register_of_service_records_alone_is_not_a_clean_answer():
    with pytest.raises(ValueError, match="no host name to check"):
        unread(name("_dmarc.example.org"), name("k1._domainkey.example.org"), third_party=[])


def test_a_scan_list_in_another_form_is_refused():
    with pytest.raises(ValueError, match="scan_targets.tls_443 is not a list"):
        unread(scan_targets={"tls_443": "tickets.example.org"})


def test_the_command_exits_on_what_it_finds(tmp_path: Path, capsys):
    (tmp_path / "targets").mkdir()
    profile = tmp_path / "targets" / "fair.yaml"
    profile.write_text(yaml.safe_dump(PROFILE))
    register = tmp_path / "cmdb.json"
    argv = ["scan-coverage", str(register), "fair", "--workspace", str(tmp_path)]
    register.write_text(json.dumps({"items": [name("map.example.org"), {"class": "Server"}]}))
    assert cli.main(argv) == 1
    out = capsys.readouterr()
    assert "name: map.example.org: resolves (dual-stack)" in out.out
    assert "2 of 6 names and suppliers" in out.out and "exemption for queue.example.org" in out.err

    profile.write_text(yaml.safe_dump({**PROFILE, "third_party": []}))
    register.write_text(json.dumps({"items": [name("tickets.example.org")]}))
    assert cli.main(argv) == 0

    for held in ({"items": [{"class": "Server"}]}, {"rows": []}):
        register.write_text(json.dumps(held))
        assert cli.main(argv) == 2
    register.unlink()
    assert cli.main(argv) == 2
