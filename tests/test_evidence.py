"""The evidence behind each graded row (`takestock.evidence`)."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from takestock import evidence, plaintext
from takestock.collectors import (
    hsts,
    intel_amt,
    plaintext_scan,
    rdp_scan,
    smb_scan,
    ssh_audit,
)
from takestock.model import CryptoAsset

HOST = "host-a.example.test"


def _asset(**kw: object) -> CryptoAsset:
    base: dict = dict(name="row", data_state="in-transit", host=HOST)
    base.update(kw)
    return CryptoAsset(**base)


def _table() -> plaintext.PortTable:
    def row(port: str, protocol: str, posture: str, remediability: str, notes: str) -> dict:
        cleartext = posture == plaintext.CLEARTEXT
        return {"port": port, "transport": "tcp", "protocol": protocol, "posture": posture,
                "exposure": plaintext.VALID_EXPOSURES[0] if cleartext else "n/a",
                "remediability": remediability,
                "frontable": "unresearched" if cleartext else "n/a", "notes": notes}
    return plaintext.build_index([
        row("80", "http", plaintext.CLEARTEXT, "unresearched", "plain web"),
        row("23", "telnet", plaintext.CLEARTEXT, "actionable-by-configuration", "remote shell"),
        row("25", "smtp", plaintext.OPPORTUNISTIC, "n/a", "upgrades in band"),
        row("22", "ssh", plaintext.ENCRYPTED, "n/a", "encrypted"),
        row("79", "finger", plaintext.CLEARTEXT, "unresearched", "user lookup"),
    ])


RESEARCH_TEXT = """# Research

## Classes

### Plain web — 80/tcp

**Q1.** Yes.

**Q2. It depends.** Turn `redirect` on
for every *site*.

- first case
- second
  case continued

**Q3.** Old clients break.

| Client | Effect |
|---|---|
| old | fails |
after the table

**Verdict:** actionable-by-configuration

### Remote shell — 23/tcp

**Q2.** No switch exists.

**Q3.** Nothing breaks.

---

### Half written — 79/tcp

**Q2.** A start, and nothing more.
"""

PORTS = {"Plain web — 80/tcp": ("80/tcp",), "Remote shell — 23/tcp": ("23/tcp",),
         "Half written — 79/tcp": ("79/tcp",)}
PROTOCOLS = {"Plain web — 80/tcp": ("http",)}


@pytest.fixture
def research(tmp_path: Path) -> evidence.Research:
    doc = tmp_path / "research.md"
    doc.write_text(RESEARCH_TEXT)
    return evidence.load_research(doc, section_ports=PORTS, section_protocols=PROTOCOLS,
                                  document="docs/research.md")


# ── re-run commands ───────────────────────────────────────────────────────────

def test_a_cleartext_probe_prints_the_collector_s_own_command() -> None:
    a = _asset(source="plaintext_scan", port="80", protocol="http")
    shown, raws = evidence.rerun_for(a)
    assert shown == [" ".join(plaintext_scan.nmap_command(HOST, ["80/tcp"]))]
    assert raws == [f"nmap-plaintext-{HOST}.txt"]


def test_a_confirmed_cleartext_row_adds_the_confirming_request() -> None:
    a = _asset(source="plaintext_scan", port="80", protocol="http",
               extra={"cleartext_verified_by": plaintext_scan.VERIFY_INSTRUMENT})
    shown, raws = evidence.rerun_for(a)
    assert shown[1] == shlex.join(plaintext_scan.verify_command(HOST, "80"))
    assert raws[1] == f"plaintext-verify-{HOST}-80.txt"


def test_the_hsts_read_is_one_pasteable_line() -> None:
    (shown,), raws = evidence.rerun_for(_asset(source="hsts", port="44"))
    assert shown == shlex.join(hsts.curl_command(HOST)) and "\n" not in shown
    assert raws == [f"hsts-{HOST}.txt"]


def test_the_private_builder_names_stay_the_public_ones() -> None:
    assert hsts._curl_command is hsts.curl_command
    assert plaintext_scan._nmap_command is plaintext_scan.nmap_command
    assert ssh_audit._nmap_command is ssh_audit.nmap_command
    assert smb_scan._nmap_command is smb_scan.nmap_command


def test_the_tls_commands_send_the_address_and_name_the_host_for_sni() -> None:
    a = _asset(source="tls_scan", ip="192.0.2.9", port="44")
    shown, raws = evidence.rerun_for(a)
    assert shown[0] == "nmap -Pn -p 44 --script ssl-enum-ciphers 192.0.2.9"
    assert f"-servername {HOST}" in shown[2]
    assert shown[2].endswith(evidence.WORDING.tls_versions_note)
    assert raws == ["nmap-tls-192.0.2.9-44.txt", "nmap-cert-192.0.2.9-44.txt",
                    "openssl-versions-192.0.2.9-44.txt"]
    (_, _, no_sni), _ = evidence.rerun_for(_asset(source="tls_scan", port="44"))
    assert "-servername" not in no_sni


def test_ssh_prints_the_instrument_that_measured_the_row() -> None:
    assert evidence.rerun_for(_asset(source="ssh_audit", port="22")) == (
        [f"ssh-audit -jj -p 22 {HOST}"], [f"ssh-audit-{HOST}-22.json"])
    a = _asset(source="ssh_audit", port="22",
               extra={"ssh_instrument": ssh_audit.INSTRUMENT_NMAP})
    assert evidence.rerun_for(a) == ([" ".join(ssh_audit.nmap_command(HOST, "22"))],
                                     [f"nmap-ssh2-{HOST}-22.txt"])


def test_rdp_and_smb_print_their_collectors_commands() -> None:
    shown, _ = evidence.rerun_for(_asset(source="rdp_scan", port=""))
    assert shown == [" ".join(rdp_scan.nmap_command(HOST, rdp_scan.DEFAULT_PORT))]
    shown, raws = evidence.rerun_for(_asset(source="smb_scan", port="45"))
    assert shown == [" ".join(smb_scan.nmap_command(HOST))]
    assert raws == [f"nmap-smb-{HOST}.txt"]


def test_an_amt_request_is_built_and_its_tls_reading_is_not_composed() -> None:
    port = intel_amt.AMT_PORTS[0][0]
    shown, raws = evidence.rerun_for(_asset(source="intel_amt", port=port))
    assert shown == [shlex.join(intel_amt.curl_command(HOST, port))]
    assert raws == [f"intel-amt-{HOST}-{port}.txt"]
    tls = _asset(source="intel_amt", port=port,
                 extra={"amt_instrument": intel_amt.TLS_INSTRUMENT})
    assert evidence.rerun_for(tls) == (
        [evidence.WORDING.unbuilt_command.format(source="intel_amt")], [])


def test_a_collector_with_no_per_row_builder_says_so() -> None:
    wording = evidence.Wording(unbuilt_command="# none for {source}")
    assert evidence.rerun_for(_asset(source="internal_scan", port="80"), wording) == (
        ["# none for internal_scan"], [])


def test_an_ike_row_shows_the_sweep_with_placeholders_and_the_ikev2_probe() -> None:
    a = _asset(source="ike_scan", ip="192.0.2.7", port="50")
    shown, raws = evidence.rerun_for(a)
    assert "--trans=<transform> 192.0.2.7" in shown[0]
    assert shown[0].endswith(evidence.WORDING.ike_sweep_note)
    assert "--ikev2 192.0.2.7" in shown[1] and "--trans" not in shown[1]
    assert raws == ["ike-scan-192.0.2.7.txt"]


def test_mail_tls_is_starttls_only_on_the_starttls_collector() -> None:
    starttls, _ = evidence.rerun_for(_asset(source="smtp_starttls", port="25"))
    implicit, _ = evidence.rerun_for(_asset(source="implicit_tls", port="46"))
    assert "-starttls smtp" in starttls[0] and "-starttls" not in implicit[0]


def test_lookups_name_no_raw_file() -> None:
    shown, raws = evidence.rerun_for(_asset(source="ct_dns"))
    assert shown[:2] == [f"dig +short A {HOST}", f"dig +short AAAA {HOST}"] and raws == []
    assert f"'{evidence.CT_SEARCH_PLACEHOLDER}?domain=<registrable domain>&" in shown[2]
    named, _ = evidence.rerun_for(_asset(source="ct_dns"),
                                  ct_search_api="https://ct.example.test/search")
    assert named[2].startswith("curl -s 'https://ct.example.test/search?domain=")
    assert evidence.rerun_for(_asset(source="spf_senders")) == (
        [f"dig +short TXT {HOST}"], [])


def test_an_export_row_offers_no_command() -> None:
    a = _asset(source="falcon", port="80", extra={"service": "80/tcp"})
    assert evidence.rerun_for(a) == ([], [])
    payload = evidence.build([a], table={}, baseline={})
    assert payload["rows"][0]["k"] == evidence.EXPORT
    assert payload["rows"][0]["cmd"] == []


def test_every_library_reader_that_writes_rows_is_an_export() -> None:
    from takestock import plugin_kinds
    from takestock.readers import library
    for name, plugin in library().items():
        if plugin.kind in (plugin_kinds.ANNOTATION, plugin_kinds.COVERAGE_CHECK):
            assert name not in evidence.SOURCE_KIND
            continue
        source = plugin_kinds.fixed_source(plugin.kind) or name
        if source in evidence.DERIVED_SOURCES:
            assert evidence.SOURCE_KIND[source] == evidence.DERIVED
        else:
            assert evidence.SOURCE_KIND[source] == evidence.EXPORT, source
    for name in evidence.PROBE_SOURCES:
        assert evidence.SOURCE_KIND[name] == evidence.PROBE


@pytest.mark.parametrize("collector", ["netdev", "winrm_config"])
def test_a_collector_that_reads_a_supplied_export_is_an_export(collector: str) -> None:
    assert evidence.SOURCE_KIND[collector] == evidence.EXPORT
    assert evidence.rerun_for(_asset(source=collector)) == ([], [])


def test_a_caller_s_own_reader_joins_the_source_kinds() -> None:
    kinds = evidence.with_sources({"my_reader": evidence.EXPORT})
    assert kinds["my_reader"] == evidence.EXPORT and kinds["tls_scan"] == evidence.PROBE
    a = _asset(source="my_reader")
    assert evidence.build([a], table={}, baseline={})["rows"][0]["k"] == ""
    assert evidence.build([a], table={}, baseline={},
                          source_kinds=kinds)["rows"][0]["k"] == evidence.EXPORT


# ── reading the research ──────────────────────────────────────────────────────

def test_a_section_yields_its_switch_breakage_and_verdict(research: evidence.Research) -> None:
    web = research.sections["Plain web — 80/tcp"]
    assert web["switch"].startswith("It depends. Turn redirect on for every site.")
    assert "- first case\n- second case continued" in web["switch"]
    assert web["breaks"].splitlines()[:4] == [
        "Old clients break.", "", "| Client | Effect |", "|---|---|"]
    assert web["breaks"].splitlines()[-1] == "after the table"
    assert web["verdict"] == "actionable-by-configuration"
    assert "*" not in json.dumps(research.sections) and "`" not in json.dumps(research.sections)


def test_a_section_missing_a_part_is_left_out_whole(research: evidence.Research) -> None:
    assert set(research.sections) == {"Plain web — 80/tcp"}
    assert research.present and research.document == "docs/research.md"


def test_no_document_is_no_research_and_says_so(tmp_path: Path) -> None:
    gone = evidence.load_research(tmp_path / "absent.md", section_ports=PORTS)
    assert not gone.present and gone.sections == {}
    assert not evidence.load_research(None).present
    assert evidence.build([], table={}, baseline={}, research=gone)["doc_present"] is False


@pytest.mark.parametrize("line,row", [("| a | b |", True), ("|---|", True), ("||", True), ("|", False),
                                      ("a | b", False), ("| open", False)])
def test_a_pipe_table_row_opens_and_closes_with_a_pipe(line: str, row: bool) -> None:
    assert bool(evidence.PIPE_ROW.match(line)) is row


def test_plain_drops_an_unpaired_bold_marker_and_leading_punctuation() -> None:
    assert evidence.plain(". It is** off by default, **really**.") == "It is off by default, really."


# ── the four states ───────────────────────────────────────────────────────────

def _fix(research: evidence.Research, key: str, protocol: str = "") -> dict[str, str]:
    return evidence.fix_record(key, _table(), research, protocol)


def test_a_researched_port_carries_the_section_and_its_citation(
        research: evidence.Research) -> None:
    rec = _fix(research, "80/tcp")
    assert rec["state"] == evidence.RESEARCHED and rec["why"] == ""
    assert rec["cite"] == "docs/research.md § Plain web — 80/tcp"
    assert rec["switch"] and rec["breaks"] and rec["note"] == "plain web"
    assert rec["remediability"] == "unresearched"


def test_a_section_that_cannot_be_read_sends_the_reader_to_it(
        research: evidence.Research) -> None:
    rec = _fix(research, "79/tcp")
    assert rec["state"] == evidence.VERDICT_ONLY and rec["switch"] == ""
    assert rec["cite"] == "docs/research.md § Half written — 79/tcp"
    assert rec["why"] == evidence.WORDING.unreadable_why


def test_a_graded_class_with_no_section_shows_the_grade_alone() -> None:
    rec = _fix(evidence.NO_RESEARCH, "23/tcp")
    assert rec["state"] == evidence.VERDICT_ONLY
    assert rec["verdict"] == "actionable-by-configuration"
    assert rec["cite"] == evidence.WORDING.port_table_cite
    assert rec["gloss"] == evidence.WORDING.verdict_gloss["actionable-by-configuration"]


def test_a_port_outside_the_table_is_unresearched_and_says_where_the_gap_is() -> None:
    rec = _fix(evidence.NO_RESEARCH, "99/tcp")
    assert rec["state"] == evidence.UNRESEARCHED and rec["why"] == evidence.WORDING.unlisted_why


def test_an_ungraded_cleartext_class_is_unresearched() -> None:
    rec = _fix(evidence.NO_RESEARCH, "80/tcp")
    assert rec["state"] == evidence.UNRESEARCHED
    assert rec["why"] == evidence.WORDING.unresearched_why


@pytest.mark.parametrize("key", ["22/tcp", "25/tcp"])
def test_an_encrypted_or_opportunistic_class_is_never_unresearched(key: str) -> None:
    rec = _fix(evidence.NO_RESEARCH, key)
    assert rec["state"] == evidence.NOT_MODELLED
    assert rec["why"] == evidence.WORDING.not_cleartext_why


def test_a_bare_port_key_falls_back_to_the_tcp_section(research: evidence.Research) -> None:
    assert _fix(research, "80")["state"] == evidence.RESEARCHED


# ── reaching research by the measured protocol ────────────────────────────────

def test_a_measured_protocol_reaches_research_on_a_port_the_table_omits(
        research: evidence.Research) -> None:
    rec = _fix(research, "98/tcp", "http")
    assert rec["state"] == evidence.RESEARCHED
    assert rec["protocol"] == "http"
    assert rec["remediability"] == "actionable-by-configuration"
    assert rec["why"] == evidence.WORDING.by_protocol_why


def test_no_measured_protocol_reaches_nothing(research: evidence.Research) -> None:
    assert _fix(research, "98/tcp")["state"] == evidence.UNRESEARCHED


@pytest.mark.parametrize("key", ["22/tcp", "25/tcp"])
def test_the_protocol_route_never_reaches_an_encrypted_or_opportunistic_port(
        research: evidence.Research, key: str) -> None:
    assert _fix(research, key, "http")["state"] == evidence.NOT_MODELLED


def test_a_port_section_outranks_the_protocol_route(research: evidence.Research) -> None:
    rec = _fix(research, "23/tcp", "http")
    assert rec["state"] == evidence.VERDICT_ONLY
    assert rec["heading"] == "Remote shell — 23/tcp" and rec["why"] == evidence.WORDING.unreadable_why


def test_two_protocols_on_one_port_get_two_slots() -> None:
    measured = _asset(source="falcon_http", port="98", protocol="http",
                      extra={"service": "98/tcp"})
    unmeasured = _asset(source="falcon", port="98", extra={"service": "98/tcp"})
    assert evidence.fix_slot_for(measured) == ("98/tcp|http", "98/tcp")
    assert evidence.fix_slot_for(unmeasured) == ("98/tcp", "98/tcp")


def test_a_row_that_is_not_a_listening_service_has_no_slot() -> None:
    row = _asset(data_state="at-rest", port="80")
    assert evidence.fix_slot_for(row) == ("", "")
    assert evidence.transport_of(_asset(source="tls_scan")) == "tcp"
    assert evidence.transport_of(_asset(source="falcon")) == ""


def test_a_listener_only_row_has_a_slot_and_a_note_of_its_own() -> None:
    listener = _asset(source="falcon", port="79", protocol="finger",
                      extra={"service": "79/tcp"}, flags=[plaintext.LISTENER_ONLY])
    probed = _asset(source="plaintext_scan", port="79", protocol="finger")
    payload = evidence.build([listener, probed], table=_table(), baseline={})
    slots = [r["fix"] for r in payload["rows"]]
    assert slots == ["79/tcp|finger|listener-only", "79/tcp|finger"]
    assert payload["fixes"][slots[0]]["note"] == plaintext.listener_only_protocol_note("finger")
    assert payload["fixes"][slots[1]]["note"] == "user lookup"


# ── what rides on an asset ────────────────────────────────────────────────────

JOINED = {
    "by_asset": {"gw": {"flows": 3, "parties": 2, "sensitive_flows": 1,
                        "channels": ["mail"], "data_requests": ["DR-1"]}},
    "flows": [
        {"flow_id": "F-02", "party": "Beta", "direction": "out", "assets": ["gw"],
         "classification": "routine", "channels": ["mail"]},
        {"flow_id": "F-01", "party": "Alpha", "direction": "in", "assets": ["gw"],
         "classification": "restricted", "sensitive": True, "classification_certain": False},
        {"flow_id": "F-03", "party": "Alpha", "direction": "out", "assets": ["gw"]},
        {"flow_id": "F-04", "party": "Gamma", "assets": ["other"]},
    ],
}


def test_flows_are_counted_capped_and_listed_most_sensitive_first() -> None:
    entry = evidence.flows_for(JOINED, cap=2)["gw"]
    assert entry["flows"] == 3 and entry["channels"] == ["mail"]
    assert [f["id"] for f in entry["shown"]] == ["F-01", "F-03"]
    assert entry["shown"][0]["certain"] is False and entry["not_shown"] == 1
    assert evidence.flows_for({}) == {}


def test_the_payload_says_whether_a_register_was_joined() -> None:
    gw = _asset(name="gw", source="falcon")
    joined = evidence.build([gw], table={}, baseline={}, flows=JOINED, max_flows=2)
    assert joined["flows_joined"] and joined["flow_cap"] == 2
    assert joined["rows"][0]["fl"]["not_shown"] == 1
    plain = evidence.build([gw], table={}, baseline={})
    assert not plain["flows_joined"] and plain["rows"][0]["fl"] is None


# ── the payload ───────────────────────────────────────────────────────────────

def test_the_payload_keys_and_the_shared_record_last(research: evidence.Research) -> None:
    rows = [_asset(source="plaintext_scan", port="80", protocol="http"),
            _asset(source="plaintext_scan", port="80", protocol="http", host="host-b.example.test"),
            _asset(data_state="at-rest", source="m365_bitlocker")]
    payload = evidence.build(rows, table=_table(), baseline={}, research=research)
    assert list(payload) == ["standards", "dispensation", "rows", "kinds", "fixes", "states",
                             "raw_verified", "doc_present", "flows_joined", "flow_cap"]
    assert list(payload["fixes"]) == ["80/tcp|http", ""]
    assert payload["fixes"][""] == evidence.not_modelled()
    assert [r["fix"] for r in payload["rows"]] == ["80/tcp|http", "80/tcp|http", ""]
    assert payload["doc_present"] and not payload["raw_verified"]
    assert set(payload["states"]) == set(evidence.STATES)
    assert set(payload["kinds"]) == {evidence.PROBE, evidence.EXPORT, evidence.DERIVED}


def test_a_raw_name_the_run_did_not_write_is_dropped(tmp_path: Path) -> None:
    (tmp_path / f"nmap-plaintext-{HOST}.txt").write_text("")
    a = _asset(source="plaintext_scan", port="80", protocol="http",
               extra={"cleartext_verified_by": "yes"})
    checked = evidence.build([a], table={}, baseline={}, raw_dir=tmp_path)
    assert checked["raw_verified"] and checked["rows"][0]["raw"] == [f"nmap-plaintext-{HOST}.txt"]
    unchecked = evidence.build([a], table={}, baseline={}, raw_dir=tmp_path / "absent")
    assert not unchecked["raw_verified"] and len(unchecked["rows"][0]["raw"]) == 2


def test_a_caller_may_adjust_each_row_s_commands() -> None:
    a = _asset(source="spf_senders")
    payload = evidence.build([a], table={}, baseline={},
                             rerun=lambda row: (["# adjusted"], ["kept.txt"]))
    assert payload["rows"][0]["cmd"] == ["# adjusted"] and payload["rows"][0]["raw"] == ["kept.txt"]


def test_every_sentence_comes_from_the_wording() -> None:
    wording = evidence.Wording(
        kind_notes={evidence.PROBE: "p", evidence.EXPORT: "e", evidence.DERIVED: "d"},
        state_labels={s: s.upper() for s in evidence.STATES},
        not_modelled_why="outside")
    payload = evidence.build([_asset(data_state="at-rest")], table={}, baseline={},
                             wording=wording)
    assert payload["kinds"] == {"probe": "p", "export": "e", "derived": "d"}
    assert payload["states"]["researched"] == "RESEARCHED"
    assert payload["fixes"][""]["why"] == "outside"


def test_the_default_wording_labels_every_state_and_kind() -> None:
    assert set(evidence.WORDING.state_labels) == set(evidence.STATES)
    assert set(evidence.WORDING.kind_notes) == {evidence.PROBE, evidence.EXPORT,
                                                evidence.DERIVED}
    assert set(evidence.WORDING.verdict_gloss) == {*plaintext.VALID_REMEDIABILITIES}
    for note in (evidence.WORDING.tls_versions_note, evidence.WORDING.ike_sweep_note,
                 evidence.WORDING.ikev2_note):
        assert note.startswith("# ")
