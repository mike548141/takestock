"""Every collector that asks a live source says so when the source does not answer.

A command that times out, a resolver that turns the question away and a web
server that says it is too busy all look like "nothing there" to a reader of
records. Each must become a failure or a coverage gap that names the source and
what was not read. Every answer here is invented, and nothing is contacted.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime

import pytest
from dnsfake import RESOLVERS, dig_text, table_reader
from probe_helpers import AUTH, has, target

from takestock import collectors, coverage, dnsevidence, spf, util
from takestock.collectors import (
    caa,
    ct_dns,
    dane,
    dns_zones,
    dnssec,
    hsts,
    ike_scan,
    plaintext_scan,
    rdp_scan,
    smb_scan,
    spf_senders,
    ssh_audit,
    tls_scan,
)
from takestock.model import NA_VERDICT, CryptoAsset

NOW = datetime(2030, 6, 15, tzinfo=UTC)
HOST = "web-01.example.test"
TIMED_OUT = f"{util.ERROR_PREFIX} Command timed out after 60 seconds"


def _inside(key: str, entry: object) -> dict:
    return target(extra_auth={key: dict(AUTH)}, **{key: [entry]})


#: Each active collector, and a profile that gives it one thing to probe.
ACTIVE: dict[str, dict] = {
    "tls_scan": target(tls_443=[HOST]),
    "ike_scan": target(vpn_gateways=[{"host": "vpn.example.test", "ip": "192.0.2.50"}]),
    "ssh_audit": target(ssh_22=[HOST]),
    "plaintext_scan": {**target(tls_443=[HOST]), "plaintext_ports": ["80/tcp"]},
    "hsts": target(tls_443=[HOST]),
    "smtp_starttls": target(smtp_25=[HOST]),
    "implicit_tls": {**target(mail_self=[HOST]), "plaintext_ports": ["993/tcp"]},
    "smb_scan": _inside("smb_445", "192.0.2.45"),
    "rdp_scan": _inside("rdp_3389", "192.0.2.45"),
    "ssh_audit_inside": _inside("ssh_inside", {"host": "192.0.2.45", "batch": "one"}),
    "internal_scan": _inside("internal_services", {"host": HOST, "port": 636}),
    "intel_amt": _inside("intel_amt", "192.0.2.45"),
}


@pytest.fixture()
def every_command_gives(monkeypatch):
    """Make every command takestock runs print one text, and forbid any other way out."""
    def refuse(*_args, **_kw):
        raise AssertionError("this test must contact nothing")

    def give(answer):
        fake = answer if callable(answer) else lambda *_args, **_kw: answer
        real = util.run
        for name, module in list(sys.modules.items()):
            if name.startswith("takestock.") and getattr(module, "run", None) is real:
                monkeypatch.setattr(module, "run", fake)
        monkeypatch.setattr(subprocess, "Popen", refuse)
        monkeypatch.setattr(socket.socket, "connect", refuse)
        monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setattr(time, "sleep", lambda _s: None)
        monkeypatch.setenv(ike_scan.BINARY_ENV, "/usr/bin/ike-scan")
        monkeypatch.setattr(hsts, "_pause", lambda _s: None)
    return give


def _run(name: str, profile: dict) -> tuple[list[CryptoAsset], list[str]]:
    """What the collector found, and everything it said it did not read."""
    entry = collectors.REGISTRY[name]
    module = __import__(f"takestock.collectors.{entry.module}", fromlist=["x"])
    assets, said = getattr(module, entry.function)(profile)
    if name in ("hsts", "ike_scan"):
        said = [*said, *(module.coverage_gaps(profile, assets) if name == "hsts"
                         else module.coverage_gaps(assets))]
    return assets, said


def test_every_active_collector_is_here():
    assert set(ACTIVE) == set(collectors.names("active"))


@pytest.mark.parametrize("name", ACTIVE)
def test_a_probe_that_times_out_is_said_and_never_graded(every_command_gives, name):
    every_command_gives(TIMED_OUT)
    assets, said = _run(name, ACTIVE[name])
    asked = next(iter(ACTIVE[name]["scan_targets"].values()))[0]
    known_as = [asked[k] for k in ("host", "ip") if k in asked] if isinstance(asked, dict) else [asked]
    assert any(k in s for k in known_as for s in said), said
    assert {a.verdict for a in assets} <= {"unknown", NA_VERDICT}


FILTERED = "PORT     STATE    SERVICE\n{port}/tcp filtered x\n"


@pytest.mark.parametrize(("module", "name", "port"), [
    (smb_scan, "smb_scan", 445), (rdp_scan, "rdp_scan", 3389), (tls_scan, "tls_scan", 443)])
def test_a_port_that_never_answers_is_one_gap_with_a_count(every_command_gives, module, name, port):
    every_command_gives(FILTERED.format(port=port))
    _, said = _run(name, ACTIVE[name])
    [gap] = [s for s in said if isinstance(s, coverage.Gap)]
    assert gap.kind == coverage.COULD_NOT_TEST and "not read for 1 of 1" in gap


def test_a_listener_that_gives_no_algorithm_list_is_a_gap(every_command_gives, monkeypatch):
    every_command_gives('{"banner": {"raw": "SSH-2.0-Example"}}')
    [a], [gap] = ssh_audit.collect(ACTIVE["ssh_audit"])
    assert a.notes == "SSH-2.0-Example"
    assert "SSH not read for 1 of 1 listener(s)" in gap and f"{HOST}:22" in gap


def test_a_certificate_nmap_did_not_give_is_a_gap(every_command_gives):
    every_command_gives(TIMED_OUT)
    a = CryptoAsset(name="x", data_state="in-transit", host=HOST, port="443", notes="TLS read")
    b = CryptoAsset(name="y", data_state="in-transit", host="b.example.test", port="443",
                    extra={"cert_not_after": "2031-01-01"})
    tls_scan.attach_cert_detail(a, HOST, 443, None, NOW)
    assert a.notes == "TLS read; certificate detail not read: Command timed out after 60 seconds"
    [gap] = tls_scan.cert_unread_gaps("tls_scan", [a, b])
    assert "not read for 1 of 2 endpoint(s)" in gap and f"{HOST}:443" in gap


@pytest.mark.parametrize("status", ["429 Too Many Requests", "503 Service Unavailable"])
def test_a_web_server_too_busy_to_answer_has_no_policy_read(every_command_gives, status):
    busy = f"HTTP/1.1 {status}\r\nRetry-After: 30\r\n\r\n\n{hsts.CONNECTED_MARKER} 192.0.2.80\n"
    every_command_gives(lambda cmd, *_a, **_k: busy if has("curl")(cmd) else dig_text())
    [a], said = _run("hsts", ACTIVE["hsts"])
    assert a.verdict == "unknown" and hsts.ABSENT_FLAG not in a.flags
    assert f"HTTP {status[:3]} and no policy header" in a.notes
    assert any("no usable HTTPS response" in s and HOST in s for s in said)


def test_an_unreached_plain_port_is_counted_by_host(every_command_gives):
    every_command_gives(TIMED_OUT)
    _, said = _run("plaintext_scan", ACTIVE["plaintext_scan"])
    assert any(plaintext_scan.SOURCE in s and HOST in s for s in said)


# ── public DNS ──────────────────────────────────────────────────────────────

DOMAINS = {"discovery": {"domains": ["example.com", "example.org"],
                         "email_domains": ["example.com", "example.org"]}}
#: What a resolver gives that turns the question away or never answers it.
UNSETTLED = [dig_text("SERVFAIL"), dig_text("REFUSED"), TIMED_OUT,
             ";; connection timed out; no servers could be reached"]
unsettled = pytest.mark.parametrize("answer", UNSETTLED, ids=["servfail", "refused", "timeout",
                                                              "no server"])


def _one_gap(said: list, *parts: str) -> None:
    [gap] = [g for g in said if isinstance(g, coverage.Gap)]
    assert all(p in gap for p in parts), gap


@unsettled
def test_caa_names_the_domains_and_certificates_not_read(answer):
    apex = dig_text(answer=['example.com. 300 IN CAA 0 issue "ca.example.net"'])
    table = {("example.com", r): apex for r in RESOLVERS}
    cert = CryptoAsset(name="certificate", data_state="certificate", host="www.example.com",
                       extra={"issuer": "Example CA", "not_before": "2030-02-03T00:00:00Z"})
    rows, said = caa.collect(DOMAINS, [cert], NOW, reader=table_reader(table, answer),
                             resolvers=RESOLVERS)
    assert "caa-unreadable" in rows[1].flags and "caa-absent" not in rows[1].flags
    text = " ".join(said)
    assert "1 of 2 domain(s)" in text and "example.org" in text
    assert "www.example.com" in text


@unsettled
def test_dane_names_the_domains_and_servers_not_read(answer):
    mx = dig_text(answer=["example.com. 300 IN MX 10 mx1.example.com.",
                          "example.com. 300 IN MX 20 mx2.example.com."])
    table = {("example.com", "MX", r): mx for r in RESOLVERS}
    table |= {("_25._tcp.mx1.example.com", "TLSA", r): dig_text() for r in RESOLVERS}
    rows, said = dane.collect(DOMAINS, NOW, reader=table_reader(table, answer),
                              resolvers=RESOLVERS)
    _one_gap(said, "2 of 2 domain(s)", "example.com (1 of 2 mail servers)", "example.org")
    assert {r.verdict for r in rows} == {"unknown"}


@unsettled
def test_dnssec_never_calls_a_zone_unsigned_on_a_failed_lookup(answer):
    table = {("broken.example", "SOA", r, False): dig_text("SERVFAIL") for r in RESOLVERS}
    for d in DOMAINS["discovery"]["domains"]:
        for r in RESOLVERS:
            table[(d, "SOA", r, False)] = dig_text(answer=[f"{d}. 300 IN SOA ns1. h. 1 2 3 4 5"])
        table[(d, "SOA", RESOLVERS[0], True)] = dig_text()
        for rtype in ("DS", "DNSKEY"):
            table[(d, rtype, RESOLVERS[0], True)] = dig_text()
    table[("example.org", "DS", RESOLVERS[0], True)] = answer
    (signed, failed), said = dnssec.collect(
        DOMAINS, NOW, reader=table_reader(table), resolvers=RESOLVERS,
        control_zone="broken.example")
    assert (signed.extra["state"], failed.extra["state"]) == ("unsigned", "inconclusive")
    _one_gap(said, "dnssec", "1 of 2 domain(s)", "example.org")


def test_spf_tells_a_failed_lookup_from_no_record():
    table = {("example.com", "TXT"): spf.Answer(
        ['"v=spf1 include:mail.example.net a:relay.example.com -all"'], spf.ANSWERED)}
    rows, said = spf_senders.collect(
        DOMAINS, NOW, resolve=lambda n, t: table.get((n, t), spf.Answer([], spf.INCONCLUSIVE)))
    assert rows[1].notes.startswith("the SPF record was not read")
    gap = next(g for g in said if "2 of 2 domain(s)" in g)
    assert "example.com (mail.example.net, relay.example.com)" in gap and "example.org" in gap


@unsettled
def test_a_zone_files_pointers_that_could_not_be_looked_up_are_a_gap(tmp_path, answer):
    folder = tmp_path / "inbox" / "dns-zones"
    folder.mkdir(parents=True)
    (folder / "example.com.zone").write_text(
        "a IN CNAME one.example.net.\nb IN CNAME two.example.net.\n")
    table = {("one.example.net", r): dig_text() for r in RESOLVERS}
    _, said = dns_zones.collect({}, tmp_path, [], NOW, reader=table_reader(table, answer),
                                resolvers=RESOLVERS)
    _one_gap([g for g in said if "internal DNS zone" not in g],
             "1 of 2 record target(s)", "two.example.net")


# ── certificate transparency, and the records read for each domain ──────────

@pytest.fixture()
def ct(monkeypatch):
    monkeypatch.setattr(ct_dns, "token", lambda: "")
    monkeypatch.setattr(ct_dns, "CT_PAGE_PAUSE_SECONDS", 0.0)
    return lambda pages: monkeypatch.setattr(ct_dns, "http_json", pages)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_a_transparency_page_that_is_an_error_is_never_the_end_of_the_list(ct, status):
    def page(url, timeout=25, bearer="", meta=None):
        meta["status"] = status
        return []
    ct(page)
    read = ct_dns._ct_names("example.com", None, "https://ct.example.com/v1/issuances")
    assert not read.ok and f"HTTP {status}" in read.failure + read.partial + read.stopped_because


def test_a_transparency_list_that_repeats_a_page_was_not_read_to_the_end(ct):
    def page(url, timeout=25, bearer="", meta=None):
        meta["status"] = 200
        return [{"id": "1", "dns_names": ["www.example.com"], "not_before": "2030-02-03T00:00:00Z",
                 "not_after": "2030-04-01T00:00:00Z", "issuer": {}}]
    ct(page)
    read = ct_dns._ct_names("example.com", None, "https://ct.example.com/v1/issuances")
    assert not read.ok and "stopped early" in read.partial


def test_an_address_lookup_that_failed_is_not_a_name_that_does_not_resolve(monkeypatch):
    monkeypatch.setattr(dnsevidence, "run", lambda *_a, **_k: TIMED_OUT)
    stack = ct_dns._ip_stack(HOST)["ip_stack"]
    assert stack == ct_dns.STACK_UNREAD
    rows = [CryptoAsset(name=f"endpoint {h}", data_state="discovery", host=h,
                        extra={"ip_stack": s})
            for h, s in ((HOST, stack), ("www.example.test", "ipv4-only"))]
    _one_gap(ct_dns.coverage_gaps(rows), "addresses not read for 1 of 2 endpoint(s)", HOST)


def test_a_policy_file_that_never_came_is_a_gap_and_a_refusal_is_not():
    def row(host: str, **reading) -> CryptoAsset:
        return CryptoAsset(name=host, data_state="discovery", protocol="mta-sts", host=host, extra={
            "published": True, "policy_fetched": True, "policy_reachable": False,
            "policy_certificate_valid": None, "policy_fetch_error": "timed out", **reading})
    said = ct_dns.coverage_gaps([row("example.com"), row("example.org",
                                                         policy_certificate_valid=False)])
    _one_gap(said, "1 of 2 domain(s)", "example.com (timed out)")
