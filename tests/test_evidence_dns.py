"""The re-run commands and kinds of the DNS record rows (`takestock.evidence`).

Each test runs a collector over synthetic answers with a reader that records
every question it is asked, then holds the row's re-run commands to those
questions, built by the collector's own command builder.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from dnsfake import RESOLVERS, dig_text, table_reader

from takestock import config, digresponse, evidence
from takestock.collectors import caa, dane, dns_zones, dnssec
from takestock.model import CryptoAsset

NOW = datetime(2030, 6, 15, tzinfo=UTC)
DOMAIN = "example.test"


def _recording(read: Callable[..., str], asked: list[tuple]) -> Callable[..., str]:
    def reader(*args: object) -> str:
        asked.append(tuple(args))
        return read(*args)
    return reader


def _commands(row: CryptoAsset, **kw: object) -> list[str]:
    commands, raws = evidence.rerun_for(row, **kw)  # type: ignore[arg-type]
    assert raws == []
    return commands


def _bare(commands: list[str]) -> list[str]:
    """The commands without the notes the wording appends."""
    return [c.split("  #")[0] for c in commands]


# ── the command builder ──────────────────────────────────────────────────────

def test_query_sends_the_command_the_builder_shows(monkeypatch) -> None:
    sent: list[list[str]] = []
    monkeypatch.setattr(digresponse, "run", lambda cmd, timeout=60: sent.append(cmd) or "")
    digresponse.query(DOMAIN, "DS", RESOLVERS[0], dnssec=True, cd=True)
    assert sent == [digresponse.command(DOMAIN, "DS", RESOLVERS[0], dnssec=True, cd=True)]
    assert digresponse.command(DOMAIN, "SOA") == [
        "dig", f"+time={digresponse.TIME}", f"+tries={digresponse.TRIES}", "SOA", DOMAIN]


# ── CAA ───────────────────────────────────────────────────────────────────────

def _caa_row(answering: tuple[str, ...], certs: list[CryptoAsset],
             asked: list[tuple]) -> CryptoAsset:
    table = {(DOMAIN, r): dig_text(answer=[f'{DOMAIN}. 300 IN CAA 0 issue "ca.example.net"'])
             for r in answering}
    reader = _recording(table_reader(table, "__ERROR__ timed out"), asked)
    assets, _ = caa.collect({"discovery": {"domains": [DOMAIN]}}, certs, NOW,
                            reader=reader, resolvers=RESOLVERS)
    return assets[0]


def test_a_caa_row_asks_each_resolver_for_the_domain_s_set() -> None:
    asked: list[tuple] = []
    cert = CryptoAsset(name="certificate", data_state="certificate", protocol="tls",
                       host=f"www.{DOMAIN}", extra={"issuer": "Example CA"})
    row = _caa_row(RESOLVERS, [cert], asked)
    shown = _commands(row, resolvers=RESOLVERS)
    apex = [" ".join(caa.dig_command(DOMAIN, r)) for r in RESOLVERS]
    assert shown[:3] == apex
    assert {" ".join(caa.dig_command(*q)) for q in asked if q[0] == DOMAIN} >= set(apex)
    # The certificate names are climbed through the first resolver; one line stands for them.
    assert {q[1] for q in asked if q[0] != DOMAIN} == {RESOLVERS[0]}
    assert shown[3] == (" ".join(caa.dig_command(evidence.CERTIFICATE_NAME_PLACEHOLDER,
                                                 RESOLVERS[0]))
                        + "  " + evidence.WORDING.caa_climb_note)
    assert len(shown) == 4
    # Every resolver answered, so the row alone names them all.
    assert _commands(row) == shown


def test_a_caa_row_names_only_the_resolvers_that_answered_unless_told() -> None:
    row = _caa_row(RESOLVERS[1:], [], [])
    assert _commands(row) == [" ".join(caa.dig_command(DOMAIN, r)) for r in RESOLVERS[1:]]
    assert _commands(row, resolvers=RESOLVERS) == [
        " ".join(caa.dig_command(DOMAIN, r)) for r in RESOLVERS]
    unread = _caa_row((), [], [])
    assert _commands(unread) == [
        " ".join(caa.dig_command(DOMAIN, evidence.RESOLVER_PLACEHOLDER))]


# ── DANE ──────────────────────────────────────────────────────────────────────

def test_a_dane_row_asks_for_the_mail_servers_and_each_one_s_tlsa() -> None:
    table: dict = {}
    for r in RESOLVERS:
        table[(DOMAIN, "MX", r)] = dig_text(answer=[f"{DOMAIN}. 300 IN MX 10 mx1.{DOMAIN}.",
                                                    f"{DOMAIN}. 300 IN MX 20 mx2.{DOMAIN}."])
        table[(dane.tlsa_name(f"mx1.{DOMAIN}"), "TLSA", r)] = dig_text("NOERROR")
        table[(dane.tlsa_name(f"mx2.{DOMAIN}"), "TLSA", r)] = dig_text("NOERROR")
    asked: list[tuple] = []
    assets, _ = dane.collect({"discovery": {"email_domains": [DOMAIN]}}, NOW,
                             reader=_recording(table_reader(table), asked), resolvers=RESOLVERS)
    sent = [" ".join(dane.dig_command(*q)) for q in asked]
    shown = _commands(assets[0], resolvers=RESOLVERS)
    assert sorted(shown) == sorted(sent) and len(shown) == 9
    assert all("+dnssec" in c for c in shown)
    assert _commands(assets[0]) == shown


# ── DNSSEC ────────────────────────────────────────────────────────────────────

def test_a_dnssec_row_shows_every_question_the_collector_asked_in_order() -> None:
    table: dict = {}
    for r in RESOLVERS:
        table[("broken.example", "SOA", r, False)] = dig_text("SERVFAIL")
        table[(DOMAIN, "SOA", r, False)] = dig_text("NOERROR", flags="qr rd ra ad")
    asked: list[tuple] = []
    assets, _ = dnssec.collect({"discovery": {"domains": [DOMAIN]}}, NOW,
                               reader=_recording(table_reader(table), asked),
                               resolvers=RESOLVERS, control_zone="broken.example")
    shown = _commands(assets[0])
    assert _bare(shown) == [" ".join(dnssec.dig_command(*q)) for q in asked]
    assert [c.endswith(evidence.WORDING.dnssec_control_note) for c in shown] == (
        [True] * 3 + [False] * 7)
    assert shown[-1].endswith(evidence.WORDING.dnssec_denial_note)
    # The row records every resolver it asked, so a caller's list does not replace them.
    assert _commands(assets[0], resolvers=("192.0.2.99",)) == shown


def test_the_system_resolver_is_asked_with_no_address() -> None:
    row = CryptoAsset(name="r", data_state="in-transit", host=DOMAIN, source="dnssec",
                      extra={"resolvers": {"system resolver": {}},
                             "keys_read_from": "system resolver"})
    assert not any("@" in c for c in _commands(row))


# ── zone files ────────────────────────────────────────────────────────────────

#: Zones under a reserved top-level label are never served, so the zone reader
#: is given a documentation domain under a real one.
ZONE_DOMAIN = "example.com"

ZONE = f"""\
$TTL 300
@        IN SOA ns1.{ZONE_DOMAIN}. host.{ZONE_DOMAIN}. 1 2 3 4 5
@        IN NS  ns1.{ZONE_DOMAIN}.
www      IN A 192.0.2.10
old      IN CNAME gone.example.org.
"""


def _zone_rows(tmp_path: Path, asked: list[tuple], live: bool = True) -> list[CryptoAsset]:
    d = tmp_path / "inbox" / "dns-zones"
    d.mkdir(parents=True)
    (d / f"{ZONE_DOMAIN}.zone").write_text(ZONE)
    (d / f"lab.{ZONE_DOMAIN}.zone").write_text(
        f"@ IN SOA ns1.{ZONE_DOMAIN}. host.{ZONE_DOMAIN}. 1 2 3 4 5\nhost IN A 192.0.2.50\n")
    config.set_workspace(tmp_path)
    table = {("gone.example.org", r): dig_text("NXDOMAIN") for r in RESOLVERS}
    reader = _recording(table_reader(table, dig_text("NOERROR")), asked) if live else None
    assets, _ = dns_zones.collect({}, tmp_path, [], NOW, reader=reader, resolvers=RESOLVERS)
    return assets


def test_zone_rows_resolvers_confirmed_are_probes_and_the_rest_exports(tmp_path: Path) -> None:
    asked: list[tuple] = []
    rows = _zone_rows(tmp_path, asked)
    by_flag = {f: r for r in rows for f in r.flags}
    dangling = by_flag[dns_zones.DANGLING]
    undelegated = by_flag[dns_zones.NOT_DELEGATED]
    assert _commands(dangling) == [" ".join(dns_zones.dig_command("gone.example.org", r))
                                   for r in RESOLVERS]
    assert _commands(undelegated) == [" ".join(dns_zones.dig_command(f"lab.{ZONE_DOMAIN}", r))
                                      for r in RESOLVERS]
    sent = {" ".join(dns_zones.dig_command(*q)) for q in asked}
    assert set(_commands(dangling)) | set(_commands(undelegated)) <= sent
    kinds = {r.name: k["k"] for r, k in zip(
        rows, evidence.build(rows, table={}, baseline={})["rows"], strict=True)}
    assert kinds[dangling.name] == kinds[undelegated.name] == evidence.PROBE
    scope = next(r for r in rows if dns_zones.SCOPE_FLAG in r.flags)
    assert kinds[scope.name] == "" and _commands(scope) == []
    rest = [r for r in rows if r not in (dangling, undelegated, scope)]
    assert rest and all(kinds[r.name] == evidence.EXPORT and _commands(r) == [] for r in rest)


def test_an_undelegated_zone_nobody_looked_up_is_an_export(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(dns_zones.shutil, "which", lambda _: None)
    rows = _zone_rows(tmp_path, [], live=False)
    undelegated = next(r for r in rows if dns_zones.NOT_DELEGATED in r.flags)
    assert evidence.kind_of(undelegated) == evidence.EXPORT and _commands(undelegated) == []


# ── kinds ─────────────────────────────────────────────────────────────────────

def test_the_record_checks_are_probes_and_the_zone_reader_is_decided_per_row() -> None:
    for source in ("caa", "dane", "dnssec"):
        assert evidence.SOURCE_KIND[source] == evidence.PROBE
    assert dns_zones.SOURCE not in evidence.SOURCE_KIND
    assert dns_zones.SOURCE in evidence.ROW_KIND
    row = CryptoAsset(name="r", data_state="discovery", source=dns_zones.SOURCE,
                      extra={"target": "gone.example.org",
                             "target_lookups": {RESOLVERS[0]: "NXDOMAIN"}})
    assert evidence.kind_of(row) == evidence.PROBE
    # A caller may drop the rule, and the source map then decides.
    assert evidence.build([row], table={}, baseline={}, row_kinds={})["rows"][0]["k"] == ""
