"""The PRTG sensor table reader in takestock's readers library.

Every table is composed in its test, in the two formats PRTG's HTTP API
writes (``/api/table.csv`` and ``/api/table.xml``), for a made-up monitoring
set-up. Names are ``example.test``, addresses are documentation addresses and
dates are in 2030. Nothing here was captured from a real export.
"""

from __future__ import annotations

import csv
import os
from dataclasses import replace
from datetime import date
from pathlib import Path
from xml.sax.saxutils import escape

import pytest
from entra_helpers import by_name, ctx

from takestock import config, coverage, model
from takestock.policy import Policy
from takestock.readers import library
from takestock.readers import prtg_sensors as reader

#: 2030-03-17 in PRTG's raw date form: days since 30 December 1899, with a fraction.
CHECKED = f"{(date(2030, 3, 17) - date(1899, 12, 30)).days}.2500000000"
PRINT_A = "AB" * 20
PRINT_B = "CD" * 20

#: The CSV table's heading for each API column.
HEADINGS = {"objid": "ID", "name": "Object", "device": "Device", "parentid": "Parent ID",
            "type": "Type", "status": "Status", "lastcheck": "Last Check", "host": "Host"}
SENSOR_COLUMNS = ("type", "name", "objid", "status", "lastcheck", "parentid", "device")
DEVICE_COLUMNS = ("name", "status", "host", "objid")

STATUS_TEXT = {"1": "Unknown", "3": "Up", "4": "Warning", "5": "Down", "7": "Paused (paused)",
               "9": "Paused", "13": "Down (Acknowledged)"}
TYPE_TEXT = {"ssl": "SSL Security Check", "sslcertificate": "SSL Certificate", "ping": "Ping",
             "snmpuptime": "SNMP System Uptime", "sshdiskfree": "SSH Disk Free",
             "udptrap": "SNMP Trap Receiver", "wmiservice": "WMI Service"}

DEVICES = {"11": ("Shop front", "shop.example.test"), "12": ("Packing line", "192.0.2.20"),
           "13": ("Label printer", "192.0.2.30"), "14": ("Spare rack", "192.0.2.40"),
           # Two names for one address, one name on two addresses, a name that is an
           # address, a name that is another device's address, and two probes' own devices.
           "31": ("Oven", "192.0.2.50"), "32": ("Oven display", "192.0.2.50"),
           "33": ("Till", "192.0.2.61"), "34": ("Till", "192.0.2.62"),
           "35": ("198.51.100.7", "192.0.2.70"), "36": ("shop.example.test", "192.0.2.80"),
           "37": ("Probe east", "127.0.0.1"), "38": ("Probe west", "127.0.0.1")}
#: The devices most tests use.
USUAL = ("11", "12", "13", "14")


def _sensor(objid: str, parent: str, kind: str, status: str = "3", **over: str) -> dict:
    return {"objid": objid, "name": over.pop("name", TYPE_TEXT[kind]),
            "device": DEVICES[parent][0], "parentid": parent, "type": TYPE_TEXT[kind],
            "type_raw": kind, "status": STATUS_TEXT[status], "status_raw": status,
            "lastcheck": "", "lastcheck_raw": CHECKED, **over}


def _csv(path: Path, rows: list[dict], columns=SENSOR_COLUMNS) -> Path:
    """A table as ``/api/table.csv`` writes it: every column twice, the second one raw."""
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, quoting=csv.QUOTE_ALL)
        w.writerow([h for c in columns for h in (HEADINGS[c], f"{HEADINGS[c]}(RAW)")])
        for r in rows:
            w.writerow([v for c in columns for v in (r[c], r.get(f"{c}_raw", r[c]))])
    os.utime(path, (1_900_000_000, 1_900_000_000))  # 2030-03-17
    return path


def _xml(path: Path, rows: list[dict], content: str = "sensors", total: int | None = None,
         listend: str = "1") -> Path:
    """A table as ``/api/table.xml`` writes it: one ``item`` per object, with the table's total."""
    items = "".join("   <item>\n" + "".join(f"    <{k}>{escape(v)}</{k}>\n" for k, v in r.items())
                    + "   </item>\n" for r in rows)
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'  <{content} totalcount="{len(rows) if total is None else total}" listend="{listend}">\n'
        f"   <prtg-version>0.0</prtg-version>\n{items}  </{content}>", encoding="utf-8")
    os.utime(path, (1_900_000_000, 1_900_000_000))
    return path


def _reading(objid: str, value: str, message: str = "OK", raw: str = "") -> dict:
    return {"objid": objid, "lastvalue": value, "lastvalue_raw": raw or value,
            "message": f'<div class="status">{message}</div>', "message_raw": message}


def _cert_message(name: str, thumbprint: str) -> str:
    return f"OK. Certificate Common Name: {name} - Certificate Thumbprint: {thumbprint}"


def _device_rows(*ids: str) -> list[dict]:
    return [{"objid": i, "name": DEVICES[i][0], "host": DEVICES[i][1], "status": "Up",
             "status_raw": "3"} for i in ids]


def _devices(tmp_path: Path, *ids: str) -> str:
    return str(_csv(tmp_path / "devices.csv", _device_rows(*(ids or USUAL)), DEVICE_COLUMNS))


def _run(path: Path | None, **settings: str):
    return reader.step(ctx(reader.PLUGIN, path, settings))


def _texts(out) -> str:
    return "\n".join(str(g) for g in out.gaps)


def _read(out) -> list:
    """The rows that hold what a certificate or protocol check read."""
    return [r for r in out.records if r.data_state in ("certificate", "in-transit")]


def _checks(out) -> list[str]:
    return [r.name for r in _read(out)]


def _graded(row):
    return Policy(config.load_baseline()).apply(row)


# ── what is monitored ───────────────────────────────────────────────────────

def test_the_reader_is_in_the_library():
    assert library()["prtg_sensors"] is reader.PLUGIN
    assert reader.PLUGIN.kind == "general" and reader.PLUGIN.input == ""


def test_no_table_named_gives_one_gap_and_no_rows():
    out = _run(None)
    assert out.records == [] and len(out.gaps) == 1
    assert coverage.kind_of(out.gaps[0]) == coverage.NOT_COLLECTED


def test_sensors_are_counted_by_whether_they_are_watching(tmp_path):
    path = _csv(tmp_path / "s.csv", [
        _sensor("21", "11", "ping"), _sensor("22", "11", "wmiservice", "5"),
        _sensor("23", "12", "ping", "7"), _sensor("24", "12", "wmiservice", "9"),
        _sensor("25", "13", "ping", "1"), _sensor("26", "13", "ping", "13"),
    ])
    out = _run(path, devices=_devices(tmp_path))
    row = by_name(out.records)["PRTG sensor coverage"]
    assert row.verdict == "n/a" and row.hosts_count == 4
    assert (row.extra["sensors"], row.extra["running"], row.extra["paused"],
            row.extra["no_state"]) == ("6", "3", "2", "1")
    assert row.extra["devices_with_sensors"] == "3"
    assert row.extra["devices_not_watched"] == "Packing line"
    assert row.extra["devices_without_sensors"] == "Spare rack"
    assert {"prtg-sensors:6", "prtg-sensors-paused:2"} <= set(row.flags)
    assert all(model.is_informational_flag(f) for f in row.flags)
    assert row.collected_at == "2030-03-17" and out.gaps == []
    assert out.summary["sensors"] == 6 and out.summary["paused"] == 2


def test_each_sign_in_or_query_method_is_counted_by_device(tmp_path):
    path = _csv(tmp_path / "s.csv", [
        _sensor("21", "11", "snmpuptime"), _sensor("22", "11", "snmpuptime", "7"),
        _sensor("23", "12", "snmpuptime", "7"), _sensor("24", "12", "sshdiskfree"),
        _sensor("25", "13", "udptrap"),
    ])
    out = _run(path, devices=_devices(tmp_path))
    rows = by_name(out.records)
    snmp = rows["PRTG monitoring over SNMP"]
    assert (snmp.hosts_count, snmp.extra["sensors"], snmp.extra["devices_running"]) == (2, "3", "1")
    assert rows["PRTG monitoring over SSH"].hosts_count == 1
    assert "PRTG monitoring over WMI" not in rows
    # Which SNMP version is in use is a device setting the table does not carry.
    assert [coverage.kind_of(g) for g in out.gaps] == [coverage.NOT_MEASURED]
    assert "SNMP version" in _texts(out)


# ── certificate and protocol checks ─────────────────────────────────────────

def test_a_certificate_sensor_gives_the_days_left_and_the_certificate(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "sslcertificate", "4"),
                                     _sensor("22", "12", "sslcertificate")])
    readings = _xml(tmp_path / "r.xml", [
        _reading("21", "12 #", "12 (Days to Expiration) is below the warning limit of 28 "
                 f"({_cert_message('shop.example.test', PRINT_A)})", "12.0000"),
        _reading("22", "1,200 #", _cert_message("packing", PRINT_B), "1200.0000")])
    out = _run(path, readings=str(readings), devices=_devices(tmp_path))
    rows = by_name(out.records)
    shop = rows["PRTG certificate check shop.example.test"]
    assert (shop.data_state, shop.protocol, shop.host, shop.verdict) == (
        "certificate", "tls", "shop.example.test", "unknown")
    assert shop.flags == ["expiry-soon", "not-assessed:certificate-key-and-signature"]
    assert shop.extra["days_to_expiration"] == "12"
    assert shop.extra["expires_about"] == "2030-03-29"
    assert shop.extra["certificate_common_name"] == "shop.example.test"
    assert shop.extra["certificate_thumbprint"] == PRINT_A
    assert shop.collected_at == "2030-03-17"
    packing = rows["PRTG certificate check Packing line"]
    assert (packing.host, packing.ip) == ("Packing line", "192.0.2.20")
    assert packing.flags == ["not-assessed:certificate-key-and-signature"]
    assert packing.extra["days_to_expiration"] == "1200"
    assert packing.extra["devices"] == "Packing line" and out.gaps == []


def test_certificate_channels_in_alert_become_flags(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "sslcertificate", "5")])
    message = ("Error caused by lookup value 'Does Not Match Device Address' in channel "
               "'Common Name Check' — Error caused by lookup value 'Yes' in channel 'Revoked' — "
               "Error caused by lookup value 'Unsecure' in channel 'Public Key Length' "
               f"({_cert_message('old', PRINT_A)})")
    readings = _xml(tmp_path / "r.xml", [_reading("21", "-3 #", message, "-3.0000")])
    row = _run(path, readings=str(readings)).records[0]
    assert row.flags == ["cert-key-length-in-alert", "cert-name-mismatch", "cert-revoked",
                         "expired", "not-assessed:certificate-key-and-signature"]
    assert "Public Key Length: Unsecure" in row.extra["sensor_readings"][0]["channels_in_alert"]
    # With no device table, the device's name stands for its address.
    assert row.host == "Shop front"


@pytest.mark.parametrize("channel, value, flags", [
    ("Common Name Check", "Matches Device Address", set()),
    ("Root Authority Trusted", "Yes", set()),
    ("Root Authority Trusted", "No", {"cert-root-not-trusted"}),
    ("Revoked", "No", set()),
    ("Revoked", "Unable To Check Revocation Status", set()),
    ("Revoked", "Yes", {"cert-revoked"}),
    ("Public Key Length", "Unknown", set()),
])
def test_each_value_the_manual_lists_gives_its_flag_or_none(channel, value, flags):
    assert reader.certificate_flags([(channel, value)]) == flags


def test_an_accepted_old_protocol_is_graded_and_named(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ssl", "4")])
    message = ("Warning caused by lookup value 'Weak Protocols Available' in channel 'Security "
               "Rating' — Warning caused by lookup value 'Accepted' in channel 'SSL 3.0 (Weak)' "
               "— Warning caused by lookup value 'Accepted' in channel 'TLS 1.0 (Weak)'")
    readings = _xml(tmp_path / "r.xml", [_reading("21", "Weak Protocols Available", message, "2")])
    out = _run(path, readings=str(readings), devices=_devices(tmp_path, "11"))
    row = _graded(by_name(out.records)["PRTG TLS protocol check shop.example.test"])
    assert (row.data_state, row.protocol, row.verdict) == ("in-transit", "tls", "weak")
    assert {"deprecated-protocol:SSLv3", "deprecated-protocol:TLSv1.0"} <= set(row.flags)
    assert row.extra["old_versions_accepted"] == "SSLv3 TLSv1.0"
    # The sensor names only the versions in alert, so the row lists no version set:
    # a partial one would read as "TLS 1.3 was not offered".
    assert row.protocol_versions == [] and out.gaps == []


def test_a_weak_rating_with_no_version_named_is_weak_and_a_gap(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ssl", "4")])
    readings = _xml(tmp_path / "r.xml", [_reading("21", "Weak Protocols Available", "")])
    out = _run(path, readings=str(readings))
    assert out.records[0].verdict == "weak"
    assert out.records[0].flags == ["tls-old-protocol-accepted"]
    assert "does not name the version" in _texts(out)


@pytest.mark.parametrize("value", ["Only Strong Protocols Available", "31 msec"])
def test_a_named_old_version_counts_whatever_the_main_value_says(tmp_path, value):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ssl", "4")])
    message = "Warning caused by lookup value 'Accepted' in channel 'TLS 1.0 (Weak)'"
    readings = _xml(tmp_path / "r.xml", [_reading("21", value, message)])
    row = _graded(_run(path, readings=str(readings)).records[0])
    assert row.verdict == "weak" and "deprecated-protocol:TLSv1.0" in row.flags


@pytest.mark.parametrize("value,flag", [
    ("Only Strong Protocols Available", "prtg-tls-rating:strong-only"),
    ("No Secure Protocol Available", "prtg-tls-rating:none-accepted")])
def test_a_rating_that_names_no_version_is_not_graded(tmp_path, value, flag):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ssl")])
    readings = _xml(tmp_path / "r.xml", [_reading("21", value, "OK")])
    row = _graded(_run(path, readings=str(readings)).records[0])
    assert row.verdict == "unknown" and row.flags == [flag]
    assert model.is_informational_flag(flag)


def test_a_paused_check_is_not_a_reading_and_an_unwatched_address_is_a_gap(tmp_path):
    path = _csv(tmp_path / "s.csv", [
        _sensor("21", "11", "sslcertificate", "7"), _sensor("22", "11", "sslcertificate"),
        _sensor("23", "12", "sslcertificate", "7"), _sensor("24", "13", "ssl", "9"),
    ])
    note = "Paused by a.person@example.test"
    readings = _xml(tmp_path / "r.xml", [
        _reading("21", "-", note), _reading("22", "90 #", _cert_message("shop", PRINT_A)),
        _reading("23", "-", note), _reading("24", "-", note)])
    out = _run(path, readings=str(readings), devices=_devices(tmp_path))
    rows = by_name(out.records)
    assert _checks(out) == ["PRTG certificate check shop.example.test"]
    assert [s["sensor_id"] for s in _read(out)[0].extra["sensor_readings"]] == ["22"]
    checks = rows["PRTG certificate and TLS checks"]
    assert (checks.extra["certificate_sensors"], checks.extra["protocol_sensors"]) == ("3", "1")
    assert checks.extra["paused"] == "3"
    assert checks.extra["certificate_checks_not_running"] == "192.0.2.20"
    assert checks.extra["protocol_checks_not_running"] == "192.0.2.30"
    assert len(out.gaps) == 1 and "2 addresses" in str(out.gaps[0])
    # A pause note can name a person, so it is not copied.
    assert "a.person" not in repr(out.records) + _texts(out)


# ── which asset a row is about ──────────────────────────────────────────────

def _strong(tmp_path, *parents: str, target: dict | None = None, devices: bool = True):
    """A run with one strong-only protocol check on each of ``parents``, numbered from 41."""
    ids = [str(41 + i) for i in range(len(parents))]
    path = _csv(tmp_path / "s.csv", [_sensor(i, p, "ssl") for i, p in zip(ids, parents, strict=True)])
    readings = _xml(tmp_path / "r.xml", [_reading(i, "Only Strong Protocols Available") for i in ids])
    settings = {"readings": str(readings)}
    if devices:
        settings["devices"] = _devices(tmp_path, *DEVICES)
    context = ctx(reader.PLUGIN, path, settings)
    if target:
        context = replace(context, target={**context.target, **target})
    return reader.step(context)


@pytest.mark.parametrize("parent,host,ip", [
    ("12", "Packing line", "192.0.2.20"),
    ("11", "shop.example.test", ""),    # a host name is what other sources know it by
    ("31", "192.0.2.50", ""),           # two names for the address: neither is picked
    ("33", "192.0.2.61", ""),           # the name is on two addresses, so it names neither
    ("35", "192.0.2.70", ""),           # an address is not a name
    ("36", "192.0.2.80", ""),           # the name is another device's address
])
def test_the_name_prtg_holds_names_the_asset_when_it_means_one_device(tmp_path, parent, host, ip):
    row = _read(_strong(tmp_path, parent))[0]
    assert (row.host, row.ip) == (host, ip)
    assert row.name == f"PRTG TLS protocol check {host}"
    assert row.extra["devices"] == DEVICES[parent][0]


def test_the_profiles_name_for_an_address_comes_first(tmp_path):
    target = {"scan_targets": {"web": [{"host": "pack.example.test", "ip": "192.0.2.20"},
                                       {"host": "pack.example.test", "ip": "192.0.2.30"}]}}
    out = _strong(tmp_path, "12", "13", target=target)
    assert [(r.host, r.ip) for r in _read(out)] == [
        ("pack.example.test", "192.0.2.20"), ("pack.example.test", "192.0.2.30")]
    assert len(set(_checks(out))) == 2


def test_a_loopback_address_is_not_one_machine(tmp_path):
    out = _strong(tmp_path, "37", "38")
    assert [(r.host, r.ip) for r in _read(out)] == [("Probe east", ""), ("Probe west", "")]


def test_without_a_device_table_one_name_on_two_devices_stays_two(tmp_path):
    out = _strong(tmp_path, "33", "34", "12", devices=False)
    assert [r.host for r in _read(out)] == [
        "Till (PRTG device 33)", "Till (PRTG device 34)", "Packing line"]


# ── several sensors on one endpoint ─────────────────────────────────────────

def test_sensors_on_one_address_are_one_row_that_keeps_each_of_them(tmp_path):
    out = _strong(tmp_path, "31", "32", "31")
    (row,) = _read(out)
    assert row.name == "PRTG TLS protocol check 192.0.2.50"
    assert [(s["sensor_id"], s["device"]) for s in row.extra["sensor_readings"]] == [
        ("41", "Oven"), ("42", "Oven display"), ("43", "Oven")]
    assert row.extra["devices"] == "Oven; Oven display"
    assert row.flags == ["prtg-tls-rating:strong-only"]
    checks = by_name(out.records)["PRTG certificate and TLS checks"]
    assert (checks.extra["protocol_sensors"], checks.hosts_count) == ("3", 1)


def test_a_port_in_the_sensors_name_keeps_services_apart(tmp_path):
    path = _csv(tmp_path / "s.csv", [
        _sensor("21", "12", "ssl", name="Web (Port 443)"),
        _sensor("22", "12", "ssl", name="Admin (port 8443)"),
        _sensor("23", "12", "ssl", name="Web again (Port 443)")])
    readings = _xml(tmp_path / "r.xml", [
        _reading(i, "Only Strong Protocols Available") for i in ("21", "22", "23")])
    out = _run(path, readings=str(readings), devices=_devices(tmp_path))
    assert {r.name: len(r.extra["sensor_readings"]) for r in _read(out)} == {
        "PRTG TLS protocol check Packing line (port 443)": 2,
        "PRTG TLS protocol check Packing line (port 8443)": 1}
    # It is text someone can edit, so it does not become the row's port.
    assert {r.port for r in _read(out)} == {""}


def test_protocol_sensors_that_disagree_say_so_and_the_weak_reading_stands(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "12", "ssl"), _sensor("22", "12", "ssl", "4")])
    message = "Warning caused by lookup value 'Accepted' in channel 'TLS 1.0 (Weak)'"
    readings = _xml(tmp_path / "r.xml", [
        _reading("21", "Only Strong Protocols Available"),
        _reading("22", "Weak Protocols Available", message)])
    out = _run(path, readings=str(readings), devices=_devices(tmp_path))
    (row,) = [_graded(r) for r in _read(out)]
    assert row.verdict == "weak"
    assert {"prtg-readings-differ", "deprecated-protocol:TLSv1.0",
            "prtg-tls-rating:strong-only"} <= set(row.flags)
    assert "do not agree" in row.notes
    assert "Sensor 21: Only Strong Protocols Available" in row.notes
    assert "Sensor 22: Weak Protocols Available" in row.notes
    assert model.is_informational_flag("prtg-readings-differ")


def test_certificate_sensors_that_disagree_say_so_and_the_first_to_expire_leads(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "12", "sslcertificate"),
                                     _sensor("22", "12", "sslcertificate")])
    readings = _xml(tmp_path / "r.xml", [
        _reading("21", "400 #", _cert_message("new", PRINT_A), "400.0000"),
        _reading("22", "5 #", _cert_message("old", PRINT_B), "5.0000")])
    (row,) = _read(_run(path, readings=str(readings), devices=_devices(tmp_path)))
    assert {"prtg-readings-differ", "expiry-soon"} <= set(row.flags)
    assert row.extra["days_to_expiration"] == "5"
    assert row.extra["certificate_thumbprint"] == PRINT_B
    assert [s["certificate_thumbprint"] for s in row.extra["sensor_readings"]] == [PRINT_A, PRINT_B]
    assert "do not agree" in row.notes and "Sensor 21: 400 days left" in row.notes


@pytest.mark.parametrize("second,differ", [("90 #", False), ("89 #", False), ("60 #", True)])
def test_a_day_between_two_checks_of_one_certificate_is_not_a_disagreement(tmp_path, second, differ):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "12", "sslcertificate"),
                                     _sensor("22", "12", "sslcertificate")])
    readings = _xml(tmp_path / "r.xml", [
        _reading("21", "90 #", _cert_message("pack", PRINT_A)),
        _reading("22", second, _cert_message("pack", PRINT_A))])
    (row,) = _read(_run(path, readings=str(readings), devices=_devices(tmp_path)))
    assert ("prtg-readings-differ" in row.flags) is differ


def test_a_sensor_with_no_value_beside_one_that_read_is_kept_and_counted(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "12", "ssl"), _sensor("22", "12", "ssl", "5")])
    readings = _xml(tmp_path / "r.xml", [_reading("21", "Only Strong Protocols Available"),
                                         _reading("22", "-", "Connection refused")])
    out = _run(path, readings=str(readings), devices=_devices(tmp_path))
    (row,) = _read(out)
    assert [s["reading"] for s in row.extra["sensor_readings"]] == ["Only Strong Protocols Available", ""]
    assert "prtg-readings-differ" not in row.flags and "gave no value" in row.notes
    assert "1 running certificate and TLS check " in _texts(out)


# ── one table that holds everything ─────────────────────────────────────────

def test_one_xml_table_with_every_column_needs_no_second_file(tmp_path):
    row = {**_sensor("21", "11", "sslcertificate"),
           **_reading("21", "90 #", _cert_message("shop", PRINT_A), "90.0000")}
    row = {("sensor" if k == "name" else k.replace("_raw", "_RAW")): v for k, v in row.items()}
    out = _run(_xml(tmp_path / "s.xml", [row]))
    assert out.records[0].extra["days_to_expiration"] == "90" and out.gaps == []


# ── short, capped, renamed and partial files ────────────────────────────────

def test_a_missing_column_is_named_and_nothing_is_counted(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    path.write_text(path.read_text(encoding="utf-8").replace("Status", "Zustand"), encoding="utf-8")
    out = _run(path)
    assert out.records == [] and len(out.gaps) == 1
    assert "status" in _texts(out) and "zustand" in _texts(out)


@pytest.mark.parametrize("rows,gaps", [(500 - 1, 0), (500, 1), (501, 0)])
def test_a_csv_at_the_default_item_limit_is_a_gap(tmp_path, rows, gaps):
    path = _csv(tmp_path / "s.csv", [_sensor(str(1000 + i), "11", "ping") for i in range(rows)])
    out = _run(path)
    assert len(out.gaps) == gaps and len(out.records) == 1
    if gaps:
        assert coverage.kind_of(out.gaps[0]) == coverage.EXTENT_UNKNOWN
        assert "exactly 500" in _texts(out)


@pytest.mark.parametrize("over", [{"total": 9}, {"listend": "0"}])
def test_an_xml_table_short_of_its_own_total_is_a_gap(tmp_path, over):
    out = _run(_xml(tmp_path / "s.xml", [_sensor("21", "11", "ping")], **over))
    assert [coverage.kind_of(g) for g in out.gaps] == [coverage.EXTENT_UNKNOWN]


def test_the_readings_total_catches_a_short_csv(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    readings = _xml(tmp_path / "r.xml", [_reading("21", "1 msec"), _reading("22", "2 msec")])
    out = _run(path, readings=str(readings))
    assert len(out.gaps) == 1 and "1 in the readings table only" in _texts(out)


def test_rows_left_out_are_counted(tmp_path):
    path = _csv(tmp_path / "s.csv", [
        _sensor("21", "11", "ping"), _sensor("21", "11", "ping"), _sensor("", "11", "ping"),
        {**_sensor("22", "11", "ping"), "status_raw": "77"}])
    heads, *rows = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([heads, '"23","23","Ping"', *rows, ""]), encoding="utf-8")
    out = _run(path)
    text = _texts(out)
    assert "stops" not in text and "1 cut short" in text
    assert "1 with no ID" in text and "1 repeating an ID" in text
    assert "77" in text
    assert by_name(out.records)["PRTG sensor coverage"].extra["sensors"] == "1"


def test_a_csv_that_stops_inside_a_quoted_cell_is_short_by_an_unknown_number(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    with path.open("a", encoding="utf-8") as fh:
        fh.write('"23","23","Pi')
    out = _run(path)
    [gap] = out.gaps
    assert "line 3 and is never closed" in gap
    assert coverage.kind_of(gap) == coverage.EXTENT_UNKNOWN
    assert by_name(out.records)["PRTG sensor coverage"].extra["sensors"] == "1"


@pytest.mark.parametrize("last", ['"23","23","Ping"', '"23","23","Ping"\n'])
def test_a_csv_whose_last_row_is_cut_between_cells_is_short_by_an_unknown_number(tmp_path, last):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    with path.open("a", encoding="utf-8") as fh:
        fh.write(last)
    out = _run(path)
    [gap] = out.gaps
    assert "stops part-way through its last row" in gap
    assert coverage.kind_of(gap) == coverage.EXTENT_UNKNOWN
    assert by_name(out.records)["PRTG sensor coverage"].extra["sensors"] == "1"


def test_a_csv_whose_last_line_is_the_blank_start_of_a_row_stops_there(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    with path.open("a", encoding="utf-8") as fh:
        fh.write('"","",')
    [gap] = _run(path).gaps
    assert "stops part-way through its last row" in gap


def test_a_sensor_with_no_device_and_a_device_with_no_address_are_counted_and_said(tmp_path):
    path = _csv(tmp_path / "s.csv", [
        _sensor("21", "11", "ping"),
        {**_sensor("22", "11", "ping"), "parentid": "", "parentid_raw": "", "device": ""}])
    [gap] = _run(path).gaps
    assert gap == "the PRTG table s.csv has 1 row with nothing under parentid or device"
    whole = _csv(tmp_path / "w.csv", [_sensor("21", "11", "ping")])
    devices = _csv(tmp_path / "d.csv", [{**r, "host": ""} if r["objid"] != "11" else r
                                        for r in _device_rows("11", "12", "13")], DEVICE_COLUMNS)
    assert "the PRTG table d.csv has 2 rows with nothing under host" in _texts(
        _run(whole, devices=str(devices)))


def test_where_the_only_row_is_cut_that_is_the_reason_given(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    path.write_text(path.read_text(encoding="utf-8").splitlines()[0] + '\n"21","21","Ping"',
                    encoding="utf-8")
    out = _run(path)
    [gap] = out.gaps
    assert out.records == [] and "no row of it has" not in gap
    assert "its last row has fewer cells than the headings, so it was taken as cut part-way" in gap


def test_headings_that_are_only_raw_ones_are_said_to_be(tmp_path):
    (tmp_path / "s.csv").write_text("ID(RAW),Type(RAW)\n21,ping\n", encoding="utf-8")
    [gap] = _run(tmp_path / "s.csv").gaps
    assert "(it has only (RAW) ones)" in gap


def test_headings_are_repeated_only_where_one_is_known_and_each_is_cut(tmp_path):
    row = ["21", "21", "a pause note " * 9, "Ping"]
    (tmp_path / "s.csv").write_text(f"{','.join(row)}\n{','.join(row)}\n", encoding="utf-8")
    [gap] = _run(tmp_path / "s.csv").gaps
    assert "none of its columns is one the reader needs" in gap and "pause" not in gap
    (tmp_path / "s.csv").write_text(f"id,{','.join(row)}\n1,{','.join(row)}\n", encoding="utf-8")
    [gap] = _run(tmp_path / "s.csv").gaps
    assert "(it has objid, 21, 21, apausenote" in gap and len(str(gap)) < 500


def _renamed(path: Path, *headings: str) -> Path:
    text = path.read_text(encoding="utf-8")
    for h in headings:
        text = text.replace(f'"{h}"', f'"New {h}"', 1)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize("column", ["ID", "Type", "Status"])
def test_a_renamed_column_of_the_sensor_table_is_one_gap_that_names_it(tmp_path, column):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "snmpuptime")])
    out = _run(_renamed(path, column, f"{column}(RAW)"))
    assert out.records == [] and len(out.gaps) == 1
    assert {"ID": "objid"}.get(column, column.lower()) in out.gaps[0]


def test_a_type_column_with_no_names_in_it_is_said_since_no_method_is_counted(tmp_path):
    sensors = [_sensor("21", "11", "snmpuptime")]
    whole = {str(g) for g in _run(_csv(tmp_path / "s.csv", sensors)).gaps}
    out = _run(_renamed(_csv(tmp_path / "s.csv", sensors), "Type"))
    [gap] = [g for g in out.gaps if str(g) not in whole]
    assert "1 sensor in the PRTG table s.csv has no type name" in gap
    assert "PRTG monitoring over SNMP" not in by_name(out.records)


def test_a_needed_column_that_is_blank_in_every_row_is_refused(tmp_path):
    rows = [{**_sensor(i, "11", "ping"), "type": "", "type_raw": ""} for i in ("21", "22")]
    out = _run(_csv(tmp_path / "s.csv", rows))
    assert out.records == [] and "no row of it has a value under type" in out.gaps[0]
    blank = [{**r, "host": ""} for r in _device_rows("11")]
    devices = _csv(tmp_path / "devices.csv", blank, DEVICE_COLUMNS)
    out = _run(_csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")]), devices=str(devices))
    [gap] = out.gaps
    assert "devices.csv" in gap and "value under host" in gap


def test_running_checks_with_no_readable_value_are_a_gap_not_a_pass(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "sslcertificate"),
                                     _sensor("22", "12", "ssl"),
                                     _sensor("23", "13", "sslcertificate", "5")])
    # No readings table at all.
    out = _run(path)
    assert "3 running certificate and TLS checks" in _texts(out)
    # A readings table whose main value is something else, or nothing.
    readings = _xml(tmp_path / "r.xml", [_reading("21", "40 msec", raw="40.0"),
                                         _reading("22", "Nur starke Protokolle"),
                                         _reading("23", "-", "Connection refused")])
    out = _run(path, readings=str(readings))
    assert "3 running certificate and TLS checks" in _texts(out)
    assert _checks(out) == []


@pytest.mark.parametrize(("status", "message", "gaps"), [
    ("4", "Stammzertifikat nicht vertrauenswürdig", 1), ("5", "", 1),
    ("4", "9 (Days to Expiration) is below the warning limit of 30", 0),
    ("5", "Error by lookup value 'No' in channel 'Root Authority Trusted'", 0),
    ("3", "Alles in Ordnung", 0), ("7", "Pausiert", 0)])
def test_a_certificate_check_in_trouble_for_no_reason_the_reader_knows_is_a_gap(
        tmp_path, status, message, gaps):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "sslcertificate", status)])
    readings = _xml(tmp_path / "r.xml", [_reading("21", "9 #", message)])
    out = _run(path, readings=str(readings))
    said = [g for g in out.gaps if "does not say why" in g]
    assert len(said) == gaps
    assert all("1 running certificate check in PRTG is" in g for g in said)


@pytest.mark.parametrize("text", ["", "<html><body>Please log in</body></html>",
                                  '<sensors totalcount="1"><item><objid>1', "<sensors/>"])
def test_a_file_that_is_not_a_table_is_a_gap(tmp_path, text):
    path = tmp_path / "s.xml"
    path.write_text(text, encoding="utf-8")
    out = _run(path)
    assert out.records == [] and len(out.gaps) == 1


def test_a_devices_table_given_as_the_sensor_table_is_refused(tmp_path):
    out = _run(_xml(tmp_path / "d.xml", _device_rows("11"), content="devices"))
    assert out.records == [] and "devices" in _texts(out)


@pytest.mark.parametrize("key", ["readings", "devices"])
def test_a_second_table_named_and_not_read_is_a_gap(tmp_path, key):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping")])
    out = _run(path, **{key: str(tmp_path / "gone.csv")})
    assert len(out.gaps) == 1 and "gone.csv" in _texts(out)
    assert len(out.records) == 1


def test_a_sensor_on_a_device_the_device_table_lacks_is_a_gap(tmp_path):
    path = _csv(tmp_path / "s.csv", [_sensor("21", "11", "ping"), _sensor("22", "12", "ping")])
    out = _run(path, devices=_devices(tmp_path, "11"))
    assert len(out.gaps) == 1 and "1 device" in _texts(out)
