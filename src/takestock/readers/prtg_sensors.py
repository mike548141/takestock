"""PRTG Network Monitor: what is watched, what is paused, and what its certificate and TLS checks read.

PRTG (Paessler) watches devices through **sensors**, each one check on one
device. Two kinds of sensor read transport security from where PRTG sits,
which can be inside the network:

* the **SSL Security Check** sensor tries each SSL and TLS version on a port
  and rates what the service accepts;
* the **SSL Certificate** sensor reads the certificate a service presents:
  the days left on it, its common name and its thumbprint.

This reader writes a row for each endpoint where one of those is running, and
counts every other sensor, so a paused or missing check shows as one.

**The input** (``input:``) is the sensor table of PRTG's HTTP API, as XML
(``/api/table.xml?content=sensors``) or CSV (``/api/table.csv``). The columns
are the API's own (:data:`MANUAL`, *Supported Output Columns*):

==============  ==========  =====================================================
column          needed      what it holds
==============  ==========  =====================================================
``objid``       yes         the sensor's ID
``type``        yes         the sensor type
``status``      yes         the sensor's state, read from its raw number
``parentid``    one of two  the device's ID
``device``      one of two  the device's name
``name``        no          the sensor's name (``sensor`` in some tables)
``lastcheck``   no          when the sensor last had a result
``lastvalue``   no          the value of its main channel
``message``     no          its message, which names the channels in alert
==============  ==========  =====================================================

The API writes most columns twice, the second as a raw value (``status_raw``
in XML, ``Status(RAW)`` in CSV); the raw one is read where there is one. CSV
headings and messages are read in English.

**Two more tables, each optional, named in** ``settings:``:

* ``readings``: a second sensor table holding ``objid`` with ``lastvalue``
  and ``message``, for an input saved without them. The two are joined on the
  ID, and a sensor in one and not the other is a gap.
* ``devices``: the device table (``content=devices``) with ``objid``,
  ``name`` and ``host``. It gives each check the address it watches, and
  shows devices with no sensor at all. Without it a device is known by its
  name alone.

**Which asset a row is about.** A device at an IP address is named by the
target profile's name for it, else by the name PRTG holds, and the address is
the row's ``ip``. PRTG's name is used only when it means one device
(:func:`places`); otherwise the address names the row and PRTG's names stay in
``extra.devices``. A device at a host name is named by the host name.

**One endpoint, one row.** Sensors of one kind on one address are one row,
with each in ``extra.sensor_readings``. The table has no port column, so only a port
written in a sensor's name, as ``(Port 8443)``, tells two services at one
address apart. Sensors that read different things are flagged
``prtg-readings-differ`` and the notes give each reading: the row is weak if
any is, and the certificate that expires first leads.

**States.** The raw status numbers are PRTG's (:data:`STATUSES`). Up,
Warning, Down and Unusual (and Down's acknowledged and partial forms) count
as running: the sensor is checking, whatever it found. The five paused states
count as paused. The rest have no state to report. A number not in the list
is counted nowhere and is a gap.

**Rows.**

* ``PRTG TLS protocol check <host>``, with ``(port <n>)`` when a sensor's name
  gives one: ``weak`` when a sensor says an old version is accepted, with ``deprecated-protocol:`` for
  each version its message names. Any other rating is ``unknown``: *Only
  Strong Protocols Available* names no version, and Paessler's pages differ
  on whether TLS 1.1 counts as strong (:data:`SSL_CHECK`, :data:`RATINGS`).
  The versions are not written to ``protocol_versions``, because the message
  names only those in alert and a partial list would read as the whole.
* ``PRTG certificate check <host>``, the same way: ``unknown``, since the
  table has no key type or signature algorithm, flagged ``expired`` or
  ``expiry-soon`` from the days left at the last check.
* ``PRTG certificate and TLS checks``: how many there are and how many are
  paused, with the addresses where none of that kind is running. Services
  sharing one address count as one, so a paused check on one of them is
  hidden by a running check on another.
* ``PRTG monitoring over <method>``, for SNMP, SSH, WMI, VMware and SQL: how
  many devices PRTG signs in to or queries that way.
* ``PRTG sensor coverage``: every sensor by state, and the devices with no
  running sensor or none at all.

**A table that may be short.** An XML table gives its own total, and one
holding fewer is a gap. A CSV table gives none, so one holding exactly 500
rows (the API's default) or 50,000 (its documented most) is a gap, and so is
one whose last row stops part-way. Rows left out are counted in a gap. No such
gap does not show a CSV table to be whole.

**Cannot see.** The port a check connects to; the ciphers (*"It does not
consider the used ciphers"*, :data:`SSL_CHECK`); a certificate's key,
algorithm and issuer; the SNMP version and the accounts PRTG signs in with;
devices nobody added to PRTG or the exporting account cannot see; a device
kept only to copy sensors from, since PRTG's own device templates are files
and not devices (:data:`TEMPLATES`) and no column marks such a device;
whether one private address reached through two probes is two machines; and
whether a table was saved from a filtered page. From a message, only the channels in
alert and the certificate's name and thumbprint reach a row: a pause note can
name a person.
"""

from __future__ import annotations

import csv
import html
import ipaddress
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from itertools import chain
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .. import coverage, identity, roles
from ..model import CryptoAsset, cert_expiry_flag, register_informational_prefixes
from ..plugins import Context, Plugin, StepResult
from ..policy import Policy
from ..util import file_mtime_date, scan_address
from . import _entra, _table
from ._falcon_platform import plural
from .vsphere_lists import CERT_NOT_ASSESSED_FLAG

#: The plug-in's name, and so the ``source`` of every row it writes.
NAME = "prtg_sensors"

# Paessler's public pages, each read on 2026-12-08.
#: The table API: its columns, status numbers, raw date form and item limits.
MANUAL = "https://www.paessler.com/manuals/prtg/live_multiple_object_property_status"
#: The SSL Security Check sensor: its channels and their values.
SSL_CHECK = "https://www.paessler.com/manuals/prtg/ssl_security_check_sensor"
#: The SSL Certificate sensor: its channels and their values.
CERT_CHECK = "https://www.paessler.com/manuals/prtg/ssl_certificate_sensor"
#: How the SSL Security Check rates each version, and the lookup file that relaxes TLS 1.0.
RATINGS = "https://helpdesk.paessler.com/en/support/solutions/articles/76000063558"
#: What *No Secure Protocol Available* can mean.
NONE_ACCEPTED = "https://helpdesk.paessler.com/en/support/solutions/articles/76000076549"
#: What a device template is: a file of sensor settings, which does not hold the device.
TEMPLATES = "https://www.paessler.com/manuals/prtg/create_device_template"
#: The SNMP versions a device can be set to, and which of them encrypt.
DEVICE_SETTINGS = "https://www.paessler.com/manuals/prtg/device_settings"

#: A sensor tree object's raw status numbers (:data:`MANUAL`).
STATUSES: dict[str, str] = {
    "0": "None", "1": "Unknown", "2": "Scanning", "3": "Up", "4": "Warning", "5": "Down",
    "6": "No Probe", "7": "Paused by User", "8": "Paused by Dependency",
    "9": "Paused by Schedule", "10": "Unusual", "11": "Not Licensed", "12": "Paused Until",
    "13": "Down Acknowledged", "14": "Down Partial"}
RUNNING = frozenset({"3", "4", "5", "10", "13", "14"})
PAUSED = frozenset({"7", "8", "9", "11", "12"})
#: The running states in which a sensor's message says what is wrong.
TROUBLED = frozenset({"4", "5", "13", "14"})

_COUNT = "Save the table again with count= above the number of objects."
#: Row counts a table stops at: the API's default number of items and its documented most.
ITEM_LIMITS = (_table.Limit(500, "the number of items PRTG gives unless asked for more", MANUAL, _COUNT),
               _table.Limit(50_000, "the most items PRTG gives at once", MANUAL, _COUNT))
#: What each table must hold (:mod:`._table`), by the API's column names; this module reads them
#: itself, from XML or CSV. A sensor table without its values or messages may have them in
#: ``readings``, and a check with neither is counted in a gap of its own.
READS: dict[str, _table.ReadSpec] = {
    "sensors": _table.ReadSpec(
        "PRTG sensor table", ITEM_LIMITS,
        needed=("objid", "type", "status", ("parentid", "device")), keys=("objid",),
        says_blank=("type", "status"), also=("name", "sensor", "lastcheck", "lastvalue", "message")),
    "readings": _table.ReadSpec(
        "PRTG sensor table named in settings: readings:", ITEM_LIMITS,
        needed=("objid", "lastvalue", "message"), may_be_blank=("message",), keys=("objid",),
        says_blank=("lastvalue",),  # said of a running check, which is all that reads it
        lost="Without it the reader lacks the values its certificate and TLS checks read."),
    "devices": _table.ReadSpec(
        "PRTG device table", ITEM_LIMITS, needed=("objid", "host"), keys=("objid",),
        also=("name", "device"),
        lost=("Without it the reader lacks the address behind each device's name, and the devices "
              "with no sensor.")),
}
#: Day 0 of PRTG's raw dates.
DAY_ZERO = date(1899, 12, 30)

CERTIFICATE, PROTOCOL = "certificate", "protocol"
#: The two sensor types read for transport security, by raw type and by name.
CHECKS: dict[str, str] = {"sslcertificate": CERTIFICATE, "ssl certificate": CERTIFICATE,
                          "ssl": PROTOCOL, "ssl security check": PROTOCOL}
#: The ways PRTG signs in to or queries a device, told from the sensor type's name. A trap
#: receiver waits to be sent messages, so it is not one of them.
METHODS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SNMP", re.compile(r"^SNMP\b(?! Trap)")), ("SSH", re.compile(r"^SSH\b")),
    ("WMI", re.compile(r"^WMI\b")), ("VMware", re.compile(r"^VMware\b")),
    ("SQL", re.compile(r"\bSQL\b")))

# The SSL Security Check's main channel (SSL_CHECK, *Security Rating*).
STRONG_ONLY = "only strong protocols available"
WEAK_ACCEPTED = "weak protocols available"
NO_PROTOCOL = "no secure protocol available"
#: Its per-version channels read as an old version when accepted, and the baseline's name for each.
OLD_VERSIONS: dict[str, str] = {"ssl 3.0": "SSLv3", "tls 1.0": "TLSv1.0", "tls 1.1": "TLSv1.1"}

SENSORS_FLAG = "prtg-sensors:"
PAUSED_FLAG = "prtg-sensors-paused:"
CHECKS_FLAG = "prtg-tls-checks:"
CHECKS_PAUSED_FLAG = "prtg-tls-checks-paused:"
METHOD_FLAG = "prtg-method-devices:"
RATING_FLAG = "prtg-tls-rating:"
OLD_PROTOCOL_FLAG = "tls-old-protocol-accepted"
NAME_MISMATCH_FLAG = "cert-name-mismatch"
NOT_TRUSTED_FLAG = "cert-root-not-trusted"
REVOKED_FLAG = "cert-revoked"
SHORT_KEY_FLAG = "cert-key-length-in-alert"
DIFFER_FLAG = "prtg-readings-differ"

register_informational_prefixes(SENSORS_FLAG, PAUSED_FLAG, CHECKS_FLAG, CHECKS_PAUSED_FLAG,
                                METHOD_FLAG, RATING_FLAG, DIFFER_FLAG, CERT_NOT_ASSESSED_FLAG)

#: A CSV heading, in lower case without spaces, whose API column has another name.
CSV_COLUMNS = {"id": "objid", "object": "name"}

#: A message that says a channel passed a limit set on it, such as the days left on a certificate.
_LIMIT = re.compile(r"\bis (?:below|above) the (?:error|warning) limit\b", re.IGNORECASE)
_ALERT = re.compile(r"by lookup value '([^']*)' in (?:the )?channel '([^']*)'", re.IGNORECASE)
_CERTIFICATE = re.compile(
    r"Certificate Common Name:\s*(.*?)\s+-\s+Certificate Thumbprint:\s*([0-9A-Fa-f]+)")
#: A count of days as the main channel shows it: a number with no unit, ``#`` or ``days``.
_DAYS = re.compile(r"^-?\d[\d.,\s]*(?:#|days?|d)?$", re.IGNORECASE)
_TAG = re.compile(r"<[^>]+>")
#: A port written in a sensor's name, such as ``Web (Port 8443)``.
_PORT = re.compile(r"\(port (\d{1,5})\)", re.IGNORECASE)
#: A device name that is a full host name, so it can stand for an address the tables lack.
_HOST_NAME = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+\.?$")


# ── reading a table ─────────────────────────────────────────────────────────

@dataclass
class Table:
    """One PRTG table: its rows by object ID, and everything known about what it lacks."""

    path: Path
    rows: dict[str, dict[str, str]] = field(default_factory=dict)
    columns: list[str] = field(default_factory=list)
    problem: str = ""
    held: int = 0
    total: int | None = None
    more: bool = False
    cut: int = 0
    no_id: int = 0
    repeated: int = 0
    #: The line a quoted cell opens on and is never closed, or 0.
    unclosed: int = 0
    #: Whether a CSV's last row has fewer cells than there are columns.
    stops: bool = False

    def has(self, *names: str) -> bool:
        return any(n in self.columns or f"{n}_raw" in self.columns for n in names)

    @property
    def shortfall(self) -> str:
        """Why the table may not hold every object, or "" when nothing says so."""
        if self.unclosed:
            return (f"has a quoted cell that opens in the row at line {self.unclosed:,} and is never "
                    "closed, so nothing from there on was read")
        if self.stops:
            return ("stops part-way through its last row (it has fewer cells than the headings), "
                    "which was left out, so how many rows are missing after it is not known")
        if self.total is not None and self.held < self.total:
            return f"holds {self.held:,} of the {self.total:,} objects it says there are"
        if self.more:
            return f"holds {self.held:,} objects and says the list goes on"
        if self.total is None and any(x.rows == self.held for x in ITEM_LIMITS):
            return (f"holds exactly {self.held:,} objects, a number PRTG's table API stops at, "
                    "and a CSV table gives no total to check it against")
        return ""


def csv_column(heading: str) -> str:
    """The API column a CSV heading stands for: ``Parent ID(RAW)`` is ``parentid_raw``."""
    key = re.sub(r"\s+", "", heading).lower()
    raw = key.endswith("(raw)")
    key = key.removesuffix("(raw)")
    return CSV_COLUMNS.get(key, key) + ("_raw" if raw else "")


def value(row: dict[str, str], *columns: str) -> str:
    """The first non-blank value of ``columns``, each read raw first, with any markup removed."""
    for c in columns:
        raw = row.get(f"{c}_raw", "").strip()
        if raw:
            return raw
        shown = " ".join(html.unescape(_TAG.sub(" ", row.get(c, ""))).split())
        if shown:
            return shown
    return ""


def shown(row: dict[str, str], column: str) -> str:
    """A column as PRTG shows it, or its raw form when it is not shown."""
    return " ".join(row.get(column, "").split()) or value(row, column)


def _add(table: Table, row: dict[str, str]) -> None:
    objid = value(row, "objid")
    if not objid:
        table.no_id += 1
    elif objid in table.rows:
        table.repeated += 1
    else:
        table.rows[objid] = row


def _read_xml(table: Table, content: str) -> None:
    root = None
    columns: dict[str, None] = {}
    for event, el in ElementTree.iterparse(table.path, events=("start", "end")):
        if root is None:
            root = el
            if el.tag != content:
                table.problem = f"it is not a PRTG {content} table (its outer element is <{el.tag}>)"
                return
            total = el.get("totalcount", "")
            table.total = int(total) if total.isdigit() else None
            table.more = el.get("listend") == "0"
        elif event == "end" and el.tag == "item":
            row = {c.tag.lower(): c.text or "" for c in el}
            columns.update(dict.fromkeys(row))
            table.held += 1
            _add(table, row)
            el.clear()
    table.columns = list(columns)


def _read_csv(table: Table) -> None:
    with table.path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.reader(chain(fh, [_table.END]))
        table.columns = [csv_column(h) for h in next(reader, [])]
        line, blank_end = reader.line_num, 0
        for raw in reader:
            first, line = line + 1, reader.line_num
            if raw and raw[-1].endswith(_table.END):
                table.unclosed = 0 if raw == [_table.END] else first
                break
            if not any(c.strip() for c in raw):
                blank_end = len(raw)
                continue
            blank_end = 0
            table.held += 1
            # Counted as left out when another row follows it, and as the end of the file if none does.
            table.cut += table.stops
            table.stops = len(raw) < len(table.columns)
            if len(raw) > len(table.columns):
                table.cut += 1
            elif not table.stops:
                _add(table, dict(zip(table.columns, raw, strict=True)))
        # A last line of blank cells, fewer than a row has, is the start of a row.
        table.stops = table.stops or 1 < blank_end < len(table.columns)
        if table.unclosed:
            table.cut += table.stops
            table.stops = False


def read_table(path: Path, content: str) -> Table:
    """The ``sensors`` or ``devices`` table in ``path``, XML or CSV.

    ``problem`` says why nothing was read. An XML file that stops part-way is
    refused whole: it cannot be told how much is missing.
    """
    table = Table(path)
    try:
        with path.open("rb") as fh:
            is_xml = fh.read(512).removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<")
        if is_xml:
            _read_xml(table, content)
        else:
            _read_csv(table)
    except (OSError, UnicodeDecodeError, csv.Error, ElementTree.ParseError) as exc:
        table.rows = {}
        table.problem = f"it could not be read ({getattr(exc, 'strerror', None) or exc})"
    if not table.problem and not table.held:
        table.problem = "it holds no rows"
    return table


def missing_columns(table: Table, spec: _table.ReadSpec) -> str:
    """Why a table without some of the columns ``spec`` needs cannot be read, or ""."""
    needed = [(g, (g,) if isinstance(g, str) else g) for g in spec.needed]
    lacking = [" or ".join(names) for _, names in needed if not table.has(*names)]
    if not lacking:
        if table.stops and not table.rows:
            return ("its last row has fewer cells than the headings, so it was taken as cut "
                    "part-way, and no other row could be read")
        blank = [" or ".join(names) for g, names in needed if g not in spec.may_be_blank
                 and not any(value(r, *names) for r in table.rows.values())]
        return f"no row of it has a value under {' or '.join(blank)}" if blank else ""
    why = f"it has no {', '.join(lacking)} column"
    # With no needed column known, a CSV's first row may be data, which a gap must not repeat.
    if len(lacking) == len(needed):
        return f"{why}, and none of its columns is one the reader needs"
    own = [_table.brief(c) for c in table.columns if c.strip() and not c.endswith("_raw")]
    more = len(own) - _table.HEADINGS_SHOWN
    return (f"{why} (it has {', '.join(own[:_table.HEADINGS_SHOWN]) or 'only (RAW) ones'}"
            + (f" and {more:,} more" if more > 0 else "") + ")")


def raw_date(text: str) -> str:
    """A raw PRTG date (days since 30 December 1899) as ``YYYY-MM-DD``, or ""."""
    try:
        days = int(float(text))
        return (DAY_ZERO + timedelta(days=days)).isoformat() if days > 0 else ""
    except (ValueError, OverflowError):
        return ""


# ── gaps ────────────────────────────────────────────────────────────────────

def _not_read(why: str) -> coverage.Gap:
    return coverage.gap(
        coverage.NOT_COLLECTED, f"no PRTG sensor table was read: {why}",
        impact_kind=coverage.NARROWS_CONFIDENCE,
        impact=("What PRTG watches, what is paused, and what its certificate and TLS checks "
                "read on services inside the network are not known from it."),
        harvest=("Save PRTG's sensor table from its HTTP API with the columns "
                 "docs/COLLECTORS.md lists (`prtg_sensors`), and name it with input:."),
        nature=coverage.NO_DATA)


def _second_not_read(table: Table, key: str) -> coverage.Gap:
    return coverage.gap(
        coverage.NOT_COLLECTED,
        f"the PRTG table named in settings: {key}:, {table.path.name}, was not used: "
        f"{table.problem}",
        impact_kind=coverage.NARROWS_CONFIDENCE, impact=READS[key].lost,
        harvest=f"Save the table again and name it in settings: {key}:.",
        nature=coverage.NO_DATA)


def _table_gaps(table: Table, spec: _table.ReadSpec) -> list[coverage.Gap]:
    """The gaps for a table that was read and may be short, or had rows left out."""
    out = []
    if table.shortfall:
        out.append(coverage.gap(
            coverage.EXTENT_UNKNOWN, f"the PRTG table {table.path.name} {table.shortfall}",
            impact_kind=coverage.CHANGES_CONCLUSION,
            impact=("Every count from it is a lower bound, and a check it lacks is not the "
                    "same as a check that does not exist."),
            harvest="Save the table again with count= above the number of objects.",
            nature=coverage.LOW_FIDELITY))
    left_out = [f"{n:,} {why}" for n, why in (
        (table.cut, "cut short or with the wrong number of fields"), (table.no_id, "with no ID"),
        (table.repeated, "repeating an ID already read")) if n]
    if left_out:
        out.append(coverage.gap(
            coverage.NOT_MEASURED,
            f"rows of the PRTG table {table.path.name} were left out: {', '.join(left_out)}",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact="The counts from this table are short by those rows.",
            harvest="Save the table again in one piece.", nature=coverage.LOW_FIDELITY))
    blank = []
    for g in spec.needed:
        names = (g,) if isinstance(g, str) else g
        n = sum(not value(r, *names) for r in table.rows.values())
        if n and g not in (*spec.keys, *spec.may_be_blank, *spec.says_blank):
            blank.append(f"{n:,} row{'' if n == 1 else 's'} with nothing under {' or '.join(names)}")
    if blank:
        out.append(coverage.gap(
            coverage.NOT_MEASURED,
            f"the PRTG table {table.path.name} has {' and '.join(blank)}",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact="A device such a row is about cannot be told from another, or has no address.",
            harvest="Look at those rows in PRTG, and save the table again if they are filled there.",
            nature=coverage.LOW_FIDELITY))
    return out


def _mismatch_gap(only_input: int, only_readings: int) -> coverage.Gap:
    return coverage.gap(
        coverage.EXTENT_UNKNOWN,
        "the two PRTG sensor tables do not hold the same sensors: "
        f"{only_input:,} in the input only, {only_readings:,} in the readings table only",
        impact_kind=coverage.NARROWS_CONFIDENCE,
        impact=("One of the two is short, or sensors were added or removed between them, so "
                "the counts and the readings do not cover the same set."),
        harvest="Save both tables together, or one XML table with every column.",
        nature=coverage.LOW_FIDELITY)


# ── the devices ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Place:
    """Where a device's checks connect, and how a row there is named.

    ``key`` is the address, or the device's own ID when no address is known or
    the address is a loopback one, which is a different machine on each probe.
    ``shown`` is the address or, without one, the device's name.
    """

    key: str
    host: str
    ip: str
    label: str
    shown: str


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(scan_address(text))
    except ValueError:
        return None


def _loopback(address: str) -> bool:
    ip = _ip(address)
    return ip.is_loopback if ip else address.lower() == "localhost"


def places(held: dict[str, tuple[str, str]], profile: Mapping[str, str]) -> dict[str, Place]:
    """The :class:`Place` of each device in ``held``, which gives its name and address by ID.

    A device at a host name is named by it. One at an IP address is named by
    the target profile's name for that address (``profile``), else by the name
    PRTG holds, with the address kept as ``ip``. PRTG does not need device
    names to be unique, so its name is used only when it can mean nothing
    else: the address has no second name, the name has no second address, and
    the name is neither an address nor another device's address. Otherwise the
    row is named by the address.
    """
    key_of: dict[str, str] = {}
    address_of: dict[str, str] = {}
    names_at: dict[str, dict[str, str]] = {}
    keys_of_name: dict[str, set[str]] = {}
    for device, (name, address) in held.items():
        if not address and (_ip(name) or _HOST_NAME.match(name)):
            address = name
        if not address or _loopback(address):
            key_of[device] = f"device {device}"
        else:
            ip = _ip(address)
            key_of[device] = ip.compressed if ip else address.lower().rstrip(".")
            address_of.setdefault(key_of[device], address)
            keys_of_name.setdefault(key_of[device], set()).add(key_of[device])
        if name:
            names_at.setdefault(key_of[device], {}).setdefault(name.lower(), name)
            keys_of_name.setdefault(name.lower(), set()).add(key_of[device])

    identities: dict[str, tuple[str, str]] = {}
    for device, key in key_of.items():
        names = list(names_at.get(key, {}).values())
        clear = names[0] if (len(names) == 1 and not _ip(names[0])
                             and len(keys_of_name[names[0].lower()]) == 1) else ""
        address = address_of.get(key, "")
        if not address:
            name = held[device][0]
            identities[key] = (clear or f"{name} (PRTG device {device})".strip(), "")
        elif _ip(address):
            named = profile.get(scan_address(address).lower(), "") or profile.get(key, "") or clear
            identities[key] = identity.row_identity(named, address)
        else:
            identities[key] = (address, "")
    shared = Counter(who[0] for who in identities.values())
    return {device: Place(
        key=key, host=host, ip=ip, shown=address_of.get(key) or host,
        label=f"{host} at {ip}" if shared[host] > 1 and ip else host)
        for device, key in key_of.items() for host, ip in [identities[key]]}


# ── the checks ──────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Sensor:
    """One sensor, with the device it is on and the reading joined to it."""

    objid: str
    name: str
    kind: str
    type_name: str
    status: str
    device_key: str
    device: str
    place: Place
    checked: str
    last_value: str
    last_raw: str
    message: str

    @property
    def running(self) -> bool:
        return self.status in RUNNING

    @property
    def paused(self) -> bool:
        return self.status in PAUSED

    @property
    def port(self) -> str:
        """The port the sensor's name gives, or "". The table has no port column."""
        m = _PORT.search(self.name)
        return m.group(1) if m else ""


def alerts(message: str) -> list[tuple[str, str]]:
    """Each ``(channel, value)`` a sensor message says put the sensor in alert."""
    return [(channel.strip(), val.strip()) for val, channel in _ALERT.findall(message)]


def says_why(sensor: Sensor) -> bool:
    """Whether a sensor's message gives a reason for its state that this reader knows."""
    return bool(alerts(sensor.message) or _LIMIT.search(sensor.message))


def days_left(sensor: Sensor) -> int | None:
    """The days to expiration a certificate sensor last read, or None.

    The main channel is *Days to Expiration* unless someone chose another,
    so a value with any other unit is not read as days.
    """
    if not _DAYS.match(sensor.last_value):
        return None
    try:
        return int(float(sensor.last_raw))
    except ValueError:
        digits = re.sub(r"[^\d-]", "", sensor.last_value)
        return int(digits) if re.fullmatch(r"-?\d+", digits) else None


def certificate_flags(found: list[tuple[str, str]]) -> set[str]:
    """The flags for a certificate sensor's channels in alert (values: :data:`CERT_CHECK`)."""
    flags = set()
    for channel, val in ((c.lower(), v.lower()) for c, v in found):
        if channel == "common name check" and "not match" in val:
            flags.add(NAME_MISMATCH_FLAG)
        elif channel == "root authority trusted" and val == "no":
            flags.add(NOT_TRUSTED_FLAG)
        elif channel == "revoked" and val == "yes":
            flags.add(REVOKED_FLAG)
        elif channel == "public key length" and val != "unknown":
            flags.add(SHORT_KEY_FLAG)
    return flags


def old_versions(found: list[tuple[str, str]]) -> list[str]:
    """The old protocol versions an SSL Security Check message says were accepted."""
    out = {version for channel, val in found for label, version in OLD_VERSIONS.items()
           if val.lower() == "accepted" and channel.lower().startswith(label)}
    return sorted(out)


@dataclass(frozen=True)
class Reading:
    """What one running sensor read. ``text`` is "" when it gave no value this reader knows."""

    sensor: Sensor
    text: str = ""
    flags: frozenset[str] = frozenset()
    alerts: str = ""
    # A certificate sensor's.
    days: int = 0
    expires: str = ""
    common_name: str = ""
    thumbprint: str = ""
    # A protocol sensor's.
    weak: bool = False
    versions: tuple[str, ...] = ()
    said: str = ""

    def evidence(self) -> dict[str, str]:
        """This sensor's entry in its row's ``extra.sensor_readings``."""
        s = self.sensor
        out = {"sensor_id": s.objid, "sensor": s.name, "device": s.device,
               "status": STATUSES[s.status], "checked": s.checked, "reading": self.text,
               "channels_in_alert": self.alerts}
        if s.kind == CERTIFICATE:
            out |= {"expires_about": self.expires, "certificate_common_name": self.common_name,
                    "certificate_thumbprint": self.thumbprint}
        return out


def read_certificate(sensor: Sensor) -> Reading:
    """What a running SSL Certificate sensor read."""
    found = alerts(sensor.message)
    in_alert = "; ".join(f"{c}: {v}" for c, v in found)
    days = days_left(sensor)
    if days is None:
        return Reading(sensor, alerts=in_alert)
    m = _CERTIFICATE.search(sensor.message)
    expires = ""
    if sensor.checked:
        try:
            expires = (date.fromisoformat(sensor.checked) + timedelta(days=days)).isoformat()
        except OverflowError:
            expires = ""
    return Reading(sensor, text=f"{plural(days, 'day')} left", alerts=in_alert,
                   flags=frozenset(certificate_flags(found)), days=days, expires=expires,
                   common_name=m.group(1) if m else "",
                   thumbprint=m.group(2).upper() if m else "")


def read_protocol(sensor: Sensor, policy: Policy) -> Reading:
    """What a running SSL Security Check sensor read."""
    rating = sensor.last_value.lower()
    found = alerts(sensor.message)
    in_alert = "; ".join(f"{c}: {v}" for c, v in found)
    versions = old_versions(found)
    weak = False
    if versions or rating == WEAK_ACCEPTED:
        grades = {policy.grade("tls_versions", v) for v in versions or OLD_VERSIONS.values()}
        # With no version named, weak only if every version it could be is weak.
        weak = ("weak" in grades) if versions else grades == {"weak"}
        flags = ({f"deprecated-protocol:{v}" for v in versions
                  if policy.grade("tls_versions", v) == "weak"} or {OLD_PROTOCOL_FLAG})
        said = (f"The service accepts {', '.join(versions)}." if versions else
                "The service accepts at least one old protocol version, and the reading does "
                "not name it.")
    elif rating == STRONG_ONLY:
        flags = {f"{RATING_FLAG}strong-only"}
        said = ("PRTG rates every protocol version the service accepts as strong. That names "
                "no version: depending on the PRTG version and the sensor's settings, it can "
                "include TLS 1.1 or TLS 1.0.")
    elif rating == NO_PROTOCOL:
        flags = {f"{RATING_FLAG}none-accepted"}
        said = ("The service accepted none of the versions PRTG tried. A firewall or a wrong "
                "port gives the same result, so this does not say what the service offers.")
    else:
        return Reading(sensor, alerts=in_alert)
    return Reading(sensor, text=sensor.last_value, alerts=in_alert, flags=frozenset(flags),
                   weak=weak, versions=tuple(versions), said=said)


def _differ(readings: list[Reading]) -> bool:
    """Whether sensors on one endpoint read different things.

    Certificates differ by thumbprint, or by more than a day in when they
    expire, since a count of whole days can move by one between two checks. A
    channel one sensor has in alert and another does not is not a difference:
    the message is silent about a channel that is off as well as one that is
    well.
    """
    if readings[0].sensor.kind == PROTOCOL:
        return len({(r.text.lower(), r.versions) for r in readings}) > 1
    if len({r.thumbprint for r in readings if r.thumbprint}) > 1:
        return True
    ends = sorted(date.fromisoformat(r.expires) for r in readings if r.expires)
    return bool(ends) and (ends[-1] - ends[0]).days > 1


def _each(reading: Reading) -> str:
    """One sensor's reading in words, for a row whose sensors do not agree."""
    s = reading.sensor
    about = ""
    if reading.common_name:
        about = f" on the certificate for {reading.common_name}"
    elif reading.versions:
        about = f", accepting {', '.join(reading.versions)}"
    return (f"Sensor {s.objid}: {reading.text}{about}"
            + (f", checked {s.checked}" if s.checked else "") + ".")


def _endpoint(given: list[Reading], sensors: list[Reading]) -> dict[str, Any]:
    """What certificate and protocol rows share: identity, evidence, and a closing sentence.

    ``sensors`` is every running sensor on the endpoint and ``given`` those
    that gave a reading.
    """
    first = given[0].sensor
    place, port = first.place, first.port
    devices = list(dict.fromkeys(r.sensor.device for r in sensors if r.sensor.device))
    silent = len(sensors) - len(given)
    notes = ""
    if _differ(given):
        notes += (f" The {len(given)} sensors that read this endpoint do not agree. "
                  + " ".join(_each(r) for r in given)
                  + " The table gives neither the port nor the server name a sensor asks for, so "
                  "they may be reading different services at one address.")
    elif len(given) > 1:
        notes += f" {len(given)} sensors read this, and they agree."
    if silent:
        notes += f" {plural(silent, 'other sensor')} here gave no value this reader knows."
    in_alert = [r for r in given if r.alerts]
    if in_alert and first.kind == CERTIFICATE:
        notes += (f" The sensor also reports: {in_alert[0].alerts}." if len(sensors) == 1 else
                  "".join(f" Sensor {r.sensor.objid} also reports: {r.alerts}." for r in in_alert))
    return {"suffix": place.label + (f" (port {port})" if port else ""), "notes": notes,
            "row": {"host": place.host, "ip": place.ip, "protocol": "tls",
                    "extra": {"sensor_readings": [r.evidence() for r in sensors],
                              "devices": "; ".join(devices), "port_in_sensor_name": port}}}


def certificate_row(sensors: list[Reading]) -> CryptoAsset | None:
    """The row for the running SSL Certificate sensors on one endpoint, or None with no reading.

    Where they differ, the certificate that expires first leads.
    """
    given = [r for r in sensors if r.text]
    if not given:
        return None
    lead = min(given, key=lambda r: (not r.expires, r.expires, r.days))
    shared = _endpoint(given, sensors)
    expiry = cert_expiry_flag(lead.days)
    flags = {CERT_NOT_ASSESSED_FLAG}.union(*(r.flags for r in given))
    flags |= ({expiry} if expiry else set()) | ({DIFFER_FLAG} if _differ(given) else set())
    shared["row"]["extra"] |= {"days_to_expiration": str(lead.days), "expires_about": lead.expires,
                               "certificate_common_name": lead.common_name,
                               "certificate_thumbprint": lead.thumbprint}
    checked = lead.sensor.checked
    return CryptoAsset(
        name=f"PRTG certificate check {shared['suffix']}",
        role=roles.monitored_certificate(), data_state="certificate", verdict="unknown",
        flags=sorted(flags), collected_at=checked,
        notes=(f"PRTG read {plural(lead.days, 'day')} left on the certificate"
               + (f" for {lead.common_name}" if lead.common_name else "")
               + (f" on {checked}" if checked else "")
               + (f", so it expires about {lead.expires}" if lead.expires else "")
               + f".{shared['notes']} The table gives neither the port nor the key, signature "
               "algorithm or issuer, so the certificate's strength is not assessed."),
        **shared["row"])


def protocol_row(sensors: list[Reading]) -> CryptoAsset | None:
    """The row for the running SSL Security Check sensors on one endpoint, or None with no reading.

    It is weak when any of them says so.
    """
    given = [r for r in sensors if r.text]
    if not given:
        return None
    shared = _endpoint(given, sensors)
    flags = set().union(*(r.flags for r in given)) | ({DIFFER_FLAG} if _differ(given) else set())
    lead = next((r for r in given if r.weak), given[0])
    # The oldest of the checks, so that the row claims to be no fresher than they are.
    checked = min(r.sensor.checked for r in given)
    shared["row"]["extra"] |= {
        "security_rating": "; ".join(dict.fromkeys(r.text for r in given)),
        "old_versions_accepted": " ".join(sorted({v for r in given for v in r.versions}))}
    return CryptoAsset(
        name=f"PRTG TLS protocol check {shared['suffix']}",
        role=roles.monitored_tls_service(), data_state="in-transit",
        verdict="weak" if lead.weak else "unknown", flags=sorted(flags), collected_at=checked,
        notes=(lead.said + shared["notes"] + (f" Last checked {checked}." if checked else "")
               + " The check does not read ciphers, and the table does not give the port."),
        **shared["row"])


def _not_running(sensors: list[Sensor], kind: str) -> list[str]:
    """The addresses with a ``kind`` check that is not running and no other that is."""
    of_kind = [s for s in sensors if s.kind == kind]
    running = {s.place.key for s in of_kind if s.running}
    return sorted({s.place.shown for s in of_kind if s.place.key not in running})


def checks_row(sensors: list[Sensor], unreadable: int) -> tuple[CryptoAsset, list[coverage.Gap]]:
    """The row counting the certificate and TLS checks, and the gaps they leave."""
    count = Counter(s.kind for s in sensors)
    paused = sum(s.paused for s in sensors)
    running = sum(s.running for s in sensors)
    idle = {k: _not_running(sensors, k) for k in (CERTIFICATE, PROTOCOL)}
    n = len({a.lower() for names in idle.values() for a in names})
    gaps = []
    if n:
        gaps.append(coverage.gap(
            coverage.COULD_NOT_TEST,
            f"{n:,} address{'' if n == 1 else 'es'} in PRTG have a certificate or TLS check "
            "that is paused or has no state, and no other check of that kind running",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact=("PRTG would not warn of a certificate expiring there, or of an old "
                    "protocol being accepted, and nothing was read from them here."),
            harvest="Resume the checks that are still wanted, and save the table again.",
            nature=coverage.NO_DATA))
    if unreadable:
        gaps.append(coverage.gap(
            coverage.COULD_NOT_TEST,
            f"{unreadable:,} running certificate and TLS check{'' if unreadable == 1 else 's'} "
            "in PRTG gave no value this reader could read",
            impact_kind=coverage.CHANGES_CONCLUSION,
            impact=("Nothing was read from those checks, so an expiring certificate or an old "
                    "protocol that only one of them would find does not show."),
            harvest=("Save the sensor table with the lastvalue and message columns, in English, "
                     "and with each sensor's main channel left at its default."),
            nature=coverage.NO_DATA))
    row = CryptoAsset(
        name="PRTG certificate and TLS checks", role=roles.monitoring_tls_checks(),
        data_state="discovery", verdict="n/a",
        hosts_count=len({s.place.key for s in sensors}),
        flags=[f"{CHECKS_FLAG}{len(sensors)}", f"{CHECKS_PAUSED_FLAG}{paused}"],
        notes=(f"PRTG has {plural(count[CERTIFICATE], 'certificate sensor')} and "
               f"{plural(count[PROTOCOL], 'TLS protocol sensor')}: {running:,} running, "
               f"{paused:,} paused and {len(sensors) - running - paused:,} with no state. "
               f"No certificate check is running for {len(idle[CERTIFICATE]):,} of the "
               f"addresses that have one, and no protocol check for {len(idle[PROTOCOL]):,}."),
        extra={"certificate_sensors": str(count[CERTIFICATE]),
               "protocol_sensors": str(count[PROTOCOL]), "running": str(running),
               "paused": str(paused), "not_readable": str(unreadable),
               "certificate_checks_not_running": ", ".join(idle[CERTIFICATE]),
               "protocol_checks_not_running": ", ".join(idle[PROTOCOL])})
    return row, gaps


# ── the population rows ─────────────────────────────────────────────────────

def method_rows(sensors: list[Sensor]) -> tuple[list[CryptoAsset], list[coverage.Gap]]:
    """One row per way PRTG signs in to or queries devices, and the gap SNMP leaves."""
    rows, gaps = [], []
    for method, pattern in METHODS:
        using = [s for s in sensors if pattern.search(s.type_name)]
        if not using:
            continue
        devices = {s.device_key for s in using}
        live = {s.device_key for s in using if s.running}
        types = Counter(s.type_name for s in using)
        rows.append(CryptoAsset(
            name=f"PRTG monitoring over {method}", role=roles.monitoring_method(len(devices)),
            data_state="discovery", verdict="n/a",
            hosts_count=len(devices), flags=[f"{METHOD_FLAG}{len(devices)}"],
            notes=(f"{plural(len(using), 'sensor')} on {plural(len(devices), 'device')} use "
                   f"{method}; {len(live):,} of those devices have one running. The table does "
                   "not hold the account, key or community string PRTG uses."),
            extra={"method": method, "sensors": str(len(using)), "devices": str(len(devices)),
                   "devices_running": str(len(live)),
                   "sensor_types": ", ".join(f"{t}={n}" for t, n in sorted(types.items()))}))
        if method == "SNMP":
            gaps.append(coverage.gap(
                coverage.NOT_MEASURED,
                f"the SNMP version PRTG uses on {plural(len(devices), 'device')} is not in its "
                "sensor table",
                impact_kind=coverage.NARROWS_CONFIDENCE,
                impact=("SNMP versions 1 and 2c send everything in clear text, the community "
                        "string included, and only version 3 can encrypt, so whether this "
                        "monitoring traffic is protected is not known."),
                harvest=("Read the SNMP version from the credentials in PRTG's device and group "
                         "settings, or from the devices' own configuration."),
                nature=coverage.LOW_FIDELITY))
    return rows, gaps


def coverage_row(sensors: list[Sensor], table: Table, devices: Table | None) -> CryptoAsset:
    """The row counting every sensor by state, and the devices nothing is watching."""
    states = Counter(STATUSES[s.status] for s in sensors)
    running = sum(s.running for s in sensors)
    paused = sum(s.paused for s in sensors)
    names = {s.device_key: s.device or s.device_key for s in sensors}
    live = {s.device_key for s in sensors if s.running}
    idle = sorted(n for k, n in names.items() if k not in live)
    bare = sorted(value(r, "name", "device") or i for i, r in devices.rows.items()
                  if i not in names) if devices else []
    by_state = ", ".join(f"{s} {n:,}" for s, n in states.most_common())
    return CryptoAsset(
        name="PRTG sensor coverage", role=roles.monitoring_coverage(), data_state="discovery",
        verdict="n/a", hosts_count=len(names) + len(bare),
        flags=[f"{SENSORS_FLAG}{len(sensors)}", f"{PAUSED_FLAG}{paused}"],
        notes=(f"{plural(len(sensors), 'sensor')} on {plural(len(names), 'device')}: "
               f"{running:,} running, {paused:,} paused and {len(sensors) - running - paused:,} "
               f"with no state ({by_state}). {plural(len(idle), 'device')} "
               f"{'has' if len(idle) == 1 else 'have'} sensors and none running."
               + (f" {plural(len(bare), 'device')} in the device table "
                  f"{'has' if len(bare) == 1 else 'have'} no sensor." if devices else
                  " No device table was read, so devices with no sensor are not counted.")
               + ("" if table.total is not None else " The sensor table is a CSV, which gives "
                  "no total to check the count against.")
               + " A device nobody added to PRTG, or that the exporting account cannot see, is "
               "not here."),
        extra={"sensors": str(len(sensors)), "running": str(running), "paused": str(paused),
               "no_state": str(len(sensors) - running - paused), "states": by_state,
               "devices_with_sensors": str(len(names)), "devices_not_watched": ", ".join(idle),
               "devices_without_sensors": ", ".join(bare)})


# ── the step ────────────────────────────────────────────────────────────────

def _second(ctx: Context, key: str, content: str, gaps: list[coverage.Gap]) -> Table | None:
    """The optional table named in ``settings: <key>:``, with its gaps filed."""
    if not (ctx.settings or {}).get(key):
        return None
    path = _entra.newest(ctx, key)
    if path is None:
        table = Table(Path(str(ctx.settings[key])), problem="no file matches it")
    else:
        table = read_table(path, content)
        table.problem = table.problem or missing_columns(table, READS[key])
    if table.problem:
        gaps.append(_second_not_read(table, key))
        return None
    gaps += _table_gaps(table, READS[key])
    return table


def _sensors(table: Table, readings: Table | None, devices: Table | None, fallback_date: str,
             profile: Mapping[str, str]) -> tuple[list[Sensor], Counter[str]]:
    """Every sensor with a known state, and the status numbers that are not known, counted."""
    # Every device counts here, with a check or without: each can share a name or an address.
    held = {i: (value(r, "name", "device"), value(r, "host"))
            for i, r in (devices.rows if devices else {}).items()}
    for row in table.rows.values():
        parent, device = value(row, "parentid"), value(row, "device")
        held.setdefault(parent or device, (device, ""))
    where = places(held, profile)
    out: list[Sensor] = []
    unknown: Counter[str] = Counter()
    for objid, row in table.rows.items():
        status = value(row, "status")
        if status not in STATUSES:
            unknown[status or "(blank)"] += 1
            continue
        second = readings.rows.get(objid, {}) if readings else {}
        parent, device = value(row, "parentid"), value(row, "device")
        type_name = shown(row, "type")
        out.append(Sensor(
            objid=objid, name=value(row, "name", "sensor"),
            kind=CHECKS.get(value(row, "type").lower(), "") or CHECKS.get(type_name.lower(), ""),
            type_name=type_name, status=status, device_key=parent or device, device=device,
            place=where[parent or device],
            checked=raw_date(row.get("lastcheck_raw", "")) or fallback_date,
            last_value=shown(row, "lastvalue") or shown(second, "lastvalue"),
            last_raw=value(row, "lastvalue") or value(second, "lastvalue"),
            message=value(row, "message") or value(second, "message")))
    return out, unknown


def step(ctx: Context) -> StepResult:
    """The plug-in's step: the table's rows and gaps, or a gap saying none was read."""
    if ctx.input is None:
        return StepResult(gaps=[_not_read("no input was given")])
    table = read_table(ctx.input, "sensors")
    why = table.problem or missing_columns(table, READS["sensors"])
    if why:
        return StepResult(gaps=[_not_read(f"{ctx.input.name} was not used, because {why}")])
    gaps = _table_gaps(table, READS["sensors"])
    readings = _second(ctx, "readings", "sensors", gaps)
    devices = _second(ctx, "devices", "devices", gaps)
    if readings and not (table.shortfall or readings.shortfall):
        here, there = set(table.rows), set(readings.rows)
        if here != there:
            gaps.append(_mismatch_gap(len(here - there), len(there - here)))

    when = file_mtime_date(ctx.input) or ""
    sensors, unknown = _sensors(table, readings, devices, when,
                                identity.names_by_address(ctx.target))
    if unknown:
        gaps.append(coverage.gap(
            coverage.NOT_MEASURED,
            f"{plural(sum(unknown.values()), 'sensor')} in the PRTG table {ctx.input.name} "
            f"{'has' if sum(unknown.values()) == 1 else 'have'} a status that is not one of "
            f"PRTG's documented numbers ({', '.join(sorted(unknown)[:5])}), "
            "so no count includes them",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact="Whether those sensors are running or paused is not known.",
            harvest="Save the table with the status column's raw value.",
            nature=coverage.LOW_FIDELITY))
    if not sensors:
        return StepResult(gaps=gaps)
    unnamed = sum(1 for r in table.rows.values() if not r.get("type", "").strip())
    if unnamed:
        gaps.append(coverage.gap(
            coverage.NOT_MEASURED,
            f"{plural(unnamed, 'sensor')} in the PRTG table {ctx.input.name} "
            f"{'has' if unnamed == 1 else 'have'} no type name, only a raw type or none",
            impact_kind=coverage.CHANGES_CONCLUSION,
            impact=("How PRTG signs in to or queries the devices is told from that name, so those "
                    "sensors count towards no method."),
            harvest="Save the table with the type column as PRTG shows it, not only its raw value.",
            nature=coverage.LOW_FIDELITY))
    if devices and table.has("parentid") and not devices.shortfall:
        absent = {s.device_key for s in sensors} - set(devices.rows)
        if absent:
            gaps.append(coverage.gap(
                coverage.EXTENT_UNKNOWN,
                f"{plural(len(absent), 'device')} with sensors in PRTG "
                f"{'is' if len(absent) == 1 else 'are'} not in the device table "
                f"{devices.path.name}",
                impact_kind=coverage.NARROWS_CONFIDENCE,
                impact=("The device table is short or older than the sensor table, so the "
                        "devices with no sensor may be under-counted."),
                harvest="Save both tables together.", nature=coverage.LOW_FIDELITY))

    rows: list[CryptoAsset] = []
    checks = [s for s in sensors if s.kind]
    unreadable = versionless = unexplained = 0
    endpoints: dict[tuple[str, str, str], list[Reading]] = {}
    for s in checks:
        if s.running:
            reading = read_certificate(s) if s.kind == CERTIFICATE else read_protocol(s, ctx.policy)
            unreadable += not reading.text
            versionless += OLD_PROTOCOL_FLAG in reading.flags
            unexplained += (s.kind == CERTIFICATE and s.status in TROUBLED and bool(reading.text)
                            and not says_why(s))
            endpoints.setdefault((s.kind, s.place.key, s.port), []).append(reading)
    for (kind, _key, _port), found_there in endpoints.items():
        row = (certificate_row if kind == CERTIFICATE else protocol_row)(found_there)
        if row is not None:
            rows.append(row)
    if versionless:
        gaps.append(coverage.gap(
            coverage.NOT_MEASURED,
            f"{plural(versionless, 'TLS check')} in PRTG found an old protocol version accepted, "
            "and the message in the table does not name the version",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact="Which version to turn off on those services is not known from here.",
            harvest="Save the sensor table with the message column, or open the sensors.",
            nature=coverage.LOW_FIDELITY))
    if unexplained:
        gaps.append(coverage.gap(
            coverage.NOT_MEASURED,
            f"{plural(unexplained, 'running certificate check')} in PRTG "
            f"{'is' if unexplained == 1 else 'are'} in a warning or down state, and the message in "
            "the table does not say why in words this reader knows",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact=("A certificate there that is not trusted, is revoked or names another host is "
                    "not flagged as such, and its name and thumbprint may be missing."),
            harvest=("Save the sensor table with the message column, from PRTG in English, or open "
                     "the sensors."),
            nature=coverage.LOW_FIDELITY))
    if checks:
        row, found = checks_row(checks, unreadable)
        rows.append(row)
        gaps += found
    by_method, found = method_rows(sensors)
    rows += by_method
    gaps += found
    rows.append(coverage_row(sensors, table, devices))

    source_name = "PRTG sensor table, " + (f"file dated {when}" if when else "file date unavailable")
    for r in rows:
        r.source, r.source_class, r.source_name = NAME, "private", source_name
        r.collected_at = r.collected_at or when
    last = rows[-1].extra
    return StepResult(records=rows, gaps=gaps, summary={
        "sensors": len(sensors), "running": int(last["running"]), "paused": int(last["paused"]),
        "no_state": int(last["no_state"]), "tls_checks": len(checks),
        "tls_checks_paused": sum(s.paused for s in checks),
        "states": dict(Counter(STATUSES[s.status] for s in sensors))})


#: The declaration. It names no default input: with none given, the step still
#: runs and records what is missing in its own gap.
PLUGIN = Plugin(name=NAME, kind="general", step=step, title="PRTG sensor table", gap_prefix=False)
