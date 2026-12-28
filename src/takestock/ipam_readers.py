"""The IP plan's readers for named products' exports.

Each function here reads one kind of export into a
:class:`~takestock.ipam_harvest.Harvest`, as ``docs/IPAM.md`` § *Readers*
describes: CrowdStrike Falcon host and asset lists, RVTools workbooks, the
vSphere Client's list exports, PRTG's device table, the Azure CLI's network
lists and Microsoft Entra sign-in logs. :mod:`takestock.ipam` registers them,
under the kinds :data:`READERS` gives.

**What each export must hold** is declared in :data:`READS` and checked by the
readers library's own check (:mod:`takestock.readers._table`), and what the
library already knows of a product's files (names, headings, published limits)
is taken from its reader. Two things can come of the check:

* a file that cannot be used raises :class:`~takestock.ipam_harvest.IpamError`
  naming the file, which stops the build: a plan built without it would read as
  complete and not be;
* a file read in part leaves notes on its source that begin
  ``coverage gap:`` and say what was left out.

**An export is untrusted.** A workbook's formulas are never evaluated, and one
is read as the text it is written as. A value that is not in the form its
column or property should hold is left out and counted in a note. Text is
carried as the export writes it; the page escapes it.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import coverage
from .ipam_harvest import Harvest, IpamError, Segment, Sighting, addresses, day
from .readers import _entra, _table, entra_signins, falcon, prtg_sensors, rvtools, vsphere_lists

#: How a note that something was not read begins.
GAP = "coverage gap: "
#: How many machines an internet address's sighting lists by name; its own name says how many there are.
MACHINES_LISTED = 25
#: How much of a machine's annotation is kept.
ANNOTATION_LENGTH = 240
#: The largest VLAN number an export writes: 4095 stands for *every VLAN* on a standard switch.
VLAN_MOST = 4095

DISTRIBUTED_LIST = "dvpgForVCenter_Name"
STANDARD_LIST = "stdnwsForVCenter_Name"
#: What a segment of a standard-network list has as its switch, which the list does not name.
STANDARD_SWITCH = "standard switch (per host)"

#: RVTools' two operating system columns, the one the plan prefers first.
RVTOOLS_OS = ("OS according to the VMware Tools", "OS according to the configuration file")


def _seen(text: str) -> str:
    """The day of a console's date (year first) or of a time counted since 1970, or "".

    A count of ten digits is seconds and one of thirteen is milliseconds, for any day a machine
    could have been seen. A count of another length could be either, so it is no date.
    """
    if text.isascii() and text.isdigit():
        if len(text) not in (10, 13):
            return ""
        try:
            return datetime.fromtimestamp(int(text[:10]), UTC).date().isoformat()
        except (ValueError, OverflowError, OSError):
            return ""
    return day(text)


def _vlan_id(text: str) -> int | None:
    """A VLAN number, or None when the text is not one."""
    n = _table.number(text)
    return n if n is not None and n <= VLAN_MOST else None


_VLAN_CELL = re.compile(r"VLAN (access|trunk):\s*(\d[\d,\s-]*)", re.IGNORECASE)


def vlan_cell(text: str) -> tuple[int | None, str, str] | None:
    """The vSphere Client's *VLAN ID* cell as (VLAN, mode, the VLANs a trunk carries).

    It writes ``VLAN access: 20`` or ``VLAN trunk: 0-4094``. None for anything else.
    """
    m = _VLAN_CELL.fullmatch(text.strip())
    if not m:
        return None
    if m.group(1).lower() == "trunk":
        return None, "trunk", m.group(2).strip()
    vlan = _vlan_id(m.group(2))
    return None if vlan is None else (vlan, "access", "")


def _spec(what: str, needed: tuple[_table.Fields, ...],
          limits: tuple[_table.Limit, ...] = _table.NO_LIMIT_KNOWN, **kw: Any) -> _table.ReadSpec:
    return _table.ReadSpec(what, limits, needed=needed, **kw)


#: What each export must hold (:mod:`takestock.readers._table`): by kind, with the file,
#: list or sheet after a colon where a source has several.
READS: dict[str, _table.ReadSpec] = {
    "falcon-host-detail": _spec(
        "CrowdStrike Falcon host management list", ("Hostname", "Local IP"), dates=("Last Seen",),
        optional={"External IP": "The internet addresses the machines leave from are not read.",
                  "Last Seen": "When each machine was last seen is not known.",
                  "Type": "No machine's type is read.",
                  "OS Version": "No machine's operating system is read.",
                  "MAC Address": "No machine's hardware address is read.",
                  "Host Groups": "No machine's host groups are read."}),
    "falcon-host-inventory": _spec(
        "CrowdStrike Falcon host inventory", ("ComputerName", "LocalAddressIP4"),
        dates=("LastSeen",),
        optional={"LastSeen": "When each machine was last seen is not known.",
                  "ProductType": "No machine's type is read.",
                  "Version": "No machine's operating system is read.",
                  "MAC": "No machine's hardware address is read.",
                  "MachineDomain": "No machine's domain is read."}),
    "falcon-ip-history": _spec(
        "CrowdStrike Falcon asset list",
        ("IP address history", ("Hostname", "Discovered asset name")),
        # A list of assets with no sensor has no operating system column, and loses nothing by it.
        also=("OS version",), optional={"Manufacturer": "No asset's manufacturer is read."}),
    "vsphere-export:vms": _spec(
        "vSphere Client virtual machine list", ("Name", "IP Address"), keys=("Name",),
        optional={"State": "Which machines are powered on is not known.",
                  "Guest OS": "No machine's operating system is read.",
                  "MAC Address": "No machine's hardware address is read.",
                  "DNS Name": "No machine's DNS name is read.",
                  "Notes": "No machine's annotation is read.",
                  "Cluster": "No machine's cluster is read.", "Host": "No machine's host is read."}),
    "vsphere-export:distributed": _spec(
        "vSphere Client distributed port group list", ("Name", "VLAN ID"), keys=("Name",),
        forms={"VLAN ID": vlan_cell}, empty_is_an_answer=True,
        optional={"Distributed Switch": "No port group's switch is named."}),
    "vsphere-export:standard": _spec(
        "vSphere Client standard network list", ("Name",), keys=("Name",), empty_is_an_answer=True),
    # The library's own declaration of the table, and the columns only the plan reads.
    "prtg-devices": replace(
        prtg_sensors.READS["devices"], needed=("objid", ("name", "device"), "host"), also=(), lost="",
        optional={"group": "No device's group is read.", "probe": "No device's probe is read.",
                  "status": "No device's status is read."}),
    "entra-signins": _spec(
        "Microsoft Entra sign-in log", ("IP address",), _entra.SIGNIN_LIMITS,
        # A log can carry the column and leave it blank in every row; the reader says so itself.
        may_be_blank=("IP address",), dates=("Date (UTC)",),
        optional={"Date (UTC)": "The newest sign-in from each address is not known.",
                  "Request ID": "A sign-in that is in another of the files too is counted twice."},
        also=("Status", "Sign-in error code", "Correlation ID")),
    "rvtools:dvPort": _spec(
        "RVTools dvPort sheet", ("Port",), keys=("Port",), empty_is_an_answer=True,
        optional={"Switch": "No distributed port group's switch is named.",
                  "VLAN": "No distributed port group has a VLAN."}),
    "rvtools:vPort": _spec(
        "RVTools vPort sheet", ("Port Group",), keys=("Port Group",), empty_is_an_answer=True,
        optional={"Switch": "No standard port group's switch is named.",
                  "VLAN": "No standard port group has a VLAN."}),
    "rvtools:vNetwork": _spec(
        "RVTools vNetwork sheet", ("VM", "IPv4 Address"), keys=("VM",),
        optional={"Network": "No machine's address is on a port group.",
                  "Powerstate": "Which machines are powered on is not known.",
                  "Mac Address": "No machine's hardware address is read.",
                  "Annotation": "No machine's annotation is read.",
                  "Cluster": "No machine's cluster is read.", "Host": "No machine's host is read.",
                  RVTOOLS_OS: "No machine's operating system is read."}),
    "rvtools:vSC_VMK": _spec(
        "RVTools vSC_VMK sheet", ("Host", "IP Address"), keys=("Host",),
        optional={"Port Group": "No host interface is on a port group.",
                  "Gateway": "No host interface has a gateway.",
                  "Subnet mask": "No host interface has a mask.",
                  "Mac Address": "No host interface's hardware address is read.",
                  "DHCP": "Which host interfaces get their address from DHCP is not known."}),
    # Lists as `az ... list` prints them. A subscription may hold none of a thing, so `[]` is an answer.
    "azure-network:vnets.json": _spec(
        "Azure virtual network list", ("name",), empty_is_an_answer=True,
        optional={"addressSpace": "No virtual network's range is declared.",
                  "subnets": "No subnet in it is declared."}),
    "azure-network:nics.json": _spec(
        "Azure network interface list", ("ipConfigurations",), empty_is_an_answer=True),
    "azure-network:public-ips.json": _spec(
        "Azure public IP address list", ("name",), empty_is_an_answer=True,
        optional={"ipAddress": "No public IP address resource has an address."}),
    "azure-network:local-gateways.json": _spec(
        "Azure local network gateway list", ("name",), empty_is_an_answer=True,
        optional={"gatewayIpAddress": "No VPN peer has an address."}),
    "azure-network:route-tables.json": _spec(
        "Azure route table list", ("name",), empty_is_an_answer=True,
        optional={"routes": "No route is read."}),
    "azure-network:dns-resolver-endpoints.json": _spec(
        "Azure DNS resolver inbound endpoint list", ("name",), empty_is_an_answer=True,
        optional={"ipConfigurations": "No DNS resolver endpoint's address is read."}),
}


# ── what the readers share ──────────────────────────────────────────────────

class _Notes:
    """The notes one source's files leave on the plan."""

    def __init__(self, src: Mapping[str, Any], h: Harvest) -> None:
        self._notes = h.notes[src["id"]]

    def say(self, text: str) -> None:
        self._notes.append(text)

    def gap(self, text: str) -> None:
        self._notes.append(GAP + text)

    def gaps(self, found: Iterable[coverage.Gap]) -> None:
        for g in found:
            text = str(g).rstrip(". ")
            self.gap(f"{text}. {g.impact}" if g.impact else text)

    def left_out(self, path: Path, counted: Mapping[str, int]) -> None:
        """One note for each kind of value in ``path`` that could not be used, by what it is."""
        for what, n in counted.items():
            if n:
                self.gap(f"{path.name}: {what}, left out: {n:,}")


def _usable(reading: _table.Reading) -> None:
    if reading.problem:
        raise IpamError(f"the {reading.spec.what} was not used: {reading.problem}")


def _rows(reading: _table.Reading, notes: _Notes) -> Iterator[dict[str, str]]:
    """The rows of a CSV, one at a time, and then the notes of what it left out."""
    _usable(reading)
    yield from reading
    _usable(reading)                       # some of it is known only after the last row
    notes.gaps(reading.gaps())


def _value(row: Mapping[str, str], *names: str) -> str:
    text = _table.value(row, *names)
    return "" if text in _table.BLANK else text


def _detail(**kw: Any) -> dict[str, Any]:
    return {k: v for k, v in kw.items() if v not in (None, "")}


def _placed(text: str, heading: str, left_out: Counter[str]) -> list[str]:
    """The addresses in a cell; whatever else it holds is counted against its heading."""
    found, bad = addresses("" if text in _table.BLANK else text)
    left_out[f"values under {heading} that are not an address"] += bad
    return found


@dataclass(frozen=True)
class _SubnetInName:
    """A source's ``subnet_in_name:``: how a segment's name states its subnet, if it does."""

    pattern: re.Pattern[str] | None = None
    prefix_length: int | None = None

    @classmethod
    def of(cls, src: Mapping[str, Any]) -> _SubnetInName:
        raw = src.get("subnet_in_name")
        if raw is None:
            return cls()
        where = f"source {src['id']}: subnet_in_name"
        if not isinstance(raw, dict) or not isinstance(raw.get("pattern"), str):
            raise IpamError(f"{where} needs a `pattern:`")
        if unknown := sorted(str(k) for k in set(raw) - {"pattern", "prefix_length"}):
            raise IpamError(f"{where}: unknown keys {', '.join(unknown)}")
        try:
            pattern = re.compile(raw["pattern"])
        except re.error as exc:
            raise IpamError(f"{where}: the pattern cannot be read ({exc})") from exc
        length = raw.get("prefix_length")
        if "network" not in pattern.groupindex:
            raise IpamError(f"{where}: the pattern needs a group named `network`")
        if ("prefix" in pattern.groupindex) == (length is not None):
            raise IpamError(f"{where}: give the prefix length once, as a group named `prefix` or "
                            "as `prefix_length:`")
        if length is not None and (isinstance(length, bool) or not isinstance(length, int)
                                   or not 0 <= length <= 128):
            raise IpamError(f"{where}: prefix_length must be a whole number up to 128")
        return cls(pattern, length)

    def read(self, name: str) -> tuple[str | None, bool]:
        """The subnet ``name`` states, or None; and whether it matched and gave no network."""
        m = self.pattern.search(name) if self.pattern else None
        if m is None:
            return None, False
        network = (m["network"] or "").strip(".")
        if ":" not in network:
            network += ".0" * (3 - network.count("."))
        length = self.prefix_length if self.prefix_length is not None else m["prefix"]
        try:
            return str(ipaddress.ip_network(f"{network}/{length}", strict=False)), False
        except ValueError:
            return None, True


def _is_uplink(name: str) -> bool:
    """Whether a port group is a distributed switch's own uplinks, which is no network of its own."""
    return bool(re.search(r"DVUplinks(-\d+)?$", name))


# ── CrowdStrike Falcon ──────────────────────────────────────────────────────

def read_falcon_host_detail(src: dict, paths: list[Path], h: Harvest) -> None:
    """The console's host management list: each machine's own address, and the internet
    addresses the machines leave from."""
    notes = _Notes(src, h)
    egress: dict[str, list[str]] = {}
    newest = ""
    for path in paths:
        bad: Counter[str] = Counter()
        # A machine that an earlier file lists behind the same address is counted once.
        earlier = {ip: set(names) for ip, names in egress.items()}
        for r in _rows(_table.open_checked(path, READS["falcon-host-detail"], date=_seen), notes):
            name, seen = _value(r, "Hostname"), _seen(_value(r, "Last Seen"))
            newest = max(newest, seen)
            detail = _detail(type=_value(r, "Type"), os=_value(r, "OS Version"),
                             mac=_value(r, "MAC Address"), host_groups=_value(r, "Host Groups"))
            for ip in _placed(_value(r, "Local IP"), "Local IP", bad):
                h.sightings.append(Sighting(ip, name, src["id"], seen, detail))
            for ip in _placed(_value(r, "External IP"), "External IP", bad):
                if name not in earlier.get(ip, ()):
                    egress.setdefault(ip, []).append(name)
        notes.left_out(path, bad)
    for ip, names in egress.items():
        h.sightings.append(Sighting(
            ip, f"internet egress for {len(names)} sensored machine{'' if len(names) == 1 else 's'}",
            src["id"], "", {"role": "egress", "machines": sorted(set(names))[:MACHINES_LISTED]},
            "label"))
    if newest:
        notes.say(f"newest machine reading in the report: {newest}")


def read_falcon_host_inventory(src: dict, paths: list[Path], h: Harvest) -> None:
    """A host inventory in the sensor's own field names, as an event search query writes it."""
    notes = _Notes(src, h)
    for path in paths:
        bad: Counter[str] = Counter()
        for r in _rows(_table.open_checked(path, READS["falcon-host-inventory"], date=_seen), notes):
            kind = _value(r, "ProductType")
            detail = _detail(type=falcon.PRODUCT_TYPES.get(kind, kind), os=_value(r, "Version"),
                             mac=_value(r, "MAC"), domain=_value(r, "MachineDomain"))
            for ip in _placed(_value(r, "LocalAddressIP4"), "LocalAddressIP4", bad):
                h.sightings.append(Sighting(ip, _value(r, "ComputerName"), src["id"],
                                            _seen(_value(r, "LastSeen")), detail))
        notes.left_out(path, bad)


def read_falcon_ip_history(src: dict, paths: list[Path], h: Harvest) -> None:
    """The console's asset lists: every address each asset has had, which names a past holder."""
    notes = _Notes(src, h)
    for path in paths:
        bad: Counter[str] = Counter()
        for r in _rows(_table.open_checked(path, READS["falcon-ip-history"]), notes):
            name = _value(r, "Hostname") or _value(r, "Discovered asset name")
            detail = _detail(os=_value(r, "OS version"), manufacturer=_value(r, "Manufacturer"),
                             report=path.name)
            for ip in _placed(_value(r, "IP address history"), "IP address history", bad):
                h.sightings.append(Sighting(ip, name, src["id"], "", detail, "history"))
        notes.left_out(path, bad)


# ── VMware ──────────────────────────────────────────────────────────────────

class _Segments:
    """The port groups one export lists, each name once, and what could not be read of them."""

    def __init__(self, src: Mapping[str, Any], h: Harvest) -> None:
        self._src, self._h, self._in_name = src, h, _SubnetInName.of(src)
        self.vlans: dict[str, int | None] = {}
        self.left_out: Counter[str] = Counter()
        self.differ: set[str] = set()
        self._distributed: set[str] = set()
        self.shared: set[str] = set()

    def add(self, name: str, switch: str, vlan: int | None, *, distributed: bool,
            mode: str = "", trunk_vlans: str = "") -> None:
        if name in self.vlans:
            if name in self._distributed and not distributed:
                self.shared.add(name)
            # A standard port group is set up on each host, so its hosts can disagree.
            elif vlan is not None and vlan != self.vlans[name]:
                self.differ.add(name)
            return
        self.vlans[name] = vlan
        if distributed:
            self._distributed.add(name)
        subnet, unread = self._in_name.read(name)
        self.left_out["port group names that subnet_in_name matches and that give no network"] += unread
        self._h.segments.append(Segment(
            self._src["id"], str(self._src.get("site") or ""), name, vlan, subnet, switch,
            {"switch_type": "distributed" if distributed else "standard"}, mode, trunk_vlans))

    def say(self, path: Path, notes: _Notes) -> None:
        notes.left_out(path, self.left_out)
        if self.differ:
            n = len(self.differ)
            notes.gap(f"{path.name}: {n:,} port group{' is' if n == 1 else 's are'} listed with more "
                      "than one VLAN, and only the first is in the plan")
        if self.shared:
            n = len(self.shared)
            notes.gap(f"{path.name}: {n:,} standard port group{' has' if n == 1 else 's have'} the name "
                      "of a distributed one, and only the distributed one is in the plan")


def _cell(row: Mapping[str, Any], heading: str) -> str:
    v = row.get(heading)
    return "" if v is None else str(v).strip()


def _sheet(workbook: Any, name: str, path: Path, notes: _Notes) -> list[Mapping[str, Any]]:
    """One RVTools sheet's rows by heading, checked; [] with a note when the workbook lacks it."""
    if name not in workbook.sheetnames:
        notes.gap(f"the RVTools workbook {path.name} has no {name} sheet, so what is read from it "
                  "is not in the plan")
        return []
    spec = READS[f"rvtools:{name}"]
    head = {str(c).strip() for c in next(rvtools.whole(workbook[name]).iter_rows(values_only=True), ())
            if c is not None} - {""}
    if not head:
        raise IpamError(f"the {spec.what} of {path.name} was not used: it has no heading row")
    rows = [r for r in rvtools.sheet(workbook, name) if any(str(v).strip() for v in r.values()
                                                            if v is not None)]
    if not rows and spec.empty_is_an_answer and not _table.lacking([dict.fromkeys(head)], spec):
        return []
    # A column that is there and blank throughout is an answer; only a needed one must hold a value.
    spec = replace(spec, optional={k: v for k, v in spec.optional.items()
                                   if not head & set((k,) if isinstance(k, str) else k)})
    blank = [g for g in spec.needed if isinstance(g, str) and g in head
             and rows and not any(_cell(r, g) for r in rows)]
    if blank:
        raise IpamError(f"the {spec.what} of {path.name} was not used: no row has a value under "
                        f"{' or '.join(blank)}")
    reading = _table.objects_checked(path, spec, rows, len(rows), part="column")
    _usable(reading)
    notes.gaps(reading.gaps())
    return reading.objects


def read_rvtools(src: dict, paths: list[Path], h: Harvest) -> None:
    """RVTools workbooks: port groups with their VLANs, and each machine's and host's addresses
    on them."""
    # openpyxl ships without type information.
    import openpyxl  # type: ignore[import-untyped]

    notes = _Notes(src, h)
    for path in paths:
        try:
            workbook = openpyxl.load_workbook(path, read_only=True)
            try:
                _read_workbook(workbook, path, src, h, notes)
            finally:
                workbook.close()
        except IpamError:
            raise
        except Exception as exc:  # noqa: BLE001 - a damaged workbook raises one of many errors
            raise IpamError(f"the RVTools workbook {path.name} could not be read: "
                            f"{type(exc).__name__}: {exc}") from exc


def _read_workbook(workbook: Any, path: Path, src: dict, h: Harvest, notes: _Notes) -> None:
    sheets = [k.partition(":")[2] for k in READS if k.startswith("rvtools:")]
    if not any(s in workbook.sheetnames for s in sheets):
        raise IpamError(f"the RVTools workbook {path.name} has none of the sheets the plan reads "
                        f"({', '.join(sheets)})")
    segments = _Segments(src, h)
    for sheet, heading in (("dvPort", "Port"), ("vPort", "Port Group")):
        for r in _sheet(workbook, sheet, path, notes):
            name, written = _cell(r, heading), _cell(r, "VLAN")
            if _is_uplink(name):
                continue
            vlan = _vlan_id(written)
            segments.left_out[f"values under VLAN on the {sheet} sheet that are not a VLAN number"] += (
                bool(written) and vlan is None)
            segments.add(name, _cell(r, "Switch"), vlan, distributed=sheet == "dvPort")
    segments.say(path, notes)
    bad: Counter[str] = Counter()
    for r in _sheet(workbook, "vNetwork", path, notes):
        network = _cell(r, "Network")
        detail = _detail(
            portgroup=network, vlan=segments.vlans.get(network), mac=_cell(r, "Mac Address"),
            power=_cell(r, "Powerstate"),
            os=next(filter(None, (_cell(r, c) for c in RVTOOLS_OS)), ""),
            annotation=_annotation(_cell(r, "Annotation")), cluster=_cell(r, "Cluster"),
            vm_host=_cell(r, "Host"))
        for ip in _placed(_cell(r, "IPv4 Address"), "IPv4 Address", bad):
            h.sightings.append(Sighting(ip, _cell(r, "VM"), src["id"], "", detail))
    notes.left_out(path, bad)
    bad = Counter()
    for r in _sheet(workbook, "vSC_VMK", path, notes):
        network = _cell(r, "Port Group")
        detail = _detail(
            portgroup=network, vlan=segments.vlans.get(network), mac=_cell(r, "Mac Address"),
            role="hypervisor host interface", gateway=_cell(r, "Gateway"),
            mask=_cell(r, "Subnet mask"), dhcp=_cell(r, "DHCP"))
        for ip in _placed(_cell(r, "IP Address"), "IP Address", bad):
            h.sightings.append(Sighting(ip, _cell(r, "Host"), src["id"], "", detail))
    notes.left_out(path, bad)


def _annotation(text: str) -> str:
    return " ".join(text.split())[:ANNOTATION_LENGTH]


def _one_list(folder: Path, list_name: str, src: Mapping[str, Any]) -> Path:
    """The one export of a vSphere Client list that a source means."""
    label = str(src.get("vcenter") or "").strip()
    found = [p for p in vsphere_lists.list_files(folder, list_name)
             if not label or p.stem[len(list_name):].strip(" _-") == label]
    if len(found) == 1:
        return found[0]
    wanted = f"{list_name}{f' {label}' if label else ''}.csv"
    raise IpamError(f"source {src['id']}: " + (
        f"{folder.name} holds no {wanted}" if not found else
        f"{folder.name} holds {len(found)} exports that could be {wanted}: name one vCenter's "
        "label in `vcenter:`, and keep one export of each list for it"))


def read_vsphere_export(src: dict, paths: list[Path], h: Harvest) -> None:
    """A folder of the vSphere Client's list exports: distributed port groups, standard networks
    and virtual machines."""
    notes = _Notes(src, h)
    field = vsphere_lists.field
    for folder in paths:
        segments = _Segments(src, h)
        lists = {part: _one_list(folder, name, src) for part, name in (
            ("distributed", DISTRIBUTED_LIST), ("standard", STANDARD_LIST),
            ("vms", vsphere_lists.VM_LIST))}

        def rows(part: str, files: dict[str, Path] = lists) -> Iterator[dict[str, str]]:
            return _rows(_table.open_checked(files[part], READS[f"vsphere-export:{part}"],
                                             key=vsphere_lists.heading), notes)

        for part in ("distributed", "standard"):
            for r in rows(part):
                name = field(r, "Name")
                if _is_uplink(name):
                    continue
                vlan, mode, carried = vlan_cell(field(r, "VLAN ID")) or (None, "", "")
                segments.add(name, field(r, "Distributed Switch") or (
                    STANDARD_SWITCH if part == "standard" else ""), vlan,
                    distributed=part == "distributed", mode=mode, trunk_vlans=carried)
        segments.say(folder, notes)
        bad: Counter[str] = Counter()
        for r in rows("vms"):
            detail = _detail(
                mac=field(r, "MAC Address"), power=field(r, "State"), os=field(r, "Guest OS"),
                dns_name=field(r, "DNS Name"), annotation=_annotation(field(r, "Notes")),
                cluster=field(r, "Cluster"), vm_host=field(r, "Host"))
            for ip in _placed(field(r, "IP Address"), "IP Address", bad):
                h.sightings.append(Sighting(ip, field(r, "Name"), src["id"], "", detail))
        notes.left_out(lists["vms"], bad)


# ── PRTG ────────────────────────────────────────────────────────────────────

def read_prtg_devices(src: dict, paths: list[Path], h: Harvest) -> None:
    """PRTG's device table, XML or CSV: the address each device is watched at, by the name a
    person gave it."""
    notes, spec = _Notes(src, h), READS["prtg-devices"]
    for path in paths:
        table = prtg_sensors.read_table(path, "devices")
        problem = table.problem or prtg_sensors.missing_columns(table, spec)
        if problem:
            raise IpamError(f"the {spec.what} {path.name} was not used: {problem}")
        notes.gaps(prtg_sensors.table_gaps(table, spec))
        for column, lost in spec.optional.items():
            if not table.has(str(column)):
                notes.gap(f"the {spec.what} {path.name} has no {column} column. {lost}")
        bad: Counter[str] = Counter()
        for r in table.rows.values():
            detail = _detail(group=prtg_sensors.value(r, "group"),
                             probe=prtg_sensors.value(r, "probe"),
                             status=prtg_sensors.shown(r, "status"))
            for ip in _placed(prtg_sensors.value(r, "host"), "host", bad):
                h.sightings.append(Sighting(ip, prtg_sensors.value(r, "name", "device"), src["id"],
                                            "", detail, "label"))
        notes.left_out(path, bad)


# ── Azure ───────────────────────────────────────────────────────────────────

class _Lists:
    """The JSON lists of one Azure export, and a count of what in them has another form."""

    def __init__(self, folder: Path, notes: _Notes) -> None:
        self.folder, self._notes = folder, notes
        self.left_out: Counter[str] = Counter()

    def objects(self, name: str) -> Iterator[Mapping[str, Any]]:
        """Each object of one file, then the notes of what in the file was left out."""
        path, spec = self.folder / name, READS[f"azure-network:{name}"]
        if not path.is_file():
            self._notes.gap(f"the {spec.what} {name} is not in {self.folder.name}, so what it would "
                            "declare or place is not in the plan")
            return
        try:
            text = path.read_text(encoding="utf-8-sig")
            doc = json.loads(text) if text.strip() else None
        except (OSError, ValueError, RecursionError) as exc:
            raise IpamError(f"the {spec.what} {name} could not be read as JSON "
                            f"({type(exc).__name__}: {exc})") from exc
        if not isinstance(doc, list):
            raise IpamError(f"the {spec.what} {name} was not used: it is "
                            + ("empty, and a list of nothing is written []" if not text.strip()
                               else "not a JSON list"))
        if not doc:
            return
        found = [_flat(o) for o in doc if isinstance(o, dict)]
        reading = _table.objects_checked(path, spec, found, len(doc))
        _usable(reading)
        self._notes.gaps(reading.gaps())
        self.left_out = Counter()
        yield from reading.objects
        self._notes.left_out(path, self.left_out)

    def items(self, o: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
        """The objects listed under ``key``."""
        v = o.get(key)
        if v is None:
            return []
        if not isinstance(v, list):
            self._odd(key)
            return []
        found: list[Mapping[str, Any]] = [_flat(x) for x in v if isinstance(x, dict)]
        self._odd(key, len(v) - len(found))
        return found

    def one(self, o: Mapping[str, Any], key: str) -> Mapping[str, Any]:
        """The object under ``key``."""
        v = o.get(key)
        if v is None:
            return {}
        if not isinstance(v, dict):
            self._odd(key)
            return {}
        return _flat(v)

    def tail(self, o: Mapping[str, Any], key: str) -> str:
        """The last part of the resource ID of the object under ``key``: the resource's name."""
        return str(self.one(o, key).get("id") or "").rsplit("/", 1)[-1]

    def networks(self, o: Mapping[str, Any], *keys: str) -> list[str]:
        """The networks under each of ``keys``, one or a list of them."""
        out = []
        for key in keys:
            v = o.get(key)
            for text in v if isinstance(v, list) else [] if v in (None, "") else [v]:
                try:
                    if not isinstance(text, str):
                        raise ValueError(text)
                    out.append(str(ipaddress.ip_network(text, strict=False)))
                except ValueError:
                    self._odd(key)
        return out

    def address(self, o: Mapping[str, Any], key: str) -> str:
        """The address under ``key``, or ""."""
        v = o.get(key)
        if v in (None, ""):
            return ""
        try:
            if not isinstance(v, str):
                raise ValueError(v)
            return str(ipaddress.ip_address(v.strip()))
        except ValueError:
            self._odd(key)
            return ""

    def _odd(self, key: str, n: int = 1) -> None:
        self.left_out[f"values under {key} not in the form the reader knows"] += n


def _flat(o: Mapping[str, Any]) -> dict[str, Any]:
    """An Azure object with what is under its ``properties`` beside the rest: some commands print
    a resource nested so, as the service's own API does."""
    inner = o.get("properties")
    return {**inner, **o} if isinstance(inner, dict) else dict(o)


def read_azure_network(src: dict, paths: list[Path], h: Harvest) -> None:
    """A folder of the Azure CLI's network lists: the ranges they declare, and the address of
    each interface, public IP address, VPN peer, route's next hop and DNS resolver endpoint."""
    for folder in paths:
        _read_azure_folder(src, folder, h)


def _read_azure_folder(src: dict, folder: Path, h: Harvest) -> None:
    names = [k.partition(":")[2] for k in READS if k.startswith("azure-network:")]
    if not any((folder / n).is_file() for n in names):
        raise IpamError(f"source {src['id']}: {folder.name} holds none of the Azure lists the plan "
                        f"reads ({', '.join(names)})")
    sid, az = src["id"], _Lists(folder, _Notes(src, h))

    def declare(cidr: str, name: str, site: str = "") -> None:
        h.declared.setdefault(cidr, {"source": sid, "name": name, **({"site": site} if site else {})})

    def sight(ip: str, name: str, detail: dict[str, Any], name_is: str = "label") -> None:
        if ip:
            h.sightings.append(Sighting(ip, name, sid, "", detail, name_is))

    peered: list[tuple[str, str]] = []
    for v in az.objects("vnets.json"):
        for cidr in az.networks(az.one(v, "addressSpace"), "addressPrefixes"):
            declare(cidr, f"virtual network {v.get('name')}")
        # A peering states the range of a network that may be in a subscription the export does
        # not cover. Traffic is routed to it all the same. They are declared after the list's own
        # networks, so that one it holds is named as itself.
        for peer in az.items(v, "virtualNetworkPeerings"):
            for cidr in az.networks(az.one(peer, "remoteAddressSpace"), "addressPrefixes"):
                peered.append((cidr, "address space of peered network "
                               + az.tail(peer, "remoteVirtualNetwork")
                               + (" (gateway transit)" if peer.get("useRemoteGateways") else "")))
        for s in az.items(v, "subnets"):
            for cidr in az.networks(s, "addressPrefixes" if s.get("addressPrefixes")
                                    else "addressPrefix"):
                declare(cidr, f"subnet {s.get('name')} in {v.get('name')}")
    for cidr, name in peered:
        declare(cidr, name)
    for n in az.objects("nics.json"):
        machine, endpoint = az.tail(n, "virtualMachine"), az.tail(n, "privateEndpoint")
        for c in az.items(n, "ipConfigurations"):
            sight(az.address(c, "privateIPAddress"), machine or endpoint or str(n.get("name") or ""),
                  _detail(interface=n.get("name"), private_endpoint=endpoint,
                          allocation=c.get("privateIPAllocationMethod"),
                          azure_subnet=az.tail(c, "subnet"), mac=n.get("macAddress")),
                  "machine" if machine else "alias")
    for p in az.objects("public-ips.json"):
        ip = az.address(p, "ipAddress")
        if not ip:
            continue
        attached = str(az.one(p, "ipConfiguration").get("id") or "")
        sight(ip, str(p.get("name") or ""), {
            "role": "public IP resource", "allocation": p.get("publicIPAllocationMethod"),
            "attached_to": attached.split("/providers/")[-1] if attached else "nothing"}, "alias")
        declare(str(ipaddress.ip_network(ip)), f"public IP resource {p.get('name')}",
                str(src.get("public_site") or ""))
    for g in az.objects("local-gateways.json"):
        name = str(g.get("name") or "")
        sight(az.address(g, "gatewayIpAddress"), name, {"role": "VPN peer defined in Azure"})
        for cidr in az.networks(az.one(g, "localNetworkAddressSpace"), "addressPrefixes"):
            net = ipaddress.ip_network(cidr)
            if net.num_addresses == 1:
                sight(str(net.network_address), name,
                      {"role": "prefix Azure routes to this VPN peer"})
    for table in az.objects("route-tables.json"):
        for r in az.items(table, "routes"):
            hop = az.address(r, "nextHopIpAddress")
            sight(hop, f"next hop in route table {table.get('name')}",
                  {"role": "route next hop", "route": f"{r.get('addressPrefix')} via {hop}"})
    for e in az.objects("dns-resolver-endpoints.json"):
        for c in az.items(e, "ipConfigurations"):
            sight(az.address(c, "privateIpAddress"), f"DNS resolver {e.get('name')}",
                  {"role": "DNS resolver endpoint"})


# ── Microsoft Entra ─────────────────────────────────────────────────────────

def read_entra_signins(src: dict, paths: list[Path], h: Harvest) -> None:
    """Sign-in logs, reduced to one sighting for each address signed in from: how many sign-ins,
    and the newest day. Nothing else in a row reaches the plan."""
    notes, col = _Notes(src, h), _entra.col
    count: Counter[str] = Counter()
    newest: dict[str, str] = {}
    earlier: set[int] = set()
    for path in paths:
        rows = blank = again = 0
        mine: set[int] = set()
        bad: Counter[str] = Counter()
        for r in _rows(_entra.open_log(path, READS["entra-signins"]), notes):
            rows += 1
            if len(paths) > 1 and col(r, "Request ID"):
                key = entra_signins.row_key(r)
                mine.add(key)
                if key in earlier:
                    again += 1
                    continue
            text = col(r, "IP address")
            blank += text in _table.BLANK
            for ip in _placed(text, "IP address", bad):
                count[ip] += 1
                newest[ip] = max(newest.get(ip, ""), day(col(r, "Date (UTC)")))
        earlier |= mine
        if again:
            notes.say(f"{path.name}: sign-ins an earlier file holds too, counted once: {again:,}")
        if blank:
            notes.gap(f"{blank:,} of the {rows:,} rows of {path.name} "
                      f"{'has' if blank == 1 else 'have'} no address under IP address, so they "
                      "add nothing to the plan"
                      + (" (no row has one: this log does not carry them)" if blank == rows else ""))
        notes.left_out(path, bad)
    for ip, n in count.items():
        h.sightings.append(Sighting(
            ip, f"internet egress seen in {n:,} sign-in{'' if n == 1 else 's'}", src["id"], newest[ip],
            {"role": "sign-in source address", "sign_ins": n}, "label"))


#: The readers, by the kind a source names.
READERS: dict[str, Callable[[dict, list[Path], Harvest], None]] = {
    "falcon-host-detail": read_falcon_host_detail,
    "falcon-host-inventory": read_falcon_host_inventory,
    "falcon-ip-history": read_falcon_ip_history,
    "rvtools": read_rvtools,
    "vsphere-export": read_vsphere_export,
    "prtg-devices": read_prtg_devices,
    "azure-network": read_azure_network,
    "entra-signins": read_entra_signins,
}
