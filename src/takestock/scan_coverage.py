"""What the configuration register knows about and no scan list reads.

The register (``takestock cmdb``) names every DNS name the observation saw,
whichever instrument saw it. The active probes read only the hosts the profile
lists under ``scan_targets:``. A name can therefore sit in the register and
never be probed, with nothing to say so. ``takestock scan-coverage`` compares
the two and lists:

* **names**: each DNS name in the register that resolves, or whose resolution
  was not settled, that no ``scan_targets:`` list holds;
* **suppliers**: each ``third_party:`` entry with no address under ``saas_443:`` or
  ``smtp_25:``. An address is a supplier's when the entry's ``vendor`` is the same name,
  legal forms and notes in brackets aside, or when its host is under one of the domains
  the supplier declares. Part of a name is not enough.

Either is left out where ``scan_coverage: exempt:`` in the profile names it with a
reason. A name that resolves to no address has nothing to probe, and one with a
label that begins with an underscore is a record about a service (a DKIM key, an
SRV record) and not a host; neither is listed.

**It reads lists, not runs.** A name in a list was probed only if that
collector ran, which the observation's own record says. And a name in any list
counts, whichever port that list is for.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .dnsnames import normalise
from .software_census_readers import publisher
from .util import split_host_port

#: The profile block, and its key holding ``{name: reason}``.
PROFILE_KEY = "scan_coverage"
EXEMPT_KEY = "exempt"
#: The scan lists whose entries name the supplier they belong to.
SUPPLIER_LISTS = ("saas_443", "smtp_25")
NAME_CLASS = "DNS Name"
#: The register's word for a name that has no address.
UNRESOLVED = "unresolved"

_NOTE = re.compile(r"\([^()]*\)")

NAME = "name"
SUPPLIER = "supplier"


@dataclass(frozen=True)
class Unread:
    """One thing nothing scans: a :data:`NAME` or a :data:`SUPPLIER`, and why it is listed."""

    kind: str
    name: str
    why: str


@dataclass(frozen=True)
class Coverage:
    """What a check found: ``unread``, ``checked`` things in all, and exemptions that match none."""

    unread: tuple[Unread, ...]
    checked: int
    idle: tuple[str, ...]


def _entries(target: Mapping[str, Any], group: str) -> list[Any]:
    found = (target.get("scan_targets") or {}).get(group) or []
    if not isinstance(found, list):
        raise ValueError(f"scan_targets.{group} is not a list")
    return found


def scanned(target: Mapping[str, Any]) -> set[str]:
    """Every host and address the profile's ``scan_targets:`` lists hold, without its port."""
    out: set[str] = set()
    for group in target.get("scan_targets") or {}:
        for e in _entries(target, group):
            given = [e.get("host"), e.get("ip")] if isinstance(e, Mapping) else [e]
            out |= {normalise(split_host_port(str(g))[0]) for g in given if g}
    return out


def exemptions(target: Mapping[str, Any]) -> set[str]:
    """The names the profile exempts. One with no reason is refused: it explains nothing."""
    block = (target.get(PROFILE_KEY) or {}).get(EXEMPT_KEY) or {}
    if not isinstance(block, Mapping):
        raise ValueError(f"{PROFILE_KEY}: {EXEMPT_KEY}: must map each name to the reason")
    if bare := [str(n) for n, why in block.items() if not str(why or "").strip()]:
        raise ValueError(f"{PROFILE_KEY}: {EXEMPT_KEY}: no reason is given for {', '.join(bare)}")
    return {normalise(n) for n in block}


def load_items(path: Path) -> list[Mapping[str, Any]]:
    """The DNS names in a register's JSON (``cmdb.json``)."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    items = doc.get("items") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise ValueError(f"{path.name} is not a configuration register: it has no `items`")
    names = [i for i in items if isinstance(i, Mapping) and i.get("class") == NAME_CLASS]
    if not names:
        raise ValueError(f"{path.name} holds no {NAME_CLASS} item, so there was nothing to check")
    return names


def _stack(item: Mapping[str, Any]) -> str:
    cell = (item.get("attributes") or {}).get("ip_stack")
    return str(cell.get("value") or "") if isinstance(cell, Mapping) else ""


def _supplier(name: object) -> str:
    """A supplier's name for comparison: without a note in brackets, or a legal form."""
    return publisher(_NOTE.sub(" ", str(name or ""))).casefold()


def _is_scanned(supplier: Mapping[str, Any], entries: list[Mapping[str, Any]]) -> bool:
    name = _supplier(supplier.get("name"))
    raw = supplier.get("domains") or []
    if not isinstance(raw, (str, list)):
        raise ValueError(f"third_party: {supplier.get('name')}: domains must be a domain, or a list of them")
    domains = [d for d in map(normalise, [raw] if isinstance(raw, str) else raw) if d]
    hosts = [normalise(split_host_port(str(e.get("host") or ""))[0]) for e in entries]
    return (any(name and name == _supplier(e.get("vendor")) for e in entries)
            or any(h == d or h.endswith(f".{d}") for h in hosts for d in domains))


def check(names: list[Mapping[str, Any]], target: Mapping[str, Any]) -> Coverage:
    """The register's DNS names and the profile's suppliers against the profile's scan lists."""
    lists, exempt = scanned(target), exemptions(target)
    held: dict[str, str] = {}
    for item in names:
        name = normalise(item.get("name"))
        if name and not any(label.startswith("_") for label in name.split(".")):
            held[name] = _stack(item)
    if not held:
        raise ValueError(f"the register's {NAME_CLASS} items are all records about a service, such as "
                         "a DKIM key, so there was no host name to check")
    unread = [Unread(NAME, n, f"resolves ({stack})" if stack else
                     "whether it resolves was not settled")
              for n, stack in sorted(held.items())
              if stack != UNRESOLVED and n not in lists and n not in exempt]
    entries = [e for g in SUPPLIER_LISTS for e in _entries(target, g) if isinstance(e, Mapping)]
    suppliers = {str(e["name"]).strip(): e for e in target.get("third_party") or []
                 if isinstance(e, Mapping) and str(e.get("name") or "").strip()}
    unread += [Unread(SUPPLIER, s, "declared under third_party, with no address of its own under "
                                   f"{' or '.join(SUPPLIER_LISTS)}")
               for s, e in suppliers.items()
               if normalise(s) not in exempt and not _is_scanned(e, entries)]
    known = set(held) | {normalise(s) for s in suppliers}
    return Coverage(tuple(unread), len(held) + len(suppliers), tuple(sorted(exempt - known)))
