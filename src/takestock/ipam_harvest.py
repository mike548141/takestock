"""What an IP plan's readers fill in, and the small parsers they share.

These types are the contract between :mod:`takestock.ipam` and its readers.
They live apart from both so that a reader, built in or plugged in, can be
loaded without the builder, and so that ``python -m takestock.ipam`` and a
reader it loads agree on what an :class:`IpamError` is. :mod:`takestock.ipam`
gives them under the same names.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


class IpamError(ValueError):
    """The plan file or a source cannot be read as declared."""


@dataclass
class Sighting:
    """One source saying one address was associated with one name."""

    ip: str
    name: str
    source: str
    seen: str = ""
    detail: dict[str, Any] = field(default_factory=dict)
    name_is: str = "machine"


@dataclass
class Segment:
    """A layer-2 network a source reports: a VLAN, a switch port group or the like."""

    source: str
    site: str
    name: str
    vlan: int | None = None
    subnet: str | None = None
    switch: str = ""
    #: Anything else the source says about it; a newer source's ``cannot_see``
    #: is compared with these values as it is with a sighting's.
    detail: dict[str, Any] = field(default_factory=dict)
    #: How the segment is attached: ``access`` (one VLAN), ``trunk`` (carries
    #: many VLANs, so ``vlan`` is at most its native VLAN), or "" when the
    #: source does not say.
    mode: str = ""
    #: For a trunk, the VLANs it carries as the source writes them
    #: (``"10,20,30-39"``), or "" when not stated.
    trunk_vlans: str = ""


@dataclass
class Harvest:
    """Everything the readers found, before it is placed in the plan."""

    sightings: list[Sighting] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)
    #: Subnets a source states exist: cidr -> {"source", "name", optional "site"}.
    declared: dict[str, dict[str, Any]] = field(default_factory=dict)
    notes: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    #: Internet-registry facts by address, from :func:`takestock.ipam.read_asn_lookups`.
    registry: dict[str, dict[str, Any]] = field(default_factory=dict)


_IP_SPLIT = re.compile(r"[\s;,|]+")


def addresses(raw: str) -> tuple[list[str], int]:
    """The addresses in a cell that may hold several, and how many tokens were not addresses."""
    out: list[str] = []
    rejected = 0
    for token in _IP_SPLIT.split(raw or ""):
        token = token.strip().strip("[]")
        if not token:
            continue
        try:
            out.append(str(ipaddress.ip_address(token)))
        except ValueError:
            rejected += 1
    return out, rejected


def day(value: Any) -> str:
    """The ``YYYY-MM-DD`` a timestamp starts with, or ""."""
    m = re.match(r"(\d{4}-\d{2}-\d{2})", str(value or "").strip())
    return m.group(1) if m else ""
