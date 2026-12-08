"""Windows' well-known groups by number, and reading a group's number as a sensor writes it.

A group change event can name its group by its relative identifier (RID), the
last number of its security identifier (SID). Microsoft documents the SIDs of
the built-in local groups (``S-1-5-32-<RID>``, the *aliases*) and of the
well-known domain groups (``S-1-5-<domain>-<RID>``) in *Well-known SIDs*
(``SOURCE``), and :data:`TABLE` is that list's groups, each name checked
against the page. A number the page does not give a group name for stays a
number: ``500``, ``501`` and ``502`` are accounts, not groups, and a group
created on a machine or in a domain is numbered from ``1000`` and has no
documented name.

The numbers do not collide: no group is listed under the same number in both
forms, so a number maps to one name. They are still only a number: the export
carries no domain identifier, so a number says which documented group it is, not
whether the group belongs to the machine or to a domain.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: Microsoft's list of well-known SIDs; every name in :data:`TABLE` is from its tables.
SOURCE = ("https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/"
          "understand-security-identifiers")

BUILTIN = "built-in"
DOMAIN = "domain"

#: ``(RID, name, form)``: ``built-in`` is ``S-1-5-32-<RID>``, ``domain`` is ``S-1-5-<domain>-<RID>``.
TABLE: tuple[tuple[int, str, str], ...] = (
    (512, "Domain Admins", DOMAIN),
    (513, "Domain Users", DOMAIN),
    (514, "Domain Guests", DOMAIN),
    (515, "Domain Computers", DOMAIN),
    (516, "Domain Controllers", DOMAIN),
    (517, "Cert Publishers", DOMAIN),
    (518, "Schema Admins", DOMAIN),
    (519, "Enterprise Admins", DOMAIN),
    (520, "Group Policy Creator Owners", DOMAIN),
    (521, "Read-only Domain Controllers", DOMAIN),
    (522, "Clonable Controllers", DOMAIN),
    (525, "Protected Users", DOMAIN),
    (526, "Key Admins", DOMAIN),
    (527, "Enterprise Key Admins", DOMAIN),
    (544, "Administrators", BUILTIN),
    (545, "Users", BUILTIN),
    (546, "Guests", BUILTIN),
    (547, "Power Users", BUILTIN),
    (548, "Account Operators", BUILTIN),
    (549, "Server Operators", BUILTIN),
    (550, "Print Operators", BUILTIN),
    (551, "Backup Operators", BUILTIN),
    (552, "Replicators", BUILTIN),
    (553, "RAS and IAS Servers", DOMAIN),
    (554, "Pre-Windows 2000 Compatible Access", BUILTIN),
    (555, "Remote Desktop Users", BUILTIN),
    (556, "Network Configuration Operators", BUILTIN),
    (557, "Incoming Forest Trust Builders", BUILTIN),
    (558, "Performance Monitor Users", BUILTIN),
    (559, "Performance Log Users", BUILTIN),
    (560, "Windows Authorization Access Group", BUILTIN),
    (561, "Terminal Server License Servers", BUILTIN),
    (562, "Distributed COM Users", BUILTIN),
    (568, "IIS_IUSRS", BUILTIN),
    (569, "Cryptographic Operators", BUILTIN),
    (571, "Allowed RODC Password Replication Group", DOMAIN),
    (572, "Denied RODC Password Replication Group", DOMAIN),
    (573, "Event Log Readers", BUILTIN),
    (574, "Certificate Service DCOM Access", BUILTIN),
    (575, "RDS Remote Access Servers", BUILTIN),
    (576, "RDS Endpoint Servers", BUILTIN),
    (577, "RDS Management Servers", BUILTIN),
    (578, "Hyper-V Administrators", BUILTIN),
    (579, "Access Control Assistance Operators", BUILTIN),
    (580, "Remote Management Users", BUILTIN),
)

#: The group the privileged-access question is about.
ADMINISTRATORS = 544

_NAME_OF = {rid: name for rid, name, _ in TABLE}
_RID_OF = {name.casefold(): rid for rid, name, _ in TABLE}
_HEX = re.compile(r"[0-9a-fA-F]+")
_SENSOR_WIDTH = 8
_BUILTIN_PREFIX = re.compile(r"^builtin\\", re.IGNORECASE)

#: How a bare run of digits is read: as the sensor writes it, or as the export's author says.
BASES = ("auto", "hex", "decimal")


def documented(rid: int) -> str | None:
    """Microsoft's name for the group with this number, or ``None``: never a guess."""
    return _NAME_OF.get(rid)


def number_of(name: str) -> int | None:
    """The number of the documented group with this name (case ignored), else ``None``."""
    return _RID_OF.get(" ".join((name or "").split()).casefold())


def form_of(rid: int) -> str:
    """``built-in`` or ``domain``, for a documented number."""
    return next((form for n, _, form in TABLE if n == rid), "")


@dataclass(frozen=True)
class GroupId:
    """A group as a row gives it.

    ``kind`` is ``none`` (blank), ``number`` (``rid`` is set), ``name`` (``text``
    is the name as written, without a ``BUILTIN\\`` prefix) or ``unreadable``
    (a value that could be a number in more than one base, or in none).
    """
    kind: str
    rid: int | None = None
    text: str = ""


def named(raw: str) -> GroupId:
    """A group name from an export's name column: always a name, whatever its letters."""
    text = _BUILTIN_PREFIX.sub("", " ".join((raw or "").split()))
    return GroupId("name", text=text) if text else GroupId("none")


def base_setting(raw: object) -> tuple[str, str]:
    """``settings: group_number_base:`` as ``(base, problem)``; unrecognised reads as ``auto``."""
    text = str(raw).strip().casefold() if raw is not None else ""
    if text in BASES:
        return text, ""
    if not text:
        return "auto", ""
    return "auto", str(raw).strip()


def parse(raw: str, base: str = "auto") -> GroupId:
    """A group's number or name as an export gives it.

    The sensor writes the number as eight hexadecimal digits (``00000220`` is
    544), and that form is read as it stands, as is any value after ``0x``. A
    shorter run of digits (``220``) could be hexadecimal or decimal, and a run
    that is also a word (``Cafe``) could be a name: those are ``unreadable``
    unless ``base`` says how the export writes numbers (``hex`` or ``decimal``).
    A value with any character that is not a hexadecimal digit is a name.
    """
    text = (raw or "").strip()
    if not text:
        return GroupId("none")
    if text[:2].lower() == "0x":
        digits = text[2:]
        return GroupId("number", int(digits, 16)) if _HEX.fullmatch(digits) else GroupId("unreadable")
    if not _HEX.fullmatch(text):
        return GroupId("name", text=_BUILTIN_PREFIX.sub("", text))
    if base == "hex":
        return GroupId("number", int(text, 16))
    if base == "decimal":
        return GroupId("number", int(text, 10)) if text.isdigit() else GroupId("unreadable")
    if len(text) == _SENSOR_WIDTH:
        return GroupId("number", int(text, 16))
    return GroupId("unreadable")
