"""Reading the exports a software census is built from.

Each function here reads one source of a census manifest
(:mod:`takestock.software_census`, ``docs/SOFTWARE-CENSUS.md``) and yields a
:class:`Sighting` for each thing a line of it says is present. Most exports are
tables, and one reader takes them all: ``table``, whose columns the manifest
names. The others are for files with a shape of their own, and use what the
readers library already knows of them.

**Reading is checked.** A table's declaration is made from the columns the
manifest names, so no column can be read and not declared. A file that is
absent, cut to nothing, or without a column the manifest names stops the build
with a :class:`CensusError` that names it. A file read in part is said, through
:class:`Said`, with what was left out and how many times.

**An export is untrusted.** A workbook's formulas are never evaluated: the value
last saved for one is read, and one that was never calculated reads as blank.
"""

from __future__ import annotations

import csv
import json
import re
import shutil
import tempfile
import unicodedata
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from . import config, coverage, obsarchive
from .readers import _falcon_platform as _fp
from .readers import _table, cyclonedx, falcon_vulnerabilities, rvtools, vsphere_lists
from .readers.software_support import OBSERVATION_SOURCE

#: What a census row can be about.
KINDS = ("os", "application", "package", "browser_extension", "firmware", "agent", "library",
         "hypervisor", "platform-service", "system")
#: The kinds whose product name often carries the version ("Widget OS 3").
VERSION_IN_NAME_KINDS = frozenset({"os", "hypervisor"})
#: The kind given to a row restated from an earlier observation.
OBSERVED = "observed"

#: Words a source writes where it does not know.
UNKNOWN_WORDS = frozenset({"", "-", "--", "n/a", "na", "none", "(none)", "null", "tba", "unknown"})
#: What follows a publisher's name to say what kind of company it is.
LEGAL_FORMS = frozenset({"ag", "bv", "co", "corp", "corporation", "gmbh", "inc", "incorporated",
                         "limited", "llc", "lp", "ltd", "plc", "pty", "sa", "sro"})
#: The most one member of a zip file may hold once unpacked: 2 GiB.
UNPACKED_MOST = 2 * 1024 ** 3


class CensusError(ValueError):
    """The manifest or a source cannot be used as declared; nothing was written."""


class Said:
    """What one source did not give the census.

    A **gap** is something lost: the census may be short, or a count too low. A
    **note** counts what was left out by rule, such as a template that is not a
    machine, and loses nothing.
    """

    def __init__(self, source: str) -> None:
        self.source = source
        self.lines: list[tuple[str, str]] = []
        self._gaps: Counter[str] = Counter()
        self._notes: Counter[str] = Counter()

    def gap(self, text: str) -> None:
        self.lines.append(("gap", text))

    def note(self, text: str) -> None:
        self.lines.append(("note", text))

    def lost(self, what: str) -> None:
        """Count one row that gave less than it should have."""
        self._gaps[what] += 1

    def set_aside(self, what: str) -> None:
        """Count one row left out by rule."""
        self._notes[what] += 1

    def reading(self, found: Iterable[coverage.Gap]) -> None:
        for g in found:
            text = str(g).rstrip(". ")
            self.gap(f"{text}. {g.impact}" if g.impact else text)

    def finish(self, path: Path) -> None:
        """File the counts, once a file has been read to its end."""
        for counted, say in ((self._gaps, self.gap), (self._notes, self.note)):
            for what, n in counted.items():
                say(f"{path.name}: {what}: {n:,}")
            counted.clear()


# ── text ────────────────────────────────────────────────────────────────────

def tidy(value: object) -> str:
    """Text in one form of Unicode (NFKC), with runs of white space as one space."""
    return " ".join(unicodedata.normalize("NFKC", "" if value is None else str(value)).split())


def unknown(value: object) -> bool:
    """Whether a cell is blank or holds a word for *not known*."""
    return tidy(value).casefold() in UNKNOWN_WORDS


def publisher(value: object) -> str:
    """A publisher's name without its legal form: ``Example Tools, Inc.`` is ``Example Tools``."""
    if unknown(value):
        return ""
    words = tidy(value).split(" ")
    while len(words) > 1 and words[-1].replace(".", "").strip(",").casefold() in LEGAL_FORMS:
        words.pop()
        words[-1] = words[-1].rstrip(",")
    return " ".join(words).strip(" ,")


def day(value: object) -> str:
    """The day of a date written year first, or of a time counted since 1970, or ""."""
    text = tidy(value)
    try:
        if text.isascii() and text.isdigit():
            # Ten digits count seconds and thirteen milliseconds; any other length could be either.
            return (datetime.fromtimestamp(int(text[:10]), UTC).date().isoformat()
                    if len(text) in (10, 13) else "")
        return date.fromisoformat(text[:10]).isoformat() if text[4:5] == "-" else ""
    except (ValueError, OverflowError, OSError):
        return ""


# ── what a reader yields ────────────────────────────────────────────────────

@dataclass
class Sighting:
    """One line's claim that a product is present somewhere."""

    kind: str
    product: str
    #: What a member is, in the source's own terms: hosts, virtual machines, documents.
    unit: str
    version: str = ""
    vendor: str = ""
    #: The one thing it is present on, or "" when the source does not name it.
    member: str = ""
    #: A count the source gives without naming what it counted.
    installs: int = 0
    first_seen: str = ""
    last_seen: str = ""
    #: Whether a product with no version of its own carries one in its name.
    version_in_name: bool = False
    support_end: str = ""


def version_in_name(kind: str, product: str, version: str) -> bool:
    """Whether a product with no version of its own carries one in its name."""
    return kind in VERSION_IN_NAME_KINDS and unknown(version) and any(c.isdigit() for c in product)


def only(where: str, block: object, allowed: Iterable[str]) -> Mapping[str, Any]:
    """``block`` when it is a mapping of ``allowed`` keys; a mistyped key is refused, not ignored."""
    if not isinstance(block, Mapping):
        raise CensusError(f"{where} must be a mapping")
    if extra := sorted(str(k) for k in block if k not in set(allowed)):
        raise CensusError(f"{where}: unknown {'key' if len(extra) == 1 else 'keys'} {', '.join(extra)}")
    return block


def _columns(where: str, raw: object) -> tuple[str, ...]:
    """A column the manifest names, or a list of them tried in order."""
    if raw is None:
        return ()
    names = [raw] if isinstance(raw, (str, int)) else raw
    if not isinstance(names, list) or not names or not all(tidy(n) for n in names):
        raise CensusError(f"{where} must be a column heading, or a list of them")
    return tuple(str(n) for n in names)


def _usable(reading: _table.Reading) -> None:
    if reading.problem:
        raise CensusError(f"the {reading.spec.what} was not used: {reading.problem}")


def _named_columns_are_there(reading: _table.Reading, named: Mapping[str, str]) -> None:
    """Refuse a file without a column the manifest names: read, it would only look blank.

    ``named`` gives each field and the heading the manifest has for it.
    """
    lacks = [shown for f, shown in named.items() if not reading.has(f)]
    if lacks:
        raise CensusError(f"the {reading.spec.what} was not used: "
                          f"{reading.path.name if reading.path else ''} has no {', no '.join(lacks)} "
                          "column, which the manifest names")


# ── a table whose columns the manifest names ────────────────────────────────

_SOFTWARE_KEYS = ("kind", "name", "product", "edition", "version", "vendor", "maker", "given",
                  "when", "unless")


@dataclass(frozen=True)
class _Software:
    """One entry of a table's ``software:``: what each row says is present."""

    kind: str
    name: str
    product: tuple[str, ...]
    edition: tuple[str, ...]
    version: tuple[str, ...]
    vendor: tuple[str, ...]
    maker: str
    given: tuple[str, ...]
    when: tuple[tuple[str, str], ...]
    unless: tuple[tuple[str, str], ...]

    @classmethod
    def of(cls, where: str, raw: object) -> _Software:
        s = only(where, raw, _SOFTWARE_KEYS)
        kind, name = str(s.get("kind") or ""), tidy(s.get("name"))
        if kind not in KINDS:
            raise CensusError(f"{where}: kind must be one of {', '.join(KINDS)}, not {kind!r}")
        if bool(name) == bool(s.get("product")):
            raise CensusError(f"{where}: give `product:` (a column) or `name:` (the product itself), "
                              "and not both")
        if s.get("vendor") and s.get("maker"):
            raise CensusError(f"{where}: give `vendor:` (a column) or `maker:` (the publisher "
                              "itself), and not both")

        def tests(key: str) -> tuple[tuple[str, str], ...]:
            found = s.get(key) or {}
            if not isinstance(found, Mapping) or not all(tidy(v) for v in found.values()):
                raise CensusError(f"{where}: `{key}:` maps a column to the text to look for in it")
            return tuple((str(c), tidy(v).casefold()) for c, v in found.items())

        return cls(kind, name, _columns(f"{where}: product", s.get("product")),
                   _columns(f"{where}: edition", s.get("edition")),
                   _columns(f"{where}: version", s.get("version")),
                   _columns(f"{where}: vendor", s.get("vendor")), tidy(s.get("maker")),
                   _columns(f"{where}: given", s.get("given")), tests("when"), tests("unless"))

    def columns(self) -> list[str]:
        """Every column but the product's."""
        return [*self.edition, *self.version, *self.vendor, *self.given,
                *(c for c, _ in (*self.when, *self.unless))]


#: The keys a ``table`` source takes, beside those every source has.
TABLE_KEYS = ("sheet", "header_row", "unit", "member", "installs", "first_seen", "last_seen",
              "support_end", "software")


def _is_count(text: str) -> bool:
    return unknown(text) or _table.number(text) is not None


def _known(row: Mapping[str, str], columns: Iterable[str]) -> str:
    """The first value under ``columns`` that is not a word for unknown."""
    return next((v for c in columns if not unknown(v := tidy(_table.value(row, c)))), "")


def read_table(src: Mapping[str, Any], path: Path, said: Said) -> Iterator[Sighting]:
    """A CSV file, the one CSV in a zip file, or a workbook's sheet, by the columns ``src`` names."""
    where = f"source {src['id']}"
    raw = src.get("software")
    if not isinstance(raw, list) or not raw:
        raise CensusError(f"{where} needs a `software:` list saying what each row shows is present")
    software = [_Software.of(f"{where}: software {i}", s) for i, s in enumerate(raw, 1)]
    member, installs = (_columns(f"{where}: {k}", src.get(k)) for k in ("member", "installs"))
    first, last, ends = (_columns(f"{where}: {k}", src.get(k))
                         for k in ("first_seen", "last_seen", "support_end"))
    unit = tidy(src.get("unit"))
    if bool(member) == bool(installs):
        raise CensusError(f"{where}: give `member:` (the column naming what each row is about) or "
                          "`installs:` (a column of counts), and not both")
    if member and not unit:
        raise CensusError(f"{where} needs a `unit:` saying what its members are, such as hosts")

    products = [s.product for s in software if s.product]
    only_product = products[0] if len({*products}) == 1 and len(products) == len(software) else ()
    needed = tuple(dict.fromkeys(g[0] if len(g) == 1 else g
                                 for g in (member, installs, *products) if g))
    key = only_product[0] if len(only_product) == 1 else only_product
    others = [c for s in software for c in s.columns()] + [*first, *last, *ends]
    spec = _table.ReadSpec(
        f"{src['id']} export", _table.NO_LIMIT_KNOWN, needed=needed,
        # Rows blank under one of several products, or naming no member, are counted below.
        says_blank=tuple(g for g in needed if g != key), keys=(key,) if key else (),
        # A word for unknown is a blank here, and a row with no count at all is counted below.
        forms={c: _is_count for c in installs}, dates=(*first, *last), also=tuple(dict.fromkeys(others)))
    with _as_csv(path, src, (*spec.fields(),), said) as plain:
        reading = _table.open_checked(plain, spec, date=day)
        _usable(reading)
        _named_columns_are_there(reading, {c: c for c in spec.fields()})
        for r in reading:
            # A word for unknown is no member: rows that share it are not one machine.
            who, count = _known(r, member).casefold(), _known(r, installs)
            if installs and not count:
                said.lost(f"rows with no count under {' or '.join(installs)}, counted as none")
            found = 0
            for s in software:
                if not _asked_for(s, r):
                    said.set_aside(f"rows that `when:`, `unless:` or `given:` leaves out of {s.kind}")
                    continue
                product = s.name or _known(r, s.product)
                if not product:
                    said.lost(f"rows with no {s.kind} named under {' or '.join(s.product)}, so none "
                              "is read from them")
                    continue
                edition, version = _known(r, s.edition), _known(r, s.version)
                found += 1
                end = _known(r, ends)
                yield Sighting(
                    s.kind, f"{product} ({edition})" if edition else product,
                    unit if member else "", version, s.maker or publisher(_known(r, s.vendor)), who,
                    _table.count(count),
                    day(_known(r, first)), day(_known(r, last)), version_in_name(s.kind, product, version),
                    day(end) or end)
            if found and member and not who:
                said.lost(f"rows that name nothing under {' or '.join(member)}, whose software is listed "
                          "and is in no population")
        _usable(reading)
        said.reading(reading.gaps())
        said.finish(plain)


def _asked_for(s: _Software, row: Mapping[str, str]) -> bool:
    def holds(column: str, text: str) -> bool:
        return text in tidy(_table.value(row, column)).casefold()
    return (all(holds(c, t) for c, t in s.when) and not any(holds(c, t) for c, t in s.unless)
            and (not s.given or bool(_known(row, s.given))))


@contextmanager
def _as_csv(path: Path, src: Mapping[str, Any], columns: tuple[str, ...],
            said: Said) -> Iterator[Path]:
    """``path`` as a CSV file: itself, the one CSV in a zip file, or a workbook's sheet."""
    suffix = path.suffix.lower()
    workbook = suffix in (".xlsx", ".xlsm")
    if not workbook and (src.get("sheet") or src.get("header_row")):
        raise CensusError(f"source {src['id']}: `sheet:` and `header_row:` are for a workbook, and "
                          f"{path.name} is not one")
    if suffix != ".zip" and not workbook:
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="takestock-census-") as tmp:
        yield (_sheet_as_csv(path, src, columns, Path(tmp), said) if workbook else
               _unzipped(path, Path(tmp)))


def _shown(name: str) -> str:
    """A name from inside a file, as a message repeats it: printable, and not long."""
    return _table.brief("".join(c if c.isprintable() else " " for c in name)).replace("/", "_")


def _unzipped(path: Path, folder: Path) -> Path:
    try:
        with zipfile.ZipFile(path) as z:
            found = [i for i in z.infolist() if i.filename.lower().endswith(".csv")]
            if len(found) != 1:
                raise CensusError(f"{path.name} holds {len(found)} CSV files, and the census reads a "
                                  "zip file that holds one")
            if found[0].file_size > UNPACKED_MOST:
                raise CensusError(f"{path.name}: the CSV inside is over {UNPACKED_MOST:,} bytes; "
                                  "unpack it, and name the file itself")
            out = folder / f"{_shown(path.name)} ({_shown(Path(found[0].filename).name)})"
            with z.open(found[0]) as inside, out.open("wb") as fh:
                shutil.copyfileobj(inside, fh)
            return out
    except (OSError, EOFError, RuntimeError, zipfile.BadZipFile, zlib.error) as exc:
        raise CensusError(f"{path.name} could not be unpacked ({type(exc).__name__}: {exc})") from exc


def _open_workbook(path: Path) -> Any:
    # openpyxl ships without type information.
    import openpyxl  # type: ignore[import-untyped]
    try:
        return openpyxl.load_workbook(path, read_only=True, data_only=True)
    except Exception as exc:  # noqa: BLE001 - a damaged workbook raises one of many errors
        raise CensusError(f"the workbook {path.name} could not be read: "
                          f"{type(exc).__name__}: {exc}") from exc


def _sheet_as_csv(path: Path, src: Mapping[str, Any], columns: tuple[str, ...], folder: Path,
                  said: Said) -> Path:
    """One sheet written out as a CSV, so that it is read against the same checks as one."""
    sheet, at = tidy(src.get("sheet")), src.get("header_row", 1)
    if isinstance(at, bool) or not isinstance(at, int) or at < 1:
        raise CensusError(f"source {src['id']}: header_row must be a row number")
    wb = _open_workbook(path)
    try:
        if sheet not in wb.sheetnames:
            raise CensusError(f"source {src['id']}: {path.name} has no sheet {sheet!r} (it has "
                              f"{', '.join(_shown(n) for n in wb.sheetnames[:8])}); name one in "
                              "`sheet:`")
        out = folder / f"{_shown(path.name)} ({_shown(sheet)})"
        with out.open("w", encoding="utf-8", newline="") as fh:
            write, used, bare = csv.writer(fh), [], 0
            for n, cells in enumerate(
                    rvtools.whole(wb[sheet]).iter_rows(values_only=True), 1):
                row = ["" if v is None else str(v) for v in cells]
                if n == at:
                    asked = {_table.heading(c) for c in columns}
                    used = [i for i, h in enumerate(row) if _table.heading(h) in asked]
                    width = len(row)
                    write.writerow(row)
                elif n > at and any(c.strip() for c in row):
                    # A form often numbers or formats rows nobody filled in.
                    if used and not any(row[i].strip() for i in used if i < len(row)):
                        bare += 1
                        continue
                    write.writerow(row + [""] * (width - len(row)))
        if bare:
            said.note(f"{path.name}: rows with nothing under any column the manifest names, passed "
                      f"over: {bare:,}")
        return out
    except CensusError:
        raise
    except Exception as exc:  # noqa: BLE001 - as above, a sheet is parsed as it is read
        raise CensusError(f"the workbook {path.name} could not be read: "
                          f"{type(exc).__name__}: {exc}") from exc
    finally:
        wb.close()


# ── a vulnerability export ──────────────────────────────────────────────────

#: Each field and its default heading: the vulnerability reader's own, and the build number
#: beside the operating system in the same record.
VULNERABILITY_HEADINGS = {**falcon_vulnerabilities.HEADINGS, "os_build": "host_info.os_build"}
#: The keys of a manifest's ``vulnerabilities:`` block that say how to read the export.
EXPORT_KEYS = ("export", "dated", "columns", "open_statuses", "closed_statuses", "exploit_in_use",
               "kev_true", "kev_false")


def _words(where: str, raw: object, default: tuple[str, ...]) -> tuple[str, ...]:
    """A word the manifest gives, or a list of them, in lower case. ``true`` unquoted is the word."""
    if raw is None:
        return default
    words = [tidy(w).casefold() for w in (raw if isinstance(raw, list) else [raw])]
    if isinstance(raw, Mapping) or not all(words):
        raise CensusError(f"{where} must be a word, or a list of them")
    return tuple(words)


class VulnerabilityExport:
    """The export a manifest's ``vulnerabilities:`` block names: one row per machine and defect."""

    def __init__(self, block: Mapping[str, Any]) -> None:
        where = "vulnerabilities"
        if not block.get("export"):
            raise CensusError(f"{where} needs an `export:`")
        self.path = config.inbox_path(str(block["export"]))
        self.dated = a_day(f"{where}: dated", block.get("dated"))
        named = only(f"{where}: columns", block.get("columns") or {}, VULNERABILITY_HEADINGS)
        self.named = tuple(str(f) for f in named)
        self.headings: dict[str, tuple[str, ...]] = {f: (h,) for f, h in VULNERABILITY_HEADINGS.items()}
        self.headings.update({str(f): _columns(f"{where}: columns: {f}", h) for f, h in named.items()})
        words = {k: _words(f"{where}: {k}", block.get(k), default) for k, default in (
            ("open_statuses", falcon_vulnerabilities.OPEN_STATUSES), ("closed_statuses", ("closed",)),
            ("exploit_in_use", ()), ("kev_true", falcon_vulnerabilities.KEV_TRUE),
            ("kev_false", ("false",)))}
        self.open, self.closed = words["open_statuses"], words["closed_statuses"]
        self.in_use, self._statuses = words["exploit_in_use"], frozenset((*self.open, *self.closed))
        self.kev = {**dict.fromkeys(words["kev_false"], "no"), **dict.fromkeys(words["kev_true"], "yes")}
        if both := sorted(set(self.open) & set(self.closed)):
            raise CensusError(f"{where}: {', '.join(both)} cannot be both an open and a closed status")

    def rows(self, spec: _table.ReadSpec, said: Said) -> Iterator[dict[str, str]]:
        """Its rows as field to value, one at a time, and then what was left out."""
        heads = {f: self.headings[f] for f in spec.fields()}
        reading = _table.open_checked(self.path, spec, heads, date=day)
        _usable(reading)
        _named_columns_are_there(reading, {f: " or ".join(heads[f]) for f in self.named if f in heads})
        yield from _fp.by_field(reading, heads)
        _usable(reading)
        said.reading(reading.gaps())
        said.finish(self.path)

    def known_status(self, text: str) -> bool:
        return text.casefold() in self._statuses


def a_day(where: str, value: object) -> str:
    """A date the manifest must give, as ``YYYY-MM-DD``."""
    found = day(value)
    if not found or len(tidy(value)) != 10:
        raise CensusError(f"{where} must be a date such as 2030-02-10")
    return found


def stated_versions(product: str, text: str) -> list[str]:
    """The versions a record says are affected, or [""] when it states none.

    The cell lists them as ``<product> <version>``, separated by commas; the product's
    own name is taken off the front. One that does not begin with it is kept whole. A word
    for unknown is no version.
    """
    name = re.escape(product)
    # A comma inside the product's own name does not separate two versions.
    parts = re.split(rf",\s*(?={name})" if "," in product else ",", text, flags=re.IGNORECASE)
    out = []
    for part in filter(None, map(tidy, parts)):
        starts = part.casefold().startswith(product.casefold())
        version = part[len(product):].strip() if starts else part
        out.append("" if unknown(version) else version)
    return list(dict.fromkeys(out)) or [""]


def read_vulnerabilities(src: Mapping[str, Any], export: VulnerabilityExport,
                         said: Said) -> Iterator[Sighting]:
    """Every machine's operating system, and each product a still-open defect was found in.

    A closed record is passed over for its product: it describes the software as it was
    before the fix.
    """
    spec = _table.ReadSpec(
        "vulnerability export", _table.NO_LIMIT_KNOWN,
        needed=("machine", "os", "status", "product"), may_be_blank=("product",),
        keys=("machine", "status"), dates=("created",), forms={"status": export.known_status},
        optional={"os_build": "A machine's operating system is read without its build.",
                  "versions": "No product found through a defect has a version.",
                  "created": "When each product was first seen is not known."})
    seen: set[tuple[str, str, str]] = set()
    for r in export.rows(spec, said):
        host, os_name, build = tidy(r["machine"]).casefold(), tidy(r["os"]), tidy(r["os_build"])
        if unknown(host):
            said.lost("records whose machine is a word for unknown, left out")
            continue
        if not unknown(os_name) and (host, os_name, build) not in seen:
            seen.add((host, os_name, build))
            yield Sighting("os", os_name, "hosts", build, member=host,
                           version_in_name=version_in_name("os", os_name, build))
        if r["status"].casefold() not in export.open:
            continue
        product = tidy(r["product"])
        if unknown(product):
            said.lost("open records that name no product, so none is read from them")
            continue
        for version in stated_versions(product, r["versions"]):
            yield Sighting("application", product, "hosts", version, member=host,
                           first_seen=day(r["created"]))


# ── files with a shape of their own ─────────────────────────────────────────

def read_cyclonedx(src: Mapping[str, Any], path: Path, said: Said) -> Iterator[Sighting]:
    """A CycloneDX bill of materials: every component, present on the application it describes."""
    bom, why = cyclonedx.read_bom(path)
    if bom is None:
        raise CensusError(f"the bill of materials {path.name} was not used: {why}")
    said.reading(bom.gaps)
    published = 0
    for c in bom.components:
        vendor = publisher(c.get("publisher") or c.get("group"))
        published += bool(vendor)
        yield Sighting("library", tidy(c.get("name")), "applications", tidy(c.get("version")), vendor,
                       tidy(bom.label).casefold())
    if not published:
        said.gap(f"{path.name}: no component names its publisher or group")


#: RVTools' two operating system columns, the one measured inside the machine first.
_RVTOOLS_OS = ("OS according to the VMware Tools", rvtools.GUEST_OS_COLUMN)
_NOT_MACHINES = ("Template", "SRM Placeholder")
#: What each RVTools sheet must hold, and the kinds read from it.
_RVTOOLS: dict[str, tuple[frozenset[str], _table.ReadSpec]] = {
    "vInfo": (frozenset({"os"}), replace(
        rvtools.READS["vInfo"], needed=("VM", *_NOT_MACHINES), may_be_blank=(), says_blank=(),
        optional={_RVTOOLS_OS: "No machine's operating system is read."})),
    "vTools": (frozenset({"agent"}), _table.ReadSpec(
        "RVTools vTools sheet", _table.NO_LIMIT_KNOWN, needed=("VM", *_NOT_MACHINES, "Tools"),
        keys=("VM",), optional={"Tools Version": "No machine's VMware Tools has a version."})),
    "vHost": (frozenset({"hypervisor", "firmware"}), replace(
        rvtools.READS["vHost"], needed=("Host",), lost="",
        optional={"ESX Version": "No host's hypervisor is read.",
                  "BIOS Version": "No host's firmware is read.",
                  "Vendor": "No host's firmware has a publisher."})),
    "vSource": (frozenset({"hypervisor"}), _table.ReadSpec(
        "RVTools vSource sheet", _table.NO_LIMIT_KNOWN, needed=(("Product name", "Name"),),
        optional={"Version": "The management server has no version.",
                  "Build": "The management server's build is not read.",
                  "VI SDK Server": "The management server is named by its product.",
                  "Vendor": "The management server has no publisher."})),
}


def _rvtools_sheet(wb: Any, name: str, path: Path, said: Said) -> list[Mapping[str, Any]]:
    spec = _RVTOOLS[name][1]
    held = [r for r in rvtools.sheet(wb, name) if any(tidy(v) for v in r.values())]
    if not held:
        said.gap(f"the workbook {path.name} has no {name} rows, so what is read from that sheet is "
                 "not in the census")
        return []
    head = {str(h) for h in held[0]}
    # A column that is there and blank throughout is not a missing one.
    spec = replace(spec, optional={k: v for k, v in spec.optional.items()
                                   if not head & set((k,) if isinstance(k, str) else k)})
    if bare := [g for g in spec.needed if isinstance(g, str) and g in head
                and not any(tidy(r.get(g)) for r in held)]:
        raise CensusError(f"the {spec.what} of {path.name} was not used: no row has a value under "
                          f"{', or under '.join(bare)}")
    reading = _table.objects_checked(path, spec, held, len(held), part="column")
    _usable(reading)
    said.reading(reading.gaps())
    return reading.objects


def read_rvtools(src: Mapping[str, Any], path: Path, said: Said) -> Iterator[Sighting]:
    """An RVTools workbook: each machine's operating system and VMware Tools, each host's
    hypervisor and firmware, and the management server. Templates and Site Recovery Manager
    placeholders are not machines."""
    kinds = set(src.get("kinds") or KINDS)
    wb = _open_workbook(path)
    try:
        sheets = {n: _rvtools_sheet(wb, n, path, said) for n, (gives, _) in _RVTOOLS.items()
                  if gives & kinds}
    except CensusError:
        raise
    except Exception as exc:  # noqa: BLE001 - a sheet's damaged XML raises as it is read
        raise CensusError(f"the workbook {path.name} could not be read: "
                          f"{type(exc).__name__}: {exc}") from exc
    finally:
        wb.close()
    if not any(sheets.values()):
        raise CensusError(f"the workbook {path.name} has nothing in any sheet the census reads from "
                          f"it ({', '.join(sheets)})")

    def machines(sheet: str) -> Iterator[Mapping[str, Any]]:
        for r in sheets.get(sheet, ()):
            if any(tidy(r.get(c)).casefold() == "true" for c in _NOT_MACHINES):
                said.set_aside(f"{sheet} rows that are templates or placeholders, not machines")
            else:
                yield r

    for r in machines("vInfo"):
        os_name = next((t for c in _RVTOOLS_OS if not unknown(t := tidy(r.get(c)))), "")
        if os_name:
            yield Sighting("os", os_name, "virtual machines", member=tidy(r["VM"]).casefold(),
                           version_in_name=version_in_name("os", os_name, ""))
        else:
            said.lost("machines whose operating system is not recorded")
    for r in machines("vTools"):
        if tidy(r.get("Tools")) == "toolsNotInstalled":
            said.set_aside("machines without VMware Tools installed")
            continue
        yield Sighting("agent", "VMware Tools", "virtual machines", tidy(r.get("Tools Version")),
                       "VMware", tidy(r["VM"]).casefold())
    for r in sheets.get("vHost", ()):
        host, esx, bios = (tidy(r.get(c)) for c in ("Host", "ESX Version", "BIOS Version"))
        for found, what in ((esx, "hypervisor"), (bios, "firmware version")):
            if not found:
                said.lost(f"hosts whose {what} is not recorded")
        if esx:
            yield Sighting("hypervisor", esx, "hosts", member=host.casefold(),
                           version_in_name=version_in_name("hypervisor", esx, ""))
        if bios:
            yield Sighting("firmware", "BIOS", "hosts", bios, publisher(r.get("Vendor")),
                           host.casefold())
    for r in sheets.get("vSource", ()):
        product = tidy(r.get("Product name")) or tidy(r.get("Name"))
        version, build = tidy(r.get("Version")), tidy(r.get("Build"))
        yield Sighting("hypervisor", product, "management servers",
                       f"{version} build {build}" if version and build else version or build,
                       publisher(r.get("Vendor")),
                       (tidy(r.get("VI SDK Server")) or product).casefold())
    said.finish(path)


_TOOLS = "VMware Tools Version Status"
_VSPHERE: dict[str, _table.ReadSpec] = {
    vsphere_lists.VM_LIST: replace(
        vsphere_lists.READS[vsphere_lists.VM_LIST], needed=("Name", "Managed By"), every_column=False,
        optional={"Guest OS": "No machine's operating system is read.",
                  _TOOLS: "No machine's VMware Tools is read."}),
    vsphere_lists.HOST_LIST: replace(
        vsphere_lists.READS[vsphere_lists.HOST_LIST], dates=(), optional={}, every_column=False),
}


def read_vsphere_list(src: Mapping[str, Any], path: Path, said: Said) -> Iterator[Sighting]:
    """One of the vSphere Client's list exports, told by its file's name: virtual machines (the
    guest operating system each is set up as, and its VMware Tools) or hosts (ESXi)."""
    which = next((n for n in _VSPHERE if path.name.startswith(n)), None)
    if which is None:
        raise CensusError(f"source {src['id']}: {path.name} is not named as the vSphere Client names "
                          f"a list the census reads ({' or '.join(f'{n}*.csv' for n in _VSPHERE)})")
    reading = _table.open_checked(path, _VSPHERE[which], key=vsphere_lists.heading)
    _usable(reading)
    cell = vsphere_lists.field
    for r in reading:
        name = tidy(cell(r, "Name")).casefold()
        if which == vsphere_lists.HOST_LIST:
            if version := tidy(cell(r, "Version")):
                yield Sighting("hypervisor", "VMware ESXi", "hosts", version, "VMware", name)
            continue
        if vsphere_lists.is_placeholder(r):
            said.set_aside("placeholders of machines protected at another site, not machines")
            continue
        os_name = tidy(cell(r, "Guest OS"))
        if os_name:
            yield Sighting("os", os_name, "virtual machines", member=name,
                           version_in_name=version_in_name("os", os_name, ""))
        elif reading.has("Guest OS"):
            said.lost("machines with nothing under Guest OS")
        # The cell holds a state and a build number with a bar between them.
        state, _, build = tidy(cell(r, _TOOLS)).partition("|")
        if state == "guestToolsNotInstalled":
            said.set_aside("machines without VMware Tools installed")
        elif build:
            yield Sighting("agent", "VMware Tools", "virtual machines", build, "VMware", name)
        elif reading.has(_TOOLS):
            said.lost(f"machines with no VMware Tools build that can be read under {_TOOLS}")
    _usable(reading)
    said.reading(reading.gaps())
    said.finish(path)


def read_observation(src: Mapping[str, Any], path: Path, said: Said) -> Iterator[Sighting]:
    """The rows of an earlier observation that name software, kept apart by the collector that
    wrote each (``kind`` is its name here), since collectors use the field in different ways."""
    if not str(src["id"]).startswith(OBSERVATION_SOURCE):
        raise CensusError(f"source {src['id']}: a source read from an observation needs an id that "
                          f"begins `{OBSERVATION_SOURCE}`, so that its rows are never counted beside "
                          "the exports they came from")
    folder = path.parent if path.name == "assets.json" else path
    if not folder.exists() and obsarchive.is_stamp(folder.name):
        try:
            folder = obsarchive.find(folder.parent, folder.name)
        except (OSError, ValueError) as exc:
            raise CensusError(f"source {src['id']}: {exc}") from exc
    file = folder / "assets.json"
    try:
        rows = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise CensusError(f"source {src['id']}: the observation's rows could not be read "
                          f"({type(exc).__name__}: {exc})") from exc
    if not isinstance(rows, list) or not rows:
        raise CensusError(f"source {src['id']}: {file} holds no list of rows")
    for a in rows:
        if not isinstance(a, dict):
            said.lost("rows that are not in the form an observation writes, left out")
            continue
        product = tidy(a.get("software"))
        if not product:
            continue
        extra = a.get("extra")
        listed = extra.get("installed_on") if isinstance(extra, dict) else None
        members = [m for m in ([a["host"]] if a.get("host") else listed if isinstance(listed, list)
                               else []) if not unknown(m)]
        counted = a.get("hosts_count") or 0
        if isinstance(counted, bool) or not isinstance(counted, int):
            if not members:
                said.lost("rows naming software whose host count is not a number, left out")
                continue
            counted = 0
        if members and not a.get("host") and counted > len({tidy(m).casefold() for m in members}):
            said.lost("rows that count more hosts than they name, whose population is only the "
                      "hosts named")
        for member in members or [""]:
            yield Sighting(str(a.get("source") or "unnamed"), product, "hosts", tidy(a.get("version")),
                           member=tidy(member).casefold(), installs=0 if members else counted)
    said.finish(file)


#: The readers of one file, by the name a source gives.
READERS: dict[str, Callable[[Mapping[str, Any], Path, Said], Iterator[Sighting]]] = {
    "table": read_table,
    "cyclonedx": read_cyclonedx,
    "rvtools": read_rvtools,
    "vsphere-list": read_vsphere_list,
    "observation": read_observation,
}
#: The source read through the manifest's own ``vulnerabilities:`` block.
VULNERABILITIES = "vulnerabilities"
