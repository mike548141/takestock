"""A software census: every product and version the exports name, by the export that named it.

``takestock census <stem>.software-census.yaml`` reads the exports a manifest
names and writes the files the ``software_support`` reader takes
(:mod:`takestock.readers.software_support`), so that a release reaches the
configuration register with its vendor's support dates. The manifest, the files
and the columns are described in ``docs/SOFTWARE-CENSUS.md``.

**A row** is one source, unit, kind, publisher, product and version, with the
number of members (hosts, virtual machines, documents) it was seen on:

* **sources are never merged.** Two exports that spell one product differently
  give two rows. Which spellings are one release is the lifecycle table's to
  say, not a likeness between names;
* **a count carries its unit**, and counts in different units are never added;
* **an unknown version is named.** ``version_state`` is ``exact`` where the
  source gives a version, ``in-name`` where only the product's name holds one
  ("Widget OS 3"), and ``absent`` where there is none.

Text is compared in one form of Unicode, ignoring case and repeated spaces, and
is otherwise written as the source wrote it. A publisher loses its legal form
(*Inc.*, *Ltd*), and nothing else about it is changed.

**Nothing is written until every source has been read.** One that cannot be used
stops the build. What was left out of the others is printed, and written to the
gaps file on every build: a build that lost nothing leaves one with no rows.
"""

from __future__ import annotations

import csv
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from . import config, lifecycle, util
from .readers import _table
from .software_census_readers import (
    EXPORT_KEYS,
    KINDS,
    OBSERVED,
    READERS,
    TABLE_KEYS,
    VULNERABILITIES,
    CensusError,
    Said,
    Sighting,
    VulnerabilityExport,
    a_day,
    only,
    publisher,
    read_vulnerabilities,
    tidy,
    unknown,
    version_in_name,
)

#: How long before a source's own date a member may have been last seen and still count as recent.
RECENT = timedelta(days=90)
#: The kinds the support file lists even where no lifecycle line matches, so that a gap in the
#: lifecycle table is a row and not only a count.
UNMATCHED_KINDS = ("os", "hypervisor", "system", "platform-service")
#: How many versions a product's line in the products file lists.
VERSIONS_LISTED = 12

MANIFEST_KEYS = ("schema", "output", "products_output", "gaps_output", "sources", "manual", "support",
                 "vulnerabilities")
SUPPORT_KEYS = ("as_of", "output", "lifecycle", "aliases", "unmatched_kinds",
                "superseded_by_measurement", "declaration_notes")
VULNERABILITY_KEYS = (*EXPORT_KEYS, "as_of", "kev_url", "kev_extract", "products_output",
                      "kev_output", "gaps_output")
ALIAS_KEYS = ("source", "product", "version", "line")
SOURCE_KEYS = ("id", "reader", "path", "dated", "kinds")
MANUAL_KEYS = ("source", "dated", "kind", "vendor", "product", "version", "document", "unit")

CENSUS_COLUMNS = ("source", "source_date", "kind", "vendor", "product", "version", "version_state",
                  "population", "population_unit", "installs", "seen_within_90_days", "first_seen",
                  "last_seen", "declared_support_end", "source_lines")
PRODUCT_COLUMNS = ("product", "kind", "vendors", "sources", "largest_population",
                   "largest_population_unit", "distinct_versions", "version_absent", "versions")
SUPPORT_COLUMNS = ("source", "source_date", "kind", "vendor", "product", "version", "population",
                   "population_unit", "line", "matched_by", "band_at_source_date",
                   "condition_at_source_date", "as_of", "band_at_as_of", "condition_at_as_of",
                   "holds_until", "declared_support_end", "reason", "vendor_sources")
GAP_COLUMNS = ("source", "what", "said")

#: What a census file must hold to be graded again without its exports.
READS = {"census": _table.ReadSpec(
    "software census", _table.NO_LIMIT_KNOWN,
    needed=("source", "source_date", "kind", "vendor", "product", "version", "population",
            "population_unit", "declared_support_end"),
    may_be_blank=("source_date", "vendor", "version", "population", "population_unit",
                  "declared_support_end"),
    keys=("source", "kind", "product"), every_column=True)}

Record = dict[str, Any]


# ── the manifest ────────────────────────────────────────────────────────────

def load_manifest(path: Path) -> dict[str, Any]:
    """The manifest, with every key checked; what a source's own reader takes is checked by it."""
    manifest = config.load_yaml_strict(path)
    only(path.name, manifest, MANIFEST_KEYS)
    for key, allowed in (("support", SUPPORT_KEYS), ("vulnerabilities", VULNERABILITY_KEYS)):
        if manifest.get(key) is not None:
            only(key, manifest[key], allowed)
    return manifest


def output_path(manifest_path: Path, block: Mapping[str, Any], key: str, default: str = "") -> Path:
    """An output the manifest names, relative to it."""
    name = str(block.get(key) or default)
    if not name:
        raise CensusError(f"{manifest_path.name} names no `{key}:` to write")
    return manifest_path.parent / name


def gaps_name(output: str) -> str:
    """The gaps file's name where the manifest gives none: the output's, with ``-gaps``."""
    p = Path(output)
    return str(p.with_name(f"{p.stem}-gaps.csv"))


# ── building ────────────────────────────────────────────────────────────────

@dataclass
class Row:
    """One census row as it is counted."""

    source: str
    unit: str
    source_date: str
    kind: str
    vendor: str
    product: str
    version: str
    version_state: str
    members: set[str] = field(default_factory=set)
    installs: int = 0
    lines: int = 0
    first_seen: str = ""
    last_seen: str = ""
    recent: set[str] = field(default_factory=set)
    support_ends: set[str] = field(default_factory=set)


class _Rows:
    """Sightings folded into rows."""

    def __init__(self) -> None:
        self.held: dict[tuple[str, ...], Row] = {}

    def fold(self, sightings: Iterable[Sighting], source: str, dated: str, *,
             by_kind: bool = False) -> int:
        """Count each sighting into its row; how many there were."""
        horizon = (date.fromisoformat(dated) - RECENT).isoformat() if dated else ""
        n = 0
        for s in sightings:
            n += 1
            name, kind = (f"{source}:{s.kind}", OBSERVED) if by_kind else (source, s.kind)
            version = "" if unknown(s.version) else s.version
            key = (name, s.unit, kind, s.vendor.casefold(), s.product.casefold(), version.casefold())
            row = self.held.get(key)
            if row is None:
                state = "exact" if version else "in-name" if s.version_in_name else "absent"
                row = self.held[key] = Row(name, s.unit, dated, kind, s.vendor, s.product, version,
                                           state)
            row.lines += 1
            row.installs += s.installs
            if s.member:
                row.members.add(s.member)
                if horizon and s.last_seen >= horizon:
                    row.recent.add(s.member)
            row.first_seen = min(filter(None, (row.first_seen, s.first_seen)), default="")
            row.last_seen = max(row.last_seen, s.last_seen)
            if s.support_end:
                row.support_ends.add(s.support_end)
        return n


def build(manifest: Mapping[str, Any]) -> tuple[list[Row], list[Said]]:
    """Every source read and folded into rows, and what each of them did not give.

    Raises :class:`CensusError` for a source that cannot be used.
    """
    sources, manual = (manifest.get(k) or [] for k in ("sources", "manual"))
    if not isinstance(sources, list) or not isinstance(manual, list) or not sources + manual:
        raise CensusError("the manifest lists no `sources:` and no `manual:` rows, so there is "
                          "nothing to take a census of")
    rows, said, seen = _Rows(), [], set()
    for i, raw in enumerate(sources, 1):
        reader = str(raw.get("reader") or "") if isinstance(raw, Mapping) else ""
        if reader not in (*READERS, VULNERABILITIES):
            raise CensusError(f"source {i}: unknown reader {reader!r}; it can be "
                              f"{', '.join(sorted((*READERS, VULNERABILITIES)))}")
        src = only(f"source {i}", raw, (*SOURCE_KEYS, *(TABLE_KEYS if reader == "table" else ())))
        name = tidy(src.get("id"))
        if not name or name in seen:
            raise CensusError(f"source {i} needs an `id:` of its own" + (f", and {name} is taken"
                                                                       if name else ""))
        seen.add(name)
        said.append(_read(src, name, reader, manifest, rows))
    for i, raw in enumerate(manual, 1):
        _hand_read(f"manual row {i}", raw, seen, rows)
    return sorted(rows.held.values(), key=lambda r: (
        r.source, r.kind, r.product.casefold(), -len(r.members), r.version.casefold(), r.unit)), said


def _read(src: Mapping[str, Any], name: str, reader: str, manifest: Mapping[str, Any],
          rows: _Rows) -> Said:
    kinds = src.get("kinds")
    if kinds is not None and (not isinstance(kinds, list) or not kinds or set(kinds) - set(KINDS)):
        raise CensusError(f"source {name}: kinds must be a list from {', '.join(KINDS)}")
    said = Said(name)
    found: Iterator[Sighting]
    dated = a_day(f"source {name}: dated", src["dated"]) if src.get("dated") else ""
    if reader == VULNERABILITIES:
        if src.get("path"):
            raise CensusError(f"source {name}: the export is named once, in the manifest's "
                              "`vulnerabilities:` block, so give no `path:` here")
        export = VulnerabilityExport(manifest.get("vulnerabilities") or {})
        found, dated = read_vulnerabilities(src, export, said), dated or export.dated
    else:
        if not src.get("path"):
            raise CensusError(f"source {name} needs a `path:`")
        path = config.inbox_path(str(src["path"]))
        if reader != "observation" and not path.is_file():
            raise CensusError(f"source {name}: {src['path']} was named and not found")
        found = READERS[reader](src, path, said)
    if kinds is not None:
        found = (s for s in found if s.kind in kinds)
    if not rows.fold(found, name, dated, by_kind=reader == "observation"):
        said.gap("it was read, and nothing in it is in the census")
    return said


def as_text(where: str, value: object) -> str:
    """A version the manifest gives. Unquoted, YAML reads ``9.10`` as the number 9.1."""
    if value is not None and not isinstance(value, str):
        raise CensusError(f"{where}: put the version in quotation marks. Without them it was read as "
                          f"{value}, and not as text, which can differ from what was written")
    return tidy(value)


def _hand_read(where: str, raw: object, taken: set[str], rows: _Rows) -> None:
    """One product a person read out of a document that is not an inventory."""
    m = only(where, raw, MANUAL_KEYS)
    lacks = [k for k in ("source", "kind", "product", "document") if not tidy(m.get(k))]
    if lacks:
        raise CensusError(f"{where} needs {', '.join(f'`{k}:`' for k in lacks)}")
    kind, source, product = (tidy(m.get(k)) for k in ("kind", "source", "product"))
    version = as_text(where, m.get("version"))
    if kind not in KINDS:
        raise CensusError(f"{where}: kind must be one of {', '.join(KINDS)}, not {kind!r}")
    if source in taken:
        raise CensusError(f"{where}: {source} is the id of a source, so give this another name")
    rows.fold([Sighting(kind, product, tidy(m.get("unit")) or "documents", version,
                        publisher(m.get("vendor")), tidy(m["document"]).casefold(),
                        version_in_name=version_in_name(kind, product, version))],
              source, a_day(f"{where}: dated", m["dated"]) if m.get("dated") else "")


# ── what is written ─────────────────────────────────────────────────────────

def census_records(rows: Iterable[Row]) -> list[Record]:
    """The census file's rows."""
    return [{
        "source": r.source, "source_date": r.source_date, "kind": r.kind, "vendor": r.vendor,
        "product": r.product, "version": r.version, "version_state": r.version_state,
        "population": len(r.members) or "", "population_unit": r.unit if r.members else "",
        "installs": r.installs or "",
        # With no date for the source, nothing says how recent a sighting is.
        "seen_within_90_days": len(r.recent) if r.last_seen and r.source_date else "",
        "first_seen": r.first_seen, "last_seen": r.last_seen,
        "declared_support_end": "; ".join(sorted(r.support_ends)), "source_lines": r.lines,
    } for r in rows]


class _Count:
    """Members and installs by source and unit, so that no two units meet in one number."""

    def __init__(self) -> None:
        self._members: dict[tuple[str, str], set[str]] = {}
        self._installs: dict[tuple[str, str], int] = {}

    def add(self, r: Row) -> None:
        if r.members:
            self._members.setdefault((r.source, r.unit), set()).update(r.members)
        if r.installs:
            at = (r.source, "installs")
            self._installs[at] = self._installs.get(at, 0) + r.installs

    def each(self) -> dict[tuple[str, str], int]:
        return {**self._installs, **{at: len(m) for at, m in self._members.items()}}

    def largest(self, *, members_only: bool = False) -> tuple[int, str]:
        """The largest count any one source gives, and its unit; (0, "") when none gives one."""
        found = {at: len(m) for at, m in self._members.items()} if members_only else self.each()
        at = max(found, key=lambda a: (found[a], a), default=None)
        return (found[at], at[1]) if at else (0, "")


def product_records(rows: Iterable[Row]) -> list[Record]:
    """One line per kind and product as spelled, with each source's own count beside the others'.

    A member seen with two versions counts once in its source, and one seen with a version
    under two publishers' names counts once for that version. No count is a sum across
    sources: ``largest_population``, and the count beside each version, is the largest that
    any one source gives.
    """
    products: dict[tuple[str, str], list[Row]] = {}
    for r in rows:
        products.setdefault((r.kind, r.product.casefold()), []).append(r)
    out: list[Record] = []
    for held in products.values():
        whole = _Count()
        versions: dict[str, tuple[str, _Count]] = {}
        for r in held:
            whole.add(r)
            versions.setdefault(r.version.casefold(), (r.version, _Count()))[1].add(r)
        largest, unit = whole.largest(members_only=True)
        absent = versions.pop("", ("", _Count()))[1].largest()
        top = sorted(((v, *c.largest()) for v, c in versions.values()), key=lambda t: (-t[1], t[0]))
        out.append({
            "product": held[0].product, "kind": held[0].kind,
            "vendors": "; ".join(sorted({r.vendor for r in held if r.vendor})),
            "sources": "; ".join(f"{s}={n} {u}" for (s, u), n in sorted(whole.each().items())),
            "largest_population": largest or "", "largest_population_unit": unit,
            "distinct_versions": len(versions),
            "version_absent": f"{absent[0]} {absent[1]}" if absent[0] else "",
            "versions": "; ".join(f"{v}={n} {u}" for v, n, u in top[:VERSIONS_LISTED])
            + (f"; +{len(top) - VERSIONS_LISTED} more" if len(top) > VERSIONS_LISTED else ""),
        })
    return sorted(out, key=lambda d: (-int(d["largest_population"] or 0), d["kind"],
                                      d["product"].casefold()))


def _aliases(block: Mapping[str, Any], records: Iterable[Record], said: Said) -> list[Mapping[str, Any]]:
    """The manifest's aliases, each checked; one that no census row is spelled as is said."""
    raw = block.get("aliases") or []
    if not isinstance(raw, list):
        raise CensusError("support: aliases must be a list")
    spelled = {(r["source"], tidy(r["product"]).casefold(), tidy(r["version"]).casefold())
               for r in records}
    for i, a in enumerate(raw, 1):
        where = f"support: alias {i}"
        only(where, a, ALIAS_KEYS)
        if lacks := [k for k in ("source", "product", "line") if not tidy(a.get(k))]:
            raise CensusError(f"{where} needs {', '.join(f'`{k}:`' for k in lacks)}")
        version = as_text(where, a.get("version"))
        if (str(a["source"]), tidy(a["product"]).casefold(), version.casefold()) not in spelled:
            spelling = f"{tidy(a['product'])} {version}".strip()
            said.gap(f"{where} matches no census row, so it gives no support date: {spelling}, from "
                     f"{a['source']}")
    return raw


def support_records(records: list[Record], block: Mapping[str, Any],
                    said: Said) -> tuple[list[Record], dict]:
    """Each census row that a vendor lifecycle line covers, graded on its own date and on ``as_of``."""
    dataset = config.load_software_lifecycle()
    if named := block.get("lifecycle"):
        dataset = config.load_yaml_strict(config.inbox_path(str(named)))
    if not dataset.get("lines"):
        raise CensusError(f"the lifecycle table {named or 'software-lifecycle.yaml'} has no `lines:`, "
                          "so no row could be graded")
    return lifecycle.derive_census_support(
        records, dataset, a_day("support: as_of", block.get("as_of")),
        [dict(a) for a in _aliases(block, records, said)],
        report_unmatched_kinds=block.get("unmatched_kinds") or UNMATCHED_KINDS)


def gap_records(said: Iterable[Said]) -> list[Record]:
    """The gaps file's rows: ``what`` is ``gap`` for something lost, ``note`` for a count left out
    by rule."""
    return [{"source": s.source, "what": what, "said": text} for s in said for what, text in s.lines]


#: A file to write: its path, its columns and its rows.
Table = tuple[Path, Sequence[str], Sequence[Mapping[str, Any]]]


def check_tables(tables: Sequence[Table]) -> None:
    """Refuse tables that must not be written, before any file is touched.

    A cell shaped like a credential stops the write, since a census is a file people
    keep and share. The message names the row and never repeats the cell.
    """
    paths = [p for p, _, _ in tables]
    if len({p.resolve() for p in paths}) < len(paths):
        raise CensusError("the manifest gives two outputs one name: "
                          + ", ".join(sorted(p.name for p in paths)))
    for path, columns, records in tables:
        if path.suffix.lower() != ".csv":
            raise CensusError(f"{path.name} is to hold a CSV file, so its name must end .csv")
        for n, r in enumerate(records, 2):
            for c in columns:
                if util.CREDENTIAL_SHAPES.search(str(r.get(c, ""))):
                    raise CensusError(f"row {n} of {path.name} would hold, under {c}, something "
                                      "shaped like a credential; nothing was written. Find it in "
                                      "the export, and treat it as a finding")


def write_tables(tables: Sequence[Table]) -> list[Path]:
    """Write each table as a CSV file, once every one of them has been checked."""
    check_tables(tables)
    for path, columns, records in tables:
        path.parent.mkdir(parents=True, exist_ok=True)
        with util.fresh_file(path).open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, columns, restval="", lineterminator="\n")
            w.writeheader()
            w.writerows(records)
    return [path for path, _, _ in tables]


@dataclass
class Result:
    """What a build wrote, a sentence of what it counted, and what it could not read."""

    paths: list[Path]
    counted: str
    said: list[Said]


def run(manifest_path: Path, *, grade_only: bool = False) -> Result:
    """Build the census a manifest describes and write its files."""
    manifest = load_manifest(manifest_path)
    census, support = output_path(manifest_path, manifest, "output"), manifest.get("support")
    tables: list[Table] = []
    said: list[Said] = []
    if grade_only:
        if not support:
            raise CensusError(f"{manifest_path.name} has no `support:` block, so there is nothing "
                              "to grade")
        reading = _table.read_checked(census, READS["census"])
        # Grading part of a census would drop the rest of it from the support file.
        lost = reading.problem or "; ".join(map(str, reading.gaps()))
        if lost:
            raise CensusError(f"the census was not graded again: {lost}")
        records: list[Record] = list(reading.rows)
    else:
        rows, said = build(manifest)
        records = census_records(rows)
        tables.append((census, CENSUS_COLUMNS, records))
        if manifest.get("products_output"):
            tables.append((output_path(manifest_path, manifest, "products_output"), PRODUCT_COLUMNS,
                           product_records(rows)))
    counted = f"{len(records):,} census row{'' if len(records) == 1 else 's'}"
    if support:
        said.append(Said("support"))
        graded, counts = support_records(records, support, said[-1])
        tables.append((output_path(manifest_path, support, "output"), SUPPORT_COLUMNS, graded))
        counted += (f"; support: {counts['matched']:,} matched a lifecycle line, "
                    f"{counts['ambiguous']:,} matched more than one, {counts['unmatched']:,} none")
    if not grade_only:
        # Grading again reads no export, so it leaves the build's own record of them alone.
        tables.append((output_path(manifest_path, manifest, "gaps_output",
                                   gaps_name(str(manifest["output"]))), GAP_COLUMNS, gap_records(said)))
    return Result(write_tables(tables), counted, said)
