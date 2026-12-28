"""Known vulnerabilities per product and version, joined to CISA's catalogue of exploited ones.

``takestock vulnerabilities <stem>.software-census.yaml`` reads two things the
manifest's ``vulnerabilities:`` block names, and writes the two files the
``software_support`` reader takes (``docs/SOFTWARE-CENSUS.md``):

* **a vulnerability export**, one row per machine and defect, read a row at a
  time because such files are large;
* **an extract of the catalogue** of Known Exploited Vulnerabilities, which the
  United States Cybersecurity and Infrastructure Security Agency publishes as one
  JSON file. ``--catalogue`` cuts a downloaded copy down to the identifiers the
  export names and records which copy it was: its version, release time, count
  and SHA-256, and the day it was downloaded. The join reads the extract, so
  running it again gives the same answer and fetches nothing.

**The join is on the identifier alone.** A product and an identifier come from
one row of the export, so no attribution is made here that the export did not
make. The catalogue's own vendor and product are carried beside the export's and
never matched on. Where the two differ, that is a fact about the export's data:
it can name the product a flawed component is part of, or be wrong, and nothing
here tells those apart.

**What is not known is not written as no.** A flag the export writes in a word
this does not know is *not read*, and a defect whose exploit status no setting
explains has a blank count, not a zero. An extract made for other identifiers
than the export now names is said to be so, since a new one could be in the
catalogue and not in the extract.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import util
from .readers import _table, falcon_vulnerabilities
from .readers.software_support import NO_DATE
from .software_census import (
    GAP_COLUMNS,
    Result,
    Table,
    check_tables,
    gap_records,
    gaps_name,
    load_manifest,
    output_path,
    write_tables,
)
from .software_census_readers import (
    CensusError,
    Said,
    VulnerabilityExport,
    a_day,
    day,
    stated_versions,
    tidy,
    unknown,
)

#: Where the catalogue is published.
CATALOGUE_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
#: What the extract keeps of each entry.
CATALOGUE_FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "dueDate",
                    "knownRansomwareCampaignUse")
NOT_READ = "not read"
SEVERITIES = falcon_vulnerabilities.SEVERITY_ORDER
#: Severity words that say none was given.
NO_SEVERITY = ("NONE", "UNKNOWN")
_IS_SCORE = falcon_vulnerabilities.READS["vulnerabilities"].forms["score"]

PRODUCT_COLUMNS = ("product", "version", "hosts_open", "cves_open", "worst_severity", "max_score",
                   "cves_labelled_exploited", "kev_listed_cves", "kev_detail")
KEV_COLUMNS = ("cve", "catalogue_listed", "catalogue_vendor", "catalogue_product", "catalogue_name",
               "catalogue_date_added", "catalogue_due_date", "known_ransomware_use",
               "export_flags_kev", "export_due_date", "sources_agree", "export_products",
               "hosts_open", "hosts_closed", "severity", "max_score", "exploit_status_label",
               "past_due_on_export_date", "past_due_on_as_of", "as_of")

Record = dict[str, Any]
Catalogue = Mapping[str, Mapping[str, Any]]


# ── the export ──────────────────────────────────────────────────────────────

@dataclass
class _Worst:
    severity: str = ""
    score: float | None = None

    def see(self, severity: str, score: float | None) -> None:
        if severity in SEVERITIES:
            self.severity = falcon_vulnerabilities.worst(self.severity, severity)
        if score is not None:
            self.score = score if self.score is None else max(self.score, score)


@dataclass
class Defect:
    """One identifier, across every row of the export that names it."""

    open: set[str] = field(default_factory=set)
    closed: set[str] = field(default_factory=set)
    #: The products it was found in, in every spelling the export uses.
    products: set[str] = field(default_factory=set)
    worst: _Worst = field(default_factory=_Worst)
    label: str = ""
    #: What the export's own catalogue flag said: ``yes``, ``no`` or :data:`NOT_READ`.
    flags: set[str] = field(default_factory=set)
    due: set[str] = field(default_factory=set)

    @property
    def flag(self) -> str:
        # One row that could not be read leaves the rest short of a no.
        return next((f for f in ("yes", NOT_READ) if f in self.flags), "no")


@dataclass
class Affected:
    """One product and version, across the open rows that name it, in the first spelling met."""

    product: str
    version: str
    hosts: set[str] = field(default_factory=set)
    defects: set[str] = field(default_factory=set)
    in_use: set[str] = field(default_factory=set)
    worst: _Worst = field(default_factory=_Worst)


def _spec(export: VulnerabilityExport) -> _table.ReadSpec:
    words = (*SEVERITIES, *NO_SEVERITY)
    return _table.ReadSpec(
        "vulnerability export", _table.NO_LIMIT_KNOWN,
        needed=("machine", "status", "cve", "product", "kev"),
        # A defect can be attributed to no product, or be outside the catalogue and not flagged.
        may_be_blank=("product", "kev"), keys=("machine", "status", "cve"), dates=("kev_due",),
        forms={"status": export.known_status, "score": _IS_SCORE, "severity": lambda t: t.upper() in words,
               "kev": lambda t: t.casefold() in export.kev},
        optional={"versions": "No product found through a defect has a version.",
                  "severity": "No defect has a severity.", "score": "No defect has a score.",
                  "exploit": "Which defects have an exploit in use is not known.",
                  "kev_due": "The export's own due dates are not compared with the catalogue's."})


#: A CVE number, however its three parts are joined.
_CVE = re.compile(r"(?<![A-Z0-9])CVE[\s_:-]*((?:19|20)\d{2})[\s_-]+(\d{4,})")
#: Its year and serial alone, which another numbering could also be.
_BARE_CVE = re.compile(r"(?<![A-Z0-9-])(?:19|20)\d{2}[\s_-]+\d{4,}(?!\d)")
#: The characters that print as a hyphen, for one.
_HYPHENS = str.maketrans(dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-"))
#: How many identifiers a gap names.
IDENTIFIERS_NAMED = 5


def _identifiers(cell: str, said: Said) -> list[str]:
    """The identifiers in a cell, which some exports fill with several.

    A CVE number joined another way (``CVE_2099_1234``) is put in the catalogue's form. Any
    other text is kept as written, and cannot be found in the catalogue: that is a gap where it
    looks like a CVE number, and otherwise a note, since the catalogue lists nothing else.
    """
    text = tidy(cell).translate(_HYPHENS).upper()
    found = list(dict.fromkeys(f"CVE-{year}-{serial}" for year, serial in _CVE.findall(text)))
    if not found:
        if "CVE" in text or _BARE_CVE.search(text):
            said.lost("rows whose identifier looks like a CVE number and is not in a form that can be "
                      "read as one, so a defect the catalogue lists can read as not listed")
        else:
            said.set_aside("rows whose identifier is not a CVE number, which the catalogue cannot list")
        return [text]
    if re.sub(r"[\s,;|/&+]|\bAND\b", "", _CVE.sub(" ", text)):
        said.lost("cells holding more than CVE numbers, of which only those were read")
    return found


def _score(text: str) -> float | None:
    return float(text) if _IS_SCORE(text) else None


def scan(export: VulnerabilityExport,
         said: Said) -> tuple[dict[tuple[str, str], Affected], dict[str, Defect]]:
    """One pass over the export: what is open per product and version, and each identifier."""
    products: dict[tuple[str, str], Affected] = {}
    defects: dict[str, Defect] = {}
    for r in export.rows(_spec(export), said):
        host, status = tidy(r["machine"]).casefold(), r["status"].casefold()
        if unknown(host):
            said.lost("rows whose machine is a word for unknown, left out")
            continue
        cves = _identifiers(r["cve"], said)
        product = "" if unknown(r["product"]) else tidy(r["product"])
        severity, score, label = r["severity"].upper(), _score(r["score"]), tidy(r["exploit"])
        for cve in cves:
            d = defects.setdefault(cve, Defect())
            d.flags.add(export.kev.get(r["kev"].casefold(), NOT_READ) if r["kev"] else "no")
            d.worst.see(severity, score)
            d.label = d.label or label
            if product:
                d.products.add(product)
            if due := day(r["kev_due"]):
                d.due.add(due)
            if status in export.closed:
                d.closed.add(host)
            if status in export.open:
                d.open.add(host)
        if status not in export.open:
            continue
        if not product:
            said.lost("open rows that name no product, whose defect is in no product's count")
            continue
        for version in stated_versions(product, r["versions"]):
            # Spellings that differ only by case are one, as the register's reader takes them.
            p = products.setdefault((product.casefold(), version.casefold()), Affected(product, version))
            p.hosts.add(host)
            p.defects.update(cves)
            p.worst.see(severity, score)
            if export.in_use and label.casefold().startswith(export.in_use):
                p.in_use.update(cves)
    return products, defects


# ── the catalogue ───────────────────────────────────────────────────────────

def _digest(identifiers: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(identifiers)).encode()).hexdigest()


def extract(copy: Path, identifiers: Iterable[str], url: str, downloaded: str) -> Record:
    """A downloaded catalogue cut down to ``identifiers``, with which copy it was."""
    raw, wanted = copy.read_bytes(), set(identifiers)
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise CensusError(f"the catalogue {copy.name} could not be read as JSON "
                          f"({type(exc).__name__}: {exc})") from exc
    entries = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(entries, list) or not entries or not all(
            isinstance(e, dict) and e.get("cveID") for e in entries):
        raise CensusError(f"the catalogue {copy.name} was not used: it has no list of "
                          "`vulnerabilities` that each have a `cveID`")
    if doc.get("count") not in (None, len(entries)):
        raise CensusError(f"the catalogue {copy.name} was not used: it says it holds "
                          f"{doc['count']} entries, and it holds {len(entries):,}")
    kept = sorted(({k: e.get(k) for k in CATALOGUE_FIELDS} for e in entries
                   if str(e["cveID"]).upper() in wanted), key=lambda e: str(e["cveID"]))
    return {"source_url": url, "downloaded": downloaded,
            "copy_sha256": hashlib.sha256(raw).hexdigest(),
            "catalogVersion": doc.get("catalogVersion"), "dateReleased": doc.get("dateReleased"),
            "copy_count": len(entries), "matched_count": len(kept),
            "identifiers_count": len(wanted), "identifiers_sha256": _digest(wanted),
            "vulnerabilities": kept}


def load_extract(path: Path) -> Any:
    """An extract made earlier."""
    if not path.is_file():
        raise CensusError(f"{path.name} was not found: download the catalogue, and make the extract "
                          "with --catalogue")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise CensusError(f"{path.name} is not an extract this can read "
                          f"({type(exc).__name__}: {exc})") from exc


def entries_of(doc: Any, path: Path, identifiers: Iterable[str], as_of: str,
               said: Said) -> dict[str, Mapping[str, Any]]:
    """The extract's entries by identifier, saying what about it can make a listing missing.

    That is when it was made for other identifiers than the export's, or from a copy older
    than ``as_of``, or when an entry lacks a date.
    """
    try:
        entries = {str(e["cveID"]).upper(): e for e in doc["vulnerabilities"]}
        if not all(isinstance(e, dict) for e in entries.values()):
            raise TypeError("an entry is not an object")
    except (KeyError, TypeError, AttributeError) as exc:
        raise CensusError(f"{path.name} is not an extract this can read "
                          f"({type(exc).__name__}: {exc})") from exc
    if doc.get("matched_count") != len(entries):
        raise CensusError(f"{path.name} says it holds {doc.get('matched_count')} entries, and it "
                          f"holds {len(entries):,}: make it again with --catalogue")
    if doc.get("identifiers_sha256") != _digest(identifiers):
        said.gap(f"the catalogue extract {path.name} "
                 + ("was made for other identifiers than the export now names"
                    if doc.get("identifiers_sha256") else
                    "does not say which identifiers it was made for")
                 + ", so a catalogued defect can be missing from it and read as not listed. Make it "
                   "again with --catalogue")
    copied = day(doc.get("downloaded")) or day(doc.get("dateReleased"))
    if copied < as_of:
        said.gap(f"the catalogue in {path.name} was downloaded on {copied or 'no stated day'}, before "
                 f"{as_of}, so a defect listed between the two reads as not listed")
    undated = sorted(c for c, e in entries.items() if not (day(e.get("dateAdded")) and day(e.get("dueDate"))))
    if undated:
        more = len(undated) - IDENTIFIERS_NAMED
        named = ", ".join(undated[:IDENTIFIERS_NAMED]) + (f" and {more:,} more" if more > 0 else "")
        said.gap(f"the catalogue gives {named} no date added or no due date that can be "
                 "read, so whether the due date has passed is not known")
    return entries


# ── the join ────────────────────────────────────────────────────────────────

def product_records(products: Mapping[tuple[str, str], Affected], catalogue: Catalogue,
                    *, exploit_known: bool) -> list[Record]:
    """One row per product and version as the export writes them: what is open against each."""
    out = []
    for p in products.values():
        listed = sorted(p.defects & set(catalogue))
        out.append({
            "product": p.product, "version": p.version, "hosts_open": len(p.hosts),
            "cves_open": len(p.defects), "worst_severity": p.worst.severity,
            "max_score": "" if p.worst.score is None else p.worst.score,
            "cves_labelled_exploited": len(p.in_use) if exploit_known else "",
            "kev_listed_cves": len(listed),
            "kev_detail": "; ".join(
                f"{c} (added {day(catalogue[c].get('dateAdded')) or NO_DATE}, "
                f"due {day(catalogue[c].get('dueDate')) or NO_DATE})" for c in listed)})
    return sorted(out, key=lambda d: (-d["kev_listed_cves"], -d["hosts_open"],
                                      d["product"].casefold(), d["version"]))


def _agreement(entry: Mapping[str, Any] | None, d: Defect, due: str) -> str:
    """Whether the export's own copy of the catalogue says what the catalogue does."""
    if d.flag == NOT_READ:
        return "not compared: the export's flag was not read"
    differ = []
    if (entry is not None) != (d.flag == "yes"):
        differ.append("the export flags it and the extract does not list it" if entry is None else
                      "the catalogue lists it and the export does not flag it")
    if entry is not None and d.due and d.due != {due}:
        differ.append(f"due dates differ: catalogue {due or 'none'}, export {'/'.join(sorted(d.due))}")
    return "no: " + "; ".join(differ) if differ else "yes"


def kev_records(defects: Mapping[str, Defect], catalogue: Catalogue, dated: str,
                as_of: str) -> list[Record]:
    """Every identifier in the export that the catalogue lists or the export flags, open or not,
    with what each of the two says of it side by side."""
    out = []
    for cve, d in defects.items():
        entry = catalogue.get(cve)
        if entry is None and d.flag != "yes":
            continue
        e = entry or {}
        catalogue_due = day(e.get("dueDate"))
        due = catalogue_due or min(d.due, default="")

        def past(on: str, due: str = due, still_open: bool = bool(d.open)) -> str:
            return ("yes" if on > due else "no") if due and still_open else ""

        out.append({
            "cve": cve, "catalogue_listed": "no" if entry is None else "yes",
            "catalogue_vendor": e.get("vendorProject"), "catalogue_product": e.get("product"),
            "catalogue_name": e.get("vulnerabilityName"), "catalogue_date_added": e.get("dateAdded"),
            "catalogue_due_date": e.get("dueDate"),
            "known_ransomware_use": e.get("knownRansomwareCampaignUse"),
            "export_flags_kev": d.flag, "export_due_date": "/".join(sorted(d.due)),
            "sources_agree": _agreement(entry, d, catalogue_due),
            "export_products": "; ".join(sorted(d.products)), "hosts_open": len(d.open),
            "hosts_closed": len(d.closed - d.open), "severity": d.worst.severity,
            "max_score": "" if d.worst.score is None else d.worst.score,
            "exploit_status_label": d.label, "past_due_on_export_date": past(dated),
            "past_due_on_as_of": past(as_of), "as_of": as_of})
    return sorted(out, key=lambda r: (-r["hosts_open"], r["cve"]))


def run(manifest_path: Path, *, catalogue: Path | None = None, downloaded: str = "") -> Result:
    """Join the export a manifest names to its catalogue extract, and write the two files.

    With ``catalogue``, a downloaded copy, the extract is made from it first;
    ``downloaded`` is the day it was.
    """
    block = load_manifest(manifest_path).get("vulnerabilities")
    if not block:
        raise CensusError(f"{manifest_path.name} has no `vulnerabilities:` block")
    export, as_of = VulnerabilityExport(block), a_day("vulnerabilities: as_of", block.get("as_of"))
    extract_path = output_path(manifest_path, block, "kev_extract")
    if extract_path.suffix.lower() != ".json":
        raise CensusError(f"{extract_path.name} is to hold JSON, so its name must end .json")
    made_on = a_day("--downloaded", downloaded) if catalogue else ""
    said = Said("vulnerabilities")
    products, defects = scan(export, said)
    doc = (extract(catalogue, defects, str(block.get("kev_url") or CATALOGUE_URL), made_on)
           if catalogue else load_extract(extract_path))
    listed = entries_of(doc, extract_path, defects, as_of, said)
    if not export.in_use:
        said.note("no `exploit_in_use:` says which exploit statuses mean an exploit is in use, so "
                  "cves_labelled_exploited is blank")
    first = str(block.get("products_output") or "")
    tables: list[Table] = [
        (output_path(manifest_path, block, "products_output"), PRODUCT_COLUMNS,
         product_records(products, listed, exploit_known=bool(export.in_use))),
        (output_path(manifest_path, block, "kev_output"), KEV_COLUMNS,
         kev_records(defects, listed, export.dated, as_of)),
        (output_path(manifest_path, block, "gaps_output", gaps_name(first)), GAP_COLUMNS,
         gap_records([said]))]
    check_tables(tables)
    made: list[Path] = []
    if catalogue:
        extract_path.parent.mkdir(parents=True, exist_ok=True)
        util.fresh_file(extract_path).write_text(
            json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        made.append(extract_path)
    counted = (f"{len(defects):,} identifiers, {len(products):,} products and versions with one open, "
               f"{len(listed):,} identifiers in the catalogue")
    return Result(made + write_tables(tables), counted, [said])
