"""Compare two observations: what was added, what went, and what kind of change the rest was.

Two observations of one target are compared component by component through
their CycloneDX inventories (``bom.cdx.json``), matched on each component's
``bom-ref``. The comparison answers four questions, in the order a reader
needs them:

1. **Can the comparison be trusted?** Either observation may be degraded (a
   collector failed while it ran), and a collector that produced assets in
   the earlier run may have produced none, or recorded a failure, in the
   later one. In each case an asset missing from the later run may simply not
   have been looked for, so the comparison says so before anything else.
   Removals attributable to such a collector are listed apart from the other
   removals (:func:`coverage_lost`).
2. **What was added and what was removed?**
3. **What changed, and of which kind?** A grade that moves is not by itself
   evidence that the estate moved. Each changed asset carries one kind
   (:func:`change_kind`): an instrument that started or stopped reading the
   asset, a grade that worsened or improved under the same instrument, a
   grade the baseline gained or lost the ability to give, a change between
   carrying cryptography and not, or a change only in findings, readings or
   the standards reading.
4. **Did anything get worse?** :func:`regressions` lists the changes that
   are adverse, and :func:`exit_code` turns the comparison into the command
   line's exit code.

The structured comparison is a plain dict (:func:`compare`), so it can be
written as JSON. :func:`render_markdown` writes it as Markdown (the
``changes.md`` file ``takestock diff`` writes), and
:func:`render_what_changed` writes a short summary of it (``what-changed.md``)
from the projection :func:`trend` makes. Every sentence either writes comes
from a :class:`Wording`, so a caller can say it in its own words; the
default is plain.

Reading is separate from comparing. :func:`read_side` reads one takestock
observation; a tool whose observations are laid out differently builds a
:class:`Side` with :func:`side_from_bom` and its own metadata, and
:func:`index_components` reads properties under any namespaces it is given.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import obsarchive
from .exits import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS
from .model import (
    GRADED_VERDICTS,
    NA_VERDICT,
    PROPERTY_NAMESPACE,
    VERDICT_ORDER,
    is_informational_flag,
)
from .util import fresh_file

#: The CycloneDX inventory an observation is compared by; written last, so its
#: presence marks a finished run.
BOM_FILE = "bom.cdx.json"
#: The observation's summary, which holds its run record.
SUMMARY_FILE = "summary.json"
#: The Markdown comparison ``takestock diff`` writes into the later observation.
CHANGES_FILE = "changes.md"
#: The short summary :func:`write_what_changed` writes.
WHAT_CHANGED_FILE = "what-changed.md"

#: The ``source_class`` of a row no instrument read.
UNMEASURED_SOURCE_CLASS = "unknown"

#: Every kind of change, in the order a reader is shown them: the two that are
#: about what was measured rather than about the estate, then the adverse
#: ones, then the favourable ones, then the change of question, then detail.
CHANGE_KINDS: tuple[str, ...] = (
    "measurement-lost",
    "measurement-gained",
    "worsened",
    "grade-lost",
    "improved",
    "grade-gained",
    "reclassified",
    "detail-changed",
)
#: The kinds where an instrument started or stopped reading the asset.
MEASUREMENT_KINDS: tuple[str, ...] = ("measurement-lost", "measurement-gained")

#: Why a collector's coverage is counted as lost.
REASON_FAILED = "collector failed in this run"
REASON_SILENT = "collector produced nothing"

#: The fields of one component that the comparison reads, as named in the
#: properties (without the namespace), and the value each takes when absent.
_FIELDS: tuple[tuple[str, str], ...] = (
    ("verdict", "?"),
    ("flags", ""),
    ("source", ""),
    ("source_class", ""),
    ("source_name", ""),
    ("standards_verdict", ""),
    ("standards_requirement", ""),
)


# ── reading ──────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Side:
    """One observation as the comparison reads it.

    ``components`` maps each ``bom-ref`` to the component's comparison view
    (:func:`index_components`). ``meta`` is the run record: ``timestamp``,
    ``degraded`` (a collector failed while it ran) and ``failed_collectors``
    (a list, or a comma-separated string). ``collisions`` counts components
    that shared a ``bom-ref`` with an earlier one and replaced it.
    """

    components: dict[str, dict]
    meta: dict
    collisions: int = 0


def index_components(components: Iterable[Mapping[str, Any]],
                     namespaces: Iterable[str] = (PROPERTY_NAMESPACE,)
                     ) -> tuple[dict[str, dict], int]:
    """``bom-ref`` -> comparison view of each component, and the number of collisions.

    The view holds the component's name and, from its properties, its
    verdict, flags (a list), source, source class, source name and standards
    reading. A property is read when its namespace (the part before the first
    colon) is one of ``namespaces``; when two such properties name the same
    field, the later one wins. A component whose ``bom-ref`` was already seen
    replaces the earlier one and is counted, so a caller can say that the
    comparison covered fewer components than the inventory holds.
    """
    spaces = set(namespaces)
    out: dict[str, dict] = {}
    collisions = 0
    for c in components:
        props: dict[str, str] = {}
        for p in c.get("properties", []):
            space, sep, name = str(p["name"]).partition(":")
            if sep and space in spaces:
                props[name] = p["value"]
        view: dict[str, Any] = {"name": c["name"]}
        for name, absent in _FIELDS:
            view[name] = props.get(name, absent)
        view["flags"] = [f for f in view["flags"].split(",") if f]
        if c["bom-ref"] in out:
            collisions += 1
        out[c["bom-ref"]] = view
    return out, collisions


def side_from_bom(bom: Mapping[str, Any], meta: Mapping[str, Any],
                  namespaces: Iterable[str] = (PROPERTY_NAMESPACE,)) -> Side:
    """A :class:`Side` from a CycloneDX inventory (a dict) and a run record."""
    components, collisions = index_components(bom.get("components", []), namespaces)
    return Side(components, dict(meta), collisions)


def _read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_meta(obs: Path) -> dict:
    """The run record of a takestock observation directory.

    ``timestamp`` is the observation's stamp, ``degraded`` is true when any
    collector failed, and ``failed_collectors`` lists them. Raises
    ``OSError`` when the inventory or summary is missing (a run that did not
    finish) and ``ValueError`` when the summary is unreadable or has no run
    record.
    """
    obs = Path(obs)
    if not (obs / BOM_FILE).is_file():
        raise FileNotFoundError(f"{obs / BOM_FILE} not found: the run did not finish")
    summary = _read_json(obs / SUMMARY_FILE)
    record = summary.get("observation") if isinstance(summary, dict) else None
    if not isinstance(record, dict):
        raise ValueError(f"{obs / SUMMARY_FILE} has no `observation` record")
    failed = record.get("failed_collectors") or []
    return {
        "timestamp": str(record.get("stamp") or ""),
        "degraded": bool(summary.get("collector_failures")),
        "failed_collectors": list(failed) if not isinstance(failed, str) else failed,
    }


def read_side(obs: Path) -> Side:
    """One takestock observation directory, read for comparison."""
    obs = Path(obs)
    meta = read_meta(obs)
    return side_from_bom(_read_json(obs / BOM_FILE), meta)


# ── comparing ────────────────────────────────────────────────────────────────

def _sources(index: Mapping[str, Mapping[str, Any]]) -> dict[str, int]:
    """Collector name -> how many components it produced."""
    counts: dict[str, int] = {}
    for c in index.values():
        if s := c.get("source"):
            counts[s] = counts.get(s, 0) + 1
    return counts


def coverage_lost(prev: Mapping[str, Mapping[str, Any]], curr: Mapping[str, Mapping[str, Any]],
                  failed_now: Iterable[str] = ()) -> list[dict]:
    """Collectors whose later output cannot be read as "this is what exists".

    A collector counts when it produced components in the earlier
    observation and either produced none in the later one or is named in
    ``failed_now``, the later run's failed collectors, however many it still
    produced: a collector that half-failed leaves the same kind of hole as
    one that stopped, only smaller and harder to see. The answer is derived
    from the components rather than from metadata, so it also works for
    observations whose run record names no failures. Sorted by collector.
    Each entry is ``{"source", "was", "now", "reason"}``.
    """
    before, after = _sources(prev), _sources(curr)
    failed = set(failed_now)
    out = []
    for s, n in sorted(before.items()):
        now = after.get(s, 0)
        if now == 0 or s in failed:
            out.append({"source": s, "was": n, "now": now,
                        "reason": REASON_FAILED if s in failed else REASON_SILENT})
    return out


def change_kind(before: Mapping[str, Any], after: Mapping[str, Any]) -> str:
    """Which of :data:`CHANGE_KINDS` one component's change is.

    The instrument is read first: if one started or stopped reading the
    component (its ``source_class`` crossed ``unknown``), the grade's
    movement says nothing about the estate. A missing ``source_class`` counts
    as unmeasured, so an inventory written before the field existed never
    reads as measured. Then the grade: unchanged is ``detail-changed``; a move
    to or from ``n/a`` is ``reclassified``; between two graded verdicts it is
    ``improved`` or ``worsened``; a move to or from ``unknown`` under the same
    instrument is ``grade-gained`` or ``grade-lost``.
    """
    was_blind = (before.get("source_class") or UNMEASURED_SOURCE_CLASS) == UNMEASURED_SOURCE_CLASS
    is_blind = (after.get("source_class") or UNMEASURED_SOURCE_CLASS) == UNMEASURED_SOURCE_CLASS
    if was_blind and not is_blind:
        return "measurement-gained"
    if is_blind and not was_blind:
        return "measurement-lost"
    bv, av = before.get("verdict", "?"), after.get("verdict", "?")
    if bv == av:
        return "detail-changed"
    if NA_VERDICT in (bv, av):
        return "reclassified"
    if bv in GRADED_VERDICTS and av in GRADED_VERDICTS:
        return "improved" if VERDICT_ORDER[av] > VERDICT_ORDER[bv] else "worsened"
    return "grade-gained" if bv == UNMEASURED_SOURCE_CLASS else "grade-lost"


def _changed(prev: Mapping[str, Mapping[str, Any]],
             curr: Mapping[str, Mapping[str, Any]]) -> list[dict]:
    """One entry per component present in both that changed in any way, with its kind.

    Flags are split into findings and readings (:func:`is_informational_flag`):
    a reading states a fact and is never counted as a finding gained or
    cleared. Sorted by kind, in :data:`CHANGE_KINDS` order; within a kind,
    in the later inventory's order.
    """
    out = []
    for ref, after in curr.items():
        before = prev.get(ref)
        if before is None:
            continue
        gained = [f for f in after["flags"] if f not in before["flags"]]
        cleared = [f for f in before["flags"] if f not in after["flags"]]
        standards_moved = before.get("standards_verdict", "") != after.get("standards_verdict", "")
        if before["verdict"] == after["verdict"] and not gained and not cleared \
                and not standards_moved:
            continue
        out.append({
            "name": after["name"], "kind": change_kind(before, after),
            "from": before["verdict"], "to": after["verdict"],
            "from_source_class": before.get("source_class", ""),
            "to_source_class": after.get("source_class", ""),
            "from_source_name": before.get("source_name", ""),
            "to_source_name": after.get("source_name", ""),
            "findings_gained": [f for f in gained if not is_informational_flag(f)],
            "findings_cleared": [f for f in cleared if not is_informational_flag(f)],
            "readings_gained": [f for f in gained if is_informational_flag(f)],
            "readings_cleared": [f for f in cleared if is_informational_flag(f)],
            "standards_from": before.get("standards_verdict", ""),
            "standards_to": after.get("standards_verdict", ""),
            "standards_requirement": (after.get("standards_requirement", "")
                                      or before.get("standards_requirement", "")),
        })
    out.sort(key=lambda x: CHANGE_KINDS.index(x["kind"]))
    return out


def compare(prev: Side, curr: Side) -> dict:
    """The structured comparison of two observations, as a JSON-ready dict.

    Keys: ``prev_timestamp`` and ``curr_timestamp``; ``curr_degraded`` and
    ``prev_degraded``; ``bom_ref_collisions`` (``prev`` and ``curr``);
    ``added`` and ``removed`` (component views; ``removed`` leaves out those
    whose collector lost coverage); ``coverage_lost``;
    ``removed_by_lost_coverage``; ``verdict_changed`` (``name``, ``from``,
    ``to``); ``flag_changed`` (components whose verdict held and whose flags
    did not: ``name``, ``verdict``, ``added``, ``removed``); ``changed``
    (every component that changed in any way, with its kind); and ``counts``,
    the length of each list plus ``change_kinds``, the number of each kind
    present, in :data:`CHANGE_KINDS` order.

    ``verdict_changed`` and ``flag_changed`` do not overlap, and
    :func:`regressions` reads them. ``changed`` holds every component whose
    verdict, set of flags or standards reading changed, and is what a reader
    is shown. ``flag_changed`` compares the flag lists in order, so flags that
    only changed order appear there, with nothing added or removed, and not
    in ``changed``.
    Components are listed in the order of the inventory they come from.
    """
    a, b = prev.components, curr.components
    added = [b[k] for k in b if k not in a]
    removed = [a[k] for k in a if k not in b]
    verdict_changed = [{"name": b[k]["name"], "from": a[k]["verdict"], "to": b[k]["verdict"]}
                       for k in b if k in a and a[k]["verdict"] != b[k]["verdict"]]
    flag_changed = [
        {"name": b[k]["name"], "verdict": b[k]["verdict"],
         "added": [f for f in b[k]["flags"] if f not in a[k]["flags"]],
         "removed": [f for f in a[k]["flags"] if f not in b[k]["flags"]]}
        for k in b
        if k in a and a[k]["verdict"] == b[k]["verdict"] and a[k]["flags"] != b[k]["flags"]
    ]
    changed = _changed(a, b)
    failed_now: Any = curr.meta.get("failed_collectors") or []
    if isinstance(failed_now, str):
        failed_now = [x.strip() for x in failed_now.split(",") if x.strip()]
    lost = coverage_lost(a, b, failed_now)
    lost_sources = {x["source"] for x in lost}
    kept = [x for x in removed if x.get("source", "") not in lost_sources]
    return {
        "prev_timestamp": prev.meta.get("timestamp", ""),
        "curr_timestamp": curr.meta.get("timestamp", ""),
        "curr_degraded": bool(curr.meta.get("degraded")),
        "prev_degraded": bool(prev.meta.get("degraded")),
        "bom_ref_collisions": {"prev": prev.collisions, "curr": curr.collisions},
        "added": added, "removed": kept,
        "coverage_lost": lost,
        "removed_by_lost_coverage": [x for x in removed if x.get("source", "") in lost_sources],
        "verdict_changed": verdict_changed, "flag_changed": flag_changed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(kept),
                   "coverage_lost": len(lost),
                   "removed_by_lost_coverage": len(removed) - len(kept),
                   "verdict_changed": len(verdict_changed), "flag_changed": len(flag_changed),
                   "changed": len(changed),
                   "change_kinds": {kind: sum(1 for x in changed if x["kind"] == kind)
                                    for kind in CHANGE_KINDS
                                    if any(x["kind"] == kind for x in changed)}},
    }


def diff_observations(prev: Path, curr: Path) -> dict:
    """:func:`compare` two takestock observation directories."""
    return compare(read_side(prev), read_side(curr))


def regressions(diff: Mapping[str, Any]) -> list[dict]:
    """The changes in ``diff`` where the estate got worse.

    Three shapes: a verdict that moved down the graded scale
    (``verdict-worsened``); a new component already graded ``weak``
    (``new-weak-asset``); and a component whose verdict held but which gained
    a flag that is a finding rather than a reading (``flags-gained``). A move
    to or from ``unknown`` or ``n/a`` is not on the graded scale, so it is
    never a regression: it is a change in what could be graded.

    The kinds in ``changed`` are not read: a component whose verdict fell, or
    which gained a finding, as an instrument started reading it
    (``measurement-gained``) counts here too, and the Markdown is where its
    kind is shown.
    """
    rank = {v: VERDICT_ORDER[v] for v in GRADED_VERDICTS}
    out: list[dict] = []
    for x in diff.get("verdict_changed", []):
        before, after = rank.get(x["from"]), rank.get(x["to"])
        if before is not None and after is not None and after < before:
            out.append({"kind": "verdict-worsened", "name": x["name"],
                        "from": x["from"], "to": x["to"]})
    for x in diff.get("added", []):
        if x.get("verdict") == "weak":
            out.append({"kind": "new-weak-asset", "name": x["name"], "verdict": x["verdict"]})
    for x in diff.get("flag_changed", []):
        adverse = [f for f in x.get("added", []) if not is_informational_flag(f)]
        if adverse:
            out.append({"kind": "flags-gained", "name": x["name"], "added": adverse})
    return out


def exit_code(diff: Mapping[str, Any], regs: list[dict] | None = None) -> int:
    """The command line's exit code for a comparison.

    :data:`~takestock.exits.EXIT_ERROR` when any collector lost coverage (the
    comparison cannot say whether the estate changed),
    :data:`~takestock.exits.EXIT_FINDINGS` when there is a regression, else
    :data:`~takestock.exits.EXIT_CLEAN`.
    """
    if diff.get("coverage_lost"):
        return EXIT_ERROR
    return EXIT_FINDINGS if (regressions(diff) if regs is None else regs) else EXIT_CLEAN


# ── choosing a baseline ──────────────────────────────────────────────────────

def is_usable_baseline(obs: Path, read: Callable[[Path], Mapping[str, Any]] = read_meta) -> bool:
    """True when ``obs`` finished and is not degraded.

    ``read`` returns the run record and raises ``OSError`` or ``ValueError``
    for a run that did not finish; :func:`read_meta` by default. A record
    without a ``degraded`` key counts as sound.
    """
    try:
        meta = read(Path(obs))
    except (OSError, ValueError):
        return False
    return not meta.get("degraded")


def find_previous_observation(
        obs: Path, *,
        listing: Callable[[Path], list[Path]] = obsarchive.observations,
        read: Callable[[Path], Mapping[str, Any]] = read_meta) -> Path | None:
    """The latest observation before ``obs`` that is fit to compare against, or None.

    Candidates are the observations beside ``obs`` (``listing``, by default
    :func:`takestock.obsarchive.observations`, which includes archived ones)
    whose stamps sort before its own. A candidate that did not finish, or
    that is degraded, is skipped: comparing with a run that missed things
    would report what it missed as added. None when no earlier observation
    is fit.
    """
    here = Path(obs).resolve()
    earlier = [p for p in listing(here.parent) if p.name < here.name]
    for p in reversed(earlier):
        if is_usable_baseline(p, read):
            return p
    return None


# ── wording ──────────────────────────────────────────────────────────────────

#: The default label and meaning of each kind of change.
KIND_WORDS: dict[str, tuple[str, str]] = {
    "measurement-lost": (
        "measurement lost",
        "an instrument read this before and did not read it this time, so the "
        "finding stopped being measured; it was not resolved."),
    "measurement-gained": (
        "measurement gained",
        "no instrument read this before and one did this time, so the finding "
        "is newly visible, not newly present."),
    "worsened": ("worsened", "graded lower than before by the same kind of instrument."),
    "grade-lost": (
        "grade lost",
        "an instrument still read this, but the baseline could no longer grade "
        "what it read."),
    "improved": ("improved", "graded higher than before by the same kind of instrument."),
    "grade-gained": (
        "graded for the first time",
        "an instrument read this before and after; the baseline can now grade "
        "what it read."),
    "reclassified": (
        "reclassified",
        "now read as carrying, or as not carrying, cryptography at all; a move "
        "to or from n/a changes the question, not the grade."),
    "detail-changed": (
        "detail changed",
        "the grade held; its findings, readings or standards reading changed."),
}


@dataclass(frozen=True)
class Wording:
    """Every sentence :func:`render_markdown` and :func:`render_what_changed` write.

    The defaults are plain. A caller passes its own to say the same things in
    its own words; the structure, counts and order do not change. Templates
    are :meth:`str.format` strings, and each field's comment names the
    placeholders it is given. Field names starting ``what_`` belong to the
    what-changed summary; the rest to the Markdown comparison.
    """

    #: kind -> (label, meaning), for every kind in :data:`CHANGE_KINDS`.
    kinds: Mapping[str, tuple[str, str]] = field(default_factory=lambda: dict(KIND_WORDS))
    title: str = "# Changes between two observations"
    #: {added} {removed} {changed} {breakdown}
    totals: str = "- added: {added} · removed: {removed} · changed: {changed}{breakdown}"
    prev_degraded_heading: str = "## The earlier observation is degraded"
    prev_degraded_body: str = (
        "A collector failed while the earlier observation ran, so an asset listed as "
        "added may only have been missed then.")
    curr_degraded_heading: str = "## The later observation is degraded"
    curr_degraded_body: str = (
        "A collector failed while the later observation ran, so its inventory is "
        "incomplete and every count below compares against a partial picture.")
    lost_heading: str = "## Coverage lost"
    lost_intro: str = (
        "These collectors produced nothing in the later observation, or recorded a "
        "failure while it ran, so their assets may be missing rather than gone:")
    #: {source} {was} {now} {reason}
    lost_item: str = "- `{source}`: {was} asset(s) before, {now} now ({reason})"
    #: {count}
    lost_removed: str = ("{count} asset(s) from those collectors are absent from the "
                         "later observation and are listed here, not as removed:")
    added_heading: str = "## Added"
    removed_heading: str = "## Removed"
    changed_heading: str = "## Changed"
    changed_intro: str = ("A grade that moved does not by itself mean the estate changed. "
                          "Each change below has one of these kinds:")
    #: {count} {total}
    measurement_note: str = ("{count} of these {total} change(s) are changes in what was "
                             "measured, not in the estate.")
    #: {label} {name} {before} {after}
    change_moved: str = "- {label}: **{name}**, grade `{before}` to `{after}`"
    #: {label} {name} {grade}
    change_held: str = "- {label}: **{name}**, grade held at `{grade}`"
    #: {source_class}
    instrument_fallback: str = "source class `{source_class}`"
    instrument_unrecorded: str = "unrecorded"
    #: {before} {after}
    instrument_line: str = "  - instrument: {before} to {after}"
    #: kind -> (findings gained, findings cleared), for kinds that need their own words.
    finding_words: Mapping[str, tuple[str, str]] = field(default_factory=lambda: {
        "measurement-gained": ("findings visible for the first time",
                               "findings the earlier run reported and this one does not"),
        "measurement-lost": ("findings reported although the instrument stopped reading",
                             "findings no longer measured, not resolved"),
    })
    findings_default: tuple[str, str] = ("findings gained", "findings cleared")
    readings_gained: str = "readings gained"
    readings_cleared: str = "readings no longer reported"
    nothing_recorded: str = "_nothing recorded_"
    #: {before} {after} {requirement} (the requirement, with its separator, or "")
    standards_line: str = "  - standards reading: {before} to {after}{requirement}"
    #: {requirement}
    standards_requirement: str = " ({requirement})"
    standards_note: str = (
        "On the standards reading, _nothing recorded_ means no unmet requirement is "
        "recorded against the row. It does not mean the row was assessed and passed: "
        "a move to it may be a requirement met or a check that no longer ran.")

    what_title: str = "# What changed since the previous observation"
    #: {organisation} {observed}; leading or trailing " ·" is trimmed.
    what_header: str = "{organisation} · observed {observed}"
    #: A paragraph after the header, or "" for none.
    what_preamble: str = ""
    #: {reason}
    what_derived: str = "Nothing to compare: this observation is {reason}."
    what_first: str = "Nothing to compare against: there is no earlier observation."
    #: {since}
    what_compared: str = "Compared with the observation of {since}:"
    what_since_unknown: str = "the previous observation"
    #: Table lines: {added} {removed} {verdict_changed} {flag_changed} {changed}
    what_counts: tuple[str, ...] = (
        "| | Count |",
        "|---|---:|",
        "| Added | {added:,} |",
        "| Removed | {removed:,} |",
        "| Grade changed | {verdict_changed:,} |",
        "| Findings changed, grade held | {flag_changed:,} |",
        "| Changed in any way | {changed:,} |",
    )
    what_kinds_intro: str = "The changes, by kind:"
    what_kinds_head: tuple[str, ...] = ("| Kind | Count | Meaning |", "|---|---:|---|")
    #: {label} {count} {meaning}
    what_kinds_row: str = "| {label} | {count:,} | {meaning} |"
    #: {count}
    what_measurement_note: str = ("{count:,} of them are changes in what was measured, "
                                  "not in the estate.")
    what_untrusted: str = "These counts cannot be read as progress."
    #: {count}
    what_lost: str = ("A collector lost coverage between the two observations, so "
                      "{count:,} asset(s) may be missing rather than gone.")
    what_degraded: str = ("One of the two observations is degraded, so the comparison "
                          "cannot tell a change from something not collected.")

    def kind_label(self, kind: str) -> str:
        return self.kinds[kind][0]

    def kind_meaning(self, kind: str) -> str:
        return self.kinds[kind][1]


DEFAULT_WORDING = Wording()


def _count_phrase(n: int, phrase: str) -> str:
    """``phrase`` with its first "findings" made singular when ``n`` is one."""
    return phrase if n != 1 else phrase.replace("findings", "finding", 1)


def _change_lines(x: Mapping[str, Any], w: Wording) -> list[str]:
    """One changed component: a headline carrying its kind, then its evidence."""
    label = w.kind_label(x["kind"])
    out = [w.change_moved.format(label=label, name=x["name"], before=x["from"], after=x["to"])
           if x["from"] != x["to"] else
           w.change_held.format(label=label, name=x["name"], grade=x["to"])]
    if x["kind"] in MEASUREMENT_KINDS or x["from_source_name"] != x["to_source_name"]:
        was = x["from_source_name"] or w.instrument_fallback.format(
            source_class=x["from_source_class"] or w.instrument_unrecorded)
        now = x["to_source_name"] or w.instrument_fallback.format(
            source_class=x["to_source_class"] or w.instrument_unrecorded)
        out.append(w.instrument_line.format(before=was, after=now))
    gained_word, cleared_word = w.finding_words.get(x["kind"], w.findings_default)
    for word, flags in ((gained_word, x["findings_gained"]), (cleared_word, x["findings_cleared"])):
        if flags:
            out.append(f"  - {len(flags)} {_count_phrase(len(flags), word)}: "
                       + ", ".join(f"`{f}`" for f in sorted(flags)))
    for word, flags in ((w.readings_gained, x["readings_gained"]),
                        (w.readings_cleared, x["readings_cleared"])):
        if flags:
            out.append(f"  - {word}: " + ", ".join(f"`{f}`" for f in sorted(flags)))
    if x["standards_from"] != x["standards_to"]:
        was = f"`{x['standards_from']}`" if x["standards_from"] else w.nothing_recorded
        now = f"`{x['standards_to']}`" if x["standards_to"] else w.nothing_recorded
        req = (w.standards_requirement.format(requirement=x["standards_requirement"])
               if x["standards_requirement"] else "")
        out.append(w.standards_line.format(before=was, after=now, requirement=req))
    return out


def render_markdown(diff: Mapping[str, Any], wording: Wording = DEFAULT_WORDING) -> str:
    """The comparison as Markdown, the warnings about trusting it first."""
    w = wording
    c = diff["counts"]
    kinds = c.get("change_kinds") or {}
    breakdown = (" (" + " · ".join(f"{w.kind_label(k)} {n}" for k, n in kinds.items()) + ")"
                 if kinds else "")
    lines = [w.title + "\n",
             w.totals.format(added=c["added"], removed=c["removed"],
                             changed=c.get("changed", 0), breakdown=breakdown) + "\n"]
    if diff.get("prev_degraded"):
        lines += [w.prev_degraded_heading + "\n", w.prev_degraded_body + "\n"]
    if diff.get("curr_degraded"):
        lines += [w.curr_degraded_heading + "\n", w.curr_degraded_body + "\n"]
    if diff["coverage_lost"]:
        lines += [w.lost_heading + "\n", w.lost_intro + "\n"]
        lines += [w.lost_item.format(source=x["source"], was=x["was"], now=x.get("now", 0),
                                     reason=x.get("reason", REASON_SILENT))
                  for x in diff["coverage_lost"]]
        lines.append("\n" + w.lost_removed.format(count=c["removed_by_lost_coverage"]) + "\n")
        lines += [f"- {x['name']}" for x in diff["removed_by_lost_coverage"]]
        lines.append("")
    if diff["added"]:
        lines.append(w.added_heading)
        lines += [f"- `{x['verdict']}` {x['name']}" for x in diff["added"]]
    if diff["removed"]:
        lines.append("\n" + w.removed_heading)
        lines += [f"- {x['name']}" for x in diff["removed"]]
    changed = diff.get("changed") or []
    if changed:
        present = [k for k in CHANGE_KINDS if any(x["kind"] == k for x in changed)]
        lines += ["\n" + w.changed_heading, "", w.changed_intro, ""]
        lines += [f"- **{w.kind_label(k)}** — {w.kind_meaning(k)}" for k in present]
        lines.append("")
        measured = sum(1 for x in changed if x["kind"] in MEASUREMENT_KINDS)
        if measured:
            lines += [w.measurement_note.format(count=measured, total=len(changed)), ""]
        for x in changed:
            lines += _change_lines(x, w)
        if any(x["standards_from"] != x["standards_to"] for x in changed):
            lines += ["", w.standards_note]
    return "\n".join(lines) + "\n"


# ── the short summary ────────────────────────────────────────────────────────

def trend(diff: Mapping[str, Any] | None) -> dict:
    """The comparison's counts and warnings, for :func:`render_what_changed`.

    ``{"available": False, "reason": ...}`` when there is no comparison.
    Otherwise ``available``, ``since`` (the earlier stamp), the counts
    ``added``, ``removed``, ``verdict_changed``, ``flag_changed`` and
    ``changed``, ``change_kinds``, ``trustworthy`` (neither observation is
    degraded and no collector lost coverage), ``prev_degraded``,
    ``curr_degraded``, ``coverage_lost`` (``source``, ``was``, ``now``) and
    ``removed_by_lost_coverage`` (a count).
    """
    if not diff:
        return {"available": False, "reason": "no previous observation to compare against"}
    counts = diff.get("counts", {}) or {}
    lost = diff.get("coverage_lost", []) or []
    return {
        "available": True,
        "since": diff.get("prev_timestamp", ""),
        "added": counts.get("added", 0),
        "removed": counts.get("removed", 0),
        "verdict_changed": counts.get("verdict_changed", 0),
        "flag_changed": counts.get("flag_changed", 0),
        "changed": counts.get("changed", 0),
        "change_kinds": dict(counts.get("change_kinds") or {}),
        "trustworthy": not (diff.get("prev_degraded") or diff.get("curr_degraded") or lost),
        "prev_degraded": bool(diff.get("prev_degraded")),
        "curr_degraded": bool(diff.get("curr_degraded")),
        "coverage_lost": [{"source": x.get("source", ""), "was": x.get("was", 0),
                           "now": x.get("now", 0)} for x in lost],
        "removed_by_lost_coverage": len(diff.get("removed_by_lost_coverage", []) or []),
    }


def render_what_changed(summary: Mapping[str, Any], *, organisation: str = "",
                        observed: str = "", wording: Wording = DEFAULT_WORDING) -> str:
    """A short Markdown summary of a :func:`trend`, for the later observation's folder.

    Written even when there is nothing to compare, because saying so answers
    the question the file is for. ``summary`` may also carry
    ``derived_from``: the observation is derived from an earlier one, and
    ``reason`` says why there is nothing to compare.
    """
    w, t = wording, summary
    lines = [w.what_title, "",
             w.what_header.format(organisation=organisation, observed=observed).strip(" ·"), ""]
    if w.what_preamble:
        lines += [w.what_preamble, ""]
    if not t.get("available") and t.get("derived_from"):
        lines += [w.what_derived.format(reason=t["reason"]), ""]
    elif not t.get("available"):
        lines += [w.what_first, ""]
    else:
        counts = {k: t.get(k, 0) for k in
                  ("added", "removed", "verdict_changed", "flag_changed", "changed")}
        lines += [w.what_compared.format(since=t.get("since", w.what_since_unknown)), ""]
        lines += [row.format(**counts) for row in w.what_counts]
        lines.append("")
        kinds = t.get("change_kinds") or {}
        if kinds:
            lines += [w.what_kinds_intro, "", *w.what_kinds_head]
            lines += [w.what_kinds_row.format(label=w.kind_label(k), count=n,
                                              meaning=w.kind_meaning(k))
                      for k, n in kinds.items() if k in w.kinds]
            lines.append("")
            measured = sum(n for k, n in kinds.items() if k in MEASUREMENT_KINDS)
            if measured:
                lines += [w.what_measurement_note.format(count=measured), ""]
        if not t.get("trustworthy"):
            lines += [w.what_untrusted, ""]
            if t.get("coverage_lost"):
                lines.append(w.what_lost.format(count=t.get("removed_by_lost_coverage", 0)))
            if t.get("prev_degraded") or t.get("curr_degraded"):
                lines.append(w.what_degraded)
            lines.append("")
    return "\n".join(lines)


def write_what_changed(path: Path, summary: Mapping[str, Any], *, organisation: str = "",
                       observed: str = "", wording: Wording = DEFAULT_WORDING) -> Path:
    """Write :func:`render_what_changed` to ``path`` and return it."""
    path = fresh_file(Path(path))
    path.write_text(render_what_changed(summary, organisation=organisation, observed=observed,
                                        wording=wording), encoding="utf-8")
    return path
