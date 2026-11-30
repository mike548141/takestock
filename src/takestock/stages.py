"""The content of a staged report: the executive part and the engineer's orientation.

A report on one observation can be read at three altitudes, one after another
in the same document: an executive part (where the estate stands, what the
work is, what is owed, what is not yet known), an architect part (where the
findings land in the estate, the lifecycle and the standards) and an engineer
part (the inventory itself). This module builds the content of the first and
the short orientation that opens the third, as plain JSON-ready dicts, so any
renderer (a page, a document, a slide) draws the same numbers. None of it
draws anything, and the architect part is not built here.

* :func:`executive`: the top part, assembled from the builders below it
  (:func:`work_units`, :func:`missing_encryption`, :func:`decisions_owed`,
  :func:`not_measured`, :func:`estate_coverage`, :func:`trend_for`,
  :func:`information_sharing`, :func:`horizon`) and from takestock's
  :mod:`~takestock.lenses`, :mod:`~takestock.depth` and
  :mod:`~takestock.disposition`.
* :func:`engineer`: where an engineer reading the inventory should start.

**The executive part names no asset.** :func:`executive` never reads an
asset's ``name``, ``host`` or ``ip``: every figure it computes from the
assets is a count, a share or a class. The information-sharing block keeps the
same rule: the asset names and the host and port of each channel's legs are
dropped, and only their counts travel. Text the caller supplies (the
organisation's name, channel and register names, notes, data requests, the
collectors that failed, a declared programme) passes through as given, so what
it says is the caller's to decide.

**What it will not do.** It never grades: every verdict, flag and disposition
it counts was decided before it was called. It carries the observation's
limits (degraded, not complete, a collector that failed) up to the executive
part rather than leaving them to the inventory. And an absent input gives an
absent block (``{}``), never a block of zeros, because a zero is a claim that
something was measured.

**Wording is replaceable.** Every sentence and label this module writes comes
from a :class:`Wording` with plain defaults; a caller with its own voice
passes its own and the structure does not change. The blocks it gathers from
other takestock modules keep those modules' own words: the evidence-depth
labels and sentences (:mod:`~takestock.depth`), the flow kinds' labels and
glosses (:data:`takestock.flows.KIND_LABEL`) and the reason
:func:`takestock.diff.trend` gives when there is nothing to compare. How
tracks are labelled and ordered is a :class:`~takestock.remediation.TrackTables`,
and which of three questions a fact answers is a
:class:`~takestock.lenses.Rules`, both replaceable the same way.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from . import binding, coverage, depth, flows, lenses, remediation
from . import diff as diff_module
from .disposition import BASIS_DECIDED, BASIS_PROPOSED, accepted_breakout, load_dispositions
from .model import CryptoAsset
from .remediation import TrackTables

#: Verdicts on the graded scale. ``unknown`` is the absence of a grade, and
#: ``n/a`` says there was nothing cryptographic to grade.
GRADED_VERDICTS = ("weak", "acceptable", "strong", "pqc")

#: The kinds of decision :func:`decisions_owed` can ask for.
DECISION_RATIFY = "ratify-dispositions"
DECISION_OUT_OF_CYCLE = "act-out-of-cycle"
DECISION_INCOMPLETE = "accept-incomplete"


def _frozen(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class Wording:
    """Every sentence and label the builders here emit.

    The defaults are plain. A mapping a caller passes replaces the default one
    whole; the keys each field needs are the ones in its default, and a key a
    mapping leaves out falls back to the raw identifier.
    """

    #: The report's title and subtitle.
    title: str = "Cryptographic bill of materials"
    subtitle: str = ""
    #: verdict -> the words printed beside its count.
    verdict_labels: Mapping[str, str] = field(default_factory=lambda: _frozen({
        "weak": "graded weak",
        "acceptable": "at the baseline",
        "strong": "above the baseline",
        "pqc": "post-quantum already",
        "unknown": "not graded (a gap in the evidence)",
        "n/a": "nothing cryptographic to grade",
    }))
    #: Coverage-gap kind -> (heading, gloss); ``None`` is takestock's
    #: :data:`takestock.coverage.LABELS`.
    gap_kind_labels: Mapping[str, tuple[str, str]] | None = None
    #: Gap impact kind -> the words after its count in a group's impact split.
    impact_words: Mapping[str, str] = field(default_factory=lambda: _frozen({
        coverage.CHANGES_CONCLUSION: "could change a conclusion",
        coverage.NARROWS_CONFIDENCE: "only narrow confidence",
        coverage.IMPACT_UNWRITTEN: "impact not stated",
    }))
    #: Gap nature -> the words after its count in a group's nature split.
    nature_words: Mapping[str, str] = field(default_factory=lambda: _frozen({
        coverage.NO_DATA: "no data held",
        coverage.LOW_FIDELITY: "data held too coarsely",
        coverage.NATURE_UNSTATED: "nature not stated",
    }))
    #: What joins the parts of a split into one line.
    separator: str = " · "
    #: Dark estate state -> (heading, what clears it), in the order listed.
    dark_states: Mapping[str, tuple[str, str]] = field(default_factory=lambda: _frozen({
        "no-instrument": ("No instrument reads this class",
                          "Build or add one. Until then the class gives no rows, which "
                          "is not the same as giving no findings."),
        "instrument-silent": ("The instrument ran and returned nothing",
                              "Obtain the input the instrument reads."),
        "instrument-not-run": ("The instrument exists but was not run",
                               "Run the observation again with it enabled."),
        "instrument-unmeasured": ("The instrument ran without the scanner it needs",
                                  "Install the scanner and run again; the rows this "
                                  "class holds are placeholders, not measurements."),
    }))
    #: Estate state -> its label in the visibility split, best seen first.
    visibility_labels: Mapping[str, str] = field(default_factory=lambda: _frozen({
        "instrumented": "Read by an instrument",
        "instrument-partial": "Partly read by an instrument",
        "instrument-silent": "Instrument ran, no data",
        "instrument-not-run": "Instrument not run",
        "instrument-unmeasured": "Instrument ran without its scanner",
        "no-instrument": "No instrument",
    }))
    #: Decision kind -> (the ask, the detail beneath it).
    decisions: Mapping[str, tuple[str, str]] = field(default_factory=lambda: _frozen({
        DECISION_RATIFY: (
            "Confirm or change the proposed remediation track for each finding",
            "Each track was proposed by a rule, not decided by a person, and is "
            "shown as a proposal until someone decides it."),
        DECISION_OUT_OF_CYCLE: (
            "Agree who acts on the findings that should not wait for a planned window",
            "These are graded as readily exploitable, so no planned window applies."),
        DECISION_INCOMPLETE: (
            "Decide whether this picture is complete enough to act on",
            "The observation does not claim to be complete. Each reason is an "
            "input not yet supplied or a test no instrument here can run."),
    }))
    #: The reason a derived observation shows no trend; ``{observation}`` is
    #: the stamp of the observation whose rows it carries.
    derived_trend: str = ("derived from the observation of {observation}, whose rows it "
                          "carries, so there is no change in the estate to compare")
    #: A compliance flag a flow's record leaves empty.
    unrecorded_flag: str = "(unrecorded)"
    #: Printed beside the hardware/software split in :func:`horizon`.
    horizon_caveat: str = binding.CAVEAT
    #: Class -> why the binding split leaves it unplaced; a class not listed
    #: keeps takestock's reason.
    unplaced_reasons: Mapping[str, str] = field(default_factory=lambda: _frozen({}))
    #: Source id -> reader-facing name; ``None`` is takestock's
    #: :data:`takestock.remediation.SOURCE_LABEL`.
    source_labels: Mapping[str, str] | None = None
    #: The label and question of each lens (:mod:`takestock.lenses`).
    lens_wording: lenses.Wording = lenses.WORDING
    #: Month names, January first, and how a date is written.
    months: tuple[str, ...] = ("January", "February", "March", "April", "May", "June",
                               "July", "August", "September", "October", "November",
                               "December")
    date_format: str = "{day} {month} {year}"


#: The default words.
WORDING = Wording()


@dataclass(frozen=True)
class Derivation:
    """A derived observation: rows carried from an earlier one, some readers read again.

    ``observation`` is the stamp of the full observation whose rows are
    carried (the estate was observed then); ``reread`` is the derived
    observation's own stamp; ``readers`` is every reader read again since the
    full observation; ``rereads`` is each re-read, oldest first, as
    ``{"at": stamp, "readers": [...], "collected": {reader: date}}``, with
    ``collected`` naming the date a reader's input was collected where known.
    """

    observation: str
    reread: str = ""
    readers: Sequence[str] = ()
    rereads: Sequence[Mapping[str, Any]] = ()


def _share(n: int, total: int) -> float:
    return round(n / total, 3) if total else 0.0


def _flag_values(assets: Iterable[CryptoAsset], prefix: str) -> dict[str, int]:
    """``{value: count}`` for one ``prefix:value`` flag family across ``assets``."""
    out: dict[str, int] = {}
    for a in assets:
        for f in a.flags:
            if f.startswith(prefix):
                value = f[len(prefix):]
                out[value] = out.get(value, 0) + 1
    return out


def _by_count(counts: Mapping[str, int]) -> dict[str, int]:
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def _tracks(tracks: TrackTables | None) -> TrackTables:
    return tracks if tracks is not None else TrackTables.from_rules(load_dispositions())


def human_date(stamp: str, wording: Wording = WORDING) -> str:
    """An observation stamp as a person writes a date, without the time of day.

    ``2030-05-04T0405Z`` becomes ``4 May 2030`` under the default wording.
    Text that does not start with a date is returned unchanged rather than
    dropped, so an unreadable stamp still reaches the reader.
    """
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", str(stamp or ""))
    if not m:
        return str(stamp or "")
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not 1 <= month <= len(wording.months):
        return str(stamp)
    return wording.date_format.format(day=day, month=wording.months[month - 1], year=year)


# ── units of work ──────────────────────────────────────────────────────────

def work_units(assets: Sequence[CryptoAsset], tracks: TrackTables | None = None) -> list[dict]:
    """One row per disposition track: its findings and its units of work.

    Assets sharing an ``effort_group`` are one unit of work, so a track can
    hold many findings and few units; both are reported because the
    difference is what a schedule turns on. Each row carries ``track``,
    ``label``, ``findings``, ``ungrouped``, ``effort`` (size -> units, one
    size per shared group), ``decided`` and ``proposed`` (by disposition
    basis), ``act_out_of_cycle``, ``units``, ``shared_units`` and
    ``deadline`` (the earliest post-quantum deadline, or ``""``).

    An asset with no disposition is skipped, never put under an invented
    track. Rows come in the tables' track order, then by units, largest first.
    """
    t_tables = _tracks(tracks)
    by_track: dict[str, dict] = {}
    for a in assets:
        if not a.disposition:
            continue
        row = by_track.setdefault(a.disposition, {
            "track": a.disposition,
            "label": t_tables.label_of(a.disposition),
            "findings": 0,
            "groups": set(),
            "ungrouped": 0,
            "effort": {},
            "decided": 0,
            "proposed": 0,
            "deadlines": set(),
            "act_out_of_cycle": a.disposition in t_tables.out_of_cycle,
        })
        row["findings"] += 1
        if a.effort_group:
            row["groups"].add(a.effort_group)
        else:
            row["ungrouped"] += 1
            if a.effort:
                row["effort"][a.effort] = row["effort"].get(a.effort, 0) + 1
        if a.disposition_basis == BASIS_DECIDED:
            row["decided"] += 1
        elif a.disposition_basis == BASIS_PROPOSED:
            row["proposed"] += 1
        if a.pqc_deadline:
            row["deadlines"].add(str(a.pqc_deadline))

    # A shared group is one unit, so its effort is counted once, from the
    # first asset carrying it (a group is assigned by one rule, so its
    # members share an effort).
    seen: set[str] = set()
    for a in assets:
        if a.disposition and a.effort_group and a.effort_group not in seen:
            seen.add(a.effort_group)
            row = by_track[a.disposition]
            if a.effort:
                row["effort"][a.effort] = row["effort"].get(a.effort, 0) + 1

    rows = []
    for row in by_track.values():
        row["units"] = len(row["groups"]) + row["ungrouped"]
        row["shared_units"] = len(row["groups"])
        row["deadline"] = min(row["deadlines"]) if row["deadlines"] else ""
        del row["groups"], row["deadlines"]
        rows.append(row)
    rows.sort(key=lambda r: (t_tables.position(r["track"]), -r["units"]))
    return rows


# ── missing encryption ─────────────────────────────────────────────────────

def missing_encryption(assets: Sequence[CryptoAsset], summary: Mapping | None = None) -> dict:
    """Where encryption is absent, by protocol, never by host.

    ``measured`` counts services seen carrying traffic in clear text
    (``plaintext:<protocol>`` flags) and ``unverified`` those on a port that
    can upgrade in band where nothing showed encryption either way
    (``unverified-encryption:<protocol>``). The first is a finding and the
    second a gap, so they are never added together. ``no_alternative``
    counts the services with no encrypted alternative, and ``exposes`` what
    the clear-text services expose (``cleartext-exposure:<what>``).
    ``summary`` is accepted for symmetry with the other builders and not read.
    """
    plain = _flag_values(assets, "plaintext:")
    unverified = _flag_values(assets, "unverified-encryption:")
    return {
        "measured": sum(plain.values()),
        "measured_by_protocol": _by_count(plain),
        "unverified": sum(unverified.values()),
        "unverified_by_protocol": _by_count(unverified),
        "no_alternative": sum(_flag_values(assets, "no-encrypted-alternative:").values()),
        "exposes": _by_count(_flag_values(assets, "cleartext-exposure:")),
    }


# ── what is owed by a person ───────────────────────────────────────────────

def decisions_owed(assets: Sequence[CryptoAsset], summary: Mapping, meta: Mapping, *,
                   tracks: TrackTables | None = None,
                   wording: Wording = WORDING) -> list[dict]:
    """What is waiting on a person, as a list of asks.

    Three kinds, each present only when it applies:
    :data:`DECISION_RATIFY` (tracks a rule proposed and nobody decided, with
    the count per track label in track order), :data:`DECISION_OUT_OF_CYCLE`
    (findings on a track the tables mark as out of cycle) and
    :data:`DECISION_INCOMPLETE` (the observation does not claim ``complete``;
    the count is its gaps in required inputs). Each entry carries ``kind``,
    ``ask``, ``detail``, ``count`` and ``by_track``.
    """
    t_tables = _tracks(tracks)
    owed: list[dict] = []

    def entry(kind: str, count: int, by_track: dict[str, int]) -> dict:
        ask, detail = wording.decisions.get(kind, (kind, ""))
        return {"kind": kind, "ask": ask, "detail": detail, "count": count,
                "by_track": by_track}

    proposed = [a for a in assets if a.disposition and a.disposition_basis == BASIS_PROPOSED]
    if proposed:
        per_track: dict[str, int] = {}
        for a in proposed:
            per_track[a.disposition] = per_track.get(a.disposition, 0) + 1
        owed.append(entry(DECISION_RATIFY, len(proposed), {
            t_tables.label_of(k): v
            for k, v in sorted(per_track.items(), key=lambda kv: t_tables.position(kv[0]))}))
    urgent = [a for a in assets if a.disposition in t_tables.out_of_cycle]
    if urgent:
        owed.append(entry(DECISION_OUT_OF_CYCLE, len(urgent), {}))
    if not meta.get("complete", False):
        owed.append(entry(DECISION_INCOMPLETE,
                          len(coverage.required_gaps(summary.get("gaps", []))), {}))
    return owed


# ── what is not yet known ──────────────────────────────────────────────────

def not_measured(summary: Mapping, wording: Wording = WORDING) -> list[dict]:
    """The coverage gaps grouped by kind, with counts and no gap text.

    Each group carries ``kind``, ``heading``, ``gloss`` and ``count``; the
    split by impact (``changes_conclusion``, ``narrows_confidence``,
    ``impact_unwritten``, and ``impact_split``, one line naming the non-zero
    ones) and by nature (``no_data``, ``low_fidelity``, ``nature_unstated``,
    ``nature_split``). The lines are built here once so every renderer prints
    the same words.
    """
    labels = wording.gap_kind_labels
    out = []
    for kind, heading, gloss, items in coverage.group(
            summary.get("gaps", []), summary.get("gap_kinds", []),
            summary.get("gap_impacts"), summary.get("gap_impact_kinds"),
            summary.get("gap_harvests"), summary.get("gap_natures")):
        if labels is not None and kind in labels:
            heading, gloss = labels[kind]
        by_impact = dict.fromkeys(coverage.IMPACT_KINDS, 0)
        by_nature = dict.fromkeys(coverage.NATURES, 0)
        for g in items:
            by_impact[coverage.impact_kind_of(g)] += 1
            by_nature[coverage.nature_of(g)] += 1
        impact_split = wording.separator.join(
            f"{by_impact[k]} {wording.impact_words.get(k, k)}"
            for k in coverage.IMPACT_KINDS if by_impact[k])
        nature_split = wording.separator.join(
            f"{by_nature[k]} {wording.nature_words.get(k, k)}"
            for k in coverage.NATURES if by_nature[k])
        out.append({"kind": kind, "heading": heading, "gloss": gloss, "count": len(items),
                    "changes_conclusion": by_impact[coverage.CHANGES_CONCLUSION],
                    "narrows_confidence": by_impact[coverage.NARROWS_CONFIDENCE],
                    "impact_unwritten": by_impact[coverage.IMPACT_UNWRITTEN],
                    "impact_split": impact_split,
                    "no_data": by_nature[coverage.NO_DATA],
                    "low_fidelity": by_nature[coverage.LOW_FIDELITY],
                    "nature_unstated": by_nature[coverage.NATURE_UNSTATED],
                    "nature_split": nature_split})
    return out


def estate_coverage(summary: Mapping, wording: Wording = WORDING) -> dict:
    """How much of the declared estate an instrument reads, from ``summary["estate"]``.

    ``{}`` when the summary has no estate block. Otherwise
    ``declared_classes`` and ``dark_count`` (always together: a dark count
    means little without its denominator), ``instrumented``, ``partial``,
    ``reasons`` (one entry per dark state with classes in it, in the
    wording's order, each with its heading, what clears it and its count),
    ``stale_declarations`` and ``visibility`` (see below).
    """
    est = summary.get("estate") or {}
    if not est:
        return {}
    by_state = est.get("by_state", {}) or {}
    reasons = []
    for state, (heading, action) in wording.dark_states.items():
        names = by_state.get(state) or []
        if names:
            reasons.append({"state": state, "heading": heading, "action": action,
                            "count": len(names)})
    return {
        "declared_classes": est.get("declared_classes", 0),
        "dark_count": est.get("dark_count", 0),
        "instrumented": len(by_state.get("instrumented", []) or []),
        "partial": len(by_state.get("instrument-partial", []) or []),
        "reasons": reasons,
        "stale_declarations": len(est.get("stale_declarations", []) or []),
        "visibility": _visibility(by_state, wording),
    }


def _visibility(by_state: Mapping, wording: Wording) -> dict:
    """Every declared class by how well an instrument reads it, as segments.

    Built from ``by_state`` itself, so a state the wording does not know is
    kept under its own name instead of dropped; empty states are left out.
    """
    out: dict[str, dict] = {}
    for state, label in wording.visibility_labels.items():
        names = by_state.get(state) or []
        if names:
            out[state] = {"count": len(names), "label": label}
    for state, names in sorted(by_state.items()):
        if state not in wording.visibility_labels and names:
            out[state] = {"count": len(names), "label": str(state)}
    return out


# ── a derived observation, and the comparison ──────────────────────────────

def reread(derivation: Derivation | None, wording: Wording = WORDING) -> dict:
    """For a derived observation, which readers were read again and when; else ``{}``.

    ``at`` and ``at_human`` are the derived observation's stamp, ``readers``
    the reader-facing name of every reader read again, and ``rereads`` each
    re-read, oldest first, with each reader's input collection date where
    known, so a re-read is never mistaken for a new collection.
    """
    if derivation is None or not derivation.reread:
        return {}

    def label(source: str) -> str:
        return remediation.source_label(source, wording.source_labels)

    steps = []
    for step in derivation.rereads:
        at = str(step.get("at") or "")
        collected = step.get("collected") or {}
        steps.append({"at": at, "at_human": human_date(at, wording),
                      "readers": [{"reader": label(r), "collected": str(collected.get(r) or "")}
                                  for r in step.get("readers") or []]})
    return {"at": derivation.reread, "at_human": human_date(derivation.reread, wording),
            "readers": [label(r) for r in derivation.readers], "rereads": steps}


def trend_for(diff: Mapping[str, Any] | None, derivation: Derivation | None = None,
              wording: Wording = WORDING) -> dict:
    """The comparison with the previous observation (:func:`takestock.diff.trend`).

    A derived observation carries the earlier observation's rows, so a
    comparison would report the re-read as a change in the estate; it gets
    ``{"available": False, "reason": ..., "derived_from": <stamp>}`` instead.
    """
    if derivation is not None:
        return {"available": False,
                "reason": wording.derived_trend.format(observation=derivation.observation),
                "derived_from": derivation.observation}
    return diff_module.trend(diff)


# ── information sharing, without asset names or legs ───────────────────────

def _channel_row(row: Mapping) -> dict:
    """One channel of the flows join with its asset names and legs reduced to counts."""
    short, gloss = flows.KIND_LABEL.get(row["kind"], (row["kind"], ""))
    return {
        "channel": row["channel"],
        "kind": row["kind"],
        "kind_label": short,
        "kind_gloss": gloss,
        "flows": row["flows"],
        "parties": row["parties"],
        "sensitive_flows": row["sensitive_flows"],
        "uncertain_flows": row["uncertain_flows"],
        "inbound": row["inbound"],
        "outbound": row["outbound"],
        "worst_verdict": row["worst_verdict"],
        "assets_measured": len(row["assets"]),
        "legs_declared": len(row["legs"]),
        "legs_unjoined": len(row["legs_unjoined"]),
        "blind_spots": [{"what": b["what"], "gap": b["gap"], "scope": b["scope"]}
                        for b in row["blind_spots"]],
        "data_requests": list(row["data_requests"]),
        "note": row["note"],
    }


def _tally(rows: Iterable[Mapping], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        value = str((r.get("extra") or {}).get(key) or "").strip()
        if value:
            out[value] = out.get(value, 0) + 1
    return _by_count(out)


def _parties_by_best_state(rows: Iterable[Mapping]) -> dict[str, dict]:
    """``{kind: {count, label}}`` over organisations, each counted once.

    An organisation reached through several channels is put in the best
    evidence state any of its flows reached (:data:`takestock.flows.KIND_RANK`),
    so the counts add up to the number of organisations. Every kind is
    emitted, zero included, in :data:`takestock.flows.KINDS` order.
    """
    best: dict[str, str] = {}
    for r in rows:
        party = str(r.get("party") or "")
        kind = str(r.get("kind") or "")
        if not party or kind not in flows.KIND_RANK:
            continue
        if party not in best or flows.KIND_RANK[kind] < flows.KIND_RANK[best[party]]:
            best[party] = kind
    counts = {k: 0 for k in flows.KINDS}
    for kind in best.values():
        counts[kind] += 1
    return {k: {"count": n, "label": flows.KIND_LABEL.get(k, (k, ""))[0]}
            for k, n in counts.items()}


def information_sharing(summary: Mapping, wording: Wording = WORDING) -> dict:
    """The flows join (``summary["flows"]``, :mod:`takestock.flows`) without asset names or legs.

    ``{}`` when the summary holds no flows. Otherwise ``register`` (its
    source, issue date, read time and flow count), ``basis``,
    ``sensitivity_floor``, ``totals`` (with ``by_class_labelled``, the
    per-class counts with their readable labels), ``matrix`` (one row per
    channel, assets and legs reduced to counts), ``requests`` (each named
    data request with the channels, flows and sensitive flows it would
    unblock), ``headline``, ``compliance_by_class``, ``by_external_category``,
    ``by_information_type``, ``parties_by_best_state`` and ``kind_labels``.

    ``headline`` holds two populations, both defined by structure rather than
    by channel name: ``outbound_unmeasured_hop``, the outbound flows on a
    channel with a blind spot on a leg or on its routing, and
    ``unmeasurable``, the flows no instrument could be pointed at, split by
    the compliance flag their own record gives them. Each counts flows,
    distinct parties and sensitive flows, and names only the channels that
    put the flows in that population.
    """
    payload = summary.get("flows") or {}
    rows = list(payload.get("flows") or [])
    if not rows:
        return {}
    totals = dict(payload.get("totals") or {})
    totals["by_class_labelled"] = {
        k: {"count": int(n), "label": flows.KIND_LABEL.get(k, (str(k), ""))[0]}
        for k, n in (totals.get("by_class") or {}).items()}
    channels = [_channel_row(r) for r in payload.get("channels") or []]
    declared = dict(payload.get("requests") or {})
    floor = str(payload.get("sensitivity_floor") or flows.SENSITIVITY_FLOOR)

    blind_hop = {c["channel"] for c in channels
                 for b in c["blind_spots"] if b["scope"] in ("leg", "routing")}
    hop_rows = [r for r in rows if str(r.get("direction", "")).lower() == "outbound"
                and blind_hop.intersection(r.get("channels") or [])]
    unjoined_rows = [r for r in rows if r.get("kind") == flows.KIND_UNJOINED]

    def shape(subset: list[Mapping], only: set[str]) -> dict:
        # Only the channels in ``only`` are named: a flow on several channels
        # would otherwise name channels that are measured beside the one that
        # put it here.
        return {
            "flows": len(subset),
            "parties": len({r["party"] for r in subset if r.get("party")}),
            "sensitive_flows": sum(1 for r in subset if r.get("sensitive")),
            "channels": sorted({c for r in subset
                                for c in (r.get("channels") or []) if c in only}),
        }

    unmeasurable = shape(unjoined_rows, {c["channel"] for c in channels
                                         if c["kind"] == flows.KIND_UNJOINED})
    by_compliance: dict[str, int] = {}
    for r in unjoined_rows:
        flag = str(r.get("compliance_flag") or "").strip() or wording.unrecorded_flag
        by_compliance[flag] = by_compliance.get(flag, 0) + 1
    unmeasurable["by_compliance"] = _by_count(by_compliance)

    requests = []
    for rid in totals.get("data_requests") or []:
        spec = declared.get(rid) or {}
        blocked = [c for c in channels if rid in c["data_requests"]]
        requests.append({
            "id": rid,
            "title": spec.get("title", ""),
            "owner": spec.get("owner", ""),
            "asked": spec.get("asked", ""),
            "note": spec.get("note", ""),
            "channels": [c["channel"] for c in blocked],
            "flows": sum(c["flows"] for c in blocked),
            "sensitive_flows": sum(c["sensitive_flows"] for c in blocked),
        })

    return {
        "register": {k: v for k, v in (payload.get("register") or {}).items()
                     if k in ("source", "issued", "read_at", "flows")},
        "basis": payload.get("basis", ""),
        "sensitivity_floor": floor,
        "totals": totals,
        "matrix": channels,
        "requests": requests,
        "headline": {
            "outbound_unmeasured_hop": shape(hop_rows, blind_hop),
            "unmeasurable": unmeasurable,
        },
        "compliance_by_class": dict(payload.get("compliance_by_class") or {}),
        "by_external_category": _tally(rows, "external_category"),
        "by_information_type": _tally(rows, "information_type"),
        "parties_by_best_state": _parties_by_best_state(rows),
        "kind_labels": {k: {"label": v[0], "gloss": v[1]}
                        for k, v in flows.KIND_LABEL.items()},
    }


# ── the rest of the executive part ─────────────────────────────────────────

def basis_caveat(dset: Mapping | None) -> dict:
    """The disposition-set record with its reader-facing sentences emptied.

    Digests, state and times stay under their own keys for provenance;
    ``headline`` and ``note`` are always blank, so a renderer asking whether
    there is anything to say about the set gets no.
    """
    out = dict(dset or {})
    out["headline"] = ""
    out["note"] = ""
    return out


def horizon(assets: Iterable[CryptoAsset], wording: Wording = WORDING) -> dict:
    """The hardware/software split of the weak findings, aggregates only.

    :func:`takestock.binding.hardware_software_split` with the wording's
    caveat, and its reason for each unplaced class where it has one; ``{}``
    when there are no weak findings.
    """
    split = binding.hardware_software_split(assets)
    if not split:
        return {}
    split["caveat"] = wording.horizon_caveat
    split["unplaced"] = [{"class": u["class"],
                          "reason": wording.unplaced_reasons.get(u["class"]) or u["reason"]}
                         for u in split["unplaced"]]
    return split


def executive(assets: Sequence[CryptoAsset], summary: Mapping, meta: Mapping,
              diff: Mapping[str, Any] | None = None, *,
              wording: Wording = WORDING,
              tracks: TrackTables | None = None,
              lens_rules: lenses.Rules = lenses.RULES,
              derivation: Derivation | None = None,
              programme: Mapping[str, Any] | None = None) -> dict:
    """The executive part: no asset's name, host or address; caller-supplied text as given.

    ``summary`` and ``meta`` are the observation's summary and run record;
    ``diff`` is :func:`takestock.diff.diff_observations` against the previous
    observation, or ``None``. ``derivation`` describes a derived observation
    (its trend is then unavailable and ``reread`` says what was read again).
    ``programme`` is a block the caller declares about the programme the
    inventory feeds; it is carried as given, ``{}`` when there is none.

    Keys: ``org``, ``observed`` (and ``observed_human``), ``reread``,
    ``tool``, ``title``, ``subtitle``, ``lenses`` (one row per lens),
    ``warnings`` (degraded, complete, whether scan evidence is held, the
    scan dates carried, the collectors that failed, the disposition set),
    ``posture`` (totals, graded and weak shares, the accepted breakout and
    each verdict with its label), ``depth``, ``missing_encryption``,
    ``migration_horizon``, ``work``, ``decisions``, ``not_measured``,
    ``estate``, ``trend``, ``programme`` and ``information_sharing``.
    """
    total = len(assets)
    by_verdict = summary.get("by_verdict", {}) or {}
    graded = sum(by_verdict.get(v, 0) for v in GRADED_VERDICTS)
    weak = by_verdict.get("weak", 0)
    ungraded = by_verdict.get("unknown", 0)
    observed = ((derivation.observation if derivation is not None else "")
                or str(meta.get("timestamp") or ""))
    carried = meta.get("carried_scan") or {}

    return {
        "org": meta.get("org", ""),
        "observed": observed,
        "observed_human": human_date(observed, wording),
        "reread": reread(derivation, wording),
        "tool": meta.get("tool", ""),
        "title": wording.title,
        "subtitle": wording.subtitle,
        "lenses": lenses.summarise(assets, lens_rules, wording.lens_wording),
        "warnings": {
            "degraded": bool(meta.get("degraded")),
            "complete": bool(meta.get("complete")),
            "active_scan": bool(meta.get("active_scan") or meta.get("carried_scan")),
            "scans_measured": list(carried.get("measured") or []),
            "failed_collectors": list(meta.get("failed_collectors", []) or []),
            "disposition_set": basis_caveat(meta.get("disposition_set")),
        },
        "posture": {
            "total": total,
            "graded": graded,
            "graded_share": _share(graded, total),
            "weak": weak,
            "weak_share_of_graded": _share(weak, graded),
            "ungraded": ungraded,
            "ungraded_share": _share(ungraded, total),
            "accepted": accepted_breakout(list(assets)),
            "by_verdict": {k: {"count": v, "label": wording.verdict_labels.get(k, k)}
                           for k, v in by_verdict.items()},
        },
        "depth": depth.summarise(assets),
        "missing_encryption": missing_encryption(assets, summary),
        "migration_horizon": horizon(assets, wording),
        "work": work_units(assets, tracks),
        "decisions": decisions_owed(assets, summary, meta, tracks=tracks, wording=wording),
        "not_measured": not_measured(summary, wording),
        "estate": estate_coverage(summary, wording),
        "trend": trend_for(diff, derivation, wording),
        "programme": dict(programme) if programme else {},
        "information_sharing": information_sharing(summary, wording),
    }


def engineer(assets: Sequence[CryptoAsset], summary: Mapping,
             meta: Mapping | None = None) -> dict:
    """Where an engineer reading the inventory should start; not a second inventory.

    ``rows``, ``actionable`` (graded weak), ``awaiting_evidence`` (not
    graded), ``by_source`` (rows per source, largest first),
    ``ungraded_tokens`` (``summary["ungraded"]``), ``work_unit_assets`` (the
    assets behind each unit of work, keyed as
    :func:`takestock.remediation.plan` keys its rows) and ``flow_assets``
    (the information flows each asset carries, from the flows join). This
    part may name assets; the executive part may not.
    """
    by_source: dict[str, int] = {}
    for a in assets:
        by_source[a.source] = by_source.get(a.source, 0) + 1
    return {
        "rows": len(assets),
        "actionable": sum(1 for a in assets if a.verdict == "weak"),
        "awaiting_evidence": sum(1 for a in assets if a.verdict == "unknown"),
        "by_source": _by_count(by_source),
        "ungraded_tokens": summary.get("ungraded", {}) or {},
        "work_unit_assets": remediation.unit_assets(list(assets)),
        "flow_assets": dict((summary.get("flows") or {}).get("by_asset") or {}),
    }
