"""The content of an architecture view: the estate picture, what to keep and change, the context.

Three builders read an observation's assets and return plain, JSON-ready
dicts. They compute what the view *says*; none of them computes where
anything is drawn, so any renderer (an inline SVG, a document's native
shapes, a slide) lays the same content out its own way.

* :func:`picture`: the estate as bands of boxes with edges between them. The
  boxes and edges are declared by the caller (usually from its target
  profile), because which parts an estate has and what each is called are
  facts about that estate. Each box declares a selector (``match``), and
  unless the caller declares the box's state outright, the state is
  **derived** by counting the observation through that selector, so a
  derived box cannot be shown as holding while the rows behind it grade
  weak.
* :func:`keep_and_change`: two columns from the same observation, counted by
  the same rules: what is working (the measured rows of each kind that
  usually holds, with their verdicts, weak ones included) and what is not
  (counts of assets carrying a flag, or with no grade, each with its unit
  and denominator).
* :func:`context`: how the weak findings split between hardware and
  software (:mod:`takestock.binding`), with the caller's declared risk
  trajectory and the partners that operate parts of the estate echoed beside
  it.

**Three states, and none is "clean".** A box is ``holding`` (measured, at or
above the baseline), ``below-baseline`` (at least one row grades weak or
carries a failing flag) or ``unmeasured`` (nothing graded it). ``unmeasured``
means unknown, never passed: a box whose selector matches nothing is still
drawn, in that state, so a mistyped selector shows up as a visibly unmeasured
box instead of a missing one, and a declared part of the estate that no
instrument reads is shown as exactly that.

Every sentence the builders put in their output (the legend, the glosses for
how an edge is known, the caveat beside the binding split, and the evidence
and unit of each keep-and-change row) comes from a :class:`Wording` with
plain defaults, so a caller can say them in its own words without changing
what is counted.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from . import binding
from .model import CryptoAsset

HOLDING = "holding"
BELOW = "below-baseline"
UNMEASURED = "unmeasured"

#: Verdicts that count as a measured failure for a box's state.
FAILING_VERDICTS = frozenset({"weak"})
#: Verdicts that are a measurement on the graded scale. ``unknown`` is the
#: absence of one, and ``n/a`` says the baseline does not apply.
MEASURED_VERDICTS = frozenset({"strong", "acceptable", "weak", "pqc"})
#: Flag families that are a measured failure even on an ungraded row: the
#: baseline asks for encryption that can be demonstrated, and a service that
#: answers in clear, or that may encrypt and would not say, has been looked
#: at and has not demonstrated it.
FAILING_FLAGS = frozenset({"plaintext", "unverified-encryption"})
#: The asset fields a selector may test for equality.
SELECTOR_FIELDS: tuple[str, ...] = ("data_state", "protocol", "source", "source_class")


def _frozen(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class Wording:
    """Every sentence :func:`picture`, :func:`context` and :func:`keep_and_change` emit.

    The defaults are plain. A mapping a caller passes replaces the default
    one whole; the keys each field needs are the ones in its default.
    """

    #: state -> legend label, for :data:`HOLDING`, :data:`BELOW`, :data:`UNMEASURED`.
    legend: Mapping[str, str] = field(default_factory=lambda: _frozen({
        HOLDING: "Measured, at or above the baseline",
        BELOW: "Below the baseline",
        UNMEASURED: "Not measured (unknown, not passed)",
    }))
    #: An edge's ``how_known`` value -> the gloss printed for it. The values
    #: are three of the configuration register's evidence strengths
    #: (:data:`takestock.cmdb.EVIDENCE_STRENGTH`); an edge with any other value
    #: gets an empty gloss.
    how_known: Mapping[str, str] = field(default_factory=lambda: _frozen({
        "measured": "Measured: an instrument observed it",
        "declared": "Declared: a person or document states it",
        "inferred": "Inferred: reasoned from other evidence",
    }))
    #: Printed beside the hardware/software split in :func:`context`.
    binding_caveat: str = binding.CAVEAT
    #: keep-and-change "working" row key -> its evidence sentence.
    working: Mapping[str, str] = field(default_factory=lambda: _frozen({
        "certificates": "Certificates",
        "at-rest": "Data at rest",
        "platform-integrity": "Platform integrity",
        "https-edge": "Web services that redirect to HTTPS",
    }))
    #: keep-and-change "not working" row key -> (evidence sentence, unit).
    not_working: Mapping[str, tuple[str, str]] = field(default_factory=lambda: _frozen({
        "cleartext": ("Assets that answer in clear text", "assets"),
        "cleartext-exposure": ("Assets exposed by a clear-text service", "assets"),
        "unverified": ("Assets whose encryption could not be verified", "assets"),
        "weak-floor": ("Assets below the baseline floor", "assets"),
        "quantum-kex": ("Key exchange open to a quantum computer", "assets"),
        "quantum-signature": ("Signatures or authentication keys open to a quantum computer",
                              "assets"),
        "unknown": ("Assets with no grade", "assets"),
        "no-instrument": ("Declared asset classes no instrument reads",
                          "declared asset classes"),
        "pq-unrecorded": ("Suppliers with no recorded post-quantum position", "organisations"),
        "undeclared": ("Third parties found but not declared", "organisations"),
    }))


#: The default words.
WORDING = Wording()


# ── selectors and state ────────────────────────────────────────────────────


def flag_families(asset: CryptoAsset) -> set[str]:
    """Every flag family on ``asset`` (the part of each flag before ``:``).

    Informational flags are included. A selector or a count may need a fact
    such as ``http-redirect`` as much as a finding, so nothing is filtered.
    """
    return {flag.split(":")[0] for flag in asset.flags}


def matches(asset: CryptoAsset, selector: Mapping[str, Any]) -> bool:
    """Whether ``asset`` satisfies every clause of ``selector``.

    Clauses AND together, and each tests a field the asset already carries:
    equality on each of :data:`SELECTOR_FIELDS`; ``internet_facing`` as a
    boolean; ``flag``, a flag family the asset carries; ``any_flag``, a list
    of which it carries at least one. An empty selector matches nothing, so a
    box that declares none never takes in the whole estate.
    """
    if not selector:
        return False
    for key in SELECTOR_FIELDS:
        want = selector.get(key)
        if want is not None and getattr(asset, key, "") != want:
            return False
    facing = selector.get("internet_facing")
    if facing is not None and bool(asset.internet_facing) is not bool(facing):
        return False
    family = selector.get("flag")
    if family is not None and family not in flag_families(asset):
        return False
    any_of = selector.get("any_flag")
    if any_of and not (set(any_of) & flag_families(asset)):
        return False
    return True


def tally(assets: Iterable[CryptoAsset]) -> dict[str, int]:
    """How many of ``assets`` carry each verdict, in first-seen order."""
    out: dict[str, int] = {}
    for a in assets:
        out[a.verdict] = out.get(a.verdict, 0) + 1
    return out


def node_state(by_verdict: Mapping[str, int], families: set[str], declared: str = "") -> str:
    """A box's state from what its rows hold.

    A ``declared`` state wins: some parts of an estate cannot be graded by any
    selector (a platform a third party runs, or one not yet built), and the
    caller says so. Otherwise one failing row, by verdict or by a flag in
    :data:`FAILING_FLAGS`, makes the box ``below-baseline``; any measured
    verdict makes it ``holding``; and anything else, including rows found but
    not graded, is ``unmeasured``.
    """
    if declared:
        return declared
    if any(by_verdict.get(v) for v in FAILING_VERDICTS) or (families & FAILING_FLAGS):
        return BELOW
    if sum(n for v, n in by_verdict.items() if v in MEASURED_VERDICTS):
        return HOLDING
    return UNMEASURED


def node_reason(node: Mapping[str, Any]) -> str:
    """Why a box could not be measured, or ``""`` for a box that was.

    Applies to a box whose state was declared or derived as ``unmeasured``.
    Its ``note`` (why nothing measures it) comes first and its ``detail``
    (what it is) is the fallback, because for such a box the reason is the
    finding.
    """
    if not (node.get("state_declared") or str(node.get("state", "")) == UNMEASURED):
        return ""
    return str(node.get("note") or node.get("detail") or "")


# ── the picture ────────────────────────────────────────────────────────────


def _box(node: Mapping[str, Any], assets: Sequence[CryptoAsset]) -> dict:
    selector = node.get("match") or {}
    rows = [a for a in assets if matches(a, selector)] if selector else []
    by_verdict = tally(rows)
    families: set[str] = set()
    for a in rows:
        families |= flag_families(a)
    return {
        "id": str(node.get("id", "")),
        "label": str(node.get("label", "")),
        "detail": str(node.get("detail", "")),
        "state": node_state(by_verdict, families, str(node.get("state", ""))),
        "state_declared": bool(node.get("state")),
        "matched": len(rows),
        "by_verdict": by_verdict,
        # Measured rows, and the rows that fail. A failing row is one graded
        # weak or carrying a failing flag, counted once if both; an ungraded
        # row with a failing flag fails without being measured, so ``below``
        # can exceed ``measured``.
        "measured": sum(n for v, n in by_verdict.items() if v in MEASURED_VERDICTS),
        "below": sum(1 for a in rows if a.verdict in FAILING_VERDICTS
                     or (flag_families(a) & FAILING_FLAGS)),
        "note": str(node.get("note", "")),
        "outline": str(node.get("outline", "")),
    }


def picture(assets: Iterable[CryptoAsset], spec: Mapping[str, Any] | None,
            wording: Wording = WORDING) -> dict:
    """The estate picture's content, or ``{}`` when ``spec`` is empty.

    ``spec`` declares the picture: ``title``; ``bands``, each with ``id``,
    ``label``, ``note`` and ``nodes``; each node with ``id``, ``label``,
    ``detail``, ``match`` (a selector, see :func:`matches`), and optionally
    ``state`` (a declared state), ``note`` and ``outline``; ``edges``, each
    with ``id``, ``from``, ``to``, ``label``, ``kind`` (``solid`` when
    absent) and ``how_known``; an optional ``overlay`` (``label``, ``spans``,
    ``excludes_note``); and ``caveats``. Entries that are not mappings are
    skipped.

    Each node in the result carries its ``state`` (declared, or derived by
    :func:`node_state`), ``matched`` (rows its selector found),
    ``by_verdict``, ``measured`` (rows with a verdict in
    :data:`MEASURED_VERDICTS`) and ``below`` (rows graded weak or carrying a
    flag in :data:`FAILING_FLAGS`; it can exceed ``measured``), so a renderer
    can print the counts as well as the state. A declared state is not
    checked against the rows. The result holds no coordinates.
    """
    if not spec:
        return {}
    population = list(assets)
    bands = []
    for band in spec.get("bands", []) or []:
        if not isinstance(band, Mapping):
            continue
        bands.append({
            "id": str(band.get("id", "")),
            "label": str(band.get("label", "")),
            "note": str(band.get("note", "")),
            "nodes": [_box(node, population) for node in band.get("nodes", []) or []
                      if isinstance(node, Mapping)],
        })
    edges = []
    for edge in spec.get("edges", []) or []:
        if not isinstance(edge, Mapping):
            continue
        how_known = str(edge.get("how_known", ""))
        edges.append({
            "id": str(edge.get("id", "")),
            "frm": str(edge.get("from", "")),
            "to": str(edge.get("to", "")),
            "label": str(edge.get("label", "")),
            "kind": str(edge.get("kind", "solid")),
            "how_known": how_known,
            "how_known_label": wording.how_known.get(how_known, ""),
        })
    overlay = spec.get("overlay") or {}
    return {
        "title": str(spec.get("title", "")),
        "bands": bands,
        "edges": edges,
        "overlay": {
            "label": str(overlay.get("label", "")),
            "spans": [str(x) for x in (overlay.get("spans", []) or [])],
            "excludes_note": str(overlay.get("excludes_note", "")),
        } if overlay else {},
        "caveats": [str(c) for c in (spec.get("caveats", []) or [])],
        "legend": [{"state": state, "label": wording.legend[state]}
                   for state in (HOLDING, BELOW, UNMEASURED)],
    }


# ── context, and what to keep and what to change ───────────────────────────


def context(assets: Iterable[CryptoAsset], *, risk_trajectory: str = "",
            partners: Iterable[Any] = (), wording: Wording = WORDING) -> dict:
    """How the weak findings split by binding, with the caller's declared context.

    ``finding_binding`` counts the ``weak`` rows by
    :func:`takestock.binding.binding_of` (hardware, software or unknown), in
    first-seen order. ``risk_trajectory`` is echoed as given: the direction
    the risk is moving is the organisation's own assessment, not a
    measurement. ``partners`` is a list of mappings, each with ``name`` and
    ``operates`` (the parts of the estate it runs); entries that are not
    mappings are skipped.
    """
    split: dict[str, int] = {}
    for a in assets:
        if a.verdict != "weak":
            continue
        b = binding.binding_of(a.data_state, a.protocol, a.role or "", a.software or "")
        split[b] = split.get(b, 0) + 1
    return {
        "finding_binding": split,
        "binding_caveat": wording.binding_caveat,
        "risk_trajectory": str(risk_trajectory or ""),
        "partners": [
            {"name": str(p.get("name", "")),
             "operates": [str(x) for x in (p.get("operates", []) or [])]}
            for p in (partners or []) if isinstance(p, Mapping)
        ],
    }


#: Each "working" row: key -> the ``data_state`` whose graded rows it counts,
#: or ``None`` for a row counted by a flag family (:data:`WORKING_FLAGS`).
WORKING_STATES: Mapping[str, str | None] = _frozen({
    "certificates": "certificate",
    "at-rest": "at-rest",
    "platform-integrity": "platform-integrity",
    "https-edge": None,
})
#: The flag family each flag-counted "working" row counts.
WORKING_FLAGS: Mapping[str, str] = _frozen({"https-edge": "http-redirect"})

#: Each "not working" row: key -> (what it counts, what its denominator is).
#: What it counts is a flag family, or ``verdict:unknown`` for ungraded rows;
#: the denominator is ``all`` (every asset), ``estate`` (declared asset
#: classes) or ``third-party`` (outside organisations).
NOT_WORKING: Mapping[str, tuple[str, str]] = _frozen({
    "cleartext": ("plaintext", "all"),
    "cleartext-exposure": ("cleartext-exposure", "all"),
    "unverified": ("unverified-encryption", "all"),
    "weak-floor": ("weak-floor", "all"),
    "quantum-kex": ("quantum-vulnerable-kex", "all"),
    "quantum-signature": ("quantum-vulnerable-signature", "all"),
    "unknown": ("verdict:unknown", "all"),
    "no-instrument": ("no-instrument", "estate"),
    "pq-unrecorded": ("pq-roadmap-unrecorded", "third-party"),
    "undeclared": ("third-party-undeclared", "third-party"),
})


def keep_and_change(assets: Iterable[CryptoAsset], wording: Wording = WORDING) -> dict:
    """What is working and what is not, counted from one observation by one set of rules.

    ``working`` rows carry ``key``, ``evidence``, ``measured`` (rows of the
    row's ``data_state`` with a verdict in :data:`MEASURED_VERDICTS`, weak
    ones included, or for ``https-edge`` the assets carrying the
    ``http-redirect`` flag) and ``by_verdict``, which says how many of them
    are weak. ``not_working`` rows carry ``key``, ``unit``, ``evidence``,
    ``count`` (assets carrying the row's flag, or with verdict ``unknown``)
    and ``of``, the denominator: every asset, the declared asset classes, or
    the third parties (:data:`NOT_WORKING`), so a count is never printed
    without saying what it is a count of. Rows that count zero are left out.
    ``total`` is the number of assets.
    """
    population = list(assets)

    def flagged(family: str) -> int:
        return sum(1 for a in population if family in flag_families(a))

    working = []
    for key, state in WORKING_STATES.items():
        if state is None:
            measured, by_verdict = flagged(WORKING_FLAGS[key]), {}
        else:
            by_verdict = tally(a for a in population if a.data_state == state)
            measured = sum(by_verdict.get(v, 0) for v in MEASURED_VERDICTS)
        working.append({"key": key, "evidence": wording.working[key],
                        "measured": measured, "by_verdict": by_verdict})

    denominators = {
        "all": len(population),
        "estate": sum(1 for a in population if a.data_state == "estate"),
        "third-party": sum(1 for a in population if a.data_state == "third-party"),
    }
    not_working = []
    for key, (counts, of) in NOT_WORKING.items():
        if counts == "verdict:unknown":
            count = sum(1 for a in population if a.verdict == "unknown")
        else:
            count = flagged(counts)
        evidence, unit = wording.not_working[key]
        not_working.append({"key": key, "unit": unit, "evidence": evidence,
                            "count": count, "of": denominators[of]})

    return {
        "working": [r for r in working if r["measured"]],
        "not_working": [r for r in not_working if r["count"]],
        "total": len(population),
    }
