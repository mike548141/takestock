"""Judge a stored observation again under the readings in force.

An observation's ``assets.json`` holds what the collectors measured and, beside
each measurement, the readings as they stood when the run ended. Several of
those readings are judgements over data that can change after the run: the
port table, the grading baseline, the Windows end-of-servicing table, the
disposition overlay, the standards requirement set and the information-sharing
channel map. A reader of a stored observation (a report, a workbook, the
report view in :mod:`takestock.report_view`) therefore applies them again in
memory before drawing anything. The observation itself is never rewritten:
``assets.json`` stays the record of what was believed when the run happened,
and only the view is current.

:func:`rejudge` is that sequence. It takes everything it reads as arguments
and holds no wording of its own: after the dispositions and the standards
reading, the caller's ``voice`` hook is told which fields they wrote, so it
may rewrite them (by default the text stays as written).

The order, and why
==================

1. **The listener-only marker** (:func:`takestock.plaintext.rederive_host_listeners`).
   First: disposition rules select on the flags it moves.
2. **The post-quantum flag family** (:meth:`Policy.annotate_quantum_exposure`).
   Before the dispositions, which select on these flags and date their
   post-quantum deadline from them.
3. **The Windows support band** (:func:`takestock.lifecycle.derive_windows_support`
   with ``rederive=True``), its roll-up (``summary["lifecycle"]``) and the
   support-horizon gap counted over it (:func:`refresh_support_gap`). Before
   the dispositions, as in :func:`takestock.normalise.finalise`: a rule may
   select on what the derivation writes into ``extra``.
4. **The post-quantum readiness roll-up** (``summary["pq_readiness"]``), a
   count over the rows step 2 derived again.
5. **The dispositions**, from the profile's overlay, and the integrity check on
   the entries that produced them (``summary["disposition_integrity"]``).
   Skipped when there is no profile: see :func:`rejudge`.
6. **The standards reading** (:func:`apply_standards`) and **the citations**
   (:meth:`Policy.annotate_citations`). After the dispositions; neither moves a
   verdict.
7. **The information-sharing join** (:func:`takestock.flows.build`). After the
   dispositions and the standards reading, because it reads each row's graded
   verdict. Skipped when there is no profile, as the dispositions are.
8. **The evidence rung** (:func:`takestock.depth.stamp`). Last, as in
   :func:`takestock.normalise.finalise`: it reads the finished row, and the
   passes above can write flags.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import config, coverage, depth, flows, lifecycle, sge
from .disposition import apply_all, integrity_problems, load_dispositions_for_target, set_digest
from .model import CryptoAsset
from .normalise import pq_readiness_summary
from .plaintext import PortTable, rederive_host_listeners
from .policy import Policy

#: ``voice(rows, fields)`` rewrites the named text fields of each row in place.
Voice = Callable[[Iterable[Any], Iterable[str]], None]

#: Names what an information-sharing gap asks about, or None for any other gap.
GapIdentity = Callable[[object], "str | None"]

#: The row fields a disposition writes in words.
DISPOSITION_TEXT_FIELDS: tuple[str, ...] = ("disposition_reason", "disposition_until")

#: The row fields the standards reading writes in words.
STANDARDS_TEXT_FIELDS: tuple[str, ...] = ("standards_requirement", "standards_observed")

#: The summary's lists that run parallel to ``gaps``, one value per gap.
GAP_AXES: tuple[str, ...] = ("gap_kinds", "gap_required", "gap_impacts", "gap_impact_kinds",
                             "gap_harvests", "gap_natures")


def as_written(rows: Iterable[Any], fields: Iterable[str]) -> None:
    """The neutral ``voice``: every text field stays as the pass wrote it."""
    return None


# ── what an information-sharing gap asks about ───────────────────────────────

#: A leg gap: ``channel 'Mail', leg 'relay': …``.
_LEG_GAP = re.compile(r"^(channel '.*?', leg '.*?'):")
#: A data-request gap: ``data request R1 (title): …`` or ``data request R1: …``.
_REQUEST_GAP = re.compile(r"^data request (\S+?)(?=[ :])")
#: The missing-register gap: ``<path> (the information-sharing register export): …``.
_REGISTER_GAP = re.compile(r"^(\S+ \(the information-sharing register export\)):")


def flow_gap_identity(text: object) -> str | None:
    """What an information-sharing gap asks about, or None for any other gap.

    A leg gap is its channel and leg (the text up to its first colon); a data
    request its id; the missing register its declared path. A leg gap embeds
    the channel map's own words, so rewording the map changes the gap's text;
    keyed on what it asks about, the map in force replaces the stale wording
    rather than being listed beside it.
    """
    t = str(text)
    for pattern, label in ((_LEG_GAP, "{}"), (_REQUEST_GAP, "data request {}"),
                           (_REGISTER_GAP, "{}")):
        m = pattern.match(t)
        if m:
            return label.format(m.group(1))
    return None


# ── the record of one re-judging ─────────────────────────────────────────────

@dataclass(frozen=True)
class Rejudged:
    """What one :func:`rejudge` did, beyond the rows, summary and run record it changed.

    ``listener_rows_moved`` counts the rows step 1 read again as listener-only.
    ``dispositions_reapplied`` is False when there was no profile, and the
    stored tracks stand; ``disposition_digest`` is then empty.
    ``flow_gaps_added`` counts the information-sharing gaps the observation did
    not carry and now does.
    """

    listener_rows_moved: int
    dispositions_reapplied: bool
    disposition_digest: str
    flow_gaps_added: int


def rejudge(assets: list[CryptoAsset], summary: dict, meta: dict,
            target: Mapping[str, Any] | None, *,
            port_table: PortTable | None = None,
            baseline: Mapping[str, Any] | None = None,
            repo: Path | None = None,
            inbox: Path | None = None,
            voice: Voice = as_written,
            gap_identity: GapIdentity = flow_gap_identity) -> Rejudged:
    """Apply the readings in force to one stored observation, in place.

    ``assets`` are the stored rows as objects (:func:`takestock.model.load_assets`);
    ``summary`` is the observation's summary and ``meta`` its run record (only
    ``meta["complete"]`` is written, lowered when a required gap is added). All
    three are changed in place; nothing is written to disk. ``target`` is the
    profile the observation was taken under.

    ``port_table`` and ``baseline`` default to takestock's
    (:func:`takestock.config.load_port_encryption`,
    :func:`takestock.config.load_baseline`). ``repo`` is the workspace the
    channel map's register path resolves against (None: the workspace in
    effect). ``inbox``, when given, is where the register is read from unless
    :func:`takestock.config.set_inbox` or ``TAKESTOCK_INBOX`` already names a
    place, which then stands. ``voice`` is told which text fields the
    dispositions and the standards reading wrote, so a caller can put them in
    its own words. ``gap_identity`` names
    what a stored information-sharing gap asks about; pass one that also knows
    an earlier wording of those gaps.

    **With no profile, nothing the profile owns is applied** (the dispositions
    and the information-sharing join). Applying the dispositions from an empty
    profile would drop the organisation's whole overlay and grade every row
    against the generic rules alone, which is a worse reading than the stored
    one; and the join would find no channel map and write an empty payload over
    a stored one. The stored tracks and payload stand, and
    ``dispositions_reapplied`` says so.
    """
    if port_table is None:
        port_table = config.load_port_encryption()
    if baseline is None:
        baseline = config.load_baseline()
    profile: Mapping[str, Any] = target or {}

    moved = rederive_host_listeners(assets, port_table)
    Policy(dict(baseline)).annotate_quantum_exposure(assets)

    lifecycle.derive_windows_support(assets, config.load_windows_lifecycle(), rederive=True)
    summary["lifecycle"] = lifecycle.lifecycle_summary(assets)
    refresh_support_gap(summary, assets, profile)
    summary["pq_readiness"] = pq_readiness_summary(assets)

    digest = ""
    if profile:
        rules = load_dispositions_for_target(dict(profile))
        apply_all(assets, rules)
        voice(assets, DISPOSITION_TEXT_FIELDS)
        digest = set_digest(rules)
        # From the entries that produced the tracks just applied, so the
        # warning describes the count drawn beside it.
        summary["disposition_integrity"] = integrity_problems(rules, assets)

    apply_standards(assets, profile, voice=voice)
    # Only the citations move: each asset is graded on a throwaway copy and
    # only the record of which baseline rows answered is kept.
    Policy(dict(baseline)).annotate_citations(assets)

    added = 0
    if profile:
        with _inbox_handed_over(inbox):
            payload, flow_gaps = flows.build(profile, repo, assets)
        added = rejoin_flows(assets, summary, meta, payload, flow_gaps, gap_identity)

    depth.stamp(assets)
    return Rejudged(listener_rows_moved=moved, dispositions_reapplied=bool(profile),
                    disposition_digest=digest, flow_gaps_added=added)


def apply_standards(assets: list[CryptoAsset], target: Mapping[str, Any], *,
                    voice: Voice = as_written) -> int:
    """Mark every asset that breaches a MUST of a named external standard; the count.

    The profile's mail domains are the ones checked; its bulk-mail and parked
    domains are read as :func:`takestock.sge.apply_conformance` expects.
    Idempotent: the fields are written from the same evaluation every time.
    """
    profile = dict(target)
    domains = list((profile.get("discovery") or {}).get("email_domains") or [])
    marked = sge.apply_conformance(assets, domains,
                                   bulk_mail_domains=sge.bulk_mail_domains(profile),
                                   parked=tuple(sge.parked_domains(profile)))
    voice(assets, STANDARDS_TEXT_FIELDS)
    return marked


@contextmanager
def _inbox_handed_over(inbox: Path | None) -> Iterator[None]:
    """``TAKESTOCK_INBOX`` set to ``inbox`` for the block, where nothing names one yet."""
    name = config.INBOX_ENV_VAR
    handed = inbox is not None and name not in os.environ
    if handed:
        os.environ[name] = str(inbox)
    try:
        yield
    finally:
        if handed:
            os.environ.pop(name, None)


def rejoin_flows(assets: list[CryptoAsset], summary: dict, meta: dict,
                 payload: dict, flow_gaps: list,
                 gap_identity: GapIdentity = flow_gap_identity) -> int:
    """Put a fresh information-sharing join onto a stored observation; the gaps added.

    ``payload`` and ``flow_gaps`` are what :func:`takestock.flows.build`
    returned. Gaps the observation does not carry are appended to the summary's
    gap list and every parallel list (:data:`GAP_AXES`); gaps it does carry are
    read again in place (:func:`refresh_flow_gaps`). ``meta["complete"]`` moves
    down when a required gap is added and never back up: a stored gap does not
    say which collector raised it, so a gap the map has since closed survives
    rather than being guessed away. The rows' flow annotation and
    ``summary["flows"]`` are replaced.
    """
    known = {str(g) for g in summary.get("gaps") or []}
    known_ids = {gap_identity(t) for t in known} - {None}
    added = [g for g in flow_gaps if str(g) not in known and gap_identity(g) not in known_ids]
    prior = len(summary.get("gaps") or [])

    def _merge(key: str, values: list, fill: object) -> None:
        # Padded to the gap count first: a summary written before an axis
        # existed carries a short list, or none, and appending to that would
        # slide every new value under another gap.
        have = list(summary.get(key) or [])
        summary[key] = have + [fill] * (prior - len(have)) + values

    summary["gaps"] = list(summary.get("gaps") or []) + [str(g) for g in added]
    _merge("gap_kinds", coverage.kinds(added), coverage.UNCLASSIFIED)
    _merge("gap_required", [coverage.is_required(g) for g in added], True)
    _merge("gap_impacts", coverage.impacts(added), "")
    _merge("gap_impact_kinds", coverage.impact_kinds(added), coverage.IMPACT_UNWRITTEN)
    _merge("gap_harvests", coverage.harvests(added), "")
    _merge("gap_natures", coverage.natures(added), coverage.NATURE_UNSTATED)
    refresh_flow_gaps(summary, flow_gaps, gap_identity)
    if coverage.required_gaps(added):
        meta["complete"] = False
    # Idempotent, and it clears the key on a row no flow rides, so a corrected
    # map leaves no withdrawn sentence behind.
    flows.annotate(assets, payload)
    summary["flows"] = payload
    return len(added)


def refresh_flow_gaps(summary: dict, flow_gaps: list,
                      gap_identity: GapIdentity = flow_gap_identity) -> None:
    """Read every information-sharing gap the summary already carries from a fresh join.

    The gap's text and its five described axes are replaced, each at the gap's
    own position; ``gap_required`` is left as stored.
    """
    fresh = {gap_identity(g): g for g in flow_gaps if gap_identity(g)}
    if not fresh:
        return
    axes = (("gap_kinds", coverage.kinds), ("gap_impacts", coverage.impacts),
            ("gap_impact_kinds", coverage.impact_kinds),
            ("gap_harvests", coverage.harvests), ("gap_natures", coverage.natures))
    gaps_now = list(summary.get("gaps") or [])
    for i, text in enumerate(gaps_now):
        g = fresh.get(gap_identity(text))
        if g is None:
            continue
        gaps_now[i] = str(g)
        for key, fn in axes:
            vals = list(summary.get(key) or [])
            if i < len(vals):
                vals[i] = fn([g])[0]
                summary[key] = vals
    summary["gaps"] = gaps_now


def refresh_support_gap(summary: dict, assets: list[CryptoAsset],
                        target: Mapping[str, Any] | None = None) -> None:
    """Count the endpoint support-horizon gap again over the re-derived rows, in place.

    The gap is a count over the rows' ``support_status``, which step 3 derives
    again on every read, while the stored gap was written before the band was
    derived. The stored gap (found by
    :data:`takestock.readers.endpoint_coverage.SUPPORT_TOKEN`) is replaced at
    its own position, text and axes, so no other gap's axes move. Where every
    device now carries a status it is removed from the gap list and every
    parallel list. A summary that stored no support gap is left with none, and
    ``complete`` is not raised by a removal. ``target`` is passed for the
    evidence a profile adds to a control family, as the observe-time check had
    it.
    """
    from .readers import endpoint_coverage

    gaps_now = [str(g) for g in summary.get("gaps") or []]
    at = [i for i, t in enumerate(gaps_now) if t.startswith(endpoint_coverage.SUPPORT_TOKEN)]
    if not at:
        return
    fresh = list(endpoint_coverage.support_gaps(assets, target))
    drop = set(at)
    if fresh:
        first = at[0]
        drop.discard(first)
        g = fresh[0]
        gaps_now[first] = str(g)
        values: dict[str, object] = {
            "gap_kinds": coverage.kinds([g])[0], "gap_required": coverage.is_required(g),
            "gap_impacts": coverage.impacts([g])[0],
            "gap_impact_kinds": coverage.impact_kinds([g])[0],
            "gap_harvests": coverage.harvests([g])[0], "gap_natures": coverage.natures([g])[0],
        }
        for key, value in values.items():
            vals = list(summary.get(key) or [])
            if first < len(vals):
                vals[first] = value
                summary[key] = vals
    summary["gaps"] = gaps_now
    if not drop:
        return
    for key in ("gaps", *GAP_AXES, "gap_origins"):
        column = summary.get(key)
        if isinstance(column, list):
            summary[key] = [v for i, v in enumerate(column) if i not in drop]
