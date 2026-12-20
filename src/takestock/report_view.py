"""The report view: one observation, judged again under the readings in force, as one file.

A page that shows an observation (findings, grading, fixes, the staged report)
draws from data takestock derives. This module writes that data as one
documented JSON document, ``report-view.json``, so a page can be built by any
program that reads the format, without importing takestock. The format is
described in ``docs/REPORT-VIEW.md`` and checked by the JSON Schema bundled at
``takestock/data/report-view.schema.json``.

Top-level keys, in order:

``format``
    Always :data:`FORMAT`.
``version``
    :data:`VERSION`, an integer. It rises when a field is removed or renamed
    or its meaning changes; a field added does not raise it.
``observation``
    The run record (:func:`run_record`), with the disposition basis the view
    was judged under (``disposition_set``).
``rows``
    One object per asset, every :class:`takestock.model.CryptoAsset` field,
    after :func:`takestock.rejudge.rejudge`.
``summary``
    ``summary.json`` after re-judging, with the plug-in summaries a staged
    report reads lifted to the top (:func:`lift_summary`).
``diff``
    :func:`takestock.diff.diff_observations` against an earlier observation,
    or null.
``stages``
    :func:`takestock.stages.build`: what the staged report says, with the
    estate picture as content (nodes and edges, no geometry).
``evidence``
    :func:`takestock.evidence.build`: re-run commands, fix records, standards
    and dispensation payloads, index-aligned with ``rows``.
``labels``
    Every vocabulary a page draws by (:func:`labels`), so a page needs nothing
    from takestock's code.
``markdown``
    The field paths whose text may carry Markdown (:data:`MARKDOWN_PATHS`).

**No path of the machine that built it.** A view is meant to be handed to
other programs and may end up on a published page, so the absolute paths of
the workspace, the inbox and the home directory are written relative to them
(:func:`portable`) and the run record's absolute profile path is left out. A
view that still holds one of those paths is refused (:func:`machine_paths`).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from . import config, coverage, diff, dispensation, disposition, evidence, remediation, sge
from . import stages as stages_mod
from .model import VERDICT_ORDER, CryptoAsset, load_assets
from .plaintext import PortTable
from .rejudge import Rejudged, Voice, as_written, rejudge
from .util import fresh_file

#: The ``format`` value every report view carries.
FORMAT = "takestock-report-view"
#: The format's version (see the module docstring for when it rises).
VERSION = 1
#: The file name :func:`write` uses when given a directory, and the CLI's default.
FILE_NAME = "report-view.json"
#: The bundled JSON Schema the format is checked against.
SCHEMA_FILE = "report-view.schema.json"

#: The inventory a finished observation holds.
BOM_FILE = "bom.cdx.json"
#: The rows, the summary.
ASSETS_FILE = "assets.json"
SUMMARY_FILE = "summary.json"

#: Summary key a staged report reads -> the plug-in whose summary it is.
LIFTED_SUMMARIES: tuple[tuple[str, str], ...] = (
    ("estate", "estate"),
    ("third_party", "falcon_dns"),
    ("flows", "flows"),
)

#: The ``summary.json`` key of a derived observation's record, and the key, inside
#: it, of the record of the observation it was derived from (:mod:`takestock.rerun`).
RERUN_KEY = "rerun"
RERUN_CHAIN_KEY = "from_rerun"

#: Run-record keys a view never carries: they name a place on the machine.
MACHINE_KEYS: frozenset[str] = frozenset({"target_absolute"})

#: Fields whose text may carry Markdown, as paths from the top of the view.
#: ``[]`` stands for any list index and ``*`` for any object key. Every other
#: string is plain text (an identifier, a command, a class name).
MARKDOWN_PATHS: tuple[tuple[str, ...], ...] = (
    ("rows", "[]", "disposition_reason"),
    ("rows", "[]", "notes"),
    ("rows", "[]", "role"),
    ("summary", "gaps", "[]"),
    ("summary", "flows", "channels", "[]", "note"),
    ("summary", "flows", "channels", "[]", "legs", "[]", "would_measure"),
    ("summary", "gap_harvests", "[]"),
    ("summary", "flows", "requests", "*", "note"),
    ("stages", "architect", "remediation", "rows", "[]", "kind"),
    ("stages", "architect", "remediation", "rows", "[]", "fix"),
    ("stages", "architect", "remediation", "kinds", "[]", "kind"),
    ("stages", "architect", "remediation", "kinds", "[]", "fix"),
    ("stages", "architect", "remediation", "axes", "[]", "source"),
    ("stages", "architect", "remediation", "axes", "[]", "note"),
    ("stages", "architect", "remediation", "order", "principle"),
    ("stages", "architect", "remediation", "order", "note"),
    ("stages", "executive", "information_sharing", "matrix", "[]", "note"),
    ("stages", "executive", "information_sharing", "requests", "[]", "note"),
    ("evidence", "fixes", "*", "switch"),
    ("evidence", "fixes", "*", "breaks"),
    ("evidence", "fixes", "*", "verdict"),
    ("evidence", "fixes", "*", "why"),
    ("evidence", "fixes", "*", "note"),
    ("evidence", "fixes", "*", "cite"),
    ("evidence", "fixes", "*", "gloss"),
    ("evidence", "standards", "authorities", "*", "note"),
    ("evidence", "standards", "cites", "*", "[]", "note"),
)


# ── reading an observation ───────────────────────────────────────────────────

def _read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _tool(bom_metadata: Mapping[str, Any], fallback_version: str) -> str:
    """``"<name> <version>"`` of the tool named in CycloneDX ``metadata.tools``."""
    tools = bom_metadata.get("tools") or {}
    components = tools.get("components") if isinstance(tools, Mapping) else tools
    for c in components or []:
        if isinstance(c, Mapping) and c.get("name"):
            return f"{c['name']} {c.get('version', '')}".strip()
    return f"takestock {fallback_version}".strip()


def _derived_from(record: Mapping[str, Any], stamp: str, rows: Iterable[Mapping] | None) -> dict:
    """``derived_from`` for a derived observation's ``rerun`` record.

    The chain is walked back to the full observation. Each reader is named
    once, at its latest re-read (``rereads``, oldest first), with the date its
    input was collected where its rows give one (``collected``).
    """
    from .cmdb import read_dates

    steps: list[tuple[str, list[str]]] = []
    named: set[str] = set()
    at = stamp
    node: Any = record
    while isinstance(node, Mapping) and node.get("from_observation"):
        readers = [str(n) for n in node.get("plugins") or [] if str(n) not in named]
        named.update(readers)
        if readers:
            steps.append((at, readers))
        at = str(node["from_observation"])
        node = node.get(RERUN_CHAIN_KEY)
    dates = read_dates({RERUN_KEY: record}, stamp, rows or ())
    collected = dict(dates.collected) if dates else {}
    return {
        "observation": at,
        "readers": [r for _, group in reversed(steps) for r in group],
        "reread": stamp,
        "rereads": [{"at": when, "readers": group,
                     "collected": {r: collected[r] for r in group if r in collected}}
                    for when, group in reversed(steps)],
    }


def run_record(summary: Mapping[str, Any], bom_metadata: Mapping[str, Any] | None = None,
               rows: Iterable[Mapping] | None = None) -> dict:
    """The flat run record of one observation, from its summary and inventory metadata.

    ``timestamp`` (the observation's stamp), ``org``, ``tool``, ``target`` (the
    profile as the run recorded it; an absolute path is reduced to its file
    name), ``degraded`` (a collector failed), ``active_scan``,
    ``failed_collectors``, ``carried_scan`` (only on a run that carried an
    earlier scan), ``dispositions_digest``, ``derived_from`` (only on a derived
    observation; ``rows`` gives its readers' collection dates) and
    ``complete``.
    """
    o = dict(summary.get("observation") or {})
    target = str(o.get("target") or "")
    if target and Path(target).is_absolute():
        target = Path(target).name
    meta: dict[str, Any] = {
        "timestamp": str(o.get("stamp") or ""),
        "org": str(o.get("organisation") or ""),
        "tool": _tool(bom_metadata or {}, str(o.get("tool_version") or "")),
        "target": target,
        "degraded": bool(summary.get("collector_failures")),
        "active_scan": bool(o.get("scan")),
        "failed_collectors": list(o.get("failed_collectors") or []),
    }
    if summary.get("carried_scan"):
        meta["carried_scan"] = summary["carried_scan"]
    meta["dispositions_digest"] = str(o.get("dispositions_digest") or "")
    record = summary.get(RERUN_KEY)
    if isinstance(record, Mapping) and record.get("from_observation"):
        meta["derived_from"] = _derived_from(record, meta["timestamp"], rows)
    meta["complete"] = bool(summary.get("complete"))
    return meta


def lift_summary(summary: dict) -> dict:
    """The plug-in summaries a staged report reads, moved to the top of ``summary``.

    Each key in :data:`LIFTED_SUMMARIES` takes its plug-in's own summary from
    ``summary["plugins"][<plug-in>]["summary"]``, or ``{}`` when that plug-in
    did not run (the empty join for ``flows``); a key already present is kept.
    ``lifecycle_warnings`` is the normaliser's unmatched lifecycle rows.
    Changed in place and returned.
    """
    from . import flows

    records = summary.get("plugins") or {}
    for key, plugin in LIFTED_SUMMARIES:
        if key in summary:
            continue
        record = records.get(plugin)
        lifted = dict(record.pop("summary", None) or {}) if isinstance(record, dict) else {}
        if not lifted and key == "flows":
            lifted = flows.empty_payload()
        summary[key] = lifted
    if "lifecycle_warnings" not in summary:
        summary["lifecycle_warnings"] = list(
            (summary.get("normalise") or {}).get("lifecycle_unmatched") or [])
    return summary


def read_observation(obs: Path) -> tuple[list[CryptoAsset], dict, dict]:
    """``(assets, summary, run record)`` of one finished observation directory.

    Raises ``FileNotFoundError`` when the inventory is missing (a run that did
    not finish) and ``ValueError`` when the summary carries no run record.
    """
    obs = Path(obs)
    if not (obs / BOM_FILE).is_file():
        raise FileNotFoundError(f"{obs / BOM_FILE} not found: the run did not finish")
    rows = _read_json(obs / ASSETS_FILE)
    summary = _read_json(obs / SUMMARY_FILE)
    if not isinstance(summary, dict) or not isinstance(summary.get("observation"), dict):
        raise ValueError(f"{obs / SUMMARY_FILE} has no `observation` record")
    if not isinstance(rows, list):
        raise ValueError(f"{obs / ASSETS_FILE} must hold a list")
    bom = _read_json(obs / BOM_FILE)
    meta = run_record(summary, bom.get("metadata") or {}, rows)
    return load_assets(rows), lift_summary(summary), meta


def derivation(meta: Mapping[str, Any]) -> stages_mod.Derivation | None:
    """The staged report's :class:`takestock.stages.Derivation` for a derived observation."""
    held = meta.get("derived_from")
    if not isinstance(held, Mapping) or not held.get("observation"):
        return None
    return stages_mod.Derivation(observation=str(held["observation"]),
                                 reread=str(held.get("reread") or ""),
                                 readers=tuple(held.get("readers") or ()),
                                 rereads=tuple(held.get("rereads") or ()))


# ── vocabularies ─────────────────────────────────────────────────────────────

def labels(target: Mapping[str, Any] | None = None,
           overrides: Mapping[str, Any] | None = None) -> dict:
    """Every vocabulary a page draws the view by.

    ``verdicts`` (the verdict scale, worst first), ``tracks`` (each disposition
    track with its reader's name, in display order, from the profile's
    disposition overlay), ``basis_decided`` (the basis that marks a decision),
    ``sources`` (each collector's name for a reader), ``end_conditions`` (what
    ends an acceptance), ``same_fact`` (the note joining a standards finding to
    its conformance row) and ``gaps`` (the labels of a coverage gap's kind,
    impact and nature, with the texts shown where one is unwritten).
    ``overrides`` replaces top-level keys, for a caller with its own words.
    """
    rules = disposition.load_dispositions_for_target(dict(target or {}))
    out: dict[str, Any] = {
        "verdicts": sorted(VERDICT_ORDER, key=VERDICT_ORDER.__getitem__),
        "tracks": {t: rules.track_label(t) for t in rules.track_order},
        "basis_decided": disposition.BASIS_DECIDED,
        "sources": dict(remediation.SOURCE_LABEL),
        "end_conditions": {
            "until_template": disposition.END_UNTIL_TEMPLATE,
            "until_note": disposition.END_UNTIL_NOTE,
            "open_text": disposition.END_OPEN_ENDED_TEXT,
            "open_note": disposition.END_OPEN_ENDED_NOTE,
            "acceptance_tracks": sorted(disposition.ACCEPTANCE_TRACKS),
        },
        "same_fact": sge.SAME_FACT,
        "gaps": {
            "kinds": {k: list(v) for k, v in coverage.LABELS.items()},
            "impacts": {k: list(v) for k, v in coverage.IMPACT_LABELS.items()},
            "impact_unwritten": {"kind": coverage.IMPACT_UNWRITTEN,
                                 "text": coverage.IMPACT_UNWRITTEN_TEXT},
            "natures": {k: list(v) for k, v in coverage.NATURE_LABELS.items()},
            "nature_unstated": {"kind": coverage.NATURE_UNSTATED,
                                "text": coverage.NATURE_UNSTATED_TEXT},
        },
    }
    out.update(dict(overrides or {}))
    return out


# ── no paths of the machine ──────────────────────────────────────────────────

def default_roots() -> list[tuple[Path, str]]:
    """The places a view is written relative to: the inbox, the workspace, the home directory.

    Each is ``(absolute path, what replaces it)``: the inbox becomes
    ``inbox``, the workspace the empty prefix (so a path inside it reads as
    workspace-relative) and the home directory ``~``.
    """
    return [(config.inbox_dir(), config.INBOX_DIRNAME), (config.workspace_root(), ""),
            (Path.home(), "~")]


def _root_forms(roots: Iterable[tuple[Path, str]]) -> list[tuple[re.Pattern[str], str]]:
    """Each root as a pattern with its replacement, longest first, so a root
    inside another is matched first.

    A root matches only as a whole path: followed by a separator (a path
    inside it, which loses the separator too) or by nothing that could
    continue a file name, so the root of ``/srv/work`` does not match inside
    ``/srv/workshop``.
    """
    forms: dict[str, str] = {}
    for path, replacement in roots:
        p = Path(path).expanduser()
        for spelling in {str(p), str(p.resolve())}:
            if spelling and spelling != os.sep:
                forms.setdefault(spelling, replacement)
    ordered = sorted(forms.items(), key=lambda kv: -len(kv[0]))
    return [(re.compile(re.escape(root) + rf"(?:{re.escape(os.sep)}|(?![\w.-]))"), replacement)
            for root, replacement in ordered]


def _relative_text(text: str, forms: Sequence[tuple[re.Pattern[str], str]]) -> str:
    for pattern, replacement in forms:
        def swap(m: re.Match[str], replacement: str = replacement) -> str:
            if m.group(0).endswith(os.sep):
                # A path inside the root: a workspace path reads as a
                # workspace-relative one, anything else keeps its marker.
                return f"{replacement}{os.sep}" if replacement else ""
            return replacement or "."
        text = pattern.sub(swap, text)
    return text


def portable(value: Any, roots: Iterable[tuple[Path, str]] | None = None) -> Any:
    """A copy of ``value`` with every path under ``roots`` written relative to it.

    ``roots`` defaults to :func:`default_roots`. Strings anywhere in the
    structure are rewritten, object keys included.
    """
    forms = _root_forms(default_roots() if roots is None else roots)

    def walk(node: Any) -> Any:
        if isinstance(node, str):
            return _relative_text(node, forms)
        if isinstance(node, Mapping):
            return {walk(k) if isinstance(k, str) else k: walk(v) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [walk(v) for v in node]
        return node

    return walk(value)


def machine_paths(value: Any, roots: Iterable[tuple[Path, str]] | None = None) -> list[str]:
    """Where in ``value`` a path under one of ``roots`` still appears, as dotted locations."""
    patterns = [pattern for pattern, _ in _root_forms(default_roots() if roots is None else roots)]
    found: list[str] = []

    def walk(node: Any, where: str) -> None:
        if isinstance(node, str):
            if any(p.search(node) for p in patterns):
                found.append(where or "(top)")
        elif isinstance(node, Mapping):
            for k, v in node.items():
                walk(k, f"{where}.<key>" if where else "<key>")
                walk(v, f"{where}.{k}" if where else str(k))
        elif isinstance(node, (list, tuple)):
            for i, v in enumerate(node):
                walk(v, f"{where}[{i}]")

    walk(value, "")
    return found


# ── the view ─────────────────────────────────────────────────────────────────

def _json_ready(value: Any) -> Any:
    """``value`` as plain JSON data: a date (a standard's retrieval date, say) as its text."""
    return json.loads(json.dumps(value, default=str))


def assemble(assets: Sequence[CryptoAsset], summary: Mapping[str, Any],
             meta: Mapping[str, Any], *,
             diff_payload: Mapping[str, Any] | None = None,
             stages: Mapping[str, Any] | None = None,
             evidence_payload: Mapping[str, Any] | None = None,
             label_sets: Mapping[str, Any] | None = None,
             roots: Iterable[tuple[Path, str]] | None = None) -> dict:
    """A report view from parts already built; the caller re-judges and builds them.

    For a caller that builds the staged report or the evidence its own way
    (with its own wording, say). ``label_sets`` defaults to :func:`labels`
    with no profile. Run-record keys in :data:`MACHINE_KEYS` are left out,
    every path under ``roots`` is written relative to it (:func:`portable`),
    and a view that still names one is refused with ``ValueError``.
    """
    record = {k: v for k, v in meta.items() if k not in MACHINE_KEYS}
    view = {
        "format": FORMAT,
        "version": VERSION,
        "observation": record,
        "rows": [asdict(a) for a in assets],
        "summary": dict(summary),
        "diff": None if diff_payload is None else dict(diff_payload),
        "stages": dict(stages or {}),
        "evidence": dict(evidence_payload or {}),
        "labels": dict(label_sets if label_sets is not None else labels()),
        "markdown": [list(p) for p in MARKDOWN_PATHS],
    }
    root_list = list(default_roots() if roots is None else roots)
    view = _json_ready(portable(view, root_list))
    left = machine_paths(view, root_list)
    if left:
        raise ValueError(f"the view still names a path of this machine at {', '.join(left[:5])}")
    return view


def build(observation: Path, target: Mapping[str, Any] | None,
          previous: Path | None = None, *,
          port_table: PortTable | None = None,
          baseline: Mapping[str, Any] | None = None,
          repo: Path | None = None,
          inbox: Path | None = None,
          voice: Voice = as_written,
          stages_options: Mapping[str, Any] | None = None,
          evidence_options: Mapping[str, Any] | None = None,
          label_overrides: Mapping[str, Any] | None = None,
          at: str | None = None) -> dict:
    """The report view of one observation directory.

    Reads it (:func:`read_observation`), judges it again under the readings in
    force (:func:`takestock.rejudge.rejudge`, with ``port_table``,
    ``baseline``, ``repo``, ``inbox`` and ``voice``), compares it with
    ``previous`` when given (:func:`takestock.diff.diff_observations`), and
    builds the staged report and the evidence payload with takestock's own
    wording; ``stages_options`` and ``evidence_options`` are further keyword
    arguments for :func:`takestock.stages.build` and
    :func:`takestock.evidence.build`. ``observation["disposition_set"]`` says
    whether the dispositions applied are the ones the run recorded
    (:func:`takestock.disposition.render_basis`), stamped ``at`` (default: now,
    ``YYYY-MM-DDTHHMMZ``). Nothing is written.
    """
    obs = Path(observation)
    assets, summary, meta = read_observation(obs)
    profile = dict(target or {})
    if port_table is None:
        port_table = config.load_port_encryption()
    if baseline is None:
        baseline = config.load_baseline()
    judged: Rejudged = rejudge(assets, summary, meta, profile, port_table=port_table,
                               baseline=baseline, repo=repo, inbox=inbox, voice=voice)
    stamp = at or datetime.now(UTC).strftime("%Y-%m-%dT%H%MZ")
    meta["disposition_set"] = disposition.render_basis(
        str(meta.get("dispositions_digest") or ""), judged.disposition_digest, stamp,
        observed_at=str(meta.get("timestamp") or ""))
    compared = diff.diff_observations(Path(previous), obs) if previous is not None else None
    staged = stages_mod.build(assets, summary, meta, compared, profile,
                              **{"derivation": derivation(meta), **dict(stages_options or {})})
    payload = evidence.build(assets, **{
        "table": port_table, "baseline": baseline, "raw_dir": obs / "raw",
        "flows": summary.get("flows") or {},
        "dispensations": dispensation.records_for_target(profile),
        **dict(evidence_options or {})})
    roots = default_roots()
    if inbox is not None:
        roots.insert(0, (Path(inbox), config.INBOX_DIRNAME))
    return assemble(assets, summary, meta, diff_payload=compared, stages=staged,
                    evidence_payload=payload,
                    label_sets=labels(profile, label_overrides), roots=roots)


def write(view: Mapping[str, Any], path: Path) -> Path:
    """Write ``view`` as JSON to ``path`` (a directory gets :data:`FILE_NAME`); the path written.

    A file or link already standing at the name written is replaced, never
    written through. (The command clears a link standing at the default name
    in the observation folder before calling this, so it is not taken for a
    folder.)
    """
    out = Path(path)
    if out.is_dir():
        out = out / FILE_NAME
    fresh_file(out).write_text(json.dumps(view, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return out


def schema() -> dict:
    """The bundled JSON Schema of the format."""
    text = resources.files("takestock").joinpath("data", SCHEMA_FILE).read_text(encoding="utf-8")
    return dict(json.loads(text))
