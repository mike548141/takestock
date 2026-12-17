"""The measured estate as a workbook: one row per asset, with its readings beside it.

:func:`write` turns an observation's graded rows (``assets.json`` loaded as
:class:`~takestock.model.CryptoAsset`) and its ``summary.json`` into an
``.xlsx`` file a person can sort and filter. It has up to five sheets, in this
order:

``Read me``
    Paragraphs for a reader who opens the file cold: what a row is, how many
    there are, when they were collected, and what the file cannot say. Each
    paragraph is a :meth:`str.format` template over facts measured off the
    rows themselves (:func:`readme_facts`), so no sentence can disagree with
    the sheet beside it, and a paragraph may be written only when one of those
    facts holds.
``Inventory``
    One row per asset, in the columns of :data:`COLUMNS`: identity, the grade,
    why it is below acceptable and what would change that (written by
    :mod:`~takestock.verdict_reasons`), the standards reading beside it, how far the evidence goes, where it
    came from, the decision recorded against it, post-quantum readiness, any
    MUST-level control of the New Zealand Information Security Manual that the
    asset does not meet and whether a dispensation stands behind the wait, and
    the asset's notes. The header row is frozen and every column filters. The
    verdict cell is filled in the verdict's colour; a decided disposition is
    set in bold and filled in its track's colour where the palette gives one,
    and a proposed one is set in italics, so a proposal cannot be mistaken
    for a decision; an adverse dispensation state is set in bold.
the control-readings sheet
    Written only when some row is marked against a MUST-level control: the
    full reading of each control, once per distinct reading, with the number
    of assets it covers. The Inventory row carries only the reading's opening
    clause (:func:`reading_lead`), so the sheet stays scannable while the full
    text is one sheet away.
``Summary``
    The verdict counts, the most common flags, and every coverage gap in the
    observation grouped by kind, each with its impact, its kind of impact,
    what is missing and what would close it.
``Data dictionary``
    Every column in plain words, then every value of the coded columns
    (verdict, evidence depth, post-quantum readiness and why a row has no
    reading, disposition, vendor support status) and what it means.

Every word a reader sees comes from a :class:`Wording`. Its defaults are
plain, so a caller can say the same things in its own words, or in another
language, without changing the structure. The four fixed sheet names are
structure (code finds sheets by them) and are not part of the wording.
Colours come from a :class:`Palette` and column widths from a
:class:`Layout`, likewise replaceable.

Two hooks let a caller fit the file to its own conventions without copying
the writer: ``row_hook`` sees each Inventory row's values before the row is
written and may change them, and ``after_write`` is called with the saved
file's path (for example to stamp document metadata or normalise the
package). :attr:`Wording.cell_text` is applied to every non-empty text cell
of every sheet just before saving.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from . import config, coverage, depth, dispensation, disposition, lifecycle, verdict_reasons
from .model import NA_VERDICT, PQ_BASES, PQ_MEANING, PQ_VALUES, CryptoAsset
from .policy import Policy

SHEET_READ_ME = "Read me"
SHEET_INVENTORY = "Inventory"
SHEET_SUMMARY = "Summary"
SHEET_DICTIONARY = "Data dictionary"

#: The Inventory sheet's columns, left to right. Most are
#: :class:`~takestock.model.CryptoAsset` fields of the same name; three are
#: computed per row from the dispensation assessment (``must_breach``,
#: ``must_reading``, ``dispensation``), two from the verdict's causes
#: (``verdict_reason``, ``verdict_change``), and two list fields are joined
#: (``flags`` with commas, ``protocol_versions`` with spaces).
COLUMNS: tuple[str, ...] = (
    # what and where
    "data_state", "protocol", "software", "version", "host", "port", "serial", "role",
    # the grade, why it is below acceptable and what would change it, and the
    # standards reading beside it
    "verdict", "verdict_reason", "verdict_change", "standards_verdict",
    "standards_requirement", "standards_observed", "standards_citation",
    # how far the evidence goes and where it came from
    "evidence_depth", "source_class", "source_name", "collected_at",
    # the decision, its size and its deadline
    "disposition", "disposition_basis", "effort", "effort_group", "pqc_deadline",
    # post-quantum readiness: each value is followed by why it has none
    "pq_kex", "pq_kex_basis", "pq_sig", "pq_sig_basis",
    # MUST-level controls not met, how firmly they read, and the authority to wait
    "must_breach", "must_reading", "dispensation",
    # findings and what was offered
    "flags", "usage_count", "protocol_versions",
    # whether a fix can land on the platform at all
    "migration_strategy", "support_status", "support_end",
    # the decision in full, when it ends and when it is looked at again
    "disposition_reason", "disposition_until", "disposition_review",
    "notes", "source",
)

#: Inventory column widths, in characters, sized to what each column usually
#: holds; any column not named is :data:`DEFAULT_WIDTH`. Cells wrap, but a
#: paragraph-long cell is capped at 60 so one row does not grow very tall.
WIDTHS: Mapping[str, int] = {
    "data_state": 18, "protocol": 14, "software": 26, "host": 30, "serial": 20,
    "role": 52, "verdict_reason": 60, "verdict_change": 60,
    "standards_requirement": 40, "standards_observed": 46, "standards_citation": 40,
    "evidence_depth": 22, "source_name": 46,
    "disposition": 20, "effort_group": 34,
    # The headers of these four are long questions; the cells hold one word.
    "pq_kex": 30, "pq_kex_basis": 30, "pq_sig": 38, "pq_sig_basis": 26,
    "must_breach": 26, "must_reading": 30, "dispensation": 50,
    "flags": 40, "protocol_versions": 18,
    "migration_strategy": 20, "support_status": 20, "support_end": 16,
    "disposition_reason": 60, "disposition_until": 32, "disposition_review": 22,
    "notes": 60, "source": 20,
}
DEFAULT_WIDTH = 13

#: The coded columns the Data dictionary explains value by value, in its order.
#: Each is a key of :attr:`Wording.vocabulary_headings`.
VOCABULARIES: tuple[str, ...] = (
    "verdict", "evidence_depth", "pq", "pq_basis", "disposition", "support_status")

#: The facts :func:`readme_facts` measures. A Read me paragraph may name any of
#: them in its template, or in its ``when``.
FACTS: frozenset[str] = frozenset({
    "title", "no_title", "note", "audience", "audience_lower",
    "assets", "hosts", "columns", "first", "last",
    "one_date", "span_whole", "span_part", "fresh", "counted", "share",
    "serials", "marked", "accepted", "undated", "all_undated", "some_dated",
})

#: The Read me styles a paragraph may take.
STYLES: frozenset[str] = frozenset({"title", "heading"})

#: How many days before the newest collection date a row must be dated to
#: count as read in the closing part of the window (the ``fresh`` fact).
RECENT_DAYS = 60


@dataclass(frozen=True)
class Paragraph:
    """One Read me paragraph.

    ``text`` is a :meth:`str.format` template over :data:`FACTS`. ``when``
    names a fact; the paragraph is written only when that fact is truthy.
    ``style`` is ``"title"``, ``"heading"`` or ``None`` (body text).
    """

    text: str
    style: str | None = None
    when: str | None = None


READ_ME: tuple[Paragraph, ...] = (
    Paragraph("{title}", "title", "title"),
    Paragraph("Measured estate", "title", "no_title"),
    Paragraph("{note}", when="note"),
    Paragraph("Written for {audience_lower} readers.", when="audience"),
    Paragraph(""),
    Paragraph("What this file holds", "heading"),
    Paragraph("{assets:,} assets seen on {hosts:,} named hosts, one per row of the "
              "Inventory sheet in {columns} columns."),
    Paragraph("All rows were collected on {first}.", when="one_date"),
    Paragraph("The rows were collected between {first} and {last}.", when="span_whole"),
    Paragraph("The rows were collected between {first} and {last}; {fresh:,} of the "
              "{counted:,} dated rows ({share:.0%}) fall in the last part of that window. "
              "A row keeps the date its source gave it.", when="span_part"),
    Paragraph(""),
    Paragraph("Reading a row", "heading"),
    Paragraph("The verdict grades the cryptography protecting the asset against the "
              "baseline. 'unknown' means nothing reported on it and 'n/a' means there "
              "is no cryptography to grade; neither is a pass or a fail."),
    Paragraph("The evidence depth says how far the reading went, which is a separate "
              "question from the grade."),
    Paragraph("A disposition is either decided or proposed by a rule; the basis "
              "column says which."),
    Paragraph("{marked:,} rows do not meet a MUST-level control. The control-readings "
              "sheet gives the full reading of each.", when="marked"),
    Paragraph("{accepted:,} accepted findings are recorded and none has a review date.",
              when="all_undated"),
    Paragraph("{accepted:,} accepted findings are recorded and {undated:,} have no "
              "review date.", when="some_dated"),
    Paragraph(""),
    Paragraph("Limits", "heading"),
    Paragraph("The Summary sheet lists the coverage gaps: what was not measured and "
              "what would close it. An asset nothing looked at is absent from the "
              "Inventory, so a count taken from it is a lower bound."),
    Paragraph("The Data dictionary sheet explains every column and coded value."),
)

COLUMN_MEANINGS: Mapping[str, str] = {
    "data_state": "What kind of thing the row is: data in transit, data at rest, an "
                  "identity or certificate, key material, mail authentication, a "
                  "platform, a third party, a discovered name, or a statement about "
                  "coverage.",
    "protocol": "The protocol or protection the row describes.",
    "software": "The product, where it was identified.",
    "version": "The product version, where it was identified.",
    "host": "The host name or address the asset was seen on.",
    "port": "The port the asset was seen on, where it has one.",
    "serial": "The hardware serial number, where a source supplied one.",
    "role": "What the asset is, in plain words.",
    "verdict": "The grade of the cryptography against the baseline.",
    "verdict_reason": "Why the verdict is below acceptable: each cause, what was read that "
                      "shows it, and why it matters. Blank when the verdict is acceptable or "
                      "better, and when nothing could be graded.",
    "verdict_change": "What would have to change for the verdict to improve, and who can make "
                      "the change where a provider operates the service. Blank when the reason "
                      "is.",
    "standards_verdict": "Whether the asset conforms to a named external standard; a "
                         "separate reading from the verdict.",
    "standards_requirement": "The requirement of that standard that is not met.",
    "standards_observed": "What was observed, in the standard's terms.",
    "standards_citation": "Where the requirement is written.",
    "evidence_depth": "How far the evidence about the cryptography goes.",
    "source_class": "Whether the evidence is public or from inside the estate.",
    "source_name": "The instrument that produced the reading.",
    "collected_at": "When the reading was taken.",
    "disposition": "The track the asset is on: what is to be done about it, and how "
                   "soon.",
    "disposition_basis": "decided, proposed (derived from a rule) or none.",
    "effort": "The size of the work: S, M, L or XL.",
    "effort_group": "Rows sharing a value here share one piece of work.",
    "pqc_deadline": "The year by which the asset should be safe against a "
                    "quantum-capable attacker.",
    "pq_kex": "Post-quantum readiness of key agreement on this row.",
    "pq_kex_basis": "Why key agreement has no readiness reading; empty when it has "
                    "one.",
    "pq_sig": "Post-quantum readiness of signatures and identity on this row.",
    "pq_sig_basis": "Why signatures have no readiness reading; empty when they have "
                    "one.",
    "must_breach": "The MUST-level controls this asset does not meet, by paragraph "
                   "number.",
    "must_reading": "How firmly those controls read; the control-readings sheet has "
                    "each reading in full.",
    "dispensation": "Whether a deferral of this asset has a recorded dispensation "
                    "behind it.",
    "flags": "The specific findings on the row.",
    "usage_count": "How often the asset was seen in use, where counted.",
    "protocol_versions": "The protocol versions offered.",
    "migration_strategy": "What is planned for the system: rehost, replatform, "
                          "repurchase, refactor, retire or retain.",
    "support_status": "Whether the vendor still ships security updates.",
    "support_end": "When that support status began or ends, where known.",
    "disposition_reason": "Why the disposition was chosen.",
    "disposition_until": "The condition that ends an acceptance; empty means "
                         "open-ended.",
    "disposition_review": "When the decision is next reviewed.",
    "notes": "What the instrument recorded about the asset.",
    "source": "The collector that produced the row.",
}

VERDICT_MEANINGS: Mapping[str, str] = {
    "pqc": "Meets the baseline with quantum-resistant cryptography.",
    "strong": "Meets the baseline with margin.",
    "acceptable": "Meets the baseline.",
    "weak": "Falls below the baseline.",
    "unknown": "Nothing reported on this asset's cryptography; neither a pass nor a "
               "fail.",
    NA_VERDICT: "No cryptography to grade.",
}

SUPPORT_STATUS_MEANINGS: Mapping[str, str] = {
    lifecycle.SUPPORTED: "Security fixes and new features are still shipped.",
    lifecycle.SECURITY_ONLY: "Security fixes still ship; new features and protocol "
                             "support do not.",
    lifecycle.END_OF_SUPPORT: "No more security updates are shipped.",
    lifecycle.END_OF_LIFE: "Neither sold nor supported by the vendor.",
    lifecycle.UNKNOWN_SUPPORT: "Not established for this asset.",
}

VOCABULARY_HEADINGS: Mapping[str, str] = {
    "verdict": "Verdict",
    "evidence_depth": "Evidence depth",
    "pq": "Post-quantum readiness",
    "pq_basis": "Why there is no readiness reading",
    "disposition": "Disposition",
    "support_status": "Support status",
}


def _same(text: str) -> str:
    return text


@dataclass(frozen=True)
class Wording:
    """Every word the workbook shows a reader. The defaults are plain.

    Mappings replace a default table whole; a field left as it is keeps the
    default. A heading for a column not in :attr:`headers` is the column name
    with underscores as spaces, in title case.
    """

    #: column -> header row text.
    headers: Mapping[str, str] = field(default_factory=dict)
    #: column -> what it holds, for the Data dictionary.
    column_meanings: Mapping[str, str] = field(default_factory=lambda: dict(COLUMN_MEANINGS))
    read_me: Sequence[Paragraph] = READ_ME
    #: The name of the control-readings sheet (at most 31 characters).
    readings_sheet: str = "Control readings"
    #: Its header row: control, the reading's opening clause, the reading, asset count.
    readings_header: tuple[str, str, str, str] = (
        "Control", "Reading", "The reading in full", "Assets")
    #: The Data dictionary's header row, and the second cell of each value block's heading.
    dictionary_header: tuple[str, str] = ("Column", "What it holds")
    values_header: str = "What the value in that column means"
    #: A key of :data:`VOCABULARIES` -> that value block's heading.
    vocabulary_headings: Mapping[str, str] = field(
        default_factory=lambda: dict(VOCABULARY_HEADINGS))
    #: verdict -> meaning, in the order to list them.
    verdict_meanings: Mapping[str, str] = field(default_factory=lambda: dict(VERDICT_MEANINGS))
    #: evidence depth -> meaning; ``None`` builds it from :mod:`takestock.depth`
    #: when the workbook is written.
    depth_meanings: Mapping[str, str] | None = None
    #: readiness value -> meaning; listed in :data:`~takestock.model.PQ_VALUES` order.
    pq_meanings: Mapping[str, str] = field(default_factory=lambda: dict(PQ_MEANING))
    #: reason a row has no readiness reading -> meaning.
    pq_bases: Mapping[str, str] = field(default_factory=lambda: dict(PQ_BASES))
    #: disposition track -> label, in the order to list them; ``None`` takes
    #: the tool's ladder and the fixed tracks beside it.
    track_labels: Mapping[str, str] | None = None
    #: Tracks listed only when some row carries one (tracks kept so older
    #: observations still read, which no rule proposes any more).
    retired_tracks: frozenset[str] = frozenset()
    support_status_meanings: Mapping[str, str] = field(
        default_factory=lambda: dict(SUPPORT_STATUS_MEANINGS))
    #: dispensation state -> the Inventory cell's text.
    dispensation_labels: Mapping[str, str] = field(
        default_factory=lambda: dict(dispensation.STATE_LABEL))
    #: Added after the dispensation state on a row that breaches no MUST-level
    #: control of the manual but does not conform to another standard, so the
    #: cell is not read as "no MUST is unmet here". Empty adds nothing.
    dispensation_elsewhere: str = (
        "(this manual only: the standards columns on this row report a MUST of "
        "another standard)")
    summary_verdicts: tuple[str, str] = ("Verdict", "Count")
    summary_flags: tuple[str, str] = ("Top flags", "Count")
    #: The coverage-gap block's header row: an indent cell, then the gap, its
    #: impact, the impact's kind, what is missing and what would close it.
    summary_gaps: tuple[str, str, str, str, str, str] = (
        "", "Coverage gap", "Impact of not knowing it", "Impact kind",
        "What is missing", "What would close it")
    #: gap kind -> (heading, gloss); a kind not listed keeps takestock's.
    gap_labels: Mapping[str, tuple[str, str]] = field(
        default_factory=lambda: dict(coverage.LABELS))
    #: impact kind -> (label, gloss); the label is what the cell shows.
    impact_labels: Mapping[str, tuple[str, str]] = field(
        default_factory=lambda: dict(coverage.IMPACT_LABELS))
    #: nature -> (label, gloss); the label is what the cell shows.
    nature_labels: Mapping[str, tuple[str, str]] = field(
        default_factory=lambda: dict(coverage.NATURE_LABELS))
    impact_unwritten: str = coverage.IMPACT_UNWRITTEN_TEXT
    nature_unstated: str = coverage.NATURE_UNSTATED_TEXT
    closure_unstated: str = "Not yet stated"
    #: Applied to every non-empty text cell of every sheet just before saving.
    cell_text: Callable[[str], str] = _same

    def header(self, column: str) -> str:
        """The header row's text for ``column``."""
        return self.headers.get(column) or column.replace("_", " ").title()


@dataclass(frozen=True)
class Palette:
    """The workbook's colours, as ``#rrggbb``."""

    #: verdict -> the verdict cell's fill, and the ink on it.
    verdict_fill: Mapping[str, str] = field(default_factory=lambda: {
        "pqc": "#1b4f8a", "strong": "#1e6b40", "acceptable": "#8a6100",
        "weak": "#a32020", "unknown": "#5c5c5c", NA_VERDICT: "#e3e3e3"})
    verdict_ink: Mapping[str, str] = field(default_factory=lambda: {
        "pqc": "#ffffff", "strong": "#ffffff", "acceptable": "#ffffff",
        "weak": "#ffffff", "unknown": "#ffffff", NA_VERDICT: "#222222"})
    #: For a verdict not in the tables above.
    other_fill: str = "#595959"
    other_ink: str = "#ffffff"
    #: track -> the fill of a decided disposition cell; a track not listed is not filled.
    track_fill: Mapping[str, str] = field(default_factory=dict)
    track_ink: str = "#ffffff"
    #: The basis cell's ink on a proposed disposition.
    proposed_ink: str = "#6b6b6b"
    #: The dispensation cell's ink in an adverse state.
    adverse_ink: str = "#a32020"


@dataclass(frozen=True)
class Layout:
    """Column widths, in characters, for every sheet."""

    #: Inventory column -> width; a column not named takes ``default_width``.
    inventory: Mapping[str, float] = field(default_factory=lambda: dict(WIDTHS))
    default_width: float = DEFAULT_WIDTH
    read_me: float = 120
    #: control, reading, reading in full, assets.
    readings: tuple[float, float, float, float] = (20, 26, 100, 10)
    #: indent or heading, gap, impact, impact kind, what is missing, what closes it.
    summary: tuple[float, float, float, float, float, float] = (26, 64, 72, 20, 48, 72)
    #: column or value, meaning.
    dictionary: tuple[float, float] = (38, 96)


def _argb(colour: str) -> str:
    return "FF" + colour.lstrip("#").upper()


def reading_lead(text: str) -> str:
    """The opening clause of a control reading, for the Inventory cell.

    The clause ends at the first full stop, comma, semicolon or colon. When
    there is no such clause of 1 to 40 characters, the whole reading is
    returned: a long cell is preferred to a short label the reading does not
    say.
    """
    text = text.strip()
    head = re.split(r"[.,;:]", text, maxsplit=1)[0].strip()
    return head if 0 < len(head) <= 40 else text


def reading_cell(breaches: Iterable[Mapping[str, Any]]) -> str:
    """The Inventory's reading cell for a row's breaches.

    The first reading of each control counts. When every control reads the
    same, the cell is that one lead; otherwise each control is named with its
    lead, in control order, separated by ``"  ·  "``. Empty when nothing is
    marked.
    """
    leads: dict[str, str] = {}
    for b in breaches:
        control = str(b.get("control") or "")
        text = str(b.get("commentary") or "")
        if control and text:
            leads.setdefault(control, reading_lead(text))
    if not leads:
        return ""
    order = sorted(leads)
    if len({leads[c] for c in order}) == 1:
        return leads[order[0]]
    return "  ·  ".join(f"{c}: {leads[c]}" for c in order)


def readme_facts(assets: Sequence[CryptoAsset], rows: Sequence[Mapping[str, Any]],
                 columns: Sequence[str], *, title: str = "", note: str = "",
                 audience: str = "") -> dict[str, Any]:
    """The facts a Read me paragraph may state, measured off the rows (:data:`FACTS`).

    ``rows`` are the dispensation assessments, one per asset in the same order
    (``dispensation.payload(...)["rows"]``). Dates are each row's
    ``collected_at``. When the rows span more than one date, ``fresh`` counts
    the rows dated (as a plain ``YYYY-MM-DD``) within :data:`RECENT_DAYS` of
    the newest date, and ``span_part`` says whether some dated rows fall
    before that; ``span_whole`` is a span with none before it.
    """
    dated = [a.collected_at for a in assets if a.collected_at]
    days = sorted(set(dated))
    first, last = (days[0], days[-1]) if days else ("", "")
    one_date = bool(days) and first == last
    fresh, span_part = 0, False
    if days and not one_date:
        parsed = []
        for day in days:
            try:
                parsed.append(date.fromisoformat(day))
            except ValueError:
                continue
        if parsed:
            since = (max(parsed) - timedelta(days=RECENT_DAYS)).isoformat()
            fresh = sum(1 for d in dated if len(d) == 10 and d >= since)
            span_part = fresh < len(dated)
    accepted = [a for a in assets if str(a.disposition or "").startswith("accept")]
    undated = sum(1 for a in accepted if not a.disposition_review)
    return {
        "title": title, "no_title": not title, "note": note,
        "audience": audience, "audience_lower": audience.lower(),
        "assets": len(assets), "hosts": len({a.host for a in assets if a.host}),
        "columns": len(columns), "first": first, "last": last,
        "one_date": one_date, "span_whole": bool(days) and not one_date and not span_part,
        "span_part": span_part, "fresh": fresh, "counted": len(dated),
        "share": fresh / len(dated) if dated else 0.0,
        "serials": sum(1 for a in assets if a.serial),
        "marked": sum(1 for r in rows if r["breaches"]),
        "accepted": len(accepted), "undated": undated,
        "all_undated": bool(accepted) and undated == len(accepted),
        "some_dated": bool(accepted) and undated != len(accepted),
    }


RowHook = Callable[[CryptoAsset, dict[str, Any]], None]


def build(assets: Iterable[CryptoAsset], summary: Mapping[str, Any], *,
          baseline: Mapping[str, Any] | None = None,
          records: Iterable[Mapping[str, Any]] = (),
          wording: Wording | None = None, palette: Palette | None = None,
          layout: Layout | None = None,
          title: str = "", note: str = "", audience: str = "",
          row_hook: RowHook | None = None) -> Any:
    """The workbook as an unsaved ``openpyxl.Workbook``; see the module docstring.

    ``baseline`` is the algorithm baseline the MUST-level controls are read
    from (the bundled one when ``None``) and ``records`` the recorded
    dispensations (``dispensation.records_for_target(profile)``). ``title``,
    ``note`` and ``audience`` are facts the Read me may state.
    """
    from openpyxl import Workbook  # type: ignore[import-untyped]

    wording = wording or Wording()
    palette = palette or Palette()
    layout = layout or Layout()
    assets = list(assets)
    baseline = config.load_baseline() if baseline is None else baseline
    rows = dispensation.payload(assets, baseline, records)["rows"]
    wb = Workbook()
    inventory = wb.active
    inventory.title = SHEET_INVENTORY
    _inventory(inventory, assets, rows, wording, palette, layout, row_hook,
               Policy(dict(baseline)))
    _summary(wb.create_sheet(SHEET_SUMMARY), summary, wording, layout)
    _read_me(wb.create_sheet(SHEET_READ_ME, 0),
             readme_facts(assets, rows, COLUMNS, title=title, note=note, audience=audience),
             wording, layout)
    _control_readings(wb, rows, wording, layout)
    _dictionary(wb.create_sheet(SHEET_DICTIONARY), wording, layout,
                {str(a.disposition) for a in assets if a.disposition})
    for ws in wb.worksheets:
        for line in ws.iter_rows():
            for cell in line:
                if isinstance(cell.value, str) and cell.value:
                    cell.value = wording.cell_text(cell.value)
    return wb


def write(path: Path, assets: Iterable[CryptoAsset], summary: Mapping[str, Any], *,
          baseline: Mapping[str, Any] | None = None,
          records: Iterable[Mapping[str, Any]] = (),
          wording: Wording | None = None, palette: Palette | None = None,
          layout: Layout | None = None,
          title: str = "", note: str = "", audience: str = "",
          row_hook: RowHook | None = None,
          after_write: Callable[[Path], object] | None = None) -> Path:
    """Write the workbook to ``path`` and return it; ``after_write(path)`` runs last."""
    wb = build(assets, summary, baseline=baseline, records=records, wording=wording,
               palette=palette, layout=layout, title=title, note=note, audience=audience,
               row_hook=row_hook)
    path = Path(path)
    wb.save(path)
    if after_write is not None:
        after_write(path)
    return path


def _inventory(ws: Any, assets: list[CryptoAsset], rows: list[dict[str, Any]],
               wording: Wording, palette: Palette, layout: Layout,
               row_hook: RowHook | None, policy: Policy) -> None:
    from openpyxl.styles import Alignment, Font, PatternFill  # type: ignore[import-untyped]
    from openpyxl.utils import get_column_letter  # type: ignore[import-untyped]

    ws.append([wording.header(c) for c in COLUMNS])
    for cell in ws[1]:
        cell.font = Font(bold=True)
    at = {c: i for i, c in enumerate(COLUMNS, 1)}
    for asset, row in zip(assets, rows, strict=True):
        values = asdict(asset)
        values["flags"] = ", ".join(asset.flags)
        values["protocol_versions"] = " ".join(asset.protocol_versions)
        values["verdict_reason"] = verdict_reasons.reason_text(asset, policy)
        values["verdict_change"] = verdict_reasons.change_text(asset, policy)
        values["must_breach"] = ", ".join(sorted({b["control"] for b in row["breaches"]}))
        values["must_reading"] = reading_cell(row["breaches"])
        state = row["state"]
        label = wording.dispensation_labels.get(state, "")
        if (state == dispensation.NOT_APPLICABLE and wording.dispensation_elsewhere
                and asset.standards_verdict == "non-conformant"):
            label = f"{label} {wording.dispensation_elsewhere}"
        values["dispensation"] = label
        if row_hook is not None:
            row_hook(asset, values)
        ws.append([values.get(c, "") for c in COLUMNS])
        r = ws.max_row
        verdict = ws.cell(row=r, column=at["verdict"])
        verdict.fill = PatternFill(
            "solid", fgColor=_argb(palette.verdict_fill.get(asset.verdict, palette.other_fill)))
        verdict.font = Font(
            color=_argb(palette.verdict_ink.get(asset.verdict, palette.other_ink)), bold=True)
        track = ws.cell(row=r, column=at["disposition"])
        basis = ws.cell(row=r, column=at["disposition_basis"])
        if asset.disposition_basis == disposition.BASIS_DECIDED:
            fill = palette.track_fill.get(asset.disposition)
            if fill:
                track.fill = PatternFill("solid", fgColor=_argb(fill))
                track.font = Font(color=_argb(palette.track_ink), bold=True)
            basis.font = Font(bold=True)
        elif asset.disposition_basis == disposition.BASIS_PROPOSED:
            track.font = Font(italic=True)
            basis.font = Font(italic=True, color=_argb(palette.proposed_ink))
        if state in dispensation.ADVERSE_STATES:
            ws.cell(row=r, column=at["dispensation"]).font = Font(
                color=_argb(palette.adverse_ink), bold=True)
    for i, c in enumerate(COLUMNS, 1):
        ws.column_dimensions[get_column_letter(i)].width = layout.inventory.get(
            c, layout.default_width)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(COLUMNS))}{ws.max_row}"
    wrap = Alignment(vertical="top", wrap_text=True)
    for line in ws.iter_rows(min_row=2):
        for cell in line:
            cell.alignment = wrap


def _summary(ws: Any, summary: Mapping[str, Any], wording: Wording, layout: Layout) -> None:
    from openpyxl.styles import Alignment  # type: ignore[import-untyped]

    ws.append(list(wording.summary_verdicts))
    for verdict, n in (summary.get("by_verdict") or {}).items():
        ws.append([verdict, n])
    ws.append([])
    ws.append(list(wording.summary_flags))
    for flag, n in summary.get("top_flags") or []:
        ws.append([flag, n])
    ws.append([])
    ws.append(list(wording.summary_gaps))
    groups = coverage.group(
        summary.get("gaps") or [], summary.get("gap_kinds"), summary.get("gap_impacts"),
        summary.get("gap_impact_kinds"), summary.get("gap_harvests"),
        summary.get("gap_natures"))
    for kind, heading, gloss, gaps in groups:
        heading, gloss = wording.gap_labels.get(kind, (heading, gloss))
        ws.append([])
        ws.append([heading, gloss])
        for g in gaps:
            nature = coverage.nature_of(g)
            ws.append([
                "", str(g),
                coverage.impact_of(g) or wording.impact_unwritten,
                wording.impact_labels[coverage.impact_kind_of(g)][0],
                (wording.nature_unstated if nature == coverage.NATURE_UNSTATED
                 else wording.nature_labels[nature][0]),
                coverage.harvest_of(g) or wording.closure_unstated,
            ])
    for letter, width in zip("ABCDEF", layout.summary, strict=True):
        ws.column_dimensions[letter].width = width
    wrap = Alignment(vertical="top", wrap_text=True)
    for line in ws.iter_rows():
        for cell in line:
            cell.alignment = wrap


def _read_me(ws: Any, facts: Mapping[str, Any], wording: Wording, layout: Layout) -> None:
    from openpyxl.styles import Alignment, Font  # type: ignore[import-untyped]

    ws.column_dimensions["A"].width = layout.read_me
    sizes = {"title": 16, "heading": 13}
    for p in wording.read_me:
        if p.when and not facts[p.when]:
            continue
        ws.append([p.text.format_map(facts)])
        cell = ws.cell(row=ws.max_row, column=1)
        cell.font = Font(bold=p.style is not None, size=sizes.get(p.style or "", 11))
        cell.alignment = Alignment(vertical="top", wrap_text=True)


def _control_readings(wb: Any, rows: Sequence[Mapping[str, Any]], wording: Wording,
                      layout: Layout) -> None:
    """The control-readings sheet, third in the book; nothing when no row is marked."""
    from openpyxl.styles import Alignment, Font  # type: ignore[import-untyped]

    counts: dict[tuple[str, str], int] = {}
    for row in rows:
        for b in row.get("breaches", []):
            key = (str(b.get("control") or ""), str(b.get("commentary") or ""))
            if all(key):
                counts[key] = counts.get(key, 0) + 1
    if not counts:
        return
    ws = wb.create_sheet(wording.readings_sheet, 2)
    for letter, width in zip("ABCD", layout.readings, strict=True):
        ws.column_dimensions[letter].width = width
    ws.append(list(wording.readings_header))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    # By control, and within a control the reading most assets share first.
    for (control, text), n in sorted(counts.items(), key=lambda kv: (kv[0][0], -kv[1])):
        ws.append([control, reading_lead(text), text, n])
    wrap = Alignment(vertical="top", wrap_text=True)
    for line in ws.iter_rows(min_row=2):
        for cell in line:
            cell.alignment = wrap
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:D{ws.max_row}"


def default_track_labels() -> dict[str, str]:
    """The tool's tracks and their labels: the ladder's rungs, then the fixed tracks."""
    labels = {str(r["track"]): str(r["label"]) for r in disposition.load_ladder()}
    labels.update(disposition.WHY_TRACK_LABEL)
    return labels


def default_depth_meanings() -> dict[str, str]:
    """Each evidence depth with its label and meaning, from :mod:`takestock.depth`."""
    return {k: f"{depth.LABEL[k]}. {depth.MEANS[k]}" for k in depth.ORDER if k in depth.MEANS}


def _dictionary(ws: Any, wording: Wording, layout: Layout, tracks_in_use: set[str]) -> None:
    from openpyxl.styles import Alignment, Font  # type: ignore[import-untyped]

    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = layout.dictionary
    ws.append(list(wording.dictionary_header))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for c in COLUMNS:
        ws.append([wording.header(c), wording.column_meanings.get(c, "")])

    tracks = (default_track_labels() if wording.track_labels is None
              else wording.track_labels)
    blocks: dict[str, Iterable[tuple[str, str]]] = {
        "verdict": wording.verdict_meanings.items(),
        "evidence_depth": (default_depth_meanings() if wording.depth_meanings is None
                           else wording.depth_meanings).items(),
        "pq": [(k, wording.pq_meanings[k]) for k in PQ_VALUES if k in wording.pq_meanings],
        "pq_basis": wording.pq_bases.items(),
        "disposition": [(k, v) for k, v in tracks.items()
                        if k not in wording.retired_tracks or k in tracks_in_use],
        "support_status": wording.support_status_meanings.items(),
    }
    # A value block shows each value exactly as a cell holds it, so a reader
    # who filtered on a value can look up what it means.
    for key in VOCABULARIES:
        ws.append([])
        ws.append([wording.vocabulary_headings.get(key, VOCABULARY_HEADINGS[key]),
                   wording.values_header])
        for cell in ws[ws.max_row]:
            cell.font = Font(bold=True)
        for value, meaning in blocks[key]:
            ws.append([value, meaning])
    wrap = Alignment(vertical="top", wrap_text=True)
    for line in ws.iter_rows(min_col=1, max_col=2):
        for cell in line:
            cell.alignment = wrap
    ws.freeze_panes = "A2"
