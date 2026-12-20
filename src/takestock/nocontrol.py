"""Cryptography the organisation does not control: a position on each supplier, not a list.

A target profile's ``third_party:`` block names the outside providers the
organisation depends on. Printed as it stands it is a list of company names,
and a reader learns nothing the profile did not already say. This module turns
it into a position, with the list kept beneath it as evidence, by answering
four questions in order:

1. **Which dependencies matter, and on what evidence.** The ranking is derived
   from the observation: a supplier whose endpoints carry recorded information
   sharing comes before one that was only measured, which comes before one the
   profile names and nothing measured.
2. **What can be influenced.** That depends on the kind of supplier
   (:data:`SUPPLIER_CLASSES`): a provider whose published terms one customer
   cannot move, or a supplier the organisation holds an arrangement with.
3. **Which levers apply** (:data:`LEVERS`), and which of them exist at all for
   that kind of supplier (:data:`CLASS_LEVERS`), when each can next be pulled
   (:data:`WINDOWS`), and on what basis each was recorded.
4. **What it asks of a procurement**: requirements a platform or a responding
   supplier can be measured against, each with the count behind it.

## Derived where it can be, declared where it cannot

Computed from the observation, never declared:

* **Reach**: the lookup and name counts the ``falcon_dns`` reader attributes
  to each organisation. A lookup shows that a name was requested, never that a
  connection was made.
* **What a supplier carries**: the information-sharing join
  (:mod:`takestock.flows`). A channel's leg names a host, the host is
  attributed to a supplier, and the flows on that channel are what the
  supplier carries. Flows are counted once per supplier however many of its
  channels they ride.
* **What was measured**: every graded row whose host is attributed to the
  supplier, with its worst verdict and its flags.
* **The post-quantum position**: the profile's ``pq_roadmap:`` for the entry,
  else the provider's published position (:mod:`takestock.pqc_positions`),
  else ``unrecorded``.
* **A setting the organisation owns**: where the profile also declares the
  supplier under ``infrastructure:``, the organisation runs the product
  itself, so its cryptography is a configuration choice. That lever is added
  with basis ``derived`` and needs nobody's say-so.

Everything else about a lever is a commercial or architectural judgement that
cryptography cannot see, so it is **declared** on the profile entry
(``supplier_class:``, ``levers:``) and carries a basis: ``proposed`` until
somebody decides it, as on the disposition ladder. An entry with no lever reads
``undecided``, never as accepted.

## Hosts are attributed with the ``falcon_dns`` reader's own tables

A host is put to a supplier with exactly the tables the ``falcon_dns`` reader
uses for its rows (:func:`takestock.readers.falcon_dns.attribution`): the
profile's own ``domains:`` first, then the vendor table. Built any other way,
the supplier rows here and the dependency rows there could disagree about who
a supplier is. A host under the organisation's own domains belongs to the
organisation and is never credited to a supplier. Where one vendor accounts for
two declared entries (two products of one company declared separately), the
evidence goes to the entry declared first and the other says so, rather than
counting one endpoint twice.

## Three questions that never answer each other

**Available**: does the lever exist for this kind of supplier? **Window**:
when can it next be pulled? **Evidence**: what has actually been measured or
read? A lever can have a window and still be unavailable, and be available
with no window at all. :func:`build`'s ``register`` lists every available
lever ordered by how soon its moment closes, which is a different order from
the supplier ranking, and both are given.

A declared lever that the supplier's class does not have is kept on the row,
marked unavailable and counted as a defect: a recorded decision is never
dropped silently.

## Wording is replaceable

Every sentence and table of names comes from a :class:`Wording`. The default
writes about "the organisation" in the third person; a caller with its own
voice passes its own, and the payload's structure does not change.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import dnsnames, pqc_positions
from . import plugins as _plugins
from .disposition import BASIS_DECIDED, BASIS_NONE, BASIS_PROPOSED
from .model import CryptoAsset, worst
from .readers import falcon_dns

# ── the levers ────────────────────────────────────────────────────────────
#: The five levers, in the order to try them: change what is already held,
#: buy what is already sold, ask for what is not, build so the supplier's floor
#: stops mattering, and only then accept. A cost order, not a ranking.
LEVER_SETTING = "setting-we-own"
LEVER_BUY = "buy-the-control"
LEVER_CONTRACT = "contract"
LEVER_DESIGN = "design-around"
LEVER_ACCEPT = "accepted-risk"
LEVER_IDS = (LEVER_SETTING, LEVER_BUY, LEVER_CONTRACT, LEVER_DESIGN, LEVER_ACCEPT)

# ── the kinds of supplier ─────────────────────────────────────────────────
CLASS_COMMODITY = "commodity-provider"
CLASS_ARRANGEMENT = "commercial-arrangement"
CLASS_UNCLASSIFIED = "unclassified"

#: Which levers each class has, in the order to try them. The two declared
#: classes differ only in the agreement. A class nobody stated rules nothing
#: out, and an unknown class string is read as unstated.
CLASS_LEVERS: dict[str, list[str]] = {
    CLASS_COMMODITY: [LEVER_SETTING, LEVER_BUY, LEVER_DESIGN, LEVER_ACCEPT],
    CLASS_ARRANGEMENT: list(LEVER_IDS),
    CLASS_UNCLASSIFIED: list(LEVER_IDS),
}

# ── the window: when a lever can next be pulled ───────────────────────────
WINDOW_UNSIGNED = "unsigned"
WINDOW_LIVE = "live-workstream"
WINDOW_RENEWAL = "dated-renewal"
WINDOW_REPROCUREMENT = "re-procurement"
WINDOW_OPEN = "open"
WINDOW_UNESTABLISHED = "not-established"
WINDOW_NONE = "none-identified"

#: Soonest-closing first. The register sorts on this.
WINDOW_RANK: dict[str, int] = {
    WINDOW_UNSIGNED: 1, WINDOW_LIVE: 2, WINDOW_RENEWAL: 3, WINDOW_REPROCUREMENT: 4,
    WINDOW_OPEN: 5, WINDOW_UNESTABLISHED: 6, WINDOW_NONE: 7,
}

#: How the window is known: a date held, or one read off a term.
WINDOW_EVIDENCED = "evidenced"
WINDOW_INFERRED = "inferred"

# ── bases, tiers and states ───────────────────────────────────────────────
#: No lever chosen. Not a sixth lever: the absence of one.
UNDECIDED = "undecided"
DERIVED = "derived"
PROPOSED = BASIS_PROPOSED
DECIDED = BASIS_DECIDED
NONE = BASIS_NONE

#: Shown where neither the profile nor a published position gives one.
PQ_UNRECORDED = "unrecorded"

#: The basis of a same-named host under the organisation's own domains.
NAME_ONLY = "name-only"

TIER_CARRIES = 1
TIER_MEASURED = 2
TIER_NAMED = 3
TIER_SEEN = 4

#: How many undeclared organisations ``undeclared.loudest`` names.
LOUDEST = 5

# ── gap and requirement keys ──────────────────────────────────────────────
GAP_UNMEASURED = "unmeasured"
GAP_FRONTED = "fronted"
GAP_NO_PQ = "no-pq-position"
GAP_NO_LEVER = "no-lever"
GAP_NO_CLASS = "no-class"
GAP_CONFLICT = "lever-conflict"
GAP_OPEN_QUESTION = "open-question"
GAP_NO_WINDOW = "no-window"
GAP_NO_OPERATOR = "no-operator"
GAP_UNDECLARED = "undeclared"

ASK_CARRYING = "carrying"
ASK_UNMEASURED = "unmeasured"
ASK_NO_PQ = "no-pq-position"
ASK_BUY = LEVER_BUY
ASK_DESIGN = LEVER_DESIGN


# ── what the wording is handed ────────────────────────────────────────────
@dataclass(frozen=True)
class WhyFacts:
    """What one supplier's ranking rests on, for :attr:`Wording.why`."""

    tier: int
    carried: Mapping[str, Any]
    measured: Mapping[str, Any]
    lookups: int
    names: int
    absorbed: str = ""
    runs_it_too: bool = False
    fronted: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GapFacts:
    """One gap: its key, the suppliers it names, and its count over ``total``.

    For :data:`GAP_FRONTED`, ``fronted`` holds each row's ``(name, fronted)``.
    For :data:`GAP_UNDECLARED`, ``total`` is the organisations depended on and
    ``names`` is empty.
    """

    key: str
    count: int
    total: int
    names: tuple[str, ...] = ()
    fronted: tuple[tuple[str, Mapping[str, Any]], ...] = ()


@dataclass(frozen=True)
class AskFacts:
    """One requirement for a procurement: its key and the suppliers behind it."""

    key: str
    names: tuple[str, ...]


@dataclass(frozen=True)
class RegisterFacts:
    """The counts the register's note states."""

    total: int
    closing: tuple[Mapping[str, Any], ...]
    unschedulable: int


# ── the default wording ───────────────────────────────────────────────────
def _s(n: int, one: str = "", many: str = "s") -> str:
    return one if n == 1 else many


LEVERS: list[dict[str, str]] = [
    {"id": LEVER_SETTING, "name": "Change a setting the organisation controls",
     "means": "The supplier runs the service, but the setting that decides its "
              "cryptography sits in the organisation's own tenant, configuration or "
              "installation.",
     "applies": "An administrative control the organisation already holds changes the "
                "answer, and nobody outside has to agree."},
    {"id": LEVER_BUY, "name": "Buy the control",
     "means": "The supplier already sells what is needed, in another tier, edition or "
              "paid option. What is left to settle is a price, not a change to their "
              "product.",
     "applies": "The capability is published and the organisation is not on the tier "
                "that carries it, so the finding becomes a costed option somebody can "
                "approve."},
    {"id": LEVER_CONTRACT, "name": "Put it in the agreement",
     "means": "The requirement is written into the agreement with the supplier, or "
              "into the procurement that renews it, and the supplier's answer is "
              "recorded.",
     "applies": "The organisation holds an arrangement this supplier will negotiate, and "
                "what is needed is not something they already sell."},
    {"id": LEVER_DESIGN, "name": "Design around it",
     "means": "Treat the supplier's leg as untrusted and protect the information above "
              "it, so the supplier's floor no longer decides the exposure.",
     "applies": "The floor cannot be raised but the information can still be protected "
                "end to end. It needs nothing from the supplier, so it is open whatever "
                "the class."},
    {"id": LEVER_ACCEPT, "name": "Accept it, and record the acceptance",
     "means": "The exposure is understood, nobody is going to change it, and the "
              "acceptance is recorded with an owner and a review date.",
     "applies": "Every other lever costs more than the exposure is worth. Accepting is a "
                "decision, so it needs somebody to make it."},
]

SUPPLIER_CLASSES: list[dict[str, str]] = [
    {"id": CLASS_COMMODITY, "name": "A provider the organisation cannot move",
     "means": "A widely used product or service sold on published terms that one "
              "customer's requirements, design preferences or spend do not change.",
     "test": "Would this supplier change its product because the organisation asked? "
             "Where the honest answer is no, the agreement is not a lever; the setting, "
             "the tier, the design and acceptance remain."},
    {"id": CLASS_ARRANGEMENT, "name": "A supplier the organisation holds an arrangement with",
     "means": "An agreement, a renewal or a level of spend large enough that a stated "
              "requirement gets an answer.",
     "test": "Can a requirement be put through the arrangement with an answer expected? "
             "Where it can, all five levers are open."},
]

#: Why a lever is missing from a class, printed so its absence never reads as an oversight.
CLASS_WITHOUT: dict[str, dict[str, str]] = {
    CLASS_COMMODITY: {
        LEVER_CONTRACT:
            "A provider of this kind does not change what it sells for one customer, "
            "whether asked through requirements, design or commercial terms. A renewal "
            "may still exist; what is missing is leverage at it, not a moment. A "
            "requirement written into the agreement would be work nobody can deliver. "
            "Only an agreement negotiated for many buyers at once, or regulation, could "
            "change it, and neither is the organisation's to use.",
    },
}

WINDOWS: list[dict[str, str]] = [
    {"id": WINDOW_UNSIGNED, "name": "Before signature",
     "means": "The agreement is not yet signed. A control specified now is "
              "configuration; the same control asked for later is a migration. This "
              "moment closes once."},
    {"id": WINDOW_LIVE, "name": "During work already under way",
     "means": "A piece of work with this supplier is in progress, so a requirement can "
              "join work already scoped instead of waiting for a commercial event."},
    {"id": WINDOW_RENEWAL, "name": "At a renewal",
     "means": "The agreement renews on a term, and the requirement goes in at the "
              "renewal, raised by whoever owns the agreement."},
    {"id": WINDOW_REPROCUREMENT, "name": "At a re-procurement",
     "means": "The service is due to be replaced or re-selected, and the requirement "
              "belongs in that selection."},
    {"id": WINDOW_OPEN, "name": "Any time",
     "means": "No event has to happen first. Changing a held setting, buying a "
              "published tier or building around a supplier's leg needs a decision and "
              "a budget. Because nothing is lost by waiting, these are the easiest to "
              "put off."},
    {"id": WINDOW_UNESTABLISHED, "name": "Not established",
     "means": "The agreement, its term or its renewal date is not on record. Until it "
              "is, the lever is available but cannot be scheduled."},
    {"id": WINDOW_NONE, "name": "None identified",
     "means": "No moment at which this could be exercised has been identified."},
]

#: The one thing that looks like a lever and is not.
PASSIVE_INFLUENCE: dict[str, str] = {
    "name": "Collective agreements and regulation",
    "means": "An agreement negotiated for many buyers at once, or a law or regulation, "
             "can change what a large provider offers to all of its customers together.",
    "why_not_a_lever": "Neither is an action the organisation can take or assign. It may "
                       "benefit from one, but listing it as a lever would put work "
                       "nobody can do into a plan.",
}

TIER_LABELS: dict[int, str] = {
    TIER_CARRIES: "carries recorded information sharing",
    TIER_MEASURED: "measured, no recorded sharing",
    TIER_NAMED: "named in the profile, nothing measured",
    TIER_SEEN: "seen resolving names only",
}

#: The text of the derived ``setting-we-own`` lever.
DERIVED_SETTING: dict[str, str] = {
    "scope": "the organisation's own installation of the product",
    "reason": "The profile also declares this as infrastructure the organisation runs, "
              "so the settings that decide its cryptography are the organisation's to "
              "change.",
    "window_detail": "The installation is the organisation's own, so there is nothing to "
                     "wait for.",
}

#: Each gap's kind: evidence still to gather, detail not yet recorded, or a decision owed.
KIND_EVIDENCE = "evidence-owed"
KIND_DETAIL = "detail-owed"
KIND_DECISION = "decision-owed"
GAP_KINDS: dict[str, str] = {
    GAP_UNMEASURED: KIND_EVIDENCE, GAP_FRONTED: KIND_EVIDENCE, GAP_NO_PQ: KIND_EVIDENCE,
    GAP_NO_LEVER: KIND_DETAIL, GAP_NO_CLASS: KIND_DETAIL, GAP_CONFLICT: KIND_DECISION,
    GAP_OPEN_QUESTION: KIND_EVIDENCE, GAP_NO_WINDOW: KIND_DETAIL,
    GAP_NO_OPERATOR: KIND_DECISION, GAP_UNDECLARED: KIND_EVIDENCE,
}


def fronted_sentence(fronted: Mapping[str, Any]) -> str:
    """The default sentence for a same-named host under the organisation's own domains."""
    hosts = list(fronted.get("hosts") or [])
    n = int(fronted.get("assets") or 0)
    where = (f"{hosts[0]}, a name under the organisation's own domains, holds" if len(hosts) == 1
             else f"{' and '.join(hosts)}, names under the organisation's own domains, hold")
    return (f"A host of the organisation's carries this supplier's name: {where} {n} "
            f"record{_s(n)}, the worst graded {fronted.get('worst') or 'ungraded'}. "
            f"{'It is' if len(hosts) == 1 else 'They are'} counted as the organisation's, "
            f"because the name is the organisation's to point anywhere. The tie is the name "
            f"alone, so who operates {'it' if len(hosts) == 1 else 'them'} is not "
            f"established and no grade is credited to the supplier.")


def why_sentence(f: WhyFacts) -> str:
    """The default sentence saying why a supplier sits where it does in the order."""
    if f.tier == TIER_CARRIES:
        channels = ", ".join(f.carried.get("channels") or [])
        base = ("Recorded information sharing rides this supplier's endpoints"
                + (f" ({channels})" if channels else "")
                + ". A weakness in its transport sits under every one of those flows at once.")
    elif f.tier == TIER_MEASURED:
        base = ("Endpoints of this supplier were measured, so the grade is observed. No "
                "recorded flow names those endpoints, which is a limit of the register, not "
                "evidence that nothing rides them.")
    elif f.tier == TIER_NAMED and f.absorbed:
        base = (f"No endpoint is attributed to this entry on its own: the vendor table does "
                f"not tell it apart from {f.absorbed}, declared earlier for the same "
                f"organisation, which holds the evidence for both. Declaring each entry's "
                f"own domains would separate them.")
    elif f.tier == TIER_NAMED and f.runs_it_too:
        base = ("The profile declares this both as a service consumed and as infrastructure "
                "the organisation runs. No external endpoint was measured for it; the "
                "installation the organisation runs is measured by the collectors pointed "
                "at its own estate.")
    elif f.tier == TIER_NAMED:
        base = ("The profile names this supplier and no endpoint of theirs was measured in "
                "this observation. That is a gap in what is known, not a clean result.")
    else:
        base = (f"Seen only in DNS lookups ({f.lookups:,} lookup{_s(f.lookups)} of "
                f"{f.names:,} name{_s(f.names)}). A lookup shows a name was requested; it "
                f"does not show a connection, a transfer or encryption.")
    if f.fronted and f.fronted.get("assets") and not f.measured.get("assets"):
        return base + " " + fronted_sentence(f.fronted)
    return base


_GAP_TEXT: dict[str, tuple[str, str]] = {
    GAP_UNMEASURED: (
        "no endpoint of theirs was measured in this observation",
        "Nothing here says their cryptography is weak, and nothing says it is sound. "
        "Measuring them needs an address to point a scanner at, which the profile does not "
        "record for these."),
    GAP_FRONTED: (
        "counted as not measured, although a host under the organisation's own domains "
        "carries the supplier's name and graded records",
        "The host is counted as the organisation's, because the name is. What ties it to "
        "the supplier here is the name alone, so who operates it is not established, and "
        "that decides whether its findings are the organisation's to fix or the "
        "supplier's. The organisation's own DNS and web records settle it."),
    GAP_NO_PQ: (
        "no post-quantum position on record",
        "Neither the profile nor a published position read so far says how much of what "
        "these suppliers carry would survive a quantum computer. Each provider's published "
        "material is where the answer is read from."),
    GAP_NO_LEVER: (
        "no lever chosen",
        "An entry with no lever chosen is not accepted: accepting is itself one of the "
        "five, and it needs somebody to decide it and a date to review it."),
    GAP_NO_CLASS: (
        "the kind of supplier is not stated",
        "Which levers exist depends on whether a requirement can be put through a "
        "commercial arrangement, and a scan cannot see that. Until it is stated every lever "
        "is shown, which risks proposing an agreement nobody would negotiate."),
    GAP_CONFLICT: (
        "a lever is recorded that this kind of supplier does not have",
        "The lever stays on the row because somebody recorded it on purpose. It needs "
        "deciding again: as recorded it would put work into a plan that this supplier will "
        "not do."),
    GAP_OPEN_QUESTION: (
        "an open question decides which lever applies",
        "The lever recorded is the best reading of the evidence held, and a named fact "
        "would change it. The question is stated on the supplier's own row, with where its "
        "answer would come from."),
    GAP_NO_WINDOW: (
        "a lever is available and no moment to exercise it is on record",
        "Available is not the same as schedulable. Without the agreement, its term or its "
        "renewal date, the lever cannot go into a plan with a date beside it."),
    GAP_NO_OPERATOR: (
        "a control could be bought and nobody is named to run it",
        "A control paid for and operated by nobody is a lever on paper. Buying it needs an "
        "owner for running it, not only approval for the spend."),
}


def gap_entry(f: GapFacts) -> dict[str, Any]:
    """The default entry for one gap: ``key``, ``label``, ``kind``, ``detail``, ``names``."""
    if f.key == GAP_UNDECLARED:
        label = (f"{f.count} of {f.total} outside organisations the lookups reached: not "
                 f"named in the profile")
        detail = ("The first question for each is whether it is a dependency at all: a name "
                  "a browser loaded and a supplier under contract look the same in a DNS "
                  "export.")
    else:
        what, detail = _GAP_TEXT[f.key]
        label = f"{f.count} of {f.total} declared suppliers: {what}"
        if f.key == GAP_FRONTED:
            detail += " " + " ".join(
                f"{name}: {', '.join(fr.get('hosts') or [])}, worst graded "
                f"{fr.get('worst') or 'ungraded'}." for name, fr in f.fronted)
    return {"key": f.key, "label": label, "kind": GAP_KINDS.get(f.key, KIND_EVIDENCE),
            "detail": detail, "names": list(f.names)}


def ask_entry(f: AskFacts) -> dict[str, Any]:
    """The default entry for one requirement: ``key``, ``ask``, ``because``, ``names``."""
    n = len(f.names)
    who = f"{n} declared supplier{_s(n)}"
    if f.key == ASK_CARRYING:
        ask = ("Any platform placed on these paths must be able to inspect each supplier leg "
               "that carries recorded information sharing, or bypass it in a way that is "
               "recorded and reviewable.")
        because = (f"{who} {_s(n, 'carries', 'carry')} recorded information flows on "
                   f"endpoints the organisation does not operate.")
    elif f.key == ASK_UNMEASURED:
        ask = ("Suppliers must stay measurable from outside any platform placed in front of "
               "them, so a supplier's floor can be checked rather than assumed.")
        because = f"{who} {_s(n, 'has', 'have')} no endpoint measured in this observation."
    elif f.key == ASK_NO_PQ:
        ask = ("Each responding supplier must publish a dated post-quantum roadmap covering "
               "signatures as well as key exchange, scored in the selection rather than "
               "asked about afterwards.")
        because = f"{who} {_s(n, 'has', 'have')} no post-quantum position on record."
    elif f.key == ASK_BUY:
        ask = ("Where a needed control already exists in another tier or edition, the "
               "decision is a priced option with an owner and a date, not an open finding.")
        because = (f"{who} {_s(n, 'has', 'have')} a control available for a price rather "
                   f"than through negotiation.")
    else:
        ask = ("Where the answer is to protect the information above a supplier's leg, "
               "something the organisation controls must provide that protection end to "
               "end, independent of the supplier's floor.")
        because = (f"{who} {_s(n, 'has', 'have')} designing around among {_s(n, 'its', 'their')} "
                   f"levers, which works only if something else provides the protection.")
    return {"key": f.key, "ask": ask, "because": because, "names": list(f.names)}


def register_note(f: RegisterFacts) -> str:
    """The default sentence above the register, computed from its counts."""
    closing = len(f.closing)
    first = ""
    if f.closing:
        first = (f" The first to close is {f.closing[0]['supplier']}: "
                 f"{str(f.closing[0]['window_name']).lower()}.")
    return (f"Of {f.total} available lever{_s(f.total)}, {closing} "
            f"{_s(closing, 'has', 'have')} a moment that closes and {f.unschedulable} cannot "
            f"be scheduled until the agreement's dates are on record.{first} The rest can be "
            f"done at any time.")


@dataclass(frozen=True)
class Wording:
    """Every name, description and sentence :func:`build` writes.

    The tables are lists of dicts in the shapes of :data:`LEVERS`,
    :data:`SUPPLIER_CLASSES` and :data:`WINDOWS` (each keyed by ``id``); the
    callables turn the facts :func:`build` derives into text. Replace any part;
    the payload's structure and every count stay the same.
    """

    levers: Sequence[Mapping[str, str]] = tuple(LEVERS)
    classes: Sequence[Mapping[str, str]] = tuple(SUPPLIER_CLASSES)
    unclassified_name: str = "Class not stated"
    class_without: Mapping[str, Mapping[str, str]] = field(default_factory=lambda: CLASS_WITHOUT)
    #: Used where ``class_without`` gives no reason for a missing lever.
    missing_lever_reason: str = "This kind of supplier does not offer this lever."
    windows: Sequence[Mapping[str, str]] = tuple(WINDOWS)
    passive: Mapping[str, str] = field(default_factory=lambda: PASSIVE_INFLUENCE)
    tier_labels: Mapping[int, str] = field(default_factory=lambda: TIER_LABELS)
    derived_setting: Mapping[str, str] = field(default_factory=lambda: DERIVED_SETTING)
    why: Callable[[WhyFacts], str] = why_sentence
    gap: Callable[[GapFacts], dict] = gap_entry
    ask: Callable[[AskFacts], dict] = ask_entry
    register_note: Callable[[RegisterFacts], str] = register_note

    def lever_names(self) -> dict[str, str]:
        return {str(lv["id"]): str(lv["name"]) for lv in self.levers}

    def class_names(self) -> dict[str, str]:
        out = {str(c["id"]): str(c["name"]) for c in self.classes}
        out[CLASS_UNCLASSIFIED] = self.unclassified_name
        return out

    def window_list(self) -> list[dict[str, Any]]:
        """The windows with their ranks, soonest-closing first."""
        by_id = {str(w["id"]): w for w in self.windows}
        return [{"id": wid, "rank": rank, "name": str(by_id.get(wid, {}).get("name", wid)),
                 "means": str(by_id.get(wid, {}).get("means", ""))}
                for wid, rank in sorted(WINDOW_RANK.items(), key=lambda kv: kv[1])]


DEFAULT_WORDING = Wording()


# ── attribution ───────────────────────────────────────────────────────────
def falcon_dns_settings(target: Mapping) -> dict:
    """The ``settings:`` of the profile's ``falcon_dns`` entry, or ``{}``."""
    for d in _plugins.declarations(target):
        if d.name == falcon_dns.NAME and not d.problem:
            return dict(d.settings)
    return {}


def _host_vendor(host: str, att: falcon_dns.Attribution) -> str:
    """The organisation a host is attributed to, or "" (and "" for the organisation's own)."""
    name = dnsnames.normalise(host)
    if not name or "." not in name:
        return ""
    if any(name == o or name.endswith("." + o) for o in att.own_suffixes):
        return ""
    by_profile = dnsnames.suffix_lookup(name, att.declared_domains)
    if by_profile:
        return str(by_profile)
    found = dnsnames.suffix_lookup(name, att.vendor_table)
    return str(found.get("vendor", "")) if isinstance(found, Mapping) else ""


def _entry_for(vendor: str, entries: Mapping[str, Any]) -> str:
    """The declared third-party entry a vendor accounts for, or "".

    ``entries`` is the ``third_party:`` register alone, so a vendor declared only
    under ``infrastructure:`` (a platform the organisation runs) is not counted
    here. A vendor that already is an entry name (the profile's own ``domains:``
    resolve to one) is returned as it is; otherwise the reader's whole-word match
    (:func:`takestock.dnsnames.declared_matches`) decides, and the first declared
    entry wins.
    """
    if vendor in entries:
        return vendor
    matches = dnsnames.declared_matches(vendor, entries)
    return matches[0] if matches else ""


def _squash(text: str) -> str:
    """Letters and digits only, lower case, so ``Example Mail`` and ``examplemail`` agree."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _name_keys(entries: Mapping[str, Mapping]) -> dict[str, str]:
    """The forms a supplier's name takes inside a host name, each mapped to its entry.

    From the profile's own words only: the entry's name before any bracketed
    qualifier (``Example Docs (managed)`` gives ``exampledocs``), and the first
    label of each domain it declares (``docshub.example.net`` gives ``docshub``). The
    vendor table is left out on purpose, because it maps general labels such as
    ``cloud`` or ``static`` to organisations. Keys shorter than three characters
    are dropped.
    """
    out: dict[str, str] = {}
    for name, e in entries.items():
        keys = {_squash(name.split("(")[0])}
        for d in (e.get("domains") or []):
            first = dnsnames.normalise(d).split(".")[0]
            if first:
                keys.add(_squash(first))
        for k in keys:
            if len(k) >= 3:
                out.setdefault(k, name)
    return out


def _fronted(assets: Sequence[CryptoAsset], own: Sequence[str],
             entries: Mapping[str, Mapping]) -> dict[str, dict]:
    """Graded rows on hosts under the organisation's own domains whose name is a supplier's.

    A name match and nothing more: a label equal to a supplier's name shows
    somebody chose the name, not who operates the host. So these rows never
    enter ``measured`` or move a tier; they sit beside the row with basis
    :data:`NAME_ONLY`.
    """
    keys = _name_keys(entries)
    out: dict[str, dict] = {}
    for a in assets:
        if a.data_state == falcon_dns.DATA_STATE or not a.host:
            continue
        name = dnsnames.normalise(a.host)
        suffix = next((o for o in own if name.endswith("." + o)), "")
        if not suffix:
            continue
        labels = name[: -(len(suffix) + 1)].split(".")
        entry = next((keys[_squash(lb)] for lb in labels if _squash(lb) in keys), "")
        if not entry:
            continue
        rec = out.setdefault(entry, {"assets": 0, "hosts": set(), "verdicts": [],
                                     "flags": set(), "basis": NAME_ONLY})
        rec["assets"] += 1
        rec["hosts"].add(name)
        if a.verdict:
            rec["verdicts"].append(a.verdict)
        rec["flags"].update(f for f in a.flags if f)
    for rec in out.values():
        rec["worst"] = worst(rec["verdicts"]) or ""
        rec["hosts"] = sorted(rec["hosts"])
        rec["flags"] = sorted(rec["flags"])
        rec.pop("verdicts", None)
    return out


def _int(v: object) -> int:
    try:
        return int(str(v or 0).replace(",", "").strip() or 0)
    except ValueError:
        return 0


def _reach(assets: Sequence[CryptoAsset]) -> dict[str, dict]:
    """Lookup and name counts per vendor, from the ``falcon_dns`` reader's rows.

    ``observed`` is read from the flags, not from the row existing: the reader
    also writes a row for a declared supplier it never saw, and that row's
    presence is the finding that nothing looked it up.
    """
    out: dict[str, dict] = {}
    for a in assets:
        if a.data_state != falcon_dns.DATA_STATE:
            continue
        vendor = str(a.extra.get("vendor", "")).strip()
        if not vendor:
            continue
        rec = out.setdefault(vendor, {"lookups": 0, "names": 0, "pq": "", "observed": False})
        rec["lookups"] += _int(a.extra.get("lookups"))
        rec["names"] += _int(a.extra.get("names"))
        if not any(f.startswith(falcon_dns.NOT_OBSERVED_FLAG) for f in a.flags) and any(
                f.startswith((falcon_dns.OBSERVED_FLAG, falcon_dns.UNDECLARED_FLAG))
                for f in a.flags):
            rec["observed"] = True
        if falcon_dns.NO_ROADMAP_FLAG in a.flags:
            rec["pq"] = PQ_UNRECORDED
        elif str(a.extra.get("pq_roadmap", "")).strip():
            rec["pq"] = str(a.extra["pq_roadmap"]).strip()
    return out


def _measured(assets: Sequence[CryptoAsset], att: falcon_dns.Attribution,
              entries: Mapping[str, Any]) -> dict[str, dict]:
    """Graded rows grouped by the supplier their host is attributed to.

    Only rows with a host: a dependency row from the DNS reader has none, and
    counting it would report the record of a dependency as a measurement of it.
    """
    out: dict[str, dict] = {}
    for a in assets:
        if a.data_state == falcon_dns.DATA_STATE or not a.host:
            continue
        vendor = _host_vendor(a.host, att)
        entry = _entry_for(vendor, entries) if vendor else ""
        if not entry:
            continue
        rec = out.setdefault(entry, {"assets": 0, "hosts": set(), "verdicts": [],
                                     "flags": set()})
        rec["assets"] += 1
        rec["hosts"].add(a.host)
        if a.verdict:
            rec["verdicts"].append(a.verdict)
        rec["flags"].update(f for f in a.flags if f)
    for rec in out.values():
        rec["worst"] = worst(rec["verdicts"]) or ""
        rec["hosts"] = sorted(rec["hosts"])
        rec["flags"] = sorted(rec["flags"])
        rec.pop("verdicts", None)
    return out


def _carried(payload: Mapping, att: falcon_dns.Attribution,
             entries: Mapping[str, Any]) -> dict[str, dict]:
    """Recorded information sharing grouped by the supplier whose leg carries it.

    The join key is a channel leg's host. A channel with no host names no
    supplier. Flow identifiers are collected, not counts added, so a flow on two
    of one supplier's channels counts once; parties and sensitive flows are
    counted off the flows themselves for the same reason.
    """
    def entry_of(host: str) -> str:
        vendor = _host_vendor(host, att)
        return _entry_for(vendor, entries) if vendor else ""

    out: dict[str, dict] = {}
    by_flow_id = {str(f.get("flow_id", "")): f for f in (payload.get("flows") or [])}
    for chan in (payload.get("channels") or []):
        hosts = [str(leg.get("host", "")) for leg in (chan.get("legs") or [])]
        suppliers = {e for e in (entry_of(h) for h in hosts) if e}
        for entry in suppliers:
            rec = out.setdefault(entry, {"flow_ids": set(), "channels": [], "hosts": set()})
            rec["flow_ids"].update(str(i) for i in (chan.get("flow_ids") or []))
            rec["channels"].append(str(chan.get("channel", "")))
            rec["hosts"].update(h for h in hosts if entry_of(h) == entry)
    for rec in out.values():
        flows = [by_flow_id[i] for i in rec.pop("flow_ids") if i in by_flow_id]
        rec["flows"] = len(flows)
        rec["parties"] = len({str(f.get("party", "")) for f in flows
                              if str(f.get("party", "")).strip()})
        rec["sensitive"] = sum(1 for f in flows if f.get("sensitive"))
        rec["hosts"] = sorted(rec["hosts"])
        rec["channels"] = sorted(set(rec["channels"]))
    return out


# ── levers on one entry ───────────────────────────────────────────────────
def _supplier_class(entry: Mapping) -> tuple[str, str, str]:
    """``(class, basis, reason)`` for one entry. Declared, never derived."""
    stated = str(entry.get("supplier_class", "")).strip()
    if not stated:
        return CLASS_UNCLASSIFIED, NONE, ""
    basis = str(entry.get("class_basis", "")).strip() or PROPOSED
    return stated, basis, str(entry.get("class_reason", "")).strip()


def _window(raw: Mapping, wording: Wording) -> dict[str, Any]:
    """The window fields for one lever.

    An undeclared or unknown window is ``not-established``, never ``none``:
    not knowing when an agreement renews differs from knowing it never does. A
    declared window with no basis is ``inferred``, the smaller claim.
    """
    wid = str(raw.get("window", "")).strip() or WINDOW_UNESTABLISHED
    if wid not in WINDOW_RANK:
        wid = WINDOW_UNESTABLISHED
    win = next(w for w in wording.window_list() if w["id"] == wid)
    basis = str(raw.get("window_basis", "")).strip()
    if wid != WINDOW_UNESTABLISHED:
        basis = basis or WINDOW_INFERRED
    return {"window": wid, "window_name": win["name"], "window_rank": win["rank"],
            "window_basis": basis, "window_detail": str(raw.get("window_detail", "")).strip()}


def _declared_levers(entry: Mapping, also_infrastructure: bool, wording: Wording) -> list[dict]:
    """Every lever on one entry, in declaration order.

    ``levers:`` (a list of ``{lever, scope, basis, reason, window, window_basis,
    window_detail, operated_by}``) is read first; with none, the single-lever
    form ``lever:``, ``lever_scope:``, ``lever_basis:``, ``lever_reason:`` and
    the window keys on the entry itself. Where the entry is also declared as
    infrastructure, :data:`LEVER_SETTING` is added first with basis
    ``derived``, unless a ``setting-we-own`` lever is already declared.
    """
    names = wording.lever_names()
    out: list[dict] = []
    for raw in (entry.get("levers") or []):
        if not isinstance(raw, Mapping):
            continue
        lever = str(raw.get("lever", "")).strip()
        if not lever:
            continue
        out.append({
            "lever": lever, "name": names.get(lever, lever),
            "scope": str(raw.get("scope", "")).strip(),
            "basis": str(raw.get("basis", "")).strip() or PROPOSED,
            "reason": str(raw.get("reason", "")).strip(),
            **_window(raw, wording),
            "operated_by": str(raw.get("operated_by", "")).strip(),
        })
    if not out:
        stated = str(entry.get("lever", "")).strip()
        if stated:
            out = [{
                "lever": stated, "name": names.get(stated, stated),
                "scope": str(entry.get("lever_scope", "")).strip(),
                "basis": str(entry.get("lever_basis", "")).strip() or PROPOSED,
                "reason": str(entry.get("lever_reason", "")).strip(),
                **_window(entry, wording),
                "operated_by": "",
            }]
    if also_infrastructure and not any(lv["lever"] == LEVER_SETTING for lv in out):
        d = wording.derived_setting
        out.insert(0, {
            "lever": LEVER_SETTING, "name": names.get(LEVER_SETTING, LEVER_SETTING),
            "scope": str(d.get("scope", "")), "basis": DERIVED,
            "reason": str(d.get("reason", "")),
            **_window({"window": WINDOW_OPEN, "window_basis": WINDOW_EVIDENCED,
                       "window_detail": str(d.get("window_detail", ""))}, wording),
            "operated_by": "",
        })
    return out


def _missing(supplier_class: str) -> list[str]:
    """The known levers this class does not have, in lever order."""
    have = CLASS_LEVERS.get(supplier_class, CLASS_LEVERS[CLASS_UNCLASSIFIED])
    return [lid for lid in LEVER_IDS if lid not in have]


def _apply_class(levers: list[dict], supplier_class: str, wording: Wording) -> list[dict]:
    """Mark each lever available or not for the class; an unavailable one is kept, never dropped."""
    missing = _missing(supplier_class)
    reasons = wording.class_without.get(supplier_class, {})
    for lv in levers:
        absent = lv["lever"] in missing
        lv["available"] = not absent
        lv["unavailable_reason"] = (reasons.get(lv["lever"]) or wording.missing_lever_reason
                                    if absent else "")
    return levers


# ── the section ───────────────────────────────────────────────────────────
def build(assets: Sequence[CryptoAsset], summary: Mapping, target: Mapping, *,
          attribution: falcon_dns.Attribution | None = None,
          wording: Wording = DEFAULT_WORDING) -> dict:
    """The position, the ranked suppliers, the lever register, the gaps and the asks.

    ``assets`` are the observation's rows, the ``falcon_dns`` reader's among
    them; ``summary`` is ``summary.json`` (its ``flows`` block is the
    information-sharing payload, its ``third_party`` block the reader's
    summary); ``target`` is the profile. ``attribution`` defaults to the
    ``falcon_dns`` reader's own, built from the profile's ``falcon_dns`` entry,
    and raises as :func:`takestock.readers.falcon_dns.attribution` does.

    ``{}`` when the profile declares no ``third_party:`` entry.
    """
    declared = [e for e in (target.get("third_party") or []) if isinstance(e, Mapping)]
    if not declared:
        return {}
    att = attribution if attribution is not None else falcon_dns.attribution(
        target, falcon_dns_settings(target))
    entries = {str(e.get("name", "")).strip(): dict(e) for e in declared
               if str(e.get("name", "")).strip()}
    infra_names = {str(e.get("name", "")).strip()
                   for e in (target.get("infrastructure") or []) if isinstance(e, Mapping)}
    lever_names = wording.lever_names()
    class_names = wording.class_names()

    reach = _reach(assets)
    measured = _measured(assets, att, entries)
    carried = _carried(summary.get("flows") or {}, att, entries)
    fronted = _fronted(assets, att.own_suffixes, entries)

    # Which vendors account for each entry. Only those the export saw may add a
    # lookup count.
    seen_for: dict[str, list[str]] = {}
    for vendor, rec in reach.items():
        entry = _entry_for(vendor, entries)
        if entry and rec["observed"]:
            seen_for.setdefault(entry, []).append(vendor)

    rows: list[dict[str, Any]] = []
    for e in declared:
        name = str(e.get("name", "")).strip()
        vendors = sorted(seen_for.get(name, []))
        lookups = sum(reach[v]["lookups"] for v in vendors)
        names = sum(reach[v]["names"] for v in vendors)
        pq, pq_published = pqc_positions.resolve(att.positions, name, str(e.get("pq_roadmap", "")))
        pq = pq or PQ_UNRECORDED
        # Another entry that took this one's evidence (one vendor, two entries).
        absorbed = ""
        if not vendors:
            for vendor, rec in reach.items():
                if not rec["observed"]:
                    continue
                matches = dnsnames.declared_matches(vendor, entries)
                if name in matches[1:]:
                    absorbed = matches[0]
                    break
        m = measured.get(name, {})
        c = carried.get(name, {})
        fr = fronted.get(name, {}) if not m.get("assets") else {}
        # Infrastructure name to supplier name, by whole words: the shorter name's
        # words are expected inside the longer one, not the other way round.
        also_infra = any(dnsnames.declared_matches(n, {name: {}}) for n in infra_names)
        tier = (TIER_CARRIES if c.get("flows") else
                TIER_MEASURED if m.get("assets") else TIER_NAMED)
        sclass, class_basis, class_reason = _supplier_class(e)
        levers = _apply_class(_declared_levers(e, also_infra, wording), sclass, wording)
        missing = _missing(sclass)
        reasons = wording.class_without.get(sclass, {})
        # The primary lever is the first declared, in the order the profile wrote them.
        primary = levers[0] if levers else None
        rows.append({
            "name": name,
            "uses": [str(u) for u in (e.get("uses") or [])],
            "role": str(e.get("role", "")),
            "seen": bool(vendors),
            "vendors": vendors,
            "lookups": lookups,
            "names": names,
            "absorbed_by": absorbed,
            "runs_it_too": also_infra,
            "carries": c,
            "measured": m,
            "fronted": fr,
            "pq_roadmap": pq,
            "pq_position": pq_published,
            "tier": tier,
            "tier_label": wording.tier_labels.get(tier, str(tier)),
            "why": wording.why(WhyFacts(tier=tier, carried=c, measured=m, lookups=lookups,
                                        names=names, absorbed=absorbed, runs_it_too=also_infra,
                                        fronted=fr)),
            "lever": primary["lever"] if primary else UNDECIDED,
            "lever_basis": primary["basis"] if primary else NONE,
            "lever_reason": primary["reason"] if primary else "",
            "levers": levers,
            "supplier_class": sclass,
            "class_label": class_names.get(sclass, sclass),
            "class_basis": class_basis,
            "class_reason": class_reason,
            "available_levers": list(CLASS_LEVERS.get(sclass, CLASS_LEVERS[CLASS_UNCLASSIFIED])),
            "unavailable_levers": [
                {"lever": lid, "name": lever_names.get(lid, lid),
                 "why": reasons.get(lid) or wording.missing_lever_reason} for lid in missing],
            "lever_conflicts": [lv for lv in levers if not lv["available"]],
            "lever_gap": str(e.get("lever_gap", "")).strip(),
        })
    rows.sort(key=lambda r: (r["tier"], -(r["carries"].get("flows") or 0),
                             -(r["measured"].get("assets") or 0), -r["lookups"], r["name"]))

    tp = summary.get("third_party") or {}
    undeclared = [str(v) for v in (tp.get("undeclared") or []) if not _entry_for(str(v), entries)]
    register = _register(rows)
    return {
        "levers": [dict(lv) for lv in wording.levers],
        "classes": [dict(c) for c in wording.classes],
        "class_levers": {k: list(v) for k, v in CLASS_LEVERS.items()},
        "windows": wording.window_list(),
        "passive": dict(wording.passive),
        "rows": rows,
        "register": register,
        "register_note": _register_note(register, wording),
        "counts": _counts(rows),
        "gaps": [wording.gap(g) for g in _gap_facts(rows, undeclared, tp)],
        "handoff": [wording.ask(a) for a in _ask_facts(rows)],
        "undeclared": {
            "count": len(undeclared),
            "loudest": _loudest(undeclared, reach),
            "of_organisations": _int(tp.get("dependencies")),
        },
    }


def _counts(rows: Sequence[Mapping]) -> dict[str, int]:
    return {
        "declared": len(rows),
        "carrying_flows": sum(1 for r in rows if r["tier"] == TIER_CARRIES),
        "measured": sum(1 for r in rows if r["measured"].get("assets")),
        "runs_it_too": sum(1 for r in rows if r["runs_it_too"]),
        "fronted_unmeasured": sum(1 for r in rows if r["fronted"]),
        "seen_resolving": sum(1 for r in rows if r["seen"]),
        "commodity": sum(1 for r in rows if r["supplier_class"] == CLASS_COMMODITY),
        "arrangement": sum(1 for r in rows if r["supplier_class"] == CLASS_ARRANGEMENT),
        "two_or_more_levers": sum(1 for r in rows if len(r["levers"]) > 1),
        "buy_the_control": sum(1 for r in rows if any(lv["lever"] == LEVER_BUY
                                                      for lv in r["levers"])),
    }


def _register(rows: Sequence[Mapping]) -> list[dict]:
    """Every available lever, soonest-closing window first.

    Within a window, the supplier that matters more first (tier, then flows
    carried), then by name and the order the profile declared its levers in.
    Unavailable levers are left out: nobody can act on them.
    """
    out: list[dict] = []
    for r in rows:
        for order, lv in enumerate(r.get("levers") or []):
            if not lv.get("available", True):
                continue
            out.append({
                "_order": order,
                "supplier": r["name"],
                "tier": r["tier"],
                "tier_label": r["tier_label"],
                "flows": (r.get("carries") or {}).get("flows") or 0,
                "lever": lv["lever"],
                "lever_name": lv.get("name") or lv["lever"],
                "scope": lv.get("scope", ""),
                "basis": lv.get("basis") or PROPOSED,
                "window": lv.get("window") or WINDOW_UNESTABLISHED,
                "window_name": lv.get("window_name") or "",
                "window_rank": lv.get("window_rank") or WINDOW_RANK[WINDOW_UNESTABLISHED],
                "window_basis": lv.get("window_basis") or WINDOW_UNESTABLISHED,
                "window_detail": lv.get("window_detail", ""),
                "operated_by": lv.get("operated_by", ""),
            })
    out.sort(key=lambda x: (x["window_rank"], x["tier"], -x["flows"], x["supplier"], x["_order"]))
    for x in out:
        x.pop("_order", None)
    return out


def _register_note(register: Sequence[Mapping], wording: Wording) -> str:
    if not register:
        return ""
    closing = tuple(x for x in register if x["window_rank"] <= WINDOW_RANK[WINDOW_REPROCUREMENT])
    unschedulable = sum(1 for x in register if x["window"] == WINDOW_UNESTABLISHED)
    return wording.register_note(RegisterFacts(total=len(register), closing=closing,
                                               unschedulable=unschedulable))


def _loudest(undeclared: Sequence[str], reach: Mapping[str, dict],
             limit: int = LOUDEST) -> list[dict]:
    ranked = sorted(((v, reach.get(v, {}).get("lookups", 0)) for v in undeclared),
                    key=lambda kv: (-kv[1], kv[0]))
    return [{"name": v, "lookups": n} for v, n in ranked[:limit]]


def _gap_facts(rows: Sequence[Mapping], undeclared: Sequence[str],
               tp: Mapping) -> list[GapFacts]:
    """Every gap that applies, in a fixed order, each with its count and denominator."""
    total = len(rows)

    def names(test: Callable[[Mapping], bool]) -> tuple[str, ...]:
        return tuple(r["name"] for r in rows if test(r))

    def lever_names(test: Callable[[Mapping], bool]) -> tuple[str, ...]:
        return tuple(sorted({r["name"] for r in rows for lv in r["levers"] if test(lv)}))

    groups: list[tuple[str, tuple[str, ...]]] = [
        (GAP_UNMEASURED, names(lambda r: not r["measured"].get("assets"))),
        (GAP_FRONTED, names(lambda r: bool(r["fronted"]))),
        (GAP_NO_PQ, names(lambda r: r["pq_roadmap"] == PQ_UNRECORDED)),
        (GAP_NO_LEVER, names(lambda r: r["lever"] == UNDECIDED)),
        (GAP_NO_CLASS, names(lambda r: r["supplier_class"] == CLASS_UNCLASSIFIED)),
        (GAP_CONFLICT, names(lambda r: bool(r["lever_conflicts"]))),
        (GAP_OPEN_QUESTION, names(lambda r: bool(r["lever_gap"]))),
        (GAP_NO_WINDOW, lever_names(lambda lv: lv.get("available", True)
                                    and lv.get("window") == WINDOW_UNESTABLISHED)),
        (GAP_NO_OPERATOR, lever_names(lambda lv: lv.get("lever") == LEVER_BUY
                                      and not lv.get("operated_by"))),
    ]
    by_name = {r["name"]: r for r in rows}
    out: list[GapFacts] = []
    for key, who in groups:
        if not who:
            continue
        fr = tuple((n, by_name[n]["fronted"]) for n in who) if key == GAP_FRONTED else ()
        out.append(GapFacts(key=key, count=len(who), total=total, names=who, fronted=fr))
    if undeclared:
        out.append(GapFacts(key=GAP_UNDECLARED, count=len(undeclared),
                            total=_int(tp.get("dependencies")) or len(undeclared)))
    return out


def _ask_facts(rows: Sequence[Mapping]) -> list[AskFacts]:
    """Every requirement for a procurement that applies, in a fixed order."""
    def with_lever(lever_id: str) -> tuple[str, ...]:
        return tuple(r["name"] for r in rows if any(
            lv["lever"] == lever_id and lv["available"] for lv in r.get("levers") or []))

    groups = [
        (ASK_CARRYING, tuple(r["name"] for r in rows if r["tier"] == TIER_CARRIES)),
        (ASK_UNMEASURED, tuple(r["name"] for r in rows if not r["measured"].get("assets"))),
        (ASK_NO_PQ, tuple(r["name"] for r in rows if r["pq_roadmap"] == PQ_UNRECORDED)),
        (ASK_BUY, with_lever(LEVER_BUY)),
        (ASK_DESIGN, with_lever(LEVER_DESIGN)),
    ]
    return [AskFacts(key=k, names=who) for k, who in groups if who]
