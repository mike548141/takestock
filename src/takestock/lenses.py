"""Which security question each observed fact answers: encryption, endpoint management, privileged access.

An inventory of cryptography is read through three lenses, each a question a
reader of the report asks:

* **encryption**: is information protected by strong cryptography in transit
  and at rest?
* **endpoint management**: are the managed devices configured so that one lost
  or compromised device does not expose what it holds?
* **privileged access**: who holds administrative power, how is it granted,
  and can it be withdrawn?

A fact may answer more than one. Whether a laptop's disk is encrypted is an
encryption question about a managed device; a directory application's client
secret is key material held by a privileged principal. So the lenses overlap
on purpose, and the per-lens counts :func:`summarise` returns are not a
partition: they need not add up to the number of facts, and a fact that
answers none of them (a declared asset class, a name found but not probed, a
third-party lookup) is counted under none.

Which lens a fact answers is derived from fields every row already carries
(``data_state``, ``source`` and the flags), never from a list of hosts, so a
reader that gains a row is classified with no change here. The rules are a
:class:`Rules` value; :data:`RULES` places the states and sources takestock's
own readers emit, and a caller with readers of its own passes a widened copy
(:meth:`Rules.with_sources`). The words a page prints for each lens (its
label and its question) are a :class:`Wording` with plain defaults, so a
caller can say them in its own words without changing what is counted.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from .model import GRADED_VERDICTS, NA_VERDICT, CryptoAsset

ENCRYPTION = "encryption"
ENDPOINT = "endpoint"
PRIVILEGED = "privileged-access"

#: The order every summary lists the lenses in. It is fixed, never sorted by
#: how many facts a lens holds, so a lens that the instruments reach less often
#: does not move down the page.
ORDER: tuple[str, ...] = (ENCRYPTION, ENDPOINT, PRIVILEGED)

#: Verdicts a summary counts as graded: the four on the baseline's scale
#: (``weak``, ``acceptable``, ``strong``, ``pqc``).
SCALE_VERDICTS = frozenset(GRADED_VERDICTS)
#: The verdict of a fact the control does not apply to. A summary counts it
#: apart, never as graded and never as a gap: it answers whether the control
#: applies, not how well it is met.
NOT_APPLICABLE = NA_VERDICT
#: Verdicts that fall below the baseline.
BELOW_VERDICTS = frozenset({"weak"})


@dataclass(frozen=True)
class Rules:
    """What places a fact under each lens.

    A fact answers **encryption** when its ``data_state`` is one of
    ``encryption_states``; **endpoint management** when its ``data_state`` is
    one of ``endpoint_states`` or its ``source`` one of ``endpoint_sources``;
    **privileged access** when its ``data_state`` is one of
    ``privileged_states``, its ``source`` one of ``privileged_sources``, or
    any flag starts with one of ``privileged_flag_prefixes``. Prefixes rather
    than whole flags, because these flags often carry a value after a colon
    (``privileged-accounts:12``).
    """

    #: States that are a cryptographic primitive in themselves.
    encryption_states: frozenset[str] = frozenset({
        "in-transit", "at-rest", "email-auth", "certificate", "key-material",
    })
    #: States that describe a managed device rather than a channel.
    endpoint_states: frozenset[str] = frozenset({"platform-integrity"})
    #: Readers whose whole subject is the managed device: its disk encryption,
    #: its security posture, the software installed on it, what its sensor
    #: recorded happening on it, and its vulnerabilities. A row from one of
    #: these answers the endpoint question even when, taken alone, it is a
    #: library or a listener; its own ``data_state`` may place it under
    #: encryption as well.
    endpoint_sources: frozenset[str] = frozenset({
        "m365_bitlocker",
        "falcon_disk_encryption",
        "falcon_zta",
        "falcon_software",
        "falcon_windows_os_security",
        "falcon_estate_coverage",
        "falcon_endpoint_events",
        "falcon_vulnerabilities",
    })
    #: States that are about an identity rather than a channel.
    privileged_states: frozenset[str] = frozenset({"identity"})
    #: Readers whose subject is a principal and its credential.
    privileged_sources: frozenset[str] = frozenset({
        "falcon_accounts", "falcon_logins", "falcon_logon_events",
        "entra_app_credentials",
    })
    #: Flag prefixes that name a privilege or credential property.
    privileged_flag_prefixes: tuple[str, ...] = (
        "privileged-", "privilege-", "admin-", "credential-", "shared-credential",
    )

    def with_sources(self, *, endpoint: Iterable[str] = (),
                     privileged: Iterable[str] = ()) -> Rules:
        """A copy that also places rows from these readers.

        For a caller with readers of its own: their ``source`` names join the
        endpoint or privileged-access sources, and nothing else changes.
        """
        return replace(
            self,
            endpoint_sources=self.endpoint_sources | frozenset(endpoint),
            privileged_sources=self.privileged_sources | frozenset(privileged),
        )


#: The rules for the readers takestock ships.
RULES = Rules()


def _frozen(mapping: Mapping[str, str]) -> Mapping[str, str]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class Wording:
    """What a page prints for each lens: a short label and the question it answers.

    Keyed by the lens identifiers in :data:`ORDER`. A lens a caller's mapping
    leaves out is printed in the default words, so a partial wording never
    drops a row.
    """

    labels: Mapping[str, str] = field(default_factory=lambda: _frozen({
        ENCRYPTION: "Encryption",
        ENDPOINT: "Endpoint management",
        PRIVILEGED: "Privileged access",
    }))
    questions: Mapping[str, str] = field(default_factory=lambda: _frozen({
        ENCRYPTION: "Is data protected by strong cryptography in transit and at rest?",
        ENDPOINT: ("Are managed devices configured so that one lost or compromised "
                   "device does not expose what it holds?"),
        PRIVILEGED: "Who holds administrative access, how is it granted, and can it be withdrawn?",
    }))

    def label(self, lens: str) -> str:
        """The label for ``lens``, falling back to the default words."""
        return self.labels.get(lens) or WORDING.labels[lens]

    def question(self, lens: str) -> str:
        """The question for ``lens``, falling back to the default words."""
        return self.questions.get(lens) or WORDING.questions[lens]


#: The default words.
WORDING = Wording()


def lenses_of(asset: CryptoAsset, rules: Rules = RULES) -> list[str]:
    """Every lens one fact answers, in :data:`ORDER`; ``[]`` when it answers none."""
    found: set[str] = set()
    if asset.data_state in rules.encryption_states:
        found.add(ENCRYPTION)
    if asset.data_state in rules.endpoint_states or asset.source in rules.endpoint_sources:
        found.add(ENDPOINT)
    if (asset.data_state in rules.privileged_states
            or asset.source in rules.privileged_sources
            or any(flag.startswith(prefix)
                   for flag in (asset.flags or [])
                   for prefix in rules.privileged_flag_prefixes)):
        found.add(PRIVILEGED)
    return [lens for lens in ORDER if lens in found]


def summarise(assets: Iterable[CryptoAsset], rules: Rules = RULES,
              wording: Wording = WORDING) -> list[dict]:
    """One row per lens, in :data:`ORDER`, including a lens with no facts.

    A lens with no facts still gets its row, with zeroes, so a summary of an
    observation that reached none of its facts shows the lens as empty rather
    than leaving it out; ``graded`` and ``unknown`` say whether an empty or
    small count means "nothing found" or "nothing could be graded".

    Each row: ``domain`` (the lens identifier), ``label``, ``question``,
    ``facts``, ``not_applicable`` (facts whose verdict is ``n/a``: the
    control does not apply to them), ``applies`` (the rest), ``graded``
    (facts the control applies to whose verdict is on the scale in
    :data:`SCALE_VERDICTS`), ``unknown`` (facts the control applies to that
    carry no grade: ``unknown``, an empty verdict, or any other word),
    ``below_baseline`` (verdict ``weak``) and ``graded_share`` (``graded``
    over ``applies``, or ``None`` when the control applies to none of the
    facts). The share is taken over the facts the control applies to, so a
    lens whose facts are mostly not applicable does not read as well graded;
    the ``not_applicable`` count travels beside it so a reader can see how
    many facts were set aside. The share travels with the count because a
    count whose facts are mostly ungraded says little about the estate.
    """
    population = list(assets)
    rows = []
    for lens in ORDER:
        facts = [a for a in population if lens in lenses_of(a, rules)]
        applies = [a for a in facts if a.verdict != NOT_APPLICABLE]
        graded = [a for a in applies if a.verdict in SCALE_VERDICTS]
        below = [a for a in graded if a.verdict in BELOW_VERDICTS]
        rows.append({
            "domain": lens,
            "label": wording.label(lens),
            "question": wording.question(lens),
            "facts": len(facts),
            "not_applicable": len(facts) - len(applies),
            "applies": len(applies),
            "graded": len(graded),
            "unknown": len(applies) - len(graded),
            "below_baseline": len(below),
            "graded_share": (len(graded) / len(applies)) if applies else None,
        })
    return rows
