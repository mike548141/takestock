"""The evidence behind each graded row: how to re-check it, how to fix it, what rides on it.

A report that grades an estate owes its reader three things beside each row,
and this module builds all three as data for a renderer to draw:

* **how to re-check it.** For a row a collector measured by probing, the
  command that collector sends, built by the collector's own command builder
  where one exists, so the command shown cannot drift from the command sent,
  and otherwise written to match it; and the names of
  the files in the observation's ``raw/`` folder that hold its untouched
  output. A row read from an export, or derived from a declaration, has no
  command, and the payload says which kind of row it is instead of composing
  one. Re-running a probe is a new act and needs the same authorisation the
  first run had; the default wording says so.
* **what is known about fixing it.** For a listening network service, the
  port table's grade and note for that class, joined to a research document
  the caller names. The document is the caller's: takestock reads it, never
  writes it, and a caller with no document gets the port table's reading
  alone. Every row lands in one of four states (:data:`STATES`), so a blank
  never reads as "nothing to do" when it means "nobody has looked".
* **what rides on it.** Where an information-sharing register has been
  joined to the observation (:mod:`takestock.flows`), how many recorded flows
  ride each asset and a capped list of examples, most sensitive first.

The payload also carries the standards behind each grade
(:func:`takestock.citations.payload`) and, for rows that breach a MUST-level
control, whether a recorded dispensation stands behind the wait
(:func:`takestock.dispensation.payload`).

Shared text is carried once and named by key: each row names its kind and its
fix slot, and the kind notes and fix records live once in ``kinds`` and
``fixes``. Every sentence a reader sees comes from a :class:`Wording` with
plain defaults, which a caller may replace.

The research document
---------------------

A Markdown file of ``### `` sections, one per service class, each answering
three questions about that class: does a more secure option exist; can the
insecure half be turned off while the secure half keeps working; and is
turning it off realistic, which is to say what breaks. A section is read when
it holds a paragraph opening ``**Q2`` (the switch), one opening ``**Q3`` (what
breaks) and a ``**Verdict:**`` line; a section missing any of them is skipped
whole, and a row that reaches it is told the document holds the answer rather
than being shown half of it. Which sections speak for which ports, and which
for which measured protocols, are two maps the caller passes with the file
(:func:`load_research`), because a heading is prose for a person and guessing
ports out of it would be inference.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from . import citations, dispensation, dnsevidence, plaintext
from .collectors import (
    caa,
    dane,
    dns_zones,
    dnssec,
    hsts,
    intel_amt,
    plaintext_scan,
    rdp_scan,
    smb_scan,
    ssh_audit,
)
from .model import CryptoAsset

# ── kinds of row ──────────────────────────────────────────────────────────────

#: A row a collector measured by sending traffic; its command can be rebuilt.
PROBE = "probe"
#: A row read from a file somebody produced; there is no command to re-run.
EXPORT = "export"
#: A row derived from a declaration rather than measured.
DERIVED = "derived"


def _frozen(mapping: Mapping[str, str]) -> Mapping[str, str]:
    return MappingProxyType(dict(mapping))


#: The collectors whose rows are measured by probing.
PROBE_SOURCES: tuple[str, ...] = (
    "tls_scan", "plaintext_scan", "hsts", "ssh_audit", "ike_scan", "smtp_starttls",
    "implicit_tls", "rdp_scan", "intel_amt", "internal_scan", "ct_dns", "spf_senders",
    "smb_scan", "caa", "dane", "dnssec")
#: The collectors that read a supplied export rather than probing.
EXPORT_COLLECTORS: tuple[str, ...] = ("netdev", "winrm_config")
#: The library reader whose rows are derived from a declaration.
DERIVED_SOURCES: tuple[str, ...] = ("estate",)


def _library_exports() -> dict[str, str]:
    """Every library reader that writes rows, by the source its rows carry: each reads
    a file somebody produced. Annotations and coverage checks write no rows of their own."""
    from . import plugin_kinds
    from .readers import library
    return {plugin_kinds.fixed_source(p.kind) or name: EXPORT
            for name, p in library().items()
            if p.kind not in (plugin_kinds.ANNOTATION, plugin_kinds.COVERAGE_CHECK)}


#: Which kind of row each of takestock's sources writes. A source missing from
#: this map (a caller's own reader) gets no kind, and its row carries no kind
#: note; a caller passes a widened map (:func:`with_sources`). A source whose
#: rows are of more than one kind is named in :data:`ROW_KIND` instead.
SOURCE_KIND: Mapping[str, str] = _frozen({
    **_library_exports(),
    **{name: EXPORT for name in EXPORT_COLLECTORS},
    **{name: PROBE for name in PROBE_SOURCES},
    **{name: DERIVED for name in DERIVED_SOURCES},
})


def with_sources(extra: Mapping[str, str], base: Mapping[str, str] = SOURCE_KIND,
                 ) -> Mapping[str, str]:
    """``base`` widened with a caller's own sources; ``extra`` wins on a clash."""
    return _frozen({**base, **extra})


def zone_row_kind(asset: CryptoAsset) -> str:
    """The kind of one ``dns_zones`` row, which that collector writes in three ways.

    A row that records resolvers' answers about its own name (a dangling
    record's target, or an undelegated zone's name) was measured by asking
    them, so it is a probe. The scope row is neither: it is read from the zone
    files and also reports what the lookups found across every pointer, so
    neither note would be true of it and it gets none. Every other row is read
    from the zone files, an export, alone.
    """
    if dns_zones.SCOPE_FLAG in asset.flags:
        return ""
    return PROBE if dns_zones.lookups(asset)[1] else EXPORT


#: Sources whose rows are not all of one kind, each with the rule that names a
#: row's kind. A source here is decided by its rule, not by ``SOURCE_KIND``.
ROW_KIND: Mapping[str, Callable[[CryptoAsset], str]] = MappingProxyType({
    dns_zones.SOURCE: zone_row_kind,
})


def kind_of(asset: CryptoAsset, source_kinds: Mapping[str, str] = SOURCE_KIND,
            row_kinds: Mapping[str, Callable[[CryptoAsset], str]] = ROW_KIND) -> str:
    """One row's kind: its source's rule in ``row_kinds``, else ``source_kinds``, else ``""``."""
    rule = row_kinds.get(asset.source)
    return rule(asset) if rule is not None else source_kinds.get(asset.source, "")


# ── the four states of a fix record ───────────────────────────────────────────

RESEARCHED = "researched"
VERDICT_ONLY = "verdict-only"
UNRESEARCHED = "unresearched"
NOT_MODELLED = "not-modelled"
#: Every state a fix record can be in.
STATES: tuple[str, ...] = (RESEARCHED, VERDICT_ONLY, UNRESEARCHED, NOT_MODELLED)

#: How many example flows one asset's entry lists before it stops and counts the rest.
MAX_FLOWS = 8


@dataclass(frozen=True)
class Wording:
    """Every sentence the evidence payload carries, with plain defaults.

    ``kind_notes`` is keyed by :data:`PROBE`, :data:`EXPORT` and
    :data:`DERIVED`; ``state_labels`` by the four :data:`STATES`;
    ``verdict_gloss`` by the port table's remediability values. The ``*_why``
    fields are the explanation a fix record carries in each situation. The
    three command notes are shell comments placed after a command, so each
    starts with ``#``. ``unbuilt_command`` and ``section_cite`` are templates
    over ``{source}`` and over ``{document}`` and ``{heading}``.
    """

    kind_notes: Mapping[str, str] = field(default_factory=lambda: _frozen({
        PROBE: ("Re-running this sends live traffic to the address shown. It repeats a probe "
                "this observation already made, and it needs the same authorisation the "
                "first run had."),
        EXPORT: ("This row was read from an export, not measured by a probe, so there is no "
                 "command to re-run. To re-check it, take a fresh export and observe again."),
        DERIVED: ("This row is derived from a declaration, not measured, so the whole "
                  "observation is what re-checks it."),
    }))
    state_labels: Mapping[str, str] = field(default_factory=lambda: _frozen({
        RESEARCHED: "Researched",
        VERDICT_ONLY: "Graded; the fix is not written up",
        UNRESEARCHED: "Not yet researched",
        NOT_MODELLED: "Outside the remediation research",
    }))
    verdict_gloss: Mapping[str, str] = field(default_factory=lambda: _frozen({
        "actionable-by-configuration": ("A setting closes the insecure path and the secure "
                                        "path keeps working."),
        "actionable-by-isolation-or-replacement": ("No setting closes it; the remedy is "
                                                   "isolation, another protocol or new "
                                                   "equipment."),
        "accepted-by-necessity": ("No realistic alternative exists; the exposure is accepted "
                                  "rather than open."),
        "unconfirmed": "Not established well enough to grade.",
        "unresearched": "Not yet researched for this port.",
    }))
    unresearched_why: str = ("This cleartext class is in the port table, but nobody has yet "
                             "researched whether its insecure half can be turned off and what "
                             "that would break. No fix is offered until then.")
    unlisted_why: str = ("This port is not in the port table, so there is neither a note nor "
                         "research to show for it.")
    by_protocol_why: str = ("This research was reached by the protocol measured on this "
                            "service, not by its port, which the port table does not name. "
                            "It says nothing about other services on the same port.")
    not_modelled_why: str = ("The remediation research covers cleartext network services. "
                             "This row is another kind of finding, so there is no researched "
                             "fix to show for it.")
    not_cleartext_why: str = ("This class is not a cleartext service, so the question the "
                              "research answers (can the insecure half be turned off) does "
                              "not arise. The row's own detail names its fix.")
    unreadable_why: str = ("The research document has a section for this class, but it could "
                           "not be read here. The section itself is the answer.")
    graded_only_why: str = ("The port table grades how remediable this class is; nothing more "
                            "has been written about the fix.")
    unbuilt_command: str = ("# no command shown: the {source} collector does not build one "
                            "for this row; its raw output, where kept, records what was sent")
    tls_versions_note: str = "# and -tls1, -tls1_1, -tls1_3"
    ike_sweep_note: str = ("# one probe per transform offered, within the sweep's budget "
                           "(the TAKESTOCK_IKE_* variables)")
    ikev2_note: str = "# once, with ike-scan's default offer"
    caa_climb_note: str = ("# for each certificate name under this domain, then each parent "
                           "in turn until one holds a CAA set")
    dnssec_control_note: str = ("# the validation control: a resolver that validates "
                                "answers SERVFAIL")
    dnssec_denial_note: str = "# a name that does not exist, to read how the zone proves it"
    section_cite: str = "{document} § {heading}"
    port_table_cite: str = "data/port-encryption.csv"


#: The default words.
WORDING = Wording()


# ── reading the research document ─────────────────────────────────────────────

_SWITCH = re.compile(r"\*\*Q2[.:]?(?P<text>.*?)(?=\n\*\*Q3)", re.DOTALL)
_BREAKS = re.compile(r"\*\*Q3[.:]?(?P<text>.*?)(?=\n\*\*Verdict:)", re.DOTALL)
_VERDICT_LINE = re.compile(r"\*\*Verdict:\*\*(?P<text>.*?)(?=\n\n|\n---|\Z)", re.DOTALL)
_CODE_SPAN = re.compile(r"`([^`]*)`")
_EMPHASIS = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
_LEADING_PUNCTUATION = re.compile(r"^[\s.:—-]+")
_LIST_ITEM = re.compile(r"^\s*[-*]\s+")
#: A Markdown pipe-table row, as :func:`plain` recognises one: opens and closes with ``|``.
PIPE_ROW = re.compile(r"^\|.*\|$")


def plain(markdown: str) -> str:
    """One answer from the research document as a plain Markdown block.

    Code spans and single-star emphasis are unwrapped and every ``**`` marker
    is removed outright (never paired: an answer may open inside a bold run
    whose opening marker was left behind). Lines the source wrapped are joined
    back into one paragraph; list items stay one per line as ``- `` items; a
    pipe-table row, and the line after one, stay on lines of their own so the
    table survives. Leading punctuation left over from the question's label is
    trimmed.
    """
    text = _EMPHASIS.sub(r"\1", _CODE_SPAN.sub(r"\1", markdown).replace("**", ""))
    lines: list[str] = []
    after_row = False
    for line in text.splitlines():
        body = line.strip()
        row = bool(PIPE_ROW.match(body))
        if not body:
            lines.append("")
        elif row or after_row:
            lines.append(body)
        elif _LIST_ITEM.match(line):
            lines.append("- " + _LIST_ITEM.sub("", line).strip())
        elif lines and lines[-1]:
            lines[-1] += " " + body
        else:
            lines.append(body)
        after_row = row
    return _LEADING_PUNCTUATION.sub("", "\n".join(lines).strip())


def parse_research(text: str) -> dict[str, dict[str, str]]:
    """``{heading: {"switch", "breaks", "verdict"}}`` for every readable section.

    A section stops at the next ``### `` or ``## `` heading. One missing its
    switch, its breakage or its verdict is left out whole.
    """
    sections: dict[str, dict[str, str]] = {}
    for chunk in text.split("\n### ")[1:]:
        title, _, rest = chunk.partition("\n")
        rest = rest.split("\n## ", 1)[0]
        found = [pattern.search(rest) for pattern in (_SWITCH, _BREAKS, _VERDICT_LINE)]
        if not all(found):
            continue
        switch, breaks, verdict = (plain(m.group("text")) for m in found if m)
        sections[title.strip()] = {"switch": switch, "breaks": breaks, "verdict": verdict}
    return sections


@dataclass(frozen=True)
class Research:
    """A research document, read, with the caller's maps into it.

    ``section_ports`` maps a section heading to the ``"<port>/<transport>"``
    keys it speaks for; ``section_protocols`` maps a heading to the measured
    protocol names that reach it when no port key does. ``document`` is the
    name a citation prints. ``present`` says whether a document was found at
    all, which a reader needs to tell "no research exists" from "no document
    was supplied".
    """

    sections: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    section_ports: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    section_protocols: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    document: str = ""
    present: bool = False

    def heading_for_port(self, key: str) -> str:
        """The heading whose port keys include ``key``, or ``""`` (a later heading wins a tie)."""
        return _reverse(self.section_ports).get(key, "")

    def heading_for_protocol(self, protocol: str) -> str:
        """The heading whose protocols include ``protocol``, or ``""`` (a later heading wins a tie)."""
        return _reverse(self.section_protocols).get(protocol, "")


def _reverse(by_heading: Mapping[str, tuple[str, ...]]) -> dict[str, str]:
    return {key: heading for heading, keys in by_heading.items() for key in keys}


#: No document: every listening service gets the port table's reading alone.
NO_RESEARCH = Research()


def load_research(path: Path | None, *,
                  section_ports: Mapping[str, Iterable[str]] | None = None,
                  section_protocols: Mapping[str, Iterable[str]] | None = None,
                  document: str = "") -> Research:
    """The document at ``path`` read with the caller's maps; ``document`` names it in citations.

    A missing path, or no path, gives a :class:`Research` with no sections and
    ``present`` false, never an error: the payload then carries the port
    table's reading and says no document was found.
    """
    ports = {heading: tuple(keys) for heading, keys in (section_ports or {}).items()}
    protocols = {heading: tuple(names) for heading, names in (section_protocols or {}).items()}
    found = path is not None and path.is_file()
    sections = parse_research(path.read_text()) if found and path is not None else {}
    return Research(sections=sections, section_ports=ports, section_protocols=protocols,
                    document=document or (path.name if path is not None else ""),
                    present=found)


# ── re-running a row ──────────────────────────────────────────────────────────

#: The collectors whose rows are always on TCP: each refuses to probe anything else.
TCP_SOURCES = frozenset({"plaintext_scan", "tls_scan", "hsts", "ssh_audit", "smtp_starttls",
                         "smb_scan", "rdp_scan", "intel_amt"})


def scanned_address(asset: CryptoAsset) -> str:
    """The address a probe was sent to: the row's IP when it has one, else its host.

    The raw file names are built from the same value, so the two agree.
    """
    return asset.ip or asset.host


def _openssl_pair(address: str, port: str, starttls: bool) -> list[str]:
    mode = "-starttls smtp " if starttls else ""
    return [f"openssl s_client {mode}-connect {address}:{port} -tls1_2",
            f"nmap -Pn -v -p {port} --script ssl-cert {address}"]


#: Shown in a certificate-transparency command where the caller names no search service.
CT_SEARCH_PLACEHOLDER = "<ct_search_api>"
#: Shown in a DNS command where neither the row nor the caller names the resolver asked.
RESOLVER_PLACEHOLDER = "<resolver>"
#: Shown in the CAA command that stands for one question per certificate name.
CERTIFICATE_NAME_PLACEHOLDER = "<certificate name>"


def _resolver(label: str) -> str:
    """A resolver as a row records it, back to what ``dig`` is given ("" for the system's)."""
    return "" if label == dnsevidence.SYSTEM_RESOLVER_LABEL else label


def _asked(recorded: Iterable[str], resolvers: Sequence[str]) -> list[str]:
    """The resolvers to show: ``recorded`` (labels from the row), else ``resolvers``, else
    a placeholder."""
    return ([_resolver(label) for label in dict.fromkeys(recorded)] or list(resolvers)
            or [RESOLVER_PLACEHOLDER])


def dns_rerun(asset: CryptoAsset, wording: Wording = WORDING,
              resolvers: Sequence[str] = ()) -> list[str]:
    """The ``dig`` commands behind one DNS record row (CAA, DANE, DNSSEC or a zone lookup).

    Each is built by its collector's own command builder, one per question
    per resolver, so it asks exactly what the collector asked. The resolvers
    are the ones the row records. DNSSEC and zone-lookup rows record every
    resolver asked; CAA and DANE rows record only those that answered, so
    for them ``resolvers`` (the resolvers the observation asked, in order:
    the ``dns: resolvers`` setting) is used when given. A row that records
    none and a caller that names none give a placeholder.
    """
    extra = asset.extra or {}
    host = asset.host
    if asset.source == "caa":
        asked = list(resolvers) or _asked(extra.get("records_by_resolver") or {}, ())
        commands = [" ".join(caa.dig_command(host, r)) for r in asked]
        if extra.get("certificates_checked") or extra.get("names_unreadable"):
            commands.append(" ".join(caa.dig_command(CERTIFICATE_NAME_PLACEHOLDER, asked[0]))
                            + f"  {wording.caa_climb_note}")
        return commands
    if asset.source == "dane":
        answered = [label for server in extra.get("servers") or []
                    for label in server.get("published_by_resolver") or {}]
        asked = list(resolvers) or _asked(answered, ())
        return ([" ".join(dane.dig_command(host, "MX", r)) for r in asked]
                + [" ".join(dane.dig_command(dane.tlsa_name(server), "TLSA", r))
                   for server in extra.get("mail_servers") or [] for r in asked])
    if asset.source == "dnssec":
        asked = _asked(extra.get("resolvers") or {}, resolvers)
        control = dict(extra.get("validation_control") or {})
        zone = str(control.pop("zone", "") or "")
        primary = (_resolver(extra["keys_read_from"]) if extra.get("keys_read_from")
                   else asked[0])
        commands = [" ".join(dnssec.dig_command(zone, "SOA", _resolver(label)))
                    + f"  {wording.dnssec_control_note}" for label in control] if zone else []
        commands += [" ".join(dnssec.dig_command(host, "SOA", r)) for r in asked]
        commands += [" ".join(dnssec.dig_command(host, rtype, primary, cd=True))
                     for rtype in ("SOA", "DS", "DNSKEY")]
        commands.append(" ".join(dnssec.dig_command(f"{dnssec.DENIAL_LABEL}.{host}", "A",
                                                    primary, cd=True))
                        + f"  {wording.dnssec_denial_note}")
        return commands
    if asset.source == dns_zones.SOURCE:
        name, answers = dns_zones.lookups(asset)
        return [" ".join(dns_zones.dig_command(name, _resolver(label))) for label in answers]
    return []


def rerun_for(asset: CryptoAsset, wording: Wording = WORDING, *,
              ct_search_api: str = "",
              resolvers: Sequence[str] = ()) -> tuple[list[str], list[str]]:
    """``(commands, raw file names)`` that re-check one row; either may be empty.

    Probes built by a collector's own command builder print that builder's
    output; the rest print the command each collector sends, with
    placeholders where one row stands for many probes (an IKE sweep sends one
    per transform). A collector that builds no per-row command gets
    ``wording.unbuilt_command`` instead of a composed one, and a row from an
    export or a declaration gets nothing. ``ct_search_api`` is the
    certificate-transparency search service the observation used (the
    ``ct_search_api`` setting); without it the command names a placeholder.
    ``resolvers`` are the DNS resolvers the observation asked, for the DNS
    record rows that do not record them all (:func:`dns_rerun`). Those rows
    keep no raw file, so they name none.
    """
    source, port, extra = asset.source, asset.port, asset.extra or {}
    address = scanned_address(asset)
    host = asset.host or address
    if source == "tls_scan":
        server_name = f" -servername {host}" if host and host != address else ""
        return ([f"nmap -Pn -p {port} --script ssl-enum-ciphers {address}",
                 f"nmap -Pn -v -p {port} --script ssl-cert {address}",
                 f"openssl s_client -connect {address}:{port}{server_name} -tls1_2  "
                 f"{wording.tls_versions_note}"],
                [f"nmap-tls-{address}-{port}.txt", f"nmap-cert-{address}-{port}.txt",
                 f"openssl-versions-{address}-{port}.txt"])
    if source == "plaintext_scan":
        # One port: the row is one port, though a live run probes every planned
        # port of the host at once and its raw file holds them all.
        commands = [" ".join(plaintext_scan.nmap_command(address, [f"{port}/tcp"]))]
        raws = [f"nmap-plaintext-{address}.txt"]
        if extra.get("cleartext_verified_by"):
            commands.append(shlex.join(plaintext_scan.verify_command(address, str(port))))
            raws.append(f"plaintext-verify-{address}-{port}.txt")
        return commands, raws
    if source == "hsts":
        return [shlex.join(hsts.curl_command(host))], [f"hsts-{host}.txt"]
    if source == "rdp_scan":
        number = int(port or rdp_scan.DEFAULT_PORT)
        return ([" ".join(rdp_scan.nmap_command(address, number))],
                [f"nmap-rdp-{address}-{port}.txt"])
    if source == "ssh_audit":
        if extra.get("ssh_instrument") == ssh_audit.INSTRUMENT_NMAP:
            return ([" ".join(ssh_audit.nmap_command(address, port))],
                    [f"nmap-ssh2-{address}-{port}.txt"])
        return [f"ssh-audit -jj -p {port} {address}"], [f"ssh-audit-{address}-{port}.json"]
    if source == "smb_scan":
        return [" ".join(smb_scan.nmap_command(address))], [f"nmap-smb-{address}.txt"]
    if source == "intel_amt":
        if extra.get("amt_instrument") == intel_amt.TLS_INSTRUMENT:
            return [wording.unbuilt_command.format(source=source)], []
        return ([shlex.join(intel_amt.curl_command(address, port))],
                [f"intel-amt-{address}-{port}.txt"])
    if source == "internal_scan":
        return [wording.unbuilt_command.format(source=source)], []
    if source == "ike_scan":
        return ([f"ike-scan --sport=0 -M --retry=<retries> --timeout=<ms> "
                 f"--trans=<transform> {address}  {wording.ike_sweep_note}",
                 f"ike-scan --sport=0 --retry=<retries> --timeout=<ms> "
                 f"--ikev2 {address}  {wording.ikev2_note}"],
                [f"ike-scan-{address}.txt"])
    if source == "smtp_starttls":
        return (_openssl_pair(address, port, starttls=True),
                [f"openssl-versions-{address}-{port}.txt", f"nmap-cert-{address}-{port}.txt"])
    if source == "implicit_tls":
        return (_openssl_pair(address, port, starttls=False),
                [f"openssl-versions-{address}-{port}.txt", f"nmap-cert-{address}-{port}.txt"])
    if source == "ct_dns":
        # Certificate Transparency is queried per registrable domain, so no
        # per-row raw file can be named; the address lookups are per name.
        search = ct_search_api or CT_SEARCH_PLACEHOLDER
        return ([f"dig +short A {host}", f"dig +short AAAA {host}",
                 f"curl -s '{search}?domain=<registrable domain>&include_subdomains=true"
                 "&expand=dns_names&expand=issuer&expand=pubkey'"], [])
    if source == "spf_senders":
        return [f"dig +short TXT {host}"], []
    if source in ("caa", "dane", "dnssec", dns_zones.SOURCE):
        return dns_rerun(asset, wording, resolvers), []
    return [], []


# ── joining a row to what is known about fixing it ────────────────────────────

def transport_of(asset: CryptoAsset) -> str:
    """The row's transport: from its measured ``extra.service`` (``"<port>/<transport>"``),
    else ``tcp`` for a TCP-only collector, else ``""``."""
    service = str((asset.extra or {}).get("service", ""))
    if "/" in service:
        return service.rsplit("/", 1)[1].strip().lower()
    return "tcp" if asset.source in TCP_SOURCES else ""


def protocol_token(asset: CryptoAsset) -> str:
    """The protocol the row measured, lower-cased, as the protocol map is keyed."""
    return (asset.protocol or "").strip().lower()


def fix_key_for(asset: CryptoAsset) -> str:
    """The port-table key for a listening service, or ``""`` for any other kind of row."""
    if not asset.port or asset.data_state != "in-transit":
        return ""
    transport = transport_of(asset)
    return f"{asset.port}/{transport}" if transport else asset.port


def fix_slot_for(asset: CryptoAsset) -> tuple[str, str]:
    """``(slot, port key)``: the key a row's fix record is stored under, and its port key.

    Two rows on one port that measured different protocols can reach different
    research, so the slot adds the measured protocol to the port key; a
    listener-only row (seen only as a program listening on the host) gets a
    slot of its own, because the port table's note describes a service that
    answered and this one was not measured answering. Both are ``""`` for a
    row that is not a listening service.
    """
    key = fix_key_for(asset)
    if not key:
        return "", ""
    token = protocol_token(asset)
    slot = f"{key}|{token}" if token else key
    if plaintext.LISTENER_ONLY in asset.flags:
        slot += "|listener-only"
    return slot, key


def _heading_by_protocol(research: Research, protocol: str,
                         row: Mapping[str, str] | None) -> str:
    """The section a measured protocol reaches, but only where the port table does not
    contradict it: no row for the port, or a row that already calls it cleartext."""
    token = (protocol or "").strip().lower()
    if not token:
        return ""
    if row is not None and str(row.get("posture", "")) != plaintext.CLEARTEXT:
        return ""
    return research.heading_for_protocol(token)


def _blank_fields() -> dict[str, str]:
    return {"heading": "", "cite": "", "switch": "", "breaks": "", "verdict": ""}


def fix_record(key: str, table: plaintext.PortTable, research: Research = NO_RESEARCH,
               protocol: str = "", wording: Wording = WORDING) -> dict[str, str]:
    """What is known about fixing the service class at ``key``, in one of four states.

    A port key that names a research section wins; only where none does may the
    measured ``protocol`` reach one (:func:`_heading_by_protocol`), and then
    the section's own verdict stands in for the port table's grade. A section
    that could not be read is ``verdict-only`` and cites the document. With no
    section: a port the table does not list is ``unresearched``; a class the
    table grades is ``verdict-only``; a class the table calls encrypted or
    opportunistic is ``not-modelled``, because the research question does not
    arise; any other cleartext class is ``unresearched``.
    """
    port, _, transport = key.partition("/")
    row = plaintext.lookup(port, transport, table)
    heading = research.heading_for_port(key)
    if not heading and not transport:
        heading = research.heading_for_port(f"{port}/tcp")
    via_protocol = "" if heading else _heading_by_protocol(research, protocol, row)
    heading = heading or via_protocol
    section = research.sections.get(heading) if heading else None
    protocol_name = str(row.get("protocol", "")) if row else ""
    note = str(row.get("notes", "")) if row else ""
    grade = str(row.get("remediability", "")) if row else ""
    if via_protocol and section:
        protocol_name = protocol_name or (protocol or "").strip().lower()
        grade = section["verdict"].strip()
    record = {"port": key, "protocol": protocol_name, "note": note, "remediability": grade,
              "gloss": wording.verdict_gloss.get(grade, "")}
    cite = (wording.section_cite.format(document=research.document, heading=heading)
            if heading else "")
    if heading and section:
        return {**record, "state": RESEARCHED, "heading": heading, "cite": cite,
                "switch": section["switch"], "breaks": section["breaks"],
                "verdict": section["verdict"],
                "why": wording.by_protocol_why if via_protocol else ""}
    if heading:
        return {**record, "state": VERDICT_ONLY, **_blank_fields(), "heading": heading,
                "cite": cite, "why": wording.unreadable_why}
    if row is None:
        return {**record, "state": UNRESEARCHED, **_blank_fields(),
                "why": wording.unlisted_why}
    if grade not in ("", "unresearched", plaintext.REMEDIABILITY_NOT_APPLICABLE):
        return {**record, "state": VERDICT_ONLY, **_blank_fields(),
                "cite": wording.port_table_cite, "verdict": grade,
                "why": wording.graded_only_why}
    if str(row.get("posture", "")) != plaintext.CLEARTEXT:
        return {**record, "state": NOT_MODELLED, **_blank_fields(),
                "why": wording.not_cleartext_why}
    return {**record, "state": UNRESEARCHED, **_blank_fields(),
            "why": wording.unresearched_why}


def not_modelled(wording: Wording = WORDING) -> dict[str, str]:
    """The shared record for every row that is not a listening service (slot ``""``)."""
    return {"state": NOT_MODELLED, "port": "", "protocol": "", "note": "",
            "remediability": "", "gloss": "", **_blank_fields(),
            "why": wording.not_modelled_why}


# ── what rides on an asset ────────────────────────────────────────────────────

def _most_sensitive_first(flow: Mapping[str, Any]) -> tuple[bool, str, str]:
    return (not flow.get("sensitive"), str(flow.get("party") or ""),
            str(flow.get("flow_id") or ""))


def flows_for(joined: Mapping[str, Any], cap: int = MAX_FLOWS) -> dict[str, dict[str, Any]]:
    """Asset name → its flow counts, channels and at most ``cap`` example flows.

    ``joined`` is the information-sharing join (its ``by_asset`` counts and
    its ``flows`` rows, as :mod:`takestock.flows` builds them), so the counts
    here are the ones any other view of that join prints. Examples are listed
    most sensitive first, then by party and flow id, and ``not_shown`` counts
    the rest. Nothing is re-graded or re-worded. ``{}`` when nothing was
    joined.
    """
    by_asset = dict(joined.get("by_asset") or {})
    if not by_asset:
        return {}
    flows = list(joined.get("flows") or [])
    out: dict[str, dict[str, Any]] = {}
    for name, counts in by_asset.items():
        riding = sorted((f for f in flows if name in (f.get("assets") or [])),
                        key=_most_sensitive_first)
        out[name] = {
            "flows": counts.get("flows", 0),
            "parties": counts.get("parties", 0),
            "sensitive_flows": counts.get("sensitive_flows", 0),
            "channels": list(counts.get("channels") or []),
            "data_requests": list(counts.get("data_requests") or []),
            "shown": [{"id": f.get("flow_id", ""), "party": f.get("party", ""),
                       "direction": f.get("direction", ""),
                       "classification": f.get("classification", ""),
                       "certain": bool(f.get("classification_certain", True)),
                       "channels": list(f.get("channels") or [])}
                      for f in riding[:cap]],
            "not_shown": max(0, len(riding) - cap),
        }
    return out


# ── the payload ───────────────────────────────────────────────────────────────

Rerun = Callable[[CryptoAsset], tuple[list[str], list[str]]]


def build(assets: Iterable[CryptoAsset], *,
          table: plaintext.PortTable | None = None,
          baseline: Mapping[str, Any] | None = None,
          research: Research = NO_RESEARCH,
          raw_dir: Path | None = None,
          flows: Mapping[str, Any] | None = None,
          dispensations: Iterable[Mapping[str, Any]] | None = None,
          source_kinds: Mapping[str, str] = SOURCE_KIND,
          rerun: Rerun | None = None,
          ct_search_api: str = "",
          resolvers: Sequence[str] = (),
          row_kinds: Mapping[str, Callable[[CryptoAsset], str]] = ROW_KIND,
          wording: Wording = WORDING,
          max_flows: int = MAX_FLOWS) -> dict[str, Any]:
    """The evidence payload for one observation's rows.

    Keys, in order: ``standards`` (the baseline's authorities for the
    citations the rows carry), ``dispensation`` (MUST-level breaches and the
    dispensations recorded against them), ``rows`` (one per asset, in the
    order given: its kind ``k``, commands ``cmd``, raw file names ``raw``, fix
    slot ``fix`` and flows ``fl``), ``kinds`` (the wording's notes),
    ``fixes`` (one record per slot, the shared not-modelled record under
    ``""`` last), ``states`` (the wording's labels), ``raw_verified``,
    ``doc_present``, ``flows_joined`` and ``flow_cap``.

    ``table`` and ``baseline`` default to takestock's bundled ones. Where
    ``raw_dir`` is a directory, a raw file name that is not in it is dropped
    and ``raw_verified`` is true; otherwise the names stand unchecked.
    A row's kind is :func:`kind_of` over ``source_kinds`` and ``row_kinds``.
    ``rerun`` replaces :func:`rerun_for` (called with the wording,
    ``ct_search_api`` and ``resolvers``) for a
    caller that adjusts the commands, for example to print what an earlier
    version of a collector sent. ``doc_present`` is ``research.present``;
    ``flows_joined`` says whether any flow join was supplied, so "no flows
    ride this asset" can be told apart from "no register was joined".
    """
    rows_in = list(assets)
    if table is None:
        from .config import load_port_encryption
        table = load_port_encryption()
    if baseline is None:
        from .config import load_baseline
        baseline = load_baseline()
    commands_for: Rerun = rerun or (lambda a: rerun_for(a, wording,
                                                        ct_search_api=ct_search_api,
                                                        resolvers=resolvers))
    riding = flows_for(flows or {}, cap=max_flows)
    kept: set[str] | None = None
    if raw_dir is not None and raw_dir.is_dir():
        kept = {p.name for p in raw_dir.iterdir()}
    rows: list[dict[str, Any]] = []
    fixes: dict[str, dict[str, str]] = {}
    cited: set[str] = set()
    for asset in rows_in:
        commands, raws = commands_for(asset)
        if kept is not None:
            raws = [name for name in raws if name in kept]
        slot, key = fix_slot_for(asset)
        if slot and slot not in fixes:
            token = protocol_token(asset)
            fixes[slot] = fix_record(key, table, research, token, wording)
            if plaintext.LISTENER_ONLY in asset.flags:
                fixes[slot]["note"] = plaintext.listener_only_protocol_note(
                    fixes[slot]["protocol"] or token)
        cited.update(asset.citations)
        rows.append({"k": kind_of(asset, source_kinds, row_kinds), "cmd": commands, "raw": raws,
                     "fix": slot, "fl": riding.get(asset.name)})
    fixes[""] = not_modelled(wording)
    return {
        "standards": citations.payload(dict(baseline), cited),
        "dispensation": dispensation.payload(rows_in, dict(baseline), dispensations or []),
        "rows": rows,
        "kinds": dict(wording.kind_notes),
        "fixes": fixes,
        "states": dict(wording.state_labels),
        "raw_verified": kept is not None,
        "doc_present": research.present,
        "flows_joined": bool((flows or {}).get("by_asset")),
        "flow_cap": max_flows,
    }
