"""Why a row's verdict is below acceptable, and what would have to change.

``verdict`` is one word and ``flags`` are short codes. This module turns the
two back into sentences a reader can check: :func:`reasons` lists every cause
that holds a row's verdict down, each with the evidence for it, why it matters
and the change that removes it, and :func:`reason_text` and
:func:`change_text` join them into one cell each.

Causes come from two places, the same two that set a verdict:

* **tokens** the baseline grades weak (a TLS version, a cipher suite, a hash),
  found by asking :class:`~takestock.policy.Policy` again, so a changed
  baseline changes the reasons with it. The cipher suites of a TLS service are
  grouped by what is wrong with them;
* **findings** a collector or reader recorded as a flag (no encryption on a
  port, a drive not encrypted, a control that is off). :data:`FINDINGS` maps
  each to a function that words it.

Where every cause is a token, the rest of the row is graded again without
them (:func:`grade_without`), so the change can say what the row would then
read. A row whose causes are findings is not given that sentence: a finding's
verdict is the reader's, and cannot be worked out again from the row alone.

A finding no rule here words is listed by its code rather than left out
(:data:`UNWORDED`), so a weak row always says something.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from copy import deepcopy
from dataclasses import dataclass

from . import roles
from .model import GRADED_VERDICTS, VERDICT_ORDER, CryptoAsset
from .plaintext import CONVENTION_BASIS, EXPOSURE_FLAG, NO_ALTERNATIVE_FLAG, PLAINTEXT_FLAG
from .policy import Policy, parse_cipher_suite
from .readers import falcon_zta

#: The cause of a row whose findings have no rule here.
UNWORDED = "A finding recorded on this row"

#: How many names a sentence lists before it says how many more there are.
MAX_NAMED = 4


@dataclass(frozen=True)
class Reason:
    """One cause of a verdict below acceptable."""

    cause: str
    #: What was read that shows it; empty when the cause says it all.
    evidence: str
    why: str
    #: What removes this cause.
    change: str

    def text(self) -> str:
        """The cause, its evidence and why it matters, as one paragraph."""
        head = f"{self.cause}: {self.evidence}." if self.evidence else f"{self.cause}."
        return f"{head} {self.why}"


def below_acceptable(verdict: str) -> bool:
    """True for a graded verdict below ``acceptable``.

    ``unknown`` and ``n/a`` are not grades, so neither is below anything.
    """
    return verdict in GRADED_VERDICTS and VERDICT_ORDER[verdict] < VERDICT_ORDER["acceptable"]


# ── small wording helpers ───────────────────────────────────────────────────


def _n(value: object) -> int:
    """A count written with or without separators; 0 when it is not one."""
    digits = str(value or "").replace(",", "").strip()
    return int(digits) if digits.isdigit() else 0


def _count(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _names(items: Iterable[str]) -> str:
    """``a, b and c``, or the first few and how many more."""
    seen = list(dict.fromkeys(items))
    if len(seen) > MAX_NAMED:
        return f"{', '.join(seen[:MAX_NAMED])} and {len(seen) - MAX_NAMED} more"
    return _join(seen)


def _join(items: list[str]) -> str:
    return f"{', '.join(items[:-1])} and {items[-1]}" if len(items) > 1 else "".join(items)


def _years(text: str) -> str:
    n = _n(text.rstrip("y"))
    return f"about {_count(n, 'year')}" if n else "longer than that"


# ── causes the baseline grades ──────────────────────────────────────────────


@dataclass(frozen=True)
class _Words:
    cause: str
    why: str
    change: str


_SHA1_WHY = ("The baseline grades SHA-1 weak wherever it appears: it is broken as a "
             "general-purpose hash, and current guidance replaces it with SHA-2. ")

_OLD_TLS_WHY = ("These versions were formally retired: they rely on older methods that no setting can "
                "replace, and a connection that falls back to one loses the protection of the "
                "current versions.")

#: ``<kind>`` -> words, where a kind is a family of baseline tokens that fail
#: for one reason and are fixed by one change.
_KINDS: dict[str, _Words] = {
    "static-rsa": _Words(
        "Static RSA key exchange",
        "There is no forward secrecy: if the server's private key is ever stolen, recorded past "
        "sessions can be decrypted.",
        "Turn off the cipher suites that use static RSA key exchange, leaving the ones that "
        "agree a fresh key for each session (ECDHE)."),
    "static-dh": _Words(
        "Static Diffie-Hellman key exchange",
        "There is no forward secrecy: the same key is reused for every session, so if it is ever "
        "stolen, recorded past sessions can be decrypted.",
        "Turn off the cipher suites that use a static Diffie-Hellman key, leaving the ones that "
        "agree a fresh key for each session (ECDHE)."),
    "anonymous": _Words(
        "Key exchange with no identity check",
        "Neither end proves who it is, so someone on the network path can sit in the middle and "
        "read everything.",
        "Turn off the anonymous cipher suites."),
    "small-dh": _Words(
        "A key exchange group that is too small",
        "Groups this small sit at or below the 112 bits of strength now treated as the minimum, "
        "so a well-resourced attacker may be able to work out the session key.",
        "Stop accepting the small groups, and leave 2048-bit Diffie-Hellman (group 14) or "
        "larger, or an elliptic curve of 256 bits or more."),
    "draft-pq": _Words(
        "A draft post-quantum key exchange",
        "This is an experimental version that was replaced before the standard was published, "
        "and it does not interoperate with the standard one.",
        "Move to the published version of the exchange (X25519MLKEM768)."),
    "small-rsa": _Words(
        "A 1024-bit RSA key",
        "A key this size gives about 80 bits of strength, below the 112 now treated as the "
        "minimum. Anyone who works out the private key can sign as its owner.",
        "Issue a new key of at least 2048 bits and retire this one."),
    "old-cipher": _Words(
        "An outdated or missing cipher",
        "The cipher is broken, too short to resist an attacker, or no encryption at all, so "
        "what it protects cannot be relied on to stay private.",
        "Turn these ciphers off, leaving AES or ChaCha20."),
    "sha1-mac": _Words(
        "SHA-1 message authentication",
        _SHA1_WHY + "No practical attack on this particular use of it is known.",
        "Turn off the cipher suites ending _SHA, leaving the ones that use SHA-2 or a cipher with "
        "its own integrity check (AES-GCM or ChaCha20-Poly1305)."),
    "sha1-keyed": _Words(
        "SHA-1 in setting up or checking a connection",
        _SHA1_WHY + "No practical attack on this particular use of it is known.",
        "Turn off the choices that use SHA-1, leaving the ones that use SHA-2."),
    "sha1": _Words(
        "SHA-1",
        _SHA1_WHY.strip(),
        "Replace SHA-1 with SHA-2 (SHA-256 or stronger)."),
    "md5": _Words(
        "MD5 or MD4",
        "Both hashes are broken: two different inputs with the same result can be made cheaply.",
        "Replace them with SHA-2 (SHA-256 or stronger)."),
    "short-mac": _Words(
        "A message check that is too short",
        "A 64-bit check is half the length now recommended, which leaves less margin against "
        "altered data being accepted.",
        "Turn off the 64-bit checks, and leave those of 128 bits or more."),
    "old-tls": _Words(
        "An outdated TLS version is accepted", _OLD_TLS_WHY,
        "Turn the old versions off, and accept only TLS 1.2 and TLS 1.3."),
    "smb1": _Words(
        "SMB version 1 is accepted",
        "Version 1 of the Windows file-sharing protocol has no encryption and weak integrity "
        "checks, and has been used to spread damaging attacks.",
        "Turn SMB 1 off, and require SMB 3."),
    "dss": _Words(
        "An outdated SSH host key",
        "The key or its signature uses a method (DSA, or RSA signed with SHA-1) that current "
        "guidance has withdrawn, so the server's identity is weakly proved.",
        "Offer an Ed25519, ECDSA or RSA (SHA-2) host key, and stop offering the old one."),
    "other": _Words(
        "A setting the baseline grades weak",
        "The baseline lists it as weak.",
        "Replace it with one the baseline grades acceptable or better."),
}

#: Baseline tables whose tokens all fail for one reason.
_TABLE_KINDS = {"tls_versions": "old-tls", "smb_dialects": "smb1", "ssh_hostkey": "dss",
                "ike_dh": "small-dh"}


def _kind(table: str, token: str, protocol: str = "") -> str:
    """Which of :data:`_KINDS` explains a weak ``token`` of ``table``."""
    t = token.lower()
    if table in _TABLE_KINDS:
        return _TABLE_KINDS[table]
    if table == "key_exchange":
        if "kyber" in t:
            return "draft-pq"
        return {"rsa": "static-rsa", "dh_static": "static-dh", "ecdh_static": "static-dh",
                "anon": "anonymous"}.get(t, "small-dh")
    if table == "signatures" and t.startswith("rsa"):
        return "small-rsa"
    if table == "ssh_kex":
        return "small-dh" if "group1-" in t else "sha1-keyed"
    if table in ("symmetric", "ssh_cipher", "ike_encryption"):
        return "old-cipher"
    if table in ("hashes", "ssh_mac", "ike_prf"):
        if "md" in t:
            return "md5"
        if "sha1" in t:
            # As a check on messages or in deriving keys, not as a signature.
            keyed = table in ("ssh_mac", "ike_prf") or protocol == "ike"
            return "sha1-keyed" if keyed else "sha1"
        if t.startswith("umac"):
            return "short-mac"
    return "other"


#: How a cipher suite's name shows each cause, where the name alone does.
_SUITE_MARK = {"static-rsa": "the ones starting TLS_RSA_", "sha1-mac": "the ones ending _SHA"}
#: The change for a cause found in cipher suites, where the name says which to turn off.
_SUITE_CHANGE = {
    "static-rsa": "Turn off the cipher suites starting TLS_RSA_, leaving the ones that agree a "
                  "fresh key for each session (ECDHE).",
}

_IKE_GROUP_BITS = {"1": "768-bit", "2": "1024-bit", "5": "1536-bit"}
_HASH_NAME = {"sha1": "SHA-1", "md5": "MD5", "md4": "MD4", "hmac-sha1": "SHA-1",
              "hmac-md5": "MD5"}

#: Which kinds an IKE gateway's ``downgrade-surface:<axis>`` flag speaks about.
_AXIS_KINDS = {"group": ("small-dh",), "hash": ("sha1-keyed", "md5"), "enc": ("old-cipher",)}


def _suite_kinds(policy: Policy, suite: str) -> list[str]:
    """Every cause one TLS cipher suite carries, in reading order."""
    parts = parse_cipher_suite(suite)
    out = []
    for table, token in (("key_exchange", parts["kex"]), ("symmetric", parts["cipher"])):
        if token and policy.grade(table, token) == "weak":
            out.append(_kind(table, token))
    for part in ("mac", "prf"):
        if parts[part] and policy.grade("hashes", parts[part]) == "weak":
            out.append("sha1-mac" if parts[part] == "sha1" else _kind("hashes", parts[part]))
    return list(dict.fromkeys(out))


def _is_suite(asset: CryptoAsset, token: str) -> bool:
    return asset.protocol == "tls" and token.upper().startswith("TLS_")


def _single_tokens(asset: CryptoAsset, policy: Policy) -> list[tuple[str, str]]:
    """The ``(table, token)`` pairs :meth:`Policy.apply` grades, cipher suites aside."""
    out: list[tuple[str, str]] = []
    if asset.protocol == "tls":
        out += [("tls_versions", policy.normalise_tls_version(v)) for v in asset.protocol_versions]
    if asset.protocol == "smb":
        out += [("smb_dialects", v) for v in asset.protocol_versions]
    table = {"ssh": "ssh_cipher", "ike": "ike_encryption"}.get(asset.protocol, "symmetric")
    ciphers = list(asset.symmetric)
    if asset.protocol == "ike":
        ciphers += asset.extra.get("ike_encryption", [])
    out += [(table, c) for c in ciphers if not _is_suite(asset, c)]
    out += [("key_exchange", k) for k in asset.key_exchange]
    out += [("signatures", s) for s in asset.signatures]
    out += [("ike_dh", policy.normalise_ike_dh(g)) for g in asset.extra.get("ike_dh_groups", [])]
    out += [("ike_prf", p) for p in asset.extra.get("ike_prf", [])]
    if asset.protocol == "ssh":
        for field in ("ssh_hostkey", "ssh_kex", "ssh_mac"):
            out += [(field, t) for t in asset.extra.get(field, [])]
    out += [("hashes", h) for h in asset.hashes]
    return list(dict.fromkeys(out))


def _label(table: str, token: str, protocol: str) -> str:
    # An SSH name stays as it is written: it is what an administrator looks for in the settings.
    name = token if table.startswith("ssh_") else _HASH_NAME.get(token.lower(), token)
    if table == "ike_dh":
        bits = _IKE_GROUP_BITS.get(token)
        return f"Diffie-Hellman group {token}" + (f" ({bits})" if bits else "")
    if table == "ike_prf":
        return f"{name} for deriving keys"
    if table == "hashes" and protocol == "ike":
        return f"{name} for checking messages"
    return name.replace("TLSv", "TLS ") if table == "tls_versions" else name


def _token_causes(asset: CryptoAsset, policy: Policy) -> list[Reason]:
    """The causes the baseline explains, cipher suites first."""
    suites = [s for s in dict.fromkeys(asset.symmetric) if _is_suite(asset, s)]
    by_kind: dict[str, list[str]] = {}
    for suite in suites:
        for kind in _suite_kinds(policy, suite):
            by_kind.setdefault(kind, []).append(suite)
    out: list[Reason] = []
    counted: dict[str, str] = {}
    for kind in (k for k in _KINDS if k in by_kind):
        hit, words = by_kind[kind], _KINDS[kind]
        evidence = f"{len(hit)} of the {_count(len(suites), 'cipher suite')} it accepts"
        mark = _SUITE_MARK.get(kind)
        evidence += f", {mark}" if mark else f" ({_names(hit)})"
        for other in dict.fromkeys(counted[s] for s in hit if s in counted):
            both = sum(1 for s in hit if counted.get(s) == other)
            evidence += f" ({both} of them also counted under {_lower_first(other)})"
        for s in hit:
            counted.setdefault(s, words.cause)
        out.append(Reason(words.cause, evidence, words.why,
                          _SUITE_CHANGE.get(kind, words.change)))

    single: dict[str, list[str]] = {}
    for table, token in _single_tokens(asset, policy):
        if policy.grade(table, token) != "weak":
            continue
        kind = _kind(table, token, asset.protocol)
        # The same fact as a cause the cipher suites already gave.
        if kind in by_kind or (kind == "sha1" and "sha1-mac" in by_kind):
            continue
        single.setdefault(kind, []).append(_label(table, token, asset.protocol))
    # Asked for by the other end, not chosen: the gateway prefers something stronger.
    fallback = {k for axis, kinds in _AXIS_KINDS.items()
                if f"downgrade-surface:{axis}" in asset.flags for k in kinds}
    for kind in (k for k in _KINDS if k in single):
        words, named = _KINDS[kind], _names(single[kind])
        evidence = "" if kind == "small-rsa" or named == words.cause else named
        if evidence and kind in fallback:
            evidence += ", accepted when the other end asks, though a stronger choice is preferred"
        if kind == "sha1" and asset.protocol == "code-signing":
            out.append(_sha1_modules(asset))
            continue
        out.append(Reason(words.cause, evidence, words.why, words.change))
    return out


def _lower_first(text: str) -> str:
    """Lower-case a sentence's first letter, unless it opens with an abbreviation."""
    return text if text[1:2].isupper() else text[:1].lower() + text[1:]


def _sha1_modules(asset: CryptoAsset) -> Reason:
    machines = _n(asset.extra.get("machines"))
    where = f" on {_count(machines, 'machine')}" if machines else ""
    return Reason(
        "Software signed with SHA-1",
        f"SHA-1 appears in the signing data of software loaded{where}",
        "A SHA-1 signature can be forged, so it is weak proof of who made the software. The "
        "reading cannot tell whether SHA-1 is a program's only signature or sits beside a "
        "stronger one.",
        "Find the programs whose only signature uses SHA-1, and replace them with versions "
        "signed with SHA-2. A program also signed with SHA-2, or with SHA-1 only on the root "
        "certificate, needs no change.")


def grade_without(asset: CryptoAsset, policy: Policy) -> str:
    """The verdict of what is left when every weak token is taken off ``asset``.

    ``unknown`` when nothing graded is left. Findings are not considered: call
    it for a row whose causes are all tokens.
    """
    rest = deepcopy(asset)
    weak = {(t, k) for t, k in _single_tokens(asset, policy) if policy.grade(t, k) == "weak"}

    def keep(table: str, values: list[str],
             normalise: Callable[[str], str] = lambda v: v) -> list[str]:
        return [v for v in values if (table, normalise(v)) not in weak]

    cipher = {"ssh": "ssh_cipher", "ike": "ike_encryption"}.get(asset.protocol, "symmetric")
    if asset.protocol == "tls":
        rest.protocol_versions = keep("tls_versions", asset.protocol_versions,
                                      policy.normalise_tls_version)
    elif asset.protocol == "smb":
        rest.protocol_versions = keep("smb_dialects", asset.protocol_versions)
    rest.symmetric = [s for s in asset.symmetric
                      if (not _suite_kinds(policy, s) if _is_suite(asset, s)
                          else (cipher, s) not in weak)]
    rest.key_exchange = keep("key_exchange", asset.key_exchange)
    rest.signatures = keep("signatures", asset.signatures)
    rest.hashes = keep("hashes", asset.hashes)
    for field, table, normalise in (
            ("ike_encryption", "ike_encryption", str), ("ike_prf", "ike_prf", str),
            ("ike_dh_groups", "ike_dh", policy.normalise_ike_dh),
            ("ssh_hostkey", "ssh_hostkey", str), ("ssh_kex", "ssh_kex", str),
            ("ssh_mac", "ssh_mac", str)):
        if field in rest.extra:
            rest.extra[field] = keep(table, rest.extra[field], normalise)
    rest.verdict, rest.flags = "unknown", []
    return policy.apply(rest).verdict


# ── causes a reader recorded ────────────────────────────────────────────────

#: A finding's words: given the row and what follows the flag's prefix.
Finding = Callable[[CryptoAsset, str], Reason]


def _fixed(cause: str, why: str, change: str, evidence: str = "") -> Finding:
    return lambda asset, value: Reason(cause, evidence, why, change)


_EXPOSURE_WHY = {
    "content": "Anyone who can read traffic on the network path can read the information sent.",
    "credentials": "Anyone who can read traffic on the network path can read the user names and "
                   "passwords sent.",
    "control": "Anyone on the network path can read the session, and could use it to control the "
               "machine.",
    "metadata": "What crosses in clear describes devices and services, not business "
                "information, but it tells anyone listening what is there to attack.",
}

#: What each unencrypted service is, in plain words; the protocol's own name when absent.
_SERVICE_NAME = {
    "http": "web pages (HTTP)", "http-alt": "web pages (HTTP)", "http-proxy": "a web proxy",
    "intel-amt-http": "Intel AMT remote management",
    "intel-amt-redirection": "Intel AMT remote console",
    "upnp": "device discovery (UPnP)", "ssdp": "device discovery (SSDP)",
    "wsd": "device discovery (WSD)", "mdns": "name discovery (mDNS)",
    "llmnr": "name discovery (LLMNR)", "netbios-ns": "name discovery (NetBIOS)",
    "netbios-dgm": "NetBIOS messages", "dns": "name lookups (DNS)",
    "ldap-gc": "directory lookups (LDAP global catalog)", "ldap": "directory lookups (LDAP)",
    "x11": "remote screen display (X11)", "telnet": "remote sign-in (Telnet)",
    "rsh": "remote commands (rsh)", "rlogin": "remote sign-in (rlogin)",
    "exec": "remote commands (rexec)", "memcached": "a data cache (memcached)",
    "redis": "a data store (Redis)", "amqp": "message queues (AMQP)", "tftp": "file transfer (TFTP)",
    "syslog": "log messages (syslog)", "finger": "user lookups (finger)", "smtp": "mail (SMTP)",
    "imap": "mailbox access (IMAP)", "pop3": "mailbox access (POP3)",
}

_HTTPS = ("Serve it over HTTPS. If the plain port has to stay open, let it answer only with a "
          "redirect to the https:// address.")
_SSH = "Replace it with SSH, then turn the old service off."
_STARTTLS = ("Turn on TLS for this service (STARTTLS, or its TLS-only port), and refuse "
             "connections that do not use it.")
_AMT = ("Where the feature is not used, turn it off in the machine's firmware (unprovision it). "
        "Where it is used, turn on its TLS mode, and let only the management stations reach it.")

#: What removes each unencrypted service from the weak list.
_SERVICE_CHANGE = {
    "http": _HTTPS, "http-alt": _HTTPS,
    "http-proxy": "Connect to the proxy over TLS.",
    "intel-amt-http": _AMT, "intel-amt-redirection": _AMT,
    "upnp": "Turn off the UPnP Device Host and SSDP Discovery services where nothing relies on "
            "them, or block the port at the machine's own firewall.",
    "ssdp": "Turn off the SSDP Discovery service where nothing relies on it, or block the port "
            "at the machine's own firewall.",
    "wsd": "This protocol has no encrypted form in general use. Turn network discovery off where "
           "nothing relies on it, or block the port at the machine's own firewall.",
    "mdns": "Turn mDNS off where nothing relies on it, or keep it inside one network segment.",
    "llmnr": "Turn LLMNR off by policy, and rely on DNS for names.",
    "netbios-ns": "Turn off NetBIOS over TCP/IP, and rely on DNS for names.",
    "netbios-dgm": "Turn off NetBIOS over TCP/IP.",
    "dns": "Most systems still need the plain form, so this verdict is likely to stay. Limit who "
           "can reach the server, and watch its traffic. Encrypted DNS (over TLS or HTTPS) is a "
           "choice for the systems that support it.",
    "ldap-gc": "Move clients to the encrypted port (3269), and have the directory servers refuse "
               "sign-ins that are neither signed nor encrypted.",
    "ldap": "Move clients to the encrypted port (636) or STARTTLS, and have the directory servers "
            "refuse sign-ins that are neither signed nor encrypted.",
    "x11": "Stop the display server listening on the network, and carry the screen inside an SSH "
           "session.",
    "telnet": _SSH, "rsh": _SSH, "rlogin": _SSH, "exec": _SSH,
    "tftp": "Replace it with SFTP or HTTPS, or keep it on an isolated network where a device "
            "supports nothing else.",
    "finger": "Turn it off.",
    "syslog": "Send the logs over TLS.",
    "amqp": "Move clients to the service's TLS port, and turn the plain one off.",
    "redis": "Turn on TLS and a password, or let the service listen only on its own machine.",
    "memcached": "Let it listen only on its own machine, or limit the port to the application "
                 "servers that use it. Recent versions can also use TLS.",
    "smtp": _STARTTLS, "imap": _STARTTLS, "pop3": _STARTTLS,
}
_LDAP_WHY = ("A program that signs in here by simply sending its user name and password sends them "
             "readable on the network. Other sign-ins that are not signed can be altered, or "
             "passed on to another server.")
#: Where the exposure's own sentence would say too much or too little for a service.
_SERVICE_WHY = {
    "dns": "Anyone who can read traffic on the network path can see which sites and systems "
           "people look up.",
    "ldap-gc": _LDAP_WHY, "ldap": _LDAP_WHY,
    "llmnr": "Any machine on the same network can answer these lookups, so an attacker can pose "
             "as the one being looked for and collect the sign-in sent to it.",
    "netbios-ns": "Any machine on the same network can answer these lookups, so an attacker can "
                  "pose as the one being looked for and collect the sign-in sent to it.",
}
#: Services a machine uses to find others on its own network: the fix is on the sender.
_DISCOVERY = frozenset({"mdns", "llmnr", "ssdp", "upnp", "wsd", "netbios-ns", "netbios-dgm"})
_SERVICE_CHANGE_DEFAULT = ("Move it to an encrypted version of the service, or turn it off where "
                           "nothing relies on it.")


def _exposure(asset: CryptoAsset) -> str:
    return next((f[len(EXPOSURE_FLAG):] for f in asset.flags if f.startswith(EXPOSURE_FLAG)), "")


def _service_why(asset: CryptoAsset, protocol: str) -> str:
    return _SERVICE_WHY.get(protocol) or _EXPOSURE_WHY.get(
        _exposure(asset), "Anyone on the network path can read what is sent.")


def _basis(asset: CryptoAsset) -> str:
    """How the port was found to be unencrypted, where the row says."""
    if CONVENTION_BASIS in asset.notes:
        return ", judged from the port number and not tested"
    if asset.extra.get("plaintext_outcome"):
        return ", confirmed by a test"
    return ""


def _cleartext_service(asset: CryptoAsset, protocol: str) -> Reason:
    name = _SERVICE_NAME.get(protocol, protocol)
    port = f" on port {asset.port}" if asset.port else ""
    exposure = _exposure(asset)
    why = _service_why(asset, protocol)
    evidence = f"{name}{port}{_basis(asset)}"
    change = _SERVICE_CHANGE.get(protocol, _SERVICE_CHANGE_DEFAULT)
    if exposure == "unmeasured":
        evidence = f"a program on the machine is listening for {name}{port}, which is unencrypted"
        why = ("Where the feature is switched on, it controls the machine beneath the operating "
               "system, so its traffic needs protecting. Whether it is switched on, and whether "
               "it answers on the network, was not measured.")
        change = ("First check whether the feature is switched on. "
                  + _SERVICE_CHANGE.get(protocol, _SERVICE_CHANGE_DEFAULT))
    elif (any(f.startswith(NO_ALTERNATIVE_FLAG) for f in asset.flags)
            and protocol not in _SERVICE_CHANGE):
        change = ("There is no encrypted form to move to, so the risk is managed by limiting who "
                  "can reach it, and the verdict stays as it is.")
    return Reason("No encryption", evidence, why, change)


def _cleartext_egress(asset: CryptoAsset, protocol: str) -> Reason:
    name = _SERVICE_NAME.get(protocol, protocol)
    hosts, made = _n(asset.extra.get("hosts")), _n(asset.extra.get("connections"))
    evidence = (f"{_count(made, 'connection')} from {_count(hosts, 'machine')} to {name}"
                if made and hosts else name)
    port = f" on port {asset.port}" if asset.port else ""
    change = _SERVICE_CHANGE.get(protocol, _SERVICE_CHANGE_DEFAULT)
    if protocol in ("http", "http-alt"):
        change = ("Find which programs make these connections and where they go. Use the https:// "
                  "address where the destination has one, and serve it over HTTPS where the "
                  "destination is in the organisation's control.")
    elif protocol not in _DISCOVERY:
        change = ("Find which programs make these connections, and deal with the service they "
                  f"reach. {change}")
    return Reason(
        "Unencrypted connections out", f"{evidence}{port}{_basis(asset)}",
        _service_why(asset, protocol), change)


def _cleartext_http(asset: CryptoAsset, port: str) -> Reason:
    made, hosts = _n(asset.extra.get("requests")), _n(asset.extra.get("hosts"))
    evidence = (f"{_count(made, 'web request')} from {_count(hosts, 'machine')} sent as plain "
                f"HTTP on port {port}" if made and hosts else f"web requests on port {port}")
    return Reason(
        "No encryption", evidence,
        "Anyone who can read traffic on the network path can read each request, including any "
        "sign-in token it carries.",
        "Serve the destination over HTTPS, and point the programs that call it at the https:// "
        "address.")


def _exploited(asset: CryptoAsset, due: str, *, overdue: bool) -> Reason:
    cve = str(asset.extra.get("cve") or "This vulnerability")
    hosts = _n(asset.extra.get("hosts"))
    product = str(asset.extra.get("product") or asset.software or "")
    on = (f" on {_count(hosts, 'machine')}" if hosts else "") + (
        f" running {product}" if product else "")
    when = f"the catalogue's date for fixing it {'was' if overdue else 'is'} {due}"
    return Reason(
        "A vulnerability attackers are known to use is still open",
        f"{cve}{on}; {when}",
        "It is in the United States government's catalogue of vulnerabilities with confirmed "
        "attacks (CISA KEV), so this is a route attackers already use. The date binds that "
        "government's own agencies; for anyone else it shows how urgent the fix is.",
        f"Install the fix for {cve}{on}, or remove the software where it is not needed.")


def _crypto_defect(asset: CryptoAsset, value: str) -> Reason:
    hosts = _n(asset.extra.get("hosts") or asset.hosts_count)
    total = _n(asset.extra.get("open_defect_rows"))
    used = _n(asset.extra.get("exploit_in_use_rows"))
    listed = _n(asset.extra.get("catalogued_rows"))
    parts = [f"{used:,} with an attack known to be in use"] if used else []
    parts += [f"{listed:,} in the catalogue of vulnerabilities with confirmed attacks"] if listed else []
    evidence = (f"{_count(total, 'open vulnerability record')} on {_count(hosts, 'machine')}, "
                f"{' and '.join(parts)}" if total and hosts and parts
                else _count(_n(value), "open vulnerability record"))
    name = asset.software or "this software"
    where = f" on {_count(hosts, 'machine')}" if hosts else ""
    return Reason(
        "Open vulnerabilities attackers are known to use", evidence,
        f"Other protections rely on the encryption in {name}, and a flaw in it can undo them. A "
        "record means a version with the flaw is installed, not that the flaw can be reached.",
        f"Update {name}{where}, starting with the records that have a known attack.")


_ZTA_FAMILIES: tuple[tuple[dict[str, str], str, str], ...] = (
    (falcon_zta.BOOT_CHAIN, "Start-up protections are off or missing",
     "These protect the machine's firmware and the way it starts. Each one missing is a gap "
     "where tampering is harder to prevent or to notice."),
    ({**falcon_zta.CODE_SIGNATURE, "mbec_available": "no-mode-based-execution-control"},
     "Checks on system code are off or missing",
     "These keep code with no trusted signature out of the core of the operating system. Each "
     "one missing lowers that barrier."),
    (falcon_zta.KEY_MATERIAL, "Protections for sign-in secrets in memory are off or missing",
     "These guard the sign-in secrets a machine holds in memory, while it runs and when it "
     "restarts. Each one missing makes them easier to copy and use elsewhere."),
    ({k: f for k, f in falcon_zta.DMA_PROTECTION.items() if k != "mbec_available"},
     "Protections against devices reading memory are off or missing",
     "These stop a device plugged into the machine from reading or changing its memory directly. "
     "Each one missing weakens that."),
)

#: Platform controls by the flag their absence raises, in the words an administrator would search.
_ZTA_CONTROL = {
    "no-secure-boot": "Secure Boot", "legacy-bios-firmware": "UEFI firmware",
    "no-uefi-memory-protection": "UEFI memory protection",
    "no-hardware-security-testing": "the hardware security self-test (HSTI)",
    "no-firmware-memory-protection": "system management mode (SMM) protection",
    "no-kernel-code-integrity": "memory integrity (HVCI)",
    "no-strict-kernel-code-integrity": "memory integrity in strict mode",
    "no-kernel-mode-code-integrity": "kernel code integrity",
    "test-signing-enabled": "the block on test-signed code",
    "no-secure-kernel": "the secure kernel",
    "no-credential-guard": "Credential Guard",
    "no-virtualisation-based-security": "virtualisation-based security",
    "no-secure-memory-overwrite": "memory clearing at restart",
    "no-dma-guard": "Kernel DMA Protection", "no-iommu": "a memory access controller (IOMMU)",
    "iommu-not-in-use": "use of the memory access controller (IOMMU)",
    "no-mode-based-execution-control": "mode-based execution control",
}

#: Controls the machine's maker supplies in its firmware, so no setting turns them on.
_FROM_FIRMWARE = frozenset({"no-uefi-memory-protection", "no-hardware-security-testing",
                            "no-firmware-memory-protection", "no-secure-memory-overwrite"})
#: A control the processor either has or lacks.
_FROM_PROCESSOR = "no-mode-based-execution-control"


def _platform_change(off: list[str], legacy: bool) -> str:
    """What brings each missing control: a setting, the maker's firmware or the processor."""
    steps = []
    settings = [f for f in off if f not in _FROM_FIRMWARE and f != _FROM_PROCESSOR]
    firmware = [f for f in off if f in _FROM_FIRMWARE]
    if legacy:
        steps.append("The machine starts in the older BIOS mode, where Secure Boot cannot run. "
                     "Move it to UEFI start-up, rebuilding or replacing it where that is not "
                     "possible, then turn on Secure Boot.")
        settings = [f for f in settings if f not in ("no-secure-boot", "legacy-bios-firmware")]
    if settings:
        steps.append(f"Turn on {_join([_ZTA_CONTROL.get(f, f) for f in settings])}.")
    if firmware:
        steps.append(f"Update the machine's firmware to add "
                     f"{_join([_ZTA_CONTROL[f] for f in firmware])}.")
    if _FROM_PROCESSOR in off:
        steps.append("Mode-based execution control is part of the processor, so it comes only "
                     "with one that has it.")
    return " ".join(steps)


def _platform_causes(asset: CryptoAsset) -> list[Reason]:
    """The platform-integrity controls that are off, one reason per family."""
    out: list[Reason] = []
    legacy = falcon_zta.LEGACY_BIOS_FLAG in asset.flags or "legacy-bios-firmware" in asset.flags
    for family, cause, why in _ZTA_FAMILIES:
        off = [f for f in family.values() if f in asset.flags]
        if not off:
            continue
        if "no-iommu" in off and "iommu-not-in-use" in off:
            off.remove("iommu-not-in-use")
        listed = _join([_ZTA_CONTROL.get(f, f) for f in off])
        change = _platform_change(off, legacy and family is falcon_zta.BOOT_CHAIN)
        out.append(Reason(cause, listed, why, change))
    return out


#: Added once to the change for a row with platform controls off.
_HARDWARE_LINE = ("Where the hardware does not support one of these, only newer hardware brings it.")


def _drive_off(asset: CryptoAsset, value: str) -> Reason:
    return _drive(asset, "The drive is not encrypted", "", "Turn on drive encryption")


def _drive_unknown(asset: CryptoAsset, value: str) -> Reason:
    return _drive(asset, "The drive is not encrypted, or its state could not be read",
                  "the source uses one label for both",
                  "Check the machine. If encryption is off, turn it on")


def _drive_partial(asset: CryptoAsset, value: str) -> Reason:
    on, off = _n(asset.extra.get("encrypted_drives")), _n(asset.extra.get("unencrypted_drives"))
    return _drive(asset, "Some of the machine's drives are not encrypted",
                  f"{on} encrypted, {off} not" if off else "",
                  "Turn on encryption for the remaining drives")


def _drive(asset: CryptoAsset, cause: str, evidence: str, change: str) -> Reason:
    virtual = ("" if str(asset.extra.get("model") or "") != "Virtual Machine" else
               " This is a virtual machine, and the platform hosting it may encrypt its disk "
               "underneath, which this reading cannot see.")
    return Reason(cause, evidence, "Anyone who gets hold of the disk can read what is on it.",
                  f"{change}, and keep a copy of the recovery key in the directory.{virtual}")


def _credential_life(asset: CryptoAsset, value: str) -> Reason:
    forever = "credential-never-expires" in asset.flags
    secret = str(asset.extra.get("credential_type") or "").lower() == "password"
    limit = "two years" if secret else "three years"
    kind = "secret" if secret else "certificate"
    cause = (f"An application {kind} set never to expire" if forever
             else f"An application {kind} that lasts too long")
    age = next((f.partition(":")[2] for f in asset.flags
                if f.startswith("credential-unrotated:")), "")
    evidence = f"valid for {_years(value)}, where the limit used is {limit} (NIST SP 800-57)"
    if age:
        evidence += f", and in use for {_years(age)} so far"
    return Reason(
        cause, evidence,
        f"The longer a {kind} lives, the more chances there are for it to be copied, and a copy "
        "works until the original is replaced.",
        f"Issue a new {kind} that lasts no more than {limit}, move the application to it, then "
        "delete this one."
        + (" A certificate or managed identity is a stronger choice than a secret." if secret
           else ""))


def _single_factor(asset: CryptoAsset, value: str) -> Reason:
    total, role = _n(asset.extra.get("signins")), str(asset.extra.get("role") or "")
    evidence = _count(_n(value), "successful sign-in")
    if total:
        evidence = f"{_n(value):,} of {_count(total, 'successful sign-in')}"
    return Reason(
        "Administrators signed in with one check only",
        f"{evidence} by people holding {f'the {role} role' if role else 'this role'}",
        "On those sign-ins the password, or whatever single check was used, was all that stood "
        "between an attacker and the role.",
        "Require a second check on every sign-in by anyone holding this role, and close the "
        "exceptions that let these through.")


_FLOWS = {
    "devicecode": (
        "Sign-ins by device code",
        "A code shown on one device is typed into another, so an attacker can send someone a "
        "code of their own and be signed in as them.",
        "Block device-code sign-in by policy, with an exception only for named devices that "
        "cannot sign in another way."),
    "ropc": (
        "Sign-ins that hand the password to the application",
        "The application takes the password itself, so no second check can be asked for, and a "
        "sign-in that succeeds this way rests on the password alone.",
        "Move the applications using this flow to one that opens the normal sign-in page, then "
        "block the flow."),
}


def _legacy_flow(asset: CryptoAsset, value: str) -> Reason:
    flow, _, n = value.partition(":")
    cause, why, change = _FLOWS.get(flow, (
        "Sign-ins by an outdated method", "The method cannot ask for a second check.",
        "Move the applications using it to a current method, then block it."))
    accounts = _n(asset.extra.get("accounts"))
    evidence = _count(_n(n), "sign-in") + (f" by {_count(accounts, 'account')}" if accounts else "")
    return Reason(cause, evidence, why, change)


def _legacy_client(asset: CryptoAsset, value: str) -> Reason:
    total = sum(_n(f.rsplit(":", 1)[-1]) for f in asset.flags if f.startswith("signin-legacy-client:"))
    return Reason(
        "Sign-ins from outdated mail and client programs", _count(total, "sign-in"),
        "These programs cannot ask for a second check, so a stolen password is enough.",
        "Move the people and devices using them to current programs, then block the old ones by "
        "policy.")


def _standing_role(asset: CryptoAsset, value: str) -> Reason:
    role = str(asset.extra.get("role") or "")
    return Reason(
        "An administrator role was granted with no end date",
        _count(_n(value), "grant") + (f" of {role}" if role else ""),
        "Standing access is there to be used by whoever takes over the account, at any time.",
        "Replace the grant with one the person activates when needed, which ends by itself.")


def _automation(asset: CryptoAsset, value: str) -> Reason:
    subjects = _n(asset.extra.get("subjects_affected"))
    evidence = _count(_n(value), "failure") + (
        f", holding up {_count(subjects, 'person or object', 'people or objects')}" if subjects else "")
    return Reason(
        "An automated job keeps failing", evidence,
        "The records this job should create, change or remove may be out of date, which can "
        "include access that should have ended.",
        "Fix the cause given in the failure message, then confirm that the records held up have "
        "been processed and that someone is told when the job fails.")


def _outside_directory(asset: CryptoAsset, value: str) -> Reason:
    total = _n(asset.extra.get("accounts"))
    return Reason(
        "Most administrator accounts are local to one machine",
        f"{_n(value):,} of {_count(total, 'administrator account')}" if total
        else _count(_n(value), "account"),
        "A local account cannot be reviewed, time-limited or turned off from the central "
        "directory, so it can outlive the person who used it.",
        "Move administration to directory accounts. Keep only the local accounts that are "
        "needed for recovery, with passwords that are unique to each machine and changed "
        "automatically.")


def _stale_password(asset: CryptoAsset, value: str) -> Reason:
    total = _n(asset.extra.get("accounts"))
    return Reason(
        "Passwords that have not been changed for a long time",
        (f"{_n(value):,} of {_count(total, 'account')}" if total
         else _count(_n(value), "account"))
        + " past the age limit used (a year, unless it was set otherwise)",
        "An old password has had longer to be copied or leaked, and may predate current rules on "
        "strength.",
        "Change these passwords, and turn off the accounts that are no longer needed.")


def _local_majority(asset: CryptoAsset, value: str) -> Reason:
    local, domain = _n(asset.extra.get("local")), _n(asset.extra.get("domain"))
    return Reason(
        "Most sign-ins use accounts local to one machine",
        f"{local:,} with a local account, {domain:,} with a directory account" if local
        else _count(_n(value), "sign-in"),
        "A local account keeps working after the person is removed from the central directory.",
        "Find the programs and people behind the local sign-ins, and move them to directory "
        "accounts.")


def _ceiling(asset: CryptoAsset, value: str) -> Reason:
    hosts = _n(asset.hosts_count)
    name = " ".join(x for x in (asset.software, asset.version) if x) or "the installed version"
    return Reason(
        "Software too old for current encryption",
        name + (f", on {_count(hosts, 'machine')}," if hosts else "")
        + f" goes no further than {value.replace('TLSv', 'TLS ')}",
        "The limit is in the software itself, so no setting gets past it.",
        "Upgrade it, or the operating system that supplies it, to a version that supports "
        "TLS 1.3.")


def _old_version(asset: CryptoAsset, value: str) -> Reason:
    words = _KINDS["smb1" if value.upper().startswith("SMB") else "old-tls"]
    seen = [f.partition(":")[2] for f in asset.flags if f.startswith("deprecated-protocol:")]
    return Reason(words.cause, _names(v.replace("TLSv", "TLS ") for v in seen), words.why,
                  words.change)


def _mail_clear(asset: CryptoAsset, value: str) -> Reason:
    n = _n(asset.extra.get("no_tls_messages")) or _n(value)
    total = _n(asset.extra.get("messages"))
    evidence = (f"{n:,} of {_count(total, 'message')} on this path" if n and total
                else "some messages on this path")
    return Reason(
        "Mail delivered without encryption", evidence,
        "Anyone on the network path could read those messages.",
        "Turn on TLS at the systems that sent or received them, then require TLS on this path so "
        "that an unencrypted delivery is refused.")


def _mail_old_tls(asset: CryptoAsset, value: str) -> Reason:
    return Reason("Mail delivered over an outdated TLS version", value.replace("TLSv", "TLS "),
                  _OLD_TLS_WHY,
                  "Turn the old versions off, and accept only TLS 1.2 and TLS 1.3.")


def _hsts(cause: str, change: str) -> Finding:
    return _fixed(
        cause,
        "A browser is never told to use only encrypted connections to this address. Each visit "
        "that starts from a plain http:// link or typed address can be intercepted on the network "
        "path before encryption starts.",
        change)


_HSTS_SET = ("Send the Strict-Transport-Security header on every HTTPS response, with a lifetime "
             "of at least a year. It protects later visits from the same browser. Adding the "
             "domain to the browsers' preload list covers the first as well, but it is slow to undo "
             "and binds every subdomain, so each one must work over HTTPS first.")
_DNSSEC_WHY = "A forged answer for this name cannot be told from a real one."
_ENCRYPT_STORED = "Anyone who gets hold of the storage can read what is on it."


def _control_state(state: str) -> Finding:
    def word(asset: CryptoAsset, value: str) -> Reason:
        name = value.replace("-", " ").replace("_", " ")
        return Reason(f"A protection is {state}", name, "What it guards against is not prevented "
                      "where it is not in force.", f"Turn it on everywhere it applies: {name}.")
    return word


#: Flag, or flag prefix ending in ``:``, -> its words. The first match in this order speaks for
#: the row; one entry speaks once however many flags match it.
FINDINGS: dict[str, Finding] = {
    PLAINTEXT_FLAG: _cleartext_service,
    "cleartext-egress:": _cleartext_egress,
    "cleartext-http:": _cleartext_http,
    "cleartext-auth-offered:": _fixed(
        "Passwords are invited before encryption starts",
        "A program set up to accept the offer sends the password readable on the network.",
        "Offer password sign-in only once the connection is encrypted."),
    "exploited-defect-overdue:": lambda a, v: _exploited(a, v, overdue=True),
    "exploited-defect-due:": lambda a, v: _exploited(a, v, overdue=False),
    "crypto-defect-exploited:": _crypto_defect,
    "crypto-defect-catalogued:": _crypto_defect,
    "deprecated-protocol:": _old_version,
    "capability-ceiling:": _ceiling,
    "drive-unencrypted-or-unknown": _drive_unknown,
    "drive-unencrypted": _drive_off,
    "drive-partially-encrypted:": _drive_partial,
    "key-escrow-missing": _fixed(
        "No copy of the drive's recovery key is held centrally",
        "The drive is encrypted, which is right. But if the machine asks for its recovery key, "
        "after a repair for example, what is on it may be lost.",
        "Have the machine save its recovery key to the directory, and check that the copy is "
        "there."),
    "hsts-absent": _hsts("The site does not tell browsers to insist on encryption (HSTS)",
                         _HSTS_SET),
    "hsts-malformed": _hsts("The instruction to insist on encryption (HSTS) cannot be read",
                            "Correct the header's format. " + _HSTS_SET),
    "hsts-max-age-zero": _hsts("The instruction to insist on encryption (HSTS) is switched off",
                               "Its lifetime is set to zero, which tells browsers to forget it. "
                               + _HSTS_SET),
    "dnssec-unsigned": _fixed("The domain is not signed (DNSSEC)", _DNSSEC_WHY,
                              "Sign the zone, and publish its DS record at the parent domain."),
    "dnssec-no-ds-at-parent": _fixed(
        "The domain is signed, but nothing links it to its parent (DNSSEC)",
        _DNSSEC_WHY + " The signatures are there and no resolver has a reason to check them.",
        "Publish the zone's DS record at the parent domain."),
    "dnssec-validation-fails": _fixed(
        "The domain's signatures do not check out (DNSSEC)",
        "Resolvers that check signatures refuse the answers, so the name does not work for the "
        "people behind them.",
        "Correct the mismatch between the zone's keys, its signatures and the DS record at the "
        "parent domain."),
    "dnssec-algorithm-must-not:": lambda a, v: Reason(
        "The domain is signed with a withdrawn method (DNSSEC)", v,
        "The standard says this method must no longer be used, and resolvers may treat the domain "
        "as unsigned.",
        "Move the zone to ECDSA P-256 (algorithm 13) or Ed25519 (algorithm 15)."),
    "signin-single-factor:": _single_factor,
    "signin-legacy-flow:": _legacy_flow,
    "signin-legacy-client:": _legacy_client,
    "dirlog-role-granted-standing:": _standing_role,
    "dirlog-automation-failing:": _automation,
    "credential-lifetime-excessive:": _credential_life,
    "privilege-outside-directory:": _outside_directory,
    "password-stale:": _stale_password,
    "local-authentication-majority:": _local_majority,
    "cleartext-credential-logon": _fixed(
        "Passwords handed over in readable form",
        "The machine being signed in to received the password itself, not proof of it, so anyone "
        "in control of that machine can collect it.",
        "Find the applications that sign in this way, and move them to a method that does not "
        "hand the password over (Kerberos, or a token)."),
    "exo-smtp-auth-enabled-tenant-wide": _fixed(
        "Mail can be sent with a password alone",
        "The setting is on for the whole organisation, so whoever has the password of an account "
        "with a mailbox can send as that mailbox with no second check.",
        "Turn authenticated SMTP submission off for the organisation, and allow it only for the "
        "mailboxes whose devices or programs need it."),
    "authmethod-app-password:": lambda a, v: Reason(
        "App passwords used in place of a second check", _count(_n(v), "sign-in step"),
        "An app password is one fixed password, so whoever copies it gets in.",
        "Move the programs using them to a current sign-in method, then turn app passwords off."),
    "mail-cleartext-delivery:": _mail_clear,
    "mail-legacy-tls:": _mail_old_tls,
    "winrm-allows-unencrypted": _fixed(
        "Remote administration accepts unencrypted messages",
        "Instructions and results can be read, or altered, on the network path.",
        "Set the WinRM service's AllowUnencrypted to false, by policy."),
    "winrm-basic-auth-service": _fixed(
        "Remote administration accepts plain password sign-in",
        "The password is sent in a form that is readable to anyone who can see inside the "
        "connection.",
        "Turn Basic authentication off on the WinRM service, and use Kerberos."),
    "winrm-client-allows-unencrypted": _fixed(
        "This machine will send unencrypted administration messages",
        "Instructions it sends can be read, or altered, on the network path.",
        "Set the WinRM client's AllowUnencrypted to false, by policy."),
    "rdp-nla-not-enforced": _fixed(
        "Remote desktop opens a session before checking who is connecting",
        "Anyone who can reach the port gets as far as the sign-in screen, where flaws in the "
        "service can be used without an account.",
        "Require Network Level Authentication."),
    "smb-signing-disabled": _fixed(
        "File-sharing messages are not signed",
        "Someone on the network path can alter them, or pass a sign-in on to another server.",
        "Require SMB signing, by policy."),
    "encryption-suspended": _fixed(
        "Encryption is paused",
        "The key is stored readable on the disk while protection is paused, so the encryption "
        "protects nothing.",
        "Resume protection."),
    "encryption-off": _fixed("The stored data is not encrypted", _ENCRYPT_STORED,
                             "Turn encryption on."),
    "encryption-status:": lambda a, v: Reason(
        "The stored data is not reported as encrypted", f"its state reads {v}", _ENCRYPT_STORED,
        "Find out why the state is not a plain on, and turn encryption on."),
    "tde-not-enabled": _fixed(
        "The database is not encrypted", "Anyone who gets hold of its files can read them.",
        "Turn on Transparent Data Encryption for the tablespaces that hold data."),
    "wallet-closed": _fixed(
        "The database's key store is closed",
        "While it is closed, the database can neither encrypt new data nor read what it has "
        "encrypted.",
        "Open the key store, and have it open by itself when the database starts."),
    "wallet-status:": lambda a, v: Reason(
        "The database's key store is not open", f"its state reads {v}",
        "While it is not open, the database can neither encrypt new data nor read what it has "
        "encrypted.",
        "Find out why, and open the key store."),
    "control-off:": _control_state("off"),
    "control-partial:": _control_state("only partly on"),
}


def _finding_causes(asset: CryptoAsset, seen: set[str]) -> list[Reason]:
    """The causes recorded as flags; ``seen`` names the token kinds already worded."""
    out: list[Reason] = []
    for key, word in FINDINGS.items():
        hit = next((f for f in asset.flags
                    if (f.startswith(key) if key.endswith(":") else f == key)), None)
        if hit is None:
            continue
        reason = word(asset, hit[len(key):])
        if reason.cause not in seen:
            seen.add(reason.cause)
            out.append(reason)
    return out + _platform_causes(asset)


def reasons(asset: CryptoAsset, policy: Policy) -> list[Reason]:
    """Every cause holding ``asset``'s verdict below acceptable; empty when it is not."""
    if not below_acceptable(asset.verdict):
        return []
    tokens = _token_causes(asset, policy)
    out = tokens + _finding_causes(asset, {r.cause for r in tokens})
    if out:
        return out
    named = [f for f in asset.flags if f != "weak-floor"]
    return [Reason(UNWORDED, _names(named), "It was graded weak when it was read.",
                   "See the notes on this row.")]


def reason_text(asset: CryptoAsset, policy: Policy) -> str:
    """Why the verdict is what it is, one line per cause; empty when not below acceptable."""
    return "\n".join(r.text() for r in reasons(asset, policy))


def change_text(asset: CryptoAsset, policy: Policy) -> str:
    """What would have to change, one line per cause; empty when not below acceptable."""
    found = reasons(asset, policy)
    if not found:
        return ""
    lines = list(dict.fromkeys(r.change for r in found))
    tokens = _token_causes(asset, policy)
    if len(tokens) == len(found):
        after = grade_without(asset, policy)
        if after in GRADED_VERDICTS and not below_acceptable(after):
            lead = ("Each of these keeps the verdict weak by itself. With all of them done"
                    if len(lines) > 1 else "With that done")
            lines.append(f"{lead}, the rest of what was read grades {after}.")
    if _platform_causes(asset):
        lines.append(_HARDWARE_LINE)
    operator = roles.operator_of(asset.role)
    if operator:
        lines.append(f"{operator} operates this service, so only they can make this change.")
    return "\n".join(lines)
