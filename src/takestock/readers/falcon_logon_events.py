"""CrowdStrike Falcon: sign-ins and local group changes as the sensor recorded them on each machine.

Three CSV exports, each written by a LogScale (Falcon Next-Gen SIEM) query
that groups the sensor's events and counts them; ``docs/COLLECTORS.md``
gives the queries.

* ``input:``: successful sign-ins (``UserLogon`` events), grouped by
  account, machine and logon type.
* ``settings: failures:``: failed sign-ins (``UserLogonFailed`` and
  ``UserLogonFailed2``), grouped the same way.
* ``settings: group_changes:``: local group membership changes
  (``UserAccountAddedToGroup``, ``UserAccountRemovedFromGroup`` and
  ``UserGroupDeleted``), grouped by event, machine, account and group.

A console's list of sign-ins counts them but need not say where they landed;
these events name the machine. The reader uses them for that alone, and
grades nothing: every row is ``n/a``, so a cleartext sign-in graded by
``falcon_logins`` is not counted twice.

* ``Machines accepting remote interactive sign-ins``: machines that took a
  logon of type 10, RemoteInteractive, with the events and accounts behind
  them (accounts counted, not named).
* ``Machines receiving cleartext sign-ins``: machines that received a logon
  of type 8, NetworkCleartext, succeeded or failed, named, since where the
  setting that accepts it lives is the point. Written at zero too.
* ``Sign-in event scope``: what the exports cover, the logon type mix, how
  many machines recorded a network logon (type 3), and how many failures
  carry no logon type.
* ``Local group membership changes``: on how many machines membership
  changed, by event. Where rows name the group, by its number as the sensor
  writes it (eight hexadecimal digits, ``00000220`` is 544) or by a name, the
  row says how many additions and removals touched the Administrators group
  and on how many machines, then the same for each other group Microsoft
  documents a name for (:mod:`._windows_groups`), and how many rows name a
  group with no documented name. When no row names the group, a gap says how
  many of the changes touched an administrators group is unknown; when only
  some do, a gap says how many rows do not.

The group change row's ``extra`` keys are lowercase snake_case: the event
name comes first, as ``user_group_deleted_events`` and ``user_group_deleted_hosts``,
and for a group the number comes before it, as
``group_544_user_group_deleted_events``.

Each export is checked as it is read (:data:`READS`): one that lacks a needed
column is not used, and a count that cannot be read is left out and said.

Logon types are read by Microsoft's number or name (:mod:`._falcon_identity`).
A machine is counted by its name ignoring case, or by its sensor ID where a
row has no name.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import coverage, roles
from ..model import CryptoAsset
from ..plugins import Context, Plugin, StepResult
from ..util import file_mtime_date
from . import _entra, _table
from . import _falcon_identity as _fi
from . import _windows_groups as _wg
from ._falcon_traffic import COUNT_HEADING, LOGSCALE_LIMITS

#: The plug-in's name, and so the ``source`` of every row it writes.
NAME = "falcon_logon_events"

ADDED = "UserAccountAddedToGroup"
REMOVED = "UserAccountRemovedFromGroup"
DELETED = "UserGroupDeleted"

#: NZISM v3.9 16.6.10.C.02 (SHOULD, all classifications): agencies should log, at minimum,
#: "system user and group additions, deletions and modification to permissions".
NZISM_GROUP_LOGGING = "NZISM v3.9 16.6.10.C.02"

_SIGNIN = {"account": "UserName", "machine": "ComputerName", "sensor_id": "aid",
           "logon_type": "LogonType", "count": COUNT_HEADING}
#: Each export's fields and the headings they are read from unless ``settings: columns:`` names others.
HEADINGS: dict[str, dict[str, Any]] = {
    "logons": dict(_SIGNIN),
    "failures": dict(_SIGNIN),
    "group_changes": {"event": "#event_simpleName", "machine": "ComputerName",
                      "sensor_id": "aid", "account": "UserRid", "group": "GroupRid",
                      "group_name": "GroupName", "count": COUNT_HEADING},
}
_MACHINE = ("machine", "sensor_id")
#: What each export must hold (:mod:`._table`). The group's columns are not
#: here: a row without them has gaps of its own.
READS: dict[str, _table.ReadSpec] = {
    "logons": _table.ReadSpec(
        "CrowdStrike Falcon export of successful sign-ins", LOGSCALE_LIMITS,
        needed=("account", _MACHINE, "logon_type", "count"), counts=("count",),
        lost=("Which machines accept remote interactive sign-ins is not known, and a "
              "successful NetworkCleartext sign-in is not counted.")),
    "failures": _table.ReadSpec(
        "CrowdStrike Falcon export of failed sign-ins", LOGSCALE_LIMITS,
        needed=(_MACHINE, "count"), counts=("count",),
        optional={"logon_type": ("A failed NetworkCleartext sign-in cannot be told from any "
                                 "other failure, so none is counted.")},
        lost=("The failed sign-ins are not counted: a zero for them here is not a "
              "measurement.")),
    "group_changes": _table.ReadSpec(
        "CrowdStrike Falcon export of local group membership changes", LOGSCALE_LIMITS,
        needed=("event", _MACHINE, "count"), counts=("count",)),
}


def _no_signins_gap(why: str) -> coverage.Gap:
    return coverage.gap(
        coverage.NOT_COLLECTED,
        "no CrowdStrike Falcon export of sign-in events by machine was read"
        + (f" ({why})" if why else "")
        + ": which machines accept remote interactive sign-ins, and which received a "
        "NetworkCleartext sign-in",
        impact_kind=coverage.NARROWS_CONFIDENCE,
        impact=("A list of sign-ins that names no machine cannot say where remote sessions "
                "land, or which machine accepted a password it could read."),
        harvest=("Run the sign-in queries in docs/COLLECTORS.md (falcon_logon_events) and name "
                 "the CSVs with input: and settings: failures:."),
        nature=coverage.NO_DATA)


def _no_groups_gap(why: str) -> coverage.Gap:
    return coverage.gap(
        coverage.NOT_COLLECTED,
        "no CrowdStrike Falcon export of local group membership changes was read"
        + (f" ({why})" if why else "")
        + ": on which machines membership of local groups changed",
        impact_kind=coverage.NARROWS_CONFIDENCE,
        impact=("Local groups are where administrative rights on a machine are granted; "
                "without these events nothing says whether, or on how many machines, their "
                "membership changes."),
        harvest=("Run the group change query in docs/COLLECTORS.md (falcon_logon_events) and "
                 "name the CSV with settings: group_changes:."),
        nature=coverage.NO_DATA)


def _no_group_named_gap(machines: int) -> coverage.Gap:
    return coverage.gap(
        coverage.EXTENT_UNKNOWN,
        f"the group change export records local group membership changes on {machines:,} "
        "machines and names no group, so how many of them touched an administrators group is "
        "unknown",
        impact_kind=coverage.CHANGES_CONCLUSION,
        impact=("Which group changed is the privileged-access question: adding an account to "
                "a machine's administrators group gives it control of the machine, and most "
                "other groups do not. Without the group the report can say membership changed, "
                "not whether privilege was granted."),
        harvest=("Re-run the group change query with the group's identifier (GroupRid) among "
                 "the grouped fields, and name its heading with settings: columns:."),
        nature=coverage.LOW_FIDELITY)


def _some_groups_unnamed_gap(blank: int, unreadable: int, rows: int,
                             machines: int) -> coverage.Gap:
    said = []
    if blank:
        said.append(f"{blank:,} name no group")
    if unreadable:
        said.append(f"{unreadable:,} carry a group number that is not read without guessing its "
                    "base")
    return coverage.gap(
        coverage.EXTENT_UNKNOWN,
        f"{blank + unreadable:,} of {rows:,} rows in the group change export do not identify "
        f"the group ({'; '.join(said)}), so how many of the changes on {machines:,} machines "
        "touched an administrators group is a floor",
        impact_kind=coverage.NARROWS_CONFIDENCE,
        impact=("The count of changes to the administrators group comes from the rows that "
                "identify a group; a row that does not may be one more such change, so the "
                "figure can be higher than the report says."),
        harvest=("Re-run the group change query with the group's identifier (GroupRid) among "
                 "the grouped fields so every row carries one; where numbers are not written as "
                 "eight hexadecimal digits, say how with settings: group_number_base: hex or "
                 "decimal."),
        nature=coverage.LOW_FIDELITY)


def _row(name: str, role: str, flags: list[str], count: int, notes: str,
         extra: dict[str, str], base: Mapping[str, Any]) -> CryptoAsset:
    return CryptoAsset(name=name, role=role, verdict="n/a", flags=flags, hosts_count=count,
                       notes=notes, extra=extra, **base)


def signin_rows(ok: list[dict[str, str]], bad: list[dict[str, str]],
                heads: Mapping[str, Mapping[str, Any]], when: str) -> list[CryptoAsset]:
    """The sign-in rows for the successful and failed exports (either may be empty)."""
    oh, fh = heads["logons"], heads["failures"]
    base = {"data_state": "identity", "protocol": "login", "source": NAME,
            "source_class": "private", "source_name": _fi.source_name("sign-in event", when),
            "collected_at": when}

    def kind(r: dict[str, str], h: Mapping[str, Any]) -> str:
        return _fi.logon_type(_fi.value(r, h["logon_type"]))

    out: list[CryptoAsset] = []
    if ok:
        ri = [r for r in ok if kind(r, oh) == _fi.REMOTE_INTERACTIVE]
        ri_hosts = {_fi.machine(r, oh) for r in ri} - {""}
        ri_users = {_fi.value(r, oh["account"]).casefold() for r in ri} - {""}
        ri_events = sum(_table.count(_fi.value(r, oh["count"])) for r in ri)
        all_hosts = {_fi.machine(r, oh) for r in ok} - {""}
        out.append(_row(
            "Machines accepting remote interactive sign-ins",
            roles.signin_events_remote(len(ri_hosts)),
            [f"remote-interactive-hosts:{len(ri_hosts)}"], len(ri_hosts),
            (f"{len(ri_hosts):,} of the {len(all_hosts):,} machines with a recorded sign-in "
             f"accepted a remote interactive sign-in (logon type 10): {ri_events:,} events by "
             f"{len(ri_users):,} accounts, counted and not named. Each takes a full remote "
             "desktop session, so a stolen credential that works there gives hands-on control. "
             "These are sign-in events, a different unit from a console's count of sign-ins; "
             "the two are not added together. " + _fi.NO_TIMES_NOTE),
            {"hosts": str(len(ri_hosts)), "accounts": str(len(ri_users)),
             "events": str(ri_events), "hosts_with_any_signin": str(len(all_hosts))}, base))

    ct_ok = [r for r in ok if kind(r, oh) == _fi.NETWORK_CLEARTEXT]
    ct_bad = [r for r in bad if kind(r, fh) == _fi.NETWORK_CLEARTEXT]
    receivers = sorted(({_fi.machine_label(r, oh) for r in ct_ok}
                        | {_fi.machine_label(r, fh) for r in ct_bad}) - {""}, key=str.casefold)
    ok_n = sum(_table.count(_fi.value(r, oh["count"])) for r in ct_ok)
    bad_n = sum(_table.count(_fi.value(r, fh["count"])) for r in ct_bad)
    if receivers:
        said = (f"{len(receivers):,} machine(s) received a sign-in of logon type 8, "
                f"NetworkCleartext: {ok_n:,} succeeded and {bad_n:,} failed. Receiving "
                f"machine(s): {', '.join(receivers)}. For this type Microsoft says the password "
                "reached the authentication package unhashed, so the setting that accepts it "
                "lives on the receiving machine; the sender is not in these exports. The "
                "finding is graded once, on falcon_logins' row; this row says where it landed. ")
    else:
        said = ("No machine received a sign-in of logon type 8, NetworkCleartext, succeeded "
                "or failed, in these exports. That holds for machines running the sensor "
                "only. ")
    out.append(_row(
        "Machines receiving cleartext sign-ins", roles.signin_events_cleartext(len(receivers)),
        [f"cleartext-logon-receivers:{len(receivers)}"], len(receivers),
        said + _fi.NO_TIMES_NOTE,
        {"receivers": str(len(receivers)), "succeeded": str(ok_n), "failed": str(bad_n),
         **({"receiving_hosts": ", ".join(receivers)} if receivers else {})}, base))

    types: dict[str, int] = {}
    for r in ok:
        t = _fi.value(r, oh["logon_type"]) or "(not recorded)"
        types[t] = types.get(t, 0) + _table.count(_fi.value(r, oh["count"]))
    net_hosts = {_fi.machine(r, oh) for r in ok if kind(r, oh) == _fi.NETWORK} - {""}
    failed = sum(_table.count(_fi.value(r, fh["count"])) for r in bad)
    untyped = sum(_table.count(_fi.value(r, fh["count"])) for r in bad
                  if not _fi.value(r, fh["logon_type"]))
    out.append(_row(
        "Sign-in event scope", roles.signin_events_scope(), ["scope-observed-not-enumerated"],
        len(ok) + len(bad),
        ("These are the sign-ins the sensor recorded on the machines that run it; a sign-in "
         "to another machine, or to a cloud service, is not here. "
         + (f"A network logon (type 3) was recorded on {len(net_hosts):,} machine(s); compare "
            "that with the machines that take network sign-ins, such as file servers, before "
            "reading a share of network sign-ins from this export. " if ok else "")
         + (f"{untyped:,} of {failed:,} failed sign-ins carry no logon type, so a count of "
            "failures by type is a floor. " if bad else "")
         + "The unit is the sign-in event. " + _fi.NO_TIMES_NOTE),
        {"successful_rows": str(len(ok)), "failed_rows": str(len(bad)),
         "network_signin_hosts": str(len(net_hosts)), "failures_untyped": str(untyped),
         "failures": str(failed), **{f"logon_type_{k}": str(v) for k, v in sorted(types.items())}},
        base))
    return out


def _group_of(r: dict[str, str], h: Mapping[str, Any], base: str) -> _wg.GroupId:
    """The group a row names: by its number (or a name under that heading), else by its name column."""
    got = _wg.parse(_fi.value(r, h["group"]), base)
    if got.kind in ("number", "name"):
        return got
    by_name = _wg.named(_fi.value(r, h.get("group_name", "")))
    return by_name if by_name.kind == "name" else got


def _key(event: str) -> str:
    """An event name as a lowercase snake_case key part: ``UserGroupDeleted`` is ``user_group_deleted``.

    Every ``extra`` key the group change row writes is built from one, so a
    key is never a mixed-case run of letters that reads as a high-entropy
    string to a secret scanner. Anything that is not a letter or digit
    (``(not recorded)``) becomes one underscore.
    """
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", event)
    return re.sub(r"[^a-z0-9]+", "_", spaced.lower()).strip("_") or "unnamed"


class _Touched:
    """Events and machines a group's changes came to, by event."""

    def __init__(self) -> None:
        self.by_event: dict[str, list[Any]] = {}
        self.hosts: set[str] = set()

    def add(self, event: str, count: int, machine: str) -> None:
        n, hs = self.by_event.setdefault(event, [0, set()])
        self.by_event[event][0] = n + count
        if machine:
            hs.add(machine)
            self.hosts.add(machine)

    def events(self, event: str) -> int:
        return int(self.by_event.get(event, [0])[0])

    def machines(self, event: str) -> int:
        return len(self.by_event.get(event, [0, set()])[1])

    def total(self) -> int:
        return sum(int(v[0]) for v in self.by_event.values())

    def said(self) -> str:
        """``an account was added 3 times on 2 machines and removed ...``."""
        def span(ev: str) -> str:
            return f"{_times(self.events(ev))} on {_machines(self.machines(ev))}"
        text = f"an account was added {span(ADDED)} and removed {span(REMOVED)}"
        if self.events(DELETED):
            text += f"; the group was deleted {span(DELETED)}"
        return f"{text} ({_machines(len(self.hosts))} in all)"


def _times(n: int) -> str:
    return f"{n:,} time" + ("" if n == 1 else "s")


def _machines(n: int) -> str:
    return f"{n:,} machine" + ("" if n == 1 else "s")


def _carry(n: int) -> str:
    return "carries" if n == 1 else "carry"


def group_rows(rows: list[dict[str, str]], h: Mapping[str, Any], when: str, *,
               base: str = "auto", base_problem: str = "",
               ) -> tuple[list[CryptoAsset], list[coverage.Gap]]:
    """The group change row, and a gap when no row, or only some rows, name the group."""
    src = {"data_state": "identity", "protocol": "login", "source": NAME,
           "source_class": "private",
           "source_name": _fi.source_name("group change event", when), "collected_at": when}
    by_event: dict[str, tuple[int, set[str]]] = {}
    with_account = 0
    blank = unreadable = 0
    documented: dict[int, _Touched] = {}
    undocumented: dict[str | int, int] = {}
    undocumented_rows = undocumented_events = 0
    for r in rows:
        ev = _fi.value(r, h["event"]) or "(not recorded)"
        n, hosts = by_event.get(ev, (0, set()))
        m = _fi.machine(r, h)
        count = _table.count(_fi.value(r, h["count"]))
        by_event[ev] = (n + count, hosts | ({m} if m else set()))
        if _fi.value(r, h["account"]):
            with_account += 1
        got = _group_of(r, h, base)
        if got.kind == "none":
            blank += 1
        elif got.kind == "unreadable":
            unreadable += 1
        else:
            rid = got.rid if got.kind == "number" else _wg.number_of(got.text)
            if rid is not None and _wg.documented(rid):
                documented.setdefault(rid, _Touched()).add(ev, count, m)
            else:
                ident: str | int = got.text if rid is None else rid
                undocumented_rows += 1
                undocumented_events += count
                undocumented[ident] = undocumented.get(ident, 0) + count
    machines: set[str] = set().union(*(hs for _, hs in by_event.values()))
    seen = blank < len(rows) or unreadable > 0
    identified = len(rows) - blank - unreadable

    def part(ev: str, what: str) -> str:
        n, hs = by_event.get(ev, (0, set()))
        return f"{what} {n:,} times on {len(hs):,} machines"

    extra = {"hosts": str(len(machines)), "rows": str(len(rows)),
             "rows_with_account": str(with_account),
             "group_name_present": "yes" if seen else "no",
             "standard": NZISM_GROUP_LOGGING}
    # Two event names that read as one key are one count, never one overwriting the other.
    by_key: dict[str, tuple[int, set[str]]] = {}
    for ev, (n, hs) in by_event.items():
        k_n, k_hs = by_key.get(_key(ev), (0, set()))
        by_key[_key(ev)] = (k_n + n, k_hs | hs)
    for k, (n, hs) in by_key.items():
        extra[f"{k}_events"] = str(n)
        extra[f"{k}_hosts"] = str(len(hs))
    which = ""
    if seen:
        admin = documented.get(_wg.ADMINISTRATORS, _Touched())
        others = sorted((n for n in documented if n != _wg.ADMINISTRATORS),
                        key=lambda n: (-documented[n].total(), n))
        for n in [_wg.ADMINISTRATORS, *others]:
            t = documented.get(n, _Touched())
            extra[f"group_{n}_hosts"] = str(len(t.hosts))
            for ev in (ADDED, REMOVED, DELETED):
                extra[f"group_{n}_{_key(ev)}_events"] = str(t.events(ev))
                extra[f"group_{n}_{_key(ev)}_hosts"] = str(t.machines(ev))
        shown = sorted(undocumented, key=lambda i: (isinstance(i, str), str(i).casefold()
                                                    if isinstance(i, str) else i))
        extra.update({
            "groups_documented": ", ".join(
                f"{n} {_wg.documented(n)}" for n in sorted(documented)),
            "group_rows_documented": str(identified - undocumented_rows),
            "group_rows_undocumented": str(undocumented_rows),
            "group_events_undocumented": str(undocumented_events),
            "groups_undocumented": ", ".join(str(i) for i in shown),
            "group_rows_unidentified": str(blank), "group_rows_unreadable": str(unreadable),
            "group_number_base": base})
        which = (f"Administrators ({_wg.ADMINISTRATORS}): {admin.said()}. " if admin.total() else
                 f"No row names the Administrators group ({_wg.ADMINISTRATORS}) among those "
                 "that identify a group. ")
        if others:
            which += ("Other groups Microsoft documents a name for: "
                      + "; ".join(f"{_wg.documented(n)} ({n}): {documented[n].said()}"
                                  for n in others) + ". ")
        if undocumented_rows:
            listed = ", ".join(str(i) for i in shown[:12])
            more = f" and {len(shown) - 12:,} more" if len(shown) > 12 else ""
            which += (f"{undocumented_rows:,} row{'' if undocumented_rows == 1 else 's'} "
                      f"({undocumented_events:,} events) name a group with no documented name, "
                      f"kept as written: {listed}{more}. ")
        if blank or unreadable:
            gaps_said = []
            if blank:
                gaps_said.append(f"{blank:,} of {len(rows):,} rows name no group")
            if unreadable:
                gaps_said.append(
                    (f"{unreadable:,} more" if blank else f"{unreadable:,} of {len(rows):,} rows")
                    + f" {_carry(unreadable)} a number that is not read without guessing whether "
                    "it is hexadecimal or decimal (settings: group_number_base says)")
            which += "; ".join(gaps_said) + ", so the counts above are a floor. "
        which += ("A number is named only as Microsoft lists it (its list of well-known "
                  "security identifiers). The export carries no domain identifier, so a number "
                  "does not show whether the group is the machine's own or the domain's, and a "
                  "number that list gives no name for stays a number. ")
    if base_problem:
        which += (f"settings: group_number_base '{base_problem}' is not hex, decimal or auto, "
                  "so auto was used. ")
    row = _row(
        "Local group membership changes", roles.signin_events_groups(len(machines)),
        [f"local-group-changes:{len(machines)}"], len(machines),
        (f"Local group membership changed on {len(machines):,} machines: "
         f"{part(ADDED, 'an account was added')}; {part(REMOVED, 'an account was removed')}; "
         f"and {part(DELETED, 'a group was deleted')}. {with_account:,} of {len(rows):,} rows "
         "identify the account. "
         + ("" if seen else "No row names the group, so whether a change granted or removed "
                            "administrative rights cannot be said. ")
         + which
         + f"Recording these events is the logging {NZISM_GROUP_LOGGING} asks for (user and "
           "group additions, deletions and changes to permissions); whether anyone reviews them "
           "is not in the export. " + _fi.NO_TIMES_NOTE),
        extra, src)
    gaps: list[coverage.Gap] = []
    if not seen:
        gaps.append(_no_group_named_gap(len(machines)))
    elif blank or unreadable:
        gaps.append(_some_groups_unnamed_gap(blank, unreadable, len(rows), len(machines)))
    return [row], gaps


def read(logons: Path | None, failures: Path | None = None, group_changes: Path | None = None,
         *, headings: Mapping[str, Mapping[str, Any]] | None = None,
         group_number_base: object = None,
         ) -> tuple[list[CryptoAsset], list[coverage.Gap]]:
    """The rows and gaps for the three exports; each one named and not read is a gap of its own."""
    heads = headings or HEADINGS
    out: list[CryptoAsset] = []
    gaps: list[coverage.Gap] = []
    ok = _table.read_checked(logons, READS["logons"], heads["logons"])
    bad = _table.read_checked(failures, READS["failures"], heads["failures"])
    if ok.rows or bad.rows:
        dated = logons if ok.rows else failures
        when = (file_mtime_date(dated) if dated else None) or ""
        out += signin_rows(ok.rows, bad.rows, heads, when)
        gaps += ok.gaps() + bad.gaps()
    else:
        gaps.append(_no_signins_gap("; ".join(r.problem for r in (ok, bad) if r.problem)))
    grp = _table.read_checked(group_changes, READS["group_changes"], heads["group_changes"])
    if grp.rows and group_changes is not None:
        base, problem = _wg.base_setting(group_number_base)
        rows, g = group_rows(grp.rows, heads["group_changes"],
                             file_mtime_date(group_changes) or "",
                             base=base, base_problem=problem)
        out += rows
        gaps += g + grp.gaps()
    else:
        gaps.append(_no_groups_gap(grp.problem))
    return out, gaps


def step(ctx: Context) -> StepResult:
    """The plug-in's step: the exports' rows, and a gap for each part not read."""
    assets, gaps = read(ctx.input, _entra.newest(ctx, "failures"),
                        _entra.newest(ctx, "group_changes"),
                        headings=_fi.headings(ctx, HEADINGS),
                        group_number_base=(ctx.settings or {}).get("group_number_base"))
    return StepResult(records=assets, gaps=gaps)


#: The declaration. It names no default input: with none given, the step still
#: runs and records what is missing in its own gaps.
PLUGIN = Plugin(name=NAME, kind="general", step=step,
                title="CrowdStrike Falcon sign-ins and group changes, per machine",
                gap_prefix=False)
