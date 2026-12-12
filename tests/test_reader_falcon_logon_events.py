"""The CrowdStrike Falcon sign-in and group change event reader in takestock's readers library.

Each export is composed in its test under the reader's default headings (the
sensor's field names, and ``_count``), with made-up machine names, sensor IDs
and account names. Nothing here was captured from a real export.
"""

from __future__ import annotations

import os
from pathlib import Path

from entra_helpers import by_name, ctx, write

from takestock import coverage
from takestock.readers import falcon_logon_events as reader
from takestock.readers import library

SIGNIN = ("aid", "ComputerName", "UserName", "LogonType", "_count")
GROUPS = ("#event_simpleName", "aid", "ComputerName", "UserRid", "GroupRid", "_count")


def _export(path: Path, columns: tuple[str, ...], rows: list[dict]) -> Path:
    path = write(path, columns, rows)
    os.utime(path, (1_900_000_000, 1_900_000_000))  # 2030-03-17
    return path


def _s(machine: str, user: str, logon: str, n: int) -> dict:
    return {"aid": f"aid-{machine}", "ComputerName": machine, "UserName": user,
            "LogonType": logon, "_count": str(n)}


def _g(event: str, machine: str, group: str = "", n: int = 1) -> dict:
    return {"#event_simpleName": event, "aid": f"aid-{machine}", "ComputerName": machine,
            "UserRid": "rid-1", "GroupRid": group, "_count": str(n)}


def _run(tmp_path: Path, ok: list[dict] | None, bad: list[dict] | None = None,
         groups: list[dict] | None = None):
    settings: dict = {}
    if bad is not None:
        settings["failures"] = str(_export(tmp_path / "f.csv", SIGNIN, bad))
    if groups is not None:
        settings["group_changes"] = str(_export(tmp_path / "g.csv", GROUPS, groups))
    path = _export(tmp_path / "s.csv", SIGNIN, ok) if ok is not None else None
    return reader.step(ctx(reader.PLUGIN, path, settings))


def test_the_reader_is_in_the_library():
    assert library()["falcon_logon_events"] is reader.PLUGIN
    assert reader.PLUGIN.kind == "general" and reader.PLUGIN.input == ""


def test_nothing_named_gives_two_gaps_in_order():
    out = reader.step(ctx(reader.PLUGIN, None))
    assert out.records == []
    assert [coverage.kind_of(g) for g in out.gaps] == [coverage.NOT_COLLECTED] * 2
    assert "sign-in events" in str(out.gaps[0]) and "group membership" in str(out.gaps[1])
    assert all(coverage.impact_kind_of(g) == coverage.NARROWS_CONFIDENCE for g in out.gaps)


def test_sign_in_rows(tmp_path):
    out = _run(tmp_path,
               [_s("alpha", "alice", "10", 4), _s("ALPHA", "Bob", "RemoteInteractive", 2),
                _s("bravo", "alice", "2", 9), _s("charlie", "carol", "3", 1),
                _s("delta", "dave", "8", 1)],
               [_s("echo", "erin", "8", 3), _s("alpha", "alice", "", 5),
                _s("bravo", "bob", "2", 1)])
    rows = by_name(out.records)
    ri = rows["Machines accepting remote interactive sign-ins"]
    assert ri.verdict == "n/a" and ri.flags == ["remote-interactive-hosts:1"]
    assert ri.extra == {"hosts": "1", "accounts": "2", "events": "6",
                        "hosts_with_any_signin": "4"}
    ct = rows["Machines receiving cleartext sign-ins"]
    assert ct.flags == ["cleartext-logon-receivers:2"]
    assert ct.extra == {"receivers": "2", "succeeded": "1", "failed": "3",
                        "receiving_hosts": "delta, echo"}
    assert "delta, echo" in ct.notes
    scope = rows["Sign-in event scope"]
    assert scope.extra["network_signin_hosts"] == "1"
    assert scope.extra["failures_untyped"] == "5" and scope.extra["failures"] == "9"
    assert scope.extra["logon_type_10"] == "4"
    assert scope.extra["logon_type_RemoteInteractive"] == "2"
    assert all(r.verdict == "n/a" and r.data_state == "identity" for r in out.records)
    # No group export named: its own gap, and no other.
    assert len(out.gaps) == 1 and "group membership" in str(out.gaps[0])


def test_the_cleartext_row_is_written_at_zero(tmp_path):
    out = _run(tmp_path, [_s("alpha", "alice", "2", 1)])
    ct = by_name(out.records)["Machines receiving cleartext sign-ins"]
    assert ct.flags == ["cleartext-logon-receivers:0"]
    assert "receiving_hosts" not in ct.extra and ct.extra["receivers"] == "0"


def test_group_changes_without_the_group_raise_a_low_fidelity_gap(tmp_path):
    out = _run(tmp_path, [_s("alpha", "alice", "2", 1)], None, [
        _g("UserAccountAddedToGroup", "alpha", n=2), _g("UserAccountAddedToGroup", "bravo"),
        _g("UserAccountRemovedFromGroup", "alpha"), _g("UserGroupDeleted", "charlie", n=3)])
    row = by_name(out.records)["Local group membership changes"]
    assert row.flags == ["local-group-changes:3"]
    assert row.extra["user_account_added_to_group_events"] == "3"
    assert row.extra["user_account_added_to_group_hosts"] == "2"
    assert row.extra["group_name_present"] == "no"
    assert row.extra["standard"] == "NZISM v3.9 16.6.10.C.02"
    assert row.extra["rows_with_account"] == "4"
    assert len(out.gaps) == 1
    assert coverage.kind_of(out.gaps[0]) == coverage.EXTENT_UNKNOWN
    assert coverage.nature_of(out.gaps[0]) == coverage.LOW_FIDELITY


def test_a_named_group_leaves_no_gap(tmp_path):
    out = _run(tmp_path, [_s("alpha", "alice", "2", 1)], None,
               [_g("UserAccountAddedToGroup", "alpha", group="g-1")])
    assert out.gaps == []
    assert by_name(out.records)["Local group membership changes"].extra[
        "group_name_present"] == "yes"


def test_a_machine_without_a_name_is_counted_by_sensor_id(tmp_path):
    rows = [{**_s("alpha", "alice", "10", 1), "ComputerName": ""},
            {**_s("bravo", "bob", "10", 1), "ComputerName": ""}]
    out = _run(tmp_path, rows)
    ri = by_name(out.records)["Machines accepting remote interactive sign-ins"]
    assert ri.extra["hosts"] == "2"


# --- Which group changed -------------------------------------------------------------------

GROUPS_NAMED = GROUPS + ("GroupName",)
ADD, REM, DEL = ("UserAccountAddedToGroup", "UserAccountRemovedFromGroup", "UserGroupDeleted")
ADD_K, REM_K, DEL_K = ("user_account_added_to_group", "user_account_removed_from_group",
                       "user_group_deleted")


def _gn(event: str, machine: str, rid: str = "", name: str = "", n: int = 1) -> dict:
    return {**_g(event, machine, group=rid, n=n), "GroupName": name}


def _groups_row(tmp_path: Path, rows: list[dict], settings: dict | None = None,
                columns: tuple[str, ...] = GROUPS_NAMED):
    path = _export(tmp_path / "g.csv", columns, rows)
    out = reader.step(ctx(reader.PLUGIN, None, {"group_changes": str(path), **(settings or {})}))
    # The sign-in export is not named here, so its own gap is set aside.
    out.gaps[:] = [g for g in out.gaps if "sign-in events" not in str(g)]
    return by_name(out.records)["Local group membership changes"], out


def test_group_numbers_are_read_as_the_sensor_writes_them():
    from takestock.readers import _windows_groups as wg
    ok = wg.parse
    assert (ok("00000220").kind, ok("00000220").rid) == ("number", 544)
    assert ok("0000022b").rid == 555 and ok(" 0x220 ").rid == 544
    assert ok("").kind == "none" and ok("  ").kind == "none"
    # An eight-digit value is hexadecimal; a shorter run of digits could be either, so it is not read.
    assert ok("544").kind == "unreadable" and ok("220").kind == "unreadable"
    assert ok("2AF").kind == "unreadable" and ok("Cafe").kind == "unreadable"
    # Unless the export's base is said.
    assert ok("544", "decimal").rid == 544 and ok("220", "hex").rid == 544
    assert ok("00000544", "decimal").rid == 544 and ok("00000544").rid == 0x544
    assert ok("2AF", "decimal").kind == "unreadable"
    assert ok("0xZZ").kind == "unreadable"
    # Anything with a character that is not a hexadecimal digit is a name.
    for base in ("auto", "hex", "decimal"):
        assert (ok("Administrators", base).kind, ok("Administrators", base).text) == (
            "name", "Administrators")
    assert ok("BUILTIN\\Remote Desktop Users").text == "Remote Desktop Users"


def test_only_documented_numbers_have_names():
    from takestock.readers import _windows_groups as wg
    assert wg.documented(544) == "Administrators" and wg.documented(0x22B) == "Remote Desktop Users"
    assert wg.documented(512) == "Domain Admins" and wg.documented(553) == "RAS and IAS Servers"
    # Accounts, undocumented numbers and numbers outside the lists stay numbers.
    for n in (0, 500, 501, 502, 503, 530, 563, 1000, 1001, 4294967295):
        assert wg.documented(n) is None
    assert wg.number_of("administrators") == 544 and wg.number_of("Domain Admins") == 512
    assert wg.number_of("Finance Staff") is None
    assert len({n for n, _, _f in wg.TABLE}) == len(wg.TABLE)
    assert len({m.casefold() for _, m, _f in wg.TABLE}) == len(wg.TABLE)
    assert wg.SOURCE.startswith("https://learn.microsoft.com/")


def test_the_row_says_which_groups_changed(tmp_path):
    row, out = _groups_row(tmp_path, [
        _gn(ADD, "alpha", "00000220", n=2), _gn(ADD, "bravo", "00000220"),
        _gn(REM, "alpha", "00000220", n=4), _gn(REM, "charlie", "00000220"),
        _gn(ADD, "alpha", "00000223", n=3), _gn(ADD, "delta", "00000223"),
        _gn(DEL, "echo", "00000220"),
        _gn(ADD, "alpha", "000003F1", n=5), _gn(REM, "bravo", "000003F2"),
    ])
    x = row.extra
    assert x[f"group_544_{ADD_K}_events"] == "3"
    assert x[f"group_544_{ADD_K}_hosts"] == "2"
    assert x[f"group_544_{REM_K}_events"] == "5"
    assert x[f"group_544_{REM_K}_hosts"] == "2"
    assert x[f"group_544_{DEL_K}_events"] == "1"
    assert x["group_544_hosts"] == "4"
    assert x[f"group_547_{ADD_K}_events"] == "4"
    assert x["group_547_hosts"] == "2"
    assert x["groups_documented"] == "544 Administrators, 547 Power Users"
    assert x["group_rows_documented"] == "7" and x["group_rows_undocumented"] == "2"
    assert x["group_events_undocumented"] == "6" and x["groups_undocumented"] == "1009, 1010"
    assert x["group_rows_unidentified"] == "0" and x["group_rows_unreadable"] == "0"
    assert x["group_name_present"] == "yes" and x["group_number_base"] == "auto"
    assert "Administrators (544): an account was added 3 times on 2 machines" in row.notes
    assert "removed 5 times on 2 machines" in row.notes
    assert "Power Users (547)" in row.notes
    assert "2 rows" in row.notes and "no documented name" in row.notes
    assert "1009" in row.notes
    # What a number does and does not show.
    assert "machine's own or the domain's" in row.notes
    assert out.gaps == []


def test_administrators_is_stated_when_no_row_names_it(tmp_path):
    row, _ = _groups_row(tmp_path, [_gn(ADD, "alpha", "00000221")])
    assert row.extra["group_544_hosts"] == "0"
    assert row.extra[f"group_544_{ADD_K}_events"] == "0"
    assert "No row names the Administrators group (544)" in row.notes


def test_a_group_name_is_read_where_the_export_carries_one(tmp_path):
    row, out = _groups_row(tmp_path, [
        _gn(ADD, "alpha", name="Administrators"), _gn(ADD, "bravo", name="administrators"),
        _gn(REM, "alpha", name="BUILTIN\\Remote Desktop Users"),
        _gn(ADD, "alpha", name="Finance Staff", n=2),
        # The number wins where both are given.
        _gn(ADD, "charlie", "00000220", name="Finance Staff")])
    x = row.extra
    assert x[f"group_544_{ADD_K}_events"] == "3"
    assert x[f"group_544_{ADD_K}_hosts"] == "3"
    assert x[f"group_555_{REM_K}_events"] == "1"
    assert x["group_rows_undocumented"] == "1" and x["groups_undocumented"] == "Finance Staff"
    assert out.gaps == []


def test_a_name_under_the_group_heading_is_still_a_name(tmp_path):
    row, _ = _groups_row(tmp_path, [_g(ADD, "alpha", group="Administrators")],
                         columns=GROUPS)
    assert row.extra["group_544_hosts"] == "1"


def test_some_rows_naming_no_group_is_said_and_gapped(tmp_path):
    row, out = _groups_row(tmp_path, [
        _gn(ADD, "alpha", "00000220"), _gn(ADD, "bravo"), _gn(REM, "charlie", n=3),
        _gn(ADD, "delta", "544")])
    assert row.extra["group_rows_unidentified"] == "2"
    assert row.extra["group_rows_unreadable"] == "1"
    assert row.extra["group_rows_documented"] == "1"
    assert "2 of 4 rows name no group" in row.notes
    assert "1 more carries a number" in row.notes
    assert len(out.gaps) == 1
    assert coverage.kind_of(out.gaps[0]) == coverage.EXTENT_UNKNOWN
    assert coverage.nature_of(out.gaps[0]) == coverage.LOW_FIDELITY
    assert "3 of 4 rows" in str(out.gaps[0]) and "2 name no group" in str(out.gaps[0])


def test_a_number_of_a_stated_base_is_read(tmp_path):
    rows = [_gn(ADD, "alpha", "544"), _gn(ADD, "bravo", "545")]
    row, out = _groups_row(tmp_path, rows, {"group_number_base": "decimal"})
    assert row.extra["groups_documented"] == "544 Administrators, 545 Users"
    assert row.extra["group_number_base"] == "decimal" and out.gaps == []
    hexed, _ = _groups_row(tmp_path, [_gn(ADD, "alpha", "220")], {"group_number_base": "Hex"})
    assert hexed.extra["group_544_hosts"] == "1"
    odd, _ = _groups_row(tmp_path, rows, {"group_number_base": "octal"})
    assert odd.extra["group_number_base"] == "auto"
    assert "octal" in odd.notes and "auto" in odd.notes


def test_an_export_without_the_group_reads_as_it_did(tmp_path):
    rows = [_g(ADD, "alpha", n=2), _g(ADD, "bravo"), _g(REM, "alpha"), _g(DEL, "charlie", n=3)]
    row, out = _groups_row(tmp_path, rows, columns=GROUPS)
    assert row.name == "Local group membership changes"
    assert row.flags == ["local-group-changes:3"] and row.verdict == "n/a"
    assert row.role == ("Computers where membership of local groups, where administrator rights "
                        "are granted, changed: 3")
    assert row.hosts_count == 3
    assert set(row.extra) == {
        "hosts", "rows", "rows_with_account", "group_name_present", "standard",
        f"{ADD_K}_events", f"{REM_K}_events", f"{DEL_K}_events",
        f"{ADD_K}_hosts", f"{REM_K}_hosts", f"{DEL_K}_hosts"}
    assert row.extra["group_name_present"] == "no"
    assert "No row names the group" in row.notes and "Administrators" not in row.notes
    assert "machine's own" not in row.notes
    assert len(out.gaps) == 1 and "names no group" in str(out.gaps[0])


def test_extra_keys_are_lowercase_snake_case():
    assert reader._key("UserAccountAddedToGroup") == "user_account_added_to_group"
    assert reader._key("UserGroupDeleted") == "user_group_deleted"
    assert reader._key("SIDHistoryAdded") == "sid_history_added"
    assert reader._key("(not recorded)") == "not_recorded"
    assert reader._key("") == "unnamed"


def test_no_group_change_key_has_a_capital_and_distinct_events_stay_apart(tmp_path):
    rows = [_gn(ADD, "alpha", "00000220", n=2), _gn(REM, "bravo", "00000223"),
            _gn("Odd Event", "alpha", "00000220"), _gn("odd_event", "bravo", "00000220", n=4),
            _gn("", "alpha", "00000220")]
    row, _ = _groups_row(tmp_path, rows)
    assert all(k == k.lower() for k in row.extra), sorted(row.extra)
    # Two spellings of one event are one count, not one overwriting the other.
    assert row.extra["odd_event_events"] == "5" and row.extra["odd_event_hosts"] == "2"
    assert row.extra["not_recorded_events"] == "1"
    assert row.extra["group_544_user_account_added_to_group_events"] == "2"
    assert row.extra["group_547_user_account_removed_from_group_events"] == "1"
