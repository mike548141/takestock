"""Stated lifecycle states: what a person says about an item, and what the sources then show."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import cmdbfake
import pytest
from openpyxl import load_workbook

from takestock import cmdb, cmdb_export

# The fixture's server and laptop, by their host type rather than by name.
SERVER = next(r["host"] for r in cmdbfake.ROWS if r["extra"].get("host_type") == "Server")
LAPTOP = next(r["host"] for r in cmdbfake.ROWS if r["extra"].get("host_type") == "Laptop")
SHORT = SERVER.split(".", 1)[0]

RETIRED = {"names": [SHORT], "status": "retired", "status_since": "2030-01-10",
           "status_note": "Decommissioned at the end of its lease.",
           "stated_by": "Example Widgets operations"}


def _item(register: dict, name: str) -> dict:
    return next(i for i in register["items"] if i["name"] == name)


def _register(tmp_path: Path, *entries: dict) -> dict:
    obs = cmdbfake.write_observation(tmp_path / "observations")
    return cmdb.build_register(obs, states=list(entries))


def test_a_stated_state_replaces_the_one_the_build_sets(tmp_path):
    register = _register(tmp_path, RETIRED)
    item = _item(register, SERVER)
    assert item["lifecycle_state"] == "retired"
    assert item["lifecycle_since"] == "2030-01-10"
    assert item["lifecycle_stated_by"] == "Example Widgets operations"
    assert item["lifecycle_note"] == "Decommissioned at the end of its lease."
    cell = item["attributes"]["lifecycle_state"]
    assert cell["value"] == "retired"
    assert cell["evidence_strength"] == "declared"
    assert cell["basis"] == "decided"
    assert cell["valid_at"] == "2030-01-10"
    assert cell["asserted_by"] == "Example Widgets operations"
    assert cell["note"] == "Decommissioned at the end of its lease."
    other = _item(register, LAPTOP)
    assert other["lifecycle_state"] == "discovered"
    assert other["lifecycle_stated_by"] == ""
    fact = next(f for f in register["facts"]
                if f["key"] == item["key"] and f["attribute"] == "lifecycle_state")
    assert fact["actor_kind"] == "person"
    assert register["register"]["items_by_lifecycle_state"]["retired"] == 1


def test_a_source_dated_after_a_retirement_is_noisy(tmp_path):
    register = _register(tmp_path, RETIRED)
    [change] = [c for c in register["state_changes"] if c["kind"] == "seen-while-retiring"]
    assert change["noisy"] is True
    assert change["name"] == SERVER
    assert change["seen"] == cmdbfake.DAY
    assert "Example endpoint agent" in change["sources"]
    assert "Example Widgets operations" not in change["sources"]
    assert cmdb.state_change_lines(register)[0].startswith(f"warning: {SERVER}")


def test_sources_dated_before_the_state_stay_quiet(tmp_path):
    later = {**RETIRED, "status_since": "2030-02-01"}
    register = _register(tmp_path, later)
    assert _item(register, SERVER)["lifecycle_state"] == "retired"
    assert register["state_changes"] == []


def test_a_planned_item_seen_is_the_expected_change(tmp_path):
    planned = {"names": [LAPTOP], "status": "planned",
               "stated_by": "Example Widgets service desk"}
    register = _register(tmp_path, planned)
    [change] = register["state_changes"]
    assert change["kind"] == "planned-now-seen"
    assert change["noisy"] is False
    assert cmdb.state_change_lines(register) == ["note: " + change["message"]]


def test_a_name_no_item_carries_is_listed_quietly(tmp_path):
    gone = {**RETIRED, "names": [SHORT, "press-07.example.test"]}
    register = _register(tmp_path, gone)
    [missing] = [c for c in register["state_changes"] if c["kind"] == "not-in-register"]
    assert missing["name"] == "press-07.example.test"
    assert missing["noisy"] is False


def test_a_dotted_name_matches_only_in_full(tmp_path):
    register = _register(tmp_path, {**RETIRED, "names": [SHORT + ".example.net"]})
    assert _item(register, SERVER)["lifecycle_state"] == "discovered"
    assert [c["kind"] for c in register["state_changes"]] == ["not-in-register"]


def test_a_live_statement_is_recorded_and_checked_against_nothing(tmp_path):
    live = {"names": [SHORT], "status": "live", "stated_by": "Example Widgets operations"}
    register = _register(tmp_path, live)
    item = _item(register, SERVER)
    assert item["lifecycle_state"] == "live"
    assert item["attributes"]["lifecycle_state"]["valid_at"] == register["register"]["recorded_at"]
    assert register["state_changes"] == []


@pytest.mark.parametrize(("entry", "message"), [
    ({**RETIRED, "status": "discovered"}, "is not one of"),
    ({**RETIRED, "status_since": ""}, "needs `status_since:`"),
    ({**RETIRED, "status_since": "10/01/2030"}, "YYYY-MM-DD"),
    ({**RETIRED, "stated_by": " "}, "`stated_by:`"),
    ({**RETIRED, "names": []}, "`names:`"),
    ({**RETIRED, "owner": "someone"}, "does not take owner"),
])
def test_a_malformed_statement_is_refused(entry, message):
    with pytest.raises(ValueError, match=message):
        cmdb.read_states([entry])


def test_the_profile_names_a_file_of_states(tmp_path):
    (tmp_path / "targets").mkdir()
    states = tmp_path / "targets" / "example.cmdb-states.yaml"
    states.write_text(
        f"- names: [{SHORT}]\n"
        "  status: retired\n"
        "  status_since: 2030-01-10\n"
        "  status_note: Decommissioned.\n"
        "  stated_by: Example Widgets operations\n")
    options = cmdb.profile_options({"_path": str(tmp_path / "targets" / "example.yaml"),
                                    "cmdb": {"states": "example.cmdb-states.yaml"}})
    [stated] = options.states
    assert stated.status_since == "2030-01-10"
    assert stated.artefact == "example.cmdb-states.yaml"
    assert stated.artefact_digest.startswith("sha256:")
    obs = cmdbfake.write_observation(tmp_path / "observations")
    register = cmdb.build_register(obs, **options.build_kwargs())
    cell = _item(register, SERVER)["attributes"]["lifecycle_state"]
    assert cell["source_artefact"] == "example.cmdb-states.yaml"


def test_the_profile_refuses_a_bad_statement():
    with pytest.raises(ValueError, match="cmdb.states: stated state 1"):
        cmdb.profile_options({"cmdb": {"states": [{**RETIRED, "status": "gone"}]}})


def test_the_exports_carry_the_date_who_and_why(tmp_path):
    register = _register(tmp_path, RETIRED)
    out = tmp_path / "out"
    cmdb_export.write_all(register, out, jira_assets=True)
    with (out / "csv" / "server.csv").open() as f:
        rows = {r["name"]: r for r in csv.DictReader(f)}
    row = rows[SERVER]
    assert (row["lifecycle_state"], row["lifecycle_since"], row["lifecycle_stated_by"],
            row["lifecycle_note"]) == ("retired", "2030-01-10", "Example Widgets operations",
                                       "Decommissioned at the end of its lease.")
    sheet = load_workbook(out / "cmdb.xlsx")["Server"]
    header = [c.value for c in next(sheet.iter_rows(max_row=1))]
    assert header[:len(cmdb_export._ITEM_FIXED)] == cmdb_export._ITEM_FIXED
    others = []
    for path in (out / "csv").glob("*.csv"):
        with path.open() as f:
            others += [r for r in csv.DictReader(f)
                       if "lifecycle_since" in r and r["name"] != SERVER]
    assert others and all(r["lifecycle_since"] == r["lifecycle_stated_by"]
                          == r["lifecycle_note"] == "[not collected]" for r in others)
    data = json.loads((out / "jira-assets" / "data.json").read_text())
    record = next(r for r in data["data"]["server"] if r["register_name"] == SERVER)
    assert record["register_lifecycle_state"] == "retired"
    assert record["register_lifecycle_since"] == "2030-01-10"
    assert record["register_lifecycle_stated_by"] == "Example Widgets operations"
    assert record["register_lifecycle_note"].startswith("Decommissioned")
    mapping = json.loads((out / "jira-assets" / "schema-and-mapping.json").read_text())
    server = next(t for t in mapping["schema"]["objectSchema"]["objectTypes"]
                  if t["name"] == "Server")
    names = [a["name"] for a in server["attributes"]]
    assert names[:5] == ["Register key", "Name", "Lifecycle state", "Lifecycle since",
                         "Lifecycle stated by"]
