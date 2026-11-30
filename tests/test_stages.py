"""The executive part and the engineer's orientation of a staged report (`takestock.stages`)."""

from __future__ import annotations

import dataclasses
import json

from takestock import binding, coverage, flows, lenses, sge
from takestock import stages as st
from takestock.model import CryptoAsset
from takestock.remediation import TrackTables

TRACKS = TrackTables(label={"now": "Now", "soon": "Soon", "later": "Later"},
                     order={"now": 0, "soon": 1, "later": 2}, out_of_cycle={"now"})
META = {"org": "Example Org", "timestamp": "2030-05-04T0405Z", "tool": "takestock",
        "complete": True, "degraded": False}


def _a(**kw: object) -> CryptoAsset:
    base: dict = dict(name="svc.example.test", host="svc.example.test", ip="192.0.2.10",
                      data_state="in-transit", verdict="unknown", flags=[], source="tls_scan")
    base.update(kw)
    return CryptoAsset(**base)


def _summary(assets: list[CryptoAsset], **extra: object) -> dict:
    by_verdict: dict[str, int] = {}
    for a in assets:
        by_verdict[a.verdict] = by_verdict.get(a.verdict, 0) + 1
    return {"by_verdict": by_verdict, "gaps": [], "gap_kinds": [], **extra}


# ── the rule that the executive part names no asset ────────────────────────

def test_the_executive_part_names_no_asset() -> None:
    assets = [
        _a(name="alpha.example.test", host="alpha.example.test", ip="192.0.2.21",
           verdict="weak", flags=["plaintext:ftp"], disposition="soon",
           disposition_basis="proposed"),
        _a(name="beta.example.test", host="beta.example.test", ip="198.51.100.7",
           verdict="strong"),
    ]
    payload = json.dumps(st.executive(assets, _summary(assets), META, tracks=TRACKS))
    for a in assets:
        for value in (a.name, a.host, a.ip):
            assert value not in payload


def test_the_executive_part_has_every_key_in_order() -> None:
    out = st.executive([_a()], _summary([_a()]), META)
    assert list(out) == [
        "org", "observed", "observed_human", "reread", "tool", "title", "subtitle",
        "lenses", "warnings", "posture", "depth", "missing_encryption",
        "migration_horizon", "work", "decisions", "not_measured", "estate", "trend",
        "programme", "information_sharing"]
    assert out["observed_human"] == "4 May 2030"
    assert out["title"] == st.WORDING.title
    assert out["programme"] == {} and out["estate"] == {} and out["information_sharing"] == {}


def test_the_posture_counts_graded_weak_and_ungraded() -> None:
    assets = [_a(verdict="weak"), _a(verdict="strong"), _a(verdict="pqc"),
              _a(verdict="unknown"), _a(verdict="n/a")]
    p = st.executive(assets, _summary(assets), META)["posture"]
    assert (p["total"], p["graded"], p["weak"], p["ungraded"]) == (5, 3, 1, 1)
    assert p["graded_share"] == 0.6 and p["weak_share_of_graded"] == 0.333
    assert p["by_verdict"]["unknown"]["label"] == st.WORDING.verdict_labels["unknown"]


def test_the_warnings_reach_the_executive_part() -> None:
    meta = dict(META, complete=False, degraded=True, failed_collectors=["ssh_audit"],
                carried_scan={"measured": ["2030-05-01"]})
    w = st.executive([_a()], _summary([_a()]), meta)["warnings"]
    assert w["degraded"] and not w["complete"] and w["active_scan"]
    assert w["scans_measured"] == ["2030-05-01"]
    assert w["failed_collectors"] == ["ssh_audit"]


def test_the_lens_rows_follow_the_callers_rules_and_words() -> None:
    words = lenses.Wording(labels={lenses.ENCRYPTION: "Ciphers"})
    rules = lenses.RULES.with_sources(endpoint=("own_reader",))
    assets = [_a(verdict="weak"), _a(data_state="discovery", source="own_reader")]
    out = st.executive(assets, _summary(assets), META,
                       wording=st.Wording(lens_wording=words), lens_rules=rules)
    assert out["lenses"] == lenses.summarise(assets, rules, words)
    assert out["lenses"][0]["label"] == "Ciphers"
    endpoint = {r["domain"]: r for r in out["lenses"]}[lenses.ENDPOINT]
    plain = {r["domain"]: r for r in lenses.summarise(assets)}[lenses.ENDPOINT]
    assert (endpoint["facts"], plain["facts"]) == (1, 0)


def test_a_declared_programme_is_carried_as_given() -> None:
    block = {"declared": True, "waves": {"rows": [{"wave": 1}]}}
    out = st.executive([_a()], _summary([_a()]), META, programme=block)
    assert out["programme"] == block


# ── units of work ──────────────────────────────────────────────────────────

def test_a_shared_effort_group_is_one_unit_of_work() -> None:
    assets = [_a(disposition="soon", effort_group="g1", effort="M") for _ in range(4)]
    assets.append(_a(disposition="soon", effort="S"))
    (row,) = st.work_units(assets, TRACKS)
    assert (row["findings"], row["units"], row["shared_units"], row["ungrouped"]) == (5, 2, 1, 1)
    assert row["effort"] == {"S": 1, "M": 1}


def test_an_asset_with_no_disposition_is_not_given_a_track() -> None:
    assert st.work_units([_a(verdict="weak")], TRACKS) == []


def test_tracks_come_in_the_tables_order_and_an_unknown_one_keeps_its_slug() -> None:
    assets = [_a(disposition="later"), _a(disposition="new-track"), _a(disposition="now")]
    rows = st.work_units(assets, TRACKS)
    assert [r["track"] for r in rows] == ["now", "later", "new-track"]
    assert rows[-1]["label"] == "new-track"
    assert rows[0]["act_out_of_cycle"] and not rows[1]["act_out_of_cycle"]


def test_the_earliest_deadline_and_the_bases_are_counted() -> None:
    assets = [_a(disposition="soon", disposition_basis="decided", pqc_deadline="2031-01-01"),
              _a(disposition="soon", disposition_basis="proposed", pqc_deadline="2030-06-30")]
    (row,) = st.work_units(assets, TRACKS)
    assert (row["decided"], row["proposed"], row["deadline"]) == (1, 1, "2030-06-30")


# ── missing encryption ─────────────────────────────────────────────────────

def test_clear_text_and_unverified_are_never_added_together() -> None:
    assets = [_a(flags=["plaintext:ftp", "cleartext-exposure:credentials"]),
              _a(flags=["plaintext:ftp"]), _a(flags=["unverified-encryption:smtp"]),
              _a(flags=["no-encrypted-alternative:legacy"])]
    m = st.missing_encryption(assets)
    assert (m["measured"], m["unverified"], m["no_alternative"]) == (2, 1, 1)
    assert m["measured_by_protocol"] == {"ftp": 2}
    assert m["exposes"] == {"credentials": 1}


# ── decisions ──────────────────────────────────────────────────────────────

def test_a_proposed_track_is_owed_and_a_decided_one_is_not() -> None:
    assets = [_a(disposition="later", disposition_basis="proposed"),
              _a(disposition="soon", disposition_basis="proposed"),
              _a(disposition="soon", disposition_basis="decided")]
    owed = st.decisions_owed(assets, _summary(assets), META, tracks=TRACKS)
    assert [d["kind"] for d in owed] == [st.DECISION_RATIFY]
    assert owed[0]["count"] == 2
    assert list(owed[0]["by_track"].items()) == [("Soon", 1), ("Later", 1)]


def test_out_of_cycle_and_incomplete_are_their_own_asks() -> None:
    assets = [_a(disposition="now", disposition_basis="decided")]
    summary = _summary(assets, gaps=["first input missing", "second input missing"])
    owed = st.decisions_owed(assets, summary, dict(META, complete=False), tracks=TRACKS)
    assert [d["kind"] for d in owed] == [st.DECISION_OUT_OF_CYCLE, st.DECISION_INCOMPLETE]
    assert owed[1]["count"] == 2
    assert owed[1]["ask"] == st.WORDING.decisions[st.DECISION_INCOMPLETE][0]


def test_a_complete_run_with_everything_decided_asks_for_nothing() -> None:
    assets = [_a(disposition="soon", disposition_basis="decided")]
    assert st.decisions_owed(assets, _summary(assets), META, tracks=TRACKS) == []


# ── what is not yet known ──────────────────────────────────────────────────

def test_gaps_keep_their_kinds_and_their_splits() -> None:
    summary = {"gaps": ["a", "b", "c"],
               "gap_kinds": [coverage.NOT_COLLECTED, coverage.NOT_COLLECTED,
                             coverage.COULD_NOT_TEST],
               "gap_impact_kinds": [coverage.CHANGES_CONCLUSION, coverage.IMPACT_UNWRITTEN,
                                    coverage.NARROWS_CONFIDENCE],
               "gap_natures": [coverage.NO_DATA, coverage.NO_DATA, coverage.LOW_FIDELITY]}
    groups = {g["kind"]: g for g in st.not_measured(summary)}
    first = groups[coverage.NOT_COLLECTED]
    assert first["count"] == 2 and first["heading"] == coverage.LABELS[coverage.NOT_COLLECTED][0]
    assert first["impact_split"] == "1 could change a conclusion · 1 impact not stated"
    assert first["nature_split"] == "2 no data held"
    assert groups[coverage.COULD_NOT_TEST]["narrows_confidence"] == 1


def test_a_callers_gap_headings_replace_the_defaults() -> None:
    summary = {"gaps": ["a"], "gap_kinds": [coverage.NOT_COLLECTED]}
    words = st.Wording(gap_kind_labels={coverage.NOT_COLLECTED: ("Waiting", "Not yet in.")},
                       separator=" / ")
    (g,) = st.not_measured(summary, words)
    assert (g["heading"], g["gloss"]) == ("Waiting", "Not yet in.")


def test_no_estate_block_gives_no_block() -> None:
    assert st.estate_coverage({}) == {}
    assert st.estate_coverage({"estate": {}}) == {}


def test_the_dark_count_travels_with_its_denominator_and_reasons() -> None:
    out = st.estate_coverage({"estate": {
        "declared_classes": 6, "dark_count": 3,
        "by_state": {"instrumented": ["a", "b"], "instrument-partial": ["c"],
                     "no-instrument": ["d", "e"], "instrument-not-run": ["f"],
                     "instrument-silent": []},
        "stale_declarations": ["a"]}})
    assert (out["declared_classes"], out["dark_count"]) == (6, 3)
    assert (out["instrumented"], out["partial"], out["stale_declarations"]) == (2, 1, 1)
    assert [(r["state"], r["count"]) for r in out["reasons"]] == [
        ("no-instrument", 2), ("instrument-not-run", 1)]


def test_a_visibility_state_the_wording_does_not_know_is_kept() -> None:
    out = st.estate_coverage({"estate": {"by_state": {"instrumented": ["a"],
                                                      "brand-new-state": ["b"]}}})
    assert out["visibility"] == {
        "instrumented": {"count": 1, "label": st.WORDING.visibility_labels["instrumented"]},
        "brand-new-state": {"count": 1, "label": "brand-new-state"}}


# ── a derived observation, and the comparison ──────────────────────────────

DERIVED = st.Derivation(
    observation="2030-05-01T0102Z", reread="2030-05-04T0405Z", readers=["tls_scan"],
    rereads=[{"at": "2030-05-04T0405Z", "readers": ["tls_scan"],
              "collected": {"tls_scan": "2030-05-03"}}])


def test_a_derived_observation_has_no_trend_and_says_why() -> None:
    t = st.trend_for({"counts": {"added": 3}}, DERIVED)
    assert not t["available"] and t["derived_from"] == "2030-05-01T0102Z"
    assert "2030-05-01T0102Z" in t["reason"]


def test_without_a_derivation_the_trend_is_the_diffs() -> None:
    assert st.trend_for(None) == {"available": False,
                                  "reason": "no previous observation to compare against"}
    assert st.trend_for({"counts": {"added": 2}})["added"] == 2


def test_a_derived_observation_is_dated_by_the_rows_it_carries() -> None:
    words = st.Wording(source_labels={"tls_scan": "Transport scan"})
    out = st.executive([_a()], _summary([_a()]), META, wording=words, derivation=DERIVED)
    assert out["observed"] == "2030-05-01T0102Z"
    assert out["reread"] == {
        "at": "2030-05-04T0405Z", "at_human": "4 May 2030", "readers": ["Transport scan"],
        "rereads": [{"at": "2030-05-04T0405Z", "at_human": "4 May 2030",
                     "readers": [{"reader": "Transport scan", "collected": "2030-05-03"}]}]}
    assert st.reread(None) == {} and st.reread(st.Derivation("2030-05-01T0102Z")) == {}


def test_a_date_is_written_for_a_person_and_an_unreadable_one_kept() -> None:
    assert st.human_date("2030-05-04T0405Z") == "4 May 2030"
    assert st.human_date("2030-13-04") == "2030-13-04"
    assert st.human_date("soon") == "soon"
    assert st.human_date("") == ""
    words = st.Wording(date_format="{month} {day}, {year}")
    assert st.human_date("2030-05-04", words) == "May 4, 2030"


# ── information sharing ────────────────────────────────────────────────────

def _flows_summary() -> dict:
    channel = {"channel": "Portal", "kind": flows.KIND_UNJOINED, "flows": 2, "parties": 2,
               "sensitive_flows": 1, "uncertain_flows": 0, "inbound": 0, "outbound": 2,
               "worst_verdict": "", "assets": ["svc.example.test"],
               "legs": [{"host": "svc.example.test", "port": 4}], "legs_unjoined": [],
               "blind_spots": [{"what": "edge", "gap": "g", "scope": "leg"}],
               "data_requests": ["R1"], "note": ""}
    rows = [
        {"flow_id": "F1", "party": "Party A", "kind": flows.KIND_UNJOINED,
         "direction": "Outbound", "channels": ["Portal"], "sensitive": True,
         "compliance_flag": "", "extra": {"external_category": "Supplier"}},
        {"flow_id": "F2", "party": "Party B", "kind": flows.KIND_UNJOINED,
         "direction": "Outbound", "channels": ["Portal"], "sensitive": False,
         "compliance_flag": "Yes", "extra": {"information_type": "Records"}},
        {"flow_id": "F3", "party": "Party A", "kind": flows.KIND_MEASURED,
         "direction": "Inbound", "channels": ["Mail"], "sensitive": False},
    ]
    return {"flows": {"flows": rows, "channels": [channel],
                      "totals": {"by_class": {flows.KIND_UNJOINED: 2, flows.KIND_MEASURED: 1},
                                 "data_requests": ["R1"]},
                      "requests": {"R1": {"title": "Endpoint list", "owner": "Ops"}},
                      "register": {"source": "register.csv", "flows": 3, "other": "x"},
                      "basis": "declared-mapping"}}


def test_no_flows_gives_no_block() -> None:
    assert st.information_sharing({}) == {}
    assert st.information_sharing({"flows": {"flows": []}}) == {}


def test_a_channel_keeps_counts_and_drops_its_assets_and_legs() -> None:
    out = st.information_sharing(_flows_summary())
    (row,) = out["matrix"]
    assert (row["assets_measured"], row["legs_declared"]) == (1, 1)
    assert "svc.example.test" not in json.dumps(out)
    assert out["register"] == {"source": "register.csv", "flows": 3}
    assert out["sensitivity_floor"] == flows.SENSITIVITY_FLOOR


def test_the_headline_populations_are_counted_from_the_rows() -> None:
    head = st.information_sharing(_flows_summary())["headline"]
    assert head["outbound_unmeasured_hop"] == {"flows": 2, "parties": 2,
                                               "sensitive_flows": 1, "channels": ["Portal"]}
    assert head["unmeasurable"]["by_compliance"] == {st.WORDING.unrecorded_flag: 1, "Yes": 1}


def test_each_organisation_is_counted_once_in_its_best_state() -> None:
    out = st.information_sharing(_flows_summary())
    best = out["parties_by_best_state"]
    assert list(best) == list(flows.KINDS)
    assert best[flows.KIND_MEASURED]["count"] == 1 and best[flows.KIND_UNJOINED]["count"] == 1
    assert sum(v["count"] for v in best.values()) == 2


def test_requests_name_what_they_would_unblock() -> None:
    (req,) = st.information_sharing(_flows_summary())["requests"]
    assert (req["id"], req["title"], req["channels"], req["flows"]) == (
        "R1", "Endpoint list", ["Portal"], 2)


# ── the rest ───────────────────────────────────────────────────────────────

def test_the_disposition_set_keeps_its_record_and_says_nothing() -> None:
    out = st.basis_caveat({"digest": "abc", "headline": "Changed", "note": "n"})
    assert out == {"digest": "abc", "headline": "", "note": ""}
    assert st.basis_caveat(None) == {"headline": "", "note": ""}


def test_the_horizon_uses_the_callers_caveat_and_reasons() -> None:
    assets = [_a(verdict="weak", protocol="ssh", data_state="in-transit")]
    plain = st.horizon(assets)
    assert plain["caveat"] == binding.CAVEAT
    assert plain["unplaced"] == [{"class": "ssh", "reason": binding.SPLIT_PROTOCOLS["ssh"]}]
    words = st.Wording(horizon_caveat="Shape only.", unplaced_reasons={"ssh": "both kinds"})
    ours = st.horizon(assets, words)
    assert ours["caveat"] == "Shape only."
    assert ours["unplaced"] == [{"class": "ssh", "reason": "both kinds"}]
    assert list(ours) == list(plain)
    assert st.horizon([_a(verdict="strong")]) == {}


def test_the_engineer_part_separates_actionable_from_awaiting() -> None:
    assets = [_a(verdict="weak"), _a(verdict="unknown"), _a(verdict="unknown", source="other")]
    out = st.engineer(assets, {"ungraded": {"x": 1}, "flows": {"by_asset": {"a": {}}}})
    assert (out["rows"], out["actionable"], out["awaiting_evidence"]) == (3, 1, 2)
    assert out["by_source"] == {"tls_scan": 2, "other": 1}
    assert out["ungraded_tokens"] == {"x": 1} and out["flow_assets"] == {"a": {}}


def test_new_words_change_no_structure() -> None:
    assets = [_a(verdict="weak", flags=["plaintext:ftp"], disposition="soon",
                 disposition_basis="proposed")]
    summary = _summary(assets, gaps=["a"], gap_kinds=[coverage.NOT_COLLECTED],
                       estate={"by_state": {"no-instrument": ["d"]}})
    words = st.Wording(**{f.name: getattr(st.WORDING, f.name)
                          for f in dataclasses.fields(st.Wording)})
    words = dataclasses.replace(words, title="Other", separator=" | ",
                                verdict_labels={"weak": "W"})
    plain = st.executive(assets, summary, dict(META, complete=False), tracks=TRACKS)
    other = st.executive(assets, summary, dict(META, complete=False), tracks=TRACKS,
                         wording=words)

    def shape(x: object) -> object:
        if isinstance(x, dict):
            return {k: shape(v) for k, v in x.items()}
        if isinstance(x, list):
            return [shape(v) for v in x]
        return type(x).__name__

    assert shape(plain) == shape(other)
    assert other["title"] == "Other" and other["posture"]["by_verdict"]["weak"]["label"] == "W"


# ── the architect part ─────────────────────────────────────────────────────

def _conf(requirement: str, subject: str, status: str, **kw: object) -> dict:
    row: dict = {"requirement": requirement, "title": f"Title {requirement}", "level": "must",
                 "scope": "domain", "status": status, "subject": subject, "reason": "",
                 "source": "", "citation": "", "evidence": "", "subject_note": ""}
    row.update(kw)
    return row


def test_a_requirement_failing_on_several_subjects_is_one_entry() -> None:
    rows = [_conf("R-2", "a.example.test", "fail", reason="no record", source="s 1"),
            _conf("R-2", "b.example.test", "fail", reason="no record", source="s 1"),
            _conf("R-1", "a.example.test", "fail", level="should", reason="weak"),
            _conf("R-3", "a.example.test", "pass")]
    out = st.by_requirement(rows, "fail")
    assert [g["requirement"] for g in out] == ["R-2", "R-1"]
    first = out[0]
    assert first["subjects"] == ["a.example.test", "b.example.test"]
    assert first["subject_count"] == 2
    assert (first["reason"], first["reasons_differ"], first["source"]) == ("no record", False, "s 1")


def test_differing_reasons_are_said_to_differ_not_picked() -> None:
    rows = [_conf("R-1", "a.example.test", "fail", reason="one"),
            _conf("R-1", "b.example.test", "fail", reason="two")]
    (g,) = st.by_requirement(rows, "fail")
    assert (g["reason"], g["reasons_differ"], g["reason_label"]) == ("", True, "")


def test_a_subject_that_gives_no_value_does_not_count_against_it() -> None:
    rows = [_conf("R-1", "a.example.test", "fail", reason="one", source="s 1"),
            _conf("R-1", "b.example.test", "fail"),
            _conf("R-2", "a.example.test", "fail", source="s 1"),
            _conf("R-2", "b.example.test", "fail", source="s 2")]
    first, second = st.by_requirement(rows, "fail")
    assert (first["reason"], first["reasons_differ"], first["source"]) == ("one", False, "s 1")
    assert second["source"] == ""


def test_a_gap_carries_its_kind_in_words_and_its_detail() -> None:
    rows = [_conf("R-1", "a.example.test", "not-measured", reason=sge.NO_INSTRUMENT,
                  evidence="Nothing reads this from outside.", subject_note="a only"),
            _conf("R-1", "b.example.test", "not-measured", reason=sge.NO_INSTRUMENT,
                  evidence="Nothing reads this from outside.")]
    (g,) = st.by_requirement(rows, "not-measured")
    assert g["reason_label"] == sge.UNMEASURED_LABEL[sge.NO_INSTRUMENT]
    assert (g["detail"], g["details_differ"]) == ("Nothing reads this from outside.", False)
    assert g["subject_notes"] == {"a.example.test": "a only"}


def test_a_pass_or_fail_row_never_puts_its_evidence_in_the_detail() -> None:
    rows = [_conf("R-1", "a.example.test", "pass", evidence="a.example.test TXT",
                  citation="Standard, version 1")]
    (g,) = st.by_requirement(rows, "pass")
    assert g["detail"] == "" and g["citation"] == "Standard, version 1"


def test_no_email_domain_gives_no_conformance_table() -> None:
    assert st.standards_conformance([_a()], []) == {}


def test_the_conformance_table_keeps_what_it_could_not_measure() -> None:
    out = st.standards_conformance([], ["example.test"])
    assert list(out) == ["standard", "domains", "counts", "readings", "unmeasured_reasons",
                         "breaches", "rows", "failing", "unmeasurable", "met"]
    assert out["readings"] == len(out["rows"]) == sum(out["counts"].values())
    assert out["counts"][sge.NOT_MEASURED] == sum(out["unmeasured_reasons"].values())
    assert sum(g["subject_count"] for g in out["unmeasurable"]) == out["counts"][sge.NOT_MEASURED]


def test_the_voice_reaches_the_rows_and_the_groups() -> None:
    def shout(value: object) -> object:
        if isinstance(value, str):
            return value.replace("the organisation", "THE ORG")
        if isinstance(value, dict):
            return {k: shout(v) for k, v in value.items()}
        if isinstance(value, list):
            return [shout(v) for v in value]
        return value

    plain = st.standards_conformance([], ["example.test"])
    voiced = st.standards_conformance([], ["example.test"], voice=shout)
    assert json.dumps(voiced) == json.dumps(shout(plain))
    assert voiced["counts"] == plain["counts"]


def _detail_summary() -> dict:
    base = _flows_summary()
    rows = base["flows"]["flows"]
    rows[0].update(classification="Restricted", classification_certain=False,
                   data_requests=["R1"], assets=[])
    rows[1].update(classification="", classification_certain=True,
                   extra={"information_type": "Records", "team": "Finance"})
    rows[2].update(classification="Restricted", classification_certain=True,
                   assets=["mail.example.test"], worst_verdict="strong",
                   channels=["Mail", "Portal"])
    return base


def test_no_flows_gives_no_detail() -> None:
    assert st.information_sharing_detail({}) == {}


def test_each_flow_is_named_and_an_empty_field_is_said_to_be_empty() -> None:
    out = st.information_sharing_detail(_detail_summary())
    first, second, third = out["rows"]
    assert first["party"] == "Party A" and first["purpose"] == st.WORDING.flow_unrecorded
    assert first["classification"] == "Restricted" + st.WORDING.flow_uncertain
    assert first["verdict"] == st.WORDING.flow_ungraded
    assert first["request"] == st.WORDING.flow_request.format(id="R1", title="Endpoint list")
    assert second["classification"] == st.WORDING.flow_unclassified
    assert third["measured_on"] == ["mail.example.test"] and third["verdict"] == "strong"
    assert [c["key"] for c in out["columns"]] == [k for k, _g in st.FLOW_COLUMNS]
    assert out["register"] == {"source": "register.csv", "flows": 3}


def test_the_register_grouping_is_read_only_when_named() -> None:
    plain = st.information_sharing_detail(_detail_summary())
    grouped = st.information_sharing_detail(_detail_summary(), group_column="team")
    assert [r["group"] for r in plain["rows"]] == ["", "", ""]
    assert [r["group"] for r in grouped["rows"]] == ["", "Finance", ""]


def test_the_state_counts_partition_the_flows_and_keep_zeros() -> None:
    out = st.information_sharing_detail(_detail_summary())
    assert list(out["by_state"]) == list(flows.KINDS)
    assert sum(v["count"] for v in out["by_state"].values()) == out["totals"]["flows"] == 3
    assert out["by_state"][flows.KIND_NOT_CRYPTOGRAPHIC]["count"] == 0
    for states in out["by_state_by_compliance"].values():
        assert list(states) == list(flows.KINDS)


def test_a_channel_table_says_its_rows_do_not_add_to_the_flows() -> None:
    m = st.information_sharing_detail(_detail_summary())["matrices"]
    channels = m["channel_by_state"]
    assert channels["multi"] and not channels["sums_to_flows"]
    assert channels["total"] == 4
    assert [r["key"] for r in channels["rows"]] == ["Portal", "Mail"]
    assert m["classification_by_state"]["sums_to_flows"]


def test_only_organisations_nothing_measured_reaches_are_listed() -> None:
    out = st.information_sharing_detail(_detail_summary())
    unmeasured = out["matrices"]["unmeasured_parties"]
    assert [r["key"] for r in unmeasured["rows"]] == ["Party B"]
    assert out["totals"]["parties_no_measurement"] == 1


def _profile() -> dict:
    return {"infrastructure": [{"name": "Cloud A", "crypto": ["tls"], "collect": "api"}],
            "third_party": [{"name": "Supplier B", "uses": ["mail"], "role": "relay"}, "x"],
            "discovery": {"email_domains": ["example.test"]}}


def test_the_architect_part_has_every_key_in_order() -> None:
    out = st.architect([_a()], _summary([_a()]))
    assert list(out) == [
        "opening", "by_class", "finding_classes", "lifecycle", "agility", "programme",
        "remediation", "declared_infrastructure", "third_party", "no_control",
        "shared_keys", "standards_conformance", "information_sharing_detail"]
    assert list(out["opening"]) == ["context", "picture", "reading_guide", "keep_and_change"]
    assert out["standards_conformance"] == {} and out["information_sharing_detail"] == {}
    assert out["opening"]["reading_guide"] == [dict(e) for e in st.WORDING.reading_guide]


def test_the_architect_part_counts_classes_and_skips_informational_flags() -> None:
    assets = [_a(verdict="weak", flags=["weak-cipher:rc4", "weak-cipher:des"],
                 internet_facing=True),
              _a(verdict="unknown", flags=["ungraded:token"]),
              _a(data_state="at-rest", verdict="strong", source_class="public"),
              _a(data_state="unlisted-state")]
    out = st.architect(assets, _summary(assets))
    rows = {r["state"]: r for r in out["by_class"]}
    assert rows["in-transit"]["label"] == st.WORDING.state_labels["in-transit"]
    assert rows["unlisted-state"]["label"] == "unlisted-state"
    assert (rows["in-transit"]["total"], rows["in-transit"]["internet_facing"]) == (2, 1)
    assert rows["at-rest"]["public_evidence"] == 1
    assert out["finding_classes"] == {"weak-cipher": 2}


def test_the_profile_declarations_are_carried_as_given() -> None:
    out = st.architect([_a()], _summary([_a()]), _profile())
    assert out["declared_infrastructure"] == [
        {"name": "Cloud A", "crypto": ["tls"], "collect": "api"}]
    assert out["third_party"] == [{"name": "Supplier B", "uses": ["mail"], "role": "relay"}]
    assert out["standards_conformance"]["domains"] == ["example.test"]


def test_a_callers_own_plan_and_no_control_are_carried() -> None:
    out = st.architect([_a()], _summary([_a()]), _profile(),
                       plan={"rows": ["mine"]}, no_control={"position": "mine"})
    assert out["remediation"] == {"rows": ["mine"]}
    assert out["no_control"] == {"position": "mine"}


def test_the_architect_words_change_no_structure() -> None:
    assets = [_a(verdict="weak", flags=["weak-cipher:rc4"])]
    summary = dict(_detail_summary(), **_summary(assets))
    words = dataclasses.replace(
        st.WORDING, state_labels={"in-transit": "On the wire"},
        reading_guide=({"key": "one", "text": "Read it."},),
        flow_column_labels={"party": "Who"}, flow_unrecorded="-")
    plain = st.architect(assets, summary, _profile())
    other = st.architect(assets, summary, _profile(), wording=words)
    assert other["by_class"][0]["label"] == "On the wire"
    assert other["opening"]["reading_guide"] == [{"key": "one", "text": "Read it."}]
    cols = {c["key"]: c["label"] for c in other["information_sharing_detail"]["columns"]}
    assert cols["party"] == "Who" and cols["flow_id"] == "flow_id"
    assert list(plain) == list(other)
    assert list(plain["information_sharing_detail"]) == list(other["information_sharing_detail"])


class _Register:
    def __init__(self, census: list[dict], items: int) -> None:
        self._census = census
        self.items = {f"i{n}": n for n in range(items)}

    def census(self) -> list[dict]:
        return self._census


def test_the_census_keeps_both_kinds_of_empty_class_apart() -> None:
    reg = _Register([
        {"class": "server", "family": "compute", "items": 3, "source": "scan"},
        {"class": "switch", "family": "network", "items": 0, "source": ""},
        {"class": "router", "family": "network", "items": 0, "source": "scan"},
        {"class": "disk", "family": "compute", "items": 2, "source": "scan"},
    ], items=5)
    out = st.cmdb_stage(reg)
    assert (out["items"], out["classes_declared"], out["classes_populated"]) == (5, 4, 2)
    assert {k: v["count"] for k, v in out["by_class_state"].items()} == {
        "populated": 2, "no-source": 1, "source-silent": 1}
    assert list(out["by_class_state"]) == list(st.CMDB_CLASS_STATES)
    assert out["by_family"] == {"compute": {"count": 5, "label": "compute"},
                                "network": {"count": 0, "label": "network"}}
    assert list(out["by_class"]) == ["server", "disk"]


def test_build_gives_every_part_and_a_census_only_when_asked() -> None:
    assets = [_a()]
    out = st.build(assets, _summary(assets), META)
    assert list(out) == ["executive", "architect", "engineer"]
    with_register = st.build(assets, _summary(assets), META,
                             cmdb_register=_Register([], items=0))
    assert list(with_register) == ["executive", "architect", "engineer", "cmdb"]
    assert with_register["architect"] == st.architect(assets, _summary(assets))
