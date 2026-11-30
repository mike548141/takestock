"""The executive part and the engineer's orientation of a staged report (`takestock.stages`)."""

from __future__ import annotations

import dataclasses
import json

from takestock import binding, coverage, flows, lenses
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
