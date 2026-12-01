"""Judging a stored observation again under the readings in force (`takestock.rejudge`)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from takestock import config, coverage, rejudge
from takestock.model import CryptoAsset
from takestock.readers import endpoint_coverage

PROFILE = {"organisation": "Example Widgets Ltd"}


def _cleartext(**kw) -> CryptoAsset:
    return CryptoAsset(name="mail.example.test:25", data_state="in-transit", protocol="smtp",
                       host="mail.example.test", port="25", source="plaintext_scan",
                       verdict="weak", flags=["plaintext:smtp"], **kw)


def test_with_no_profile_the_stored_tracks_stand():
    assets = [_cleartext(disposition="wave-3", disposition_basis="proposed",
                         disposition_reason="stored reason")]
    summary: dict = {"gaps": []}
    meta = {"complete": True}
    judged = rejudge.rejudge(assets, summary, meta, None)
    assert judged == rejudge.Rejudged(listener_rows_moved=0, dispositions_reapplied=False,
                                      disposition_digest="", flow_gaps_added=0)
    assert (assets[0].disposition, assets[0].disposition_reason) == ("wave-3", "stored reason")
    assert "disposition_integrity" not in summary and "flows" not in summary
    # The readings the profile does not own are still applied.
    assert {"lifecycle", "pq_readiness"} <= set(summary)
    assert assets[0].evidence_depth


def test_with_a_profile_every_reading_is_applied_and_voiced():
    assets = [_cleartext()]
    summary: dict = {"gaps": []}
    calls: list[tuple[str, ...]] = []
    judged = rejudge.rejudge(assets, summary, {"complete": True}, PROFILE,
                             voice=lambda rows, fields: calls.append(tuple(fields)))
    assert judged.dispositions_reapplied and judged.disposition_digest.startswith("sha256:")
    assert assets[0].disposition and assets[0].disposition_reason
    assert summary["disposition_integrity"] == []
    assert summary["flows"]["channels"] == []
    assert calls == [rejudge.DISPOSITION_TEXT_FIELDS, rejudge.STANDARDS_TEXT_FIELDS]


def test_the_voice_hook_rewrites_in_place():
    def shout(rows, fields):
        for row in rows:
            for f in fields:
                setattr(row, f, str(getattr(row, f)).upper())

    assets = [_cleartext()]
    rejudge.rejudge(assets, {"gaps": []}, {}, PROFILE, voice=shout)
    assert assets[0].disposition_reason == assets[0].disposition_reason.upper()


@pytest.mark.parametrize(("text", "identity"), [
    ("channel 'Mail', leg 'relay': the channel map declares it", "channel 'Mail', leg 'relay'"),
    ("data request R1 (relay logs): no endpoint", "data request R1"),
    ("data request R2: no endpoint", "data request R2"),
    ("inbox/flows.json (the information-sharing register export): which flows",
     "inbox/flows.json (the information-sharing register export)"),
    ("not collected: some other export", None),
])
def test_what_an_information_sharing_gap_asks_about(text, identity):
    assert rejudge.flow_gap_identity(text) == identity


def _leg_gap(note: str) -> coverage.Gap:
    return coverage.gap(coverage.COULD_NOT_TEST, f"channel 'Mail', leg 'relay': {note}",
                        impact="the verdict is narrow", impact_kind=coverage.CHANGES_CONCLUSION,
                        harvest="run again", nature=coverage.NO_DATA)


def test_a_fresh_join_adds_new_gaps_and_rereads_known_ones_in_place():
    summary: dict = {"gaps": ["first gap", "channel 'Mail', leg 'relay': old words"],
                     "gap_kinds": ["k1", "k2"], "gap_required": [False, False]}
    meta = {"complete": True}
    fresh = [_leg_gap("new words"),
             coverage.gap(coverage.NOT_COLLECTED, "data request R7: nothing measured",
                          impact="unknown", impact_kind=coverage.CHANGES_CONCLUSION,
                          harvest="ask", nature=coverage.NO_DATA)]
    payload = {"channels": [], "by_asset": {}}
    added = rejudge.rejoin_flows([], summary, meta, payload, fresh)
    assert added == 1
    assert summary["gaps"] == ["first gap", "channel 'Mail', leg 'relay': new words",
                               "data request R7: nothing measured"]
    # Every parallel list is one value per gap, padded where it was short.
    for key in rejudge.GAP_AXES:
        assert len(summary[key]) == 3, key
    assert summary["gap_kinds"][0] == "k1"
    assert summary["gap_impacts"][:2] == ["", "the verdict is narrow"]
    assert summary["flows"] is payload
    # The added gap is a required one, so the run record is no longer complete.
    assert coverage.is_required(fresh[1]) and meta["complete"] is False


def test_a_caller_names_an_earlier_wording_of_a_gap():
    summary: dict = {"gaps": ["channel 'Mail', leg 'relay' -- an earlier wording"]}

    def identity(text: object) -> str | None:
        return "channel 'Mail', leg 'relay'" if str(text).startswith("channel 'Mail'") else None

    added = rejudge.rejoin_flows([], summary, {}, {"channels": []}, [_leg_gap("now")],
                                 gap_identity=identity)
    assert added == 0
    assert summary["gaps"] == ["channel 'Mail', leg 'relay': now"]


def test_a_support_gap_no_device_still_owes_is_removed_with_its_axes():
    token = endpoint_coverage.SUPPORT_TOKEN
    summary: dict = {"gaps": ["a", f"{token} 3 device(s)", "b"],
                     "gap_kinds": ["k1", "k2", "k3"], "gap_origins": ["o1", "o2", "o3"]}
    rejudge.refresh_support_gap(summary, [], {})
    assert summary["gaps"] == ["a", "b"]
    assert summary["gap_kinds"] == ["k1", "k3"] and summary["gap_origins"] == ["o1", "o3"]


def test_a_summary_with_no_support_gap_gains_none():
    summary: dict = {"gaps": ["a"]}
    rejudge.refresh_support_gap(summary, [], {})
    assert summary == {"gaps": ["a"]}


def test_the_inbox_is_handed_over_only_for_the_join(monkeypatch, tmp_path: Path):
    seen: list[str | None] = []

    def build(target, repo, assets):
        seen.append(os.environ.get(config.INBOX_ENV_VAR))
        return {"channels": [], "by_asset": {}}, []

    monkeypatch.setattr(rejudge.flows, "build", build)
    rejudge.rejudge([], {"gaps": []}, {}, PROFILE, inbox=tmp_path)
    assert seen == [str(tmp_path)]
    assert config.INBOX_ENV_VAR not in os.environ
    # A place already named stands.
    monkeypatch.setenv(config.INBOX_ENV_VAR, "/elsewhere")
    rejudge.rejudge([], {"gaps": []}, {}, PROFILE, inbox=tmp_path)
    assert seen[-1] == "/elsewhere"
