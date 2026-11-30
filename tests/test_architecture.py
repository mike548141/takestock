"""The content of an architecture view (`takestock.architecture`)."""

from __future__ import annotations

import json

from takestock import architecture as arch
from takestock import binding, cmdb
from takestock.model import CryptoAsset


def _a(**kw: object) -> CryptoAsset:
    base: dict = dict(name="host.example.test", data_state="in-transit",
                      verdict="unknown", flags=[])
    base.update(kw)
    return CryptoAsset(**base)


# ── state ──────────────────────────────────────────────────────────────────

def test_a_box_with_no_rows_is_unmeasured_not_passed() -> None:
    assert arch.node_state({}, set()) == arch.UNMEASURED


def test_a_measured_pass_holds_and_one_weak_row_fails_the_box() -> None:
    assert arch.node_state({"strong": 3, "acceptable": 1}, set()) == arch.HOLDING
    assert arch.node_state({"strong": 9, "weak": 1}, set()) == arch.BELOW


def test_ungraded_rows_fail_only_with_evidence_of_failure() -> None:
    assert arch.node_state({"unknown": 7}, set()) == arch.UNMEASURED
    assert arch.node_state({"unknown": 7}, {"unverified-encryption"}) == arch.BELOW
    assert arch.node_state({"unknown": 2}, {"plaintext"}) == arch.BELOW


def test_a_post_quantum_grade_is_a_measured_pass() -> None:
    assert arch.node_state({"pqc": 2}, set()) == arch.HOLDING


def test_a_declared_state_wins() -> None:
    assert arch.node_state({"strong": 4}, set(), declared=arch.UNMEASURED) == arch.UNMEASURED


def test_the_reason_is_given_only_for_an_unmeasured_box() -> None:
    assert arch.node_reason({"state": arch.HOLDING, "note": "n", "detail": "d"}) == ""
    assert arch.node_reason({"state": arch.UNMEASURED, "note": "n", "detail": "d"}) == "n"
    assert arch.node_reason({"state": arch.UNMEASURED, "detail": "d"}) == "d"
    assert arch.node_reason({"state": arch.BELOW, "state_declared": True,
                             "note": "n"}) == "n"


# ── selectors ──────────────────────────────────────────────────────────────

def test_selector_clauses_and_together() -> None:
    a = _a(protocol="tls", source_class="public", internet_facing=True)
    assert arch.matches(a, {"data_state": "in-transit"})
    assert arch.matches(a, {"data_state": "in-transit", "protocol": "tls",
                            "internet_facing": True})
    assert not arch.matches(a, {"data_state": "in-transit", "protocol": "ssh"})
    assert not arch.matches(a, {"internet_facing": False})


def test_an_empty_selector_matches_nothing() -> None:
    assert not arch.matches(_a(), {})


def test_selectors_read_informational_flags_and_any_flag() -> None:
    a = _a(flags=["http-redirect:https"])
    assert arch.matches(a, {"flag": "http-redirect"})
    assert arch.matches(a, {"any_flag": ["plaintext", "http-redirect"]})
    assert not arch.matches(a, {"any_flag": ["plaintext"]})


# ── the picture ────────────────────────────────────────────────────────────

SPEC = {
    "title": "Example estate",
    "bands": [
        {"id": "edge", "label": "Edge", "note": "",
         "nodes": [
             {"id": "web", "label": "Web front", "detail": "Public web services",
              "match": {"data_state": "in-transit", "protocol": "tls"}},
             {"id": "files", "label": "File shares", "detail": "Shares",
              "match": {"protocol": "smb"}},
             {"id": "lab", "label": "Lab", "detail": "Not built",
              "state": "unmeasured", "note": "Nothing reads it yet"},
             "not a mapping",
         ]},
        "not a band",
    ],
    "edges": [
        {"id": "e1", "from": "web", "to": "files", "label": "reads",
         "how_known": "measured"},
        {"id": "e2", "from": "web", "to": "lab", "kind": "dashed", "how_known": "guessed"},
    ],
    "overlay": {"label": "Edge service", "spans": ["edge"], "excludes_note": "x"},
    "caveats": ["Dated."],
}


def _assets() -> list[CryptoAsset]:
    return ([_a(protocol="tls", verdict="strong")] * 3
            + [_a(protocol="tls", verdict="weak", flags=["plaintext"])]
            + [_a(protocol="smb", flags=["unverified-encryption:smb"])] * 2)


def test_no_spec_is_no_picture() -> None:
    assert arch.picture(_assets(), None) == {}
    assert arch.picture(_assets(), {}) == {}


def test_a_box_s_state_and_proportion_come_from_its_rows() -> None:
    pic = arch.picture(_assets(), SPEC)
    web, files, lab = pic["bands"][0]["nodes"]
    assert (web["state"], web["matched"], web["measured"], web["below"]) == (arch.BELOW, 4, 4, 1)
    assert web["by_verdict"] == {"strong": 3, "weak": 1}
    assert (files["state"], files["matched"], files["measured"], files["below"]) \
        == (arch.BELOW, 2, 0, 2)
    assert (lab["state"], lab["state_declared"], lab["matched"]) == (arch.UNMEASURED, True, 0)
    assert len(pic["bands"]) == 1 and len(pic["bands"][0]["nodes"]) == 3


def test_the_picture_carries_content_and_no_coordinates() -> None:
    pic = arch.picture(_assets(), SPEC)
    assert list(pic) == ["title", "bands", "edges", "overlay", "caveats", "legend"]
    assert list(pic["bands"][0]) == ["id", "label", "note", "nodes"]
    assert list(pic["bands"][0]["nodes"][0]) == [
        "id", "label", "detail", "state", "state_declared", "matched", "by_verdict",
        "measured", "below", "note", "outline"]
    assert list(pic["edges"][0]) == ["id", "frm", "to", "label", "kind", "how_known",
                                     "how_known_label"]
    json.dumps(pic)


def test_an_edge_carries_its_gloss_or_a_blank_one() -> None:
    e1, e2 = arch.picture(_assets(), SPEC)["edges"]
    assert e1["how_known_label"] == arch.WORDING.how_known["measured"]
    assert (e2["kind"], e2["how_known"], e2["how_known_label"]) == ("dashed", "guessed", "")


def test_the_glosses_are_register_evidence_strengths() -> None:
    assert set(arch.WORDING.how_known) <= set(cmdb.EVIDENCE_STRENGTH)
    for word, gloss in arch.WORDING.how_known.items():
        assert gloss.lower().startswith(word)


def test_the_wording_is_the_caller_s() -> None:
    wording = arch.Wording(
        legend={arch.HOLDING: "ok", arch.BELOW: "not ok", arch.UNMEASURED: "unknown"},
        how_known={"measured": "seen"})
    pic = arch.picture(_assets(), SPEC, wording)
    assert [x["label"] for x in pic["legend"]] == ["ok", "not ok", "unknown"]
    assert pic["edges"][0]["how_known_label"] == "seen"


# ── context ────────────────────────────────────────────────────────────────

def test_context_splits_the_weak_rows_by_binding_and_echoes_the_declarations() -> None:
    assets = [_a(protocol="tls", verdict="weak"), _a(protocol="ipmi-rmcp", verdict="weak"),
              _a(protocol="tls", verdict="strong")]
    out = arch.context(assets, risk_trajectory="rising",
                       partners=[{"name": "Example Hosting", "operates": ["hosting"]}, "x"])
    assert out["finding_binding"] == {binding.SOFTWARE: 1, binding.HARDWARE: 1}
    assert out["binding_caveat"] == binding.CAVEAT
    assert out["risk_trajectory"] == "rising"
    assert out["partners"] == [{"name": "Example Hosting", "operates": ["hosting"]}]
    assert arch.context([], wording=arch.Wording(binding_caveat="c"))["binding_caveat"] == "c"


# ── keep and change ────────────────────────────────────────────────────────

def test_keep_and_change_counts_informational_flags() -> None:
    out = arch.keep_and_change([_a(flags=["http-redirect:https"]),
                                _a(flags=["unverified-encryption:smb"]),
                                _a(data_state="third-party", flags=["third-party-undeclared:x"])])
    keys = {r["key"] for r in out["working"]} | {r["key"] for r in out["not_working"]}
    assert {"https-edge", "unverified", "undeclared"} <= keys


def test_every_gap_row_names_its_unit_and_denominator() -> None:
    assets = ([_a(verdict="weak", flags=["weak-floor:x"])] * 3
              + [_a(data_state="estate", flags=["no-instrument"])]
              + [_a(data_state="third-party", flags=["pq-roadmap-unrecorded"])] * 2)
    rows = {r["key"]: r for r in arch.keep_and_change(assets)["not_working"]}
    assert (rows["weak-floor"]["count"], rows["weak-floor"]["of"]) == (3, 6)
    assert (rows["no-instrument"]["count"], rows["no-instrument"]["of"]) == (1, 1)
    assert (rows["pq-unrecorded"]["count"], rows["pq-unrecorded"]["of"]) == (2, 2)
    assert all(r["unit"] and r["of"] for r in rows.values())


def test_rows_that_count_zero_are_left_out() -> None:
    out = arch.keep_and_change([_a(verdict="strong", data_state="certificate")])
    assert [r["key"] for r in out["working"]] == ["certificates"]
    assert out["working"][0]["by_verdict"] == {"strong": 1}
    assert [r["key"] for r in out["not_working"]] == []
    assert out["total"] == 1


def test_the_default_wording_covers_every_row() -> None:
    assert set(arch.WORDING.working) == set(arch.WORKING_STATES)
    assert set(arch.WORDING.not_working) == set(arch.NOT_WORKING)
    assert set(arch.WORDING.legend) == {arch.HOLDING, arch.BELOW, arch.UNMEASURED}
