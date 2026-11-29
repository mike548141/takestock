"""Cryptography the organisation does not control: ranked suppliers, levers, windows, gaps.

Every organisation, host and date here is invented. The organisation's own
domain is ``widgets.test``; suppliers live under ``example.com``,
``example.net`` and ``example.org``.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json

from takestock import nocontrol as nc
from takestock import pqc_positions
from takestock.model import CryptoAsset
from takestock.readers import falcon_dns

OWN = "widgets.test"


def _asset(**kw) -> CryptoAsset:
    base = dict(name="svc", data_state="in-transit", protocol="tls", verdict="acceptable")
    base.update(kw)
    return CryptoAsset(**base)


def _host(host: str, verdict: str = "acceptable", *flags: str) -> CryptoAsset:
    return _asset(name=f"TLS {host}:443", host=host, port="443", verdict=verdict,
                  flags=list(flags))


def _dep(vendor: str, lookups: int = 40, flag: str = falcon_dns.OBSERVED_FLAG) -> CryptoAsset:
    """A dependency row shaped as the ``falcon_dns`` reader writes one: no host, nothing graded."""
    return _asset(name=f"dependency: {vendor}", data_state=falcon_dns.DATA_STATE,
                  protocol=falcon_dns.PROTOCOL, verdict="n/a",
                  flags=[f"{flag}{vendor.lower()}"],
                  extra={"vendor": vendor, "lookups": str(lookups), "names": "6"})


def _profile(**kw) -> dict:
    base: dict = {
        "discovery": {"domains": [OWN]},
        "third_party": [
            {"name": "Lantern Files", "uses": ["file transfer"], "role": "file-transfer",
             "domains": ["lanternfiles.example.net"],
             "supplier_class": nc.CLASS_ARRANGEMENT,
             "class_reason": "A service agreement with a named account manager.",
             "levers": [
                 {"lever": nc.LEVER_CONTRACT, "scope": "the transfer service's agreement",
                  "basis": "decided", "window": nc.WINDOW_RENEWAL,
                  "window_detail": "renews in the middle of 2030"},
                 {"lever": nc.LEVER_DESIGN, "scope": "files while in transit",
                  "reason": "Encrypt each file before it leaves."},
             ]},
            {"name": "Orbit Analytics", "uses": ["usage analytics"], "role": "saas",
             "domains": ["orbit.example.com"],
             "supplier_class": nc.CLASS_COMMODITY, "class_basis": "decided",
             "levers": [
                 {"lever": nc.LEVER_BUY, "scope": "customer-held keys in the larger plan",
                  "window": nc.WINDOW_OPEN, "window_basis": nc.WINDOW_EVIDENCED,
                  "operated_by": "the analytics team",
                  "reason": "The plan in use does not offer them."},
                 {"lever": nc.LEVER_ACCEPT, "scope": "the provider's transport floor"},
             ],
             "lever_gap": "Whether the larger plan's keys also cover stored exports."},
            {"name": "Tidepool Queue", "uses": ["messaging"], "role": "message-broker",
             "supplier_class": nc.CLASS_COMMODITY,
             "levers": [{"lever": nc.LEVER_DESIGN, "scope": "message bodies"}]},
            {"name": "Hollow Maps", "uses": ["maps"], "role": "saas"},
        ],
        "infrastructure": [{"name": "Tidepool Queue", "crypto": ["TLS"]}],
    }
    base.update(kw)
    return base


def _flows(**channels) -> dict:
    """A flows payload cut to what this module reads: channels with legs, and the flows."""
    return {
        "channels": [{"channel": name, "legs": legs, "flow_ids": [str(i) for i in ids]}
                     for name, (legs, ids) in channels.items()],
        "flows": [{"flow_id": "1", "party": "Partner One", "sensitive": True},
                  {"flow_id": "2", "party": "Partner Two", "sensitive": False},
                  {"flow_id": "3", "party": "Partner One", "sensitive": True}],
    }


def _build(assets=(), flows=None, third_party=None, target=None, **kw) -> dict:
    summary: dict = {}
    if flows is not None:
        summary["flows"] = flows
    if third_party is not None:
        summary["third_party"] = third_party
    return nc.build(list(assets), summary, target or _profile(), **kw)


def _row(out: dict, name: str) -> dict:
    return next(r for r in out["rows"] if r["name"] == name)


# ── the shape ─────────────────────────────────────────────────────────────
def test_a_profile_with_no_third_party_entry_gives_nothing():
    assert nc.build([], {}, {"discovery": {"domains": [OWN]}}) == {}


def test_the_levers_come_in_cost_order_and_each_says_what_it_means():
    out = _build()
    assert [lv["id"] for lv in out["levers"]] == list(nc.LEVER_IDS)
    assert out["levers"][0]["id"] != nc.LEVER_CONTRACT
    for lv in out["levers"]:
        assert lv["name"] and lv["means"] and lv["applies"], lv["id"]


def test_the_windows_are_ranked_soonest_closing_first():
    ranks = [(w["id"], w["rank"]) for w in _build()["windows"]]
    assert [r for _, r in ranks] == sorted(r for _, r in ranks)
    assert ranks[0][0] == nc.WINDOW_UNSIGNED


def test_a_provider_nobody_can_move_has_no_agreement_lever_and_says_why():
    row = _row(_build(), "Orbit Analytics")
    assert row["supplier_class"] == nc.CLASS_COMMODITY
    assert nc.LEVER_CONTRACT not in row["available_levers"]
    absent = {u["lever"]: u["why"] for u in row["unavailable_levers"]}
    assert set(absent) == {nc.LEVER_CONTRACT}
    assert absent[nc.LEVER_CONTRACT].strip()


def test_a_supplier_under_an_arrangement_keeps_every_lever():
    row = _row(_build(), "Lantern Files")
    assert row["available_levers"] == list(nc.LEVER_IDS)
    assert row["unavailable_levers"] == []


def test_collective_influence_is_recorded_beside_the_levers_not_among_them():
    out = _build()
    assert out["passive"]["name"] and out["passive"]["why_not_a_lever"]
    assert out["passive"]["name"] not in {lv["name"] for lv in out["levers"]}


# ── the ranking ───────────────────────────────────────────────────────────
def test_carrying_recorded_flows_outranks_being_measured():
    assets = [_host("sftp.lanternfiles.example.net"), _host("orbit.example.com"),
              _dep("Lantern Files"), _dep("Orbit Analytics")]
    flows = _flows(Upload=([{"host": "sftp.lanternfiles.example.net"}], [1, 2]),
                   Download=([{"host": "sftp.lanternfiles.example.net"}], [2, 3]))
    out = _build(assets, flows)
    assert [r["name"] for r in out["rows"]][:2] == ["Lantern Files", "Orbit Analytics"]
    first = out["rows"][0]
    assert first["tier"] == nc.TIER_CARRIES
    # Flow 2 rides both channels and counts once; parties are distinct parties.
    assert first["carries"]["flows"] == 3
    assert first["carries"]["parties"] == 2
    assert first["carries"]["sensitive"] == 2
    assert first["carries"]["channels"] == ["Download", "Upload"]
    assert first["carries"]["hosts"] == ["sftp.lanternfiles.example.net"]
    assert out["rows"][1]["tier"] == nc.TIER_MEASURED


def test_being_measured_outranks_being_named_and_the_worst_verdict_is_kept():
    out = _build([_host("api.orbit.example.com", "weak"), _host("orbit.example.com"),
                  _dep("Orbit Analytics")])
    row = _row(out, "Orbit Analytics")
    assert row["tier"] == nc.TIER_MEASURED
    assert row["measured"]["assets"] == 2
    assert row["measured"]["worst"] == "weak"
    assert out["rows"][0]["name"] == "Orbit Analytics"
    assert _row(out, "Hollow Maps")["tier"] == nc.TIER_NAMED


def test_a_dependency_row_is_never_counted_as_a_measurement():
    row = _row(_build([_dep("Orbit Analytics", lookups=12)]), "Orbit Analytics")
    assert not row["measured"]
    assert row["seen"] and row["lookups"] == 12
    assert row["vendors"] == ["Orbit Analytics"]


def test_a_supplier_the_reader_did_not_see_adds_no_lookups():
    row = _row(_build([_dep("Hollow Maps", lookups=9, flag=falcon_dns.NOT_OBSERVED_FLAG)]),
               "Hollow Maps")
    assert not row["seen"] and row["lookups"] == 0


# ── the organisation's own hosts ──────────────────────────────────────────
def test_a_host_under_the_organisations_own_domains_is_not_a_suppliers():
    out = _build([_host(f"orbit.{OWN}", "weak")])
    assert all(not r["measured"] for r in out["rows"])



def test_the_organisations_own_domain_wins_inside_a_suppliers_domain():
    """An own domain delegated under a supplier's zone is still the organisation's."""
    target = _profile(discovery={"domains": ["widgets.lanternfiles.example.net"]})
    out = _build([_host("portal.widgets.lanternfiles.example.net", "weak"),
                  _host("sftp.lanternfiles.example.net")], target=target)
    assert _row(out, "Lantern Files")["measured"]["hosts"] == ["sftp.lanternfiles.example.net"]

def test_a_same_named_host_of_the_organisations_sits_beside_the_row_uncredited():
    assets = [_host(f"hollowmaps.{OWN}", "weak", "plaintext:http"),
              _asset(name="HTTPS", host=f"hollowmaps.{OWN}", port="8443"),
              # A general label is nobody's name.
              _host(f"portal.{OWN}", "weak")]
    out = _build(assets)
    row = _row(out, "Hollow Maps")
    assert not row["measured"] and row["tier"] == nc.TIER_NAMED
    assert row["fronted"]["hosts"] == [f"hollowmaps.{OWN}"]
    assert row["fronted"]["assets"] == 2
    assert row["fronted"]["worst"] == "weak"
    assert row["fronted"]["basis"] == nc.NAME_ONLY
    assert f"hollowmaps.{OWN}" in row["why"]
    assert all(not r["fronted"] for r in out["rows"] if r["name"] != "Hollow Maps")
    assert out["counts"]["measured"] == 0
    assert out["counts"]["fronted_unmeasured"] == 1
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_FRONTED)
    assert gap["names"] == ["Hollow Maps"]
    assert "1 of 4" in gap["label"]


def test_a_declared_domains_first_label_is_also_a_suppliers_name():
    row = _row(_build([_host(f"files.lanternfiles.{OWN}")]), "Lantern Files")
    assert row["fronted"]["hosts"] == [f"files.lanternfiles.{OWN}"]


# ── degrading honestly ────────────────────────────────────────────────────
def test_an_unmeasured_supplier_reads_as_unmeasured_and_is_counted():
    out = _build([_dep("Hollow Maps")])
    row = _row(out, "Hollow Maps")
    assert not row["measured"]
    assert "not a clean result" in row["why"]
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_UNMEASURED)
    assert gap["label"].startswith("4 of 4 declared suppliers")
    assert "Hollow Maps" in gap["names"]


def test_every_gap_names_its_count_and_denominator():
    out = _build([_dep("Hollow Maps")], third_party={"dependencies": 7,
                                                     "undeclared": ["Elsewhere Co"]})
    assert out["gaps"]
    for gap in out["gaps"]:
        count, of = gap["label"].split(" ", 2)[0], gap["label"].split(" ", 2)[1]
        assert count.isdigit() and of == "of", gap["label"]
        assert gap["kind"] in {nc.KIND_EVIDENCE, nc.KIND_DETAIL, nc.KIND_DECISION}


def test_no_post_quantum_position_reads_unrecorded():
    out = _build()
    assert all(r["pq_roadmap"] == nc.PQ_UNRECORDED and not r["pq_position"]
               for r in out["rows"])
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_NO_PQ)
    assert len(gap["names"]) == 4


def test_the_profiles_own_position_wins():
    target = _profile()
    target["third_party"][3]["pq_roadmap"] = "hybrid key exchange promised for 2031"
    row = _row(_build(target=target), "Hollow Maps")
    assert row["pq_roadmap"] == "hybrid key exchange promised for 2031"
    assert row["pq_position"] == {}


def test_a_published_position_reaches_the_row(tmp_path):
    (tmp_path / "widgets.yaml").write_text("name: widgets\n")
    (tmp_path / "widgets.pqc-positions.yaml").write_text(
        "positions:\n"
        "  - provider: Hollow Maps\n"
        "    state: planned\n"
        "    summary: A dated commitment, nothing shipped\n"
        "    source: https://hollowmaps.example.org/quantum\n"
        "    read: 2030-03-04\n"
        "    dimensions: key exchange only\n")
    target = _profile(_path=str(tmp_path / "widgets.yaml"))
    # The positions are read as of a fixed day, so the invented read date is in its past.
    att = dataclasses.replace(
        falcon_dns.attribution(_profile(), {}),
        positions=pqc_positions.load(target, today=dt.date(2030, 6, 1)))
    out = _build(target=target, attribution=att)
    row = _row(out, "Hollow Maps")
    assert row["pq_position"]["state"] == "planned"
    assert "https://hollowmaps.example.org/quantum" in row["pq_roadmap"]
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_NO_PQ)
    assert "Hollow Maps" not in gap["names"]
    assert gap["label"].startswith("3 of 4")


# ── levers ────────────────────────────────────────────────────────────────
def test_a_supplier_also_run_as_infrastructure_gets_the_setting_lever_first():
    row = _row(_build(), "Tidepool Queue")
    assert row["runs_it_too"] is True
    assert [lv["lever"] for lv in row["levers"]] == [nc.LEVER_SETTING, nc.LEVER_DESIGN]
    assert row["lever"] == nc.LEVER_SETTING
    assert row["lever_basis"] == nc.DERIVED
    derived = row["levers"][0]
    assert derived["window"] == nc.WINDOW_OPEN
    assert derived["window_basis"] == nc.WINDOW_EVIDENCED
    assert derived["scope"]


def test_a_declared_setting_lever_replaces_the_derived_one():
    target = _profile()
    target["third_party"][2]["levers"].insert(
        0, {"lever": nc.LEVER_SETTING, "scope": "the broker's listener settings"})
    row = _row(_build(target=target), "Tidepool Queue")
    assert [lv["lever"] for lv in row["levers"]] == [nc.LEVER_SETTING, nc.LEVER_DESIGN]
    assert row["levers"][0]["basis"] == nc.PROPOSED
    assert row["levers"][0]["scope"] == "the broker's listener settings"


def test_infrastructure_matches_by_whole_words_only():
    target = _profile(infrastructure=[{"name": "Tide"}])
    assert _row(_build(target=target), "Tidepool Queue")["runs_it_too"] is False


def test_each_lever_keeps_its_own_scope_and_basis_and_the_first_is_primary():
    row = _row(_build(), "Lantern Files")
    levers = row["levers"]
    assert [lv["lever"] for lv in levers] == [nc.LEVER_CONTRACT, nc.LEVER_DESIGN]
    assert [lv["basis"] for lv in levers] == [nc.DECIDED, nc.PROPOSED]
    assert levers[0]["scope"] != levers[1]["scope"]
    assert row["lever"] == nc.LEVER_CONTRACT and row["lever_basis"] == nc.DECIDED


def test_the_single_lever_form_is_read():
    target = _profile()
    target["third_party"][3].update(lever=nc.LEVER_ACCEPT, lever_reason="Low exposure.",
                                    lever_scope="the whole service")
    row = _row(_build(target=target), "Hollow Maps")
    assert [lv["lever"] for lv in row["levers"]] == [nc.LEVER_ACCEPT]
    assert row["lever_basis"] == nc.PROPOSED
    assert row["levers"][0]["scope"] == "the whole service"


def test_no_lever_is_undecided_and_a_gap():
    out = _build()
    row = _row(out, "Hollow Maps")
    assert row["lever"] == nc.UNDECIDED and row["lever_basis"] == nc.NONE
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_NO_LEVER)
    assert gap["names"] == ["Hollow Maps"]


def test_no_class_is_a_gap_and_rules_no_lever_out():
    out = _build()
    row = _row(out, "Hollow Maps")
    assert row["supplier_class"] == nc.CLASS_UNCLASSIFIED and row["class_basis"] == nc.NONE
    assert row["available_levers"] == list(nc.LEVER_IDS)
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_NO_CLASS)
    assert gap["names"] == ["Hollow Maps"]


def test_a_declared_class_without_a_basis_is_proposed():
    assert _row(_build(), "Lantern Files")["class_basis"] == nc.PROPOSED
    assert _row(_build(), "Orbit Analytics")["class_basis"] == nc.DECIDED


# ── windows ───────────────────────────────────────────────────────────────
def test_an_undeclared_window_is_not_established_never_none():
    lv = _row(_build(), "Tidepool Queue")["levers"][1]
    assert lv["window"] == nc.WINDOW_UNESTABLISHED
    assert lv["window_basis"] == ""


def test_a_declared_window_without_a_basis_is_inferred():
    lv = _row(_build(), "Lantern Files")["levers"][0]
    assert lv["window"] == nc.WINDOW_RENEWAL
    assert lv["window_basis"] == nc.WINDOW_INFERRED
    assert lv["window_detail"] == "renews in the middle of 2030"


def test_an_unknown_window_reads_not_established_and_claims_no_basis():
    target = _profile()
    target["third_party"][2]["levers"][0]["window"] = "someday"
    lv = _row(_build(target=target), "Tidepool Queue")["levers"][1]
    assert lv["window"] == nc.WINDOW_UNESTABLISHED
    assert lv["window_basis"] == ""


def test_the_register_orders_available_levers_by_when_they_close():
    target = _profile()
    target["third_party"][0]["levers"][0]["window"] = nc.WINDOW_UNSIGNED
    out = _build(target=target)
    reg = out["register"]
    assert [x["window_rank"] for x in reg] == sorted(x["window_rank"] for x in reg)
    assert (reg[0]["supplier"], reg[0]["lever"]) == ("Lantern Files", nc.LEVER_CONTRACT)
    assert str(len(reg)) in out["register_note"]
    assert "Lantern Files" in out["register_note"]
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_NO_WINDOW)
    assert gap["names"] == ["Lantern Files", "Orbit Analytics", "Tidepool Queue"]


def test_a_supplier_keeps_its_declaration_order_within_one_window():
    out = _build()
    lantern = [x["lever"] for x in out["register"] if x["supplier"] == "Lantern Files"]
    assert lantern == [nc.LEVER_CONTRACT, nc.LEVER_DESIGN]


def test_an_empty_register_has_no_note():
    target = {"discovery": {"domains": [OWN]},
              "third_party": [{"name": "Orbit Analytics",
                               "supplier_class": nc.CLASS_COMMODITY,
                               "lever": nc.LEVER_CONTRACT}]}
    out = _build(target=target)
    assert out["register"] == [] and out["register_note"] == ""


# ── unavailable levers ────────────────────────────────────────────────────
def test_an_unavailable_lever_stays_on_the_row_and_is_a_defect():
    target = _profile()
    target["third_party"][1]["levers"] = [{"lever": nc.LEVER_CONTRACT,
                                           "scope": "the provider's terms"}]
    out = _build(target=target)
    row = _row(out, "Orbit Analytics")
    assert [lv["lever"] for lv in row["levers"]] == [nc.LEVER_CONTRACT]
    assert row["levers"][0]["available"] is False
    assert row["levers"][0]["unavailable_reason"]
    assert row["lever_conflicts"]
    assert not any(x["supplier"] == "Orbit Analytics" for x in out["register"])
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_CONFLICT)
    assert gap["names"] == ["Orbit Analytics"] and gap["kind"] == nc.KIND_DECISION


def test_an_unknown_lever_is_kept_and_not_ruled_out():
    target = _profile()
    target["third_party"][1]["levers"] = [{"lever": "share-the-cost"}]
    row = _row(_build(target=target), "Orbit Analytics")
    assert row["levers"][0]["name"] == "share-the-cost"
    assert row["levers"][0]["available"] is True


def test_a_bought_control_with_nobody_to_run_it_is_a_gap():
    out = _build()
    assert not any(g["key"] == nc.GAP_NO_OPERATOR for g in out["gaps"])
    target = _profile()
    target["third_party"][1]["levers"][0].pop("operated_by")
    gap = next(g for g in _build(target=target)["gaps"] if g["key"] == nc.GAP_NO_OPERATOR)
    assert gap["names"] == ["Orbit Analytics"]


def test_an_open_question_on_a_row_is_a_gap():
    gap = next(g for g in _build()["gaps"] if g["key"] == nc.GAP_OPEN_QUESTION)
    assert gap["names"] == ["Orbit Analytics"]


# ── attribution ───────────────────────────────────────────────────────────
def test_one_vendor_for_two_entries_gives_the_evidence_to_the_first(tmp_path):
    table = tmp_path / "vendors.csv"
    table.write_text("domain,vendor,category,notes\nharbour.example.org,Harbour,saas,\n")
    target = {"discovery": {"domains": [OWN]},
              "third_party": [{"name": "Harbour Docs"}, {"name": "Harbour Storage"}],
              "plugins": [{"name": "falcon_dns", "settings": {"vendor_domains": str(table)}}]}
    out = _build([_dep("Harbour"), _host("files.harbour.example.org")], target=target)
    first, second = _row(out, "Harbour Docs"), _row(out, "Harbour Storage")
    assert first["measured"]["assets"] == 1 and first["seen"]
    assert not second["measured"] and second["absorbed_by"] == "Harbour Docs"
    assert "Harbour Docs" in second["why"]


def test_the_section_attributes_with_the_readers_own_tables(tmp_path):
    table = tmp_path / "vendors.csv"
    table.write_text("domain,vendor,category,notes\nnimbus.example.com,Nimbus Store,saas,\n")
    target = _profile()
    target["third_party"].append({"name": "Nimbus Store", "uses": ["storage"]})
    target["plugins"] = [{"name": "falcon_dns", "settings": {"vendor_domains": str(table)}}]
    assert nc.falcon_dns_settings(target) == {"vendor_domains": str(table)}
    att = falcon_dns.attribution(target, nc.falcon_dns_settings(target))
    rows = falcon_dns.rows_for([{"name": "api.nimbus.example.com", "lookups": "30"}], att,
                               "an export", "2030-01-02")
    out = _build([_host("api.nimbus.example.com", "weak"), *rows], target=target)
    row = _row(out, "Nimbus Store")
    assert row["tier"] == nc.TIER_MEASURED and row["seen"] and row["lookups"] == 30
    # Without the entry the vendor table is the bundled one, which names no such host.
    del target["plugins"]
    assert not _row(_build([_host("api.nimbus.example.com")], target=target),
                    "Nimbus Store")["measured"]


def test_an_attribution_passed_in_is_the_one_used(tmp_path):
    table = tmp_path / "vendors.csv"
    table.write_text("domain,vendor,category,notes\nnimbus.example.com,Nimbus Store,saas,\n")
    target = _profile()
    target["third_party"].append({"name": "Nimbus Store"})
    att = falcon_dns.attribution(target, {"vendor_domains": str(table)})
    row = _row(_build([_host("api.nimbus.example.com")], target=target, attribution=att),
               "Nimbus Store")
    assert row["measured"]["hosts"] == ["api.nimbus.example.com"]


# ── undeclared organisations and the asks ─────────────────────────────────
def test_undeclared_organisations_are_counted_and_only_the_loudest_named():
    loud = [f"Outside {i:02d}" for i in range(8)]
    assets = [_dep(v, lookups=10 + i, flag=falcon_dns.UNDECLARED_FLAG) for i, v in enumerate(loud)]
    out = _build(assets, third_party={"dependencies": 12,
                                      "undeclared": [*loud, "Lantern Files"]})
    und = out["undeclared"]
    assert und["count"] == 8 and und["of_organisations"] == 12
    assert [x["name"] for x in und["loudest"]] == ["Outside 07", "Outside 06", "Outside 05",
                                                   "Outside 04", "Outside 03"]
    gap = next(g for g in out["gaps"] if g["key"] == nc.GAP_UNDECLARED)
    assert gap["label"].startswith("8 of 12") and gap["names"] == []


def test_each_ask_states_a_count_and_the_suppliers_behind_it():
    assets = [_host("sftp.lanternfiles.example.net"), _dep("Lantern Files")]
    out = _build(assets, _flows(Upload=([{"host": "sftp.lanternfiles.example.net"}], [1])))
    keys = [a["key"] for a in out["handoff"]]
    assert keys == [nc.ASK_CARRYING, nc.ASK_UNMEASURED, nc.ASK_NO_PQ, nc.ASK_BUY,
                    nc.ASK_DESIGN]
    by_key = {a["key"]: a for a in out["handoff"]}
    assert by_key[nc.ASK_CARRYING]["names"] == ["Lantern Files"]
    assert by_key[nc.ASK_DESIGN]["names"] == ["Lantern Files", "Tidepool Queue"]
    for a in out["handoff"]:
        assert a["ask"] and any(ch.isdigit() for ch in a["because"]), a["key"]


def test_the_counts():
    counts = _build([_host("orbit.example.com"), _dep("Orbit Analytics")])["counts"]
    assert counts == {"declared": 4, "carrying_flows": 0, "measured": 1, "runs_it_too": 1,
                      "fronted_unmeasured": 0, "seen_resolving": 1, "commodity": 2,
                      "arrangement": 1, "two_or_more_levers": 3, "buy_the_control": 1}


# ── wording ───────────────────────────────────────────────────────────────
def _structure(out: dict) -> str:
    def strip(v):
        if isinstance(v, dict):
            return {k: strip(x) for k, x in v.items() if not isinstance(x, str) or k in {
                "lever", "supplier", "window", "basis", "window_basis", "id", "key",
                "supplier_class", "class_basis", "pq_roadmap"}}
        if isinstance(v, list):
            return [strip(x) for x in v]
        return v
    return json.dumps(strip({k: out[k] for k in ("rows", "register", "counts", "undeclared",
                                                 "class_levers")}), sort_keys=True)


def test_a_replacement_wording_changes_the_text_and_nothing_else():
    def plain(f: nc.GapFacts) -> dict:
        return {"label": f"{f.key}: {f.count}/{f.total}", "names": list(f.names)}

    wording = dataclasses.replace(
        nc.DEFAULT_WORDING, why=lambda f: f"tier {f.tier}", gap=plain,
        ask=lambda f: {"ask": f.key, "names": list(f.names)},
        register_note=lambda f: f"{f.total} levers",
        levers=[{"id": lv["id"], "name": lv["id"].upper(), "means": "", "applies": ""}
                for lv in nc.LEVERS],
        tier_labels={t: f"T{t}" for t in nc.TIER_LABELS})
    assets = [_host("orbit.example.com"), _dep("Orbit Analytics"), _host(f"hollowmaps.{OWN}")]
    a, b = _build(assets), _build(assets, wording=wording)
    assert _structure(a) == _structure(b)
    assert _row(b, "Hollow Maps")["why"] == "tier 3"
    assert _row(b, "Lantern Files")["levers"][0]["name"] == "CONTRACT"
    assert b["gaps"][0] == {"label": "unmeasured: 3/4",
                            "names": ["Hollow Maps", "Lantern Files", "Tidepool Queue"]}
    assert b["register_note"] == f"{len(b['register'])} levers"


def test_the_payload_is_json():
    out = _build([_host("orbit.example.com"), _dep("Orbit Analytics"),
                  _host(f"hollowmaps.{OWN}")],
                 _flows(Upload=([{"host": "orbit.example.com"}], [1])))
    assert json.loads(json.dumps(out))["counts"]["declared"] == 4

