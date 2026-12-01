"""Which question each fact answers (`takestock.lenses`)."""

from __future__ import annotations

import pytest

from takestock import lenses
from takestock.model import CryptoAsset


def _asset(**kw: object) -> CryptoAsset:
    base: dict = dict(name="host.example.test", data_state="in-transit", protocol="tls")
    base.update(kw)
    return CryptoAsset(**base)


@pytest.mark.parametrize("kw,expected", [
    (dict(data_state="in-transit", source="tls_probe"), [lenses.ENCRYPTION]),
    (dict(data_state="certificate", source="ct_dns"), [lenses.ENCRYPTION]),
    (dict(data_state="email-auth", source="dns"), [lenses.ENCRYPTION]),
    (dict(data_state="platform-integrity", source="falcon_zta"), [lenses.ENDPOINT]),
    (dict(data_state="in-transit", source="falcon_software"),
     [lenses.ENCRYPTION, lenses.ENDPOINT]),
    (dict(data_state="identity", source="falcon_accounts"), [lenses.PRIVILEGED]),
    (dict(data_state="identity", source="other_reader"), [lenses.PRIVILEGED]),
    (dict(data_state="estate", source="estate"), []),
    (dict(data_state="discovery", source="ct_dns"), []),
    (dict(data_state="third-party", source="falcon_dns"), []),
])
def test_each_fact_lands_under_the_lenses_it_answers(kw: dict, expected: list[str]) -> None:
    assert lenses.lenses_of(_asset(**kw)) == expected


def test_a_device_s_disk_encryption_answers_two_lenses() -> None:
    a = _asset(data_state="at-rest", source="m365_bitlocker", protocol="fde")
    assert lenses.lenses_of(a) == [lenses.ENCRYPTION, lenses.ENDPOINT]


def test_an_application_secret_is_key_material_and_privilege() -> None:
    a = _asset(data_state="key-material", source="entra_app_credentials")
    assert lenses.lenses_of(a) == [lenses.ENCRYPTION, lenses.PRIVILEGED]


def test_a_privilege_flag_matches_by_prefix_with_its_value() -> None:
    a = _asset(source="tls_probe", flags=["privileged-accounts:12"])
    b = _asset(source="tls_probe", flags=["credential-unrotated:3y"])
    c = _asset(source="tls_probe", flags=["weak-floor:x"])
    assert lenses.PRIVILEGED in lenses.lenses_of(a)
    assert lenses.PRIVILEGED in lenses.lenses_of(b)
    assert lenses.PRIVILEGED not in lenses.lenses_of(c)


def test_a_caller_s_own_reader_joins_the_rules_without_changing_the_rest() -> None:
    a = _asset(data_state="discovery", source="local_device_report")
    assert lenses.lenses_of(a) == []
    rules = lenses.RULES.with_sources(endpoint=["local_device_report"])
    assert lenses.lenses_of(a, rules) == [lenses.ENDPOINT]
    assert lenses.RULES.endpoint_sources < rules.endpoint_sources
    assert rules.privileged_sources == lenses.RULES.privileged_sources
    p = lenses.RULES.with_sources(privileged=["local_account_list"])
    assert lenses.lenses_of(_asset(data_state="discovery", source="local_account_list"),
                            p) == [lenses.PRIVILEGED]


def test_every_lens_gets_a_row_even_with_no_facts() -> None:
    rows = lenses.summarise([])
    assert [r["domain"] for r in rows] == list(lenses.ORDER)
    assert all(r["facts"] == 0 and r["graded_share"] is None for r in rows)


def test_the_order_is_fixed_never_by_size() -> None:
    assets = ([_asset(data_state="identity", source="falcon_accounts")] * 40
              + [_asset(source="tls_probe")])
    rows = lenses.summarise(assets)
    assert [r["domain"] for r in rows] == list(lenses.ORDER)
    assert rows[0]["facts"] == 1 and rows[2]["facts"] == 40


def test_counts_overlap_and_need_not_sum_to_the_facts() -> None:
    rows = {r["domain"]: r["facts"]
            for r in lenses.summarise([_asset(data_state="at-rest", source="m365_bitlocker")])}
    assert rows[lenses.ENCRYPTION] == 1 and rows[lenses.ENDPOINT] == 1
    assert sum(rows.values()) == 2


def test_a_row_carries_its_graded_share_and_below_baseline_count() -> None:
    assets = [_asset(data_state="identity", source="falcon_accounts", verdict="weak"),
              _asset(data_state="identity", source="falcon_accounts", verdict="weak"),
              _asset(data_state="identity", source="falcon_accounts", verdict="strong"),
              _asset(data_state="identity", source="falcon_accounts", verdict="unknown")]
    row = next(r for r in lenses.summarise(assets) if r["domain"] == lenses.PRIVILEGED)
    assert (row["facts"], row["graded"], row["unknown"], row["below_baseline"]) == (4, 3, 1, 2)
    assert (row["applies"], row["not_applicable"]) == (4, 0)
    assert row["graded_share"] == 0.75
    assert list(row) == ["domain", "label", "question", "facts", "not_applicable", "applies",
                         "graded", "unknown", "below_baseline", "graded_share"]


def test_the_wording_is_the_caller_s_and_a_gap_falls_back_to_the_default() -> None:
    wording = lenses.Wording(labels={lenses.ENCRYPTION: "Crypto"},
                             questions={lenses.ENDPOINT: "Are the devices sound?"})
    rows = {r["domain"]: r for r in lenses.summarise([], wording=wording)}
    assert rows[lenses.ENCRYPTION]["label"] == "Crypto"
    assert rows[lenses.ENDPOINT]["question"] == "Are the devices sound?"
    assert rows[lenses.PRIVILEGED]["label"] == lenses.WORDING.labels[lenses.PRIVILEGED]
    assert rows[lenses.ENCRYPTION]["question"] == lenses.WORDING.questions[lenses.ENCRYPTION]


def test_the_default_wording_covers_every_lens() -> None:
    assert set(lenses.WORDING.labels) == set(lenses.ORDER)
    assert set(lenses.WORDING.questions) == set(lenses.ORDER)


def test_not_applicable_is_counted_apart_and_only_weak_is_below() -> None:
    assets = [_asset(data_state="identity", source="falcon_accounts", verdict="n/a"),
              _asset(data_state="identity", source="falcon_accounts", verdict="")]
    row = next(r for r in lenses.summarise(assets) if r["domain"] == lenses.PRIVILEGED)
    assert (row["facts"], row["not_applicable"], row["applies"]) == (2, 1, 1)
    assert (row["graded"], row["unknown"], row["below_baseline"]) == (0, 1, 0)
    assert row["graded_share"] == 0.0


def test_the_share_is_over_the_facts_the_control_applies_to() -> None:
    # Ten facts: six the control does not apply to, three on the scale, one
    # with no grade. The share is three of the four that apply, not nine of ten.
    assets = ([_asset(data_state="identity", source="falcon_accounts", verdict="n/a")] * 6
              + [_asset(data_state="identity", source="falcon_accounts", verdict=v)
                 for v in ("weak", "acceptable", "pqc", "unknown")])
    row = next(r for r in lenses.summarise(assets) if r["domain"] == lenses.PRIVILEGED)
    assert (row["facts"], row["not_applicable"], row["applies"]) == (10, 6, 4)
    assert (row["graded"], row["unknown"], row["below_baseline"]) == (3, 1, 1)
    assert row["graded_share"] == 0.75


def test_a_verdict_off_the_scale_is_not_graded() -> None:
    a = _asset(data_state="identity", source="falcon_accounts", verdict="something-else")
    row = next(r for r in lenses.summarise([a]) if r["domain"] == lenses.PRIVILEGED)
    assert (row["applies"], row["graded"], row["unknown"]) == (1, 0, 1)


def test_a_lens_whose_facts_are_all_not_applicable_has_no_share() -> None:
    assets = [_asset(data_state="identity", source="falcon_accounts", verdict="n/a")] * 3
    row = next(r for r in lenses.summarise(assets) if r["domain"] == lenses.PRIVILEGED)
    assert (row["facts"], row["not_applicable"], row["applies"], row["graded"]) == (3, 3, 0, 0)
    assert row["graded_share"] is None


def test_the_scale_is_the_model_s_graded_verdicts() -> None:
    from takestock.model import GRADED_VERDICTS, NA_VERDICT
    assert lenses.SCALE_VERDICTS == frozenset(GRADED_VERDICTS)
    assert lenses.NOT_APPLICABLE == NA_VERDICT
    assert NA_VERDICT not in lenses.SCALE_VERDICTS and "unknown" not in lenses.SCALE_VERDICTS
