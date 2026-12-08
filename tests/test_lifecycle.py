"""Migration strategy, declared and derived support status."""

from __future__ import annotations

from datetime import date

import pytest

from takestock import config
from takestock import lifecycle as lc
from takestock.model import CryptoAsset


@pytest.fixture(autouse=True)
def _bundled_data_only(tmp_path):
    """Read the bundled data files, never a data/ directory in the caller's working directory."""
    config.set_workspace(tmp_path)


def host(name: str, **kw) -> CryptoAsset:
    return CryptoAsset(name=name, data_state="in-transit", host=f"{name}.example.test", **kw)


# ── declared in the target profile ──

def test_migration_strategy_is_tagged_by_pattern():
    rows = [host("app-01"), host("app-02"), host("db-01")]
    lc.apply_migration_strategy(rows, {"retire": [r"^app-"], "replatform": [r"^db-"]})
    assert [a.migration_strategy for a in rows] == ["retire", "retire", "replatform"]


def test_a_strategy_outside_the_six_is_refused():
    with pytest.raises(lc.LifecycleError, match="migrate"):
        lc.apply_migration_strategy([host("app-01")], {"migrate": [".*"]})


def test_support_status_can_carry_an_end_date():
    rows = [host("app-01"), host("db-01")]
    lc.apply_support_status(rows, {"end-of-support": [{"match": "^db-", "ends": "2000-01-01"}],
                                   "supported": ["^app-"]})
    assert [(a.support_status, a.support_end) for a in rows] == [
        ("supported", ""), ("end-of-support", "2000-01-01")]
    assert lc.is_unpatchable(rows[1]) and not lc.is_unpatchable(rows[0])


def test_unknown_cannot_be_declared():
    with pytest.raises(lc.LifecycleError, match="absence of a value"):
        lc.apply_support_status([host("app-01")], {"unknown": [".*"]})


def test_unmatched_patterns_are_reported():
    rows = [host("app-01")]
    block = {"retire": ["^app-", "^gone-"]}
    assert lc.unmatched_patterns(rows, block, "migration_strategy") == [
        "migration_strategy.retire: /^gone-/ matched no asset"]


def test_plan_marks_are_set_by_host_or_name():
    rows = [host("app-01"), host("app-02"), CryptoAsset(name="db cluster", data_state="at-rest")]
    lc.apply_plan_marks(rows, {"replaced_by": [r"^app-01\."], "retiring_by": [r"^db cluster$"]})
    assert [a.extra for a in rows] == [{"replaced_by": True}, {}, {"retiring_by": True}]


def test_a_plan_mark_must_be_a_list_of_patterns():
    with pytest.raises(lc.LifecycleError, match="list of regular expressions"):
        lc.apply_plan_marks([host("app-01")], {"retiring_by": "^app-"})


def test_an_unmatched_plan_mark_is_reported_under_its_key():
    assert lc.unmatched_patterns([host("app-01")], ["^app-", "^gone-"], "retiring_by") == [
        "retiring_by: /^gone-/ matched no asset"]


# ── Windows, against the bundled Microsoft tables ──

@pytest.fixture(scope="module")
def windows() -> dict:
    return config.load_yaml_strict(config.BUNDLED_DATA_DIR / "windows-lifecycle.yaml")


def device(version: str, edition: str = "", name: str = "", collected: str = "2026-01-15") -> CryptoAsset:
    extra = {lc.OS_VERSION_KEY: version}
    if edition:
        extra[lc.OS_EDITION_KEY] = edition
    if name:
        extra[lc.OS_NAME_KEY] = name
    return CryptoAsset(name="device", data_state="at-rest", collected_at=collected, extra=extra)


@pytest.mark.parametrize("kw, status, end", [
    ({"version": "10.0.26100.1000", "edition": "Enterprise"}, "supported", "2027-10-12"),
    ({"version": "10.0.26100.1000", "edition": "Professional"}, "supported", "2026-10-13"),
    ({"version": "10.0.19045.1000", "edition": "Education"}, "end-of-support", "2025-10-14"),
    ({"version": "10.0.19045", "edition": "Pro", "collected": "2025-10-14"}, "supported", "2025-10-14"),
    ({"version": "10.0.20348.100", "name": "Windows Server 2022 Datacenter",
      "collected": "2027-01-01"}, "security-only", "2031-10-14"),
    ({"version": "6.3.9600", "name": "Windows Server 2012 R2 Standard"}, "security-only", "2023-10-10"),
    ({"version": "10.0.19044.100", "name": "Windows 10 Enterprise LTSC 2021",
      "collected": "2027-06-01"}, "end-of-support", "2027-01-12"),
])
def test_windows_support_is_derived(windows, kw, status, end):
    a = device(**kw)
    counts = lc.derive_windows_support([a], windows)
    assert counts["matched"] == 1
    assert (a.support_status, a.support_end) == (status, end)
    assert a.extra[lc.SUPPORT_STATUS_BASIS_KEY] == lc.DERIVED


def test_a_band_is_derived_as_of_when_the_build_was_collected(windows):
    a = device("10.0.19045.1", "Education", collected="2025-09-01")
    b = device("10.0.19045.1", "Education", collected="2025-09-01")
    b.extra[lc.OS_COLLECTED_AT_KEY] = "2025-11-01"
    lc.derive_windows_support([a, b], windows)
    assert a.support_status == "supported" and b.support_status == "end-of-support"


def test_paid_extended_updates_are_recorded_as_a_condition(windows):
    a = device("6.3.9600", name="Windows Server 2012 R2 Standard")
    lc.derive_windows_support([a], windows)
    assert "Extended Security Updates" in a.extra[lc.SUPPORT_CONDITION_KEY]


@pytest.mark.parametrize("kw, reason", [
    ({"version": "10.0.26100.1000"}, "wrong_or_missing_edition"),
    ({"version": "10.0.26100.1000", "edition": "ServerStandard"}, "wrong_or_missing_edition"),
    ({"version": "10.0.12345.1", "edition": "Enterprise"}, "unrecognised_build"),
    ({"version": "10.0.17763.1", "name": "Windows Server 2022 Standard"}, "unrecognised_product"),
    ({"version": "10.0.17763.1", "name": "Windows Server 1999"}, "unrecognised_product"),
    ({"version": "10.0.26100.1000", "edition": "Enterprise", "collected": ""}, "uncollected_date"),
])
def test_a_near_match_is_left_unknown(windows, kw, reason):
    a = device(**kw)
    counts = lc.derive_windows_support([a], windows)
    assert counts[reason] == 1 and counts["matched"] == 0
    assert a.support_status == ""


def test_a_declared_status_is_never_overwritten(windows):
    a = device("10.0.19045.1", "Enterprise")
    a.support_status = "supported"
    lc.derive_windows_support([a], windows)
    assert a.support_status == "supported" and lc.SUPPORT_STATUS_BASIS_KEY not in a.extra


def stored(version: str, edition: str = "", name: str = "", *, status: str, end: str,
           condition: str = "") -> CryptoAsset:
    """A device as an earlier run stored it: derived against an older table, then more keys."""
    a = device(version, edition, name)
    a.support_status, a.support_end = status, end
    a.extra[lc.SUPPORT_STATUS_BASIS_KEY] = lc.DERIVED
    if condition:
        a.extra[lc.SUPPORT_CONDITION_KEY] = condition
    a.extra["owner"] = "example-team"
    return a


def test_without_rederive_a_stored_derivation_is_kept(windows):
    a = stored("10.0.26100.1000", "Enterprise", status="supported", end="2027-10-13")
    counts = lc.derive_windows_support([a], windows)
    assert (a.support_status, a.support_end) == ("supported", "2027-10-13")
    assert counts["matched"] == 0 and "cleared" not in counts


def test_rederive_replaces_a_stored_derivation_in_place(windows):
    a = stored("10.0.26100.1000", "Enterprise", status="supported", end="2027-10-13")
    keys = list(a.extra)
    counts = lc.derive_windows_support([a], windows, rederive=True)
    assert (a.support_status, a.support_end) == ("supported", "2027-10-12")
    assert list(a.extra) == keys
    assert (counts["matched"], counts["cleared"]) == (1, 0)


def test_rederive_keeps_a_condition_in_place_and_drops_one_no_longer_due(windows):
    server = stored("6.3.9600", name="Windows Server 2012 R2 Standard",
                    status="security-only", end="2023-10-11", condition="an older condition")
    keys = list(server.extra)
    client = stored("10.0.26100.1000", "Enterprise", status="security-only",
                    end="2027-10-13", condition="an older condition")
    lc.derive_windows_support([server, client], windows, rederive=True)
    assert list(server.extra) == keys
    assert "Extended Security Updates" in server.extra[lc.SUPPORT_CONDITION_KEY]
    assert server.support_end == "2023-10-10"
    assert lc.SUPPORT_CONDITION_KEY not in client.extra
    assert client.support_status == "supported"


def test_rederive_clears_a_row_the_table_no_longer_matches(windows):
    a = stored("10.0.12345.1", "Enterprise", status="supported", end="2030-01-01",
               condition="an older condition")
    counts = lc.derive_windows_support([a], windows, rederive=True)
    assert (a.support_status, a.support_end) == ("", "")
    assert lc.SUPPORT_STATUS_BASIS_KEY not in a.extra and lc.SUPPORT_CONDITION_KEY not in a.extra
    assert a.extra["owner"] == "example-team"
    assert (counts["cleared"], counts["unrecognised_build"], counts["matched"]) == (1, 1, 0)


def test_rederive_never_touches_a_declared_status(windows):
    a = device("10.0.19045.1", "Enterprise")
    a.support_status, a.support_end = "supported", "2099-01-01"
    counts = lc.derive_windows_support([a], windows, rederive=True)
    assert (a.support_status, a.support_end) == ("supported", "2099-01-01")
    assert lc.SUPPORT_STATUS_BASIS_KEY not in a.extra
    assert (counts["matched"], counts["cleared"]) == (0, 0)


def test_rederive_never_touches_a_software_lifecycle_derivation(windows):
    a = host("example-library", support_status="end-of-support", support_end="2001-01-01",
             extra={lc.LIFECYCLE_LINE_KEY: "example-line-1",
                    lc.SUPPORT_STATUS_BASIS_KEY: lc.DERIVED})
    before = dict(a.extra)
    counts = lc.derive_windows_support([a], windows, rederive=True)
    assert (a.support_status, a.support_end, a.extra) == ("end-of-support", "2001-01-01", before)
    assert counts["cleared"] == 0


def test_rederive_derives_a_row_with_no_status_as_before(windows):
    a = device("10.0.26100.1000", "Enterprise")
    counts = lc.derive_windows_support([a], windows, rederive=True)
    assert (a.support_status, a.support_end) == ("supported", "2027-10-12")
    assert counts["matched"] == 1


def test_a_non_windows_row_is_ignored(windows):
    a = host("app-01", extra={lc.OS_VERSION_KEY: "5.15.0"})
    assert lc.derive_windows_support([a], windows)["matched"] == 0


def test_summary_separates_declared_from_derived(windows):
    derived = device("10.0.26100.1", "Enterprise")
    lc.derive_windows_support([derived], windows)
    declared = host("db-01", support_status="end-of-life", migration_strategy="retire")
    out = lc.lifecycle_summary([derived, declared, host("app-01")])
    assert out["by_support_status"] == {"supported": 1, "end-of-life": 1, "unknown": 1}
    assert (out["support_declared"], out["support_derived"], out["unpatchable"]) == (1, 1, 1)
    assert out["declared_share"] == round(2 / 3, 3)


# ── software inventory rows ──

DATASET = {
    "schema": 1,
    "sources": {"vendor": {"url": "https://vendor.example/lifecycle", "read": "2000-01-01", "says": "x"},
                "other": {"url": "https://other.example/lifecycle", "read": "2000-01-01", "says": "x"}},
    "lines": [
        {"id": "widget-2", "match": [{"kind": "application", "product_pattern": r"Widget Server 2(\.\d+)*"}],
         "variants": [{"name": "vendor", "source": "vendor", "phases": [
             {"until": "2030-06", "band": "supported"},
             {"until": "2032-12-31", "band": "security-only", "condition": "paid support"}],
             "after": "end-of-support"}]},
        {"id": "widget-3", "match": [{"kind": "application", "product": "Widget Server",
                                      "version_pattern": r"3(\.\d+)*"}],
         "variants": [{"name": "vendor", "source": "vendor",
                       "phases": [{"until": "2035-01-31", "band": "supported"}], "after": "unknown"},
                      {"name": "other", "source": "other",
                       "phases": [{"until": "2034-01-31", "band": "supported"}], "after": "end-of-life"}]},
        {"id": "gadget-os-1", "match": [{"kind": "os", "product_pattern": r"Gadget OS 1.*"}],
         "variants": [{"name": "vendor", "source": "vendor", "known_from": "2020-01-01",
                       "phases": [{"until": "2040-01-01", "band": "supported"}], "after": "end-of-life"}]},
    ],
}


@pytest.mark.parametrize("on, band, condition", [
    ("2030-05-31", "supported", ""),
    ("2030-06-15", None, ""),            # inside a month-only boundary: undetermined
    ("2030-07-01", "security-only", "paid support"),
    ("2032-12-31", "security-only", "paid support"),
    ("2033-01-01", "end-of-support", ""),
])
def test_variant_band_reads_each_phase_inclusively(on, band, condition):
    variant = DATASET["lines"][0]["variants"][0]
    got, cond, _until = lc.variant_band(variant, date.fromisoformat(on))
    assert (got, cond) == (band, condition)


def test_known_from_and_unknown_after_leave_the_band_undetermined():
    v = DATASET["lines"][2]["variants"][0]
    assert lc.variant_band(v, date(2019, 12, 31))[0] is None
    assert lc.variant_band(DATASET["lines"][1]["variants"][0], date(2036, 1, 1))[0] is None


def test_variants_that_disagree_give_unknown_with_the_reason():
    line = DATASET["lines"][1]
    assert lc.line_support(line, date(2033, 1, 1))["band"] == "supported"
    out = lc.line_support(line, date(2034, 6, 1))
    assert out["band"] == lc.UNKNOWN_SUPPORT and "disagree" in out["reason"]


def test_matching_is_whole_string_only():
    assert [x["id"] for x in lc.match_lines(DATASET, "application", "Widget Server 2.1", "")] == ["widget-2"]
    assert [x["id"] for x in lc.match_lines(DATASET, "application", "widget  server", "3.0")] == ["widget-3"]
    assert lc.match_lines(DATASET, "application", "Widget Server 2.1 Beta", "") == []
    assert lc.match_lines(DATASET, "os", "Widget Server 2.1", "") == []


def test_census_rows_are_graded_at_both_dates():
    rows = [
        {"source": "inv", "source_date": "2031-01-01", "kind": "application",
         "product": "Widget Server 2.4", "population": 10},
        {"source": "inv", "kind": "os", "product": "Mystery OS 9"},
        {"source": "inv", "kind": "application", "product": "Unlisted App"},
        {"source": "inv", "kind": "application", "product": "WS2", "version": "x"},
    ]
    aliases = [{"source": "inv", "product": "ws2", "version": "X", "line": "widget-2"}]
    out, counts = lc.derive_census_support(rows, DATASET, "2033-06-01", aliases)
    assert counts == {"matched": 2, "ambiguous": 0, "unmatched": 2}
    graded = out[0]
    assert (graded["line"], graded["band_at_source_date"], graded["band_at_as_of"]) == (
        "widget-2", "security-only", "end-of-support")
    assert graded["condition_at_source_date"] == "paid support"
    assert graded["vendor_sources"] == "https://vendor.example/lifecycle"
    assert out[1]["reason"].startswith("no lifecycle line")      # an unmatched OS is reported
    assert out[2]["matched_by"] == "alias"                       # an unmatched app is not


def test_the_caller_chooses_which_unmatched_kinds_are_listed():
    rows = [{"source": "inv", "kind": "os", "product": "Mystery OS 9"},
            {"source": "inv", "kind": "service", "product": "Example Hosted Database"},
            {"source": "inv", "kind": "application", "product": "Unlisted App"}]
    out, counts = lc.derive_census_support(rows, DATASET, "2030-01-01",
                                           report_unmatched_kinds=("os", "service"))
    assert counts["unmatched"] == 3
    assert [r["kind"] for r in out] == ["os", "service"]
    out, counts = lc.derive_census_support(rows, DATASET, "2030-01-01",
                                           report_unmatched_kinds=())
    assert out == [] and counts["unmatched"] == 3
    with pytest.raises(TypeError):
        lc.derive_census_support(rows, DATASET, "2030-01-01", report_unmatched_kinds="os")


def test_a_row_matching_two_lines_is_ambiguous():
    dataset = {"lines": [dict(DATASET["lines"][0], id="a"), dict(DATASET["lines"][0], id="b")]}
    out, counts = lc.derive_census_support(
        [{"source": "inv", "kind": "application", "product": "Widget Server 2"}], dataset, "2030-01-01")
    assert counts["ambiguous"] == 1 and out[0]["reason"] == "ambiguous: matches a, b"


def test_an_alias_to_an_unknown_line_is_refused():
    with pytest.raises(lc.LifecycleError):
        lc.derive_census_support([], DATASET, "2030-01-01",
                                 [{"source": "inv", "product": "x", "line": "nope"}])


def test_the_bundled_software_table_grades_a_known_line():
    dataset = config.load_software_lifecycle()
    out, counts = lc.derive_census_support(
        [{"source": "inv", "kind": "os", "product": "Rocky Linux 9.3", "source_date": "2026-01-01"}],
        dataset, "2026-01-01")
    assert counts["matched"] == 1
    assert (out[0]["line"], out[0]["band_at_as_of"]) == ("rocky-9", "supported")


@pytest.mark.parametrize(("version", "full", "security", "paid"), [
    ("4.20", "2026-05-03", "2027-04-21", "2027-10-21"),
    ("4.21", None, None, ""),
    ("4.22", "2026-12-31", "2027-12-31", "2028-06-30")])
def test_an_even_openshift_release_has_a_paid_extended_update_term(version, full, security, paid):
    [line] = [x for x in config.load_software_lifecycle()["lines"] if x["id"] == f"openshift-{version}"]
    dates = lc.line_dates(line)
    if paid:
        assert (dates["full"], dates["security"]) == (full, security)
        assert dates["paid"] == [(paid, "paid Extended Update Support add-on")]
    else:
        assert dates["paid"] == []


def test_windows_dates_keep_each_end_apart():
    row = {"product": "Example Server", "mainstream_end": "2030-01-08", "extended_end": "2035-01-09",
           "esu_end": "2038-01-12"}
    dates = lc.windows_dates(row)
    assert (dates["full"], dates["security"], dates["paid"][0][0]) == (
        "2030-01-08", "2035-01-09", "2038-01-12")
    only = lc.windows_dates({"product": "Example Server", "mainstream_end": "2030-01-08"})
    assert (only["full"], only["security"], only["paid"]) == ("", "2030-01-08", [])


def test_a_windows_release_is_found_in_either_table():
    tables = {"windows_server": [{"product": "Example Server"}],
              "windows_ltsc": [{"product": "Example LTSC"}]}
    assert lc.windows_product_row(tables, "example  ltsc") == {"product": "Example LTSC"}
    assert lc.windows_product_row(tables, "Example") is None
    assert lc.windows_product_row(tables, "") is None
