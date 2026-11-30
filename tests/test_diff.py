"""Comparing two observations (`takestock.diff`) and the `takestock diff` command."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from takestock import cli, diff
from takestock.exits import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS
from takestock.model import CryptoAsset, to_cyclonedx

EARLY = "2030-02-01T0405Z"
LATE = "2030-02-02T0405Z"


def _asset(name: str, verdict: str = "strong", flags: tuple[str, ...] = (),
           source: str = "tls_probe", source_class: str = "public", **kw: str) -> CryptoAsset:
    return CryptoAsset(name=name, data_state="in-transit", protocol="tls",
                       host=name, port="22", verdict=verdict, flags=list(flags),
                       source=source, source_class=source_class, **kw)


def _obs(root: Path, stamp: str, assets: list[CryptoAsset], *,
         failures: list[str] | None = None, failed: tuple[str, ...] = ()) -> Path:
    d = root / stamp
    d.mkdir(parents=True)
    (d / "bom.cdx.json").write_text(json.dumps(to_cyclonedx(assets, {})))
    (d / "summary.json").write_text(json.dumps({
        "observation": {"stamp": stamp, "failed_collectors": list(failed)},
        "collector_failures": failures or []}))
    return d


def _pair(tmp_path: Path, before: list[CryptoAsset], after: list[CryptoAsset],
          **kw) -> tuple[Path, Path]:
    return _obs(tmp_path, EARLY, before), _obs(tmp_path, LATE, after, **kw)


# ── the structured comparison ────────────────────────────────────────────────

def test_added_removed_and_changed(tmp_path):
    a, b = _pair(tmp_path,
                 [_asset("a.example.test"), _asset("b.example.test"),
                  _asset("c.example.test", flags=("weak-dh",))],
                 [_asset("a.example.test", verdict="weak"), _asset("c.example.test"),
                  _asset("d.example.test", verdict="weak")])
    d = diff.diff_observations(a, b)
    assert d["prev_timestamp"] == EARLY and d["curr_timestamp"] == LATE
    assert [x["name"] for x in d["added"]] == ["d.example.test"]
    assert [x["name"] for x in d["removed"]] == ["b.example.test"]
    assert d["verdict_changed"] == [{"name": "a.example.test", "from": "strong", "to": "weak"}]
    assert d["flag_changed"] == [{"name": "c.example.test", "verdict": "strong",
                                  "added": [], "removed": ["weak-dh"]}]
    assert [(x["name"], x["kind"]) for x in d["changed"]] == [
        ("a.example.test", "worsened"), ("c.example.test", "detail-changed")]
    assert d["changed"][1]["findings_cleared"] == ["weak-dh"]
    assert d["counts"] == {"added": 1, "removed": 1, "coverage_lost": 0,
                           "removed_by_lost_coverage": 0, "verdict_changed": 1,
                           "flag_changed": 1, "changed": 2,
                           "change_kinds": {"worsened": 1, "detail-changed": 1}}
    assert d["bom_ref_collisions"] == {"prev": 0, "curr": 0}
    json.dumps(d)  # the comparison is JSON as it stands


def test_change_kind_reads_the_instrument_before_the_grade():
    def k(bv, bc, av, ac):
        return diff.change_kind({"verdict": bv, "source_class": bc},
                                {"verdict": av, "source_class": ac})
    assert k("unknown", "unknown", "weak", "public") == "measurement-gained"
    assert k("weak", "public", "unknown", "unknown") == "measurement-lost"
    assert k("weak", "", "weak", "public") == "measurement-gained"   # missing = unmeasured
    assert k("strong", "public", "weak", "public") == "worsened"
    assert k("weak", "public", "pqc", "private") == "improved"
    assert k("weak", "public", "weak", "public") == "detail-changed"
    assert k("weak", "public", "n/a", "public") == "reclassified"
    assert k("unknown", "public", "weak", "public") == "grade-gained"
    assert k("weak", "public", "unknown", "public") == "grade-lost"


def test_flags_split_into_findings_and_readings(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test")],
                 [_asset("a.example.test", flags=("weak-dh", "ungraded:x"))])
    (x,) = diff.diff_observations(a, b)["changed"]
    assert x["findings_gained"] == ["weak-dh"]
    assert x["readings_gained"] == ["ungraded:x"]


def test_a_standards_reading_alone_is_a_change(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test", standards_verdict="non-conformant",
                                   standards_requirement="R1")],
                 [_asset("a.example.test")])
    (x,) = diff.diff_observations(a, b)["changed"]
    assert (x["kind"], x["standards_from"], x["standards_to"], x["standards_requirement"]) == (
        "detail-changed", "non-conformant", "", "R1")
    assert diff.diff_observations(a, b)["verdict_changed"] == []


def test_a_silent_collector_is_lost_coverage_not_removal(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test"), _asset("b.example.test", source="ct")],
                 [_asset("a.example.test")])
    d = diff.diff_observations(a, b)
    assert d["coverage_lost"] == [{"source": "ct", "was": 1, "now": 0,
                                   "reason": diff.REASON_SILENT}]
    assert d["removed"] == []
    assert [x["name"] for x in d["removed_by_lost_coverage"]] == ["b.example.test"]
    assert d["counts"]["removed_by_lost_coverage"] == 1


def test_a_collector_that_failed_but_still_produced_is_lost_coverage(tmp_path):
    a, b = _pair(tmp_path,
                 [_asset("a.example.test", source="ct"), _asset("b.example.test", source="ct")],
                 [_asset("a.example.test", source="ct")],
                 failures=["ct: timed out"], failed=("ct",))
    d = diff.diff_observations(a, b)
    assert d["coverage_lost"] == [{"source": "ct", "was": 2, "now": 1,
                                   "reason": diff.REASON_FAILED}]
    assert d["curr_degraded"] is True and d["prev_degraded"] is False


def test_failed_collectors_may_be_a_comma_separated_string():
    prev = diff.Side({"r1": {"name": "a", "verdict": "strong", "flags": [], "source": "ct"}},
                     {"timestamp": EARLY})
    curr = diff.Side(dict(prev.components), {"timestamp": LATE, "failed_collectors": "ct, x"})
    assert diff.compare(prev, curr)["coverage_lost"][0]["reason"] == diff.REASON_FAILED


def test_index_reads_the_namespaces_it_is_given_and_counts_collisions():
    bom = {"components": [
        {"name": "a", "bom-ref": "r1", "properties": [
            {"name": "other:verdict", "value": "weak"},
            {"name": "takestock:source", "value": "ct"}]},
        {"name": "b", "bom-ref": "r1", "properties": [
            {"name": "other:verdict", "value": "pqc"}]},
    ]}
    index, collisions = diff.index_components(bom["components"])
    assert index["r1"]["verdict"] == "?" and collisions == 1
    index, _ = diff.index_components(bom["components"][:1], namespaces=("other", "takestock"))
    assert (index["r1"]["verdict"], index["r1"]["source"]) == ("weak", "ct")
    side = diff.side_from_bom(bom, {"timestamp": EARLY}, namespaces=("other",))
    assert side.collisions == 1 and side.components["r1"]["name"] == "b"


def test_regressions_and_exit_code(tmp_path):
    a, b = _pair(tmp_path,
                 [_asset("a.example.test"), _asset("b.example.test"),
                  _asset("c.example.test"), _asset("e.example.test", verdict="unknown")],
                 [_asset("a.example.test", verdict="weak"), _asset("b.example.test",
                  flags=("weak-dh", "ungraded:x")),
                  _asset("c.example.test", flags=("ungraded:y",)),
                  _asset("d.example.test", verdict="weak"),
                  _asset("e.example.test", verdict="weak")])
    d = diff.diff_observations(a, b)
    regs = diff.regressions(d)
    assert regs == [
        {"kind": "verdict-worsened", "name": "a.example.test", "from": "strong", "to": "weak"},
        {"kind": "new-weak-asset", "name": "d.example.test", "verdict": "weak"},
        {"kind": "flags-gained", "name": "b.example.test", "added": ["weak-dh"]},
    ]
    assert diff.exit_code(d) == EXIT_FINDINGS
    assert diff.exit_code(d, []) == EXIT_CLEAN
    assert diff.exit_code({**d, "coverage_lost": [{"source": "ct"}]}, regs) == EXIT_ERROR


# ── choosing a baseline ──────────────────────────────────────────────────────

def test_find_previous_skips_degraded_and_unfinished(tmp_path):
    sound = _obs(tmp_path, "2030-02-01T0405Z", [_asset("a.example.test")])
    _obs(tmp_path, "2030-02-02T0405Z", [_asset("a.example.test")], failures=["ct: x"])
    (tmp_path / "2030-02-03T0405Z").mkdir()                       # did not finish
    now = _obs(tmp_path, "2030-02-04T0405Z", [_asset("a.example.test")])
    assert diff.find_previous_observation(now) == sound
    assert diff.find_previous_observation(sound) is None
    assert diff.is_usable_baseline(tmp_path / "2030-02-03T0405Z") is False


def test_find_previous_takes_a_listing_and_a_reader(tmp_path):
    a = tmp_path / "2030-02-01T0405Z"
    b = tmp_path / "2030-02-02T0405Z"
    got = diff.find_previous_observation(
        b, listing=lambda root: [a, b], read=lambda p: {"degraded": False})
    assert got == a


# ── Markdown ─────────────────────────────────────────────────────────────────

def test_markdown_puts_the_warnings_first(tmp_path):
    a = _obs(tmp_path, EARLY, [_asset("a.example.test"), _asset("b.example.test", source="ct")],
             failures=["x"])
    b = _obs(tmp_path, LATE, [_asset("a.example.test", verdict="weak")])
    md = diff.render_markdown(diff.diff_observations(a, b))
    order = [md.index(h) for h in ("# Changes between two observations",
                                    "## The earlier observation is degraded",
                                    "## Coverage lost", "## Changed")]
    assert order == sorted(order)
    assert "- `ct`: 1 asset(s) before, 0 now (collector produced nothing)" in md
    assert "- worsened: **a.example.test**, grade `strong` to `weak`" in md
    assert "changed: 1 (worsened 1)" in md


def test_markdown_names_a_measurement_change_and_its_instrument(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test", verdict="unknown", source_class="unknown")],
                 [_asset("a.example.test", verdict="weak", flags=("weak-dh",),
                         source_name="the TLS probe")])
    md = diff.render_markdown(diff.diff_observations(a, b))
    assert "1 of these 1 change(s) are changes in what was measured" in md
    assert "  - instrument: source class `unknown` to the TLS probe" in md
    assert "  - 1 finding visible for the first time: `weak-dh`" in md


def test_markdown_standards_note(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test", standards_verdict="non-conformant",
                                   standards_requirement="R1")],
                 [_asset("a.example.test")])
    md = diff.render_markdown(diff.diff_observations(a, b))
    assert "  - standards reading: `non-conformant` to _nothing recorded_ (R1)" in md
    assert md.rstrip().endswith("a check that no longer ran.")


def test_markdown_takes_its_words_from_a_wording(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test")], [_asset("a.example.test", verdict="weak")])
    kinds = {k: (f"<{k}>", "means") for k in diff.CHANGE_KINDS}
    w = diff.Wording(kinds=kinds, title="# Ours", change_moved="* {label} {name} {before}>{after}")
    md = diff.render_markdown(diff.diff_observations(a, b), w)
    assert md.startswith("# Ours\n")
    assert "* <worsened> a.example.test strong>weak" in md
    assert "- **<worsened>** — means" in md


# ── the short summary ────────────────────────────────────────────────────────

def test_what_changed_with_no_comparison(tmp_path):
    out = diff.write_what_changed(tmp_path / diff.WHAT_CHANGED_FILE, diff.trend(None),
                                  organisation="Example Widgets", observed=LATE)
    text = out.read_text()
    assert text.startswith(f"# What changed since the previous observation\n\n"
                           f"Example Widgets · observed {LATE}\n")
    assert "there is no earlier observation" in text
    derived = {"available": False, "reason": "derived", "derived_from": EARLY}
    assert "Nothing to compare: this observation is derived." in diff.render_what_changed(derived)


def test_what_changed_counts_kinds_and_warnings(tmp_path):
    a, b = _pair(tmp_path, [_asset("a.example.test", verdict="unknown", source_class="unknown"),
                            _asset("b.example.test", source="ct")],
                 [_asset("a.example.test", verdict="weak")])
    t = diff.trend(diff.diff_observations(a, b))
    assert t["trustworthy"] is False and t["removed_by_lost_coverage"] == 1
    w = diff.Wording(what_preamble="Kept for the operator.")
    text = diff.render_what_changed(t, organisation="Example Widgets", observed=LATE, wording=w)
    assert "Kept for the operator.\n" in text
    assert f"Compared with the observation of {EARLY}:" in text
    assert "| Grade changed | 1 |" in text
    assert "| measurement gained | 1 |" in text
    assert "1 of them are changes in what was measured" in text
    assert "1 asset(s) may be missing rather than gone." in text


# ── the command ──────────────────────────────────────────────────────────────

def test_command_prints_writes_and_exits(tmp_path, capsys):
    a, b = _pair(tmp_path, [_asset("a.example.test")], [_asset("a.example.test", verdict="weak")])
    assert cli.main(["diff", str(a), str(b)]) == EXIT_FINDINGS
    printed = capsys.readouterr().out
    assert (b / diff.CHANGES_FILE).read_text() == printed
    (b / diff.CHANGES_FILE).write_text("edited by hand\n")
    assert cli.main(["diff", str(a), str(b)]) == EXIT_FINDINGS
    assert (b / diff.CHANGES_FILE).read_text() == "edited by hand\n"
    assert "not replaced" in capsys.readouterr().err
    assert cli.main(["diff", str(a), str(b), "--force"]) == EXIT_FINDINGS
    assert (b / diff.CHANGES_FILE).read_text() == printed


def test_command_json_and_no_write(tmp_path, capsys):
    a, b = _pair(tmp_path, [_asset("a.example.test"), _asset("b.example.test", source="ct")],
                 [_asset("a.example.test")])
    assert cli.main(["diff", str(a), str(b), "--format", "json", "--no-write"]) == EXIT_ERROR
    out = capsys.readouterr()
    data = json.loads(out.out)
    assert data["regressions"] == [] and data["coverage_lost"][0]["source"] == "ct"
    assert not (b / diff.CHANGES_FILE).exists()
    assert "lost coverage" in out.err


def test_command_on_an_unfinished_observation_is_an_error(tmp_path, capsys):
    a = _obs(tmp_path, EARLY, [_asset("a.example.test")])
    assert cli.main(["diff", str(a), str(tmp_path / "missing")]) == EXIT_ERROR
    assert "takestock diff:" in capsys.readouterr().err
    b = _obs(tmp_path, LATE, [_asset("a.example.test")])
    (b / "summary.json").write_text("{not json")
    assert cli.main(["diff", str(a), str(b)]) == EXIT_ERROR
    assert cli.main(["diff", str(a), str(tmp_path)]) == EXIT_ERROR   # no inventory


@pytest.mark.parametrize("kind", diff.CHANGE_KINDS)
def test_every_kind_has_default_words(kind):
    label, meaning = diff.DEFAULT_WORDING.kinds[kind]
    assert label and meaning
