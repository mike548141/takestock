"""The report view (`takestock.report_view`) and the `takestock view` command."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
from pathlib import Path

import pytest
from schema_check import problems

from takestock import cli, config, report_view
from takestock.exits import EXIT_CLEAN, EXIT_ERROR
from takestock.model import CryptoAsset, dump_assets, to_cyclonedx

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "example-widgets"
STAMP = "2030-02-01T0405Z"
EARLIER = "2030-01-01T0405Z"
PROFILE = {"organisation": "Example Widgets Ltd"}


def _assets(ws: Path) -> list[CryptoAsset]:
    return [
        CryptoAsset(name="mail.example.test:25", data_state="in-transit", protocol="smtp",
                    host="mail.example.test", port="25", source="plaintext_scan",
                    verdict="weak", flags=["plaintext:smtp"],
                    notes=f"listed in {ws / 'inbox' / 'hosts.csv'}"),
        CryptoAsset(name="www.example.test:443", data_state="in-transit", protocol="tls",
                    host="www.example.test", port="443", source="tls_scan", verdict="strong"),
    ]


def _observation(ws: Path, stamp: str = STAMP, *, rerun: dict | None = None) -> Path:
    obs = ws / "observations" / stamp
    (obs / "raw").mkdir(parents=True)
    assets = _assets(ws)
    summary: dict = {
        "total_assets": len(assets), "by_verdict": {"weak": 1, "strong": 1},
        "gaps": [f"not collected: {ws / 'inbox' / 'flows.json'} was not supplied"],
        "complete": True, "collector_failures": [],
        "observation": {"stamp": stamp, "organisation": "Example Widgets Ltd",
                        "target": str(ws / "targets" / "example-widgets.yaml"),
                        "scan": False, "failed_collectors": []},
        "plugins": {"estate": {"summary": {"classes": []}},
                    "flows": {"input": str(ws / "inbox" / "flows.json")}},
    }
    if rerun is not None:
        summary["rerun"] = rerun
    (obs / "assets.json").write_text(json.dumps(dump_assets(assets)))
    (obs / "summary.json").write_text(json.dumps(summary))
    (obs / "bom.cdx.json").write_text(json.dumps(to_cyclonedx(assets, {})))
    return obs


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "work"
    ws.mkdir()
    config.set_workspace(ws)
    return ws


def test_a_built_view_matches_the_bundled_schema(workspace: Path):
    view = report_view.build(_observation(workspace), PROFILE, at="2030-02-01T0500Z")
    assert problems(view, report_view.schema()) == []
    assert list(view) == ["format", "version", "observation", "rows", "summary", "diff",
                          "stages", "evidence", "labels", "markdown"]
    assert (view["format"], view["version"]) == (report_view.FORMAT, report_view.VERSION)
    assert len(view["rows"]) == len(view["evidence"]["rows"]) == 2
    assert view["diff"] is None
    assert {"executive", "architect", "engineer"} <= set(view["stages"])
    assert view["observation"]["disposition_set"]["state"] == "not-recorded"
    assert view["markdown"] == [list(p) for p in report_view.MARKDOWN_PATHS]


def test_the_view_names_no_path_of_the_machine(workspace: Path):
    view = report_view.build(_observation(workspace), PROFILE)
    text = json.dumps(view)
    assert str(workspace) not in text and str(Path.home()) not in text
    assert "target_absolute" not in view["observation"]
    assert view["observation"]["target"] == "example-widgets.yaml"
    assert view["rows"][0]["notes"] == "listed in inbox/hosts.csv"
    assert view["summary"]["gaps"][0] == "not collected: inbox/flows.json was not supplied"


def test_an_inbox_given_to_build_is_written_relative_too(workspace: Path, tmp_path: Path):
    inbox = tmp_path / "supplied"
    inbox.mkdir()
    obs = _observation(workspace)
    summary = json.loads((obs / "summary.json").read_text())
    summary["gaps"].append(f"not collected: {inbox / 'register.json'} is empty")
    (obs / "summary.json").write_text(json.dumps(summary))
    view = report_view.build(obs, PROFILE, inbox=inbox)
    assert "not collected: inbox/register.json is empty" in view["summary"]["gaps"]


def test_paths_are_rewritten_only_as_whole_paths(tmp_path: Path):
    roots = [(tmp_path / "work", ""), (tmp_path / "work" / "inbox", "inbox"),
             (tmp_path, "~")]
    value = {"a": f"{tmp_path}/work/inbox/a.csv", "b": f"{tmp_path}/work/x/b.csv",
             "c": f"{tmp_path}/workshop/c.csv", "d": f"see {tmp_path}/work",
             f"{tmp_path}/work/k": 1}
    out = report_view.portable(value, roots)
    assert out == {"a": "inbox/a.csv", "b": "x/b.csv", "c": "~/workshop/c.csv",
                   "d": "see .", "k": 1}
    assert report_view.machine_paths(out, roots) == []
    assert report_view.machine_paths(value, roots) == ["a", "b", "c", "d", "<key>"]


def test_a_view_that_still_names_a_machine_path_is_refused(tmp_path: Path):
    # A root whose replacement is the root itself: the rewrite leaves it in place.
    with pytest.raises(ValueError, match="path of this machine"):
        report_view.assemble([], {}, {"timestamp": STAMP}, stages={"note": str(tmp_path)},
                             roots=[(tmp_path, str(tmp_path))])


def test_the_run_record(workspace: Path):
    summary = {"observation": {"stamp": STAMP, "organisation": "Example Widgets Ltd",
                               "target": "targets/example-widgets.yaml", "scan": True,
                               "failed_collectors": ["tls_scan"],
                               "dispositions_digest": "sha256:abc"},
               "collector_failures": ["tls_scan: refused"], "complete": False,
               "carried_scan": {"from": EARLIER}}
    bom = {"tools": {"components": [{"name": "takestock", "version": "0.1.0"}]}}
    assert report_view.run_record(summary, bom) == {
        "timestamp": STAMP, "org": "Example Widgets Ltd", "tool": "takestock 0.1.0",
        "target": "targets/example-widgets.yaml", "degraded": True, "active_scan": True,
        "failed_collectors": ["tls_scan"], "carried_scan": {"from": EARLIER},
        "dispositions_digest": "sha256:abc", "complete": False}


def test_a_derived_observation_names_the_full_one(workspace: Path):
    rerun = {"from_observation": EARLIER, "plugins": ["estate"]}
    view = report_view.build(_observation(workspace, rerun=rerun), PROFILE)
    held = view["observation"]["derived_from"]
    assert (held["observation"], held["reread"], held["readers"]) == (EARLIER, STAMP, ["estate"])
    assert problems(view, report_view.schema()) == []


def test_the_plugin_summaries_a_staged_report_reads_are_lifted():
    summary = {"plugins": {"estate": {"summary": {"classes": [1]}, "input": "x"}},
               "normalise": {"lifecycle_unmatched": ["row"]}, "third_party": {"kept": 1}}
    out = report_view.lift_summary(summary)
    assert out["estate"] == {"classes": [1]} and out["plugins"]["estate"] == {"input": "x"}
    assert out["third_party"] == {"kept": 1}
    assert out["flows"]["channels"] == []
    assert out["lifecycle_warnings"] == ["row"]


def test_a_comparison_is_carried_when_an_earlier_observation_is_named(workspace: Path):
    earlier = _observation(workspace, EARLIER)
    view = report_view.build(_observation(workspace), PROFILE, earlier)
    assert view["diff"]["prev_timestamp"] == EARLIER
    assert problems(view, report_view.schema()) == []


def test_labels_carry_the_profile_tracks_and_take_overrides():
    out = report_view.labels(PROFILE, {"same_fact": "Ours."})
    assert out["verdicts"][0] == "weak" and out["verdicts"][-1] == "n/a"
    assert out["tracks"]["no-action"] == "No action"
    assert out["same_fact"] == "Ours."


def test_the_view_command_writes_the_file(workspace: Path, capsys):
    obs = _observation(workspace)
    (workspace / "targets").mkdir()
    (workspace / "targets" / "example-widgets.yaml").write_text(
        "organisation: Example Widgets Ltd\n")
    out = workspace / "view.json"
    code = cli.main(["view", str(obs), "--target", "example-widgets", "--out", str(out),
                     "--workspace", str(workspace)])
    assert code == EXIT_CLEAN, capsys.readouterr().err
    view = json.loads(out.read_text())
    assert problems(view, report_view.schema()) == []
    assert capsys.readouterr().out.strip() == "view.json"


def test_the_view_command_refuses_an_unfinished_observation(workspace: Path, capsys):
    obs = workspace / "observations" / STAMP
    obs.mkdir(parents=True)
    (workspace / "targets").mkdir()
    (workspace / "targets" / "example-widgets.yaml").write_text(
        "organisation: Example Widgets Ltd\n")
    code = cli.main(["view", str(obs), "--target", "example-widgets",
                     "--workspace", str(workspace)])
    assert code == EXIT_ERROR
    assert "did not finish" in capsys.readouterr().err


def test_the_sample_observed_offline(tmp_path: Path, monkeypatch, capsys):
    """The sample's own observation, offline, gives a view the schema holds."""
    def no_way_out(*args, **kwargs):
        raise AssertionError(f"an offline run reached out: {args!r}")

    monkeypatch.setattr(socket, "create_connection", no_way_out)
    monkeypatch.setattr(subprocess, "run", no_way_out)
    shutil.copytree(SAMPLE / "targets", tmp_path / "targets")
    common = ["--workspace", str(tmp_path), "--inbox", str(SAMPLE / "exports")]
    assert cli.main(["observe", "example-widgets", "--offline", *common]) in (0, 1)
    obs = sorted((tmp_path / "observations").glob("20*"))[-1]
    assert cli.main(["view", str(obs), "--target", "example-widgets", *common]) == EXIT_CLEAN
    view = json.loads((obs / report_view.FILE_NAME).read_text())
    assert problems(view, report_view.schema()) == []
    assert len(view["rows"]) == len(json.loads((obs / "assets.json").read_text()))
    text = json.dumps(view)
    for place in (tmp_path, SAMPLE, Path.home()):
        assert str(place) not in text
