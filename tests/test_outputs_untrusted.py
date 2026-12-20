"""Writing into an observation folder someone else supplied changes nothing outside it.

``takestock cmdb``, ``takestock requirements`` and ``takestock comply`` write
into the observation folder unless told otherwise. Each test plants a link, or
a second name for a file outside, where a writer is about to write, and
asserts that the file outside is unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path

import cmdbfake
import pytest

from takestock import cli, config, requirements

KEEP = "not theirs\n"


@pytest.fixture()
def outside(tmp_path: Path) -> Path:
    folder = tmp_path / "outside"
    folder.mkdir()
    (folder / "precious.txt").write_text(KEEP)
    return folder


def _untouched(outside: Path) -> None:
    assert (outside / "precious.txt").read_text() == KEEP
    assert [p.name for p in outside.iterdir()] == ["precious.txt"]


def _plant(at: Path, outside: Path, how: str) -> None:
    at.parent.mkdir(parents=True, exist_ok=True)
    if how == "link":
        at.symlink_to(outside / "precious.txt")
    else:
        at.hardlink_to(outside / "precious.txt")


@pytest.mark.parametrize("how", ["link", "second name"])
@pytest.mark.parametrize("name", ["cmdb.json", "keys.jsonl", "cmdb.xlsx", "csv/server.csv",
                                  "csv/relationships.csv"])
def test_the_register_is_not_written_through_a_planted_file(tmp_path, outside, name, how):
    obs = cmdbfake.write_observation(tmp_path / "observations")
    at = obs / "cmdb" / name
    _plant(at, outside, how)
    assert cli.main(["cmdb", str(obs)]) == 0
    _untouched(outside)
    assert not at.is_symlink() and at.stat().st_nlink == 1 and at.stat().st_size > 0


@pytest.mark.parametrize("folder", ["cmdb", "cmdb/csv"])
def test_the_register_is_not_written_into_a_planted_folder_link(tmp_path, outside, folder, capsys):
    obs = cmdbfake.write_observation(tmp_path / "observations")
    link = obs / folder
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside)
    assert cli.main(["cmdb", str(obs)]) == 2
    assert "is a link" in capsys.readouterr().err
    _untouched(outside)


@pytest.mark.parametrize("how", ["link", "second name"])
@pytest.mark.parametrize("name", ["requirements.md", "requirements.json", "requirements.xlsx"])
def test_requirements_are_not_written_through_a_planted_file(tmp_path, outside, name, how):
    out = tmp_path / "observation" / "requirements"
    _plant(out / name, outside, how)
    requirements.write_outputs([], out)
    _untouched(outside)
    assert not (out / name).is_symlink() and (out / name).stat().st_nlink == 1


def test_requirements_are_not_written_into_a_planted_folder_link(tmp_path, outside):
    out = tmp_path / "requirements"
    out.symlink_to(outside)
    with pytest.raises(ValueError, match="is a link"):
        requirements.write_outputs([], out)
    _untouched(outside)


@pytest.mark.parametrize("how", ["link", "second name"])
def test_a_standards_note_is_not_written_through_a_planted_file(tmp_path, outside, how):
    (tmp_path / "targets").mkdir()
    (tmp_path / "targets" / "example.yaml").write_text(
        "name: example\ndiscovery:\n  email_domains: [example.com]\n")
    obs = tmp_path / "observations" / "2030-01-31T0930Z"
    obs.mkdir(parents=True)
    (obs / "assets.json").write_text(json.dumps([]))
    config.set_workspace(tmp_path)
    note = obs / "sge-note.html"
    _plant(note, outside, how)
    cli.main(["comply", "sge", str(obs), "example"])
    _untouched(outside)
    assert not note.is_symlink() and "<html" in note.read_text().lower()


def _linked_latest(tmp_path: Path, outside: Path) -> Path:
    root = tmp_path / "observations"
    cmdbfake.write_observation(root)
    (root / "latest").symlink_to(outside)
    return root / "latest"


@pytest.mark.parametrize("command", ["cmdb", "requirements"])
def test_a_report_is_not_written_through_a_linked_observation_folder(tmp_path, outside, command,
                                                                     capsys):
    latest = _linked_latest(tmp_path, outside)
    (outside / "assets.json").write_text(json.dumps([]))
    assert cli.main([command, str(latest)]) == 2
    assert "leads outside" in capsys.readouterr().err
    assert sorted(p.name for p in outside.iterdir()) == ["assets.json", "precious.txt"]


def test_a_standards_note_is_not_written_through_a_linked_observation_folder(tmp_path, outside):
    (tmp_path / "targets").mkdir()
    (tmp_path / "targets" / "example.yaml").write_text(
        "name: example\ndiscovery:\n  email_domains: [example.com]\n")
    (tmp_path / "observations").mkdir()
    (outside / "assets.json").write_text(json.dumps([]))
    (tmp_path / "observations" / "latest").symlink_to(outside)
    config.set_workspace(tmp_path)
    assert cli.main(["comply", "sge", str(tmp_path / "observations" / "latest"), "example"]) == 2
    assert sorted(p.name for p in outside.iterdir()) == ["assets.json", "precious.txt"]


def test_a_latest_link_inside_the_observations_folder_is_written_through(tmp_path):
    root = tmp_path / "observations"
    obs = cmdbfake.write_observation(root)
    (root / "latest").symlink_to(obs.name)
    assert cli.main(["cmdb", str(root / "latest")]) == 0
    assert (obs / "cmdb" / "cmdb.json").is_file()
