"""Store-once archives, repacking, light prefixes and one manifest read per listing."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from takestock import obsarchive

FIRST, SECOND, LATEST = "2030-06-01T0000Z", "2030-06-15T0000Z", "2030-06-15T1200Z"
# Bytes that do not compress, so leaving them out of an archive shrinks it.
SHARED = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(64))
WHEN = datetime(2030, 6, 1, tzinfo=UTC).timestamp()


def _run(root: Path, stamp: str, own: str) -> Path:
    obs = root / stamp
    (obs / "evidence").mkdir(parents=True)
    (obs / "cmdb").mkdir()
    (obs / "raw").mkdir()
    (obs / "bom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    (obs / "notes.txt").write_text("the same middle-tier note\n")
    (obs / "evidence" / "shared.bin").write_bytes(SHARED)
    (obs / "evidence" / "own.txt").write_text(own)
    (obs / "cmdb" / "items.csv").write_text("name\nexample\n")
    (obs / "raw" / "example-answer.json").write_text(json.dumps({"run": own}))
    os.utime(obs / "evidence" / "shared.bin", (WHEN, WHEN))
    return obs


def _two_past_runs(root: Path, *, store_once: bool = True) -> None:
    _run(root, FIRST, "first\n")
    _run(root, SECOND, "second\n")
    _run(root, LATEST, "latest\n")
    (root / "latest").symlink_to(LATEST)
    done, kept = obsarchive.archive_past(root, say=lambda _line: None, store_once=store_once)
    assert done == [FIRST, SECOND] and kept == []


def _member(entry: dict, path: str) -> dict:
    return next(m for m in entry["members"] if m["path"] == path)


def _names(archive: Path) -> set[str]:
    with tarfile.open(archive, "r:gz") as tar:
        return {i.name.split("/", 1)[1] for i in tar}


@pytest.fixture(autouse=True)
def _clean_registries(monkeypatch):
    monkeypatch.setattr(obsarchive, "_registered_light", [])
    monkeypatch.setattr(obsarchive, "_registered_light_prefixes", [])
    monkeypatch.setattr(obsarchive, "_archive_dirs", [])


def test_an_identical_heavy_member_is_held_not_stored_twice(tmp_path):
    _two_past_runs(tmp_path)
    manifest = obsarchive.read_manifest(tmp_path)
    assert manifest["schema"] == obsarchive.SCHEMA
    first = obsarchive.entry_for(manifest, FIRST)
    second = obsarchive.entry_for(manifest, SECOND)
    assert first is not None and second is not None
    assert "held_in" not in _member(first, "evidence/shared.bin")
    held = _member(second, "evidence/shared.bin")
    assert held["held_in"] == FIRST and held["bytes"] == len(SHARED)
    assert obsarchive.held_by(manifest, FIRST) == [SECOND]
    assert obsarchive.held_by(manifest, SECOND) == []
    assert "evidence/shared.bin" in _names(tmp_path / f"{FIRST}.tgz")
    assert "evidence/shared.bin" not in _names(tmp_path / f"{SECOND}.tgz")
    assert _member(second, "cmdb/items.csv")["held_in"] == FIRST
    assert "evidence/own.txt" in _names(tmp_path / f"{SECOND}.tgz")
    # Identical members outside the heaviest tier are stored in each archive.
    assert {"notes.txt", "bom.cdx.json"} <= _names(tmp_path / f"{SECOND}.tgz")
    assert "held_in" not in _member(second, "notes.txt")
    assert obsarchive.archive_matches(tmp_path, first) == []
    assert obsarchive.archive_matches(tmp_path, second) == []


def test_a_held_member_is_read_back_from_its_holder(tmp_path):
    _two_past_runs(tmp_path)
    full = obsarchive.extract(tmp_path, SECOND, tmp_path / "full")
    got = full / "evidence" / "shared.bin"
    assert got.read_bytes() == SHARED
    assert got.stat().st_mtime == WHEN
    assert (full / "evidence" / "own.txt").read_text() == "second\n"
    # The light view never needs the holder.
    (light,) = [p for p in obsarchive.observations(tmp_path) if p.name == SECOND]
    assert (light / "bom.cdx.json").is_file() and not (light / "evidence").exists()


def test_a_held_member_is_found_through_a_named_second_folder(tmp_path):
    main = tmp_path / "main"
    main.mkdir()
    _two_past_runs(main)
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / obsarchive.MANIFEST).write_text((main / obsarchive.MANIFEST).read_text())
    obsarchive.add_archive_dir(main)
    full = obsarchive.extract(copy, SECOND, tmp_path / "out")
    assert (full / "evidence" / "shared.bin").read_bytes() == SHARED


def test_store_once_can_be_turned_off(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    manifest = obsarchive.read_manifest(tmp_path)
    assert not any("held_in" in m for a in manifest["archives"] for m in a["members"])
    assert "evidence/shared.bin" in _names(tmp_path / f"{SECOND}.tgz")


def test_a_holder_missing_from_this_machine_stops_only_a_full_read(tmp_path):
    _two_past_runs(tmp_path)
    (tmp_path / f"{FIRST}.tgz").rename(tmp_path / "elsewhere.tgz")
    with pytest.raises(FileNotFoundError, match=f"{FIRST}.tgz, which holds .* is not on this machine"):
        obsarchive.extract(tmp_path, SECOND, tmp_path / "full")
    assert [p.name for p in obsarchive.observations(tmp_path)] == [SECOND, LATEST]


def test_a_held_hash_the_holder_does_not_store_is_caught(tmp_path):
    _two_past_runs(tmp_path)
    manifest = obsarchive.read_manifest(tmp_path)
    second = obsarchive.entry_for(manifest, SECOND)
    assert second is not None
    _member(second, "evidence/shared.bin")["sha256"] = "e" * 64
    assert obsarchive.archive_matches(tmp_path, second, manifest=manifest) == [
        f"held elsewhere but not stored there: evidence/shared.bin ({FIRST})"]
    obsarchive.write_manifest(tmp_path, manifest)
    with pytest.raises(ValueError, match="is not in"):
        obsarchive.extract(tmp_path, SECOND, tmp_path / "full")


@pytest.mark.parametrize("member, why", [
    ({"path": "evidence/a", "type": "file", "sha256": "0" * 64, "held_in": "latest"},
     "held_in is not another observation's stamp"),
    ({"path": "evidence/a", "type": "file", "sha256": "0" * 64, "held_in": FIRST},
     "held_in is not another observation's stamp"),
    ({"path": "evidence/a", "type": "symlink", "target": "b", "held_in": SECOND},
     "only a file may be held in another archive"),
])
def test_the_shape_check_reads_held_in(member, why):
    manifest = {"archives": [{"observation": FIRST, "sha256": "0" * 64, "members": [member]}]}
    assert any(why in p for p in obsarchive.check_shape(manifest))


def test_the_schema_is_raised_only_from_takestocks_first_version(tmp_path):
    _two_past_runs(tmp_path)
    manifest = obsarchive.read_manifest(tmp_path)
    manifest["schema"] = "takestock.observation-archive/1"
    obsarchive.write_manifest(tmp_path, manifest)
    assert obsarchive.read_manifest(tmp_path)["schema"] == obsarchive.SCHEMA
    manifest["schema"] = "another-tool.archive/7"
    obsarchive.write_manifest(tmp_path, manifest)
    assert obsarchive.read_manifest(tmp_path)["schema"] == "another-tool.archive/7"


def test_an_archive_others_hold_members_in_is_not_rewritten(tmp_path):
    _run(tmp_path, FIRST, "first\n")
    _run(tmp_path, SECOND, "second\n")
    _run(tmp_path, LATEST, "latest\n")
    manifest = obsarchive.read_manifest(tmp_path)
    first = obsarchive.archive(tmp_path / FIRST)
    manifest["archives"].append(first)
    second = obsarchive.archive(tmp_path / SECOND, obsarchive.stored_index(manifest))
    manifest["archives"].append(second)
    obsarchive.write_manifest(tmp_path, manifest)
    (tmp_path / FIRST / "evidence" / "shared.bin").write_bytes(b"changed after archiving\n")
    (tmp_path / "latest").symlink_to(LATEST)
    before = (tmp_path / f"{FIRST}.tgz").read_bytes()
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    assert done == [SECOND]
    assert kept == [f"{FIRST}: differs from its archive, which {SECOND} holds members in; "
                    "not rewritten"]
    assert (tmp_path / FIRST).is_dir()
    assert (tmp_path / f"{FIRST}.tgz").read_bytes() == before


def test_nothing_is_held_in_an_archive_that_is_not_on_this_machine(tmp_path):
    _run(tmp_path, FIRST, "first\n")
    _run(tmp_path, SECOND, "second\n")
    _run(tmp_path, LATEST, "latest\n")
    manifest = obsarchive.read_manifest(tmp_path)
    manifest["archives"].append(obsarchive.archive(tmp_path / FIRST))
    obsarchive.write_manifest(tmp_path, manifest)
    (tmp_path / f"{FIRST}.tgz").rename(tmp_path / "elsewhere.tgz")
    (tmp_path / "latest").symlink_to(LATEST)
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    assert done == [SECOND] and kept == [f"{FIRST}: archive missing: {FIRST}.tgz"]
    second = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), SECOND)
    assert second is not None and "held_in" not in _member(second, "evidence/shared.bin")
    assert "evidence/shared.bin" in _names(tmp_path / f"{SECOND}.tgz")


def test_repack_holds_what_an_earlier_archive_stores(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    old = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), SECOND)
    assert old is not None
    said: list[str] = []
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=said.append)
    assert (done, stopped) == ([SECOND], [])
    manifest = obsarchive.read_manifest(tmp_path)
    second = obsarchive.entry_for(manifest, SECOND)
    assert second is not None and second["bytes"] < old["bytes"]
    assert _member(second, "evidence/shared.bin")["held_in"] == FIRST
    assert [m["path"] for m in second["members"]] == [m["path"] for m in old["members"]]
    for entry in manifest["archives"]:
        assert obsarchive.archive_matches(tmp_path, entry) == []
    full = obsarchive.extract(tmp_path, SECOND, tmp_path / "full")
    assert (full / "evidence" / "shared.bin").read_bytes() == SHARED
    assert sorted(p.name for p in tmp_path.iterdir() if ".tgz." in p.name) == []
    assert obsarchive.repack(tmp_path, min_free=0, say=said.append) == ([], [])


def test_repack_stops_before_writing_when_the_disk_would_be_too_full(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()
    done, stopped = obsarchive.repack(tmp_path, min_free=1 << 62, say=lambda _line: None)
    assert done == [] and len(stopped) == 1 and stopped[0].startswith(f"{SECOND}: ")
    assert "would leave less than" in stopped[0]
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before


def test_repack_leaves_an_archive_whose_hash_differs_from_the_manifest(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    manifest = obsarchive.read_manifest(tmp_path)
    second = obsarchive.entry_for(manifest, SECOND)
    assert second is not None
    second["sha256"] = "d" * 64
    obsarchive.write_manifest(tmp_path, manifest)
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and "hash differs" in stopped[0]
    after = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), SECOND)
    assert after is not None and "held_in" not in _member(after, "evidence/shared.bin")


def test_a_listing_reads_the_manifest_once(tmp_path, monkeypatch):
    _two_past_runs(tmp_path)
    obsarchive.register_light_file("notes.txt")
    reads: list[Path] = []
    real = obsarchive.read_manifest

    def counted(root: Path) -> dict:
        reads.append(root)
        return real(root)

    monkeypatch.setattr(obsarchive, "read_manifest", counted)
    assert [p.name for p in obsarchive.observations(tmp_path)] == [FIRST, SECOND, LATEST]
    assert len(reads) == 1
    obsarchive.observations(tmp_path)  # reusing the earlier unpacking
    assert len(reads) == 2
    obsarchive.find(tmp_path, SECOND)
    assert len(reads) == 3


def test_a_light_prefix_is_stored_and_unpacked_with_the_results(tmp_path):
    obsarchive.register_light_prefix("raw/example-", "raw/example-")
    assert obsarchive.light_prefixes() == ("raw/ct-", "raw/example-")
    assert obsarchive.is_light("raw/example-answer.json")
    _two_past_runs(tmp_path)
    entry = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), FIRST)
    assert entry is not None
    paths = [m["path"] for m in entry["members"]]
    assert paths.index("raw/example-answer.json") < paths.index("notes.txt")
    (light,) = [p for p in obsarchive.observations(tmp_path) if p.name == FIRST]
    assert (light / "raw" / "example-answer.json").is_file()
    assert not (light / "notes.txt").exists()


def test_a_light_prefix_registered_after_unpacking_is_still_found(tmp_path):
    _two_past_runs(tmp_path)
    (light,) = [p for p in obsarchive.observations(tmp_path) if p.name == FIRST]
    assert not (light / "raw" / "example-answer.json").exists()
    obsarchive.register_light_prefix("raw/example-")
    (light,) = [p for p in obsarchive.observations(tmp_path) if p.name == FIRST]
    assert (light / "raw" / "example-answer.json").is_file()
    assert not (light / "evidence").exists()


@pytest.mark.parametrize("prefix", ["", "/raw/", "../raw/", "raw/../x", "raw//x", "./raw",
                                    "evidence/x", "cmdb/", "e", "cm"])
def test_a_light_prefix_is_a_relative_path(prefix):
    with pytest.raises(ValueError):
        obsarchive.register_light_prefix(prefix)


def test_repack_holds_nothing_in_an_archive_that_is_not_on_this_machine(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()
    (tmp_path / f"{FIRST}.tgz").rename(tmp_path / "elsewhere.tgz")
    assert obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None) == ([], [])
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before


def test_repack_stops_at_an_archive_that_is_not_beside_the_manifest(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    other = tmp_path / "other"
    other.mkdir()
    (tmp_path / f"{SECOND}.tgz").rename(other / f"{SECOND}.tgz")
    obsarchive.add_archive_dir(other)
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and stopped == [f"{SECOND}: {SECOND}.tgz is not beside {obsarchive.MANIFEST}"]


def test_repack_stops_on_a_member_that_does_not_match_and_removes_its_partial_file(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    manifest = obsarchive.read_manifest(tmp_path)
    second = obsarchive.entry_for(manifest, SECOND)
    assert second is not None
    _member(second, "notes.txt")["sha256"] = "c" * 64
    obsarchive.write_manifest(tmp_path, manifest)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and stopped == [f"{SECOND}: notes.txt does not match {obsarchive.MANIFEST}"]
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before
    assert not (tmp_path / f"{SECOND}.tgz.repack").exists()


# A chain: an archive that holds a member in a second archive, which stores
# bytes a third archive stores too. Rewriting the second archive must not take
# away what the first still reads from it.

A, B, C, D = "2030-08-01T0000Z", "2030-08-02T0000Z", "2030-08-03T0000Z", "2030-08-04T0000Z"
X = b"".join(hashlib.sha256(bytes([i, 1])).digest() for i in range(48))
Y = b"".join(hashlib.sha256(bytes([i, 2])).digest() for i in range(48))
Z = b"".join(hashlib.sha256(bytes([i, 3])).digest() for i in range(48))


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _packed(root: Path, stamp: str, files: dict[str, bytes],
            held: dict[str, str] | None = None) -> None:
    """Archive one run holding ``files`` under ``evidence/``, holding ``held``'s hashes elsewhere."""
    obs = root / stamp
    (obs / "evidence").mkdir(parents=True)
    (obs / "bom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX"}))
    for name, data in files.items():
        (obs / "evidence" / name).write_bytes(data)
    manifest = obsarchive.read_manifest(root)
    manifest["archives"].append(obsarchive.archive(obs, held or {}))
    obsarchive.write_manifest(root, manifest)
    shutil.rmtree(obs)


def _all_sound(root: Path, files: dict[str, dict[str, bytes]]) -> None:
    """Each named archive matches its entry, and a full unpacking of it gives its bytes."""
    manifest = obsarchive.read_manifest(root)
    for stamp, want in files.items():
        entry = obsarchive.entry_for(manifest, stamp)
        assert entry is not None and obsarchive.archive_matches(root, entry) == [], stamp
        got = obsarchive.extract(root, stamp, root.parent / "out" / stamp)
        for name, data in want.items():
            assert (got / "evidence" / name).read_bytes() == data, f"{stamp}/{name}"


def _held_in(root: Path, stamp: str, name: str) -> str | None:
    entry = obsarchive.entry_for(obsarchive.read_manifest(root), stamp)
    assert entry is not None
    return _member(entry, f"evidence/{name}").get("held_in")


def test_repack_keeps_a_member_stored_while_a_later_archive_holds_it(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    files = {A: {"x.bin": X}, B: {"x.bin": X}, C: {"x.bin": X}}
    _packed(root, A, files[A])
    _packed(root, B, files[B])
    # Store-once picks only an archive on this machine, so with A's archive
    # elsewhere for a moment, C holds its copy in B.
    away = tmp_path / "away"
    away.mkdir()
    (root / f"{A}.tgz").rename(away / f"{A}.tgz")
    _packed(root, C, files[C],
            obsarchive.stored_index(obsarchive.read_manifest(root), skip=C, root=root))
    (away / f"{A}.tgz").rename(root / f"{A}.tgz")
    assert _held_in(root, C, "x.bin") == B
    assert obsarchive.held_by(obsarchive.read_manifest(root), B) == [C]

    before = (root / f"{B}.tgz").read_bytes()
    assert obsarchive.repack(root, min_free=0, say=lambda _line: None) == ([], [])
    assert (root / f"{B}.tgz").read_bytes() == before
    assert _held_in(root, B, "x.bin") is None and _held_in(root, C, "x.bin") == B
    _all_sound(root, files)
    assert obsarchive.repack(root, min_free=0, say=lambda _line: None) == ([], [])


def test_repack_follows_a_chain_of_four(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    files = {A: {"x.bin": X}, B: {"x.bin": X, "y.bin": Y},
             C: {"x.bin": X, "y.bin": Y}, D: {"x.bin": X, "y.bin": Y}}
    _packed(root, A, files[A])
    _packed(root, B, files[B])
    _packed(root, C, files[C], {_sha(X): B})
    _packed(root, D, files[D], {_sha(Y): C})
    done, stopped = obsarchive.repack(root, min_free=0, say=lambda _line: None)
    assert (done, stopped) == ([D], [])
    assert _held_in(root, B, "x.bin") is None and _held_in(root, C, "y.bin") is None
    assert _held_in(root, C, "x.bin") == B and _held_in(root, D, "y.bin") == C
    assert _held_in(root, D, "x.bin") == A
    _all_sound(root, files)
    assert obsarchive.repack(root, min_free=0, say=lambda _line: None) == ([], [])


def test_repack_keeps_a_member_two_archives_hold_and_holds_the_rest(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    files = {A: {"x.bin": X, "z.bin": Z}, B: {"x.bin": X, "z.bin": Z},
             C: {"x.bin": X}, D: {"x.bin": X}}
    _packed(root, A, files[A])
    _packed(root, B, files[B])
    _packed(root, C, files[C], {_sha(X): B})
    _packed(root, D, files[D], {_sha(X): B})
    assert obsarchive.held_by(obsarchive.read_manifest(root), B) == [C, D]
    done, stopped = obsarchive.repack(root, min_free=0, say=lambda _line: None)
    assert (done, stopped) == ([B], [])
    assert _held_in(root, B, "x.bin") is None and _held_in(root, B, "z.bin") == A
    assert _held_in(root, C, "x.bin") == B and _held_in(root, D, "x.bin") == B
    _all_sound(root, files)
    assert obsarchive.repack(root, min_free=0, say=lambda _line: None) == ([], [])


def test_repack_stops_when_a_rewrite_would_break_another_archive(tmp_path, monkeypatch):
    root = tmp_path / "obs"
    root.mkdir()
    _packed(root, A, {"x.bin": X})
    _packed(root, B, {"x.bin": X})
    _packed(root, C, {"x.bin": X}, {_sha(X): B})
    # Forget which members other archives hold, as the rule before this
    # check did, so the rewrite drops what C reads from B.
    monkeypatch.setattr(obsarchive, "_held_hashes", lambda _manifest, _stamp: set())
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    done, stopped = obsarchive.repack(root, min_free=0, say=lambda _line: None)
    assert done == []
    assert stopped == [f"{B}: the rewrite would break another archive: "
                       f"{C}: evidence/x.bin is held in {B}, which does not store it"]
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before


def test_repack_is_not_stopped_by_a_problem_the_manifest_already_had(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    files = {A: {"z.bin": Z}, B: {"z.bin": Z}}
    _packed(root, A, files[A])
    _packed(root, B, files[B])
    # C claims B holds bytes B never stored.
    _packed(root, C, {"y.bin": Y}, {_sha(Y): B})
    done, stopped = obsarchive.repack(root, min_free=0, say=lambda _line: None)
    assert (done, stopped) == ([B], [])
    assert _held_in(root, B, "z.bin") == A
    _all_sound(root, files)
    third = obsarchive.entry_for(obsarchive.read_manifest(root), C)
    assert third is not None
    assert obsarchive.archive_matches(root, third) == [
        f"held elsewhere but not stored there: evidence/y.bin ({B})"]
