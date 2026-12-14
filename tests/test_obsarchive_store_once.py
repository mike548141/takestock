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


# An archive another one holds members in must really have them: each is read
# back before anything is deleted because of it.


def _break(path: Path, how: str) -> None:
    """Damage an archive file: cut it short, empty it, take one member out, or move it away."""
    if how == "cut short":
        path.write_bytes(path.read_bytes()[: path.stat().st_size // 2])
    elif how == "empty":
        path.write_bytes(b"")
    elif how == "gone":
        path.rename(path.with_name("elsewhere"))
    else:
        assert how == "stale"
        rewritten = path.with_name("rewritten")
        with tarfile.open(path, "r:gz") as old, tarfile.open(rewritten, "w:gz") as new:
            for info in old:
                if not info.name.endswith("shared.bin"):
                    new.addfile(info, old.extractfile(info))
        os.replace(rewritten, path)


def _one_archived_one_to_go(root: Path) -> None:
    """The first run archived; the second, with the same heavy file, still a folder."""
    _run(root, FIRST, "first\n")
    _run(root, SECOND, "second\n")
    (root / "latest").symlink_to(SECOND)
    assert obsarchive.archive_past(root, say=lambda _line: None) == ([FIRST], [])
    (root / "latest").unlink()
    _run(root, LATEST, "latest\n")
    (root / "latest").symlink_to(LATEST)


def _shared_is_still_there(root: Path, stamp: str) -> None:
    """The run's heavy file can be had in full: from its folder, or by unpacking its archive."""
    folder = root / stamp
    if not folder.is_dir():
        folder = obsarchive.extract(root, stamp, root / "out")
    assert (folder / "evidence" / "shared.bin").read_bytes() == SHARED


@pytest.mark.parametrize("how, why", [
    ("cut short", "archive hash differs"), ("stale", "archive hash differs"),
    ("empty", "archive hash differs")])
def test_a_damaged_archive_holds_nothing(tmp_path, how, why):
    _one_archived_one_to_go(tmp_path)
    _break(tmp_path / f"{FIRST}.tgz", how)
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    _shared_is_still_there(tmp_path, SECOND)
    assert done == [SECOND]
    assert kept == [f"{FIRST}: {why}: {FIRST}.tgz; nothing is held in it"]
    entry = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), SECOND)
    assert entry is not None and "held_in" not in _member(entry, "evidence/shared.bin")


def test_an_archive_reported_bad_is_not_relied_on_in_the_same_run(tmp_path):
    _one_archived_one_to_go(tmp_path)
    # The first run's folder is back beside its archive, and the archive is cut short.
    back = obsarchive.extract(tmp_path, FIRST, tmp_path / "back")
    back.rename(tmp_path / FIRST)
    _break(tmp_path / f"{FIRST}.tgz", "cut short")
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    _shared_is_still_there(tmp_path, SECOND)
    assert (done, kept) == ([SECOND], [f"{FIRST}: archive hash differs: {FIRST}.tgz"])


def test_an_archive_that_fails_its_read_back_holds_nothing_for_the_next_one(tmp_path, monkeypatch):
    _run(tmp_path, FIRST, "first\n")
    _run(tmp_path, SECOND, "second\n")
    _run(tmp_path, LATEST, "latest\n")
    (tmp_path / "latest").symlink_to(LATEST)
    real = obsarchive._describe

    def changed_while_packing(rel: str, p: Path) -> dict:
        # The first run's file is packed after its hash was taken, and differs by then.
        out = real(rel, p)
        if FIRST in p.parts and rel == "evidence/shared.bin":
            p.write_bytes(b"changed between the hash and the packing\n")
        return out

    monkeypatch.setattr(obsarchive, "_describe", changed_while_packing)
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    first = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), FIRST)
    assert first is not None  # its hash is right for its file: only reading it back shows it
    assert first["sha256"] == hashlib.sha256((tmp_path / f"{FIRST}.tgz").read_bytes()).hexdigest()
    _shared_is_still_there(tmp_path, SECOND)
    assert done == [SECOND] and len(kept) == 1
    assert kept[0].startswith(f"{FIRST}: differs: evidence/shared.bin")


@pytest.mark.parametrize("how, why", [("gone", "archive missing"),
                                      ("cut short", "archive hash differs")])
def test_a_folder_is_kept_while_the_archive_its_members_are_in_is_not_sound(tmp_path, how, why):
    _two_past_runs(tmp_path)
    back = obsarchive.extract(tmp_path, SECOND, tmp_path / "back")
    back.rename(tmp_path / SECOND)
    _break(tmp_path / f"{FIRST}.tgz", how)
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    _shared_is_still_there(tmp_path, SECOND)
    assert done == []
    assert kept == [f"{SECOND}: cmdb/items.csv is held in {FIRST}: {why}: {FIRST}.tgz"]


def test_an_archive_is_read_back_again_once_its_file_has_changed(tmp_path, monkeypatch):
    _two_past_runs(tmp_path)
    back = obsarchive.extract(tmp_path, SECOND, tmp_path / "back")
    back.rename(tmp_path / SECOND)
    _run(tmp_path, A, "older still\n").rename(tmp_path / "2030-05-01T0000Z")
    real = obsarchive.shutil.rmtree

    def then_break(path: Path) -> None:
        # The first archive was read back for the run just archived, and is damaged after.
        real(path)
        if path.name == "2030-05-01T0000Z":
            _break(tmp_path / f"{FIRST}.tgz", "cut short")

    monkeypatch.setattr(obsarchive.shutil, "rmtree", then_break)
    done, kept = obsarchive.archive_past(tmp_path, say=lambda _line: None)
    assert done == ["2030-05-01T0000Z"]
    assert kept[0].startswith(f"{SECOND}: cmdb/items.csv is held in {FIRST}: archive hash differs")
    _shared_is_still_there(tmp_path, SECOND)


@pytest.mark.parametrize("how", ["cut short", "stale"])
def test_repack_holds_nothing_in_a_damaged_archive(tmp_path, how):
    _two_past_runs(tmp_path, store_once=False)
    _break(tmp_path / f"{FIRST}.tgz", how)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    _shared_is_still_there(tmp_path, SECOND)
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before
    assert done == []
    assert stopped == [f"{FIRST}: archive hash differs: {FIRST}.tgz; nothing is held in it"]


def test_repack_keeps_the_old_archive_when_a_holder_is_damaged_meanwhile(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()

    def say(line: str) -> None:
        # Said after the first archive was read back and before the second is rewritten.
        if line.startswith(f"repacking {SECOND}"):
            _break(tmp_path / f"{FIRST}.tgz", "cut short")

    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=say)
    assert done == [] and stopped == [
        f"{SECOND}: not rewritten: {FIRST}: archive hash differs: {FIRST}.tgz"]
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before
    _shared_is_still_there(tmp_path, SECOND)


def test_repack_uses_the_next_archive_when_the_oldest_is_damaged(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    files = {B: {"x.bin": X}, C: {"x.bin": X}}
    _packed(root, A, {"x.bin": X})
    _packed(root, B, files[B])
    _packed(root, C, files[C])
    _break(root / f"{A}.tgz", "empty")
    done, stopped = obsarchive.repack(root, min_free=0, say=lambda _line: None)
    assert done == [C] and stopped == [f"{A}: archive hash differs: {A}.tgz; nothing is held in it"]
    assert _held_in(root, B, "x.bin") is None and _held_in(root, C, "x.bin") == B
    _all_sound(root, files)


def test_the_oldest_archive_holds_a_member_and_never_one_that_is_itself_held(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    _packed(root, B, {"x.bin": X})
    _packed(root, A, {"x.bin": X, "y.bin": Y}, {_sha(Y): C})
    _packed(root, C, {"x.bin": X, "y.bin": Y}, {_sha(X): A})
    _packed(root, D, {"y.bin": Y})
    index = obsarchive.stored_index(obsarchive.read_manifest(root))
    assert index[_sha(X)] == A and index[_sha(Y)] == C


def test_only_the_heaviest_tier_is_held_whatever_the_map_names(tmp_path):
    obs = _run(tmp_path, SECOND, "second\n")
    everything = {hashlib.sha256(p.read_bytes()).hexdigest(): FIRST
                  for p in obs.rglob("*") if p.is_file()}
    entry = obsarchive.archive(obs, everything)
    assert {m["path"] for m in entry["members"] if "held_in" in m} == {
        "cmdb/items.csv", "evidence/own.txt", "evidence/shared.bin"}


def test_repack_leaves_a_light_file_with_a_heavy_files_bytes_stored(tmp_path):
    for stamp in (FIRST, SECOND):
        _run(tmp_path, stamp, f"{stamp}\n")
        (tmp_path / stamp / "copy.bin").write_bytes(SHARED)
    _run(tmp_path, LATEST, "latest\n")
    (tmp_path / "latest").symlink_to(LATEST)
    obsarchive.archive_past(tmp_path, say=lambda _line: None, store_once=False)
    assert obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None) == ([SECOND], [])
    second = obsarchive.entry_for(obsarchive.read_manifest(tmp_path), SECOND)
    assert second is not None and "held_in" not in _member(second, "copy.bin")
    assert _member(second, "evidence/shared.bin")["held_in"] == FIRST


def test_bytes_held_under_several_paths_are_all_fetched(tmp_path):
    root = tmp_path / "obs"
    root.mkdir()
    files = {B: {"x.bin": X, "again.bin": X, "more.bin": X}}
    _packed(root, A, {"x.bin": X, "y.bin": Y})
    _packed(root, B, files[B], {_sha(X): A})
    _all_sound(root, files)


def test_an_archive_that_lacks_a_listed_member_does_not_unpack(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    _break(tmp_path / f"{SECOND}.tgz", "stale")
    with pytest.raises(ValueError, match=f"{SECOND}/evidence/shared.bin is not in {SECOND}.tgz"):
        obsarchive.extract(tmp_path, SECOND, tmp_path / "full")


def test_a_damaged_archive_is_left_out_of_a_listing_with_the_reason(tmp_path):
    _two_past_runs(tmp_path)
    # Cut before its first member ends: cut later, the lightest members still unpack.
    path = tmp_path / f"{FIRST}.tgz"
    path.write_bytes(path.read_bytes()[:60])
    with pytest.warns(UserWarning, match=f"archived observation {FIRST} is left out: "):
        assert [p.name for p in obsarchive.observations(tmp_path)] == [SECOND, LATEST]


def _undamaged(root: Path) -> None:
    """Both runs unpack in full, and no part-written or set-aside file is left."""
    for stamp in (FIRST, SECOND):
        out = obsarchive.extract(root, stamp, root / "out")
        assert (out / "evidence" / "shared.bin").read_bytes() == SHARED
    assert [p.name for p in root.iterdir() if ".tgz." in p.name or p.name.endswith(".part")] == []


def test_repack_puts_the_old_archive_back_when_the_manifest_cannot_be_written(tmp_path, monkeypatch):
    _two_past_runs(tmp_path, store_once=False)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()

    def full(_root: Path, _manifest: dict) -> None:
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(obsarchive, "write_manifest", full)
        done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and "the old one is back" in stopped[0]
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before
    _undamaged(tmp_path)
    assert obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None) == ([SECOND], [])
    _undamaged(tmp_path)


def test_repack_does_not_start_on_a_manifest_it_could_not_write(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    path = tmp_path / obsarchive.MANIFEST
    manifest = json.loads(path.read_text())
    manifest["archives"][0]["members"][0]["note"] = "a key the shape check does not allow"
    path.write_text(json.dumps(manifest))
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and stopped[0].startswith(f"{obsarchive.MANIFEST}: {FIRST}/")
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before
    _undamaged(tmp_path)


@pytest.mark.parametrize("cut_at", [1, 2, 3])
def test_repack_resumes_after_being_cut_off_inside_the_swap(tmp_path, monkeypatch, cut_at):
    _two_past_runs(tmp_path, store_once=False)
    real, calls = os.replace, []

    def cut_off(src: object, dst: object) -> None:
        # The swap is three renames: the old archive aside, the new one in, the manifest.
        calls.append(dst)
        if len(calls) == cut_at + 1:
            raise KeyboardInterrupt
        real(src, dst)  # type: ignore[arg-type]
        if cut_at == 3 and len(calls) == 3:
            raise KeyboardInterrupt

    with monkeypatch.context() as m:
        m.setattr(obsarchive.os, "replace", cut_off)
        with pytest.raises(KeyboardInterrupt):
            obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert (tmp_path / f"{SECOND}.tgz.pre-repack").is_file()
    said: list[str] = []
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=said.append)
    assert stopped == [] and done == ([] if cut_at == 3 else [SECOND])
    assert "left by a run that was cut off" in said[0]
    _undamaged(tmp_path)


def test_repack_names_a_set_aside_archive_it_cannot_place(tmp_path):
    _two_past_runs(tmp_path, store_once=False)
    (tmp_path / f"{SECOND}.tgz").write_bytes(b"neither\n")
    (tmp_path / f"{SECOND}.tgz.pre-repack").write_bytes(b"nor\n")
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and stopped[0].startswith(f"{SECOND}: {SECOND}.tgz.pre-repack was left by")
    assert (tmp_path / f"{SECOND}.tgz.pre-repack").read_bytes() == b"nor\n"


def test_repack_reads_the_new_archive_back_before_the_swap(tmp_path, monkeypatch):
    _two_past_runs(tmp_path, store_once=False)
    before = (tmp_path / f"{SECOND}.tgz").read_bytes()
    real = obsarchive.tarfile.TarFile.addfile

    def drops_one(self: tarfile.TarFile, info: tarfile.TarInfo, fileobj: object = None) -> None:
        if fileobj is not None and info.name.endswith("own.txt"):
            while fileobj.read(1 << 16):  # type: ignore[attr-defined]
                pass
            return
        real(self, info, fileobj)  # type: ignore[arg-type]

    monkeypatch.setattr(obsarchive.tarfile.TarFile, "addfile", drops_one)
    done, stopped = obsarchive.repack(tmp_path, min_free=0, say=lambda _line: None)
    assert done == [] and stopped == [f"{SECOND}: the new archive failed its read-back: "
                                      "not in the archive: evidence/own.txt"]
    assert (tmp_path / f"{SECOND}.tgz").read_bytes() == before
