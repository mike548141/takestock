"""Unpacking a manifest and an archive someone else wrote changes nothing outside its own folder.

Each test hands the readers a crafted manifest, a crafted archive or both,
with a file and a folder outside as bait, and asserts that neither changed.
A function that takes a path from a manifest or an archive belongs here.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from takestock import obsarchive

HOLDER, TAKER = "2030-06-01T0000Z", "2030-06-15T0000Z"
BOM = b'{"bomFormat": "CycloneDX"}'
PLANTED = b"bytes the supplier chose\n"


def _file(path: str, data: bytes, **more: object) -> dict:
    return {"path": path, "type": "file", "bytes": len(data), "mtime": "2030-06-01T00:00:00Z",
            "sha256": hashlib.sha256(data).hexdigest(), **more}


def _add(tar: tarfile.TarFile, name: str, data: bytes | None = None, *, link: str = "",
         kind: bytes = tarfile.SYMTYPE) -> None:
    info = tarfile.TarInfo(name)
    if data is None:
        info.type, info.linkname = kind, link
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


class Supplied:
    """An observations folder from someone else, beside a file and a folder that are not theirs."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "observations"
        self.root.mkdir()
        self.outside = tmp_path / "outside"
        self.outside.mkdir()
        self.precious = self.outside / "precious.txt"
        self.precious.write_text("not theirs\n")
        self.entries: list[dict] = []

    def archive(self, stamp: str, members: list[dict], stored: list[tuple[str, dict]],
                name: str = "") -> dict:
        """Write one archive with the members given, and an entry listing whatever is asked."""
        # An observation named by a path still gets its archive in the folder.
        path = self.root / (name or f"{stamp if obsarchive.is_stamp(stamp) else 'x'}.tgz")
        with tarfile.open(path, "w:gz") as tar:
            for name, how in stored:
                _add(tar, name, **how)
        entry = {"observation": stamp, "archive": path.name, "bytes": path.stat().st_size,
                 "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "members": members}
        self.entries.append(entry)
        # Written by hand: the writer refuses most of these.
        (self.root / obsarchive.MANIFEST).write_text(
            json.dumps({"schema": obsarchive.SCHEMA, "archives": self.entries}))
        return entry

    def holder(self, data: bytes = PLANTED) -> None:
        self.archive(HOLDER, [_file("bom.cdx.json", BOM), _file("evidence/x.bin", PLANTED)],
                     [(f"{HOLDER}/bom.cdx.json", {"data": BOM}),
                      (f"{HOLDER}/evidence/x.bin", {"data": data})])

    def read_everything(self) -> list[str]:
        """Use every reader on every observation; returns what the listing gave."""
        listed = [p.name for p in obsarchive.observations(self.root)]
        for entry in self.entries:
            for upto in (0, 1, 2):
                for read in (lambda e=entry, n=upto: obsarchive.unpacked(
                                 self.root, e["observation"], n),
                             lambda e=entry, n=upto: obsarchive.extract(
                                 self.root, e["observation"], self.root / "full", upto=n)):
                    try:
                        read()
                    except (OSError, ValueError, tarfile.TarError):
                        pass
        return listed

    def untouched(self) -> None:
        assert self.precious.read_text() == "not theirs\n"
        assert [p.name for p in self.outside.iterdir()] == ["precious.txt"]


@pytest.fixture
def supplied(tmp_path, monkeypatch) -> Supplied:
    monkeypatch.setattr(obsarchive, "_registered_light", [])
    return Supplied(tmp_path)


UP = "../../../outside"


@pytest.mark.parametrize("name", ["../../outside", "{outside}", "..", ".", "",
                                  f"{TAKER}/../../../outside", f"{TAKER}\n"])
def test_an_observation_is_never_a_path(supplied, name):
    name = name.format(outside=supplied.outside)
    entry = supplied.archive(name, [_file("bom.cdx.json", BOM)],
                             [(f"{name}/bom.cdx.json", {"data": BOM})])
    listed = supplied.read_everything()
    supplied.untouched()
    assert listed == []
    assert any("not a time stamp" in p for p in obsarchive.check_shape({"archives": [entry]}))
    with pytest.raises(ValueError, match="not an observation's time stamp"):
        obsarchive.unpacked(supplied.root, name)


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE])
@pytest.mark.parametrize("path", ["bom.cdx.json", "evidence/x.bin"])
def test_a_link_where_the_manifest_lists_a_file_is_refused(supplied, kind, path):
    data = {"bom.cdx.json": BOM, "evidence/x.bin": PLANTED}
    # A symbolic link is read from its own folder, a hard link from the unpacking folder.
    up = "../../" if kind == tarfile.LNKTYPE else "../../../" + "../" * path.count("/")
    stored = [(f"{TAKER}/{p}", {"link": f"{up}outside/precious.txt", "kind": kind}
               if p == path else {"data": d}) for p, d in data.items()]
    entry = supplied.archive(TAKER, [_file(p, d) for p, d in data.items()], stored)
    supplied.read_everything()
    supplied.untouched()
    assert obsarchive.archive_matches(supplied.root, entry)[0] == f"differs: {path}"
    with pytest.raises(ValueError, match=f"{path} is not the kind of member"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "again")


@pytest.mark.parametrize("name", ["notes.txt", "{stamp}/notes.txt", "{stamp}/bom.cdx.json"])
def test_an_archive_member_the_manifest_does_not_list_is_refused(supplied, name):
    name = name.format(stamp=TAKER)
    entry = supplied.archive(TAKER, [_file("bom.cdx.json", BOM)],
                             [(f"{TAKER}/bom.cdx.json", {"data": BOM}), (name, {"data": BOM})])
    assert obsarchive.archive_matches(supplied.root, entry)
    with pytest.raises(ValueError, match="twice, or is not listed"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "full")


def test_a_marker_the_archive_brings_does_not_make_a_failed_unpacking_look_whole(supplied):
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM), _file(obsarchive._DONE, b"1"),
                             _file("notes.txt", BOM)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/{obsarchive._DONE}", {"data": b"1"}),
                      (f"{TAKER}/notes.txt", {"data": PLANTED})])
    for _ in range(2):
        with pytest.raises(ValueError, match="notes.txt does not match"):
            obsarchive.unpacked(supplied.root, TAKER, 1)


def test_a_link_where_archives_are_unpacked_is_refused_out_loud(supplied):
    supplied.holder()
    (supplied.root / obsarchive.UNPACKED).symlink_to(supplied.outside)
    with pytest.raises(ValueError, match="unpacking would write and delete outside"):
        obsarchive.observations(supplied.root)
    with pytest.raises(ValueError, match="unpacking would write and delete outside"):
        obsarchive.unpacked(supplied.root, HOLDER)
    supplied.untouched()


def test_links_waiting_in_the_supplied_folder_are_replaced_not_followed(supplied):
    supplied.holder()
    home = supplied.root / obsarchive.UNPACKED
    home.mkdir()
    (home / HOLDER).symlink_to(supplied.outside)
    listed = supplied.read_everything()
    supplied.untouched()
    assert listed == [HOLDER]
    # The same for the names the writers use while they work.
    for stamp in ("2030-07-01T0000Z", "2030-07-02T0000Z"):
        (supplied.root / stamp / "evidence").mkdir(parents=True)
        (supplied.root / stamp / "evidence" / "y.bin").write_bytes(BOM)
    (supplied.root / "latest").symlink_to("2030-07-02T0000Z")
    for name in (f"{obsarchive.MANIFEST}.part", "2030-07-01T0000Z.tgz.part"):
        (supplied.root / name).symlink_to(supplied.precious)
    done, kept = obsarchive.archive_past(supplied.root, say=lambda _line: None)
    assert (done, kept) == (["2030-07-01T0000Z"], [])
    supplied.untouched()


def test_a_marker_the_archive_brings_is_not_written_through(supplied):
    marker = {"path": obsarchive._DONE, "type": "symlink", "mtime": "2030-06-01T00:00:00Z",
              "target": "../../../outside/precious.txt"}
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM), marker],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/{obsarchive._DONE}", {"link": marker["target"]})])
    supplied.read_everything()
    supplied.untouched()


@pytest.mark.parametrize("path", [f"{UP}/planted.bin", f"{UP}/precious.txt", "{outside}/planted.bin",
                                  "a//b", "./a", ""])
def test_a_member_path_that_is_not_plain_is_refused(supplied, path):
    path = path.format(outside=supplied.outside)
    entry = supplied.archive(TAKER, [_file("bom.cdx.json", BOM), _file(path, PLANTED)],
                             [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                              (f"{TAKER}/{path}", {"data": PLANTED})])
    assert supplied.read_everything() == []
    supplied.untouched()
    assert any("not a plain relative path" in p
               for p in obsarchive.check_shape({"archives": [entry]}))


def test_a_file_is_not_written_through_a_link_the_manifest_lists(supplied):
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM),
                             {"path": "evidence", "type": "symlink", "target": UP,
                              "mtime": "2030-06-01T00:00:00Z"},
                             _file("evidence/x.bin", PLANTED)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/evidence", {"link": UP}),
                      (f"{TAKER}/evidence/x.bin", {"data": PLANTED})])
    supplied.read_everything()
    supplied.untouched()
    with pytest.raises(ValueError, match="is a link"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "again")


@pytest.mark.parametrize("twice", ["path", "observation"])
def test_nothing_is_archived_while_the_manifest_lists_something_twice(supplied, twice):
    member = _file("bom.cdx.json", BOM)
    stored = [(f"{HOLDER}/bom.cdx.json", {"data": BOM})]
    if twice == "path":
        supplied.archive(HOLDER, [member, member], stored)
    else:
        for _ in range(2):
            supplied.archive(HOLDER, [member], stored)
    for stamp in (TAKER, "2030-07-02T0000Z"):
        (supplied.root / stamp).mkdir()
    (supplied.root / "latest").symlink_to("2030-07-02T0000Z")
    done, kept = obsarchive.archive_past(supplied.root, say=lambda _line: None)
    assert done == [] and f"{twice} is listed twice" in kept[0]
    assert (supplied.root / TAKER).is_dir()


def _listed_link(path: str, target: str) -> dict:
    return {"path": path, "type": "symlink", "target": target, "mtime": "2030-06-01T00:00:00Z"}


@pytest.mark.parametrize("how", ["absolute", "up", "through another link"])
def test_a_link_the_manifest_lists_that_leads_outside_is_refused(supplied, how):
    # Unpacked as observations/.unpacked/<stamp>/..., so four levels up is beside observations/.
    links = {"absolute": [("view", "{precious}")],
             "up": [("view", "../../../outside/precious.txt")],
             # Each target alone stays inside, read as text; followed, the second leaves.
             "through another link": [("a/b/up", ".."), ("view", "a/b/up/../../../outside")]}[how]
    links = [(p, t.format(precious=supplied.precious)) for p, t in links]
    members = [_file("bom.cdx.json", BOM), _file("a/b/x", BOM)] + [_listed_link(p, t)
                                                                  for p, t in links]
    stored = [(f"{TAKER}/bom.cdx.json", {"data": BOM}), (f"{TAKER}/a/b/x", {"data": BOM})]
    stored += [(f"{TAKER}/{p}", {"link": t}) for p, t in links]
    supplied.archive(TAKER, members, stored)
    supplied.read_everything()
    supplied.untouched()
    with pytest.raises(ValueError, match="view is a link that leads outside"):
        obsarchive.unpacked(supplied.root, TAKER, 2)
    with pytest.raises(ValueError, match="view is a link that leads outside"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "again")
    # Nothing left behind in any unpacking leads outside the observations folder.
    top = supplied.root.resolve()
    assert all(p.resolve().is_relative_to(top) for p in supplied.root.rglob("*")
               if p.is_symlink())


def test_a_link_the_manifest_lists_that_stays_inside_is_unpacked(supplied):
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM), _listed_link("view", "bom.cdx.json")],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/view", {"link": "bom.cdx.json"})])
    got = obsarchive.unpacked(supplied.root, TAKER, 2)
    assert (got / "view").is_symlink() and (got / "view").read_bytes() == BOM


@pytest.mark.parametrize("planted", ["link", "second name", "link to a folder", "pipe",
                                     "linked marker"])
def test_an_earlier_unpacking_that_reaches_outside_is_unpacked_again(supplied, planted):
    import os
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM), _file("assets.json", BOM)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/assets.json", {"data": BOM})])
    got = supplied.root / obsarchive.UNPACKED / TAKER
    got.mkdir(parents=True)
    (got / "bom.cdx.json").write_bytes(BOM)
    (got / obsarchive._DONE).write_text("2")
    if planted == "link":
        (got / "assets.json").symlink_to(supplied.precious)
    elif planted == "second name":
        (got / "assets.json").hardlink_to(supplied.precious)
    elif planted == "link to a folder":
        (got / "assets.json").write_bytes(BOM)
        (got / "raw").symlink_to(supplied.outside)
    elif planted == "pipe":
        os.mkfifo(got / "assets.json")
    else:
        (got / "assets.json").write_bytes(BOM)
        (got / obsarchive._DONE).unlink()
        (supplied.outside / "two").write_text("2")
        (got / obsarchive._DONE).symlink_to(supplied.outside / "two")
    assert obsarchive.observations(supplied.root) == [got]
    assert (got / "assets.json").read_bytes() == BOM
    assert not any(p.is_symlink() for p in got.rglob("*"))
    assert supplied.precious.read_text() == "not theirs\n"


@pytest.mark.parametrize("planted", ["link", "second name"])
def test_an_earlier_unpacking_that_cannot_be_listed_is_not_trusted(supplied, planted):
    import os
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM), _file("assets.json", BOM)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/assets.json", {"data": BOM})])
    got = supplied.root / obsarchive.UNPACKED / TAKER
    got.mkdir(parents=True)
    if planted == "link":
        (got / obsarchive._DONE).write_text("2")
        (got / "assets.json").symlink_to(supplied.precious)
    else:
        (got / "assets.json").hardlink_to(supplied.precious)
    got.chmod(0o111)            # can be entered, cannot be listed
    try:
        listed = obsarchive.observations(supplied.root)
        for p in listed:
            assert (p / "assets.json").read_bytes() != b"not theirs\n"
        with pytest.raises(ValueError):
            obsarchive.unpacked(supplied.root, TAKER)
    finally:
        os.chmod(got, 0o755)
    supplied.untouched()
