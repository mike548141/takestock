"""Unpacking a manifest and an archive someone else wrote changes nothing outside its own folder.

Each test hands the readers a crafted manifest, a crafted archive or both,
with a file and a folder outside as bait, and asserts that neither changed.
A function that takes a path from a manifest or an archive belongs here.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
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
    monkeypatch.setattr(obsarchive, "_registered_light_prefixes", [])
    monkeypatch.setattr(obsarchive, "_archive_dirs", [])
    return Supplied(tmp_path)


UP = "../../../outside"


@pytest.mark.parametrize("path", [
    f"evidence/../{UP}/planted.bin", f"{UP}/planted.bin", "{outside}/planted.bin",
    f"raw/ct-x/../../{UP}/planted.bin", f"{UP}/precious.txt"])
def test_a_held_member_is_not_written_where_its_path_points(supplied, path):
    path = path.format(outside=supplied.outside)
    supplied.holder()
    entry = supplied.archive(TAKER, [_file("bom.cdx.json", BOM),
                                     _file(path, PLANTED, held_in=HOLDER)],
                             [(f"{TAKER}/bom.cdx.json", {"data": BOM})])
    listed = supplied.read_everything()
    supplied.untouched()
    assert listed == [HOLDER]
    assert any("not a plain relative path" in p
               for p in obsarchive.check_shape({"archives": [entry]}))
    with pytest.raises(ValueError, match="not a plain relative path"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "full")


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


@pytest.mark.parametrize("data", [PLANTED, b"other bytes than the manifest's\n"])
@pytest.mark.parametrize("link, target", [("evidence/x.bin", f"../{UP}/precious.txt"),
                                          ("evidence", UP)])
def test_a_held_member_is_not_written_through_a_link_in_the_archive(supplied, data, link, target):
    supplied.holder(data)
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM),
                             _file("evidence/x.bin", PLANTED, held_in=HOLDER)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/{link}", {"link": target})])
    supplied.read_everything()
    supplied.untouched()


def test_a_held_member_is_not_written_through_a_link_the_manifest_lists(supplied):
    supplied.holder()
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM),
                             {"path": "evidence", "type": "symlink", "target": UP,
                              "mtime": "2030-06-01T00:00:00Z"},
                             _file("evidence/x.bin", PLANTED, held_in=HOLDER)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM}),
                      (f"{TAKER}/evidence", {"link": UP})])
    supplied.read_everything()
    supplied.untouched()
    with pytest.raises(ValueError, match="is a link"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "again")


@pytest.mark.parametrize("name", ["notes.txt", "{stamp}/notes.txt", "{stamp}/bom.cdx.json"])
def test_an_archive_member_the_manifest_does_not_list_is_refused(supplied, name):
    name = name.format(stamp=TAKER)
    entry = supplied.archive(TAKER, [_file("bom.cdx.json", BOM)],
                             [(f"{TAKER}/bom.cdx.json", {"data": BOM}), (name, {"data": BOM})])
    assert obsarchive.archive_matches(supplied.root, entry)
    with pytest.raises(ValueError, match="twice, or is not listed"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "full")


def test_fetched_bytes_that_differ_are_never_given_the_members_name(supplied):
    supplied.holder(b"other bytes than the manifest's\n")
    supplied.archive(TAKER, [_file("bom.cdx.json", BOM),
                             _file("evidence/x.bin", PLANTED, held_in=HOLDER)],
                     [(f"{TAKER}/bom.cdx.json", {"data": BOM})])
    with pytest.raises(ValueError, match=f"evidence/x.bin from {HOLDER}.tgz does not match"):
        obsarchive.extract(supplied.root, TAKER, supplied.root / "full")
    assert list((supplied.root / "full" / TAKER / "evidence").iterdir()) == []


def test_no_other_field_of_a_held_member_reaches_a_path(supplied):
    """A hash is text someone else wrote too: it must not steer the name written to."""
    (supplied.outside / "precious.part").write_text("not theirs\n")
    steer = "/../../../../outside/precious"
    for stamp, how in ((HOLDER, {}), (TAKER, {"held_in": HOLDER})):
        member = {**_file("evidence/x.bin", PLANTED, **how), "sha256": steer}
        stored = [] if how else [(f"{stamp}/evidence/x.bin", {"data": PLANTED})]
        supplied.archive(stamp, [member], stored)
    supplied.read_everything()
    assert (supplied.outside / "precious.part").read_text() == "not theirs\n"


def test_only_a_heavy_member_may_be_held(supplied):
    supplied.holder()
    entry = supplied.archive(TAKER, [_file("bom.cdx.json", PLANTED, held_in=HOLDER)], [])
    assert any("may be held in another archive" in p
               for p in obsarchive.check_shape({"archives": [entry]}))
    assert supplied.read_everything() == [HOLDER]


@pytest.mark.parametrize("twice", ["path", "observation"])
def test_nothing_is_removed_on_an_entry_listed_twice(supplied, twice):
    """One of the two is what gets checked, and the other is what a folder would be removed for."""
    mine, theirs = b"only here\n", b"what the archive really has\n"
    (supplied.root / TAKER / "evidence").mkdir(parents=True)
    (supplied.root / TAKER / "evidence" / "mine.bin").write_bytes(mine)
    (supplied.root / "latest").symlink_to("2030-07-02T0000Z")
    (supplied.root / "2030-07-02T0000Z").mkdir()
    stored = [(f"{HOLDER}/evidence/mine.bin", {"data": theirs})]
    both = [_file("evidence/mine.bin", mine), _file("evidence/mine.bin", theirs)]
    if twice == "path":
        supplied.archive(HOLDER, both, stored)
    else:
        for member in reversed(both):
            supplied.archive(HOLDER, [member], stored)
    for run in (obsarchive.archive_past(supplied.root, say=lambda _line: None),
                obsarchive.repack(supplied.root, min_free=0, say=lambda _line: None)):
        assert run[0] == [] and f"{twice} is listed twice" in run[1][0]
    assert (supplied.root / TAKER / "evidence" / "mine.bin").read_bytes() == mine


def test_an_archive_is_never_another_observations(supplied):
    """Archiving the later run would write over the file the earlier one's bytes are held in."""
    mine, later = b"only here\n", "2030-07-01T0000Z"
    for stamp, data in ((TAKER, mine), (later, BOM)):
        (supplied.root / stamp / "evidence").mkdir(parents=True)
        (supplied.root / stamp / "evidence" / "mine.bin").write_bytes(data)
    (supplied.root / "2030-07-02T0000Z").mkdir()
    (supplied.root / "latest").symlink_to("2030-07-02T0000Z")
    entry = supplied.archive(HOLDER, [_file("evidence/mine.bin", mine)],
                             [(f"{HOLDER}/evidence/mine.bin", {"data": mine})], f"{later}.tgz")
    assert obsarchive.archive_matches(supplied.root, entry) == []
    done, kept = obsarchive.archive_past(supplied.root, say=lambda _line: None)
    assert (supplied.root / TAKER / "evidence" / "mine.bin").read_bytes() == mine
    assert done == [] and f"{HOLDER}: archive is not named {HOLDER}.tgz" in kept[0]


@pytest.mark.parametrize("own", [False, True])
def test_nothing_rests_on_an_archive_that_is_a_link(supplied, own):
    """The file it points at is the later run's archive, which archiving that run writes over."""
    mine, later = b"only here\n", "2030-07-01T0000Z"
    for stamp, data in ((TAKER, mine), (later, BOM)):
        (supplied.root / stamp / "evidence").mkdir(parents=True)
        (supplied.root / stamp / "evidence" / "mine.bin").write_bytes(data)
    (supplied.root / "2030-07-02T0000Z").mkdir()
    (supplied.root / "latest").symlink_to("2030-07-02T0000Z")
    linked = supplied.root / f"{TAKER if own else HOLDER}.tgz"
    supplied.archive(linked.stem, [_file("evidence/mine.bin", mine)],
                     [(f"{linked.stem}/evidence/mine.bin", {"data": mine})])
    linked.rename(supplied.root / f"{later}.tgz")
    linked.symlink_to(f"{later}.tgz")
    obsarchive.extract(supplied.root, linked.stem, supplied.root / "read")   # reading it is allowed
    _done, kept = obsarchive.archive_past(supplied.root, say=lambda _line: None)
    assert any(f"{linked.name} is a link to another file" in k for k in kept)
    if (supplied.root / TAKER).exists():
        assert (supplied.root / TAKER / "evidence" / "mine.bin").read_bytes() == mine
    else:
        obsarchive.extract(supplied.root, TAKER, supplied.root / "full")


def test_repack_holds_nothing_in_an_archive_that_is_a_link(supplied):
    for stamp in (HOLDER, TAKER):
        supplied.archive(stamp, [_file("evidence/x.bin", PLANTED)],
                         [(f"{stamp}/evidence/x.bin", {"data": PLANTED})])
    (supplied.root / f"{HOLDER}.tgz").rename(supplied.root / "elsewhere.tgz")
    (supplied.root / f"{HOLDER}.tgz").symlink_to("elsewhere.tgz")
    done, stopped = obsarchive.repack(supplied.root, min_free=0, say=lambda _line: None)
    assert done == [] and "is a link to another file; nothing is held in it" in stopped[0]


@pytest.mark.parametrize("points_at", [f"{TAKER}.tgz", "elsewhere.tgz"])
def test_a_sound_archive_is_never_replaced_by_a_set_aside_file(supplied, points_at):
    """One left beside it can be a link: to the archive itself, or to a file that will change."""
    supplied.archive(TAKER, [_file("evidence/x.bin", PLANTED)],
                     [(f"{TAKER}/evidence/x.bin", {"data": PLANTED})])
    archive = supplied.root / f"{TAKER}.tgz"
    shutil.copy(archive, supplied.root / "elsewhere.tgz")
    aside = supplied.root / f"{TAKER}.tgz.pre-repack"
    aside.symlink_to(points_at)
    assert obsarchive.repack(supplied.root, min_free=0, say=lambda _line: None) == ([], [])
    assert archive.is_file() and not archive.is_symlink() and not aside.is_symlink()
    obsarchive.extract(supplied.root, TAKER, supplied.root / "full")


def test_a_linked_archive_that_reads_is_never_replaced_by_a_set_aside_link(supplied):
    supplied.archive(TAKER, [_file("evidence/x.bin", PLANTED)],
                     [(f"{TAKER}/evidence/x.bin", {"data": PLANTED})])
    archive = supplied.root / f"{TAKER}.tgz"
    archive.rename(supplied.root / "elsewhere.tgz")
    archive.symlink_to("elsewhere.tgz")
    (supplied.root / f"{TAKER}.tgz.pre-repack").symlink_to(archive.name)
    done, stopped = obsarchive.repack(supplied.root, min_free=0, say=lambda _line: None)
    assert done == [] and "is a link to another file; not touched" in stopped[0]
    obsarchive.extract(supplied.root, TAKER, supplied.root / "full")


def test_a_set_aside_file_is_kept_while_the_new_archives_holder_is_not_sound(supplied):
    supplied.archive(HOLDER, [_file("evidence/x.bin", PLANTED)],
                     [(f"{HOLDER}/evidence/x.bin", {"data": PLANTED})])
    supplied.archive(TAKER, [_file("evidence/x.bin", PLANTED, held_in=HOLDER)], [])
    (supplied.root / f"{HOLDER}.tgz").write_bytes(b"damaged")
    aside = supplied.root / f"{TAKER}.tgz.pre-repack"
    aside.write_bytes(b"the old archive")
    done, stopped = obsarchive.repack(supplied.root, min_free=0, say=lambda _line: None)
    assert done == [] and aside.is_file()
    assert f"may hold what {TAKER}.tgz no longer can: evidence/x.bin is held in" in stopped[0]


def test_an_archive_is_never_one_repack_would_remove(supplied):
    for stamp, name in ((HOLDER, "a.tgz"), (TAKER, "a.tgz.pre-repack")):
        supplied.archive(stamp, [_file("evidence/x.bin", PLANTED)],
                         [(f"{stamp}/evidence/x.bin", {"data": PLANTED})], name)
    done, stopped = obsarchive.repack(supplied.root, min_free=0, say=lambda _line: None)
    assert (supplied.root / "a.tgz.pre-repack").is_file()
    assert done == [] and f"{HOLDER}: archive is not named {HOLDER}.tgz" in stopped[0]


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
