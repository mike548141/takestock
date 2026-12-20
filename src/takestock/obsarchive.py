"""Archive past observations into compressed files, with a hash manifest.

Each run writes an observation directory named by its UTC time stamp
(``2030-01-01T0000Z``) under ``observations/``. Past ones are rarely read and
take room, so :func:`archive_past` packs each one older than ``latest`` into
``<stamp>.tgz``, records every member's size and SHA-256 in
``ARCHIVE-MANIFEST.json``, reads the archive back and checks it against the
folder, and only then removes the folder. Where a file is held in another
archive (*Store-once*, below), that archive is read back too, in the same
run, before the folder goes.

Readers never need to know which observations are archived:
:func:`observations` lists folders and archives together, unpacking an
archive on demand into ``observations/.unpacked/``. It reads the manifest
once per call, however many archives it lists.

Members are stored in three tiers, lightest first, so a reader wanting only
the bill of materials stops early: the top-level results and the raw
certificate-transparency answers, then everything else, then the bulky
evidence and register directories. A tool that runs takestock's collectors
inside its own observations, and names a finished-run file of its own, adds
it to the first tier with :func:`register_light_file`; a family of files
sharing a leading path, such as one source's raw answers, joins it with
:func:`register_light_prefix`.

Store-once: successive runs often carry the same bulky evidence, so a member
of the heaviest tier whose bytes another archive already stores is not
stored again. Its manifest entry keeps its path, size, time and hash, and
gains ``held_in``: the stamp of the observation whose archive stores those
bytes. :func:`archive_past` and :func:`repack` choose as a holder only an
archive on this machine that they have read back in full, in the same run,
and found to hold what its entry lists. The first two tiers are always stored in a
run's own archive (a light prefix may not reach into the heaviest tier), so
a reader of the light view never needs another archive. :func:`extract`
fetches a held member from its holder and checks its hash like any other,
:func:`archive_matches` checks that the holder's manifest entry lists those
bytes as stored there, and :func:`repack` rewrites archives written without
store-once, one at a time, keeping a stated amount of disk free. An archive
others hold members in is part of their record too: removing it loses those
members from them, and :func:`held_by` names them. So :func:`repack` keeps a
member stored while another archive holds it there, even when an earlier
archive stores the same bytes. The manifest is the only record of which
files an archive holds elsewhere, so keep a copy of it as you would the
archives.

An archive is looked for beside its manifest first. A caller whose manifest
travels without its archives (a working copy that holds the manifest, while
the archives stay in the main copy's observations folder) names further
folders to look in with :func:`add_archive_dir`. Every member read from an
archive found there is still checked against this manifest.

A manifest and its archives may have come from someone else, so neither is
trusted to say where to write. A path that is not a plain relative one, an
observation not named by a time stamp, and an archive member the manifest
does not list, or lists as another type or with another link target, are
refused; and nothing is written through a symbolic link below the folder a
caller names. A link the manifest does list is unpacked as it stands only
while, followed, it leads to a place inside the observation's folder; one that
leads outside is removed and refused. An earlier unpacking is reused only while
it holds no such link, no file with a second name and nothing that is not a
file, folder or link.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import warnings
import zlib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO

MANIFEST = "ARCHIVE-MANIFEST.json"
#: Version 2: a member may carry ``held_in`` (store-once). A version 1
#: manifest is read the same way and is raised to version 2 when it is next
#: written holding such a member.
SCHEMA = "takestock.observation-archive/2"
_SCHEMA_V1 = "takestock.observation-archive/1"
SUFFIX = ".tgz"
UNPACKED = ".unpacked"
_DONE = ".complete"
_BEFORE = ".pre-repack"
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{4}Z")
#: What reading a damaged archive may raise.
_UNREADABLE = (OSError, EOFError, ValueError, tarfile.TarError, zlib.error)

_LIGHT = ("bom.cdx.json", "assets.json", "summary.json")
_LIGHT_RAW = "raw/ct-"
_HEAVY = ("evidence/", "cmdb/")

_registered_light: list[str] = []
_registered_light_prefixes: list[str] = []
_archive_dirs: list[Path] = []


def register_light_file(*names: str) -> None:
    """Add further top-level file names to the first tier.

    For a tool that writes its finished-run results under other names: once
    registered, such a file is stored with the lightest members and unpacked
    with them, so a reader of archived observations finds it without
    unpacking the rest. Registering the same name twice has no further
    effect.
    """
    for name in names:
        if not name or "/" in name or name in (".", ".."):
            raise ValueError(f"a light file is a plain file name, not {name!r}")
        if name not in _LIGHT and name not in _registered_light:
            _registered_light.append(name)


def light_files() -> tuple[str, ...]:
    """Every top-level file in the first tier: the built-in ones, then registered ones."""
    return (*_LIGHT, *_registered_light)


def register_light_prefix(*prefixes: str) -> None:
    """Add every member whose relative path starts with a prefix to the first tier.

    For a family of small files read from past observations, such as one
    source's raw answers (``raw/example-``). A prefix is a relative path, or
    the start of one: it may not be empty, start with ``/``, hold an empty
    segment before its last, or hold a ``.`` or ``..`` segment, and it may
    not reach into the heaviest tier (``evidence/``, ``cmdb/``), whose
    members may be held in another archive. Registering the same prefix
    twice has no further effect. An archive written before a
    prefix was registered is read the same way: :func:`unpacked` sees that an
    earlier unpacking lacks the newly light members and unpacks again.
    """
    for prefix in prefixes:
        parts = prefix.split("/")
        if (not prefix or prefix.startswith("/") or "" in parts[:-1]
                or any(p in (".", "..") for p in parts)):
            raise ValueError(f"a light prefix is a relative path or the start of one, "
                             f"not {prefix!r}")
        if any(prefix.startswith(h) or h.startswith(prefix) for h in _HEAVY):
            raise ValueError(f"a light prefix may not reach into {', '.join(_HEAVY)}, "
                             f"as {prefix!r} does")
        if prefix != _LIGHT_RAW and prefix not in _registered_light_prefixes:
            _registered_light_prefixes.append(prefix)


def light_prefixes() -> tuple[str, ...]:
    """Every path prefix in the first tier: the built-in one, then registered ones."""
    return (_LIGHT_RAW, *_registered_light_prefixes)


def is_light(rel: str) -> bool:
    """True for members in the first tier: results and raw transparency answers."""
    return rel in light_files() or rel.startswith(light_prefixes())


def _tier(rel: str) -> int:
    if is_light(rel):
        return 0
    return 2 if rel.startswith(_HEAVY) else 1


def shareable(rel: str) -> bool:
    """True for a member whose bytes may be held in another archive: the heaviest tier only."""
    return _tier(rel) == 2


def is_stamp(name: str) -> bool:
    """True when ``name`` is an observation time stamp."""
    return bool(_STAMP.fullmatch(name))


def _hash_stream(f: IO[bytes]) -> str:
    h = hashlib.sha256()
    while chunk := f.read(1 << 20):
        h.update(chunk)
    return h.hexdigest()


def _sha256(path: Path) -> str:
    with path.open("rb") as f:
        return _hash_stream(f)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_manifest(root: Path) -> dict:
    """The manifest under ``root``; an empty one when none exists yet."""
    path = root / MANIFEST
    if not path.is_file():
        return {"schema": SCHEMA, "archives": []}
    return json.loads(path.read_text())


# The only keys a member entry may carry: anything more could smuggle content
# (a file's text, say) into a manifest meant to hold only sizes and hashes.
_MEMBER_KEYS = {"path", "type", "bytes", "sha256", "mtime", "target", "held_in"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _plain_name(name: object) -> bool:
    """True for a plain file name: no folder in it, and not ``.`` or ``..``."""
    return (isinstance(name, str) and name not in ("", ".", "..")
            and Path(name).name == name and "\0" not in name)


def _plain_path(rel: object) -> bool:
    """True for a relative path that stays inside the folder it is joined to.

    Judged on its text alone: no leading ``/``, and no empty, ``.`` or ``..``
    segment. A folder on disk may still be a link, which :func:`_place`
    checks.
    """
    return (isinstance(rel, str) and "\0" not in rel
            and not any(part in ("", ".", "..") for part in rel.split("/")))


def _placement_problems(entry: dict) -> list[str]:
    """What an entry says about where files go that a reader may not follow."""
    stamp = entry.get("observation")
    problems = []
    seen: set[str] = set()
    if not is_stamp(str(stamp)):
        problems.append(f"{stamp}: observation is not a time stamp")
    if entry.get("archive") != f"{stamp}{SUFFIX}":
        # Another name could be another observation's archive, or a file that
        # archive() or repack() is about to write or remove.
        problems.append(f"{stamp}: archive is not named {stamp}{SUFFIX}")
    for m in entry["members"]:
        where = f"{stamp}/{m.get('path')}"
        if not _plain_path(m.get("path")):
            problems.append(f"{where}: path is not a plain relative path")
            continue
        if m["path"] in seen:
            problems.append(f"{where}: path is listed twice")
        seen.add(m["path"])
        if "held_in" in m:
            holder = str(m["held_in"])
            if not is_stamp(holder) or holder == stamp:
                problems.append(f"{where}: held_in is not another observation's stamp")
            if m.get("type") != "file":
                problems.append(f"{where}: only a file may be held in another archive")
            if not shareable(m["path"]):
                problems.append(f"{where}: only a member under {' or '.join(_HEAVY)} "
                                "may be held in another archive")
    return problems


def check_shape(manifest: dict) -> list[str]:
    """Problems with a manifest's shape.

    A non-digest hash, an unexpected key, an observation that is not a time
    stamp, an archive not named after its observation, a member path that is
    not a plain relative one, a ``held_in`` that is not another observation's
    stamp on a file of the heaviest tier, or an observation or a member's path
    listed twice, since a check of one entry says nothing about the other.
    """
    problems = []
    stamps: set[str] = set()
    for a in manifest["archives"]:
        problems += _placement_problems(a)
        if str(a.get("observation")) in stamps:
            problems.append(f"{a.get('observation')}: observation is listed twice")
        stamps.add(str(a.get("observation")))
        if not _HEX64.match(str(a.get("sha256", ""))):
            problems.append(f"{a.get('observation')}: archive sha256 is not a digest")
        for m in a["members"]:
            where = f"{a['observation']}/{m.get('path')}"
            extra = set(m) - _MEMBER_KEYS
            if extra:
                problems.append(f"{where}: unexpected {sorted(extra)}")
            if m.get("type") == "file" and not _HEX64.match(str(m.get("sha256", ""))):
                problems.append(f"{where}: sha256 is not a digest")
    return problems


def _holds_elsewhere(manifest: dict) -> bool:
    return any("held_in" in m for a in manifest["archives"] for m in a["members"])


def write_manifest(root: Path, manifest: dict) -> None:
    """Write the manifest atomically, refusing one that fails :func:`check_shape`.

    A manifest with no schema, or version 1 of takestock's, is written as
    :data:`SCHEMA` once a member carries ``held_in``. Another tool's schema
    name is kept as it is.
    """
    problems = check_shape(manifest)
    if problems:
        raise ValueError(f"{MANIFEST} would hold more than it may: {problems[0]}")
    if manifest.get("schema", _SCHEMA_V1) == _SCHEMA_V1 and _holds_elsewhere(manifest):
        manifest["schema"] = SCHEMA
    manifest["archives"].sort(key=lambda a: a["observation"])
    text = json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    tmp = root / f"{MANIFEST}.part"
    tmp.unlink(missing_ok=True)
    try:
        with tmp.open("x") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, root / MANIFEST)
    except (OSError, ValueError):
        tmp.unlink(missing_ok=True)
        raise


def entry_for(manifest: dict, stamp: str) -> dict | None:
    """The manifest entry for one observation, or None."""
    return next((a for a in manifest["archives"] if a["observation"] == stamp), None)


def stored_index(manifest: dict, *, skip: str = "",
                 root: Path | None = None) -> dict[str, str]:
    """Map each stored heavy member's SHA-256 to the stamp whose archive stores it.

    Only members stored in their own archive count (no ``held_in``), and the
    oldest observation wins, so every later copy names the same holder.
    ``skip`` leaves one observation out, for rewriting its own archive. With
    ``root``, an archive :func:`archive_file` cannot find on this machine is
    left out too. Neither form opens an archive: whether the file still holds
    what its entry lists is for the caller to check, as :func:`archive_past`
    and :func:`repack` do.
    """
    out: dict[str, str] = {}
    for a in sorted(manifest["archives"], key=lambda a: a["observation"]):
        if a["observation"] == skip:
            continue
        if root is not None and archive_file(root, a) is None:
            continue
        for m in a["members"]:
            if m.get("type") == "file" and "held_in" not in m and shareable(m["path"]):
                out.setdefault(m["sha256"], a["observation"])
    return out


def add_archive_dir(*dirs: Path | str) -> None:
    """Name further folders to look in for an archive that is not beside its manifest.

    They are searched in the order added, after the manifest's own folder.
    Adding the same folder twice has no further effect.
    """
    for d in dirs:
        p = Path(d).expanduser()
        if p not in _archive_dirs:
            _archive_dirs.append(p)


def archive_dirs() -> tuple[Path, ...]:
    """The further folders :func:`archive_file` searches, in order."""
    return tuple(_archive_dirs)


def archive_file(root: Path, entry: dict) -> Path | None:
    """The archive file an entry names, or None when it is not on this machine.

    Looked for beside the manifest under ``root``, then in each folder named
    with :func:`add_archive_dir`. A name that is not a plain file name is
    never looked for.
    """
    name = entry["archive"]
    if not _plain_name(name):
        return None
    for folder in (root, *_archive_dirs):
        here = folder / name
        if here.is_file():
            return here
    return None


def _members(obs: Path) -> list[tuple[str, Path]]:
    """Every file and symlink under ``obs``, as (relative path, path), lightest tier first."""
    found: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(obs):
        base = Path(dirpath)
        for d in list(dirnames):
            if (base / d).is_symlink():
                dirnames.remove(d)
                filenames.append(d)
        for f in filenames:
            p = base / f
            found.append((p.relative_to(obs).as_posix(), p))
    found.sort(key=lambda m: (_tier(m[0]), m[0]))
    return found


def _describe(rel: str, p: Path) -> dict:
    st = p.lstat()
    if p.is_symlink():
        return {"path": rel, "type": "symlink", "target": os.readlink(p),
                "mtime": _iso(st.st_mtime)}
    return {"path": rel, "type": "file", "bytes": st.st_size,
            "sha256": _sha256(p), "mtime": _iso(st.st_mtime)}


def folder_matches(obs: Path, entry: dict) -> list[str]:
    """Differences between an observation folder and its manifest entry; [] when equal."""
    want = {m["path"]: m for m in entry["members"]}
    have = {rel: _describe(rel, p) for rel, p in _members(obs)}
    problems = [f"not in the folder: {r}" for r in sorted(want.keys() - have.keys())]
    problems += [f"not in the manifest: {r}" for r in sorted(have.keys() - want.keys())]
    for rel in sorted(want.keys() & have.keys()):
        a, b = want[rel], have[rel]
        if a.get("sha256") != b.get("sha256") or a.get("target") != b.get("target"):
            problems.append(f"differs: {rel}")
    return problems


def archive(obs: Path, held: dict[str, str] | None = None) -> dict:
    """Pack ``obs`` into ``<stamp>.tgz`` beside it and return its manifest entry.

    ``held`` maps a SHA-256 to the stamp of an archive that already stores
    those bytes (:func:`stored_index`). A heavy file whose hash it names is
    left out of the new archive, and its member records ``held_in`` instead.
    """
    dest = obs.parent / f"{obs.name}{SUFFIX}"
    tmp = obs.parent / f"{obs.name}{SUFFIX}.part"
    tmp.unlink(missing_ok=True)
    described = []
    try:
        with tarfile.open(tmp, "x:gz") as tar:
            for rel, p in _members(obs):
                d = _describe(rel, p)
                holder = (held or {}).get(d.get("sha256", "")) if shareable(rel) else None
                if d["type"] == "file" and holder is not None and holder != obs.name:
                    d["held_in"] = holder
                    described.append(d)
                    continue
                info = tar.gettarinfo(p, arcname=f"{obs.name}/{rel}")
                if info.islnk():
                    # A hard link is stored as a copy, so each member stands alone.
                    info.type, info.linkname, info.size = tarfile.REGTYPE, "", p.stat().st_size
                if info.isfile():
                    with p.open("rb") as f:
                        tar.addfile(info, f)
                else:
                    tar.addfile(info)
                described.append(d)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, dest)
    files = [m for m in described if m["type"] == "file"]
    return {
        "observation": obs.name,
        "archive": dest.name,
        "sha256": _sha256(dest),
        "bytes": dest.stat().st_size,
        "archived_at": _now(),
        "files": len(files),
        "content_bytes": sum(m["bytes"] for m in files),
        "members": described,
    }


def _stored_pairs(manifest: dict) -> set[tuple[str, str]]:
    """Each (stamp, SHA-256) a manifest lists as stored in that stamp's own archive."""
    return {(a["observation"], x["sha256"]) for a in manifest["archives"]
            for x in a["members"] if x.get("type") == "file" and "held_in" not in x}


def _held_problems(manifest: dict, entry: dict) -> list[str]:
    """Each held member whose holder's entry does not list those bytes as stored there.

    Only the holder's manifest entry is read here, never its archive file;
    that file is checked by its own :func:`archive_matches`.
    """
    held = [m for m in entry["members"] if "held_in" in m]
    if not held:
        return []
    stored = _stored_pairs(manifest)
    return [f"held elsewhere but not stored there: {m['path']} ({m['held_in']})"
            for m in held if (m["held_in"], m["sha256"]) not in stored]


def _all_held_problems(manifest: dict) -> list[str]:
    """:func:`_held_problems` for every entry in a manifest, each led by its stamp."""
    stored = _stored_pairs(manifest)
    return [f"{a['observation']}: {m['path']} is held in {m['held_in']}, "
            "which does not store it"
            for a in manifest["archives"] for m in a["members"]
            if "held_in" in m and (m["held_in"], m["sha256"]) not in stored]


def _same_kind(info: tarfile.TarInfo, m: dict) -> bool:
    """True when an archive member is of the type, and has the link target, its entry lists."""
    if m.get("type") == "symlink":
        return info.issym() and info.linkname == m.get("target")
    return m.get("type") == "file" and info.isfile()


def _file_problems(path: Path, entry: dict) -> list[str]:
    """Differences between one archive file, read whole, and what its entry says it stores."""
    want = {m["path"]: m for m in entry["members"] if "held_in" not in m}
    seen: set[str] = set()
    problems: list[str] = []
    prefix = f"{entry['observation']}/"
    try:
        if _sha256(path) != entry["sha256"]:
            return [f"archive hash differs: {entry['archive']}"]
        with tarfile.open(path, "r:gz") as tar:
            for info in tar:
                rel = info.name.removeprefix(prefix)
                m = want.get(rel) if info.name.startswith(prefix) else None
                if m is None:
                    problems.append(f"not in the manifest: {rel}")
                    continue
                if rel in seen:
                    problems.append(f"in the archive twice: {rel}")
                seen.add(rel)
                f = tar.extractfile(info) if info.isfile() else None
                if not _same_kind(info, m) or (
                        f is not None and _hash_stream(f) != m.get("sha256")):
                    problems.append(f"differs: {rel}")
    except _UNREADABLE as exc:
        return [f"archive cannot be read: {entry['archive']} ({type(exc).__name__}: {exc})"]
    return problems + [f"not in the archive: {r}" for r in sorted(want.keys() - seen)]


class _ReadBacks:
    """What reading each archive back found, so one run reads each archive once.

    An archive is read again when its file has changed since, or its entry
    has, so an answer never outlives the file it is about.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self._found: dict[tuple, list[str]] = {}

    def file(self, entry: dict, path: Path | None = None) -> list[str]:
        """Why an archive's file does not hold what its entry lists; [] when it does."""
        path = path or archive_file(self.root, entry)
        if path is None:
            return [f"archive missing: {entry['archive']}"]
        st = path.stat()
        key = (entry["observation"], entry["sha256"], st.st_dev, st.st_ino, st.st_size,
               st.st_mtime_ns, st.st_ctime_ns)
        if key not in self._found:
            self._found[key] = _file_problems(path, entry)
        return self._found[key]

    def lasting(self, entry: dict, path: Path | None = None) -> list[str]:
        """:meth:`file`, for an archive something will rest on after this run.

        A link is not one: the file it points at is another's to rewrite.
        """
        path = path or archive_file(self.root, entry)
        if path is not None and path.is_symlink():
            return [f"{entry['archive']} is a link to another file"]
        return self.file(entry, path)

    def whole(self, manifest: dict, entry: dict, path: Path | None = None) -> list[str]:
        """Why an observation could not be unpacked in full from this machine's archives.

        Its own archive file is read back, its held members are looked for in
        their holders' entries, and each holder's archive file is read back.
        None of those files may be a link.
        """
        problems = self.lasting(entry, path) + _held_problems(manifest, entry)
        first: dict[str, str] = {}
        for m in entry["members"]:
            if "held_in" in m:
                first.setdefault(m["held_in"], m["path"])
        for holder, rel in sorted(first.items()):
            theirs = entry_for(manifest, holder)
            if theirs is not None:
                problems += [f"{rel} is held in {holder}: {p}" for p in self.lasting(theirs)[:1]]
        return problems


def archive_matches(root: Path, entry: dict, *, path: Path | None = None,
                    manifest: dict | None = None) -> list[str]:
    """Differences between an archive file and its manifest entry; [] when equal.

    The whole archive is read back. A member with ``held_in`` must be absent
    from it and listed as stored in its holder's entry in ``manifest`` (read
    from ``root`` when not given); the holder's archive file is not opened.
    ``path`` checks a file other than the one the entry names, such as a
    rewrite not yet in place.
    """
    path = path or archive_file(root, entry)
    if path is None:
        return [f"archive missing: {entry['archive']}"]
    problems = _file_problems(path, entry)
    if any("held_in" in m for m in entry["members"]):
        problems += _held_problems(manifest if manifest is not None else read_manifest(root),
                                   entry)
    return problems


def extract(root: Path, stamp: str, dest: Path, *, upto: int = 2,
            manifest: dict | None = None) -> Path:
    """Unpack members up to tier ``upto`` into ``dest``, checking every file's hash.

    A held member is fetched from its holder's archive. ``manifest`` saves a
    read of the one under ``root`` when the caller already holds it.

    Raises ``ValueError`` when the entry names a place outside its own
    folder, when the archive has a member the manifest does not list there
    as it stands, when a member would be written through a link, and when
    the archive lacks a member the manifest says it stores.
    """
    if manifest is None:
        manifest = read_manifest(root)
    entry = entry_for(manifest, stamp)
    if entry is None:
        raise FileNotFoundError(f"{stamp} is not in {MANIFEST}")
    problems = _placement_problems(entry)
    if problems:
        raise ValueError(f"{MANIFEST} cannot be followed: {problems[0]}")
    prefix = f"{stamp}/"
    path = archive_file(root, entry)
    if path is None:
        raise FileNotFoundError(f"{entry['archive']} is not on this machine")
    out = dest / stamp
    dest.mkdir(parents=True, exist_ok=True)
    # Members are stored lightest tier first, so the read ends at the first
    # heavier one. A file registered as light after its archive was written
    # sits further in, so the read goes on, unpacking nothing more, until
    # every member the tier asks for has been found.
    wanted = {m["path"]: m for m in entry["members"]
              if _tier(m["path"]) <= upto and "held_in" not in m}
    with tarfile.open(path, "r:gz") as tar:
        for info in tar:
            rel = info.name.removeprefix(prefix)
            if _tier(rel) > upto:
                if not wanted:
                    break
                continue
            m = wanted.pop(rel, None) if info.name.startswith(prefix) else None
            if m is None:
                raise ValueError(f"{info.name} is in {entry['archive']} twice, or is not "
                                 f"listed there in {MANIFEST}")
            if not _same_kind(info, m):
                raise ValueError(f"{info.name} is not the kind of member {MANIFEST} lists")
            got = _place(out, rel)
            tar.extract(info, dest, filter="tar")
            if info.isfile() and _sha256(got) != m.get("sha256"):
                raise ValueError(f"{stamp}/{rel} does not match {MANIFEST}")
    if wanted:
        raise ValueError(f"{stamp}/{min(wanted)} is not in {entry['archive']}, "
                         f"though {MANIFEST} lists it there")
    held = [m for m in entry["members"] if "held_in" in m and _tier(m["path"]) <= upto]
    if held:
        _fetch_held(root, manifest, held, out)
    # Checked once every member is out, since a later link can change where an
    # earlier one leads. What reaches outside is removed before the refusal.
    reaching = _reach_problems(out)
    for where, _why in reaching:
        if where is not None:
            where.unlink()
    if reaching:
        raise ValueError(f"{stamp}/{reaching[0][1]}")
    return out


def _reach_problems(out: Path) -> list[tuple[Path | None, str]]:
    """What in folder ``out`` reaches outside it, each with why; [] when nothing does.

    A link that, followed, leads outside ``out``; a file with a second name (a
    hard link), which may be a file elsewhere; anything that is not a file, a
    folder or a link; and a folder that cannot be listed, since what it holds
    cannot be checked. The path is None for a folder that cannot be listed.
    """
    if not out.is_dir():
        return []
    top = out.resolve()
    found: list[tuple[Path | None, str]] = []

    def unlisted(exc: OSError) -> None:
        where = Path(exc.filename) if exc.filename else out
        rel = where.relative_to(out).as_posix() if where.is_relative_to(out) else str(where)
        found.append((None, f"{rel} cannot be listed, so what it holds cannot be checked"))

    for folder, dirs, files in os.walk(out, onerror=unlisted):
        for name in dirs + files:
            p = Path(folder, name)
            rel = p.relative_to(out).as_posix()
            mode = p.lstat()
            if stat.S_ISLNK(mode.st_mode):
                try:
                    inside = Path(os.path.realpath(p)).is_relative_to(top)
                except (OSError, RuntimeError):
                    inside = False
                if not inside:
                    found.append((p, f"{rel} is a link that leads outside {out.name}"))
            elif stat.S_ISREG(mode.st_mode):
                if mode.st_nlink > 1:
                    found.append((p, f"{rel} has a second name, which may be a file elsewhere"))
            elif not stat.S_ISDIR(mode.st_mode):
                found.append((p, f"{rel} is not a file, a folder or a link"))
    return found

def _place(out: Path, rel: str) -> Path:
    """Where to write member ``rel`` under ``out``, with its folders made.

    Each folder on the way, ``out`` included, must be a real one: a link
    there would carry the write somewhere else. A link standing at the path
    itself, or a file that may have a second name elsewhere, is removed, never
    written through.
    """
    *folders, name = rel.split("/")
    here = out
    for part in (None, *folders):
        here = here / part if part else here
        if here.is_symlink():
            raise ValueError(f"{here} is a link, so {rel} would be written through it")
        here.mkdir(exist_ok=True)
    got = here / name
    if got.is_symlink() or got.is_file():
        got.unlink()
    return got


def _write_held(f: IO[bytes], out: Path, m: dict) -> Path:
    """Write one held member, giving it its name only once its hash has matched."""
    got = _place(out, m["path"])
    # Named from the path, which _placement_problems has judged: no other field of
    # the entry is trusted in a file name, the hash included.
    part = hashlib.sha256(m["path"].encode("utf-8", "surrogateescape")).hexdigest()[:16]
    tmp = got.parent / f".{part}.part"
    tmp.unlink(missing_ok=True)
    hashed = _Hashing(f)
    try:
        with tmp.open("xb") as w:
            shutil.copyfileobj(hashed, w, 1 << 20)
        if hashed.h.hexdigest() != m["sha256"]:
            raise ValueError(f"{m['path']} from {m['held_in']}{SUFFIX} "
                             f"does not match {MANIFEST}")
        ts = datetime.strptime(m["mtime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
        os.utime(tmp, (ts, ts))
        os.replace(tmp, got)
    finally:
        tmp.unlink(missing_ok=True)
    return got


def _fetch_held(root: Path, manifest: dict, held: list[dict], out: Path) -> None:
    """Write each held member to ``out/<path>`` from its holder's archive.

    Its hash is checked against its own manifest entry, and it is given the
    modification time recorded there. Bytes held under several paths are read
    from the archive once and copied to the rest.
    """
    by_holder: dict[str, list[dict]] = {}
    for m in held:
        by_holder.setdefault(m["held_in"], []).append(m)
    for holder, members in by_holder.items():
        entry = entry_for(manifest, holder)
        path = archive_file(root, entry) if entry else None
        if entry is None or path is None:
            raise FileNotFoundError(f"{holder}{SUFFIX}, which holds {members[0]['path']}, "
                                    "is not on this machine")
        source = {x["path"]: x["sha256"] for x in entry["members"]
                  if x.get("type") == "file" and "held_in" not in x}
        wanted: dict[str, list[dict]] = {}
        for m in members:
            wanted.setdefault(m["sha256"], []).append(m)
        prefix = f"{holder}/"
        with tarfile.open(path, "r:gz") as tar:
            for info in tar:
                if not wanted:
                    break
                sha = source.get(info.name.removeprefix(prefix))
                if not info.isfile() or sha is None or sha not in wanted:
                    continue
                first, *rest = wanted.pop(sha)
                f = tar.extractfile(info)
                if f is None:
                    raise ValueError(f"{first['path']} cannot be read from {holder}{SUFFIX}")
                got = _write_held(f, out, first)
                for m in rest:
                    with got.open("rb") as copy:
                        _write_held(copy, out, m)
        if wanted:
            first = next(iter(wanted.values()))[0]
            raise ValueError(f"{first['path']} is not in {holder}{SUFFIX}")


def unpacked(root: Path, stamp: str, upto: int = 0, *,
             manifest: dict | None = None) -> Path:
    """An archived observation unpacked to at least tier ``upto``, reusing earlier unpacking.

    ``manifest`` saves a read of the one under ``root`` when the caller
    already holds it. An earlier unpacking is reused only while it holds no
    link leading outside it (:func:`_reach_problems`): ``.unpacked`` may have
    come with the folder. Otherwise it is removed and unpacked again.
    """
    if not is_stamp(stamp):
        raise ValueError(f"{stamp!r} is not an observation's time stamp")
    home = _unpack_home(root)
    got = home / stamp
    if got.is_symlink():
        got.unlink()
    marker = got / _DONE
    if (marker.is_file() and not marker.is_symlink() and int(marker.read_text() or 0) >= upto
            and not _reach_problems(got)):
        if not (_registered_light or _registered_light_prefixes):
            return got
        if manifest is None:
            manifest = read_manifest(root)
        if not _light_missing(entry_for(manifest, stamp), got):
            return got
    shutil.rmtree(got, ignore_errors=True)
    if os.path.lexists(got):
        raise ValueError(f"{got} could not be removed, so it cannot be unpacked again "
                         "safely; remove it by hand")
    try:
        extract(root, stamp, home, upto=upto, manifest=manifest)
    except BaseException:
        # The archive may hold a file named like the marker, which must not
        # make a half-finished unpacking look whole.
        shutil.rmtree(got, ignore_errors=True)
        raise
    if not got.is_dir():
        raise FileNotFoundError(f"{stamp} has no file light enough to unpack here")
    marker.unlink(missing_ok=True)
    marker.write_text(str(upto))
    return got


def _unpack_home(root: Path) -> Path:
    """The folder archives are unpacked into, refusing one that is a link to elsewhere."""
    home = root / UNPACKED
    if home.is_symlink():
        raise ValueError(f"{home} is a link, so unpacking would write and delete outside "
                         f"{root}; remove it to read archived observations")
    return home


def _light_missing(entry: dict | None, got: Path) -> bool:
    """True when an earlier unpacking lacks a first-tier member the archive holds.

    That happens when a file name or prefix was registered after the
    unpacking was made.
    """
    if entry is None:
        return False
    return any(_tier(m["path"]) == 0 and not os.path.lexists(got / m["path"])
               for m in entry["members"])


def observations(root: Path) -> list[Path]:
    """Every observation under ``root``, folders and archives alike, oldest first.

    An archive whose first-tier files cannot be unpacked and checked is left
    out with a warning that says why; one that is not on this machine is left
    out without one. The rest of an archive is not checked here: that is
    :func:`archive_matches`. Raises ``ValueError`` when the folder archives
    are unpacked into is a link.
    """
    if not root.is_dir():
        return []
    found: dict[str, Path] = {}
    for p in root.iterdir():
        if is_stamp(p.name) and p.is_dir() and not p.is_symlink():
            found[p.name] = p
    manifest = read_manifest(root)
    for entry in manifest["archives"]:
        stamp = entry["observation"]
        if stamp in found or archive_file(root, entry) is None:
            continue
        _unpack_home(root)
        try:
            found[stamp] = unpacked(root, stamp, manifest=manifest)
        except _UNREADABLE as exc:
            warnings.warn(f"archived observation {stamp} is left out: {exc or type(exc).__name__}",
                          stacklevel=2)
    return [found[s] for s in sorted(found)]


def find(root: Path, stamp: str) -> Path:
    """The observation named ``stamp``, unpacking it if archived."""
    return next((p for p in observations(root) if p.name == stamp), root / stamp)


def past(root: Path) -> list[Path]:
    """Observation folders older than the one ``latest`` points at."""
    latest = root / "latest"
    if not latest.exists():
        return []
    current = latest.resolve().name
    return sorted(p for p in root.iterdir()
                  if is_stamp(p.name) and p.is_dir() and not p.is_symlink()
                  and p.name < current)


def held_by(manifest: dict, stamp: str) -> list[str]:
    """The observations whose entries hold a member in ``stamp``'s archive, oldest first."""
    return sorted(a["observation"] for a in manifest["archives"]
                  if any(m.get("held_in") == stamp for m in a["members"]))


def _held_hashes(manifest: dict, stamp: str) -> set[str]:
    """The SHA-256 of every member other archives hold in ``stamp``'s archive."""
    return {m["sha256"] for a in manifest["archives"] for m in a["members"]
            if m.get("held_in") == stamp}


def archive_past(root: Path, *, dry_run: bool = False,
                 say: Callable[[str], object] = print,
                 store_once: bool = True) -> tuple[list[str], list[str]]:
    """Archive every past observation; returns (archived, kept with the reason).

    With ``store_once`` (the default), a heavy member whose bytes another
    archive on this machine already stores is held there rather than stored
    again. Every archive that stores heavy members is read back first, once
    a run; one that does not hold what its entry lists, or is a link to
    another file (which may be written over), is named in the second list, and
    nothing is held in it. A folder is removed only when its own archive, and
    every archive its held members are in, has been read back in this run,
    holds them and is no link.

    A folder that differs from an archive other archives hold members in is
    kept, and that archive is not rewritten, because rewriting it could drop
    bytes they depend on. Nothing is archived or removed while the manifest
    fails :func:`check_shape`.
    """
    manifest = read_manifest(root)
    refused = check_shape(manifest)
    if refused:
        return [], [f"{MANIFEST}: {refused[0]}; nothing was archived"]
    checks = _ReadBacks(root)
    done: list[str] = []
    kept: list[str] = []
    unsound: set[str] = set()
    for obs in past(root):
        if dry_run:
            say(f"would archive {obs.name}")
            continue
        entry = entry_for(manifest, obs.name)
        if entry is None or folder_matches(obs, entry):
            dependants = held_by(manifest, obs.name) if entry is not None else []
            if dependants:
                kept.append(f"{obs.name}: differs from its archive, which "
                            f"{dependants[0]} holds members in; not rewritten")
                continue
            say(f"archiving {obs.name} …")
            held = (_sound_index(manifest, checks, unsound, skip=obs.name)
                    if store_once else None)
            entry = archive(obs, held)
            manifest["archives"] = [a for a in manifest["archives"]
                                    if a["observation"] != obs.name] + [entry]
            write_manifest(root, manifest)
        problems = checks.whole(manifest, entry) or folder_matches(obs, entry)
        if problems:
            kept.append(f"{obs.name}: {problems[0]}"
                        + (f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""))
            continue
        shutil.rmtree(obs)
        done.append(obs.name)
    for stamp in sorted(unsound):
        entry = entry_for(manifest, stamp)  # it may have been archived again since
        why = checks.lasting(entry)[:1] if entry else []
        if why and not any(line.startswith(f"{stamp}: {why[0]}") for line in kept):
            kept.append(f"{stamp}: {why[0]}; nothing is held in it")
    return done, kept


def _sound_index(manifest: dict, checks: _ReadBacks, unsound: set[str], *,
                 skip: str) -> dict[str, str]:
    """:func:`stored_index` over the archives on this machine that pass their read-back.

    The stamp of one that fails is added to ``unsound``.
    """
    sound = []
    for a in manifest["archives"]:
        if a["observation"] == skip or not _stored_heavy(a) or archive_file(checks.root, a) is None:
            continue
        if checks.lasting(a):
            unsound.add(a["observation"])
        else:
            sound.append(a)
    return stored_index({"archives": sound})


def _stored_heavy(entry: dict) -> set[str]:
    """The SHA-256 of every heavy file an entry lists as stored in its own archive."""
    return {m["sha256"] for m in entry["members"]
            if m.get("type") == "file" and "held_in" not in m and shareable(m["path"])}


class _Hashing:
    """A read-only stream that hashes what passes through it."""

    def __init__(self, f: IO[bytes]) -> None:
        self.f, self.h = f, hashlib.sha256()

    def read(self, n: int = -1) -> bytes:
        b = self.f.read(n)
        self.h.update(b)
        return b


def repack(root: Path, *, min_free: int,
           say: Callable[[str], object] = print) -> tuple[list[str], list[str]]:
    """Rewrite archives so a heavy file an earlier archive stores is held, not stored again.

    Returns (repacked, stopped with the reason). Archives are taken oldest
    first. For each one that stores bytes an earlier archive on this machine
    also stores: that earlier archive is read back in full, once a run, and
    used only when it holds what its entry lists; the hash of the one being
    rewritten is checked against the manifest; the new archive is written
    beside it as ``<name>.repack`` and read back in full; only then does it
    replace the old file, and the old one, kept as ``<name>.pre-repack``
    meanwhile, is removed after the manifest names the new one. A member
    another archive holds in the one being rewritten stays stored in it,
    since that archive reads those bytes from it. After each rewrite every
    held member in the manifest is checked against its holder's entry, so a
    rewrite that would leave any archive's held member without its holder
    fails its check.

    An earlier archive that fails its read-back, or is a link to another file
    (which may be written over), is named in the second list,
    nothing is held in it, and the run goes on with the next archive that
    stores the same bytes, if there is one.

    The run stops at the first archive it cannot rewrite safely, and leaves
    that archive as it was: one not beside the manifest under ``root``; one
    whose hash differs from the manifest; one whose rewrite could leave less
    than ``min_free`` bytes free (the check assumes the rewrite is no larger
    than the archive it replaces, since it holds the same members or fewer);
    one whose rewrite fails a check; or one whose new manifest cannot be
    written. The partial ``.repack`` file is removed and the manifest is not
    changed. Running it again resumes where it stopped, and an archive with
    nothing to hold is left untouched. A manifest that fails
    :func:`check_shape` stops the run before it starts.

    A run cut off while it was swapping the new file in leaves the old one as
    ``<name>.pre-repack``. The next run removes it when the archive in place
    is a real file, is the one the manifest names and can be unpacked in full.
    It puts it back when it is the archive the manifest names and the one in
    place is not, or is only a link while it is a real file. Otherwise it
    stops and names it.
    """
    manifest = read_manifest(root)
    refused = check_shape(manifest)
    if refused:
        return [], [f"{MANIFEST}: {refused[0]}; nothing was rewritten"]
    checks = _ReadBacks(root)
    done: list[str] = []
    stopped: list[str] = []
    unfinished = _finish_swaps(root, manifest, checks, say)
    if unfinished:
        return done, unfinished
    # Each heavy hash, and the archives seen so far that store it, oldest first.
    stored: dict[str, list[str]] = {}
    unsound: set[str] = set()

    def holder_of(sha: str) -> str | None:
        for stamp in stored.get(sha, []):
            theirs = entry_for(manifest, stamp)
            problems = checks.lasting(theirs) if theirs else []
            if theirs and not problems:
                return stamp
            if problems and stamp not in unsound:
                unsound.add(stamp)
                stopped.append(f"{stamp}: {problems[0]}; nothing is held in it")
        return None

    for entry in sorted(manifest["archives"], key=lambda a: a["observation"]):
        stamp = entry["observation"]
        # Bytes another archive holds in this one stay stored here.
        moves = {s: holder for s in sorted(_stored_heavy(entry) - _held_hashes(manifest, stamp))
                 if (holder := holder_of(s)) is not None}
        if not moves:
            if archive_file(root, entry) is not None:
                for s in _stored_heavy(entry):
                    stored.setdefault(s, []).append(stamp)
            continue
        path = root / entry["archive"]
        if not _plain_name(entry["archive"]) or not path.is_file():
            stopped.append(f"{stamp}: {entry['archive']} is not beside {MANIFEST}")
            break
        free = shutil.disk_usage(root).free
        if free - entry["bytes"] < min_free:
            stopped.append(f"{stamp}: {free} bytes free, and the rewrite may write up to "
                           f"{entry['bytes']}, which would leave less than {min_free}")
            break
        if _sha256(path) != entry["sha256"]:
            stopped.append(f"{stamp}: the archive's hash differs from {MANIFEST}; not touched")
            break
        say(f"repacking {stamp} …")
        tmp = root / f"{entry['archive']}.repack"
        members = {m["path"]: dict(m) for m in entry["members"]}
        prefix = f"{stamp}/"
        tmp.unlink(missing_ok=True)
        try:
            with tarfile.open(path, "r:gz") as old, tarfile.open(tmp, "x:gz") as new:
                for info in old:
                    rel = info.name.removeprefix(prefix)
                    m = members.get(rel)
                    if m is None:
                        raise ValueError(f"{rel} is in the archive but not in {MANIFEST}")
                    if not info.isfile():
                        new.addfile(info)
                        continue
                    if shareable(rel) and m["sha256"] in moves:
                        m["held_in"] = moves[m["sha256"]]
                        continue
                    m.pop("held_in", None)
                    f = old.extractfile(info)
                    if f is None:
                        raise ValueError(f"{rel} cannot be read from {entry['archive']}")
                    hashed = _Hashing(f)
                    new.addfile(info, hashed)
                    if hashed.h.hexdigest() != m["sha256"]:
                        raise ValueError(f"{rel} does not match {MANIFEST}")
        except _UNREADABLE as exc:
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: {exc}")
            break
        fresh = dict(entry, members=[members[m["path"]] for m in entry["members"]],
                     sha256=_sha256(tmp), bytes=tmp.stat().st_size, repacked_at=_now())
        trial = dict(manifest, archives=[fresh if a["observation"] == stamp else a
                                         for a in manifest["archives"]])
        problems = checks.file(fresh, tmp) + _held_problems(trial, fresh)
        if problems:
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: the new archive failed its read-back: {problems[0]}")
            break
        # A holder that has changed or gone since it was read back is caught
        # here, while the old archive is still in place.
        problems = [f"{a['observation']}: {p}" for a in manifest["archives"]
                    if a["observation"] in moves.values() for p in checks.lasting(a)]
        if problems:
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: not rewritten: {problems[0]}")
            break
        # Every other archive's held members must keep their holders too. A
        # problem the manifest already had is not this rewrite's; that
        # archive's own archive_matches reports it.
        already = set(_all_held_problems(manifest))
        broken = [p for p in _all_held_problems(trial) if p not in already]
        if broken:
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: the rewrite would break another archive: {broken[0]}")
            break
        before = root / f"{entry['archive']}{_BEFORE}"
        os.replace(path, before)
        try:
            os.replace(tmp, path)
            write_manifest(root, trial)
        except (OSError, ValueError) as exc:
            os.replace(before, path)
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: the new archive could not be put in place, "
                           f"and the old one is back: {exc}")
            break
        manifest = trial
        before.unlink()
        for s in _stored_heavy(fresh):
            stored.setdefault(s, []).append(stamp)
        done.append(stamp)
        say(f"  {stamp}: {entry['bytes']} bytes, now {fresh['bytes']}")
    return done, stopped


def _finish_swaps(root: Path, manifest: dict, checks: _ReadBacks,
                  say: Callable[[str], object]) -> list[str]:
    """Put right each archive an earlier :func:`repack` was cut off while swapping.

    Returns the ones it cannot, each with the reason.
    """
    stopped = []
    for entry in manifest["archives"]:
        stamp, name = entry["observation"], entry["archive"]
        before = root / f"{name}{_BEFORE}"
        if not _plain_name(name) or not before.is_file():
            continue
        # A link that reads as the archive gives way to the archive itself, never to another link.
        there = root / name
        replaceable = there.is_symlink() and not before.is_symlink()
        placed = there.is_file() and not replaceable and not checks.file(entry, there)
        problems = checks.whole(manifest, entry, there) if placed else []
        if placed and not problems:
            before.unlink()
            say(f"{stamp}: removed {before.name}, left by a run that was cut off")
        elif placed:
            stopped.append(f"{stamp}: {before.name} was left by a run that was cut off, and may "
                           f"hold what {name} no longer can: {problems[0]}; not touched")
        elif not checks.file(entry, before):
            os.replace(before, there)
            say(f"{stamp}: put back {name} from {before.name}, left by a run that was cut off")
        else:
            stopped.append(f"{stamp}: {before.name} was left by a run that was cut off, and "
                           f"neither it nor {name} is the archive {MANIFEST} names; not touched")
    return stopped
