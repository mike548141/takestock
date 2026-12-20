"""Archive past observations into compressed files, with a hash manifest.

Each run writes an observation directory named by its UTC time stamp
(``2030-01-01T0000Z``) under ``observations/``. Past ones are rarely read and
take room, so :func:`archive_past` packs each one older than ``latest`` into
``<stamp>.tgz``, records every member's size and SHA-256 in
``ARCHIVE-MANIFEST.json``, checks the archive against the folder, and only
then removes the folder.

Readers never need to know which observations are archived:
:func:`observations` lists folders and archives together, unpacking an
archive on demand into ``observations/.unpacked/``. A manifest and its
archives may come from someone else, so neither is trusted to say where files
go: an entry that names a place outside its own folder, or an archive member
the manifest does not list as it stands, is refused, and so is an unpacking
holding a link that leads outside it. An earlier unpacking is reused only while
it holds no such link.

Members are stored in three tiers, lightest first, so a reader wanting only
the bill of materials stops early: the top-level results and the raw
certificate-transparency answers, then everything else, then the bulky
evidence and register directories. A tool that runs takestock's collectors
inside its own observations, and names a finished-run file of its own, adds
it to the first tier with :func:`register_light_file`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO

MANIFEST = "ARCHIVE-MANIFEST.json"
SCHEMA = "takestock.observation-archive/1"
SUFFIX = ".tgz"
UNPACKED = ".unpacked"
_DONE = ".complete"
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{4}Z")

_LIGHT = ("bom.cdx.json", "assets.json", "summary.json")
_LIGHT_RAW = "raw/ct-"
_HEAVY = ("evidence/", "cmdb/")

_registered_light: list[str] = []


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


def is_light(rel: str) -> bool:
    """True for members in the first tier: results and raw transparency answers."""
    return rel in light_files() or rel.startswith(_LIGHT_RAW)


def _tier(rel: str) -> int:
    if is_light(rel):
        return 0
    return 2 if rel.startswith(_HEAVY) else 1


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


def read_manifest(root: Path) -> dict:
    """The manifest under ``root``; an empty one when none exists yet."""
    path = root / MANIFEST
    if not path.is_file():
        return {"schema": SCHEMA, "archives": []}
    return json.loads(path.read_text())


# The only keys a member entry may carry: anything more could smuggle content
# (a file's text, say) into a manifest meant to hold only sizes and hashes.
_MEMBER_KEYS = {"path", "type", "bytes", "sha256", "mtime", "target"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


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
        problems.append(f"{stamp}: archive is not named {stamp}{SUFFIX}")
    for m in entry["members"]:
        where = f"{stamp}/{m.get('path')}"
        if not _plain_path(m.get("path")):
            problems.append(f"{where}: path is not a plain relative path")
            continue
        if m["path"] in seen:
            problems.append(f"{where}: path is listed twice")
        seen.add(m["path"])
    return problems


def check_shape(manifest: dict) -> list[str]:
    """Problems with a manifest's shape.

    A non-digest hash, an unexpected key, an observation that is not a time
    stamp, an archive not named after its observation, a member path that is
    not a plain relative one, or an observation or a member's path listed
    twice, since a check of one entry says nothing about the other.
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
            extra = set(m) - _MEMBER_KEYS
            if extra:
                problems.append(f"{a['observation']}/{m.get('path')}: unexpected {sorted(extra)}")
            if m.get("type") == "file" and not _HEX64.match(str(m.get("sha256", ""))):
                problems.append(f"{a['observation']}/{m.get('path')}: sha256 is not a digest")
    return problems


def write_manifest(root: Path, manifest: dict) -> None:
    """Write the manifest atomically, refusing one that fails :func:`check_shape`."""
    problems = check_shape(manifest)
    if problems:
        raise ValueError(f"{MANIFEST} would hold more than it may: {problems[0]}")
    manifest["archives"].sort(key=lambda a: a["observation"])
    text = json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    tmp = root / f"{MANIFEST}.part"
    # Made anew: a link left at this name would carry the write somewhere else.
    tmp.unlink(missing_ok=True)
    with tmp.open("x") as f:
        f.write(text)
    os.replace(tmp, root / MANIFEST)


def entry_for(manifest: dict, stamp: str) -> dict | None:
    """The manifest entry for one observation, or None."""
    return next((a for a in manifest["archives"] if a["observation"] == stamp), None)


def archive_file(root: Path, entry: dict) -> Path | None:
    """The archive file an entry names, or None when it is not on this machine."""
    here = root / entry["archive"]
    return here if here.is_file() else None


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


def archive(obs: Path) -> dict:
    """Pack ``obs`` into ``<stamp>.tgz`` beside it and return its manifest entry."""
    dest = obs.parent / f"{obs.name}{SUFFIX}"
    tmp = obs.parent / f"{obs.name}{SUFFIX}.part"
    tmp.unlink(missing_ok=True)
    described = []
    with tarfile.open(tmp, "x:gz") as tar:
        for rel, p in _members(obs):
            info = tar.gettarinfo(p, arcname=f"{obs.name}/{rel}")
            if info.islnk():
                # A hard link is stored as a copy, so each member stands alone.
                info.type, info.linkname, info.size = tarfile.REGTYPE, "", p.stat().st_size
            if info.isfile():
                with p.open("rb") as f:
                    tar.addfile(info, f)
            else:
                tar.addfile(info)
            described.append(_describe(rel, p))
    os.replace(tmp, dest)
    files = [m for m in described if m["type"] == "file"]
    return {
        "observation": obs.name,
        "archive": dest.name,
        "sha256": _sha256(dest),
        "bytes": dest.stat().st_size,
        "archived_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": len(files),
        "content_bytes": sum(m["bytes"] for m in files),
        "members": described,
    }


def _same_kind(info: tarfile.TarInfo, m: dict) -> bool:
    """True when an archive member is of the type, and has the link target, its entry lists."""
    if m.get("type") == "symlink":
        return info.issym() and info.linkname == m.get("target")
    return m.get("type") == "file" and info.isfile()


def archive_matches(root: Path, entry: dict) -> list[str]:
    """Differences between an archive file and its manifest entry; [] when equal."""
    path = archive_file(root, entry)
    if path is None:
        return [f"archive missing: {entry['archive']}"]
    if _sha256(path) != entry["sha256"]:
        return [f"archive hash differs: {entry['archive']}"]
    want = {m["path"]: m for m in entry["members"]}
    seen: set[str] = set()
    problems: list[str] = []
    prefix = f"{entry['observation']}/"
    with tarfile.open(path, "r:gz") as tar:
        for info in tar:
            rel = info.name.removeprefix(prefix)
            if rel in seen:
                problems.append(f"in the archive twice: {rel}")
            seen.add(rel)
            m = want.get(rel)
            if m is None:
                problems.append(f"not in the manifest: {rel}")
            elif not _same_kind(info, m):
                problems.append(f"differs: {rel}")
            elif info.isfile():
                f = tar.extractfile(info)
                if f is None or _hash_stream(f) != m.get("sha256"):
                    problems.append(f"differs: {rel}")
    problems += [f"not in the archive: {r}" for r in sorted(want.keys() - seen)]
    return problems


def extract(root: Path, stamp: str, dest: Path, *, upto: int = 2) -> Path:
    """Unpack members up to tier ``upto`` into ``dest``, checking every file's hash.

    Raises ``ValueError`` when the entry names a place outside its own
    folder, when the archive has a member the manifest does not list there
    as it stands, and when a member would be written through a link.
    """
    entry = entry_for(read_manifest(root), stamp)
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
    wanted = {m["path"]: m for m in entry["members"] if _tier(m["path"]) <= upto}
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


def unpacked(root: Path, stamp: str, upto: int = 0) -> Path:
    """An archived observation unpacked to at least tier ``upto``, reusing earlier unpacking.

    An earlier unpacking is reused only while it holds no link leading outside
    it (:func:`_reach_problems`): ``.unpacked`` may have come with the folder.
    Otherwise it is removed and unpacked again.
    """
    if not is_stamp(stamp):
        raise ValueError(f"{stamp!r} is not an observation's time stamp")
    home = _unpack_home(root)
    got = home / stamp
    if got.is_symlink():
        got.unlink()
    marker = got / _DONE
    if (marker.is_file() and not marker.is_symlink() and int(marker.read_text() or 0) >= upto
            and not _light_missing(root, stamp, got) and not _reach_problems(got)):
        return got
    shutil.rmtree(got, ignore_errors=True)
    if os.path.lexists(got):
        raise ValueError(f"{got} could not be removed, so it cannot be unpacked again "
                         "safely; remove it by hand")
    try:
        extract(root, stamp, home, upto=upto)
    except BaseException:
        # The archive may hold a file named like the marker, which must not
        # make a half-finished unpacking look whole.
        shutil.rmtree(got, ignore_errors=True)
        raise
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


def _light_missing(root: Path, stamp: str, got: Path) -> bool:
    """True when an earlier unpacking lacks a registered light file the archive holds."""
    if not _registered_light:
        return False
    entry = entry_for(read_manifest(root), stamp) or {"members": []}
    held = {m["path"] for m in entry["members"]}
    return any(name in held and not (got / name).exists() for name in _registered_light)


def observations(root: Path) -> list[Path]:
    """Every observation under ``root``, folders and archives alike, oldest first.

    Raises ``ValueError`` when the folder archives are unpacked into is a link.
    """
    if not root.is_dir():
        return []
    found: dict[str, Path] = {}
    for p in root.iterdir():
        if is_stamp(p.name) and p.is_dir() and not p.is_symlink():
            found[p.name] = p
    for entry in read_manifest(root)["archives"]:
        stamp = entry["observation"]
        if stamp in found or archive_file(root, entry) is None:
            continue
        _unpack_home(root)
        try:
            found[stamp] = unpacked(root, stamp)
        except (OSError, ValueError, tarfile.TarError):
            continue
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


def archive_past(root: Path, *, dry_run: bool = False,
                 say: Callable[[str], object] = print) -> tuple[list[str], list[str]]:
    """Archive every past observation; returns (archived, kept with the reason).

    Nothing is archived or removed while the manifest fails :func:`check_shape`.
    """
    manifest = read_manifest(root)
    problems = check_shape(manifest)
    if problems:
        return [], [f"{MANIFEST}: {problems[0]}; nothing was archived"]
    done: list[str] = []
    kept: list[str] = []
    for obs in past(root):
        if dry_run:
            say(f"would archive {obs.name}")
            continue
        entry = entry_for(manifest, obs.name)
        if entry is None or folder_matches(obs, entry):
            say(f"archiving {obs.name} …")
            entry = archive(obs)
            manifest["archives"] = [a for a in manifest["archives"]
                                    if a["observation"] != obs.name] + [entry]
            write_manifest(root, manifest)
        problems = archive_matches(root, entry) or folder_matches(obs, entry)
        if problems:
            kept.append(f"{obs.name}: {problems[0]}"
                        + (f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""))
            continue
        shutil.rmtree(obs)
        done.append(obs.name)
    return done, kept
