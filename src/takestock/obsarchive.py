"""Archive past observations into compressed files, with a hash manifest.

Each run writes an observation directory named by its UTC time stamp
(``2030-01-01T0000Z``) under ``observations/``. Past ones are rarely read and
take room, so :func:`archive_past` packs each one older than ``latest`` into
``<stamp>.tgz``, records every member's size and SHA-256 in
``ARCHIVE-MANIFEST.json``, checks the archive against the folder, and only
then removes the folder.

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
archive found on this machine. The first two tiers are always stored in a
run's own archive (a light prefix may not reach into the heaviest tier), so
a reader of the light view never needs another archive. :func:`extract`
fetches a held member from its holder and checks its hash like any other,
:func:`archive_matches` checks that the holder's manifest entry lists those
bytes as stored there, and :func:`repack` rewrites archives written without
store-once, one at a time, keeping a stated amount of disk free. An archive
others hold members in is part of their record too: removing it loses those
members from them, and :func:`held_by` names them. So :func:`repack` keeps a
member stored while another archive holds it there, even when an earlier
archive stores the same bytes.

An archive is looked for beside its manifest first. A caller whose manifest
travels without its archives (a working copy that holds the manifest, while
the archives stay in the main copy's observations folder) names further
folders to look in with :func:`add_archive_dir`. Every member read from an
archive found there is still checked against this manifest's hashes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tarfile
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
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{4}Z$")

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
    return bool(_STAMP.match(name))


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


def check_shape(manifest: dict) -> list[str]:
    """Problems with a manifest's shape.

    A non-digest hash, an unexpected key, or a ``held_in`` that is not
    another observation's stamp on a file member.
    """
    problems = []
    for a in manifest["archives"]:
        if not _HEX64.match(str(a.get("sha256", ""))):
            problems.append(f"{a.get('observation')}: archive sha256 is not a digest")
        for m in a["members"]:
            where = f"{a['observation']}/{m.get('path')}"
            extra = set(m) - _MEMBER_KEYS
            if extra:
                problems.append(f"{where}: unexpected {sorted(extra)}")
            if m.get("type") == "file" and not _HEX64.match(str(m.get("sha256", ""))):
                problems.append(f"{where}: sha256 is not a digest")
            if "held_in" in m:
                holder = str(m["held_in"])
                if not is_stamp(holder) or holder == a["observation"]:
                    problems.append(f"{where}: held_in is not another observation's stamp")
                if m.get("type") != "file":
                    problems.append(f"{where}: only a file may be held in another archive")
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
    tmp.write_text(text)
    os.replace(tmp, root / MANIFEST)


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
    left out too, so nothing is held in an archive that is not here.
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
    if not name or Path(name).name != name or name in (".", ".."):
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
    described = []
    with tarfile.open(tmp, "w:gz") as tar:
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
    if _sha256(path) != entry["sha256"]:
        return [f"archive hash differs: {entry['archive']}"]
    want = {m["path"]: m for m in entry["members"] if "held_in" not in m}
    seen: set[str] = set()
    problems: list[str] = []
    prefix = f"{entry['observation']}/"
    with tarfile.open(path, "r:gz") as tar:
        for info in tar:
            rel = info.name.removeprefix(prefix)
            seen.add(rel)
            m = want.get(rel)
            if m is None:
                problems.append(f"not in the manifest: {rel}")
            elif info.issym():
                if m.get("target") != info.linkname:
                    problems.append(f"differs: {rel}")
            elif info.isfile():
                f = tar.extractfile(info)
                if f is None or _hash_stream(f) != m.get("sha256"):
                    problems.append(f"differs: {rel}")
    problems += [f"not in the archive: {r}" for r in sorted(want.keys() - seen)]
    if any("held_in" in m for m in entry["members"]):
        problems += _held_problems(manifest if manifest is not None else read_manifest(root),
                                   entry)
    return problems


def extract(root: Path, stamp: str, dest: Path, *, upto: int = 2,
            manifest: dict | None = None) -> Path:
    """Unpack members up to tier ``upto`` into ``dest``, checking every file's hash.

    A held member is fetched from its holder's archive. ``manifest`` saves a
    read of the one under ``root`` when the caller already holds it.
    """
    if manifest is None:
        manifest = read_manifest(root)
    entry = entry_for(manifest, stamp)
    if entry is None:
        raise FileNotFoundError(f"{stamp} is not in {MANIFEST}")
    hashes = {m["path"]: m.get("sha256") for m in entry["members"]}
    prefix = f"{stamp}/"
    dest.mkdir(parents=True, exist_ok=True)
    path = archive_file(root, entry)
    if path is None:
        raise FileNotFoundError(f"{entry['archive']} is not on this machine")
    # Members are stored lightest tier first, so the read ends at the first
    # heavier one. A file registered as light after its archive was written
    # sits further in, so the read goes on, unpacking nothing more, until
    # every member the tier asks for has been found.
    wanted = {m["path"] for m in entry["members"]
              if _tier(m["path"]) <= upto and "held_in" not in m}
    with tarfile.open(path, "r:gz") as tar:
        for info in tar:
            rel = info.name.removeprefix(prefix)
            if _tier(rel) > upto:
                if not wanted:
                    break
                continue
            wanted.discard(rel)
            tar.extract(info, dest, filter="tar")
            got = dest / stamp / rel
            if info.isfile() and _sha256(got) != hashes.get(rel):
                raise ValueError(f"{stamp}/{rel} does not match {MANIFEST}")
    held = [m for m in entry["members"] if "held_in" in m and _tier(m["path"]) <= upto]
    if held:
        _fetch_held(root, manifest, held, dest / stamp)
    return dest / stamp


def _fetch_held(root: Path, manifest: dict, held: list[dict], out: Path) -> None:
    """Write each held member to ``out/<path>`` from its holder's archive.

    Its hash is checked against its own manifest entry, and it is given the
    modification time recorded there.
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
                for m in wanted.pop(sha):
                    got = out / m["path"]
                    got.parent.mkdir(parents=True, exist_ok=True)
                    f = tar.extractfile(info)
                    if f is None:
                        raise ValueError(f"{m['path']} cannot be read from {holder}{SUFFIX}")
                    with got.open("wb") as w:
                        shutil.copyfileobj(f, w, 1 << 20)
                    if _sha256(got) != m["sha256"]:
                        raise ValueError(f"{m['path']} from {holder}{SUFFIX} "
                                         f"does not match {MANIFEST}")
                    ts = datetime.strptime(m["mtime"], "%Y-%m-%dT%H:%M:%SZ") \
                        .replace(tzinfo=UTC).timestamp()
                    os.utime(got, (ts, ts))
        if wanted:
            first = next(iter(wanted.values()))[0]
            raise ValueError(f"{first['path']} is not in {holder}{SUFFIX}")


def unpacked(root: Path, stamp: str, upto: int = 0, *,
             manifest: dict | None = None) -> Path:
    """An archived observation unpacked to at least tier ``upto``, reusing earlier unpacking.

    ``manifest`` saves a read of the one under ``root`` when the caller
    already holds it.
    """
    home = root / UNPACKED
    got = home / stamp
    marker = got / _DONE
    if marker.is_file() and int(marker.read_text() or 0) >= upto:
        if not (_registered_light or _registered_light_prefixes):
            return got
        if manifest is None:
            manifest = read_manifest(root)
        if not _light_missing(entry_for(manifest, stamp), got):
            return got
    shutil.rmtree(got, ignore_errors=True)
    extract(root, stamp, home, upto=upto, manifest=manifest)
    marker.write_text(str(upto))
    return got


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
    """Every observation under ``root``, folders and archives alike, oldest first."""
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
        try:
            found[stamp] = unpacked(root, stamp, manifest=manifest)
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
    again. A folder
    that differs from an archive other archives hold members in is kept,
    and that archive is not rewritten, because rewriting it could drop bytes
    they depend on.
    """
    manifest = read_manifest(root)
    done: list[str] = []
    kept: list[str] = []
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
            held = stored_index(manifest, skip=obs.name, root=root) if store_once else None
            entry = archive(obs, held)
            manifest["archives"] = [a for a in manifest["archives"]
                                    if a["observation"] != obs.name] + [entry]
            write_manifest(root, manifest)
        problems = (archive_matches(root, entry, manifest=manifest)
                    or folder_matches(obs, entry))
        if problems:
            kept.append(f"{obs.name}: {problems[0]}"
                        + (f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""))
            continue
        shutil.rmtree(obs)
        done.append(obs.name)
    return done, kept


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
    also stores: its hash is checked against the manifest; the new archive
    is written beside it as ``<name>.repack``, read back in full, and its
    held members checked against their holders' manifest entries; only then
    does it replace the old file, and the old one is removed after the
    manifest names the new one. A member another archive holds in the one
    being rewritten stays stored in it, since that archive reads those bytes
    from it. After each rewrite every held member in the manifest is checked
    against its holder's entry, so a rewrite that would leave any archive's
    held member without its holder fails its check.

    The run stops at the first archive it cannot rewrite safely, and leaves
    that archive as it was: one not beside the manifest under ``root``; one
    whose hash differs from the manifest; one whose rewrite could leave less
    than ``min_free`` bytes free (the check assumes the rewrite is no larger
    than the archive it replaces, since it holds the same members or fewer);
    or one whose rewrite fails a check, in which case the partial
    ``.repack`` file is removed and the manifest is not changed. Running it
    again resumes where it stopped, and an archive with nothing to hold is
    left untouched.
    """
    manifest = read_manifest(root)
    done: list[str] = []
    stopped: list[str] = []
    stored: dict[str, str] = {}
    for entry in sorted(manifest["archives"], key=lambda a: a["observation"]):
        stamp = entry["observation"]
        mine = {m["sha256"] for m in entry["members"]
                if m.get("type") == "file" and "held_in" not in m and shareable(m["path"])}
        # Bytes another archive holds in this one stay stored here.
        pinned = _held_hashes(manifest, stamp)
        if not any(stored.get(s, stamp) != stamp for s in mine - pinned):
            if archive_file(root, entry) is not None:
                for s in sorted(mine):
                    stored.setdefault(s, stamp)
            continue
        path = root / entry["archive"]
        if Path(entry["archive"]).name != entry["archive"] or not path.is_file():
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
        try:
            with tarfile.open(path, "r:gz") as old, tarfile.open(tmp, "w:gz") as new:
                for info in old:
                    rel = info.name.removeprefix(prefix)
                    m = members.get(rel)
                    if m is None:
                        raise ValueError(f"{rel} is in the archive but not in {MANIFEST}")
                    if not info.isfile():
                        new.addfile(info)
                        continue
                    holder = stored.get(m["sha256"])
                    if (shareable(rel) and holder is not None and holder != stamp
                            and m["sha256"] not in pinned):
                        m["held_in"] = holder
                        continue
                    m.pop("held_in", None)
                    f = old.extractfile(info)
                    if f is None:
                        raise ValueError(f"{rel} cannot be read from {entry['archive']}")
                    hashed = _Hashing(f)
                    new.addfile(info, hashed)
                    if hashed.h.hexdigest() != m["sha256"]:
                        raise ValueError(f"{rel} does not match {MANIFEST}")
        except (OSError, ValueError, tarfile.TarError) as exc:
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: {exc}")
            break
        fresh = dict(entry, members=[members[m["path"]] for m in entry["members"]],
                     sha256=_sha256(tmp), bytes=tmp.stat().st_size, repacked_at=_now())
        trial = dict(manifest, archives=[fresh if a["observation"] == stamp else a
                                         for a in manifest["archives"]])
        problems = archive_matches(root, fresh, path=tmp, manifest=trial)
        if problems:
            tmp.unlink(missing_ok=True)
            stopped.append(f"{stamp}: the new archive failed its read-back: {problems[0]}")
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
        before = root / f"{entry['archive']}.pre-repack"
        os.replace(path, before)
        os.replace(tmp, path)
        write_manifest(root, trial)
        manifest = trial
        before.unlink()
        for s in sorted(mine):
            stored.setdefault(s, stamp)
        done.append(stamp)
        say(f"  {stamp}: {entry['bytes']} bytes, now {fresh['bytes']}")
    return done, stopped
