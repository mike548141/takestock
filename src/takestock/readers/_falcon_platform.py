"""Shared reading for the CrowdStrike Falcon platform and software readers.

``falcon_software``, ``falcon_vulnerabilities``, ``falcon_system_resources``,
``falcon_windows_os_security`` and ``falcon_sha1_signed_modules`` each read a
CSV whose headings depend on where it was exported from: a LogScale query
names its own columns, an API record flattened to CSV carries the API's field
names, and the Falcon console writes headings of its own. Each reader
therefore names every field it reads, with a default heading, and
``settings: columns:`` names another heading, or a list of headings tried in
order, for any field.

Headings are matched as :mod:`takestock.readers._table` matches them:
ignoring case, and with spaces and hyphens read as ``_``.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from ..plugins import Context
from . import _entra, _table


def columns(ctx: Context, defaults: Mapping[str, str]) -> dict[str, tuple[str, ...]]:
    """Each field's headings, in the order tried: the default, unless ``settings: columns:`` names others."""
    named = (ctx.settings or {}).get("columns") or {}
    out: dict[str, tuple[str, ...]] = {field: (heading,) for field, heading in defaults.items()}
    if isinstance(named, Mapping):
        for field, heading in named.items():
            if field not in out:
                continue
            if isinstance(heading, str) and heading.strip():
                out[field] = (heading,)
            elif isinstance(heading, (list, tuple)):
                listed = tuple(str(h) for h in heading if str(h).strip())
                if listed:
                    out[field] = listed
    return out


def first(row: Mapping[str, str], headings: Sequence[str]) -> str:
    """The first non-blank value under any of ``headings`` ("" when none)."""
    for h in headings:
        v = _table.value(row, h).strip()
        if v:
            return v
    return ""


def by_field(rows: Iterable[Mapping[str, str]],
             headings: Mapping[str, Sequence[str]]) -> Iterator[dict[str, str]]:
    """Each row as field to value, the value as :func:`first` finds it; quick over a large export."""
    keys = {field: [_table.heading(h) for h in hs] for field, hs in headings.items()}
    for r in rows:
        yield {field: next((v for k in ks if (v := r.get(k, ""))), "") for field, ks in keys.items()}


def has_column(header: Iterable[str], headings: Iterable[str]) -> bool:
    """Whether the export's header holds any of ``headings``."""
    keys = {_table.heading(h) for h in header}
    return any(_table.heading(h) in keys for h in headings)


def platforms_spec(lost: str) -> _table.ReadSpec:
    """What the export a ``platforms`` setting names must hold; ``lost`` is what goes unsaid without it."""
    return _table.ReadSpec("export of each machine's operating system", _table.NO_LIMIT_KNOWN,
                           needed=("machine", "os"), keys=("machine",), lost=lost)


def platforms(ctx: Context, spec: _table.ReadSpec, host_column: str = "hostname",
              ) -> tuple[list[tuple[str, str]], _table.Reading]:
    """(machine, operating system) for each row of the ``platforms`` export, and the reading.

    ``host_column`` is the machine's heading where the setting names none.
    """
    conf = nested(ctx, "platforms")
    heads = {"machine": heading_list(conf.get("host_column"), (host_column,)),
             "os": heading_list(conf.get("os_column"), ("os_version",))}
    reading = _table.read_checked(file_setting(ctx, conf), spec, heads)
    return [(r["machine"], r["os"]) for r in by_field(reading.rows, heads)], reading


def words(raw: Any, default: Sequence[str]) -> tuple[str, ...]:
    """A setting holding one word or a list, lower-cased; ``default`` when it is not set."""
    if raw is None:
        return tuple(w.lower() for w in default)
    values = [raw] if isinstance(raw, str) else list(raw)
    return tuple(str(v).strip().lower() for v in values)


def file_setting(ctx: Context, conf: Mapping[str, Any], key: str = "file") -> Path | None:
    """The file a nested setting names (a path, a pattern or a list), resolved as a top-level one is."""
    if not conf.get(key):
        return None
    return _entra.newest(dataclasses.replace(ctx, settings={key: conf[key]}), key)


def nested(ctx: Context, name: str) -> dict[str, Any]:
    """A setting that is either a mapping or, as a shorthand, the file it names."""
    conf = (ctx.settings or {}).get(name) or {}
    if isinstance(conf, str):
        return {"file": conf}
    return dict(conf) if isinstance(conf, Mapping) else {}


def heading_list(raw: Any, default: Sequence[str]) -> tuple[str, ...]:
    """A heading setting given as one heading or a list; ``default`` when it is not set."""
    if not raw:
        return tuple(default)
    return (str(raw),) if isinstance(raw, str) else tuple(str(v) for v in raw)


def plural(n: int, word: str) -> str:
    """``1 machine``, ``2 machines``."""
    return f"{n:,} {word}{'' if n == 1 else 's'}"
