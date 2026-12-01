"""A small JSON Schema checker for the keywords takestock's bundled schemas use.

It understands ``type`` (one name or a list), ``const``, ``enum``, ``required``,
``properties``, ``additionalProperties`` (a schema), ``items``, ``minItems``
and ``not``, which is all ``report-view.schema.json`` uses. A schema keyword
it does not know is reported, so a schema cannot quietly outgrow the check.
"""

from __future__ import annotations

from typing import Any

KNOWN = frozenset({"$schema", "$id", "title", "description", "type", "const", "enum",
                   "required", "properties", "additionalProperties", "items", "minItems",
                   "not"})

_TYPES: dict[str, tuple[type, ...]] = {
    "object": (dict,), "array": (list,), "string": (str,), "boolean": (bool,),
    "integer": (int,), "number": (int, float), "null": (type(None),),
}


def _is(value: Any, name: str) -> bool:
    if name in ("integer", "number") and isinstance(value, bool):
        return False
    return isinstance(value, _TYPES[name])


def problems(value: Any, schema: dict, where: str = "$") -> list[str]:
    """Every way ``value`` breaks ``schema``, as ``"<path>: <reason>"`` lines."""
    out: list[str] = [f"{where}: schema keyword {k!r} is not checked"
                      for k in schema if k not in KNOWN]
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is(value, n) for n in names):
            return [*out, f"{where}: expected {'/'.join(names)}, got {type(value).__name__}"]
    if "const" in schema and value != schema["const"]:
        out.append(f"{where}: expected {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if "not" in schema and not problems(value, schema["not"], where):
        out.append(f"{where}: matches a schema it must not")
    if isinstance(value, dict):
        out += [f"{where}: missing {k!r}" for k in schema.get("required", []) if k not in value]
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties")
        for k, v in value.items():
            if k in props:
                out += problems(v, props[k], f"{where}.{k}")
            elif isinstance(extra, dict):
                out += problems(v, extra, f"{where}.{k}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            out.append(f"{where}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for i, v in enumerate(value):
                out += problems(v, schema["items"], f"{where}[{i}]")
    return out
