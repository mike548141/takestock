"""What an estate-box declaration may say, checked once before anything is drawn.

:func:`takestock.estate_boxes.compose` reads every name, label and rule from a
**declaration**, a dict a caller loads from its own YAML file
(``docs/ESTATE-BOXES.md`` lists its keys). A mistake in one would otherwise be
drawn as a default or a blank, and the picture would look right. So the whole
declaration is checked first, and :class:`DeclarationError` names the place of
the first mistake found:

* a key that is not one of the declaration's, at any level (a key starting
  ``x-`` is the caller's own and is taken out first, by :func:`own_keys_out`,
  so a file can keep YAML anchors);
* a value of the wrong shape, a rule without the keys it needs, a regular
  expression that does not compile, two clusters with one ``id``;
* a template (``subs``, ``roles``, ``facts`` or a sentence in ``text``) naming
  a field its kind of box does not have, or a list column no list read has,
  whether or not this run draws a box of that kind, or a sentence in ``text``
  naming a field where the one it replaces has none (:class:`TemplateError`).

An OpenShift cluster may also declare scalars of its own for its templates to
name; :func:`unused_cluster_keys` finds those no template names.

**Templates** are ``str.format`` strings held to a field's name, ``col[...]``
for a list column, a conversion and a format. Attribute access, any other
index and a field inside a format are refused, so a template can print a box's
fields and nothing else.
"""

from __future__ import annotations

import difflib
import re
import string
from collections.abc import Callable, Iterator
from datetime import date
from typing import Any

from .readers import vsphere_lists

#: The box kinds a declaration's ``sources`` may stamp.
SOURCE_KINDS = ("vm", "group", "cluster", "nodes", "apps", "ns_group", "namespace", "workload",
                "pod", "container", "hw", "host", "phys")

_VM = ("name", "hostname", "os", "guest", "power", "state", "cpus", "memory", "size", "host",
       "cluster", "note", "ip", "srm", "recovery", "site", "env", "env_label", "zone", "col")
_CLUSTER = ("id", "label", "platform", "platform_id", "generation", "version", "api", "home",
            "site", "pods", "routes", "operators", "exported", "recovery")

#: The fields each kind's templates may name. The cluster kinds also have every
#: scalar a cluster declares (:data:`CLUSTER_KINDS`).
FIELDS: dict[str, tuple[str, ...]] = {
    "vm": _VM,
    "node": (*_VM, "role", "pods", "platform", "platform_id"),
    "group": ("label", "n", "env", "env_label", "zone"),
    "cluster": _CLUSTER,
    "cluster_recovery": _CLUSTER,
    "nodes": (*_CLUSTER, "n", "off"),
    "apps": (*_CLUSTER, "cluster", "namespaces"),
    "ns_group": ("label", "n", "pods"),
    "namespace": ("name", "label", "full_name", "workloads", "owners", "bare_pods", "pods"),
    "workload": ("name", "label", "full_name", "kind", "kind_label", "role", "ready", "revision",
                 "age", "schedule", "image", "image_short", "images", "pods", "namespace"),
    "pod": ("name", "status", "node", "node_short", "owner", "owner_kind", "namespace", "workload",
            "containers"),
    "container": ("name", "image", "image_short", "registry", "repository", "tag", "digest", "pod",
                  "namespace"),
    "hw": ("cluster", "label", "n", "site", "zone"),
    "host": ("name", "model", "esxi", "cpus", "memory", "vms", "uptime", "cert", "cluster", "site",
             "col"),
}

#: The kinds a declaration's ``icons``, ``subs``, ``roles`` and ``facts`` may name:
#: ``node`` is a cluster's node machine (its subs, roles and facts fall back to
#: ``vm``'s; its icon is its own) and ``cluster_recovery`` a cluster drawn away
#: from its home (it falls back to ``cluster``).
TEMPLATE_KINDS = tuple(FIELDS)

#: The kinds whose templates may also name any scalar a cluster declares.
CLUSTER_KINDS = ("cluster", "cluster_recovery", "nodes", "apps")

#: The keys of one OpenShift cluster's declaration that mean something of their own.
CLUSTER_KEYS = ("prefix", "id", "label", "env", "home", "generation", "export", "role", "fate",
                "sub", "icon", "sw", "node_sw")


class DeclarationError(ValueError):
    """A declaration says something that cannot be drawn as it was meant."""


class TemplateError(DeclarationError):
    """A declaration's template names a field its kind of box does not have."""


# ── templates ──

_COL = re.compile(r"col\[([^\[\]]+)\]")


class Formatter(string.Formatter):
    """``str.format`` with two additions a template may use.

    * ``{label!l}``: the value with its first letter in lower case.
    * ``{n:item|items}``: a whole number and the singular or plural word.

    A field is a name, or ``col[<heading>]``; anything else is refused.
    """

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def get_field(self, field_name: str, args: Any, kwargs: Any) -> Any:
        col = _COL.fullmatch(field_name)
        key = "col" if col else field_name
        if key not in kwargs or (key == "col" and not col):
            raise TemplateError(f"a {self.kind} template names {{{field_name}}}, which a "
                                f"{self.kind} box does not have; it has "
                                f"{', '.join(sorted(kwargs))}")
        return (kwargs["col"].get(vsphere_lists.heading(col.group(1)), "") if col
                else kwargs[key]), key

    def convert_field(self, value: Any, conversion: str | None) -> Any:
        if conversion == "l":
            text = str(value)
            return text[:1].lower() + text[1:]
        return super().convert_field(value, conversion)

    def format_field(self, value: Any, format_spec: str) -> str:
        if "|" in format_spec:
            if value is None or value == "":
                return ""
            one, _, many = format_spec.partition("|")
            try:
                n = int(value)
            except (TypeError, ValueError):
                raise TemplateError(f"a {self.kind} template counts {value!r} with "
                                    f"{{:{format_spec}}}, but it is not a number") from None
            return f"{n} {one if n == 1 else many}"
        return super().format_field(value, format_spec)


def template_fields(kind: str, template: Any) -> Iterator[str]:
    """Every field a template (a string, or a list of parts) names, as it writes them."""
    for part in template if isinstance(template, list) else [template]:
        try:
            for _literal, name, spec, conversion in string.Formatter().parse(str(part)):
                if name is None:
                    continue
                if "{" in (spec or ""):
                    raise TemplateError(f"a {kind} template, {part!r}, has a field inside a "
                                        "format, which is not allowed")
                if conversion not in (None, "l", "s", "r", "a"):
                    raise TemplateError(f"a {kind} template, {part!r}, has an unknown conversion "
                                        f"!{conversion}")
                yield name
        except TemplateError:
            raise
        except ValueError as exc:
            raise TemplateError(f"a {kind} template, {part!r}, cannot be read: {exc}") from None


def _check_template(where: str, kind: str, template: Any, fields: set[str],
                    headings: set[str] | None) -> None:
    for name in template_fields(kind, template):
        col = _COL.fullmatch(name)
        if col and "col" in fields:
            if headings is not None and vsphere_lists.heading(col.group(1)) not in headings:
                raise TemplateError(f"{where} names {{{name}}}, but no list read has a column "
                                    f"{col.group(1)!r}; they have {', '.join(sorted(headings))}")
        elif name == "col" or name not in fields:
            raise TemplateError(f"{where}: a {kind} template names {{{name}}}, which a {kind} box "
                                f"does not have; it has {', '.join(sorted(fields))}")


# ── the shape of a declaration ──

Check = Callable[[Any, str], None]


def _refuse(where: str, what: str) -> DeclarationError:
    return DeclarationError(f"the declaration's {where or 'top level'} {what}")


def _scalar(value: Any, where: str) -> None:
    if not isinstance(value, str | int | float | date):
        raise _refuse(where, f"should be one value, not {value!r}")


def _number(value: Any, where: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _refuse(where, f"should be a whole number, not {value!r}")


def _true_or_false(value: Any, where: str) -> None:
    if not isinstance(value, bool):
        raise _refuse(where, f"should be true or false, not {value!r}")


def _any(value: Any, where: str) -> None:
    """Checked elsewhere."""


def _regex(value: Any, where: str) -> None:
    _scalar(value, where)
    try:
        re.compile(str(value))
    except re.error as exc:
        raise _refuse(where, f"is not a regular expression: {value!r} ({exc})") from None


def _list(item: Check) -> Check:
    def check(value: Any, where: str) -> None:
        if not isinstance(value, list):
            raise _refuse(where, f"should be a list, not {value!r}")
        for i, v in enumerate(value):
            item(v, f"{where}[{i}]")
    return check


def _scalars(value: Any, where: str) -> None:
    """One value, or a list of them."""
    (_list(_scalar) if isinstance(value, list) else _scalar)(value, where)


def _each(item: Check) -> Check:
    """A mapping whose keys are the caller's own."""
    def check(value: Any, where: str) -> None:
        if not isinstance(value, dict):
            raise _refuse(where, f"should be a mapping, not {value!r}")
        for k, v in value.items():
            if v is not None:
                item(v, f"{where}.{k}")
    return check


def _keys(known: dict[str, Check], required: tuple[str, ...] = (),
          other: Check | None = None) -> Check:
    """A mapping with these keys only; ``other`` checks the value of any further key."""
    def check(value: Any, where: str) -> None:
        if not isinstance(value, dict):
            raise _refuse(where, f"should be a mapping, not {value!r}")
        for k, v in value.items():
            name = str(k)
            if name in known:
                if v is not None:
                    known[name](v, f"{where}.{name}" if where else name)
            elif other is not None:
                if v is not None:
                    other(v, f"{where}.{name}")
            else:
                near = difflib.get_close_matches(name, known, 1)
                raise _refuse(where, f"has no key {name!r}" + (
                    f"; did you mean {near[0]!r}?" if near else
                    f"; its keys are {', '.join(known)}"))
        for k in required:
            if value.get(k) is None:
                raise _refuse(where, f"has no {k!r}, which it needs")
    return check


def _site(value: Any, where: str) -> None:
    (_keys({"place": _scalar, "label": _scalar}) if isinstance(value, dict) else _scalar)(
        value, where)


def _namespace_rule(value: Any, where: str) -> None:
    _keys({"prefix": _scalar, "match": _regex, "group": _scalar}, ("group",))(value, where)
    if value.get("prefix") is None and value.get("match") is None:
        raise _refuse(where, "has neither 'prefix' nor 'match', so it finds nothing")


def _fact(value: Any, where: str) -> None:
    if not isinstance(value, list) or len(value) not in (2, 3):
        raise _refuse(where, f"should be [label, template] or [label, template, shown when empty], "
                             f"not {value!r}")
    _scalar(value[0], where)
    _scalars(value[1], where)
    if len(value) == 3 and value[2] is not None:
        _scalar(value[2], where)


def _per_kind(item: Check) -> Check:
    def check(value: Any, where: str) -> None:
        _each(_any)(value, where)
        unknown = sorted(str(k) for k in set(value) - set(TEMPLATE_KINDS))
        if unknown:
            raise TemplateError(f"the declaration's {where} names {', '.join(unknown)}, which is "
                                f"no kind of box; the kinds are {', '.join(TEMPLATE_KINDS)}")
        _each(item)(value, where)
    return check


_ZONE = _keys({"id": _scalar, "label": _scalar}, ("id",))
_HOST_CLUSTER = _keys({k: _scalar for k in ("label", "sub", "role", "icon", "fate")})

_DECLARATION = _keys({
    "sites": _each(_site),
    "layers": _each(_scalar),
    "environments": _keys({
        "tokens": _list(_keys({"token": _scalar, "env": _scalar}, ("token", "env"))),
        "default": _scalar, "recovery": _scalar, "labels": _each(_scalar),
        "order": _list(_scalar)}),
    "zones": _keys({"clusters": _each(_ZONE), "standalone": _ZONE}),
    "groups": _keys({
        "rules": _list(_keys({"match": _regex, "group": _scalar, "layer": _scalar},
                             ("match", "group"))),
        "defs": _each(_keys({"label": _scalar, "icon": _scalar, "sub": _scalar, "role": _scalar,
                             "sw": _scalars, "member_sw": _scalars})),
        "default": _keys({"group": _scalar, "layer": _scalar})}),
    "notes": _each(_scalar),
    "guest_software": _list(_keys({"match": _regex, "sw": _scalars}, ("match",))),
    "openshift": _keys({
        "clusters": _list(_keys({**{k: _scalar for k in CLUSTER_KEYS}, "sw": _scalars,
                                 "node_sw": _scalars}, ("id", "prefix"), other=_scalar)),
        "node_roles": _list(_keys({"match": _regex, "role": _scalar}, ("match", "role"))),
        "namespace_groups": _keys({
            "rules": _list(_namespace_rule),
            "defs": _each(_keys({**{k: _scalar for k in ("label", "icon", "role", "sub")},
                                 "order": _number})),
            "default": _scalar}),
        "strip_prefixes": _list(_scalar), "strip_min": _number,
        "hide_idle_namespaces": _true_or_false,
        "component_roles": _each(_scalar), "workload_kinds": _each(_scalar),
        "image_software": _list(_keys({"match": _regex, "sw": _scalars}, ("match", "sw")))}),
    "hosts": _keys({
        "models": _list(_keys({"match": _regex, "model": _scalar, "sw": _scalar}, ("match",))),
        "clusters": _each(_HOST_CLUSTER), "cluster_defaults": _HOST_CLUSTER}),
    "icons": _per_kind(_scalar), "subs": _per_kind(_scalars), "roles": _per_kind(_scalars),
    "facts": _per_kind(_list(_fact)),
    "text": _each(_scalar),
    "sources": _keys({k: _keys({"src": _scalars, "prov": _scalars}) for k in SOURCE_KINDS}),
})


def own_keys_out(value: Any) -> tuple[Any, list[str]]:
    """``value`` without any key that starts ``x-``, at any depth, and those keys."""
    if isinstance(value, dict):
        out, taken = {}, [str(k) for k in value if str(k).startswith("x-")]
        for k, v in value.items():
            if not str(k).startswith("x-"):
                out[k], more = own_keys_out(v)
                taken += more
        return out, taken
    if isinstance(value, list):
        parts = [own_keys_out(v) for v in value]
        return [v for v, _ in parts], [k for _, keys in parts for k in keys]
    return value, []


def values(value: Any) -> set[str]:
    """Every value in ``value`` at any depth, as text in lower case: the names it uses."""
    if isinstance(value, dict | list):
        return {v for part in (value.values() if isinstance(value, dict) else value)
                for v in values(part)}
    return {str(value).casefold()}


def cluster_scalars(cluster: dict) -> dict[str, Any]:
    """Every scalar one cluster declares, as its templates read them (a YAML date as text)."""
    return {str(k): str(v) if isinstance(v, date) else v for k, v in cluster.items()
            if isinstance(v, str | int | float | date)}


def _templates(declaration: dict) -> Iterator[tuple[str, str, Any]]:
    """(where it is, its kind, the template) for every template under ``subs``, ``roles`` and ``facts``."""
    for key in ("subs", "roles"):
        for kind, template in (declaration.get(key) or {}).items():
            if template is not None:
                yield f"the declaration's {key}.{kind}", kind, template
    for kind, rows in (declaration.get("facts") or {}).items():
        for i, row in enumerate(rows or []):
            yield f"the declaration's facts.{kind}[{i}]", kind, row[1]


def check(declaration: dict, text: dict[str, str], headings: dict[str, set[str]]) -> None:
    """Raise :class:`DeclarationError` for the first mistake in ``declaration``.

    ``text`` is the table of default sentences (``estate_boxes.TEXT``), whose
    keys and fields bound the declaration's own ``text``. ``headings`` gives the
    folded column headings of the ``vm`` and ``host`` lists read; a kind whose
    list was not read has no entry, and its ``col[...]`` fields are not checked.
    Keys starting ``x-`` are passed over.
    """
    declaration, _own = own_keys_out(declaration)
    _DECLARATION(declaration, "")
    clusters = (declaration.get("openshift") or {}).get("clusters") or []
    ids = [str(c["id"]) for c in clusters]
    for cid in ids:
        if ids.count(cid) > 1:
            raise _refuse("openshift.clusters", f"gives the id {cid!r} to more than one cluster")
    rules = [*((declaration.get("groups") or {}).get("rules") or []),
             (declaration.get("groups") or {}).get("default") or {}]
    named = {"servers", "software", "physical"} | {str(r["layer"]) for r in rules if r.get("layer")}
    for layer in declaration.get("layers") or {}:
        if str(layer) not in named:
            raise _refuse("layers", f"has no key {str(layer)!r}; its keys are servers, software, "
                                    "physical and any layer a group rule names")
    extra = {k for c in clusters for k in cluster_scalars(c)}

    def fields(kind: str) -> set[str]:
        return {*FIELDS[kind], *(extra if kind in CLUSTER_KINDS else ())}

    for where, kind, template in _templates(declaration):
        if kind in CLUSTER_KINDS and not clusters:
            continue   # with no cluster declared, a cluster's own scalars are not known
        _check_template(where, kind, template, fields(kind),
                        headings.get("vm" if kind == "node" else kind))
    for key, sentence in (declaration.get("text") or {}).items():
        where = f"text.{key}"
        if key not in text:
            near = difflib.get_close_matches(str(key), text, 1)
            raise _refuse(where, "is no sentence estate boxes use"
                          + (f"; did you mean {near[0]!r}?" if near else ""))
        allowed = set(template_fields("text", text[key]))
        if not allowed and sentence is not None and re.search(r"\{[^{}]*\}", str(sentence)):
            raise TemplateError(f"the declaration's {where} names a field in {sentence!r}, but the "
                                "sentence it replaces has none, so it would be drawn as written")
        if allowed and sentence is not None and (key != "running_on" or clusters):
            _check_template(f"the declaration's {where}", "text", sentence,
                            fields("apps") if key == "running_on" else allowed, None)


def unused_cluster_keys(declaration: dict) -> list[tuple[str, str]]:
    """(cluster id, key) for each scalar a cluster declares that means nothing of its own and
    that no template names: a field nobody uses, or a key spelt wrongly."""
    named = {name for _where, kind, template in _templates(declaration) if kind in CLUSTER_KINDS
             for name in template_fields(kind, template)}
    named |= set(template_fields("text", (declaration.get("text") or {}).get("running_on") or ""))
    return [(str(c["id"]), str(k)) for c in (declaration.get("openshift") or {}).get("clusters") or []
            for k in own_keys_out(c)[0] if str(k) not in CLUSTER_KEYS and str(k) not in named]
