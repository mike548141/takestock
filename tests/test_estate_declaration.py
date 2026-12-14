"""What an estate-box declaration may say (``takestock.estate_declaration``).

Every declaration here is invented. Most cases go through
``estate_boxes.compose``, because a mistake has to stop the drawing and not
only the checker.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import yaml

from takestock import estate_boxes, estate_declaration
from takestock.readers import openshift_export

LISTS = {"vms": {"HallOne": [{"name": "alpha-1", "state": "Powered On", "host": "h1", "notes": "x"}]},
         "hosts": {"HallOne": [{"name": "h1", "version": "8.0.77"}]}}


def _cluster(**keys: object) -> dict:
    return {"openshift": {"clusters": [{"prefix": "alpha-", "id": "alpha", **keys}]}}


@pytest.mark.parametrize(("declaration", "said"), [
    ({"grops": {}}, "top level has no key 'grops'; did you mean 'groups'"),
    ({"environments": {"defualt": "prod"}}, "environments has no key 'defualt'; did you mean"),
    ({"groups": {"rules": [{"match": "a", "grp": "b"}]}}, r"groups.rules\[0\] has no key 'grp'"),
    ({"groups": {"rules": [{"match": "a"}]}}, r"groups.rules\[0\] has no 'group', which it needs"),
    ({"groups": {"defs": {"db": {"labl": "Databases"}}}}, "groups.defs.db has no key 'labl'"),
    ({"groups": {"rules": {"match": "a"}}}, "groups.rules should be a list"),
    ({"sites": {"HallOne": ["a"]}}, "sites.HallOne should be one value"),
    ({"sites": ["HallOne"]}, "sites should be a mapping"),
    ({"layers": {"server": "x"}}, "layers has no key 'server'"),
    ({"sources": {"vms": {"src": "x"}}}, "sources has no key 'vms'; did you mean 'vm'"),
    ({"guest_software": [{"match": "("}]}, r"guest_software\[0\].match is not a regular expression"),
    ({"openshift": {"namespace_groups": {"rules": [{"group": "g"}]}}}, "neither 'prefix' nor 'match'"),
    ({"openshift": {"clusters": [{"id": "alpha"}]}}, "has no 'prefix', which it needs"),
    ({"openshift": {"clusters": [{"id": "a", "prefix": "x"}, {"id": "a", "prefix": "y"}]}},
     "the id 'a' to more than one cluster"),
    (_cluster(home="hallon"), "home 'hallon', which is no place a site draws into"),
    (_cluster(home="HallOne"), "'HallOne' is a site's label: its place is 'hallone'"),
    ({"text": {"vm_knd": "VM"}}, "text.vm_knd is no sentence estate boxes use; did you mean 'vm_kind'"),
    ({"text": {"hw_sub": "{m} hosts"}}, r"text.hw_sub: a text template names \{m\}"),
    ({"facts": {"vm": ["Name"]}}, r"facts.vm\[0\] should be \[label, template\]"),
    ({"facts": {"vm": [["Name"]]}}, r"facts.vm\[0\] should be \[label, template\]"),
    ({"facts": {"vm": [["Note", "{col[Nots]}"]]}}, "no list read has a column 'Nots'"),
    ({"icons": {"vms": "x"}}, "names vms, which is no kind of box"),
    ({"openshift": {"strip_min": "four"}}, "openshift.strip_min should be a whole number, not 'four'"),
    ({"openshift": {"strip_min": True}}, "openshift.strip_min should be a whole number, not True"),
    ({"openshift": {"namespace_groups": {"defs": {"shop": {"order": "last"}}}}},
     "namespace_groups.defs.shop.order should be a whole number, not 'last'"),
    ({"openshift": {"hide_idle_namespaces": "false"}},
     "openshift.hide_idle_namespaces should be true or false, not 'false'"),
    ({"text": {"vm_kind": "{name} VM"}}, "text.vm_kind names a field in '{name} VM', but the sentence"),
    ({"text": {"vm_kind": "{} VM"}}, "text.vm_kind names a field in '{} VM', but the sentence"),
])
def test_a_mistake_is_refused_where_it_is(declaration, said):
    with pytest.raises(ValueError, match=said) as caught:
        estate_boxes.compose(LISTS, None, declaration)
    assert isinstance(caught.value, estate_boxes.DeclarationError)


@pytest.mark.parametrize("kind", [k for k in estate_boxes.TEMPLATE_KINDS
                                  if k not in estate_declaration.CLUSTER_KINDS])
def test_a_template_is_checked_whether_or_not_its_kind_is_drawn(kind):
    for key, template in (("subs", "{nmae}"), ("roles", ["{nmae}"]), ("facts", [["N", "{nmae}"]])):
        with pytest.raises(estate_boxes.TemplateError, match=rf"a {kind} template names \{{nmae\}}"):
            estate_boxes.compose({}, None, {key: {kind: template}})


@pytest.mark.parametrize("template", [
    "{name.__class__}", "{name.__class__.__name__}", "{name[0]}", "{col.__class__}",
    "{col[Notes].__class__}", "{col[Notes][0]}", "{col}", "{0}", "{}", "{name:{note}}", "{name!x}",
    "{name", "{name:|"])
def test_a_template_prints_fields_and_nothing_else(template):
    with pytest.raises(estate_boxes.TemplateError):
        estate_boxes.compose(LISTS, None, {"subs": {"vm": template}})


@pytest.mark.parametrize(("template", "printed"), [
    ("{name}", "alpha-1"), ("{name:.3}", "alp"), ("{name!l}", "alpha-1"),
    ("{col[ NOTES ]}", "x"), ("{{{name}}}", "{alpha-1}")])
def test_what_a_template_may_do(template, printed):
    out = estate_boxes.compose(LISTS, None, {"subs": {"vm": template}})
    [section] = out["places"]["hallone"]["layers"]["servers"]
    assert section["children"][0]["children"][0]["sub"] == printed


def test_export_text_is_never_read_as_a_template():
    lists = {"vms": {"A": [{"name": "{name.__class__}", "state": "Powered On", "notes": "<b>{x}</b>"}]}}
    out = estate_boxes.compose(lists, None, {"subs": {"vm": "{name} {note}"}})
    box = out["places"]["a"]["layers"]["servers"][0]["children"][0]["children"][0]
    assert box["sub"] == "{name.__class__} <b>{x}</b>"       # as written: a renderer encodes it


OWN = {"x-note": ["any", {"thing": 1}]}


def test_a_callers_own_keys_are_passed_over_wherever_they_are():
    plain = {"sites": {"HallOne": {"place": "north"}}, "groups": {
                "rules": [{"match": "^web", "group": "web"}], "defs": {"web": {"label": "Web"}}},
             "environments": {"labels": {"default": "All"}}, "zones": {"clusters": {"C": {"id": "c"}}},
             "notes": {"web-1": "moves"}, "text": {"vm_kind": "VM"},
             "openshift": {"clusters": [{"prefix": "alpha-", "id": "alpha"}],
                           "component_roles": {"web": "API"}},
             "hosts": {"clusters": {"C": {"label": "Hosts"}}}, "icons": {"vm": "box"},
             "subs": {"vm": "{name}"}, "facts": {"vm": [["Name", "{name}"]]},
             "sources": {"vm": {"src": "list"}}}

    def noted(value: object) -> object:
        if isinstance(value, dict):
            return {**OWN, **{k: noted(v) for k, v in value.items()}}
        return [noted(v) for v in value] if isinstance(value, list) else value
    assert estate_boxes.compose(LISTS, None, noted(plain)) == estate_boxes.compose(LISTS, None, plain)


def test_a_key_passed_over_that_something_read_is_named_is_said():
    lists = {"vms": {"HallOne": [{"name": "x-ray-1", "state": "Powered On"}]}}
    out = estate_boxes.compose(lists, None, {"notes": {"x-ray-1": "moves", "x-ray-2": "stays"}})
    [said] = [w for w in out["warnings"] if "passed over" in w]
    assert "'x-ray-1'" in said and "x-ray-2" not in said


@pytest.mark.parametrize("declared", [
    {"groups": {"rules": [{"match": "^web", "group": "x-lab"}], "defs": {"x-lab": {"label": "Lab"}}}},
    {"groups": {"rules": [{"match": "^web", "group": "web", "layer": "x-lab"}]},
     "layers": {"x-lab": "Lab"}},
    {"environments": {"tokens": [{"token": "web", "env": "x-lab"}], "labels": {"x-lab": "Lab"}}},
    {"openshift": {"clusters": [{"prefix": "alpha-", "id": "alpha"}], "namespace_groups": {
        "rules": [{"prefix": "web", "group": "x-lab"}], "defs": {"x-lab": {"label": "Lab"}}}}},
])
def test_a_key_passed_over_that_the_declaration_names_elsewhere_is_said(declared):
    [said] = [w for w in estate_boxes.compose(LISTS, None, declared)["warnings"] if "passed over" in w]
    assert "'x-lab'" in said


def test_empty_sections_pass():
    estate_boxes.compose(LISTS, None, {"groups": None, "subs": {"vm": None}, "text": {}})


@pytest.mark.parametrize("where", ["guide", "docstring"])
def test_the_examples_given_are_declarations_with_nothing_unused(where):
    if where == "guide":
        guide = Path(__file__).resolve().parents[1] / "docs" / "ESTATE-BOXES.md"
        example = guide.read_text(encoding="utf-8").split("```yaml\n", 1)[1].split("```", 1)[0]
    else:
        example = (estate_boxes.__doc__ or "").split("::\n", 1)[1].split("\n**What is drawn.**", 1)[0]
    declaration = yaml.safe_load(example)
    assert declaration["openshift"]["clusters"][0]["release"] == "Release 4"
    warnings = estate_boxes.compose({}, None, declaration)["warnings"]
    assert not [w for w in warnings if "no template names" in w]


def test_a_clusters_own_scalars_are_fields_and_an_unused_one_is_said():
    decl = {**_cluster(release=date(2031, 3, 4), exprot="alpha"), "subs": {"cluster": "since {release}"}}
    out = estate_boxes.compose(LISTS, None, decl)
    [section] = out["places"]["hallone"]["layers"]["servers"]
    assert section["children"][0]["sub"] == "since 2031-03-04"
    said = [w for w in out["warnings"] if "which no template names" in w]
    assert len(said) == 1 and "declares 'exprot'" in said[0]


def test_the_field_table_is_what_each_kind_of_box_is_given(monkeypatch, tmp_path):
    """The check reads ``FIELDS``; the drawing fills templates from its own dicts."""
    given: dict[str, set[str]] = {}
    dress = estate_boxes._Composer.dress

    def record(self, box, kind, fields, own=None):
        assert given.setdefault(kind, set(fields)) == set(fields), kind
        return dress(self, box, kind, fields, own)
    monkeypatch.setattr(estate_boxes._Composer, "dress", record)
    for kind, text in {
            "nodes": "NAME      STATUS   ROLES\nalpha-1   Ready    worker\n",
            "pods": "NAMESPACE   POD     STATUS    NODE      OWNER   CONTAINERS   IMAGES\n"
                    "shop        web-0   Running   alpha-1   web     web          web:1\n",
            "workloads": "NAMESPACE   NAME                   READY\n"
                         "shop        statefulset.apps/web   1/1\n"}.items():
        (tmp_path / f"alpha-{kind}.txt").write_text(text)
    lists = {"vms": {**LISTS["vms"], "HallTwo": [{"name": "alpha-1", "state": "Powered Off"},
                                                 {"name": "web", "state": "Powered On"}]},
             "hosts": LISTS["hosts"]}
    estate_boxes.compose(lists, openshift_export.read_folder(tmp_path),
                         _cluster(export="alpha", home="hallone"))
    assert set(given) == set(estate_declaration.FIELDS)
    declared = {"prefix", "export"}              # this cluster's own scalars
    for kind, fields in estate_declaration.FIELDS.items():
        extra = declared if kind in estate_declaration.CLUSTER_KINDS else set()
        assert given[kind] == {*fields, *extra}, kind
        assert len(fields) == len(set(fields)), kind
