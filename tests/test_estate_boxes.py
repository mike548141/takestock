"""Inventory to estate-map boxes (``takestock.estate_boxes``).

Inputs are synthetic: the vSphere Client list exports in
``fixtures/estate_boxes/`` (two sites; machines named with environment
tokens; a group whose machines span two host clusters; a standalone host;
a machine powered off at one site while it runs at the other; a Site Recovery
Manager placeholder; the node machines of two OpenShift clusters, one of them
also present, powered off, at the other site) and the OpenShift exports in
``fixtures/openshift_export/``. The declaration below is invented too.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from takestock import estate_boxes
from takestock.readers import openshift_export, vsphere_lists

HERE = Path(__file__).resolve().parent / "fixtures"

DECLARATION = {
    "sites": {"SiteA": "north", "SiteB": {"place": "south", "label": "South"}},
    "environments": {"tokens": [{"token": "PRD", "env": "prod"}, {"token": "TST", "env": "test"}],
                     "default": "prod", "recovery": "dr",
                     "labels": {"prod": "Production", "dr": "Recovery"}},
    "zones": {"clusters": {"Cluster-A": {"id": "za", "label": "Zone A"},
                           "Cluster-B": {"id": "zb", "label": "Zone B"}},
              "standalone": {"id": "solo", "label": "Standalone"}},
    "groups": {"rules": [{"match": "^app-", "group": "app"}, {"match": "^db-", "group": "db"},
                         {"match": "^web-", "group": "web"}],
               "defs": {"db": {"label": "Databases", "icon": "db", "sw": ["example-db"]}}},
    "notes": {"db-prd-01": "Primary copy"},
    "openshift": {
        "clusters": [{"prefix": "alpha-", "id": "alpha", "label": "Alpha", "env": "prod",
                      "home": "north", "export": "alpha", "generation": "current",
                      "sw": "openshift-4.16"},
                     {"prefix": "beta-", "id": "beta", "label": "Beta", "env": "prod",
                      "home": "south", "export": "beta"}],
        "node_roles": [{"match": "-cp-", "role": "control plane"}],
        "namespace_groups": {"rules": [{"prefix": "openshift-", "group": "platform"},
                                       {"match": "^shop-", "group": "shop"}],
                             "defs": {"platform": {"label": "Platform", "order": 9},
                                      "shop": {"label": "Shop", "order": 1}}},
        "strip_prefixes": ["openshift-"],
        "component_roles": {"web-api": "API"},
        "image_software": [{"match": r"registry\.example\.test/shop/", "sw": "example-shop"}]},
    "hosts": {"models": [{"match": "^esx-b", "model": "ProLiant DL380 Gen11"}],
              "clusters": {"Cluster-A": {"label": "Hall A hosts"}}},
    "sources": {"vm": {"src": ["vSphere list export"], "prov": ["vsphere"]}},
}


@pytest.fixture(scope="module")
def inputs() -> tuple[dict, dict]:
    return (vsphere_lists.read_folder(HERE / "estate_boxes"),
            openshift_export.read_folder(HERE / "openshift_export"))


@pytest.fixture(scope="module")
def out(inputs) -> dict:
    return estate_boxes.compose(*inputs, DECLARATION)


def _all(boxes: list[dict]):
    for b in boxes:
        yield b
        yield from _all(b.get("children") or [])


def _index(out: dict) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for place in out["places"].values():
        for boxes in place["layers"].values():
            for b in _all(boxes):
                assert b["id"] not in found, b["id"]
                found[b["id"]] = b
    return found


def test_ids_are_unique_and_follow_the_scheme(out):
    ids = _index(out)
    for expected in ("vm/SiteA/app-prd-01", "host/esx-a1", "alpha@north", "alpha@north/nodes",
                     "alpha@north/apps", "alpha/shop-web/web", "pod/alpha/web-6d4f8-abcde",
                     "ctr/alpha/web-6d4f8-abcde/proxy", "phys/north/app-prd-01",
                     "grp/north/prod/db", "grp/north/prod/db@zb", "hw/north/cluster-a",
                     "alpha@south", "beta@south/apps", "env/north/servers/prod"):
        assert expected in ids, expected


def test_environment_sections_by_name_token(out):
    servers = out["places"]["north"]["layers"]["servers"]
    assert [(b["id"], b["kind"], b["label"]) for b in servers] == [
        ("env/north/servers/prod", "env", "Production"), ("env/north/servers/test", "env", "test")]
    test = servers[1]["children"]
    assert [b["id"] for b in test] == ["grp/north/test/app"]
    assert out["envs"] == ["prod", "test", "dr"]


def test_a_group_spanning_zones_is_split(out):
    ids = _index(out)
    db = ids["grp/north/prod/db"]
    assert (db["label"], db["zone"], db["icon"], db["sw"]) == ("Databases", "za", "db",
                                                               ["example-db"])
    assert [c["label"] for c in db["children"]] == ["db-prd-01", "db-prd-02"]
    assert [c["label"] for c in ids["grp/north/prod/db@zb"]["children"]] == ["db-prd-03"]
    assert out["places"]["north"]["zones"] == [{"id": "za", "label": "Zone A"},
                                               {"id": "zb", "label": "Zone B"}]


def test_machine_facts(out):
    ids = _index(out)
    app = ids["vm/SiteA/app-prd-01"]
    assert app["facts"] == [
        ["Hostname", "app-prd-01.example.test"], ["Operating system", "Windows Server 2019"],
        ["Power", "Powered on"], ["CPUs and memory", "4 CPUs, 16 GB"], ["Host", "esx-a1"],
        ["Cluster", "Cluster-A"], ["Note", "Front end"], ["IP address", "192.0.2.31"],
        ["Site Recovery Manager", "Protected"]]
    assert (app["sw"], app["src"], app["prov"]) == (["windows-server-2019"],
                                                    ["vSphere list export"], ["vsphere"])
    assert ["Note", "Primary copy"] in ids["vm/SiteA/db-prd-01"]["facts"]
    assert out["software"]["windows-server-2019"]["eol"] == "2029-01-09"


def test_recovery_copies(out):
    ids = _index(out)
    dr = [b for b in out["places"]["south"]["layers"]["servers"] if b["env"] == "dr"][0]
    assert dr["label"] == "Recovery"
    copy = ids["vm/SiteB/app-tst-01"]
    assert copy["off"] is True
    assert ["Recovery copy", "Powered off here while the same name runs in SiteA"] in copy["facts"]
    placeholder = ids["vm/SiteB/app-prd-01"]
    assert ["Site Recovery Manager", "Placeholder"] in placeholder["facts"]
    assert ["Recovery copy", "A Site Recovery Manager placeholder for the machine that runs in "
            "SiteA"] in placeholder["facts"]
    cluster = ids["alpha@south"]
    assert (cluster["label"], cluster["env"], cluster["envTag"], cluster["off"]) == (
        "Alpha (recovery copy)", "dr", "dr", True)
    assert "alpha@south/apps" not in ids


def test_the_cluster_and_its_nodes(out):
    ids = _index(out)
    alpha = ids["alpha@north"]
    assert alpha["facts"][:3] == [["Version", "4.16.9"], ["API", "https://api.alpha.example.test"],
                                  ["Generation", "current"]]
    assert alpha["sw"] == ["openshift-4.16"]
    nodes = ids["alpha@north/nodes"]
    assert [c["label"] for c in nodes["children"]] == ["alpha-cp-01", "alpha-inf-01",
                                                       "alpha-wk-01", "alpha-wk-02"]
    cp = ids["vm/SiteA/alpha-cp-01"]
    assert (cp["role"], cp["sub"]) == ("control plane", "0 pod(s)")
    wk = ids["vm/SiteA/alpha-wk-01"]
    assert (wk["role"], ["Pods", "6"] in wk["facts"]) == ("worker", True)


def test_the_software_tree(out):
    ids = _index(out)
    apps = ids["alpha@north/apps"]
    assert apps["label"] == "Running on Alpha"
    assert [g["id"] for g in apps["children"]] == ["alpha@north/apps/namespaces",
                                                   "alpha@north/apps/shop",
                                                   "alpha@north/apps/platform"]
    platform = ids["alpha/openshift-cert-manager"]
    assert platform["label"] == "cert-manager"
    assert platform["facts"] == [["Namespace", "openshift-cert-manager"]]
    shop_web = ids["alpha/shop-web"]
    assert [c["id"] for c in shop_web["children"]] == [
        "alpha/shop-web/web", "alpha/shop-web/web-api", "alpha/shop-web/nightly",
        "pod/alpha/oneoff-x1"]
    api = ids["alpha/shop-web/web-api"]
    assert (api["sub"], api["role"], api["sw"]) == ("API · 1/1", "API", ["example-shop"])
    assert ids["alpha/shop-web/nightly"]["children"] == []
    proxy = ids["ctr/alpha/web-6d4f8-abcde/proxy"]
    assert ["Digest", "sha256:" + "b" * 64] in proxy["facts"]
    db = ids["ctr/alpha/db-0/postgres"]
    assert db["sw"] == ["postgresql-15"]
    assert out["software"]["postgresql-15"]["name"] == "PostgreSQL"
    assert [c["id"] for c in ids["alpha/scratch"]["children"]] == ["pod/alpha/debug-pod"]


def test_the_physical_view_links_both_ways(out):
    ids = _index(out)
    hw = ids["hw/north/cluster-a"]
    assert (hw["label"], hw["zone"]) == ("Hall A hosts", "za")
    host = ids["host/esx-a1"]
    assert host["sub"] == "Dell PowerEdge R650"
    assert host["sw"] == ["hw-dell-poweredge-r650", "esxi-7.0"]
    assert ids["host/esx-a2"]["sub"] == "HPE ProLiant DL360 Gen11"
    assert ["Virtual machines", "4"] in host["facts"]
    copy = ids["phys/north/app-prd-01"]
    assert (copy["alt"], copy["envTag"]) == ("vm/SiteA/app-prd-01", "prod")
    assert ids["vm/SiteA/app-prd-01"]["alt"] == "phys/north/app-prd-01"
    group = ids["phys/north/esx-a1/alpha"]
    assert [c["id"] for c in group["children"]] == ["phys/north/alpha-cp-01",
                                                    "phys/north/alpha-inf-01"]
    pod_copy = ids["phys/north/pod/alpha/grafana-7b8c9-aaaaa"]
    assert pod_copy["alt"] == "pod/alpha/grafana-7b8c9-aaaaa"
    assert ids["pod/alpha/grafana-7b8c9-aaaaa"]["alt"] == pod_copy["id"]
    assert ids["phys/north/alpha-inf-01/openshift-cert-manager"]["label"] == "cert-manager"
    south = ids["host/esx-b1"]
    assert south["sub"] == "HPE ProLiant DL380 Gen11"
    assert ids["hw/south/standalone"]["zone"] == "solo"
    assert "No end-of-support date" in out["software"]["hw-hpe-proliant-dl380-gen11"]["note"]
    for b in ids.values():
        if b.get("alt"):
            assert b["alt"] in ids, b["id"]


def test_an_empty_declaration_names_nothing_of_its_own(inputs):
    out = estate_boxes.compose(*inputs, {})
    ids = _index(out)
    assert sorted(out["places"]) == ["sitea", "siteb"]
    assert out["envs"] == ["default", "recovery"]
    names = {r["name"] for rows in inputs[0]["vms"].values() for r in rows}
    hosts = {r["name"].split(".")[0] for rows in inputs[0]["hosts"].values() for r in rows}
    clusters = {r["cluster"] for rows in inputs[0]["hosts"].values() for r in rows}
    texts = set(estate_boxes.TEXT.values()) | {"default", "recovery"}
    for b in ids.values():
        label = b["label"]
        assert (label in names | hosts | clusters or label in texts
                or label.endswith(" host(s)")), label
        assert "src" not in b and "prov" not in b and "zone" not in b
    assert not any(b["id"].startswith(("alpha@", "beta@", "pod/")) for b in ids.values())
    assert all(z == [] for z in (p["zones"] for p in out["places"].values()))


def test_text_overrides_every_sentence(inputs):
    decl = {**DECLARATION, "text": {"vm_kind": "VM", "recovery_copy_label": "{label}, copy"}}
    ids = _index(estate_boxes.compose(*inputs, decl))
    assert ids["vm/SiteA/app-prd-01"]["kindLabel"] == "VM"
    assert ids["alpha@south"]["label"] == "Alpha, copy"


def test_warnings_name_what_the_picture_could_not_identify(inputs, out):
    warned = out["warnings"]
    assert any("'Other 3.x or later Linux (64-bit)'" in w and "no table grades" in w
               for w in warned)
    assert "2 container(s) run image 'tools/shell', which no table or declared rule ties to a " \
           "graded product and version, so they cite no software." in warned
    assert not any("'shop/web'" in w for w in warned)   # a declared rule names it
    assert not any("names export" in w for w in warned)
    extra = {**DECLARATION, "openshift": {**DECLARATION["openshift"], "clusters": [
        *DECLARATION["openshift"]["clusters"],
        {"prefix": "gamma-", "id": "gamma", "label": "Gamma", "export": "gamma"}]}}
    again = estate_boxes.compose(*inputs, extra)["warnings"]
    assert ("OpenShift cluster gamma names export 'gamma', but no export with that label was "
            "read, so its namespaces and pods are not drawn.") in again
