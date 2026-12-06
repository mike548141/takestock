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

import copy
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
                     "alpha@north/apps", "alpha/shop-web/web", "pod/alpha/shop-web/web-6d4f8-abcde",
                     "ctr/alpha/shop-web/web-6d4f8-abcde/proxy", "phys/north/app-prd-01",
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
        "pod/alpha/shop-web/oneoff-x1"]
    api = ids["alpha/shop-web/web-api"]
    assert (api["sub"], api["role"], api["sw"]) == ("API · 1/1", "API", ["example-shop"])
    assert ids["alpha/shop-web/nightly"]["children"] == []
    proxy = ids["ctr/alpha/shop-web/web-6d4f8-abcde/proxy"]
    assert ["Digest", "sha256:" + "b" * 64] in proxy["facts"]
    db = ids["ctr/alpha/shop-data/db-0/postgres"]
    assert db["sw"] == ["postgresql-15"]
    assert out["software"]["postgresql-15"]["name"] == "PostgreSQL"
    assert [c["id"] for c in ids["alpha/scratch"]["children"]] == ["pod/alpha/scratch/debug-pod"]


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
    assert (copy["alt"], copy["view"], copy["envTag"]) == ("vm/SiteA/app-prd-01", "physical", "prod")
    vm = ids["vm/SiteA/app-prd-01"]
    assert (vm["alt"], vm["view"]) == ("phys/north/app-prd-01", "logical")
    group = ids["phys/north/esx-a1/alpha"]
    assert [c["id"] for c in group["children"]] == ["phys/north/alpha-cp-01",
                                                    "phys/north/alpha-inf-01"]
    pod_copy = ids["phys/north/pod/alpha/monitoring/grafana-7b8c9-aaaaa"]
    assert (pod_copy["alt"], pod_copy["view"]) == ("pod/alpha/monitoring/grafana-7b8c9-aaaaa",
                                                   "physical")
    pod = ids["pod/alpha/monitoring/grafana-7b8c9-aaaaa"]
    assert (pod["alt"], pod["view"]) == (pod_copy["id"], "logical")
    assert ids["phys/north/alpha-inf-01/openshift-cert-manager"]["label"] == "cert-manager"
    south = ids["host/esx-b1"]
    assert south["sub"] == "HPE ProLiant DL380 Gen11"
    assert ids["hw/south/standalone"]["zone"] == "solo"
    assert "No end-of-support date" in out["software"]["hw-hpe-proliant-dl380-gen11"]["note"]
    opposite = {"physical": "logical", "logical": "physical"}
    pairs = 0
    for b in ids.values():
        if b.get("alt"):
            assert b["alt"] in ids, b["id"]
            assert ids[b["alt"]]["view"] == opposite[b["view"]], b["id"]
            assert b["id"].startswith("phys/") == (b["view"] == "physical"), b["id"]
            pairs += 1
        else:
            assert "view" not in b, b["id"]
    assert pairs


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


TEMPLATED = {
    **DECLARATION,
    "guest_software": [{"match": "Windows Server 2019", "sw": "example-win"},
                       {"match": "Linux", "sw": ["example-linux"]}],
    "icons": {"pod": "box", "group": "folder"},
    "subs": {"vm": ["{note:.5}", "{os}"],
             "node": ["{role}", "{pods:pod|pods} on {platform}"],
             "host": ["{model}", "ESXi {esxi}", "{vms:machine|machines}"],
             "cluster": ["{id}", "{release}", "{exported}"],
             "cluster_recovery": ["{id}", "standby copy"],
             "ns_group": "{n:namespace|namespaces}",
             "namespace": "{workloads} workload(s), {pods} running",
             "workload": ["{role}", "{image_short}", "{pods:pod|pods}"],
             "pod": ["{containers:container|containers}", "on {node_short}"],
             "container": "{image_short}"},
    "roles": {"cluster_recovery": "A standby copy of {id}, kept at {site}.",
              "nodes": "The machines {label} runs on.",
              "apps": "What runs on {id}."},
    "facts": {"vm": [["Name", "{name}"], ["State", "{state}"],
                     ["Cluster", "{cluster}", "none"],
                     ["Protection", "{col[SRM-com.vmware.vcDr:::protected]}"]],
              "workload": [["Full name", "{full_name}"], ["Type", "{kind_label}"],
                           ["Ready", ["{ready}", "revision {revision}"]], ["Age", "{age}"]],
              "pod": [["Namespace", "{namespace}"], ["Owner", "{owner}", "none"]]},
    "groups": {**DECLARATION["groups"],
               "defs": {"db": {"label": "Databases", "icon": "db", "sw": ["example-db"],
                               "member_sw": ["example-engine"]}}},
    "openshift": {**DECLARATION["openshift"],
                  "clusters": [{**DECLARATION["openshift"]["clusters"][0], "release": "Release 4",
                                "node_sw": ["example-node-os"]},
                               DECLARATION["openshift"]["clusters"][1]],
                  "strip_prefixes": ["openshift-", "web-"], "strip_min": 4,
                  "workload_kinds": {"deploymentconfig": "deploymentconfig (an older kind)"}},
    "hosts": {**DECLARATION["hosts"],
              "cluster_defaults": {"fate": "Replaced with the room"},
              "clusters": {"Cluster-A": {"label": "Hall A hosts", "fate": "Kept"}}},
    "text": {"node_kind": "Platform node", "running_on": "Running on the {cluster!l}"},
}


@pytest.fixture(scope="module")
def templated(inputs) -> dict[str, dict]:
    return _index(estate_boxes.compose(*inputs, TEMPLATED))


def test_every_kind_has_an_icon_unless_the_declaration_says_otherwise(out, templated):
    ids = _index(out)
    assert [ids[i].get("icon") for i in ("vm/SiteA/app-prd-01", "vm/SiteA/alpha-wk-01",
                                         "host/esx-a1", "hw/north/cluster-a", "alpha@north/nodes",
                                         "alpha@north/apps", "alpha/shop-web",
                                         "alpha/shop-web/web", "pod/alpha/shop-web/web-6d4f8-abcde",
                                         "ctr/alpha/shop-web/web-6d4f8-abcde/proxy",
                                         "phys/north/app-prd-01")] == [
        "vm", "vm", "host", "host", "vm", "cluster", "ns", "container", "container", "container",
        "vm"]
    assert ids["grp/north/prod/db"]["icon"] == "db"            # the group's own wins
    assert "icon" not in ids["grp/north/prod/app"]
    assert templated["pod/alpha/shop-web/web-6d4f8-abcde"]["icon"] == "box"
    assert templated["phys/north/pod/alpha/shop-web/web-6d4f8-abcde"]["icon"] == "box"
    assert templated["grp/north/prod/app"]["icon"] == "folder"
    assert templated["grp/north/prod/db"]["icon"] == "db"


def test_sub_templates_leave_out_a_part_whose_fields_are_empty(templated):
    assert templated["vm/SiteA/app-prd-01"]["sub"] == "Front · Windows Server 2019"
    assert templated["vm/SiteA/db-prd-02"]["sub"] == "RHEL 8"           # no note: one part
    assert templated["host/esx-a1"]["sub"] == "Dell PowerEdge R650 · ESXi 7.0.77 · 4 machines"
    assert templated["host/esx-b2"]["sub"] == "HPE ProLiant DL380 Gen11 · ESXi 8.0.77 · 1 machine"
    assert templated["alpha@north"]["sub"] == "alpha · Release 4 · exported"
    assert templated["beta@south"]["sub"] == "beta · exported"          # declares no release
    assert templated["alpha@north/apps/platform"]["sub"] == "1 namespace"
    assert templated["alpha/shop-web"]["sub"] == "4 workload(s), 4 running"
    assert templated["alpha/scratch"]["sub"] == "1 workload(s), 1 running"
    assert templated["alpha/shop-web/web"]["sub"] == "web:1.4 · 2 pods"
    assert templated["alpha/shop-web/web-api"]["sub"] == "API · web-api:1.4 · 1 pod"
    assert templated["pod/alpha/shop-web/web-6d4f8-abcde"]["sub"] == "2 containers · on alpha-wk-01"
    assert templated["ctr/alpha/shop-web/web-6d4f8-abcde/proxy"]["sub"] == "proxy:2.1"


def test_fact_templates_replace_the_defaults(templated):
    assert templated["vm/SiteA/app-prd-01"]["facts"] == [
        ["Name", "app-prd-01"], ["State", "Powered On"], ["Cluster", "Cluster-A"],
        ["Protection", "vm-1"]]
    assert templated["vm/SiteB/web-prd-02"]["facts"] == [
        ["Name", "web-prd-02"], ["State", "Powered On"], ["Cluster", "none"]]
    ledger = templated["alpha/legacy/ledger"]
    assert ledger["facts"] == [["Type", "deploymentconfig (an older kind)"],
                               ["Ready", "1/1 · revision 3"]]
    assert ["Age", "30d"] in templated["alpha/shop-web/web"]["facts"]
    assert templated["pod/alpha/scratch/debug-pod"]["facts"] == [["Namespace", "scratch"],
                                                                 ["Owner", "none"]]


def test_nodes_have_their_own_kind_label_role_sub_and_software(templated):
    wk = templated["vm/SiteA/alpha-wk-01"]
    assert (wk["kindLabel"], wk["role"], wk["sub"], wk["sw"]) == (
        "Platform node", "worker", "worker · 6 pods on Alpha", ["example-node-os"])
    assert wk["facts"][0] == ["Name", "alpha-wk-01"]            # a node borrows the vm facts
    beta = templated["vm/SiteB/beta-cp-01"]
    assert beta["sw"] == ["example-linux"]                      # declares no node_sw
    assert templated["alpha@north/nodes"]["role"] == "The machines Alpha runs on."


def test_guest_software_rules_and_group_member_software(templated, out):
    assert templated["vm/SiteA/app-prd-01"]["sw"] == ["example-win"]
    assert templated["vm/SiteA/db-prd-01"]["sw"] == ["example-linux", "example-engine"]
    assert templated["grp/north/prod/db"]["sw"] == ["example-db"]
    assert _index(out)["vm/SiteA/db-prd-01"]["sw"] == ["rhel-8"]   # no rule: the tables grade it


def test_recovery_copies_have_their_own_sub_and_role(templated):
    copy = templated["alpha@south"]
    assert (copy["sub"], copy["role"]) == ("alpha · standby copy", "A standby copy of alpha, kept at South.")
    assert templated["alpha@north"].get("role") is None


def test_the_recovery_fact_names_sites_by_label(out):
    copy = _index(out)["alpha@south"]
    assert ["Recovery copy", "A copy of the cluster at South; its home is SiteA"] in copy["facts"]


def test_host_cluster_fate_and_the_memory_column(templated, out):
    assert templated["hw/north/cluster-a"]["fate"] == "Kept"
    assert templated["hw/north/cluster-b"]["fate"] == "Replaced with the room"
    assert "fate" not in _index(out)["hw/north/cluster-a"]
    assert ["Memory", "96 MB"] in _index(out)["host/esx-b1"]["facts"]


def test_labels_strip_prefixes_when_enough_is_left(templated):
    assert templated["alpha/openshift-cert-manager"]["label"] == "cert-manager"
    assert templated["alpha/shop-web/web-api"]["label"] == "web-api"   # "api" is under strip_min
    decl = {**TEMPLATED, "openshift": {**TEMPLATED["openshift"], "strip_min": 1}}
    stripped = _index(estate_boxes.compose(*_inputs(), decl))["alpha/shop-web/web-api"]
    assert stripped["label"] == "api"
    assert ["Full name", "web-api"] in stripped["facts"]


def test_running_on_can_lower_the_first_letter(templated, out):
    assert templated["alpha@north/apps"]["label"] == "Running on the alpha"
    assert templated["alpha@north/apps"]["role"] == "What runs on alpha."
    assert _index(out)["alpha@north/apps"]["label"] == "Running on Alpha"


def test_idle_namespaces_can_be_left_out(inputs):
    lists, reading = inputs
    idle = copy.deepcopy(reading)
    alpha = idle["clusters"][0]
    alpha["namespaces"] = sorted([*alpha["namespaces"], "quiet"])
    alpha["workloads"].append({"kind": "deployment", "name": "sleeper", "namespace": "quiet",
                               "ready": "0/0", "images": [], "pods": []})
    drawn = _index(estate_boxes.compose(lists, idle, DECLARATION))
    assert "alpha/quiet" in drawn
    hide = {**DECLARATION, "openshift": {**DECLARATION["openshift"], "hide_idle_namespaces": True}}
    hidden = _index(estate_boxes.compose(lists, idle, hide))
    assert "alpha/quiet" not in hidden and "alpha/shop-web" in hidden


def test_pods_of_one_name_in_two_namespaces_stay_apart(inputs, tmp_path):
    rows = {
        "workloads": ["NAMESPACE   NAME                     READY   AGE   CONTAINERS   IMAGES",
                      "cache       statefulset.apps/redis   1/1     9d    redis        redis:7.1",
                      "sessions    statefulset.apps/redis   1/1     9d    redis        redis:7.2"],
        "pods": ["NAMESPACE   POD       STATUS    NODE         OWNER   CONTAINERS   IMAGES",
                 "cache       redis-0   Running   beta-cp-01   redis   redis        redis:7.1",
                 "sessions    redis-0   Running   beta-cp-01   redis   redis        redis:7.2"]}
    for kind, lines in rows.items():
        (tmp_path / f"beta-{kind}.txt").write_text("\n".join(lines) + "\n")
    reading = openshift_export.read_folder(tmp_path)
    ids = _index(estate_boxes.compose(inputs[0], reading, DECLARATION))
    for ns, tag in (("cache", "7.1"), ("sessions", "7.2")):
        (pod,) = ids[f"beta/{ns}/redis"]["children"]
        assert pod["id"] == f"pod/beta/{ns}/redis-0"
        assert pod["children"][0]["sub"] == tag


def test_pods_no_workload_owns_count_as_workloads_of_their_own(inputs, tmp_path):
    rows = {
        "workloads": ["NAMESPACE   NAME                    READY   AGE   CONTAINERS   IMAGES",
                      "cache       statefulset.apps/kv     1/1     9d    kv           kv:7.1"],
        "pods": ["NAMESPACE   POD       STATUS      NODE         OWNER    CONTAINERS   IMAGES",
                 "cache       kv-0      Running     beta-cp-01   kv       kv           kv:7.1",
                 "tools       shell-a   Running     beta-cp-01   <none>   shell        shell:1.2",
                 "tools       shell-b   Running     beta-cp-01   <none>   shell        shell:1.2",
                 "tools       shell-c   Completed   beta-cp-01   <none>   shell        shell:1.2"]}
    for kind, lines in rows.items():
        (tmp_path / f"beta-{kind}.txt").write_text("\n".join(lines) + "\n")
    reading = openshift_export.read_folder(tmp_path)
    decl = {**DECLARATION, "subs": {
        "namespace": ["{workloads:workload|workloads}", "{bare_pods} on their own",
                      "{pods} running"]}}
    ids = _index(estate_boxes.compose(inputs[0], reading, decl))
    tools = ids["beta/tools"]
    assert [c["id"] for c in tools["children"]] == ["pod/beta/tools/shell-a",
                                                    "pod/beta/tools/shell-b"]
    assert tools["sub"] == "2 workloads · 2 on their own · 2 running"
    assert ids["beta/cache"]["sub"] == "1 workload · 0 on their own · 1 running"


def test_a_template_naming_an_unknown_field_or_kind_is_refused(inputs):
    with pytest.raises(estate_boxes.TemplateError, match=r"\{nmae\}"):
        estate_boxes.compose(*inputs, {**DECLARATION, "subs": {"vm": "{nmae}"}})
    with pytest.raises(estate_boxes.TemplateError, match="machine"):
        estate_boxes.compose(*inputs, {**DECLARATION, "facts": {"machine": []}})


def _inputs() -> tuple[dict, dict]:
    return (vsphere_lists.read_folder(HERE / "estate_boxes"),
            openshift_export.read_folder(HERE / "openshift_export"))
