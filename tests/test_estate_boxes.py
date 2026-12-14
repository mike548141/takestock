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


# ── small estates, built for one point each ──

def _row(name: str, **columns: str) -> dict[str, str]:
    return {"name": name, **{vsphere_lists.heading(k): v for k, v in columns.items()}}


def _vm(name: str, host: str = "", state: str = "Powered On", **columns: str) -> dict[str, str]:
    return _row(name, **{"State": state, "Host": host, **columns})


def _lists(vms: dict[str, list[dict]] | None = None,
           hosts: dict[str, list[dict]] | None = None) -> dict:
    return {"vms": vms or {}, "hosts": hosts or {}}


def _table(*rows: tuple[str, ...]) -> str:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return "".join("   ".join(v.ljust(w) for v, w in zip(r, widths, strict=True)).rstrip() + "\n"
                   for r in rows)


def _export(folder: Path, label: str = "alpha", *, nodes: tuple[str, ...] = (),
            pods: tuple[tuple[str, ...], ...] = (), workloads: tuple[tuple[str, str], ...] = (),
            kinds: bool = False) -> dict:
    """The reading of one cluster's files. A pod is (namespace, name, status, node, owner[,
    image[, owner kind]]); a workload is (namespace, kind/name)."""
    if nodes:
        (folder / f"{label}-nodes.txt").write_text(
            _table(("NAME", "STATUS", "ROLES"), *((n, "Ready", "worker") for n in nodes)))
    if pods:
        heads = ("NAMESPACE", "POD", "STATUS", "NODE", "OWNER", "CONTAINERS", "IMAGES",
                 *(("OWNERKIND",) if kinds else ()))
        filled = [(*p[:5], "main", *(p[5:] or ("registry.example.test/thing:1",))) for p in pods]
        (folder / f"{label}-pods.txt").write_text(_table(heads, *filled))
    if workloads:
        (folder / f"{label}-workloads.txt").write_text(
            _table(("NAMESPACE", "NAME", "READY"), *((ns, w, "1/1") for ns, w in workloads)))
    return openshift_export.read_folder(folder)


def _cluster(**keys: object) -> dict:
    return {"openshift": {"clusters": [
        {"prefix": "alpha-", "id": "alpha", "label": "Alpha", "export": "alpha", **keys}]}}


# ── whose pod is it ──

OWNED = {"nodes": ("alpha-1",),
         "workloads": (("shop", "statefulset.apps/catalogue"),),
         "pods": (("shop", "catalogue-0", "Running", "alpha-1", "catalogue"),
                  ("shop", "catalogue-index-0", "Running", "alpha-1", "catalogue-index",
                   "library/redis:7.2.77"),
                  ("shop", "catalogue-index-1", "Running", "alpha-1", "catalogue-index",
                   "library/redis:7.2.77"),
                  ("shop", "catalogue-index-2", "Failed", "alpha-1", "catalogue-index"),
                  ("shop", "static-alpha-1", "Running", "alpha-1", "alpha-1"),
                  ("shop", "by-hand", "Running", "alpha-1", "<none>"))}


def test_an_unlisted_owners_pods_share_one_box_and_count_once(tmp_path):
    decl = {**_cluster(), "subs": {
        "namespace": "{workloads} = 1 + {owners} + {bare_pods}; {pods} running",
        "workload": "{pods:pod|pods}", "pod": "{owner}/{owner_kind}"}}
    out = estate_boxes.compose(_lists({"A": [_vm("alpha-1")]}), _export(tmp_path, **OWNED), decl)
    ids = _index(out)
    assert [c["id"] for c in ids["alpha/shop"]["children"]] == [
        "alpha/shop/catalogue", "alpha/shop/catalogue-index", "pod/alpha/shop/static-alpha-1",
        "pod/alpha/shop/by-hand"]
    assert ids["alpha/shop"]["sub"] == "4 = 1 + 1 + 2; 5 running"
    own, index = ids["alpha/shop/catalogue"], ids["alpha/shop/catalogue-index"]
    assert (own["sub"], own.get("sw")) == ("1 pod", None)
    assert (index["sub"], index["sw"]) == ("2 pods", ["redis-7.2"])
    assert ["Kind", "Owner not in the workloads export"] in index["facts"]
    assert [c["id"] for c in index["children"]] == ["pod/alpha/shop/catalogue-index-0",
                                                    "pod/alpha/shop/catalogue-index-1"]


def test_an_unlisted_owners_box_says_its_kind_where_the_export_gives_it(tmp_path):
    pods = (("shop", "idx-0", "Running", "alpha-1", "idx", "r.example.test/i:1", "IndexCluster"),
            ("shop", "static", "Running", "alpha-1", "other", "r.example.test/i:1", "Node"))
    decl = _cluster()
    decl["openshift"]["workload_kinds"] = {"indexcluster": "index cluster"}
    ids = _index(estate_boxes.compose(_lists({"A": [_vm("alpha-1")]}),
                                      _export(tmp_path, nodes=("alpha-1",), pods=pods, kinds=True),
                                      decl))
    assert ["Kind", "index cluster"] in ids["alpha/shop/idx"]["facts"]
    assert [c["id"] for c in ids["alpha/shop"]["children"]] == ["alpha/shop/idx",
                                                                "pod/alpha/shop/static"]


# ── nodes, home and power ──

def test_a_machine_the_export_does_not_list_is_not_drawn_as_a_node(tmp_path):
    lists = _lists({"A": [_vm("alpha-1", "h1", **{"Guest OS": "Red Hat Enterprise Linux 9 (64-bit)"}),
                          _vm("alpha-proxy-tst", "h1",
                              **{"Guest OS": "Red Hat Enterprise Linux 8 (64-bit)"})],
                    "B": [_vm("alpha-proxy-tst", "h2", "Powered Off")]},
                   {"A": [_row("h1")], "B": [_row("h2")]})
    decl = {**_cluster(node_sw="node-os", env="prod", home="a"),
            "environments": {"tokens": [{"token": "tst", "env": "test"}]},
            "groups": {"rules": [{"match": "proxy", "group": "proxy"}]}}
    reading = _export(tmp_path, nodes=("alpha-1", "alpha-2"),
                      pods=(("shop", "web-0", "Running", "alpha-1", "web"),))
    out = estate_boxes.compose(lists, reading, decl)
    ids = _index(out)
    assert [c["id"] for c in ids["alpha@a/nodes"]["children"]] == ["vm/A/alpha-1"]
    proxy = ids["vm/A/alpha-proxy-tst"]
    assert (proxy["kindLabel"], proxy["sw"], proxy["sub"]) == ("Virtual machine", ["rhel-8"], "RHEL 8")
    assert "Pods" not in dict(proxy["facts"])
    assert proxy in ids["grp/a/test/proxy"]["children"]
    assert ids["phys/a/alpha-proxy-tst"] in ids["host/h1"]["children"]
    assert "alpha@b" not in ids                    # its copy elsewhere is an ordinary one too
    assert ids["vm/B/alpha-proxy-tst"] in ids["grp/b/recovery/proxy"]["children"]
    assert any("does not list alpha-proxy-tst," in w and "ordinary machines" in w
               for w in out["warnings"])
    assert any("No machine was found for alpha-2," in w for w in out["warnings"])


def test_with_no_node_list_to_go_by_the_prefix_decides(tmp_path):
    lists = _lists({"A": [_vm("alpha-1"), _vm("alpha-2")]})
    bare = estate_boxes.compose(lists, None, _cluster(export=""))
    assert len(_index(bare)["alpha@a/nodes"]["children"]) == 2
    other = estate_boxes.compose(lists, _export(
        tmp_path, nodes=("n1", "n2"), pods=(("shop", "web-0", "Running", "n1", "web"),)), _cluster())
    nodes = _index(other)["alpha@a/nodes"]["children"]
    assert len(nodes) == 2 and not any("Pods" in dict(n["facts"]) for n in nodes)
    assert any("drawn as its nodes by their prefix alone" in w for w in other["warnings"])
    assert not any("prefix alone" in w for w in bare["warnings"])      # it names no export to ask


@pytest.mark.parametrize("nodes", [None, "No resources found\n"])
def test_an_export_with_no_node_list_says_the_prefix_decided(tmp_path, nodes):
    if nodes:
        (tmp_path / "alpha-nodes.txt").write_text(nodes)
    reading = _export(tmp_path, pods=(("shop", "web-0", "Running", "alpha-1", "web"),))
    out = estate_boxes.compose(_lists({"A": [_vm("alpha-1"), _vm("alpha-files")]}), reading, _cluster())
    assert len(_index(out)["alpha@a/nodes"]["children"]) == 2
    assert any("alpha's export gives no list of nodes" in w and "by their prefix alone" in w
               for w in out["warnings"])


def test_a_node_and_its_copy_are_in_their_clusters_environment():
    """The cluster says its environment; its nodes' names may say another, or none."""
    lists = _lists({"A": [_vm("alpha-tst-1", "h1")], "B": [_vm("alpha-tst-1", "h2", "Powered Off")]},
                   {"A": [_row("h1")], "B": [_row("h2")]})
    decl = {**_cluster(env="staging", home="a", export=""),
            "environments": {"tokens": [{"token": "tst", "env": "test"}], "recovery": "dr"},
            "subs": {"node": "{env}"}}
    out = estate_boxes.compose(lists, None, decl)
    ids = _index(out)
    for place, site, env in (("a", "A", "staging"), ("b", "B", "dr")):
        assert ids[f"alpha@{place}"]["env"] == env
        assert ids[f"phys/{place}/alpha-tst-1"]["envTag"] == env
        assert ids[f"vm/{site}/alpha-tst-1"]["sub"] == env
    assert sorted(out["envs"]) == ["dr", "staging"]


def _two_places(a: str, b: str) -> dict:
    return _lists({"A": [_vm("alpha-1", "h1", a)], "B": [_vm("alpha-1", "h2", b)]},
                  {"A": [_row("h1")], "B": [_row("h2")]})


RUNNING = {"nodes": ("alpha-1",), "pods": (("shop", "web-0", "Running", "alpha-1", "web"),
                                           ("shop", "done", "Succeeded", "alpha-1", "job"))}


@pytest.mark.parametrize(("a", "b", "on", "said"), [
    ("Powered On", "Powered Off", "a", ""),
    ("Powered Off", "Powered On", "b", "Check which is its home now."),
    ("Powered On", "Powered On", "a", "powered on at A, B; its home is taken to be A."),
    ("Powered Off", "Powered Off", "", "")])
def test_pods_are_on_the_copy_of_a_node_that_is_powered_on(tmp_path, a, b, on, said):
    out = estate_boxes.compose(_two_places(a, b), _export(tmp_path, **RUNNING), _cluster(home="a"))
    ids = _index(out)
    for place, site in (("a", "A"), ("b", "B")):
        counted = dict(ids[f"vm/{site}/alpha-1"]["facts"]).get("Pods")
        assert counted == ("1" if place == on else None)      # the finished pod is not counted
        assert (f"phys/{place}/alpha-1/shop" in ids) == (place == on)
    pod = ids["pod/alpha/shop/web-0"]
    assert pod.get("alt") == (f"phys/{on}/pod/alpha/shop/web-0" if on else None)
    assert "alpha@a/apps" in ids and "alpha@b/apps" not in ids
    home = [w for w in out["warnings"] if "home" in w]
    assert len(home) == bool(said) and all(said in w for w in home)


def test_with_no_home_declared_it_is_where_the_nodes_are_powered_on(tmp_path):
    reading = _export(tmp_path, **RUNNING)
    ids = _index(estate_boxes.compose(_two_places("Powered Off", "Powered On"), reading, _cluster()))
    assert "alpha@b/apps" in ids and "alpha@a/apps" not in ids
    assert (ids["alpha@a"]["label"], ids["alpha@b"]["label"]) == ("Alpha (recovery copy)", "Alpha")
    both = estate_boxes.compose(_two_places("Powered On", "Powered On"), reading, _cluster())
    ids = _index(both)
    assert "alpha@a/apps" in ids and "alpha@b/apps" not in ids
    assert ids["alpha@b"]["label"] == "Alpha"           # running, so not called a recovery copy
    assert any("its home is taken to be A" in w for w in both["warnings"])


def test_a_cluster_with_no_machine_at_its_home_is_said(tmp_path):
    lists = _lists({"A": [_vm("other")], "B": [_vm("alpha-1")]})
    out = estate_boxes.compose(lists, _export(tmp_path, **RUNNING), _cluster(home="a"))
    assert any("has no machine at its home, A" in w for w in out["warnings"])


def test_a_machine_is_a_recovery_copy_only_where_it_is_off():
    def env(a: str, b: str) -> dict[str, bool]:
        ids = _index(estate_boxes.compose(_lists({"A": [_vm("web", state=a)],
                                                  "B": [_vm("web", state=b)]})))
        return {s: "Recovery copy" in dict(ids[f"vm/{s}/web"]["facts"]) for s in "AB"}
    assert env("Powered On", "Powered Off") == {"A": False, "B": True}
    assert env("Powered On", "Powered On") == {"A": False, "B": False}
    assert env("Powered Off", "Powered Off") == {"A": False, "B": False}
    assert env("Powered On", "") == {"A": False, "B": False}      # no state given: not known


# ── ids ──

def _clash(lists: dict, decl: dict | None = None, reading: dict | None = None
           ) -> tuple[dict[str, dict], list[str]]:
    out = estate_boxes.compose(lists, reading, decl)
    return _index(out), [w for w in out["warnings"] if "would share the box id" in w]


def test_hosts_of_one_short_name_are_told_apart():
    vms = {"A": [_vm("web", "esx01.a.example.test")], "B": [_vm("db", "esx01.b.example.test")]}
    ids, said = _clash(_lists(vms, {"A": [_row("esx01.a.example.test")],
                                    "B": [_row("esx01.b.example.test")]}))
    assert ids["host/esx01@A"]["children"][0]["id"] == "phys/a/web"
    assert ids["host/esx01@B"]["children"][0]["id"] == "phys/b/db"
    assert len(said) == 1 and "host/esx01@A, host/esx01@B" in said[0]
    ids, _ = _clash(_lists({"A": [_vm("web", "esx01.y.example.test")]},
                           {"A": [_row("esx01.x.example.test"), _row("esx01.y.example.test")]}))
    assert ids["host/esx01@esx01.x.example.test"]["children"] == []
    assert len(ids["host/esx01@esx01.y.example.test"]["children"]) == 1


def test_machines_of_one_name_are_told_apart():
    ids, said = _clash(_lists({"A": [_vm("web", "h1"), _vm("web", "h1")]}, {"A": [_row("h1")]}))
    assert {i for i in ids if "web" in i} == {"vm/A/web@1", "vm/A/web@2", "phys/a/web@1",
                                              "phys/a/web@2"}
    assert (ids["vm/A/web@2"]["alt"], ids["phys/a/web@2"]["alt"]) == ("phys/a/web@2", "vm/A/web@2")
    assert len(said) == 2


def test_two_sites_drawn_into_one_place_are_told_apart():
    lists = _lists({"A": [_vm("web", "h1")], "B": [_vm("web", "h2")]},
                   {"A": [_row("h1", Cluster="C1")], "B": [_row("h2", Cluster="C1")]})
    ids, _ = _clash(lists, {"sites": {"A": "hall", "B": "hall"}})
    assert {"phys/hall/web@A", "phys/hall/web@B", "hw/hall/c1@A", "hw/hall/c1@B"} <= set(ids)


def test_a_group_in_two_layers_and_host_clusters_of_one_slug_are_told_apart():
    rules = [{"match": "^web", "group": "shop"}, {"match": "^db", "group": "shop", "layer": "data"}]
    ids, _ = _clash(_lists({"A": [_vm("web"), _vm("db")]}), {"groups": {"rules": rules}})
    assert {"grp/a/default/shop@servers", "grp/a/default/shop@data"} <= set(ids)
    ids, _ = _clash(_lists(hosts={"A": [_row("h1", Cluster="Hall 1"), _row("h2", Cluster="Hall-1"),
                                        _row("h3", Cluster="Standalone"), _row("h4")]}))
    assert {"hw/a/hall-1@Hall 1", "hw/a/hall-1@Hall-1", "hw/a/standalone@Standalone",
            "hw/a/standalone@none"} <= set(ids)


def test_workloads_of_one_name_are_told_apart_with_their_own_pods(tmp_path):
    reading = _export(
        tmp_path, nodes=("alpha-1",),
        workloads=(("shop", "deployment.apps/web"), ("shop", "deploymentconfig.apps/web")),
        pods=(("shop", "web-6d4f8-abcde", "Running", "alpha-1", "web-6d4f8"),
              ("shop", "web-3-fghij", "Running", "alpha-1", "web-3")))
    ids, said = _clash(_lists({"A": [_vm("alpha-1")]}), _cluster(), reading)
    assert [c["label"] for c in ids["alpha/shop/web@deployment"]["children"]] == ["web-6d4f8-abcde"]
    assert [c["label"] for c in ids["alpha/shop/web@deploymentconfig"]["children"]] == ["web-3-fghij"]
    assert len(said) == 1


def test_containers_with_no_name_are_known_by_their_number(tmp_path):
    reading = _export(tmp_path, **RUNNING)
    [pod] = [p for p in reading["clusters"][0]["pods"] if p["name"] == "web-0"]
    pod["containers"] = [{**pod["containers"][0], "name": ""}, {**pod["containers"][0], "name": ""}]
    ids, _ = _clash(_lists({"A": [_vm("alpha-1")]}), _cluster(), reading)
    assert {"ctr/alpha/shop/web-0/1", "ctr/alpha/shop/web-0/2"} <= set(ids)


def test_two_boxes_never_leave_with_one_id(tmp_path):
    """A cluster id that reads like another box's id is refused, with both boxes named."""
    decl = {"openshift": {"clusters": [{"prefix": "alpha-", "id": "grp"}]},
            "sites": {"A": "hall"}, "groups": {"defs": {}}}
    lists = _lists({"A": [_vm("alpha-1", "h1"), _vm("h1/grp")]}, {"A": [_row("h1")]})
    lists["vms"]["A"][1]["host"] = "h1"
    with pytest.raises(ValueError, match="two boxes have the id 'phys/hall/h1/grp'"):
        estate_boxes.compose(lists, None, decl)


def test_a_machines_cluster_comes_from_its_own_sites_host():
    lists = _lists({"A": [_vm("web", "esx01")], "B": [_vm("db", "esx01")], "C": [_vm("bus", "esx01")]},
                   {"A": [_row("esx01", Cluster="C-A")], "B": [_row("esx01", Cluster="C-B")]})
    ids = _index(estate_boxes.compose(lists))
    assert [dict(ids[i]["facts"]).get("Cluster") for i in ("vm/A/web", "vm/B/db", "vm/C/bus")] == [
        "C-A", "C-B", None]


# ── a count is a measurement ──

COUNTS = {"facts": {"cluster": [[k, "{" + k + "}"] for k in ("pods", "routes", "operators")],
                    "namespace": [["pods", "{pods}"]], "workload": [["pods", "{pods}"]],
                    "apps": [["pods", "{pods}"]], "ns_group": [["pods", "{pods}"]]}}


def test_a_count_is_empty_where_its_file_was_not_read(tmp_path):
    reading = _export(tmp_path, nodes=("alpha-1",), workloads=(("shop", "deployment.apps/web"),))
    decl = {**_cluster(), **COUNTS}
    decl["openshift"] = {**decl["openshift"], "hide_idle_namespaces": True}
    lists = _lists({"A": [_vm("alpha-1")]})
    out = estate_boxes.compose(lists, reading, decl)
    ids = _index(out)
    for box in ("alpha@a", "alpha@a/apps", "alpha/shop", "alpha/shop/web", "alpha@a/apps/namespaces"):
        assert ids[box]["facts"] == [], box
    assert "Pods" not in dict(ids["vm/A/alpha-1"]["facts"])
    assert any("'alpha' has no file for" in w and "pods" in w and "routes" in w
               for w in out["warnings"])
    (tmp_path / "alpha-routes.txt").write_text("No resources found\n")
    (tmp_path / "alpha-pods.txt").write_text("error: You must be logged in\n")
    out = estate_boxes.compose(lists, openshift_export.read_folder(tmp_path), decl)
    assert _index(out)["alpha@a"]["facts"] == [["routes", "0"]]     # read, and there are none
    assert any("alpha-pods.txt was not read in full" in w for w in out["warnings"])


def test_a_count_is_empty_where_its_column_was_not_read(tmp_path):
    """The counts with the pods file whole, then without each column one of them rests on."""
    decl = {**_cluster(), "facts": {
        "namespace": [[k, "{" + k + "}"] for k in ("pods", "workloads", "owners", "bare_pods")],
        "workload": [["pods", "{pods}"]], "pod": [["node", "{node}"], ["containers", "{containers}"]]}}
    lists = _lists({"A": [_vm("alpha-1")]})

    def facts(without: str = "") -> tuple[dict, ...]:
        folder = tmp_path / (without or "whole")
        folder.mkdir()
        _export(folder, nodes=("alpha-1",), workloads=(("shop", "statefulset.apps/web"),),
                pods=(("shop", "web-0", "Running", "alpha-1", "web"),
                      ("shop", "by-hand", "Running", "alpha-1", "<none>")))
        pods = folder / "alpha-pods.txt"
        pods.write_text(pods.read_text().replace(without, "X" * len(without)) if without
                        else pods.read_text())
        ids = _index(estate_boxes.compose(lists, openshift_export.read_folder(folder), decl))
        node = dict(ids["vm/A/alpha-1"]["facts"]).get("Pods")
        return (node, *(dict(ids[i]["facts"]) for i in ("alpha/shop", "alpha/shop/web",
                                                        "pod/alpha/shop/web-0")))
    namespace = {"pods": "2", "workloads": "2", "owners": "0", "bare_pods": "1"}
    pod = {"node": "alpha-1", "containers": "1"}
    assert facts() == ("2", namespace, {"pods": "1"}, pod)
    assert facts("NODE") == (None, namespace, {"pods": "1"}, {"containers": "1"})
    assert facts("IMAGES") == ("2", namespace, {"pods": "1"}, {"node": "alpha-1"})
    assert facts("OWNER") == ("2", {"pods": "2", "workloads": "1"}, {}, pod)
    for folder, left in (("OWNER", {"pods": "2"}), ("whole", {"pods": "2", "bare_pods": "1"})):
        (tmp_path / folder / "alpha-workloads.txt").unlink()
        ids = _index(estate_boxes.compose(
            lists, openshift_export.read_folder(tmp_path / folder), decl))
        assert dict(ids["alpha/shop"]["facts"]) == left


def test_a_pods_node_and_status_are_facts_only_where_they_were_read(tmp_path):
    _export(tmp_path, nodes=("alpha-1",), pods=(("shop", "by-hand", "Running", "alpha-1", "<none>"),))
    pods = tmp_path / "alpha-pods.txt"

    def facts() -> dict:
        ids = _index(estate_boxes.compose(_lists({"A": [_vm("alpha-1")]}),
                                          openshift_export.read_folder(tmp_path), _cluster()))
        return dict(ids["pod/alpha/shop/by-hand"]["facts"])
    assert "Node" in facts()
    pods.write_text(pods.read_text().replace("NODE", "XXXX"))
    assert "Node" not in facts()


def test_the_namespaces_are_not_counted_where_neither_file_that_names_them_was_read(tmp_path):
    decl = {**_cluster(), "facts": {"apps": [["namespaces", "{namespaces}"]]}}
    reading = _export(tmp_path, nodes=("alpha-1",), workloads=(("shop", "statefulset.apps/web"),))

    def said(reading: dict) -> list:
        ids = _index(estate_boxes.compose(_lists({"A": [_vm("alpha-1")]}), reading, decl))
        return ids["alpha@a/apps"]["facts"] if "alpha@a/apps" in ids else []
    assert said(reading) == [["namespaces", "1"]]
    (tmp_path / "alpha-workloads.txt").unlink()
    assert said(openshift_export.read_folder(tmp_path)) == []


def test_a_key_passed_over_that_a_pods_owner_is_named_is_said(tmp_path):
    decl = _cluster()
    decl["openshift"] = {**decl["openshift"], "component_roles": {"x-cache": "Cache", "x-none": "None"}}
    reading = _export(tmp_path, nodes=("alpha-1",),
                      pods=(("shop", "x-cache-0", "Running", "alpha-1", "x-cache"),))
    [said] = [w for w in estate_boxes.compose(_lists({"A": [_vm("alpha-1")]}), reading, decl)["warnings"]
              if "passed over" in w]
    assert "'x-cache'" in said and "x-none" not in said


def test_a_namespace_group_with_no_order_comes_where_one_with_none_given_does(tmp_path):
    decl = _cluster()
    decl["openshift"] = {**decl["openshift"], "namespace_groups": {
        "rules": [{"prefix": "a", "group": "a"}, {"prefix": "b", "group": "b"}],
        "defs": {"a": {"order": None}, "b": {"order": -1}}}}
    reading = _export(tmp_path, nodes=("alpha-1",), workloads=(
        ("a-shop", "statefulset.apps/web"), ("b-shop", "statefulset.apps/web")))
    ids = _index(estate_boxes.compose(_lists({"A": [_vm("alpha-1")]}), reading, decl))
    assert [g["label"] for g in ids["alpha@a/apps"]["children"]] == ["b", "a"]


def test_a_hosts_machines_are_counted_only_where_the_list_places_them():
    host = {"A": [_row("h1")]}

    def count(vms: dict | None) -> str | None:
        return dict(_index(estate_boxes.compose(_lists(vms, host)))["host/h1"]["facts"]).get(
            "Virtual machines")
    assert count({"A": [_vm("web", "h1")]}) == "1"
    assert count({"A": [_vm("web", "elsewhere")]}) == "0"
    assert count({"A": [_row("web", State="Powered On")]}) is None       # no Host column
    assert count({}) is None
    assert count({"B": [_vm("web", "h1")]}) is None


def test_a_machine_with_no_state_is_not_called_off():
    box = _index(estate_boxes.compose(_lists({"A": [_row("web")]})))["vm/A/web"]
    assert "off" not in box and "Power" not in dict(box["facts"])


def test_warnings_name_what_was_not_read_or_not_drawn(tmp_path):
    lists = {**_lists({"A": [_vm("web")]}, {"A": [_row("h1", Version="1.0.0", Model="Abacus 1")]}),
             "unreadable": ["vms B.csv is empty: it has no heading row"],
             "gaps": ["the host list hosts A.csv has no Model column"]}
    out = estate_boxes.compose(lists, _export(tmp_path, "stray", nodes=("n1",)), {
        "sites": {"A": "a", "Aa": "a"},
        "openshift": {"clusters": [{"prefix": "none-", "id": "none", "exprot": "stray"}]}})
    for text in ("Nothing in one vSphere list export is drawn: vms B.csv is empty",
                 "list export is drawn: the host list hosts A.csv has no Model column",
                 "site 'Aa', but no list",
                 "labelled 'stray' was read, but no declared cluster names it",
                 "none is not drawn: no machine's name starts with its prefix 'none-'",
                 "none declares 'exprot'", "1 host(s) give ESXi version '1.0.0'",
                 "1 host(s) give server model 'Abacus 1'"):
        assert any(text in w for w in out["warnings"]), text


# ── software and its dates ──

def _guest(name: str, decl: dict | None = None) -> dict:
    return estate_boxes.compose(_lists({"A": [_vm("web", **{"Guest OS": name})]}), None, decl)


def test_an_extension_on_offer_is_not_support_anyone_holds():
    rhel = _guest("Red Hat Enterprise Linux 8 (64-bit)")["software"]["rhel-8"]
    assert (rhel["eos"], rhel["eol"], rhel["extOffer"]) == ("2024-05-31", "2029-05-31", "2033-05-31")
    assert rhel["extOfferNote"] and "ext" not in rhel and "extNote" not in rhel
    windows = _guest("Microsoft Windows Server 2019 (64-bit)")["software"]["windows-server-2019"]
    assert (windows["eos"], windows["eol"]) == ("2024-01-09", "2029-01-09")
    for entry in (rhel, windows):
        assert set(entry) <= {"name", "version", "eos", "eol", "extOffer", "extOfferNote", "url",
                              "src", "note"}


def _line(*variants: dict) -> dict:
    return {"id": "thing-1", "variants": list(variants)}


def _phases(*phases: tuple[str, ...], after: str = "end-of-support", name: str = "v") -> dict:
    return {"name": name, "after": after, "phases": [
        dict(zip(("until", "band", "condition"), p, strict=False)) for p in phases]}


FULL, FIXES = ("2030-01-31", "supported"), ("2032-01-31", "security-only")


@pytest.mark.parametrize(("variants", "expected"), [
    ([_phases(FULL, FIXES)], {"eos": "2030-01-31", "eol": "2032-01-31"}),
    ([_phases(FULL)], {"eol": "2030-01-31"}),            # one phase: one date, not two
    ([_phases(FULL, (*FIXES, "paid plan"))],
     {"eol": "2030-01-31", "extOffer": "2032-01-31", "extOfferNote": "paid plan"}),
    ([_phases(FULL, (*FIXES, "plan one"), ("2033-01-31", "security-only", "plan two"))],
     {"eol": "2030-01-31", "extOffer": "2033-01-31",
      "extOfferNote": "plan one to 2032-01-31; then plan two to 2033-01-31"}),
    ([_phases(FULL, after="unknown")],
     {"eol": "2030-01-31", "note": "The source gives the end of security fixes as a minimum, so it "
                                   "may be later."}),
    ([_phases(FULL, name="first"), _phases(FIXES, name="second")],
     {"note": "No date is given: the sources read this release in more than one way (first; "
              "second)."})])
def test_each_shape_of_lifecycle_line_gives_its_own_dates(variants, expected):
    composer = estate_boxes._Composer({}, None, None)
    assert composer._line_entry(_line(*variants), "Thing") == {
        "name": "Thing", "version": "1", **expected}


def test_a_name_two_lines_match_cites_neither(monkeypatch):
    line = {"match": {"kind": "os", "names": ["Example OS"]}}
    monkeypatch.setattr(estate_boxes.lifecycle, "match_lines", lambda *_a: [
        {**_line(_phases(FULL)), **line}, {**_line(_phases(FIXES)), **line, "id": "thing-2"}])
    out = _guest("Microsoft Windows Server 2019 (64-bit)")   # which the guest table would settle
    assert "sw" not in _index(out)["vm/A/web"] and out["software"] == {}
    assert any("which no table grades" in w for w in out["warnings"])


def test_an_image_rule_replaces_what_the_tables_say(tmp_path):
    pods = (("shop", "kv-0", "Running", "alpha-1", "kv", "library/redis:7.2.77"),)
    reading = _export(tmp_path, nodes=("alpha-1",), pods=pods)
    lists, decl = _lists({"A": [_vm("alpha-1")]}), _cluster()
    ids = _index(estate_boxes.compose(lists, reading, decl))
    assert ids["ctr/alpha/shop/kv-0/main"]["sw"] == ["redis-7.2"]
    decl["openshift"]["image_software"] = [{"match": "redis", "sw": ["ours-kv", "ours-kit"]}]
    out = estate_boxes.compose(lists, reading, decl)
    assert _index(out)["ctr/alpha/shop/kv-0/main"]["sw"] == ["ours-kv", "ours-kit"]
    assert out["software"] == {}


def test_a_declared_model_id_is_the_callers_to_define():
    lists = _lists(hosts={"A": [_row("h1", Model="PowerEdge R650")]})
    out = estate_boxes.compose(lists, None, {"hosts": {"models": [{"match": "h1", "sw": "our-r650"}]}})
    host = _index(out)["host/h1"]
    assert (host["sw"], host["sub"], out["software"]) == (["our-r650"], "Dell PowerEdge R650", {})


def test_a_part_with_words_and_empty_fields_is_left_out():
    decl = {"subs": {"vm": ["ip {ip}", "{name} on {host}"]}}
    ids = _index(estate_boxes.compose(_lists({"A": [_vm("web")]}), None, decl))
    assert ids["vm/A/web"]["sub"] == "web on"       # one of its fields has a value, so it stays
