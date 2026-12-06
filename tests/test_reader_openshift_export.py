"""The OpenShift command-line export reader in takestock's readers library.

The fixtures in ``fixtures/openshift_export/`` are written by hand in the
fixed-width layout ``oc get`` prints (columns padded to the widest value,
three spaces apart, ``<none>`` for an empty value), for two invented clusters.
``alpha`` has every file: deployments (one whose name begins another's), a
deploymentconfig with pods of two revisions, a statefulset, a daemonset and a
cronjob; a pod with two containers, its running digests in container-name
order beside a ``STATUSNAMES`` column, as the kubelet lists them; a pod no
workload owns in a namespace with workloads, and one in a namespace with
none. ``beta`` has only its
cluster, node, workload and pod files. Every name, registry and address is
synthetic.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from takestock import config, coverage, plugin_kinds
from takestock.plugins import Context, StepResult
from takestock.policy import Policy
from takestock.readers import library, openshift_export

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "openshift_export"
EXPORTED = datetime(2030, 1, 15, 12, 0, tzinfo=UTC)


def _copy(tmp_path: Path) -> Path:
    folder = tmp_path / "oc"
    shutil.copytree(FIXTURES, folder)
    for p in folder.iterdir():
        os.utime(p, (EXPORTED.timestamp(), EXPORTED.timestamp()))
    return folder


def _ctx(path: Path | None, settings: dict | None = None) -> Context:
    return Context(plugin=openshift_export.PLUGIN, target={}, settings=settings or {}, input=path,
                   ref_time=datetime(2030, 2, 1, tzinfo=UTC), raw_dir=Path("."),
                   policy=Policy(config.load_baseline()), baseline={}, dictionary={},
                   port_table={}, collected_on="2030-02-01")


@pytest.fixture()
def reading(tmp_path) -> dict:
    return openshift_export.read_folder(_copy(tmp_path))


@pytest.fixture()
def result(tmp_path) -> StepResult:
    return openshift_export.read(_ctx(_copy(tmp_path)))


def _alpha(reading: dict) -> dict:
    return next(c for c in reading["clusters"] if c["cluster"] == "alpha")


def test_columns_are_cut_at_the_heading():
    text = ("NAMESPACE   NAME   TRIGGERED BY      AGE\n"
            "ns-a        one    config,image(x)   2d\n"
            "ns-b        two    <none>            3d\n")
    assert openshift_export.table(text) == [
        {"NAMESPACE": "ns-a", "NAME": "one", "TRIGGERED BY": "config,image(x)", "AGE": "2d"},
        {"NAMESPACE": "ns-b", "NAME": "two", "TRIGGERED BY": "", "AGE": "3d"}]


def test_image_references_are_split():
    split = openshift_export.split_image
    assert split("registry.example.test/team/web:1.4@sha256:ab") == {
        "image": "registry.example.test/team/web:1.4@sha256:ab", "registry": "registry.example.test",
        "repository": "team/web", "tag": "1.4", "digest": "sha256:ab"}
    assert split("localhost:99/web") == {"image": "localhost:99/web", "registry": "localhost:99",
                                          "repository": "web", "tag": "", "digest": ""}
    assert split("grafana/grafana:11.3.77")["registry"] == ""
    assert split("postgres")["repository"] == "postgres"


def test_the_clusters_are_named_by_their_files(reading):
    assert reading["date"] == "2030-01-15"
    assert [c["cluster"] for c in reading["clusters"]] == ["alpha", "beta"]
    alpha = _alpha(reading)
    assert (alpha["api"], alpha["version"], alpha["missing"]) == (
        "https://api.alpha.example.test", "4.16.9", [])
    beta = reading["clusters"][1]
    assert beta["missing"] == ["node-sizes", "routes", "services", "operators"]
    assert beta["version"] == "4.12.40"


def test_nodes_carry_sizes_roles_and_image(reading):
    cp = _alpha(reading)["nodes"][0]
    assert cp == {"name": "alpha-cp-01", "status": "Ready", "roles": ["control-plane", "master"],
                  "kubelet": "v1.29.7", "internal_ip": "192.0.2.11",
                  "os_image": "Red Hat Enterprise Linux CoreOS 9.4", "kernel": "5.14.77-1.el9.x86_64",
                  "runtime": "cri-o://1.29.7", "cpu": "8", "memory": "32Gi", "os": "linux"}


def test_namespaces_are_the_union_of_workloads_and_pods(reading):
    alpha = _alpha(reading)
    assert alpha["namespaces"] == ["legacy", "monitoring", "openshift-cert-manager", "ops-agents",
                                   "scratch", "shop-data", "shop-web"]
    assert "scratch" not in {w["namespace"] for w in alpha["workloads"]}
    assert alpha["unowned"] == {"scratch": ["debug-pod"], "shop-web": ["oneoff-x1"]}


def test_workloads_of_every_kind(reading):
    got = {(w["kind"], w["name"]): w for w in _alpha(reading)["workloads"]}
    assert set(got) == {("deployment", "web"), ("deployment", "web-api"),
                        ("deployment", "grafana"), ("deployment", "cert-manager"),
                        ("deploymentconfig", "ledger"), ("statefulset", "db"),
                        ("daemonset", "agent"), ("cronjob", "nightly")}
    assert got["deployment", "web"]["images"] == ["registry.example.test/shop/web:1.4",
                                                  "registry.example.test/shop/proxy:2.1"]
    assert got["daemonset", "agent"]["ready"] == "2/2"
    assert got["deploymentconfig", "ledger"]["ready"] == "1/1"
    assert got["cronjob", "nightly"]["schedule"] == "0 2 * * *"


def test_pods_go_to_the_longest_matching_workload(reading):
    pods = {p["name"]: p for p in _alpha(reading)["pods"]}
    assert pods["web-6d4f8-abcde"]["workload"] == "deployment/web"
    assert pods["web-api-5c7b9-klmno"]["workload"] == "deployment/web-api"
    assert pods["nightly-a1b2c-pqrst"]["workload"] == "cronjob/nightly"
    assert pods["ledger-3-uvwxy"]["workload"] == "deploymentconfig/ledger"
    assert pods["db-0"]["workload"] == "statefulset/db"
    assert pods["oneoff-x1"]["workload"] == ""
    two = pods["web-6d4f8-abcde"]["containers"]
    assert [(c["name"], c["repository"], c["tag"]) for c in two] == [
        ("web", "shop/web", "1.4"), ("proxy", "shop/proxy", "2.1")]
    assert two[0]["digest"] == "sha256:" + "a" * 64
    assert two[1]["digest"] == "sha256:" + "b" * 64
    assert pods["web-6d4f8-abcde"]["digests"] == []


def test_running_digests_pair_by_name_never_by_position():
    """The statuses list containers by name, so spec order and status order differ."""
    names, images = ["web", "proxy"], ["r.example.test/web:1", "r.example.test/proxy:2"]
    digests = ["r.example.test/proxy@sha256:bb", "r.example.test/web@sha256:aa"]
    assert openshift_export.pair_digests(names, images, digests, ["proxy", "web"]) == (
        ["r.example.test/web@sha256:aa", "r.example.test/proxy@sha256:bb"], [])
    # a container with no status yet leaves no entry: the other still pairs by name
    assert openshift_export.pair_digests(names, images, digests[:1], ["proxy"]) == (
        ["", "r.example.test/proxy@sha256:bb"], [])
    # no status names and two containers: nothing is guessed, the pod keeps both
    assert openshift_export.pair_digests(names, images, digests, []) == (["", ""], digests)
    # one container: its one digest is its own
    assert openshift_export.pair_digests(["web"], images[:1], digests[1:], []) == (
        ["r.example.test/web@sha256:aa"], [])


def test_a_pods_file_without_status_names_keeps_a_multi_container_pods_digests(tmp_path):
    rows = ["NAMESPACE   POD     STATUS    NODE   OWNER    CONTAINERS   IMAGES"
            "                                     DIGESTS",
            "shop        web-1   Running   n1     web-1a   web,proxy    "
            "r.example.test/web:1,r.example.test/proxy:2   "
            "r.example.test/proxy@sha256:bb,r.example.test/web@sha256:aa",
            "shop        db-0    Running   n1     db       db           "
            "r.example.test/db:3                           r.example.test/db@sha256:cc"]
    (tmp_path / "gamma-pods.txt").write_text("\n".join(rows) + "\n")
    pods = {p["name"]: p for p in openshift_export.read_cluster(
        "gamma", {"pods": tmp_path / "gamma-pods.txt"})["pods"]}
    assert [c["digest"] for c in pods["web-1"]["containers"]] == ["", ""]
    assert pods["web-1"]["digests"] == ["sha256:bb", "sha256:aa"]
    assert [c["digest"] for c in pods["db-0"]["containers"]] == ["sha256:cc"]
    assert pods["db-0"]["digests"] == []


def test_a_deploymentconfig_takes_its_image_from_the_current_revision(reading):
    ledger = next(w for w in _alpha(reading)["workloads"] if w["name"] == "ledger")
    assert ledger["images"] == ["registry.example.test/legacy/ledger@sha256:" + "f" * 64]
    assert ledger["images_from"] == "running pods of the current revision"
    assert sorted(ledger["pods"]) == ["ledger-2-old", "ledger-3-uvwxy"]


def test_routes_services_and_operators_are_rows(reading):
    alpha = _alpha(reading)
    assert alpha["routes"][0]["HOST/PORT"] == "shop.apps.alpha.example.test"
    assert [s["NAME"] for s in alpha["services"]] == ["web", "db"]
    assert alpha["operators"][0]["PACKAGE"] == "cert-manager"


def test_the_register_has_a_row_per_cluster_workload_and_image(reading):
    reg = openshift_export.register(reading)
    assert [c["cluster"] for c in reg["clusters"]] == ["alpha", "beta"]
    assert reg["clusters"][0]["running_pods"] == 12
    assert len(reg["workloads"]) == 10
    assert all(w["cluster"] in {"alpha", "beta"} for w in reg["workloads"])
    shell = [i for i in reg["images"] if i["repository"] == "tools/shell"]
    assert shell == [{"cluster": "alpha", "image": "registry.example.test/tools/shell:latest",
                      "registry": "registry.example.test", "repository": "tools/shell",
                      "tag": "latest", "digest": "sha256:" + "e" * 64, "pods": 2,
                      "namespaces": "scratch shop-web"}]


def test_the_image_table_names_products():
    images = config.load_container_images()
    assert openshift_export.image_product(images, "jetstack/cert-manager-controller", "v1.14.4") == {
        "product": "cert-manager", "kind": "application", "version": "1.14.4", "note": ""}
    assert openshift_export.image_product(images, "rhel9/postgresql-15", "1-54")["version"] == "15"
    assert openshift_export.image_product(images, "ubi8/ubi-minimal", "8.10")["version"] == "8"
    assert openshift_export.image_product(images, "shop/web", "1.4") == {}


def test_the_reader_rows(result):
    names = [a.name for a in result.records]
    assert names == [
        "OpenShift cluster alpha", "OpenShift cluster beta",
        "Container image grafana/grafana:11.3.77",
        "Container image jetstack/cert-manager-controller:v1.14.4",
        "Container image keycloak/keycloak:22.0.5", "Container image postgres:15.6-alpine",
        "Container image redis:7.2.77", "OpenShift exports scope"]
    for a in result.records:
        assert (a.source, a.source_class, a.collected_at) == ("openshift_export", "private",
                                                             "2030-01-15")
        assert plugin_kinds.check_asset("general", a) == []
    rows = {a.name: a for a in result.records}
    alpha = rows["OpenShift cluster alpha"]
    assert alpha.extra["lifecycle_line"] == "openshift-4.16"
    assert alpha.extra["vendor_support_band"] == "end-of-support"
    assert alpha.flags == ["openshift-nodes:4"]
    pg = rows["Container image postgres:15.6-alpine"]
    assert (pg.extra["lifecycle_line"], pg.extra["vendor_support_band"]) == ("postgresql-15",
                                                                             "end-of-support")
    keycloak = rows["Container image keycloak/keycloak:22.0.5"]
    assert keycloak.extra["lifecycle_line"] == ""
    assert "no lifecycle line matches this name exactly" in keycloak.notes
    scope = rows["OpenShift exports scope"]
    assert scope.flags == ["scope-openshift-export"]
    assert scope.extra["clusters"] == "2" and scope.hosts_count == 5


def test_missing_files_are_a_gap(result):
    [gap] = result.gaps
    assert str(gap).startswith("OpenShift exports not supplied, by cluster: beta: node-sizes")
    assert coverage.kind_of(gap) == coverage.NOT_COLLECTED


def test_no_input_writes_nothing(tmp_path):
    assert openshift_export.read(_ctx(None)).records == []
    assert openshift_export.read(_ctx(tmp_path)).records == []


def test_a_lifecycle_table_that_cannot_be_read_is_a_gap(tmp_path):
    out = openshift_export.read(_ctx(_copy(tmp_path), {"lifecycle": str(tmp_path / "none.yaml")}))
    assert any("lifecycle table named in the openshift_export settings" in str(g) for g in out.gaps)


def test_it_is_in_the_library():
    assert library()["openshift_export"] is openshift_export.PLUGIN


def test_main_prints_the_reading(tmp_path, capsys):
    assert openshift_export.main([str(_copy(tmp_path))]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert [c["cluster"] for c in printed["clusters"]] == ["alpha", "beta"]
    assert openshift_export.main([]) == 2


def test_a_deploymentconfig_reads_only_its_own_namespaces_pods(tmp_path):
    """Two namespaces each run a deploymentconfig and a pod of the same names."""
    (tmp_path / "delta-workloads.txt").write_text(
        "NAMESPACE   NAME                                        REVISION   DESIRED   CURRENT\n"
        "blue        deploymentconfig.apps.openshift.io/ledger   2          1         1\n"
        "green       deploymentconfig.apps.openshift.io/ledger   2          1         1\n")
    (tmp_path / "delta-pods.txt").write_text(
        "NAMESPACE   POD            STATUS    NODE   OWNER      CONTAINERS   IMAGES\n"
        "blue        ledger-2-abc   Running   n1     ledger-2   ledger       r.example.test/ledger:1\n"
        "green       ledger-2-abc   Running   n1     ledger-2   ledger       r.example.test/ledger:2\n")
    c = openshift_export.read_cluster("delta", {k: tmp_path / f"delta-{k}.txt"
                                                for k in ("workloads", "pods")})
    images = {w["namespace"]: w["images"] for w in c["workloads"]}
    assert images == {"blue": ["r.example.test/ledger:1"], "green": ["r.example.test/ledger:2"]}
    assert [w.get("age") for w in c["workloads"]] == ["", ""]
