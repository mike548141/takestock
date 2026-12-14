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
    assert pods["nightly-31578600-pqrst"]["workload"] == "cronjob/nightly"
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


# ── which workload owns a pod ──

def _table(*rows: tuple[str, ...]) -> str:
    """Rows laid out as ``oc`` prints them: columns padded to the widest value, three spaces apart."""
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return "".join("   ".join(v.ljust(w) for v, w in zip(r, widths, strict=True)).rstrip() + "\n"
                   for r in rows)


def _owned(owner: str, workloads: list[tuple[str, str]], kind: str = "", pod: str = "") -> str:
    found = openshift_export.owner_workload(
        {"namespace": "shop", "name": pod or f"{owner}-x", "owner": owner, "owner_kind": kind},
        [{"kind": k, "name": n, "namespace": "shop"} for k, n in workloads])
    return f"{found['kind']}/{found['name']}" if found else ""


@pytest.mark.parametrize(("owner", "workload"), [
    ("web-6d4f8", ("deployment", "web")), ("web-5d59d67564", ("deployment", "web")),
    ("ledger-12", ("deploymentconfig", "ledger")), ("nightly-31578600", ("cronjob", "nightly")),
    ("nightly-1894716000", ("cronjob", "nightly")), ("store", ("statefulset", "store")),
    ("agent", ("daemonset", "agent"))])
def test_each_kind_owns_what_it_names(owner, workload):
    assert _owned(owner, [workload]) == "/".join(workload)


@pytest.mark.parametrize(("owner", "workload"), [
    ("catalogue-index", ("statefulset", "catalogue")),    # run by an operator
    ("web-migrate", ("deployment", "web")),               # a Job of its own
    ("orders-purge-31578600", ("deployment", "orders")),  # a cronjob the export does not list
    ("orders-31578600", ("deployment", "orders")),
    ("orders-31578600", ("deploymentconfig", "orders")),
    ("web-bff", ("deployment", "web")), ("web-1", ("statefulset", "web")),
    ("nightly-by-hand", ("cronjob", "nightly")), ("web", ("deployment", "web"))])
def test_an_owner_whose_name_only_extends_a_workloads_is_not_its_own(owner, workload):
    assert _owned(owner, [workload]) == ""


def test_the_owners_kind_must_agree_where_the_export_gives_it():
    both = [("statefulset", "store"), ("deployment", "web")]
    assert _owned("store", both, "StatefulSet") == "statefulset/store"
    assert _owned("store", both, "StoreCluster") == ""
    assert _owned("web-6d4f8", both, "ReplicaSet") == "deployment/web"
    assert _owned("web-6d4f8", both, "Job") == ""


def test_workloads_of_one_name_each_get_their_own_pods():
    same = [("deployment", "web"), ("deploymentconfig", "web"), ("statefulset", "web"),
            ("daemonset", "web"), ("cronjob", "web")]
    assert _owned("web-6d4f8", same) == "deployment/web"
    assert _owned("web-3", same) == "deploymentconfig/web"
    assert _owned("web-31578600", same) == "cronjob/web"
    assert _owned("web", same, pod="web-0") == "statefulset/web"
    assert _owned("web", same, pod="web-k2x9p") == "daemonset/web"
    assert _owned("web", same, pod="web-neither-one") == ""


def test_a_workload_listed_with_no_kind_is_matched_by_any_kinds_names(tmp_path):
    """``oc get deployment -A`` alone prints the name with no kind before it."""
    (tmp_path / "gamma-workloads.txt").write_text(
        _table(("NAMESPACE", "NAME", "READY"), ("shop", "web", "1/1")))
    (tmp_path / "gamma-pods.txt").write_text(_pods(("shop", "web-6d4f8-abcde", "web-6d4f8")))
    c = openshift_export.read_folder(tmp_path)["clusters"][0]
    assert [(w["kind"], w["name"], w["pods"]) for w in c["workloads"]] == [
        ("", "web", ["web-6d4f8-abcde"])]


def _pods(*rows: tuple[str, str, str]) -> str:
    return _table(("NAMESPACE", "POD", "STATUS", "NODE", "OWNER", "CONTAINERS", "IMAGES"),
                  *((ns, pod, "Running", "n1", owner, "main", "r.example.test/app:1")
                    for ns, pod, owner in rows))


# ── files that are not the plain table ──

PODS = _pods(("shop", "web-6d4f8-abcde", "web-6d4f8"), ("shop", "store-0", "store"))


def _read(tmp_path: Path, kind: str, data: str | bytes) -> dict:
    path = tmp_path / f"gamma-{kind}.txt"
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return openshift_export.read_cluster("gamma", {kind: path})


@pytest.mark.parametrize("data", [
    PODS.encode("utf-8-sig"), PODS.encode("utf-16"), PODS.encode("utf-16-le"),
    PODS.encode("utf-16-be"), PODS.replace("\n", "\r\n").encode(),
    b"Warning: that kind is deprecated\n" + PODS.encode(),
    b"W0115 10:15:00.000000   99 warnings.go:70] that kind is deprecated\n" + PODS.encode(),
    "\n".join("\t".join(line.split()) for line in PODS.splitlines()).encode()],
    ids=["utf-8 mark", "utf-16 mark", "utf-16-le", "utf-16-be", "crlf", "warning", "log line",
         "tabs"])
def test_the_ordinary_ways_a_saved_table_differs_are_read(tmp_path, data):
    c = _read(tmp_path, "pods", data)
    assert [(p["namespace"], p["name"], p["status"], p["owner"]) for p in c["pods"]] == [
        ("shop", "web-6d4f8-abcde", "Running", "web-6d4f8"), ("shop", "store-0", "Running", "store")]
    assert c["unread"] == []


def test_a_second_heading_starts_a_table_with_no_blank_line_before_it(tmp_path):
    c = _read(tmp_path, "workloads",
              _table(("NAMESPACE", "NAME", "READY", "IMAGES"),
                     ("shop", "deployment.apps/web", "1/1", "web:1.0"))
              + _table(("NAMESPACE", "NAME", "REVISION", "DESIRED", "CURRENT"),
                       ("a-longer-namespace", "deploymentconfig.apps/ledger", "3", "1", "1")))
    assert [(w["namespace"], w["kind"], w["name"], w["ready"]) for w in c["workloads"]] == [
        ("shop", "deployment", "web", "1/1"),
        ("a-longer-namespace", "deploymentconfig", "ledger", "1/1")]
    assert c["unread"] == []


def test_rows_printed_to_other_widths_are_read_cell_by_cell(tmp_path):
    wide = _pods(("a-much-longer-namespace", "store-0", "store")).splitlines()[1]
    c = _read(tmp_path, "pods", PODS + wide + "\nshop   half-a-row\n")
    assert [(p["namespace"], p["name"], p["owner"]) for p in c["pods"]][-1] == (
        "a-much-longer-namespace", "store-0", "store")
    assert len(c["pods"]) == 3
    [u] = c["unread"]
    assert (u["kind"], u["file"], u["whole"]) == ("pods", "gamma-pods.txt", False)
    assert u["why"].startswith("1 line(s) not read") and "'shop half-a-row'" in u["why"]


WORKLOADS = _table(("NAMESPACE", "NAME", "READY", "IMAGES"),
                   ("shop", "deployment.apps/web", "1/1", "web:1.0"))
OPERATORS = _table(("NAME", "AGE"), ("cert-tool.ns", "9d"))


@pytest.mark.parametrize(("kind", "table"), [
    ("pods", PODS), ("workloads", WORKLOADS), ("operators", OPERATORS),
    ("pods", "\n".join("\t".join(line.split()) for line in PODS.splitlines()) + "\n")],
    ids=["pods", "workloads", "operators", "tabs"])
@pytest.mark.parametrize("message", [
    "Error from server (Forbidden): cronjobs.batch is forbidden: User \"viewer\" cannot list them",
    "error: the server doesn't have a resource type \"x\"", "Unable to connect to the server: EOF"])
def test_an_error_printed_after_a_table_is_not_a_row_of_it(tmp_path, kind, table, message):
    """``oc`` prints the tables it could list, then its errors, so one can end the last table."""
    whole, c = _read(tmp_path, kind, table), _read(tmp_path, kind, table + message + "\n")
    assert c[kind] == whole[kind] and c["namespaces"] == whole["namespaces"]
    [u] = c["unread"]
    assert u["whole"] is False and u["why"].startswith("1 line(s) not read")
    assert message[:20] in u["why"]


def test_a_value_that_runs_into_the_next_column_is_not_cut_in_two(tmp_path):
    c = _read(tmp_path, "workloads", WORKLOADS + "a-longer-namespace deployment.apps/till   1/1\n")
    assert [w["name"] for w in c["workloads"]] == ["web"]
    assert "does not line up with its heading" in c["unread"][0]["why"]


@pytest.mark.parametrize("name", ["Web", "web_1", "-web", "web-", "a b"])
def test_a_name_no_cluster_could_hold_is_no_row(tmp_path, name):
    c = _read(tmp_path, "nodes", _table(("NAME", "STATUS", "ROLES"), ("n1", "Ready", "worker"),
                                        (name, "Ready", "worker")))
    assert [n["name"] for n in c["nodes"]] == ["n1"]
    assert any("has a NAME that Kubernetes would not allow" in u["why"] for u in c["unread"])


@pytest.mark.parametrize("namespace", ["a..b", "apps/shop"])
def test_a_namespace_is_one_name_and_not_a_kind_before_it(tmp_path, namespace):
    c = _read(tmp_path, "workloads", _table(("NAMESPACE", "NAME", "READY"),
                                            ("shop", "deployment.apps/web", "1/1"),
                                            (namespace, "deployment.apps/till", "1/1")))
    assert [w["name"] for w in c["workloads"]] == ["web"]
    assert any("has a NAMESPACE that Kubernetes" in u["why"] for u in c["unread"])


@pytest.mark.parametrize(("kind", "rows"), [
    ("routes", (("NAMESPACE", "NAME", "HOST"), ("namespace", "name", "name.example.test"),
                ("shop", "web", "web.example.test"))),
    ("operators", (("NAMESPACE", "NAME", "CHANNEL"), ("shop", "cat", "name"), ("shop", "dog", "stable"))),
    ("operators", (("NAME", "AGE"), ("name", "9d"), ("cert-tool.ns", "9d")))])
def test_a_row_that_holds_a_headings_words_is_a_row(tmp_path, kind, rows):
    c = _read(tmp_path, kind, _table(*rows))
    assert [tuple(r.values()) for r in c[kind]] == list(rows[1:])
    assert c["unread"] == []


@pytest.mark.parametrize(("kind", "data", "why"), [
    ("pods", "error: You must be logged in\n", "'error: You must be logged in'"),
    ("pods", _table(("NAME", "READY"), ("web-0", "1/1")), "a heading with NAMESPACE, POD, STATUS"),
    ("pods", "", "it holds no table"), ("pods", "No resources found\n", "it holds no table"),
    ("workloads", _table(("NAME", "READY"), ("deployment.apps/web", "1/1")),
     "a heading with NAMESPACE, NAME")])
def test_a_file_without_its_table_is_reported_and_gives_no_rows(tmp_path, kind, data, why):
    c = _read(tmp_path, kind, data)
    assert c[kind] == [] and c["namespaces"] == []
    [u] = c["unread"]
    assert u["whole"] is True and why in u["why"]
    assert kind in openshift_export.unread_kinds(c)


def test_a_kind_a_cluster_may_have_none_of_can_be_empty(tmp_path):
    c = _read(tmp_path, "routes", "No resources found\n")
    assert (c["routes"], c["unread"]) == ([], [])
    assert "routes" not in openshift_export.unread_kinds(c)
    assert len(_read(tmp_path, "operators", _table(("NAME", "AGE"), ("cert-tool.ns", "9d")))
               ["operators"]) == 1


def test_absent_columns_and_repeated_or_blank_rows_are_reported(tmp_path):
    c = _read(tmp_path, "pods", _table(("NAMESPACE", "POD", "STATUS", "NODE", "OWNER"),
                                       ("shop", "a", "Running", "n1", "<none>"),
                                       ("shop", "a", "Running", "n1", "<none>"),
                                       ("<none>", "b", "Running", "n1", "<none>")))
    assert [p["name"] for p in c["pods"]] == ["a"]
    [u] = c["unread"]
    assert "no column CONTAINERS, IMAGES" in u["why"]
    assert openshift_export.unread_columns(c, "pods") == {"CONTAINERS", "IMAGES"}
    assert openshift_export.unread_columns(c, "nodes") == set()
    assert "1 row(s) not read, repeating" in u["why"] and "with no NAMESPACE or no POD" in u["why"]


def test_a_node_table_without_a_node_that_pods_run_on_may_be_short(tmp_path):
    folder = _copy(tmp_path)
    path = folder / "alpha-nodes.txt"
    lines = path.read_text().splitlines(keepends=True)
    before = _alpha(openshift_export.read_folder(folder))
    used = {p["node"] for p in before["pods"]}
    path.write_text("".join(ln for ln in lines if ln.split()[0] != min(used - {""})))
    after = _alpha(openshift_export.read_folder(folder))
    assert len(after["nodes"]) == len(before["nodes"]) - 1
    new = [u for u in after["unread"] if u not in before["unread"]]
    assert [(u["file"], u["whole"]) for u in new] == [("alpha-nodes.txt", False)]
    assert "may be short: 1 node(s) that pods run on" in new[0]["why"]


@pytest.mark.parametrize(("kind", "column"), [
    (k, str(c)) for k, spec in openshift_export.READS.items() for c in (*spec.needed, *spec.optional)])
def test_a_renamed_column_is_said_for_every_kind_of_file(tmp_path, kind, column):
    spec = openshift_export.READS[kind]
    names = tuple(dict.fromkeys(str(c) for c in (*spec.needed, *spec.optional)))
    row = tuple(f"{n.lower()}-1" for n in names)
    assert _read(tmp_path, kind, _table(names, row))["unread"] == []
    [u] = _read(tmp_path, kind, _table(tuple("X" + n if n == column else n for n in names), row))[
        "unread"]
    assert column in u["why"]


def test_the_cluster_file_gives_its_url_past_a_warning(tmp_path):
    table = _table(("NAME", "VERSION", "STATUS"), ("version", "4.16.9", "Cluster  version is 4.16.9"))
    c = _read(tmp_path, "cluster", "Warning: old client\nhttps://api.gamma.example.test\n" + table)
    assert (c["api"], c["version"], c["unread"]) == ("https://api.gamma.example.test", "4.16.9", [])
    assert _read(tmp_path, "cluster", "error: no route to host\n")["api"] == ""


def test_a_file_not_read_in_full_is_a_gap_of_its_own(tmp_path):
    folder = _copy(tmp_path)
    (folder / "alpha-pods.txt").write_text("error: You must be logged in\n")
    gaps = [str(g) for g in openshift_export.read(_ctx(folder)).gaps]
    assert any("could not be read in full" in g and "alpha-pods.txt" in g for g in gaps)


# ── images ──

@pytest.mark.parametrize(("tag", "version"), [
    ("16.4", "16.4"), ("v16.4", "16.4"), ("16.4-alpine", "16.4"), ("16.4_2", "16.4"),
    ("16.4+build", "16.4"), ("16e4f2a", ""), ("16.4rc1", ""), ("release-16", ""), ("latest", "")])
def test_a_tags_version_stops_at_the_tags_end_or_a_separator(tag, version):
    found = openshift_export.image_product(config.load_container_images(), "library/postgres", tag)
    assert found["version"] == version


def test_a_pod_counts_once_for_an_image_several_of_its_containers_run(tmp_path):
    (tmp_path / "gamma-pods.txt").write_text(_table(
        ("NAMESPACE", "POD", "STATUS", "NODE", "OWNER", "CONTAINERS", "IMAGES"),
        ("cache", "kv-0", "Running", "n1", "kv", "a,b,c", "redis:7.2.77,r.test/x:1,redis:7.2.77")))
    reading = openshift_export.read_folder(tmp_path)
    assert [(i["image"], i["pods"]) for i in openshift_export.register(reading)["images"]] == [
        ("redis:7.2.77", 1), ("r.test/x:1", 1)]
    [row] = [a for a in openshift_export.read(_ctx(tmp_path)).records if "redis" in a.name]
    assert (row.hosts_count, row.extra["pods"]) == (1, "1")
