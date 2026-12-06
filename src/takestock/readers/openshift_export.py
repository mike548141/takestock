"""OpenShift command-line exports: clusters, nodes, workloads, pods and the images they run.

**The input** is a folder of plain-text files saved from ``oc get``, one set
per cluster, each named ``<cluster>-<kind>.txt``. The cluster label is the
part of the file name before the kind, never anything inside the files. The
kinds, and the command each holds the output of:

=====================  =====================================================
``<c>-cluster.txt``    the API server's URL on the first line, then
                       ``oc get clusterversion``
``<c>-nodes.txt``      ``oc get nodes -o wide``
``<c>-node-sizes.txt`` ``oc get nodes -o custom-columns=NAME:...,CPU:...,
                       MEMORY:...,OS:...`` (capacity CPU, memory and OS)
``<c>-pods.txt``       ``oc get pods -A -o custom-columns=NAMESPACE:...,
                       POD:...,STATUS:...,NODE:...,OWNER:...,CONTAINERS:...,
                       IMAGES:...,DIGESTS:...[,STATUSNAMES:...]``; the
                       last ones are comma-joined lists (see *Digests*)
``<c>-workloads.txt``  ``oc get deployment,deploymentconfig,statefulset,
                       daemonset,cronjob -A -o wide``: one table per kind,
                       separated by blank lines, ``NAME`` written
                       ``<kind>.<group>/<name>``
``<c>-routes.txt``     ``oc get route -A``
``<c>-services.txt``   ``oc get svc -A``
``<c>-operators.txt``  ``oc get subscriptions -A``
=====================  =====================================================

``oc`` prints fixed-width tables. A heading is read as columns, a run of
words separated by single spaces being one column and two or more spaces
separating columns, and each row is cut at the columns' starting positions.
A kind with no file is reported as a gap, never as an error. Nothing here
contacts a cluster.

**The reading** (:func:`read_folder`), per cluster: the API URL and version;
the nodes, with their sizes, roles and OS image; the namespaces (every
namespace a workload *or* a pod is in); the workloads, with kind, namespace,
readiness and images; the pods, each matched to the workload that owns it;
the containers, with each image reference split into registry, repository,
tag and digest; and the routes, services and operator subscriptions as rows.

**Matching pods to workloads.** A pod's owner (``OWNER``, the first owner
reference: a ReplicaSet, a ReplicationController, a Job or the workload
itself) belongs to a workload in the same namespace when it equals the
workload's name or starts with ``<name>-``; the longest such name wins, so
``web-api-7d9f`` goes to ``web-api`` rather than ``web``. A pod no workload
owns is kept under its namespace. A deploymentconfig's table names no image,
so its images are read from the running pods of its current revision (owner
``<name>-<REVISION>``).

**Digests.** ``CONTAINERS`` and ``IMAGES`` follow the pod spec's container
order; ``DIGESTS`` (``.status.containerStatuses[*].imageID``) follows the
container statuses, which the kubelet lists by container name, and a
container with no status yet has no entry, so the two lists cannot be paired
by position. A running digest is given to a container by name, through the
optional ``STATUSNAMES`` column (``.status.containerStatuses[*].name``), or
when the pod has exactly one container; any other digest is kept with the
pod, unpaired (``digests``), never guessed onto a container.

**Rows** (all ``n/a``):

* per cluster, its **OpenShift version** with the vendor's support status
  (``openshift-nodes:<n>``);
* per distinct **container image** in use by a *running* pod whose
  repository the image table (``data/container-images.yaml``) names, the
  product and version inside and its support status
  (``container-image-census:<running pods>``); an image only stopped,
  finished or pending pods use gets no row;
* one **scope** row (``scope-openshift-export``).

**Support status** is looked up in a software lifecycle table in the format
of ``data/software-lifecycle.yaml`` (the bundled table unless ``settings``
names another with ``lifecycle:``), by product and version, exact matches
only, on the export's date, as the ``vsphere_lists`` reader does.

**Dates.** The exports carry no date, so every row is dated by the oldest
file's modification date.

**Cannot see.** Anything not in the exports: what runs inside a container,
image contents and their vulnerabilities, network policy, secrets, and
clusters no file was saved for.

``python3 -m takestock.readers.openshift_export <folder>`` prints the reading
as JSON.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from .. import config, coverage, roles
from ..model import CryptoAsset, register_informational_prefixes
from ..plugins import Context, Plugin, StepResult
from ..util import file_mtime_date
from .vsphere_lists import support, support_sentence

#: The plug-in's name, and so the ``source`` of every row it writes.
NAME = "openshift_export"

#: The kinds of file read for each cluster, in the order they are listed.
KINDS = ("cluster", "nodes", "node-sizes", "pods", "workloads", "routes", "services", "operators")

#: The product name the lifecycle table knows OpenShift by.
OPENSHIFT_PRODUCT = "Red Hat OpenShift Container Platform"

NODES_FLAG = "openshift-nodes:"
IMAGE_FLAG = "container-image-census:"
SCOPE_FLAG = "scope-openshift-export"

register_informational_prefixes(NODES_FLAG, IMAGE_FLAG, SCOPE_FLAG)

#: How ``oc`` writes an empty value.
NONE_VALUES = frozenset({"", "<none>", "<unknown>"})

_COLUMN = re.compile(r"\S+(?: \S+)*")
_TAG_VERSION = re.compile(r"v?(\d+(?:\.\d+)*)")
_FILE = re.compile(r"^(?P<cluster>.+)-(?P<kind>" + "|".join(
    sorted((re.escape(k) for k in KINDS), key=len, reverse=True)) + r")\.txt$")

Row = dict[str, str]


# ── fixed-width tables ──

def columns(header: str) -> list[tuple[str, int]]:
    """The columns of a heading line: (name, starting position) for each run of single-spaced words."""
    return [(m.group(0), m.start()) for m in _COLUMN.finditer(header.rstrip())]


def split_row(line: str, cols: list[tuple[str, int]]) -> Row:
    """One row cut at the columns' starting positions, keyed by the column name in upper case."""
    out: Row = {}
    for i, (name, start) in enumerate(cols):
        end = cols[i + 1][1] if i + 1 < len(cols) else None
        value = line[start:end].strip() if end is not None else line[start:].strip()
        out[name.upper()] = "" if value in NONE_VALUES else value
    return out


def tables(text: str) -> list[list[Row]]:
    """Every table in ``text``: blocks separated by blank lines, each led by its own heading."""
    out: list[list[Row]] = []
    block: list[str] = []
    for line in [*text.splitlines(), ""]:
        if line.strip():
            block.append(line.rstrip("\n"))
            continue
        if block:
            cols = columns(block[0])
            out.append([split_row(row, cols) for row in block[1:]])
            block = []
    return out


def table(text: str) -> list[Row]:
    """The rows of every table in ``text``, one after another."""
    return [r for t in tables(text) for r in t]


def _list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",")] if value else []


# ── image references ──

def split_image(ref: str) -> dict[str, str]:
    """An image reference split into ``registry``, ``repository``, ``tag`` and ``digest``.

    The registry is the first path part when it holds a dot or a colon or is
    ``localhost`` and more parts follow; otherwise it is blank (the runtime's
    default registry). A reference with neither tag nor digest has a blank tag.
    """
    ref = ref.strip()
    rest, _, digest = ref.partition("@")
    registry = ""
    first, sep, remainder = rest.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, rest = first, remainder
    repository, tag = rest, ""
    if ":" in rest.rsplit("/", 1)[-1]:
        repository, _, tag = rest.rpartition(":")
    return {"image": ref, "registry": registry, "repository": repository, "tag": tag,
            "digest": digest}


def _digest_of(image_id: str) -> str:
    """The digest in a running image id (``<repository>@sha256:...``, or the bare digest)."""
    return image_id.partition("@")[2] or image_id


def pair_digests(names: list[str], images: list[str], digests: list[str],
                 status_names: list[str]) -> tuple[list[str], list[str]]:
    """Each container's running image id, in spec order, and the ids left unpaired.

    ``DIGESTS`` comes from the pod's container statuses, which the kubelet lists
    by container *name*, not in the spec order ``CONTAINERS`` and ``IMAGES``
    follow, and a container with no status yet leaves no entry at all. So an id
    is paired with a container only by name, through ``STATUSNAMES`` (the
    statuses' own names) when the export has it, or when the pod has exactly one
    container. Otherwise every id stays with the pod, unpaired, rather than be
    pinned on a container it may not belong to.
    """
    paired = [""] * len(images)
    if status_names and len(status_names) == len(digests):
        by_name = dict(zip(status_names, digests, strict=True))
        for i in range(len(images)):
            name = names[i] if i < len(names) else ""
            paired[i] = by_name.pop(name, "") if name else ""
        return paired, list(by_name.values())
    if len(images) == 1 and len(digests) == 1:
        return digests[:], []
    return paired, digests[:]


def image_product(images: dict, repository: str, tag: str) -> dict:
    """The product and version an image table (``data/container-images.yaml``) reads from an image.

    Returns ``{}`` when no entry matches; otherwise ``product``, ``kind``,
    ``version`` (blank when the tag or repository names none) and ``note``.
    """
    for entry in (images or {}).get("images") or []:
        m = re.search(str(entry.get("match") or "(?!)"), repository)
        if not m:
            continue
        version = ""
        if str(entry.get("version") or "tag") == "repository":
            version = (m.groupdict().get("version") or "") if m.groupdict() else ""
        else:
            v = _TAG_VERSION.match(tag)
            version = v.group(1) if v else ""
        return {"product": str(entry.get("product") or ""), "kind": str(entry.get("kind") or
                                                                         "application"),
                "version": version, "note": str(entry.get("note") or "")}
    return {}


# ── one cluster ──

def _kind_of(name: str) -> tuple[str, str]:
    """(kind, name) from ``deployment.apps/web``."""
    prefix, _, short = name.partition("/")
    return prefix.split(".", 1)[0].casefold(), short or prefix


def _ready(kind: str, r: Row) -> str:
    if "/" in r.get("READY", ""):
        return r["READY"]
    if kind == "daemonset":
        return f"{r.get('READY', '')}/{r.get('DESIRED', '')}"
    if kind == "deploymentconfig":
        return f"{r.get('CURRENT', '')}/{r.get('DESIRED', '')}"
    if kind == "cronjob":
        return f"{r.get('ACTIVE', '') or '0'} active"
    return r.get("READY", "")


def owner_workload(pod: dict, workloads: list[dict]) -> dict | None:
    """The workload that owns ``pod``: same namespace, owner equal to its name or
    starting ``<name>-``; the longest name wins."""
    owner = pod.get("owner") or ""
    best = None
    for w in workloads:
        if w["namespace"] != pod.get("namespace"):
            continue
        if owner == w["name"] or owner.startswith(w["name"] + "-"):
            if best is None or len(w["name"]) > len(best["name"]):
                best = w
    return best


def read_cluster(label: str, files: dict[str, Path]) -> dict:
    """The reading of one cluster's files (``{kind: path}``); a missing kind is listed in ``missing``."""
    text = {k: p.read_text(encoding="utf-8", errors="replace") for k, p in files.items()}
    out: dict = {"cluster": label, "api": "", "version": "", "files": sorted(p.name for p in
                                                                                files.values()),
                 "missing": [k for k in KINDS if k not in files]}
    if "cluster" in text:
        lines = text["cluster"].splitlines()
        out["api"] = lines[0].strip() if lines else ""
        rows = table("\n".join(lines[1:]))
        out["version"] = next((r.get("VERSION", "") for r in rows if r.get("VERSION")), "")

    sizes = {r.get("NAME", ""): r for r in table(text.get("node-sizes", ""))}
    nodes = []
    for r in table(text.get("nodes", "")):
        size = sizes.get(r.get("NAME", ""), {})
        nodes.append({"name": r.get("NAME", ""), "status": r.get("STATUS", ""),
                      "roles": _list(r.get("ROLES", "")), "kubelet": r.get("VERSION", ""),
                      "internal_ip": r.get("INTERNAL-IP", ""), "os_image": r.get("OS-IMAGE", ""),
                      "kernel": r.get("KERNEL-VERSION", ""),
                      "runtime": r.get("CONTAINER-RUNTIME", ""), "cpu": size.get("CPU", ""),
                      "memory": size.get("MEMORY", ""), "os": size.get("OS", "")})
    out["nodes"] = nodes

    workloads = []
    for t in tables(text.get("workloads", "")):
        for r in t:
            kind, name = _kind_of(r.get("NAME", ""))
            if not name:
                continue
            workloads.append({"kind": kind, "name": name, "namespace": r.get("NAMESPACE", ""),
                              "ready": _ready(kind, r), "revision": r.get("REVISION", ""),
                              "age": r.get("AGE", ""),
                              "schedule": r.get("SCHEDULE", ""),
                              "containers": _list(r.get("CONTAINERS", "")),
                              "images": _list(r.get("IMAGES", "")), "pods": []})

    pods = []
    for r in table(text.get("pods", "")):
        names, images, digests, status_names = (
            _list(r.get(k, "")) for k in ("CONTAINERS", "IMAGES", "DIGESTS", "STATUSNAMES"))
        paired, unpaired = pair_digests(names, images, digests, status_names)
        containers = []
        for i, image in enumerate(images):
            parts = split_image(image)
            name = names[i] if i < len(names) else ""
            running = paired[i]
            if running and not parts["digest"]:
                parts["digest"] = _digest_of(running)
            containers.append({"name": name, **parts})
        pod: dict[str, Any] = {"namespace": r.get("NAMESPACE", ""), "name": r.get("POD", ""),
               "status": r.get("STATUS", ""), "node": r.get("NODE", ""),
               "owner": r.get("OWNER", ""), "workload": "", "containers": containers,
               "digests": [_digest_of(d) for d in unpaired]}
        owner = owner_workload(pod, workloads)
        if owner is not None:
            pod["workload"] = f"{owner['kind']}/{owner['name']}"
            owner["pods"].append(pod["name"])
        pods.append(pod)
    by_name = {(p["namespace"], p["name"]): p for p in pods}
    for w in workloads:
        if w["kind"] == "deploymentconfig" and not w["images"] and w["revision"]:
            current = f"{w['name']}-{w['revision']}"
            seen: list[str] = []
            for p in (by_name[(w["namespace"], n)] for n in w["pods"]):
                if p["owner"] == current and p["status"] == "Running":
                    seen += [c["image"] for c in p["containers"] if c["image"] not in seen]
            w["images"] = seen
            w["images_from"] = "running pods of the current revision" if seen else ""
    out["workloads"] = workloads
    out["pods"] = pods
    out["namespaces"] = sorted({w["namespace"] for w in workloads} | {p["namespace"] for p in pods}
                               - {""})
    out["unowned"] = {ns: [p["name"] for p in pods if p["namespace"] == ns and not p["workload"]]
                      for ns in out["namespaces"]}
    out["unowned"] = {k: v for k, v in out["unowned"].items() if v}
    for kind in ("routes", "services", "operators"):
        out[kind] = table(text.get(kind, ""))
    return out


def cluster_files(folder: Path | None) -> dict[str, dict[str, Path]]:
    """The export files in ``folder`` by cluster label, then kind."""
    out: dict[str, dict[str, Path]] = {}
    if folder is None or not folder.is_dir():
        return out
    for p in sorted(folder.iterdir()):
        m = _FILE.match(p.name)
        if p.is_file() and m:
            out.setdefault(m.group("cluster"), {})[m.group("kind")] = p
    return out


def read_folder(folder: Path | None) -> dict:
    """The reading of every cluster's exports in ``folder``, as plain dicts.

    ``{"date": oldest file date or "", "clusters": [cluster reading, ...]}``;
    each cluster reading is :func:`read_cluster`'s.
    """
    found = cluster_files(folder)
    dates = sorted({d for files in found.values() for d in (file_mtime_date(p)
                                                            for p in files.values()) if d})
    return {"date": dates[0] if dates else "",
            "clusters": [read_cluster(label, files) for label, files in sorted(found.items())]}


def register(reading: dict) -> dict[str, list[dict]]:
    """One row per cluster, per workload and per distinct image, each naming its cluster."""
    clusters, workloads, images = [], [], []
    for c in reading.get("clusters") or []:
        label = c["cluster"]
        running = [p for p in c["pods"] if p["status"] == "Running"]
        clusters.append({"cluster": label, "api": c["api"], "version": c["version"],
                         "nodes": len(c["nodes"]), "namespaces": len(c["namespaces"]),
                         "workloads": len(c["workloads"]), "pods": len(c["pods"]),
                         "running_pods": len(running)})
        for w in c["workloads"]:
            workloads.append({"cluster": label, "namespace": w["namespace"], "kind": w["kind"],
                              "name": w["name"], "ready": w["ready"],
                              "images": " ".join(w["images"]), "pods": len(w["pods"])})
        seen: dict[str, dict] = {}
        for p in c["pods"]:
            for ctr in p["containers"]:
                row = seen.setdefault(ctr["image"], {
                    "cluster": label, "image": ctr["image"], "registry": ctr["registry"],
                    "repository": ctr["repository"], "tag": ctr["tag"], "digest": ctr["digest"],
                    "pods": 0, "namespaces": set()})
                row["pods"] += 1
                row["namespaces"].add(p["namespace"])
        for row in seen.values():
            images.append({**row, "namespaces": " ".join(sorted(row["namespaces"]))})
    return {"clusters": clusters, "workloads": workloads, "images": images}


# ── the step ──

def _lifecycle_table(ctx: Context) -> tuple[dict, coverage.Gap | None]:
    named = (ctx.settings or {}).get("lifecycle")
    if not named:
        return config.load_software_lifecycle() or {}, None
    path = ctx.inbox_path(str(named))
    try:
        return config.load_yaml_strict(path), None
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return {}, coverage.gap(
            coverage.NOT_COLLECTED,
            f"the lifecycle table named in the openshift_export settings could not be read: "
            f"{path.name} ({exc})",
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact="No OpenShift release or container image is given a support status.",
            harvest="Correct the lifecycle: setting, or remove it to use the bundled table.",
            nature=coverage.NO_DATA)


def _asset(**kw) -> CryptoAsset:
    return CryptoAsset(source=NAME, source_class="private", **kw)


def read(ctx: Context) -> StepResult:
    """The plug-in's step: rows for every cluster's exports in the input folder.

    With no input, or a folder holding no export files, nothing is written.
    """
    reading = read_folder(ctx.input)
    if not reading["clusters"]:
        return StepResult()
    stamp = reading["date"]
    source_name = f"OpenShift command-line exports, files dated {stamp or 'an unstated date'}"
    table_, gap = _lifecycle_table(ctx)
    gaps = [gap] if gap is not None else []
    missing = [f"{c['cluster']}: {', '.join(c['missing'])}" for c in reading["clusters"]
               if c["missing"]]
    if missing:
        gaps.append(coverage.gap(
            coverage.NOT_COLLECTED,
            "OpenShift exports not supplied, by cluster: " + "; ".join(missing),
            impact_kind=coverage.NARROWS_CONFIDENCE,
            impact=("What those files would show (the release, nodes, workloads, pods, routes, "
                    "services or operators) is missing from these rows."),
            harvest="Save the missing oc get output as <cluster>-<kind>.txt beside the others.",
            nature=coverage.NO_DATA))
    out: list[CryptoAsset] = []
    for c in reading["clusters"]:
        version = c["version"]
        sup = (support(table_, "application", OPENSHIFT_PRODUCT, stamp, version) if version else
               {"band": "", "line": "", "why": "the cluster export names no version"})
        n = len(c["nodes"])
        out.append(_asset(
            name=f"OpenShift cluster {c['cluster']}", role=roles.container_platform_version(n),
            data_state="platform-integrity", protocol="firmware",
            software=f"{OPENSHIFT_PRODUCT} {version}".strip(), version=version,
            source_name=source_name, collected_at=stamp, verdict="n/a",
            flags=[f"{NODES_FLAG}{n}"], hosts_count=n,
            notes=(f"The {c['cluster']} cluster export names release {version or '(none)'}, "
                   f"{n} nodes, {len(c['namespaces'])} namespaces, {len(c['workloads'])} "
                   f"workloads and {len(c['pods'])} pods. " + support_sentence(sup, stamp)).rstrip(),
            extra={"cluster": c["cluster"], "api": c["api"], "openshift_version": version,
                   "nodes": str(n), "vendor_support_band": sup.get("band") or "",
                   "lifecycle_line": sup.get("line") or "",
                   "vendor_support_until": sup.get("until") or ""}))
    out += _image_rows(reading, table_, source_name, stamp)
    out.append(_scope_row(reading, source_name, stamp))
    return StepResult(records=out, gaps=gaps)


def _image_rows(reading: dict, table_: dict, source_name: str, stamp: str) -> list[CryptoAsset]:
    images = config.load_container_images()
    by_ref: dict[tuple[str, str], dict] = {}
    for c in reading["clusters"]:
        for p in c["pods"]:
            if p["status"] != "Running":
                continue
            for ctr in p["containers"]:
                found = image_product(images, ctr["repository"], ctr["tag"])
                if not found:
                    continue
                key = (ctr["repository"], ctr["tag"])
                row = by_ref.setdefault(key, {"found": found, "pods": 0, "clusters": Counter()})
                row["pods"] += 1
                row["clusters"][c["cluster"]] += 1
    rows = []
    for (repository, tag), row in sorted(by_ref.items()):
        found = row["found"]
        version = found["version"]
        sup = (support(table_, found["kind"], found["product"], stamp, version) if version else
               {"band": "", "line": "", "why": "the image names no version"})
        n = row["pods"]
        ref = f"{repository}:{tag}" if tag else repository
        rows.append(_asset(
            name=f"Container image {ref}", role=roles.container_image_population(n),
            data_state="platform-integrity", protocol="firmware",
            software=f"{found['product']} {version}".strip(), version=version,
            source_name=source_name, collected_at=stamp, verdict="n/a",
            flags=[f"{IMAGE_FLAG}{n}"], hosts_count=n,
            notes=(f"{n} running pod(s) use {ref} ("
                   + ", ".join(f"{k}: {v}" for k, v in sorted(row["clusters"].items()))
                   + f"), read as {found['product']} {version or '(no version)'}. "
                   + (found["note"] + " " if found["note"] else "")
                   + support_sentence(sup, stamp)).rstrip(),
            extra={"repository": repository, "tag": tag, "product": found["product"],
                   "product_version": version, "pods": str(n),
                   "clusters": ", ".join(f"{k}={v}" for k, v in sorted(row["clusters"].items())),
                   "vendor_support_band": sup.get("band") or "",
                   "lifecycle_line": sup.get("line") or "",
                   "vendor_support_until": sup.get("until") or ""}))
    return rows


def _scope_row(reading: dict, source_name: str, stamp: str) -> CryptoAsset:
    reg = register(reading)
    files = sorted(f for c in reading["clusters"] for f in c["files"])
    per = "; ".join(f"{c['cluster']}: {c['nodes']} nodes, {c['namespaces']} namespaces, "
                    f"{c['workloads']} workloads, {c['pods']} pods ({c['running_pods']} running)"
                    for c in reg["clusters"])
    return _asset(
        name="OpenShift exports scope", role=roles.openshift_export_scope(),
        data_state="platform-integrity", protocol="firmware", source_name=source_name,
        collected_at=stamp, verdict="n/a", flags=[SCOPE_FLAG],
        hosts_count=sum(c["nodes"] for c in reg["clusters"]),
        notes=(f"{len(files)} OpenShift export file(s) for {len(reg['clusters'])} cluster(s), "
               f"dated {stamp or 'an unstated date'}. By cluster: {per}. "
               f"{len(reg['images'])} distinct image reference(s) are in use. A cluster's label "
               "is the file name's, never anything inside the files. Not in these exports: what "
               "runs inside a container, image contents and their known vulnerabilities, network "
               "policy, secrets, and any cluster no file was saved for."),
        extra={"files": ", ".join(files), "clusters": str(len(reg["clusters"])),
               "workloads": str(len(reg["workloads"])), "images": str(len(reg["images"])),
               "export_date": stamp})


#: The declaration. It names no default input; give the folder of exports with ``input:``.
PLUGIN = Plugin(
    name=NAME, kind="general", step=read,
    title="OpenShift command-line exports: clusters, nodes, workloads, pods and images",
    gap_prefix=False)


def _json_default(value: object) -> object:
    if isinstance(value, Path | date):
        return str(value)
    raise TypeError(f"not JSON-serialisable: {type(value).__name__}")


def main(argv: list[str] | None = None) -> int:
    """``python3 -m takestock.readers.openshift_export <folder>``: print the reading as JSON."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python3 -m takestock.readers.openshift_export <folder>", file=sys.stderr)
        return 2
    print(json.dumps(read_folder(Path(args[0])), indent=2, default=_json_default))
    return 0


if __name__ == "__main__":  # pragma: no cover - a convenience entry point
    raise SystemExit(main())
