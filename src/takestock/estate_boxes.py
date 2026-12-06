"""Inventory to estate-map boxes: virtual machines, hosts and OpenShift clusters as drawable boxes.

:func:`compose` takes three things and returns boxes in the estate-map model
(the shape ``docs/ESTATE-BOXES.md`` describes: plain, JSON-ready dicts), ready
to be put into the layers of the places a picture draws:

* the vSphere Client's list exports, as
  :func:`takestock.readers.vsphere_lists.read_folder` reads them (the virtual
  machine and host lists, per site label);
* an OpenShift reading, as
  :func:`takestock.readers.openshift_export.read_folder` gives it (optional);
* a **declaration**: a dict the caller loads from its own YAML, which carries
  every name, label and rule. The code carries none of anyone's content: with
  an empty declaration every label is either a name from the exports or one
  of the neutral English defaults in :data:`TEXT`.

**The declaration** (every key optional)::

    sites:                    # vSphere list label -> the place it draws into
      SiteA: north            #   a place id, or
      SiteB: {place: south, label: South hall}   # with the label sentences use
    layers: {servers: servers, software: software, physical: hardware}
    environments:
      tokens:                 # tried in order against each part of a machine's
        - {token: PRD, env: prod}   # name between hyphens, underscores, dots
        - {token: TST, env: test}   # and digits, ignoring case
      default: prod           # when no token matches (default "default")
      recovery: recovery      # the env recovery copies are drawn in
      labels: {prod: Production, test: Test, recovery: Recovery}
      order: [prod, test, recovery]
    zones:
      clusters:               # vSphere cluster -> a zone (a column in a place)
        Cluster-A: {id: za, label: Hall A}
      standalone: {id: solo, label: Standalone hosts}
    groups:
      rules:                  # first match on the machine name wins
        - {match: '^app-', group: app, layer: servers}
      defs:
        app: {label: Applications, icon: app, sub: Web tier, role: Serves pages, sw: [example-sw]}
      default: {group: other, layer: servers}
    notes: {app-prd-01: Replaced next year}
    openshift:
      clusters:
        - {prefix: alpha-, id: alpha, label: Alpha platform, env: prod, home: north,
           generation: current, export: alpha, role: Runs the shop, fate: keep,
           sw: openshift-4.16}
      node_roles: [{match: '-cp-', role: control plane}, {match: '-wk-', role: worker}]
      namespace_groups:
        rules: [{prefix: openshift-, group: platform}, {match: '^shop-', group: shop}]
        defs: {platform: {label: Platform, icon: gear, role: Runs the cluster, order: 9}}
        default: apps
      strip_prefixes: [openshift-]
      component_roles: {web-api: API}
      image_software: [{match: 'registry\\.example\\.test/shop/', sw: example-shop}]
    hosts:
      models: [{match: '^esx-b', model: ProLiant DL380 Gen11, sw: example-hw}]
      clusters: {Cluster-A: {label: Hall A hosts, sub: Four-node cluster}}
    text: {vm_kind: VM}       # any key of TEXT
    sources:                  # src strings and provenance ids, per box kind
      vm: {src: [vSphere list export], prov: [vsphere]}

**What is drawn.**

* *Servers layer*, per place and environment section: each machine a box
  (``vm/<site label>/<name>``) in its group (``grp/<place>/<env>/<group>``);
  a group whose machines span zones is split, the majority zone keeping the
  plain id and the others getting ``@<zone>``. A machine of a declared
  OpenShift cluster (its name starts with the cluster's ``prefix``) is drawn
  instead in the cluster's box (``<cluster id>@<place>``), in its ``nodes``
  group (``<cluster id>@<place>/nodes``), each node saying how many pods the
  export schedules on it.
* *Recovery copies.* A machine powered off at one site while the same name
  runs powered on at another, and every Site Recovery Manager placeholder, is
  drawn in the recovery environment with a fact saying why. A cluster drawn
  at a place that is not its ``home`` is labelled a recovery copy, drawn in
  the recovery environment, and tagged with it.
* *Software layer*, for an exported cluster at its home: a "running on" box
  (``<cluster id>@<place>/apps``) holding namespace groups
  (``<cluster id>@<place>/apps/<group>``), namespaces (``<cluster id>/<ns>``),
  workloads (``<cluster id>/<ns>/<workload>``), their running pods
  (``pod/<cluster id>/<pod>``) and containers
  (``ctr/<cluster id>/<pod>/<container>``); pods no workload owns sit under
  their namespace.
* *Physical layer*: per vSphere cluster a box (``hw/<place>/<slug>``) of its
  hosts (``host/<short name>``); in each host a copy of every machine on it
  (``phys/<place>/<name>``, its ``alt`` the machine's box and back), the
  OpenShift nodes grouped by cluster (``phys/<place>/<host>/<cluster id>``),
  and on each node of an exported cluster its pods by namespace
  (``phys/<place>/<node>/<ns>``, pods ``phys/<place>/pod/<cluster id>/<pod>``).
* Environment sections are ``env/<place>/<layer>/<env>``.

**Software ids.** A machine cites its guest type's lifecycle line (from
``data/software-lifecycle.yaml`` or ``data/windows-lifecycle.yaml`` through
``data/guest-os-products.yaml``), a host its ESXi line and its model's id
(``data/server-models.yaml``), a container the line its image grades to
(``data/container-images.yaml``) and any ``image_software`` id. Every id the
tables supply is returned under ``software`` in the model's lifecycle shape;
ids a declaration names are the caller's to define.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from . import config, lifecycle
from .readers import openshift_export, vsphere_lists

#: Every sentence and label a box carries, in neutral English. A declaration's
#: ``text`` overrides any of them.
TEXT: dict[str, str] = {
    "vm_kind": "Virtual machine",
    "host_kind": "Virtualisation host",
    "hw_kind": "Host cluster",
    "group_kind": "Group",
    "cluster_kind": "Container platform cluster",
    "nodes_label": "Nodes",
    "nodes_sub": "{n} node machine(s)",
    "node_sub": "{pods} pod(s)",
    "running_on": "Running on {cluster}",
    "ns_group_kind": "Namespace group",
    "namespace_kind": "Namespace",
    "pod_kind": "Pod",
    "container_kind": "Container",
    "copy_kind": "Physical placement",
    "default_group": "Other machines",
    "default_ns_group": "Namespaces",
    "standalone_cluster": "Standalone hosts",
    "hw_sub": "{n} host(s)",
    "recovery_copy_label": "{label} (recovery copy)",
    "recovery_reason": "Powered off here while the same name runs in {other}",
    "placeholder_reason": "A Site Recovery Manager placeholder for the machine that runs in {other}",
    "placeholder_reason_alone": "A Site Recovery Manager placeholder",
    "cluster_recovery": "A copy of the cluster at {site}; its home is {home}",
    "power_on": "Powered on",
    "power_off": "Powered off",
    "size": "{cpus} CPUs, {memory}",
    "srm_protected": "Protected",
    "srm_placeholder": "Placeholder",
    "fact_hostname": "Hostname",
    "fact_os": "Operating system",
    "fact_power": "Power",
    "fact_size": "CPUs and memory",
    "fact_host": "Host",
    "fact_cluster": "Cluster",
    "fact_note": "Note",
    "fact_ip": "IP address",
    "fact_srm": "Site Recovery Manager",
    "fact_recovery": "Recovery copy",
    "fact_model": "Model",
    "fact_esxi": "ESXi version",
    "fact_cpus": "CPUs",
    "fact_memory": "Memory",
    "fact_vms": "Virtual machines",
    "fact_uptime": "Uptime",
    "fact_cert": "Certificate expires",
    "fact_pods": "Pods",
    "fact_version": "Version",
    "fact_api": "API",
    "fact_generation": "Generation",
    "fact_namespace": "Namespace",
    "fact_kind": "Kind",
    "fact_ready": "Ready",
    "fact_images": "Images",
    "fact_status": "Status",
    "fact_node": "Node",
    "fact_role": "Role",
    "fact_image": "Image",
    "fact_registry": "Registry",
    "fact_repository": "Repository",
    "fact_tag": "Tag",
    "fact_digest": "Digest",
}

#: The box kinds a declaration's ``sources`` may stamp.
SOURCE_KINDS = ("vm", "group", "cluster", "nodes", "apps", "ns_group", "namespace", "workload",
                "pod", "container", "hw", "host", "phys")

_SLUG = re.compile(r"[^a-z0-9]+")
_NAME_PARTS = re.compile(r"[-_.\s\d]+")

Box = dict[str, Any]


def slug(text: str) -> str:
    """Lower case, every run of other characters one hyphen."""
    return _SLUG.sub("-", str(text).casefold()).strip("-")


def short(name: str) -> str:
    """A host or machine name without its domain."""
    return str(name).split(".", 1)[0]


def _f(row: dict[str, str], *names: str) -> str:
    for n in names:
        v = vsphere_lists.field(row, n)
        if v:
            return v
    return ""


class _Composer:
    def __init__(self, lists: dict, reading: dict | None, declaration: dict | None) -> None:
        self.lists = lists or {}
        self.reading = reading or {}
        self.d = declaration or {}
        self.text = {**TEXT, **{str(k): str(v) for k, v in (self.d.get("text") or {}).items()}}
        self.layers = {"servers": "servers", "software": "software", "physical": "hardware",
                       **(self.d.get("layers") or {})}
        env = self.d.get("environments") or {}
        self.default_env = str(env.get("default") or "default")
        self.recovery_env = str(env.get("recovery") or "recovery")
        self.env_labels = {str(k): str(v) for k, v in (env.get("labels") or {}).items()}
        self.env_tokens = [(str(t["token"]).casefold(), str(t["env"])) for t in env.get("tokens") or []]
        self.env_order = [str(e) for e in env.get("order") or []] or (
            [e for _t, e in self.env_tokens] + [self.default_env, self.recovery_env])
        self.sites = self._sites()
        self.software: dict[str, dict] = {}
        self.warnings: list[str] = []
        self._ungraded_guests: Counter[str] = Counter()
        self._unnamed_images: Counter[str] = Counter()
        self._seen_containers: set[int] = set()
        self.table = config.load_software_lifecycle() or {}
        self.windows = config.load_windows_lifecycle() or {}
        self.guests = config.load_guest_os_products() or {}
        self.models = config.load_server_models() or {}
        self.images = config.load_container_images() or {}
        os_ = self.d.get("openshift") or {}
        self.os_clusters = [dict(c) for c in os_.get("clusters") or []]
        self.node_roles = [(re.compile(str(r["match"])), str(r["role"]))
                           for r in os_.get("node_roles") or []]
        nsg = os_.get("namespace_groups") or {}
        self.ns_rules = list(nsg.get("rules") or [])
        self.ns_defs = {str(k): dict(v or {}) for k, v in (nsg.get("defs") or {}).items()}
        self.ns_default = str(nsg.get("default") or "namespaces")
        self.strip = [str(p) for p in os_.get("strip_prefixes") or []]
        self.component_roles = {str(k): str(v) for k, v in (os_.get("component_roles") or {}).items()}
        self.image_sw = [(re.compile(str(r["match"])), str(r["sw"]))
                         for r in os_.get("image_software") or []]
        self.exported = {c["cluster"]: c for c in self.reading.get("clusters") or []}
        self._pod_phys: dict[tuple[str, str], str] = {}

    # ── declaration helpers ──

    def _sites(self) -> dict[str, dict[str, str]]:
        labels = set(self.lists.get("vms") or {}) | set(self.lists.get("hosts") or {})
        declared = self.d.get("sites") or {}
        out = {}
        for label in sorted(labels | set(declared)):
            v = declared.get(label)
            if isinstance(v, dict):
                out[label] = {"place": str(v.get("place") or slug(label)),
                              "label": str(v.get("label") or label)}
            else:
                out[label] = {"place": str(v or slug(label)), "label": label}
        return out

    def place(self, site: str) -> str:
        return self.sites.get(site, {"place": slug(site)})["place"]

    def site_label(self, site: str) -> str:
        return self.sites.get(site, {"label": site})["label"]

    def stamp(self, box: Box, kind: str) -> Box:
        src = (self.d.get("sources") or {}).get(kind) or {}
        if src.get("src"):
            box["src"] = [str(s) for s in src["src"]]
        if src.get("prov"):
            box["prov"] = [str(s) for s in src["prov"]]
        return box

    def env_of(self, name: str) -> str:
        parts = {p.casefold() for p in _NAME_PARTS.split(name) if p}
        for token, env in self.env_tokens:
            if token in parts:
                return env
        return self.default_env

    def zone_of(self, cluster: str, standalone: bool) -> dict | None:
        zones = self.d.get("zones") or {}
        if cluster:
            z = (zones.get("clusters") or {}).get(cluster)
            return {"id": str(z["id"]), "label": str(z.get("label") or z["id"])} if z else None
        if standalone and zones.get("standalone"):
            z = zones["standalone"]
            return {"id": str(z["id"]), "label": str(z.get("label") or z["id"])}
        return None

    def os_cluster_of(self, name: str) -> dict | None:
        folded = name.casefold()
        hits = [c for c in self.os_clusters if folded.startswith(str(c.get("prefix") or "\0").casefold())]
        return max(hits, key=lambda c: len(str(c["prefix"]))) if hits else None

    def group_of(self, name: str) -> tuple[str, str]:
        g = self.d.get("groups") or {}
        for rule in g.get("rules") or []:
            if re.search(str(rule["match"]), name):
                return str(rule["group"]), str(rule.get("layer") or "servers")
        default = g.get("default") or {}
        return str(default.get("group") or "other"), str(default.get("layer") or "servers")

    def layer(self, key: str) -> str:
        return str(self.layers.get(key, key))

    # ── software entries ──

    def _line_entry(self, line: dict, name: str) -> dict:
        sources = self.table.get("sources") or {}
        tail = str(line["id"]).rsplit("-", 1)[-1]
        entry: dict[str, Any] = {"name": name, "version": tail if tail[:1].isdigit() else ""}
        for v in line.get("variants") or []:
            phases = v.get("phases") or []
            plain = [p for p in phases if not p.get("condition")]
            supported = [p for p in plain if p.get("band") == "supported"]
            if supported:
                entry["eos"] = str(supported[-1]["until"])
            if plain:
                entry["eol"] = str(plain[-1]["until"])
            paid = [p for p in phases if p.get("condition")]
            if paid:
                entry["ext"] = str(paid[-1]["until"])
                entry["extNote"] = str(paid[-1]["condition"])
            src = sources.get(v.get("source")) or {}
            if src.get("url"):
                entry["url"] = str(src["url"])
                entry["src"] = str(src.get("says") or "")
            break
        return entry

    def sw_for_line(self, kind: str, product: str, version: str, name: str) -> str:
        hits = lifecycle.match_lines(self.table, kind, product, version)
        if len(hits) != 1:
            return ""
        line = hits[0]
        sid = str(line["id"])
        self.software.setdefault(sid, self._line_entry(line, name))
        return sid

    def sw_for_guest(self, os_name: str) -> str:
        sid = self._sw_for_guest(os_name) if os_name else ""
        if os_name and not sid:
            self._ungraded_guests[os_name] += 1
        return sid

    def _sw_for_guest(self, os_name: str) -> str:
        entry = vsphere_lists.guest_entry(self.guests, os_name)
        display = vsphere_lists.guest_display(self.guests, os_name)
        sid = self.sw_for_line("os", os_name, "", str(entry.get("product") or display))
        if sid:
            return sid
        if entry.get("windows"):
            want = " ".join(str(entry["windows"]).split()).casefold()
            for row in self.windows.get("windows_server") or []:
                if " ".join(str(row.get("product")).split()).casefold() == want:
                    sid = slug(str(row["product"]))
                    sw: dict[str, Any] = {"name": str(row["product"]), "version": "",
                                          "eos": str(row.get("mainstream_end") or "")}
                    if row.get("extended_end"):
                        sw["eol"] = str(row["extended_end"])
                    if row.get("esu_end"):
                        sw["ext"] = str(row["esu_end"])
                        sw["extNote"] = "paid Extended Security Updates"
                    self.software.setdefault(sid, sw)
                    return sid
            return ""
        if entry.get("product"):
            return self.sw_for_line(str(entry.get("kind") or "os"), str(entry["product"]),
                                    str(entry.get("version") or ""), str(entry["product"]))
        return ""

    def sw_for_model(self, model: str, declared: str = "") -> tuple[str, str]:
        """(software id, display name) for a server model."""
        folded = " ".join(model.split()).casefold()
        for row in self.models.get("models") or []:
            m = " ".join(str(row["model"]).split()).casefold()
            maker = str(row.get("maker") or "").casefold()
            if folded in (m, f"{maker} {m}") or (maker and folded.endswith(" " + m)):
                sid = declared or str(row["id"])
                entry: dict[str, Any] = {"name": str(row.get("name") or row["model"]), "version": ""}
                if row.get("eos"):
                    entry["eos"] = str(row["eos"])
                if row.get("note"):
                    entry["note"] = str(row["note"])
                self.software.setdefault(sid, entry)
                return sid, entry["name"]
        return declared, model

    def sw_for_image(self, ctr: dict) -> list[str]:
        out = [sid for rx, sid in self.image_sw if rx.search(ctr["image"])]
        found = openshift_export.image_product(self.images, ctr["repository"], ctr["tag"])
        if found and found["version"]:
            sid = self.sw_for_line(found["kind"], found["product"], found["version"],
                                   found["product"])
            if sid and sid not in out:
                out.append(sid)
        if not out and id(ctr) not in self._seen_containers:   # a workload and its pods both ask
            self._unnamed_images[ctr["repository"] or ctr["image"]] += 1
        self._seen_containers.add(id(ctr))
        return out

    # ── the machines ──

    def machines(self) -> list[dict]:
        hosts_cluster: dict[str, str] = {}
        listed: set[tuple[str, str]] = set()
        for site, rows in (self.lists.get("hosts") or {}).items():
            for r in rows:
                host = short(vsphere_lists.field(r, "Name")).casefold()
                hosts_cluster[host] = vsphere_lists.field(r, "Cluster")
                listed.add((site, host))
        running: dict[str, set[str]] = {}
        out = []
        for site, rows in sorted((self.lists.get("vms") or {}).items()):
            for r in rows:
                name = vsphere_lists.field(r, "Name")
                if not name:
                    continue
                vm = {"site": site, "place": self.place(site), "name": name, "row": r,
                      "on": vsphere_lists.powered_on(r),
                      "placeholder": vsphere_lists.is_placeholder(r),
                      "host": short(_f(r, "Host")),
                      "cluster": _f(r, "Cluster") or hosts_cluster.get(short(_f(r, "Host")).casefold(),
                                                                        "")}
                if vm["on"] and not vm["placeholder"]:
                    running.setdefault(name.casefold(), set()).add(site)
                out.append(vm)
        for vm in out:
            elsewhere = sorted(running.get(vm["name"].casefold(), set()) - {vm["site"]})
            other = ", ".join(self.site_label(s) for s in elsewhere)
            vm["recovery"] = ""
            if vm["placeholder"]:
                vm["recovery"] = (self.text["placeholder_reason"].format(other=other) if other
                                  else self.text["placeholder_reason_alone"])
            elif not vm["on"] and elsewhere:
                vm["recovery"] = self.text["recovery_reason"].format(other=other)
            vm["env"] = self.recovery_env if vm["recovery"] else self.env_of(vm["name"])
            vm["zone"] = self.zone_of(vm["cluster"], bool(vm["host"]) and not vm["cluster"])
            vm["os_cluster"] = self.os_cluster_of(vm["name"])
            vm["id"] = f"vm/{vm['site']}/{vm['name']}"
            vm["phys"] = (f"phys/{vm['place']}/{vm['name']}"
                          if (vm["site"], vm["host"].casefold()) in listed else "")
        return out

    def vm_box(self, vm: dict) -> Box:
        r, t = vm["row"], self.text
        os_name = _f(r, "Guest OS")
        facts: list[list[str]] = []

        def fact(key: str, value: str) -> None:
            if value:
                facts.append([t[key], value])

        fact("fact_hostname", _f(r, "DNS Name", "Host Name"))
        fact("fact_os", vsphere_lists.guest_display(self.guests, os_name) if os_name else "")
        fact("fact_power", t["power_on"] if vm["on"] else t["power_off"])
        cpus, memory = _f(r, "CPUs", "CPU"), _f(r, "Memory Size", "Memory")
        if cpus or memory:
            fact("fact_size", t["size"].format(cpus=cpus or "?", memory=memory or "?"))
        fact("fact_host", vm["host"])
        fact("fact_cluster", vm["cluster"])
        note = str((self.d.get("notes") or {}).get(vm["name"]) or _f(r, "Notes"))
        fact("fact_note", note)
        ips = [i for i in re.split(r"[,\s]+", _f(r, "IP Address", "IP Addresses")) if i]
        fact("fact_ip", ips[0] if ips else "")
        srm_cols = [k for k in r if "vcdr" in k]
        if vm["placeholder"]:
            fact("fact_srm", t["srm_placeholder"])
        elif srm_cols:
            fact("fact_srm", t["srm_protected"] if any(r[k] for k in srm_cols) else "")
        fact("fact_recovery", vm["recovery"])
        box: Box = {"id": vm["id"], "label": vm["name"], "kindLabel": t["vm_kind"],
                    "facts": facts}
        if os_name:
            box["sub"] = vsphere_lists.guest_display(self.guests, os_name)
            sid = self.sw_for_guest(os_name)
            if sid:
                box["sw"] = [sid]
        if not vm["on"]:
            box["off"] = True
        if vm["zone"]:
            box["zone"] = vm["zone"]["id"]
        if vm["phys"]:
            box["alt"] = vm["phys"]
        return self.stamp(box, "vm")

    # ── the composition ──

    def compose(self) -> dict:
        places: dict[str, dict] = {}

        def layer_list(place: str, layer: str) -> dict[str, list[Box]]:
            p = places.setdefault(place, {"layers": {}, "zones": []})
            return p["layers"].setdefault(layer, {})   # env -> boxes, flattened later

        def add_zone(place: str, zone: dict | None) -> None:
            if zone:
                zs = places.setdefault(place, {"layers": {}, "zones": []})["zones"]
                if zone not in zs:
                    zs.append(zone)

        vms = self.machines()
        pods_on = self.pods_by_node()
        self.index_pod_copies(vms, pods_on)
        for vm in vms:
            add_zone(vm["place"], vm["zone"])
        groups: dict[tuple[str, str, str, str], list[dict]] = {}
        nodes: dict[tuple[str, str], list[dict]] = {}
        for vm in vms:
            if vm["os_cluster"] is not None:
                nodes.setdefault((str(vm["os_cluster"]["id"]), vm["place"]), []).append(vm)
                continue
            group, layer = self.group_of(vm["name"])
            groups.setdefault((vm["place"], self.layer(layer), vm["env"], group), []).append(vm)

        for (place, layer, env, group), members in groups.items():
            zone_counts = Counter((m["zone"] or {}).get("id", "") for m in members)
            ranked = sorted(zone_counts, key=lambda z: (-zone_counts[z], z))
            for zone in ranked:
                part = [m for m in members if (m["zone"] or {}).get("id", "") == zone]
                gid = f"grp/{place}/{env}/{group}" + ("" if zone == ranked[0] else f"@{zone}")
                layer_list(place, layer).setdefault(env, []).append(
                    self.group_box(gid, group, env, zone, part))

        for (cid, place), members in nodes.items():
            c = next(c for c in self.os_clusters if str(c["id"]) == cid)
            box, apps = self.cluster_boxes(c, place, members, pods_on)
            layer_list(place, self.layer("servers")).setdefault(box["env"], []).append(box)
            if apps is not None:
                layer_list(place, self.layer("software")).setdefault(box["env"], []).append(apps)

        for site, rows in sorted((self.lists.get("hosts") or {}).items()):
            place = self.place(site)
            for hw in self.physical(site, place, rows, vms, pods_on):
                add_zone(place, self.zone_of(hw["_cluster"], not hw["_cluster"]))
                hw.pop("_cluster")
                layer_list(place, self.layer("physical")).setdefault("", []).append(hw)

        out_places: dict[str, dict] = {}
        for place, p in sorted(places.items()):
            layers: dict[str, list[Box]] = {}
            for layer, by_env in p["layers"].items():
                boxes = list(by_env.pop("", []))
                for env in sorted(by_env, key=self._env_rank):
                    boxes.append({"id": f"env/{place}/{layer}/{env}", "kind": "env", "env": env,
                                  "label": self.env_labels.get(env, env), "children": by_env[env]})
                layers[layer] = boxes
            out_places[place] = {"layers": layers, "zones": p["zones"]}
        self.warnings += self._warnings()
        envs = sorted({vm["env"] for vm in vms} | {str(c.get("env") or self.default_env)
                                                   for c in self.os_clusters}, key=self._env_rank)
        return {"places": out_places, "software": dict(sorted(self.software.items())),
                "envs": envs, "warnings": self.warnings}

    def _warnings(self) -> list[str]:
        """What the picture could not identify, one line per declared label, guest type or image."""
        out = []
        for c in self.os_clusters:
            label = str(c.get("export") or "")
            if label and label not in self.exported:
                out.append(f"OpenShift cluster {c['id']} names export {label!r}, but no export "
                           "with that label was read, so its namespaces and pods are not drawn.")
        for name, n in sorted(self._ungraded_guests.items()):
            out.append(f"{n} machine(s) give guest type {name!r}, which no table grades, so they "
                       "cite no operating system support dates.")
        for repo, n in sorted(self._unnamed_images.items()):
            out.append(f"{n} container(s) run image {repo!r}, which no table or declared rule "
                       "ties to a graded product and version, so they cite no software.")
        return out

    def _env_rank(self, env: str) -> tuple[int, str]:
        return (self.env_order.index(env) if env in self.env_order else len(self.env_order), env)

    def group_box(self, gid: str, group: str, env: str, zone: str, members: list[dict]) -> Box:
        defs = ((self.d.get("groups") or {}).get("defs") or {}).get(group) or {}
        default = str(((self.d.get("groups") or {}).get("default") or {}).get("group") or "other")
        label = str(defs.get("label") or (self.text["default_group"] if group == default else group))
        box: Box = {"id": gid, "label": label, "kindLabel": self.text["group_kind"], "env": env,
                    "children": [self.vm_box(m) for m in sorted(members, key=lambda m: m["name"])]}
        for key in ("sub", "icon", "role"):
            if defs.get(key):
                box[key] = str(defs[key])
        if defs.get("sw"):
            box["sw"] = [str(s) for s in defs["sw"]]
        if zone:
            box["zone"] = zone
        if all(not m["on"] for m in members):
            box["off"] = True
        return self.stamp(box, "group")

    def pods_by_node(self) -> dict[tuple[str, str], list[dict]]:
        """Pods of each exported cluster by (export label, short node name, folded)."""
        out: dict[tuple[str, str], list[dict]] = {}
        for label, c in self.exported.items():
            for p in c["pods"]:
                if p["node"]:
                    out.setdefault((label, short(p["node"]).casefold()), []).append(p)
        return out

    def running_export(self, c: dict, place: str) -> dict | None:
        """The export of cluster ``c`` when it is drawn at its home ``place``, else None."""
        if place != str(c.get("home") or place) or not c.get("export"):
            return None
        return self.exported.get(str(c["export"]))

    def index_pod_copies(self, vms: list[dict], pods_on: dict) -> None:
        """Where each pod's physical copy is drawn, so a pod's box can link to it."""
        for vm in vms:
            c = vm["os_cluster"]
            export = self.running_export(c, vm["place"]) if c is not None and vm["phys"] else None
            if export is None:
                continue
            for p in pods_on.get((export["cluster"], short(vm["name"]).casefold()), []):
                if p["status"] == "Running":
                    self._pod_phys[(str(c["id"]), p["name"])] = \
                        f"phys/{vm['place']}/pod/{c['id']}/{p['name']}"

    def node_role(self, name: str, export_roles: list[str]) -> str:
        for rx, role in self.node_roles:
            if rx.search(name):
                return role
        return ", ".join(export_roles)

    def cluster_boxes(self, c: dict, place: str, members: list[dict],
                      pods_on: dict) -> tuple[Box, Box | None]:
        t, cid = self.text, str(c["id"])
        home = str(c.get("home") or place)
        recovery = place != home
        env = self.recovery_env if recovery else str(c.get("env") or self.default_env)
        export = self.exported.get(str(c.get("export") or "")) if c.get("export") else None
        export_nodes = {short(n["name"]).casefold(): n for n in (export or {}).get("nodes") or []}
        node_boxes = []
        for vm in sorted(members, key=lambda m: m["name"]):
            b = self.vm_box(vm)
            exported_node = export_nodes.get(short(vm["name"]).casefold())
            role = self.node_role(vm["name"], (exported_node or {}).get("roles") or [])
            if role:
                b["role"] = role
            if export is not None and not recovery:
                pods = [p for p in pods_on.get((export["cluster"], short(vm["name"]).casefold()), [])
                        if p["status"] == "Running"]
                b["facts"].append([t["fact_pods"], str(len(pods))])
                b["sub"] = t["node_sub"].format(pods=len(pods))
            node_boxes.append(b)
        label = str(c.get("label") or cid)
        facts = [[t["fact_version"], export["version"]]] if export and export.get("version") else []
        if export and export.get("api"):
            facts.append([t["fact_api"], export["api"]])
        if c.get("generation"):
            facts.append([t["fact_generation"], str(c["generation"])])
        if recovery:
            facts.append([t["fact_recovery"], t["cluster_recovery"].format(
                site=place, home=home)])
        nodes_box = self.stamp({"id": f"{cid}@{place}/nodes", "label": t["nodes_label"],
                                "sub": t["nodes_sub"].format(n=len(node_boxes)),
                                "children": node_boxes}, "nodes")
        box: Box = {"id": f"{cid}@{place}", "kindLabel": t["cluster_kind"], "env": env,
                    "label": t["recovery_copy_label"].format(label=label) if recovery else label,
                    "facts": facts, "children": [nodes_box]}
        for key in ("role", "fate", "icon"):
            if c.get(key):
                box[key] = str(c[key])
        if c.get("generation"):
            box["sub"] = str(c["generation"])
        if c.get("sw"):
            box["sw"] = [str(c["sw"])]
        if recovery:
            box["envTag"] = self.recovery_env
        if all(not m["on"] for m in members):
            box["off"] = True
        self.stamp(box, "cluster")
        if export is None or recovery:
            return box, None
        return box, self.apps_box(cid, place, label, env, export)

    def ns_group_of(self, ns: str) -> str:
        for rule in self.ns_rules:
            if "prefix" in rule and ns.startswith(str(rule["prefix"])):
                return str(rule["group"])
            if "match" in rule and re.search(str(rule["match"]), ns):
                return str(rule["group"])
        return self.ns_default

    def ns_label(self, ns: str) -> str:
        for p in self.strip:
            if ns.startswith(p) and ns[len(p):]:
                return ns[len(p):]
        return ns

    def apps_box(self, cid: str, place: str, label: str, env: str, export: dict) -> Box:
        t = self.text
        by_group: dict[str, list[str]] = {}
        for ns in export["namespaces"]:
            by_group.setdefault(self.ns_group_of(ns), []).append(ns)
        pods = {p["name"]: p for p in export["pods"]}
        groups = []
        for g in sorted(by_group, key=lambda g: (self.ns_defs.get(g, {}).get("order", 0), g)):
            defs = self.ns_defs.get(g, {})
            gbox: Box = {"id": f"{cid}@{place}/apps/{g}", "kindLabel": t["ns_group_kind"],
                         "label": str(defs.get("label") or (t["default_ns_group"]
                                                             if g == self.ns_default else g)),
                         "children": [self.namespace_box(cid, ns, export, pods)
                                      for ns in by_group[g]]}
            for key in ("icon", "role"):
                if defs.get(key):
                    gbox[key] = str(defs[key])
            groups.append(self.stamp(gbox, "ns_group"))
        return self.stamp({"id": f"{cid}@{place}/apps", "env": env,
                           "label": t["running_on"].format(cluster=label),
                           "children": groups}, "apps")

    def namespace_box(self, cid: str, ns: str, export: dict, pods: dict) -> Box:
        t = self.text
        children = []
        for w in (w for w in export["workloads"] if w["namespace"] == ns):
            children.append(self.workload_box(cid, w, pods))
        for name in export["unowned"].get(ns, []):
            if pods[name]["status"] == "Running":
                children.append(self.pod_box(cid, pods[name]))
        return self.stamp({"id": f"{cid}/{ns}", "label": self.ns_label(ns),
                           "kindLabel": t["namespace_kind"],
                           "facts": [[t["fact_namespace"], ns]], "children": children}, "namespace")

    def workload_box(self, cid: str, w: dict, pods: dict) -> Box:
        t = self.text
        role = self.component_roles.get(w["name"], "")
        running = [pods[n] for n in w["pods"] if pods[n]["status"] == "Running"]
        sw: list[str] = []
        for p in running:
            for ctr in p["containers"]:
                sw += [s for s in self.sw_for_image(ctr) if s not in sw]
        box: Box = {"id": f"{cid}/{w['namespace']}/{w['name']}", "label": w["name"],
                    "kindLabel": w["kind"],
                    "sub": " · ".join(x for x in (role, w["ready"]) if x),
                    "facts": [[t["fact_kind"], w["kind"]], [t["fact_ready"], w["ready"]]]
                    + ([[t["fact_images"], ", ".join(w["images"])]] if w["images"] else []),
                    "children": [self.pod_box(cid, p) for p in running]}
        if role:
            box["role"] = role
        if sw:
            box["sw"] = sw
        return self.stamp(box, "workload")

    def pod_box(self, cid: str, p: dict) -> Box:
        t = self.text
        box: Box = {"id": f"pod/{cid}/{p['name']}", "label": p["name"], "kindLabel": t["pod_kind"],
                    "sub": p["status"],
                    "facts": [[t["fact_status"], p["status"]], [t["fact_node"], p["node"]]],
                    "children": [self.container_box(cid, p["name"], c) for c in p["containers"]]}
        alt = self._pod_phys.get((cid, p["name"]))
        if alt:
            box["alt"] = alt
        return self.stamp(box, "pod")

    def container_box(self, cid: str, pod: str, c: dict) -> Box:
        t = self.text
        facts = [[t[k], c[v]] for k, v in (("fact_image", "image"), ("fact_registry", "registry"),
                                           ("fact_repository", "repository"), ("fact_tag", "tag"),
                                           ("fact_digest", "digest")) if c[v]]
        box: Box = {"id": f"ctr/{cid}/{pod}/{c['name']}", "label": c["name"] or c["repository"],
                    "kindLabel": t["container_kind"], "sub": c["tag"] or c["repository"],
                    "facts": facts}
        sw = self.sw_for_image(c)
        if sw:
            box["sw"] = sw
        return self.stamp(box, "container")

    # ── the physical view ──

    def physical(self, site: str, place: str, rows: list[dict], vms: list[dict],
                 pods_on: dict) -> list[Box]:
        t = self.text
        hosts_decl = self.d.get("hosts") or {}
        on_host: dict[str, list[dict]] = {}
        for vm in vms:
            if vm["site"] == site and vm["host"]:
                on_host.setdefault(vm["host"].casefold(), []).append(vm)
        by_cluster: dict[str, list[Box]] = {}
        for r in rows:
            name = vsphere_lists.field(r, "Name")
            host = short(name)
            cluster = vsphere_lists.field(r, "Cluster")
            by_cluster.setdefault(cluster, []).append(
                self.host_box(r, host, place, on_host.get(host.casefold(), []), pods_on, hosts_decl))
        out = []
        for cluster, boxes in sorted(by_cluster.items()):
            decl = (hosts_decl.get("clusters") or {}).get(cluster) or {}
            zone = self.zone_of(cluster, not cluster)
            box: Box = {"id": f"hw/{place}/{slug(cluster) or 'standalone'}", "_cluster": cluster,
                        "label": str(decl.get("label") or cluster or t["standalone_cluster"]),
                        "kindLabel": t["hw_kind"],
                        "sub": str(decl.get("sub") or t["hw_sub"].format(n=len(boxes))),
                        "children": boxes}
            if zone:
                box["zone"] = zone["id"]
            out.append(self.stamp(box, "hw"))
        return out

    def host_box(self, r: dict, host: str, place: str, vms: list[dict], pods_on: dict,
                 hosts_decl: dict) -> Box:
        t = self.text
        model, declared_sw = _f(r, "Model"), ""
        for rule in hosts_decl.get("models") or []:
            if re.search(str(rule["match"]), host):
                model, declared_sw = str(rule.get("model") or model), str(rule.get("sw") or "")
                break
        sw: list[str] = []
        model_name = model
        if model:
            sid, model_name = self.sw_for_model(model, declared_sw)
            if sid:
                sw.append(sid)
        version = vsphere_lists.field(r, "Version")
        if version:
            sid = self.sw_for_line("hypervisor", f"VMware ESXi {version}", "", "VMware ESXi")
            if sid:
                sw.append(sid)
        facts = [[t[k], v] for k, v in (
            ("fact_model", model_name), ("fact_esxi", version),
            ("fact_cpus", _f(r, "CPU Cores", "CPUs", "Cores")),
            ("fact_memory", _f(r, "Memory Size", "Memory", "Memory Capacity")),
            ("fact_vms", str(len(vms))), ("fact_uptime", _f(r, "Uptime")),
            ("fact_cert", _f(r, "Certificate Valid To"))) if v]
        children: list[Box] = []
        by_os: dict[str, list[dict]] = {}
        for vm in sorted(vms, key=lambda v: v["name"]):
            if vm["os_cluster"] is not None:
                by_os.setdefault(str(vm["os_cluster"]["id"]), []).append(vm)
            else:
                children.append(self.copy_box(vm))
        for cid, members in sorted(by_os.items()):
            c = next(c for c in self.os_clusters if str(c["id"]) == cid)
            export = self.running_export(c, place)
            copies = []
            for vm in members:
                copy = self.copy_box(vm)
                if export is not None:
                    copy["children"] = self.node_pods(cid, place, vm["name"], export, pods_on)
                copies.append(copy)
            children.append(self.stamp({"id": f"phys/{place}/{host}/{cid}",
                                        "label": str(c.get("label") or cid),
                                        "kindLabel": t["cluster_kind"], "children": copies}, "phys"))
        box: Box = {"id": f"host/{host}", "label": host, "kindLabel": t["host_kind"],
                    "facts": facts, "children": children}
        if model_name:
            box["sub"] = model_name
        if sw:
            box["sw"] = sw
        return self.stamp(box, "host")

    def copy_box(self, vm: dict) -> Box:
        box: Box = {"id": vm["phys"], "label": vm["name"], "kindLabel": self.text["copy_kind"],
                    "alt": vm["id"], "envTag": vm["env"]}
        if not vm["on"]:
            box["off"] = True
        return self.stamp(box, "phys")

    def node_pods(self, cid: str, place: str, node: str, export: dict, pods_on: dict) -> list[Box]:
        by_ns: dict[str, list[dict]] = {}
        for p in pods_on.get((export["cluster"], short(node).casefold()), []):
            if p["status"] == "Running":
                by_ns.setdefault(p["namespace"], []).append(p)
        out = []
        for ns, pods in sorted(by_ns.items()):
            kids = []
            for p in pods:
                pid = f"phys/{place}/pod/{cid}/{p['name']}"
                kids.append(self.stamp({"id": pid, "label": p["name"], "kindLabel": self.text["pod_kind"],
                                        "alt": f"pod/{cid}/{p['name']}"}, "phys"))
            out.append(self.stamp({"id": f"phys/{place}/{node}/{ns}", "label": self.ns_label(ns),
                                   "kindLabel": self.text["namespace_kind"],
                                   "facts": [[self.text["fact_namespace"], ns]], "children": kids},
                                  "phys"))
        return out


def compose(lists: dict, reading: dict | None = None, declaration: dict | None = None) -> dict:
    """Boxes for every machine, host and declared OpenShift cluster, by place and layer.

    ``lists`` is :func:`takestock.readers.vsphere_lists.read_folder`'s result
    (only ``vms`` and ``hosts`` are read); ``reading`` is
    :func:`takestock.readers.openshift_export.read_folder`'s, or None; and
    ``declaration`` is described in this module's docstring. Returns
    ``{"places": {place id: {"layers": {layer id: [box]}, "zones": [{id,
    label}]}}, "software": {sw id: entry}, "envs": [env ids], "warnings":
    [str]}``.
    """
    return _Composer(lists, reading, declaration).compose()
