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
        app: {label: Applications, icon: app, sub: Web tier, role: Serves pages, sw: [example-sw],
              member_sw: [example-runtime]}   # sw on the group box, member_sw on each machine
      default: {group: other, layer: servers}
    notes: {app-prd-01: Replaced next year}
    guest_software:           # a guest type's software ids; first match wins, else the tables
      - {match: 'Windows Server 2019', sw: example-win}
    openshift:
      clusters:
        - {prefix: alpha-, id: alpha, label: Alpha platform, env: prod, home: north,
           generation: current, export: alpha, role: Runs the shop, fate: keep,
           sw: openshift-4.16, node_sw: [example-node-os], release: Release 4}
      node_roles: [{match: '-cp-', role: control plane}, {match: '-wk-', role: worker}]
      namespace_groups:
        rules: [{prefix: openshift-, group: platform}, {match: '^shop-', group: shop}]
        defs: {platform: {label: Platform, icon: gear, role: Runs the cluster, order: 9}}
        default: apps
      strip_prefixes: [openshift-]  # from namespace and workload labels
      strip_min: 4            # only when at least this many characters are left (default 1)
      hide_idle_namespaces: true   # leave out a namespace with no running pod
      component_roles: {web-api: API}
      workload_kinds: {deploymentconfig: deploymentconfig (an older kind)}
      image_software: [{match: 'registry\\.example\\.test/shop/', sw: example-shop}]
    hosts:
      models: [{match: '^esx-b', model: ProLiant DL380 Gen11, sw: example-hw}]
      clusters: {Cluster-A: {label: Hall A hosts, sub: Four-node cluster, fate: Kept}}
      cluster_defaults: {fate: Replaced with the room}   # under every host cluster's own keys
    icons: {pod: box}         # per kind; see ICONS
    subs:                     # per kind: a template, or a list of parts
      vm: ["{note:.70}", "{os}"]
      host: ["{model}", "ESXi {esxi}", "{vms:machine|machines}"]
    roles: {cluster_recovery: "A standby copy of {id}"}
    facts:                    # per kind: [label, template] or [label, template, if empty]
      vm: [[Name, "{name}"], [Cluster, "{cluster}", none]]
    text: {vm_kind: VM, running_on: "Running on the {cluster!l}"}   # any key of TEXT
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
  (``pod/<cluster id>/<ns>/<pod>``) and containers
  (``ctr/<cluster id>/<ns>/<pod>/<container>``); a running pod no workload owns
  sits under its namespace and counts as a workload of its own.
* *Physical layer*: per vSphere cluster a box (``hw/<place>/<slug>``) of its
  hosts (``host/<short name>``); in each host a copy of every machine on it
  (``phys/<place>/<name>``, its ``alt`` the machine's box and back), the
  OpenShift nodes grouped by cluster (``phys/<place>/<host>/<cluster id>``),
  and on each node of an exported cluster its pods by namespace
  (``phys/<place>/<node>/<ns>``, pods ``phys/<place>/pod/<cluster id>/<ns>/<pod>``).
  Both sides of each ``alt`` pair carry ``view``: ``physical`` on the copy in
  this layer, ``logical`` on the box it copies, so a renderer can word each
  direction of the link.
* Environment sections are ``env/<place>/<layer>/<env>``.

**Software ids.** A machine cites its guest type's lifecycle line (from
``data/software-lifecycle.yaml`` or ``data/windows-lifecycle.yaml`` through
``data/guest-os-products.yaml``), a host its ESXi line and its model's id
(``data/server-models.yaml``), a container the line its image grades to
(``data/container-images.yaml``) and any ``image_software`` id. Every id the
tables supply is returned under ``software`` in the model's lifecycle shape;
ids a declaration names are the caller's to define.

**Templates.** ``subs``, ``roles`` and ``facts`` fill a box's text from the
fields its kind has (``docs/ESTATE-BOXES.md`` lists them) with ``str.format``,
plus ``{name!l}`` (first letter in lower case) and ``{n:one|many}`` (a count
and its word). A template may be a list of parts, joined by ``TEXT["join"]``,
where a part is left out when every field it names is empty. A field no box
of the kind has is refused (:class:`TemplateError`), never drawn blank. A
group's or cluster's own ``sub``, ``role`` and ``icon`` win over the kind's,
except that a recovery copy takes ``cluster_recovery``'s sub and role where
declared.
"""

from __future__ import annotations

import re
import string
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
    "node_kind": "Cluster node (virtual machine)",
    "nodes_kind": "Group of nodes",
    "apps_kind": "What runs on a cluster",
    "workload_kind": "Workload",
    "cluster_exported": "exported",
    "cluster_not_exported": "not exported",
    "all_off": "all powered off",
    "join": " · ",
}

#: The box kinds a declaration's ``sources`` may stamp.
SOURCE_KINDS = ("vm", "group", "cluster", "nodes", "apps", "ns_group", "namespace", "workload",
                "pod", "container", "hw", "host", "phys")

#: The kinds a declaration's ``icons``, ``subs``, ``roles`` and ``facts`` may name:
#: ``node`` is a cluster's node machine (its subs, roles and facts fall back to
#: ``vm``'s; its icon is its own, ``ICONS["node"]`` by default) and
#: ``cluster_recovery`` a cluster drawn away from its home (it falls back to
#: ``cluster``).
TEMPLATE_KINDS = ("vm", "node", "group", "cluster", "cluster_recovery", "nodes", "apps",
                  "ns_group", "namespace", "workload", "pod", "container", "hw", "host")

#: Each kind's icon name, unless a declaration's ``icons`` (or a group's or
#: cluster's own ``icon``) says otherwise. Generic names a renderer maps to
#: pictures; a kind not listed gets none.
ICONS: dict[str, str] = {
    "vm": "vm", "node": "vm", "nodes": "vm", "cluster": "cluster", "apps": "cluster",
    "namespace": "ns", "workload": "container", "pod": "container", "container": "container",
    "hw": "host", "host": "host",
}

#: The fallback kind a template kind borrows from when the declaration names
#: nothing for it.
_FALLBACK = {"node": "vm", "cluster_recovery": "cluster"}

_SLUG = re.compile(r"[^a-z0-9]+")
_NAME_PARTS = re.compile(r"[-_.\s\d]+")

Box = dict[str, Any]


def _ids(value: Any) -> list[str]:
    """A declared software id or list of ids, as a list."""
    if value is None or value == "":
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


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


def _one_line(text: str) -> str:
    return " ".join(str(text).split())


def _image_short(image: str) -> str:
    """An image reference's last path segment, without its digest: ``web:1.4``."""
    return image.rsplit("/", 1)[-1].split("@", 1)[0]


class _Columns(dict):
    """A list row's columns for templates: ``{col[Memory Size]}``, heading case and spacing ignored."""

    def __missing__(self, key: str) -> str:
        return dict.get(self, vsphere_lists.heading(key), "")


class TemplateError(ValueError):
    """A declaration's template names a field its kind of box does not have."""


class _Formatter(string.Formatter):
    """``str.format`` with two additions a template may use.

    * ``{label!l}``: the value with its first letter in lower case.
    * ``{n:item|items}``: a whole number and the singular or plural word.
    """

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def get_value(self, key: Any, args: Any, kwargs: Any) -> Any:
        if isinstance(key, str) and key not in kwargs:
            raise TemplateError(f"a {self.kind} template names {{{key}}}, which a {self.kind} box "
                                f"does not have; it has {', '.join(sorted(kwargs))}")
        return super().get_value(key, args, kwargs)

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


def _empty(value: Any) -> bool:
    return value is None or value == ""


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
        self.workload_kinds = {str(k): str(v) for k, v in (os_.get("workload_kinds") or {}).items()}
        self.strip_min = int(os_.get("strip_min") or 1)
        self.hide_idle = bool(os_.get("hide_idle_namespaces"))
        self.exported = {c["cluster"]: c for c in self.reading.get("clusters") or []}
        self._pod_phys: dict[tuple[str, str, str], str] = {}
        self.guest_sw = [(re.compile(str(r["match"])), _ids(r.get("sw")))
                         for r in self.d.get("guest_software") or []]
        self.icons = {**ICONS, **{str(k): str(v) for k, v in (self.d.get("icons") or {}).items()}}
        self.subs = dict(self.d.get("subs") or {})
        self.roles = dict(self.d.get("roles") or {})
        self.fact_rows = dict(self.d.get("facts") or {})
        for key in ("icons", "subs", "roles", "facts"):
            unknown = sorted(set(self.d.get(key) or {}) - set(TEMPLATE_KINDS))
            if unknown:
                raise TemplateError(f"the declaration's {key} names {', '.join(unknown)}, which is "
                                    f"no kind of box; the kinds are {', '.join(TEMPLATE_KINDS)}")
        # Every scalar a cluster declares is a template field; one cluster's
        # missing key reads as empty rather than as a mistake.
        self.cluster_keys = sorted({str(k) for c in self.os_clusters for k, v in c.items()
                                    if isinstance(v, str | int | float)})

    # ── templates ──

    def _declared(self, table: dict, kind: str) -> Any:
        """A kind's entry in ``subs``, ``roles``, ``facts`` or ``icons``, or its fallback kind's."""
        if kind in table:
            return table[kind]
        return table.get(_FALLBACK.get(kind, ""))

    def render(self, kind: str, template: Any, fields: dict) -> str:
        """A template filled from ``fields``: a string, or a list of parts joined by
        ``TEXT["join"]``, each part left out when every field it names is empty."""
        fmt = _Formatter(kind)
        parts = template if isinstance(template, list) else [template]
        out = []
        for part in parts:
            part = str(part)
            names = [f for _lit, f, _spec, _conv in fmt.parse(part) if f is not None]
            if names and all(_empty(fmt.get_field(n, (), fields)[0]) for n in names):
                continue
            text = fmt.vformat(part, (), fields).strip()
            if text:
                out.append(text)
        return self.text["join"].join(out)

    def dress(self, box: Box, kind: str, fields: dict, own: dict | None = None) -> Box:
        """Set a box's icon, sub, role and facts from the declaration's templates for
        ``kind``; what a group's or cluster's own declaration gives (``own``) wins."""
        own = own or {}
        icon = own.get("icon") or self._declared(self.icons, kind)
        if icon:
            box["icon"] = str(icon)
        for key, table in (("sub", self.subs), ("role", self.roles)):
            template = self._declared(table, kind)
            if own.get(key):
                box[key] = str(own[key])
            elif template is not None:
                value = self.render(kind, template, fields)
                if value:
                    box[key] = value
                else:
                    box.pop(key, None)
        rows = self._declared(self.fact_rows, kind)
        if rows is not None:
            facts = []
            for row in rows:
                label, template = str(row[0]), row[1]
                value = self.render(kind, template, fields) or (str(row[2]) if len(row) > 2 else "")
                if value:
                    facts.append([label, value])
            box["facts"] = facts
        return box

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

    def place_label(self, place: str) -> str:
        """The label of the site drawn into ``place``, or the place id."""
        return next((s["label"] for s in self.sites.values() if s["place"] == place), place)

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

    def vm_fields(self, vm: dict) -> dict:
        """What a machine's templates may name."""
        r, t = vm["row"], self.text
        os_name = _f(r, "Guest OS")
        cpus, memory = _f(r, "CPUs", "CPU"), _f(r, "Memory Size", "Memory")
        ips = [i for i in re.split(r"[,\s]+", _f(r, "IP Address", "IP Addresses")) if i]
        srm_cols = [k for k in r if "vcdr" in k]
        srm = (t["srm_placeholder"] if vm["placeholder"]
               else (t["srm_protected"] if any(r[k] for k in srm_cols) else "") if srm_cols else "")
        size = t["size"].format(cpus=cpus or "?", memory=memory or "?") if cpus or memory else ""
        return {"name": vm["name"], "hostname": _f(r, "DNS Name", "Host Name"),
                "os": vsphere_lists.guest_display(self.guests, os_name) if os_name else "",
                "guest": os_name, "power": t["power_on"] if vm["on"] else t["power_off"],
                "state": _f(r, "State"), "cpus": cpus, "memory": memory, "size": size,
                "host": vm["host"], "cluster": vm["cluster"],
                "note": _one_line((self.d.get("notes") or {}).get(vm["name"]) or _f(r, "Notes")),
                "ip": ips[0] if ips else "", "srm": srm, "recovery": vm["recovery"],
                "site": self.site_label(vm["site"]), "env": vm["env"],
                "env_label": self.env_labels.get(vm["env"], vm["env"]),
                "zone": (vm["zone"] or {}).get("label", ""), "col": _Columns(r)}

    def vm_box(self, vm: dict, kind: str = "vm", extra: dict | None = None,
               member_sw: list[str] | None = None, sw: list[str] | None = None) -> Box:
        """A machine's box. ``kind`` is ``node`` for a cluster's node machine, whose
        ``extra`` fields the templates may name too; ``sw``, when given, replaces the
        guest type's software ids, and ``member_sw`` is added after them."""
        t = self.text
        f = {**self.vm_fields(vm), **(extra or {})}
        facts = [[t[k], f[v]] for k, v in (
            ("fact_hostname", "hostname"), ("fact_os", "os"), ("fact_power", "power"),
            ("fact_size", "size"), ("fact_host", "host"), ("fact_cluster", "cluster"),
            ("fact_note", "note"), ("fact_ip", "ip"), ("fact_srm", "srm"),
            ("fact_recovery", "recovery")) if f[v]]
        box: Box = {"id": vm["id"], "label": vm["name"],
                    "kindLabel": t["node_kind" if kind == "node" else "vm_kind"], "facts": facts}
        if f["os"]:
            box["sub"] = f["os"]
        if kind == "node":
            if f["role"]:
                box["role"] = f["role"]
            if f["pods"] != "":
                facts.append([t["fact_pods"], str(f["pods"])])
                box["sub"] = t["node_sub"].format(pods=f["pods"])
        ids = list(sw) if sw is not None else self.sw_for_vm(f["guest"])
        ids += [s for s in member_sw or [] if s not in ids]
        if ids:
            box["sw"] = ids
        if not vm["on"]:
            box["off"] = True
        if vm["zone"]:
            box["zone"] = vm["zone"]["id"]
        if vm["phys"]:
            box["alt"], box["view"] = vm["phys"], "logical"
        return self.stamp(self.dress(box, kind, f), "vm")

    def sw_for_vm(self, os_name: str) -> list[str]:
        """A guest type's software ids: the declaration's first ``guest_software`` rule
        that finds it, else the line the bundled tables grade it to."""
        for rx, ids in self.guest_sw:
            if os_name and rx.search(os_name):
                return list(ids)
        sid = self.sw_for_guest(os_name)
        return [sid] if sid else []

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
        member_sw = _ids(defs.get("member_sw"))
        box: Box = {"id": gid, "label": label, "kindLabel": self.text["group_kind"], "env": env,
                    "children": [self.vm_box(m, member_sw=member_sw)
                                 for m in sorted(members, key=lambda m: m["name"])]}
        if defs.get("sw"):
            box["sw"] = _ids(defs["sw"])
        if zone:
            box["zone"] = zone
        if all(not m["on"] for m in members):
            box["off"] = True
        fields = {"label": label, "n": len(members), "env": env,
                  "env_label": self.env_labels.get(env, env),
                  "zone": next(((m["zone"] or {}).get("label", "") for m in members), "")}
        own = {k: defs[k] for k in ("sub", "icon", "role") if defs.get(k)}
        return self.stamp(self.dress(box, "group", fields, own), "group")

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
                    self._pod_phys[(str(c["id"]), p["namespace"], p["name"])] = \
                        f"phys/{vm['place']}/pod/{c['id']}/{p['namespace']}/{p['name']}"

    def node_role(self, name: str, export_roles: list[str]) -> str:
        for rx, role in self.node_roles:
            if rx.search(name):
                return role
        return ", ".join(export_roles)

    def cluster_fields(self, c: dict, place: str, export: dict | None) -> dict:
        """What a cluster's templates (and those of its nodes and apps box) may name:
        every scalar the cluster's declaration gives, then what the export says."""
        t, home = self.text, str(c.get("home") or place)
        running = sum(1 for p in (export or {}).get("pods") or [] if p["status"] == "Running")
        label = str(c.get("label") or c["id"])
        return {**{k: "" for k in self.cluster_keys},
                **{str(k): v for k, v in c.items() if isinstance(v, str | int | float)},
                "id": str(c["id"]), "label": label, "platform": label, "platform_id": str(c["id"]),
                "generation": str(c.get("generation") or ""),
                "version": (export or {}).get("version") or "", "api": (export or {}).get("api") or "",
                "home": self.place_label(home), "site": self.place_label(place),
                "pods": running if export else "",
                "routes": len(export.get("routes") or []) if export else "",
                "operators": len(export.get("operators") or []) if export else "",
                "exported": t["cluster_exported"] if export else t["cluster_not_exported"],
                "recovery": (t["cluster_recovery"].format(site=self.place_label(place),
                                                          home=self.place_label(home))
                             if place != home else "")}

    def cluster_boxes(self, c: dict, place: str, members: list[dict],
                      pods_on: dict) -> tuple[Box, Box | None]:
        t, cid = self.text, str(c["id"])
        home = str(c.get("home") or place)
        recovery = place != home
        env = self.recovery_env if recovery else str(c.get("env") or self.default_env)
        export = self.exported.get(str(c.get("export") or "")) if c.get("export") else None
        export_nodes = {short(n["name"]).casefold(): n for n in (export or {}).get("nodes") or []}
        cf = self.cluster_fields(c, place, export)
        node_sw = _ids(c["node_sw"]) if "node_sw" in c else None
        node_boxes = []
        for vm in sorted(members, key=lambda m: m["name"]):
            exported_node = export_nodes.get(short(vm["name"]).casefold())
            pods: int | str = ""
            if export is not None and not recovery:
                pods = sum(1 for p in pods_on.get((export["cluster"], short(vm["name"]).casefold()),
                                                  []) if p["status"] == "Running")
            extra = {"role": self.node_role(vm["name"], (exported_node or {}).get("roles") or []),
                     "pods": pods, "platform": cf["label"], "platform_id": cid}
            node_boxes.append(self.vm_box(vm, "node", extra, sw=node_sw))
        label = cf["label"]
        facts = [[t["fact_version"], cf["version"]]] if cf["version"] else []
        if cf["api"]:
            facts.append([t["fact_api"], cf["api"]])
        if cf["generation"]:
            facts.append([t["fact_generation"], cf["generation"]])
        if recovery:
            facts.append([t["fact_recovery"], cf["recovery"]])
        all_off = all(not m["on"] for m in members)
        nodes_box = self.stamp(self.dress(
            {"id": f"{cid}@{place}/nodes", "label": t["nodes_label"], "kindLabel": t["nodes_kind"],
             "sub": t["nodes_sub"].format(n=len(node_boxes)), "children": node_boxes},
            "nodes", {**cf, "n": len(node_boxes), "off": t["all_off"] if all_off else ""}), "nodes")
        box: Box = {"id": f"{cid}@{place}", "kindLabel": t["cluster_kind"], "env": env,
                    "label": t["recovery_copy_label"].format(label=label) if recovery else label,
                    "facts": facts, "children": [nodes_box]}
        if c.get("fate"):
            box["fate"] = str(c["fate"])
        if c.get("generation"):
            box["sub"] = str(c["generation"])
        if c.get("sw"):
            box["sw"] = _ids(c["sw"])
        if recovery:
            box["envTag"] = self.recovery_env
        if all_off:
            box["off"] = True
        own = {k: c[k] for k in ("sub", "icon", "role") if c.get(k)}
        kind = "cluster_recovery" if recovery else "cluster"
        if recovery:
            # A recovery copy's sub and role are the recovery templates' where declared.
            for key, table in (("sub", self.subs), ("role", self.roles)):
                if kind in table:
                    own.pop(key, None)
        self.stamp(self.dress(box, kind, cf, own), "cluster")
        if export is None or recovery:
            return box, None
        return box, self.apps_box(cid, place, cf, env, export)

    def ns_group_of(self, ns: str) -> str:
        for rule in self.ns_rules:
            if "prefix" in rule and ns.startswith(str(rule["prefix"])):
                return str(rule["group"])
            if "match" in rule and re.search(str(rule["match"]), ns):
                return str(rule["group"])
        return self.ns_default

    def strip_label(self, name: str) -> str:
        """A namespace's or workload's label: its name without the first declared
        prefix it starts with, when at least ``strip_min`` characters are left."""
        for p in self.strip:
            if name.startswith(p) and len(name) - len(p) >= self.strip_min:
                return name[len(p):]
        return name

    def apps_box(self, cid: str, place: str, cf: dict, env: str, export: dict) -> Box:
        t = self.text
        pods = {(p["namespace"], p["name"]): p for p in export["pods"]}
        running_in = Counter(p["namespace"] for p in export["pods"] if p["status"] == "Running")
        by_group: dict[str, list[str]] = {}
        for ns in export["namespaces"]:
            if self.hide_idle and not running_in[ns]:
                continue
            by_group.setdefault(self.ns_group_of(ns), []).append(ns)
        groups = []
        for g in sorted(by_group, key=lambda g: (self.ns_defs.get(g, {}).get("order", 0), g)):
            defs = self.ns_defs.get(g, {})
            label = str(defs.get("label") or (t["default_ns_group"] if g == self.ns_default else g))
            gbox: Box = {"id": f"{cid}@{place}/apps/{g}", "kindLabel": t["ns_group_kind"],
                         "label": label,
                         "children": [self.namespace_box(cid, ns, export, pods, running_in[ns])
                                      for ns in by_group[g]]}
            own = {k: defs[k] for k in ("icon", "role", "sub") if defs.get(k)}
            fields = {"label": label, "n": len(by_group[g]),
                      "pods": sum(running_in[ns] for ns in by_group[g])}
            groups.append(self.stamp(self.dress(gbox, "ns_group", fields, own), "ns_group"))
        fields = {**cf, "cluster": cf["label"], "pods": sum(running_in.values()),
                  "namespaces": sum(len(v) for v in by_group.values())}
        box = {"id": f"{cid}@{place}/apps", "env": env, "kindLabel": t["apps_kind"],
               "label": self.render("apps", t["running_on"], fields), "children": groups}
        return self.stamp(self.dress(box, "apps", fields), "apps")

    def namespace_box(self, cid: str, ns: str, export: dict, pods: dict, running: int) -> Box:
        t = self.text
        workloads = [w for w in export["workloads"] if w["namespace"] == ns]
        children = [self.workload_box(cid, w, pods) for w in workloads]
        bare = [self.pod_box(cid, pods[(ns, name)]) for name in export["unowned"].get(ns, [])
                if pods[(ns, name)]["status"] == "Running"]
        children += bare
        label = self.strip_label(ns)
        box = {"id": f"{cid}/{ns}", "label": label, "kindLabel": t["namespace_kind"],
               "facts": [[t["fact_namespace"], ns]], "children": children}
        # A running pod no workload owns is drawn on its own, so it counts as a
        # workload of its own: the count is what the namespace box holds.
        fields = {"name": ns, "label": label, "workloads": len(children), "bare_pods": len(bare),
                  "pods": running, "full_name": ns if label != ns else ""}
        return self.stamp(self.dress(box, "namespace", fields), "namespace")

    def workload_box(self, cid: str, w: dict, pods: dict) -> Box:
        t = self.text
        role = self.component_roles.get(w["name"], "")
        owned = [pods[(w["namespace"], n)] for n in w["pods"]]
        running = [p for p in owned if p["status"] == "Running"]
        sw: list[str] = []
        for p in running:
            for ctr in p["containers"]:
                sw += [s for s in self.sw_for_image(ctr) if s not in sw]
        label = self.strip_label(w["name"])
        first = w["images"][0] if w["images"] else ""
        fields = {"name": w["name"], "label": label, "full_name": w["name"] if label != w["name"] else "",
                  "kind": w["kind"], "kind_label": self.workload_kinds.get(w["kind"], w["kind"]),
                  "role": role, "ready": w["ready"], "revision": w.get("revision") or "",
                  "age": w.get("age") or "", "schedule": w.get("schedule") or "",
                  "image": first, "image_short": _image_short(first) if first else "",
                  "images": ", ".join(w["images"]), "pods": len(running), "namespace": w["namespace"]}
        box: Box = {"id": f"{cid}/{w['namespace']}/{w['name']}", "label": label,
                    "kindLabel": t["workload_kind"],
                    "sub": " · ".join(x for x in (role, w["ready"]) if x),
                    "facts": [[t["fact_kind"], fields["kind_label"]], [t["fact_ready"], w["ready"]]]
                    + ([[t["fact_images"], fields["images"]]] if w["images"] else []),
                    "children": [self.pod_box(cid, p) for p in running]}
        if role:
            box["role"] = role
        if sw:
            box["sw"] = sw
        return self.stamp(self.dress(box, "workload", fields), "workload")

    def pod_box(self, cid: str, p: dict) -> Box:
        t = self.text
        box: Box = {"id": f"pod/{cid}/{p['namespace']}/{p['name']}", "label": p["name"],
                    "kindLabel": t["pod_kind"], "sub": p["status"],
                    "facts": [[t["fact_status"], p["status"]], [t["fact_node"], p["node"]]],
                    "children": [self.container_box(cid, p, c) for c in p["containers"]]}
        alt = self._pod_phys.get((cid, p["namespace"], p["name"]))
        if alt:
            box["alt"], box["view"] = alt, "logical"
        fields = {"name": p["name"], "status": p["status"], "node": p["node"],
                  "node_short": short(p["node"]), "owner": p["owner"], "namespace": p["namespace"],
                  "workload": p.get("workload") or "", "containers": len(p["containers"])}
        return self.stamp(self.dress(box, "pod", fields), "pod")

    def container_box(self, cid: str, pod: dict, c: dict) -> Box:
        t = self.text
        facts = [[t[k], c[v]] for k, v in (("fact_image", "image"), ("fact_registry", "registry"),
                                           ("fact_repository", "repository"), ("fact_tag", "tag"),
                                           ("fact_digest", "digest")) if c[v]]
        box: Box = {"id": f"ctr/{cid}/{pod['namespace']}/{pod['name']}/{c['name']}",
                    "label": c["name"] or c["repository"],
                    "kindLabel": t["container_kind"], "sub": c["tag"] or c["repository"],
                    "facts": facts}
        sw = self.sw_for_image(c)
        if sw:
            box["sw"] = sw
        fields = {"name": c["name"], "image": c["image"], "image_short": _image_short(c["image"]),
                  "registry": c["registry"], "repository": c["repository"], "tag": c["tag"],
                  "digest": c["digest"], "pod": pod["name"], "namespace": pod["namespace"]}
        return self.stamp(self.dress(box, "container", fields), "container")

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
            decl = {**(hosts_decl.get("cluster_defaults") or {}),
                    **((hosts_decl.get("clusters") or {}).get(cluster) or {})}
            zone = self.zone_of(cluster, not cluster)
            label = str(decl.get("label") or cluster or t["standalone_cluster"])
            box: Box = {"id": f"hw/{place}/{slug(cluster) or 'standalone'}", "_cluster": cluster,
                        "label": label, "kindLabel": t["hw_kind"],
                        "sub": t["hw_sub"].format(n=len(boxes)), "children": boxes}
            if zone:
                box["zone"] = zone["id"]
            if decl.get("fate"):
                box["fate"] = str(decl["fate"])
            own = {k: decl[k] for k in ("sub", "icon", "role") if decl.get(k)}
            fields = {"cluster": cluster, "label": label, "n": len(boxes),
                      "site": self.site_label(site), "zone": (zone or {}).get("label", "")}
            out.append(self.stamp(self.dress(box, "hw", fields, own), "hw"))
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
        fields = {"name": host, "model": model_name, "esxi": version,
                  "cpus": _f(r, "CPU Cores", "CPUs", "Cores"),
                  "memory": _f(r, "Memory Size", "Memory Size (MB)", "Memory Size (GB)", "Memory",
                               "Memory Capacity"),
                  "vms": len(vms), "uptime": _f(r, "Uptime"), "cert": _f(r, "Certificate Valid To"),
                  "cluster": vsphere_lists.field(r, "Cluster"), "site": self.place_label(place),
                  "col": _Columns(r)}
        facts = [[t[k], str(fields[v])] for k, v in (
            ("fact_model", "model"), ("fact_esxi", "esxi"), ("fact_cpus", "cpus"),
            ("fact_memory", "memory"), ("fact_vms", "vms"), ("fact_uptime", "uptime"),
            ("fact_cert", "cert")) if fields[v] != ""]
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
            children.append(self._icon(self.stamp({"id": f"phys/{place}/{host}/{cid}",
                                                   "label": str(c.get("label") or cid),
                                                   "kindLabel": t["cluster_kind"],
                                                   "children": copies}, "phys"), "cluster"))
        box: Box = {"id": f"host/{host}", "label": host, "kindLabel": t["host_kind"],
                    "facts": facts, "children": children}
        if model_name:
            box["sub"] = model_name
        if sw:
            box["sw"] = sw
        return self.stamp(self.dress(box, "host", fields), "host")

    def _icon(self, box: Box, kind: str) -> Box:
        """A physical-view copy drawn with the icon of the kind it copies."""
        icon = self._declared(self.icons, kind)
        if icon:
            box["icon"] = str(icon)
        return box

    def copy_box(self, vm: dict) -> Box:
        box: Box = {"id": vm["phys"], "label": vm["name"], "kindLabel": self.text["copy_kind"],
                    "alt": vm["id"], "view": "physical", "envTag": vm["env"]}
        if not vm["on"]:
            box["off"] = True
        return self._icon(self.stamp(box, "phys"), "node" if vm["os_cluster"] is not None else "vm")

    def node_pods(self, cid: str, place: str, node: str, export: dict, pods_on: dict) -> list[Box]:
        by_ns: dict[str, list[dict]] = {}
        for p in pods_on.get((export["cluster"], short(node).casefold()), []):
            if p["status"] == "Running":
                by_ns.setdefault(p["namespace"], []).append(p)
        out = []
        for ns, pods in sorted(by_ns.items()):
            kids = []
            for p in pods:
                pid = f"phys/{place}/pod/{cid}/{p['namespace']}/{p['name']}"
                kids.append(self._icon(self.stamp(
                    {"id": pid, "label": p["name"], "kindLabel": self.text["pod_kind"],
                     "alt": f"pod/{cid}/{p['namespace']}/{p['name']}", "view": "physical"},
                    "phys"), "pod"))
            out.append(self._icon(self.stamp(
                {"id": f"phys/{place}/{node}/{ns}", "label": self.strip_label(ns),
                 "kindLabel": self.text["namespace_kind"],
                 "facts": [[self.text["fact_namespace"], ns]], "children": kids}, "phys"),
                "namespace"))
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
