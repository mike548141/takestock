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

**The declaration** (every key optional; :mod:`takestock.estate_declaration`
checks it first, and a mistake in it stops :func:`compose` with
:class:`DeclarationError`)::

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
      cluster: ["{generation}", "{release}"]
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
  plain id and the others getting ``@<zone>``. A node of a declared OpenShift
  cluster is drawn instead in the cluster's box (``<cluster id>@<place>``), in
  its ``nodes`` group (``<cluster id>@<place>/nodes``) and its environment,
  saying how many pods the export schedules on it. A node is a machine whose
  name starts with the cluster's ``prefix`` and which the cluster's export
  lists as one; the prefix alone decides only where there is no node list or
  none of it matches.
* *Recovery copies.* A machine powered off at one site while the same name
  runs powered on at another, and every Site Recovery Manager placeholder, is
  drawn in the recovery environment with a fact saying why. A cluster drawn
  at a place that is not its ``home`` is labelled a recovery copy, drawn in
  the recovery environment, and tagged with it; with no ``home`` declared it
  is the place with the most powered-on nodes. A declared home is followed
  where the machines' power state disagrees, with a warning. Pods are drawn
  and counted only on a node machine that is not powered off.
* *Software layer*, for an exported cluster at its home: a "running on" box
  (``<cluster id>@<place>/apps``) holding namespace groups
  (``<cluster id>@<place>/apps/<group>``), namespaces (``<cluster id>/<ns>``),
  workloads (``<cluster id>/<ns>/<workload>``), their running pods
  (``pod/<cluster id>/<ns>/<pod>``) and containers
  (``ctr/<cluster id>/<ns>/<pod>/<container>``). Running pods whose owner the
  workloads export does not list share one box per owner
  (``<cluster id>/<ns>/<owner>``), which counts as one workload; a running pod
  with no owner sits under its namespace and counts as a workload of its own.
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

No two boxes share an id: things that would each get ``@`` and what tells them
apart, with a warning. A count whose file or column was not read is empty,
never 0, and ``warnings`` says what was not read, placed or identified.

**Software ids.** A machine cites its guest type's lifecycle line (from
``data/software-lifecycle.yaml`` or ``data/windows-lifecycle.yaml`` through
``data/guest-os-products.yaml``), a host its ESXi line and its model's id
(``data/server-models.yaml``), a container the line its image grades to
(``data/container-images.yaml``). A ``guest_software`` or ``image_software``
rule replaces that grading. Every id the tables supply is returned under
``software``: ``eos`` the end of full support, where security fixes end later;
``eol`` the end of security fixes for everyone; ``extOffer`` and
``extOfferNote`` an extension the vendor sells, which is never support anyone
is known to hold. Ids a declaration names are the caller's to define.

**Templates.** ``subs``, ``roles`` and ``facts`` fill a box's text from the
fields its kind has (``docs/ESTATE-BOXES.md`` lists them) in ``str.format``'s
syntax, held to a field's name or ``col[<heading>]``, plus ``{name!l}`` (first
letter in lower case) and ``{n:one|many}`` (a count and its word). A template
may be a list of parts, joined by ``TEXT["join"]``, where a part is left out
when every field it names is empty. A field no box of the kind has is refused
(:class:`TemplateError`), never drawn blank. A group's or cluster's own
``sub``, ``role`` and ``icon`` win over the kind's, except that a recovery copy
takes ``cluster_recovery``'s sub and role where declared.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from typing import Any

from . import config, estate_declaration, lifecycle
from .estate_declaration import DeclarationError, Formatter, TemplateError
from .readers import openshift_export, vsphere_lists

__all__ = ["ICONS", "SOURCE_KINDS", "TEMPLATE_KINDS", "TEXT", "DeclarationError", "TemplateError",
           "compose"]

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
    "unlisted_kind": "Owner not in the workloads export",
    "cluster_exported": "exported",
    "cluster_not_exported": "not exported",
    "all_off": "all powered off",
    "join": " · ",
}

#: The box kinds a declaration's ``sources`` may stamp.
SOURCE_KINDS = estate_declaration.SOURCE_KINDS

#: The kinds a declaration's ``icons``, ``subs``, ``roles`` and ``facts`` may name.
TEMPLATE_KINDS = estate_declaration.TEMPLATE_KINDS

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

#: The kinds of OpenShift export file whose content is drawn or counted.
_DRAWN_KINDS = ("cluster", "nodes", "pods", "workloads", "routes", "operators")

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


def _empty(value: Any) -> bool:
    return value is None or value == ""


def _headings(sites: dict[str, list[dict]] | None) -> set[str]:
    """Every folded column heading the rows of one list have, whichever site's."""
    return {h for rows in (sites or {}).values() for r in rows for h in r}


class _Composer:
    def __init__(self, lists: dict, reading: dict | None, declaration: dict | None) -> None:
        self.lists = lists or {}
        self.reading = reading or {}
        self.d, self.own_keys = estate_declaration.own_keys_out(declaration or {})
        read = {"vm": _headings(self.lists.get("vms")), "host": _headings(self.lists.get("hosts"))}
        estate_declaration.check(self.d, TEXT, {k: v for k, v in read.items() if v})
        self.text = {**TEXT, **{str(k): str(v) for k, v in (self.d.get("text") or {}).items()
                              if v is not None}}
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
        self._ungraded_hosts: Counter[tuple[str, str]] = Counter()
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
        self.image_sw = [(re.compile(str(r["match"])), _ids(r["sw"]))
                         for r in os_.get("image_software") or []]
        self.workload_kinds = {str(k): str(v) for k, v in (os_.get("workload_kinds") or {}).items()}
        self.strip_min = os_.get("strip_min") or 1
        self.hide_idle = bool(os_.get("hide_idle_namespaces"))
        self.exported = {c["cluster"]: c for c in self.reading.get("clusters") or []}
        # Cluster id -> the columns of its pods file that are not known (all of them, with no file).
        self.pods_without: dict[str, set[str]] = {str(c["id"]): self._pods_without(c)
                                                  for c in self.os_clusters}
        self._pod_phys: dict[tuple[str, str, str], str] = {}
        self.home: dict[str, str] = {}             # cluster id -> the place it runs at
        self.recovery: dict[str, set[str]] = {}    # cluster id -> the places with a standby copy
        self.guest_sw = [(re.compile(str(r["match"])), _ids(r.get("sw")))
                         for r in self.d.get("guest_software") or []]
        self.icons = {**ICONS, **{str(k): str(v) for k, v in (self.d.get("icons") or {}).items()}}
        self.subs = dict(self.d.get("subs") or {})
        self.roles = dict(self.d.get("roles") or {})
        self.fact_rows = dict(self.d.get("facts") or {})
        # Every scalar a cluster declares is a template field; one cluster's
        # missing key reads as empty rather than as a mistake.
        self.cluster_keys = sorted({k for c in self.os_clusters
                                    for k in estate_declaration.cluster_scalars(c)})
        self._homes()

    # ── templates ──

    def _declared(self, table: dict, kind: str) -> Any:
        """A kind's entry in ``subs``, ``roles``, ``facts`` or ``icons``, or its fallback kind's."""
        if kind in table:
            return table[kind]
        return table.get(_FALLBACK.get(kind, ""))

    def render(self, kind: str, template: Any, fields: dict) -> str:
        """A template filled from ``fields``: a string, or a list of parts joined by
        ``TEXT["join"]``, each part left out when every field it names is empty."""
        fmt = Formatter(kind)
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

    def say(self, key: str, **fields: Any) -> str:
        """One of the sentences in ``TEXT`` (or the declaration's own), filled."""
        return Formatter("text").vformat(self.text[key], (), fields)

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

    def _homes(self) -> None:
        """Refuse a cluster's ``home`` that is no place: every box of the cluster would be a
        recovery copy's, and nothing it runs would be drawn."""
        places = sorted({s["place"] for s in self.sites.values()})
        for c in self.os_clusters:
            home = str(c.get("home") or "")
            if home and places and home not in places:
                hint = next((s["place"] for label, s in self.sites.items()
                             if home.casefold() in (label.casefold(), s["label"].casefold())), "")
                raise DeclarationError(
                    f"OpenShift cluster {c['id']} has home {home!r}, which is no place a site draws "
                    f"into; the places are {', '.join(places)}"
                    + (f" ({home!r} is a site's label: its place is {hint!r})" if hint else ""))

    def stamp(self, box: Box, kind: str) -> Box:
        src = (self.d.get("sources") or {}).get(kind) or {}
        if src.get("src"):
            box["src"] = _ids(src["src"])
        if src.get("prov"):
            box["prov"] = _ids(src["prov"])
        return box

    def distinct(self, items: list[dict], key: str, plain: Callable[[dict], str],
                 *tell_apart: Callable[[dict], str]) -> None:
        """Give each item its box id, in ``item[key]``.

        An item whose ``plain`` id no other has keeps it. Items that would share
        one each get ``<plain id>@<what tells them apart>``: the first of
        ``tell_apart`` that differs between them all, or their order in the
        export when none does. A warning names the ids, because one of them may
        have been the plain id before the other thing appeared.
        """
        by_id: dict[str, list[dict]] = {}
        for item in items:
            by_id.setdefault(plain(item), []).append(item)
        for pid, same in by_id.items():
            if len(same) == 1:
                same[0][key] = pid
                continue
            marks = [str(n) for n in range(1, len(same) + 1)]
            for tell in tell_apart:
                told = [tell(item) or "none" for item in same]
                if len(set(told)) == len(told):
                    marks = told
                    break
            for item, mark in zip(same, marks, strict=True):
                item[key] = f"{pid}@{mark}"
            self.warnings.append(f"{len(same)} things would share the box id {pid!r}, so they are "
                                 f"drawn as {', '.join(str(item[key]) for item in same)}.")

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

    def export_of(self, c: dict) -> dict | None:
        """The reading of cluster ``c``'s exports, or None when it names none or none was read."""
        return self.exported.get(str(c["export"])) if c.get("export") else None

    def _pods_without(self, c: dict) -> set[str]:
        export = self.export_of(c)
        if export is None or "pods" in openshift_export.unread_kinds(export):
            return {str(col) for col in openshift_export.READS["pods"].optional}
        return openshift_export.unread_columns(export, "pods")

    def listed_nodes(self, c: dict) -> set[str]:
        """The short names, folded, of the nodes cluster ``c``'s export lists; empty when not known."""
        return {short(n["name"]).casefold() for n in (self.export_of(c) or {}).get("nodes") or []}

    def os_cluster_of(self, name: str) -> dict | None:
        """The cluster a machine's name makes it a node of: the longest ``prefix`` it starts
        with, a cluster whose export lists the machine first."""
        folded = name.casefold()
        hits = [c for c in self.os_clusters if folded.startswith(str(c.get("prefix") or "\0").casefold())]
        return max(hits, key=lambda c: (short(folded) in self.listed_nodes(c), len(str(c["prefix"]))),
                   default=None)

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

    def _entry(self, name: str, version: str, dates: dict) -> dict:
        """A software entry's name and dates; ``dates`` is :func:`lifecycle.line_dates`'s shape.

        An extension that has to be bought is ``extOffer``, never ``ext``: the
        tables know what a vendor sells, not what anyone holds.
        """
        entry: dict[str, Any] = {"name": name, "version": version}
        if dates["full"]:
            entry["eos"] = dates["full"]
        if dates["security"]:
            entry["eol"] = dates["security"]
        paid = dates["paid"]
        if paid:
            entry["extOffer"] = paid[-1][0]
            entry["extOfferNote"] = (paid[0][1] if len(paid) == 1 else
                                     "; then ".join(f"{what} to {until}" for until, what in paid))
        if dates["minimum"]:
            entry["note"] = ("The source gives the end of security fixes as a minimum, so it may "
                             "be later.")
        if dates["variants"]:
            entry["note"] = ("No date is given: the sources read this release in more than one "
                             f"way ({'; '.join(dates['variants'])}).")
        return entry

    def _line_entry(self, line: dict, name: str) -> dict:
        tail = str(line["id"]).rsplit("-", 1)[-1]
        entry = self._entry(name, tail if tail[:1].isdigit() else "", lifecycle.line_dates(line))
        sources = self.table.get("sources") or {}
        src: dict = next((sources[v["source"]] for v in line.get("variants") or []
                    if v.get("source") in sources), {})
        if src.get("url"):
            entry["url"] = str(src["url"])
            entry["src"] = str(src.get("says") or "")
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
        look = vsphere_lists.guest_lookup(self.table, os_name, self.guests)
        if "windows" in look:
            row = lifecycle.windows_product_row(self.windows, look["windows"])
            if row is None:
                return ""
            sid = slug(str(row["product"]))
            self.software.setdefault(sid, self._entry(str(row["product"]), "",
                                                      lifecycle.windows_dates(row)))
            return sid
        name = (vsphere_lists.guest_entry(self.guests, os_name).get("product")
                or vsphere_lists.guest_display(self.guests, os_name))
        return self.sw_for_line(look["kind"], look["product"], look["version"], str(name))

    def sw_for_model(self, model: str, declared: str = "") -> tuple[str, str]:
        """(software id, display name) for a server model. A ``declared`` id is the caller's to
        define, so the table gives the model its name and no entry."""
        folded = " ".join(model.split()).casefold()
        for row in self.models.get("models") or []:
            m = " ".join(str(row["model"]).split()).casefold()
            maker = str(row.get("maker") or "").casefold()
            if folded in (m, f"{maker} {m}") or (maker and folded.endswith(" " + m)):
                name = str(row.get("name") or row["model"])
                if declared:
                    return declared, name
                entry: dict[str, Any] = {"name": name, "version": ""}
                if row.get("eos"):
                    entry["eos"] = str(row["eos"])
                if row.get("note"):
                    entry["note"] = str(row["note"])
                self.software.setdefault(str(row["id"]), entry)
                return str(row["id"]), name
        return declared, model

    def sw_for_image(self, ctr: dict) -> list[str]:
        """A container's software ids: every ``image_software`` rule that finds its image, else
        the line the bundled tables grade it to."""
        out = list(dict.fromkeys(sid for rx, ids in self.image_sw if rx.search(ctr["image"])
                                 for sid in ids))
        if not out:
            found = openshift_export.image_product(self.images, ctr["repository"], ctr["tag"])
            if found and found["version"]:
                sid = self.sw_for_line(found["kind"], found["product"], found["version"],
                                       found["product"])
                out = [sid] if sid else []
        if not out and id(ctr) not in self._seen_containers:   # a workload and its pods both ask
            self._unnamed_images[ctr["repository"] or ctr["image"]] += 1
        self._seen_containers.add(id(ctr))
        return out

    # ── the machines ──

    def host_records(self) -> list[dict]:
        """Every host row with its site, place, names, cluster and box id, and room for its machines."""
        out = []
        for site, rows in sorted((self.lists.get("hosts") or {}).items()):
            for r in rows:
                name = vsphere_lists.field(r, "Name")
                out.append({"site": site, "place": self.place(site), "name": name,
                            "short": short(name), "cluster": vsphere_lists.field(r, "Cluster"),
                            "row": r, "vms": []})
        self.distinct(out, "id", lambda h: f"host/{h['short']}", lambda h: h["site"],
                      lambda h: h["name"])
        return out

    def machines(self, hosts: list[dict]) -> list[dict]:
        """Every machine, on its own site's host where that host is listed."""
        by_name: dict[tuple[str, str], list[dict]] = {}
        for h in hosts:
            by_name.setdefault((h["site"], h["short"].casefold()), []).append(h)
        running: dict[str, set[str]] = {}
        out = []
        for site, rows in sorted((self.lists.get("vms") or {}).items()):
            for r in rows:
                name = vsphere_lists.field(r, "Name")
                if not name:
                    continue
                host = _f(r, "Host")
                # The host's full name first; its short name only where one host has it.
                named = by_name.get((site, short(host).casefold())) or []
                exact = [h for h in named if h["name"].casefold() == host.casefold()]
                listed = exact[0] if exact else named[0] if len(named) == 1 else None
                vm = {"site": site, "place": self.place(site), "name": name, "row": r,
                      "on": vsphere_lists.powered_on(r),
                      "placeholder": vsphere_lists.is_placeholder(r),
                      "host": short(host), "cluster": _f(r, "Cluster") or (listed or {}).get("cluster", ""),
                      "phys": "", "pods": None}
                # A row that gives no State leaves open whether the machine runs.
                vm["off"] = bool(_f(r, "State")) and not vm["on"]
                vm["dark"] = vm["placeholder"] or vm["off"]
                if listed is not None:
                    listed["vms"].append(vm)
                if vm["on"] and not vm["placeholder"]:
                    running.setdefault(name.casefold(), set()).add(site)
                out.append(vm)
        self.distinct(out, "id", lambda v: f"vm/{v['site']}/{v['name']}")
        self.distinct([v for h in hosts for v in h["vms"]], "phys",
                      lambda v: f"phys/{v['place']}/{v['name']}", lambda v: v["site"])
        for vm in out:
            elsewhere = sorted(running.get(vm["name"].casefold(), set()) - {vm["site"]})
            other = ", ".join(self.site_label(s) for s in elsewhere)
            vm["recovery"] = ""
            if vm["placeholder"]:
                vm["recovery"] = (self.say("placeholder_reason", other=other) if other
                                  else self.text["placeholder_reason_alone"])
            elif vm["off"] and elsewhere:
                vm["recovery"] = self.say("recovery_reason", other=other)
            vm["env"] = self.recovery_env if vm["recovery"] else self.env_of(vm["name"])
            vm["zone"] = self.zone_of(vm["cluster"], bool(vm["host"]) and not vm["cluster"])
            vm["os_cluster"] = self.os_cluster_of(vm["name"])
        for c in self.os_clusters:
            self.settle_cluster(c, [vm for vm in out if vm["os_cluster"] is c])
        return out

    def settle_cluster(self, c: dict, members: list[dict]) -> None:
        """Which of the machines cluster ``c``'s prefix finds are its nodes, where its home is,
        which places hold a recovery copy, and which machine each node's pods are on."""
        cid, listed = str(c["id"]), self.listed_nodes(c)
        export = self.export_of(c)
        if not members:
            self.warnings.append(
                f"OpenShift cluster {cid} is not drawn: no machine's name starts with its prefix "
                f"{str(c.get('prefix') or '')!r}" + (", so what its export says it runs is not drawn "
                                                     "either." if export else "."))
            return
        if listed:
            others = [vm for vm in members if short(vm["name"]).casefold() not in listed]
            absent = listed - {short(vm["name"]).casefold() for vm in members}
            if len(others) == len(members):
                self.warnings.append(
                    f"None of the machines OpenShift cluster {cid}'s prefix finds has the name of a "
                    "node in its export, so they are drawn as its nodes by their prefix alone, with "
                    "no pods.")
            else:
                for vm in others:
                    vm["os_cluster"] = None
                members = [vm for vm in members if vm["os_cluster"] is c]
                if others:
                    self.warnings.append(
                        f"OpenShift cluster {cid}'s export does not list "
                        f"{', '.join(sorted({vm['name'] for vm in others}))}, whose names start with "
                        "its prefix, so they are drawn as ordinary machines and not as its nodes.")
                if absent:
                    self.warnings.append(
                        f"No machine was found for {', '.join(sorted(absent))}, which OpenShift "
                        f"cluster {cid}'s export lists as nodes, so the pods on them have no place "
                        "in the physical view.")
        elif export:
            self.warnings.append(
                f"OpenShift cluster {cid}'s export gives no list of nodes, so the machines whose "
                "names start with its prefix are drawn as its nodes by their prefix alone.")
        lit = Counter(vm["place"] for vm in members if not vm["dark"])
        places = {vm["place"] for vm in members}
        declared = str(c.get("home") or "")
        home = declared or min(places, key=lambda p: (-lit[p], p))
        self.home[cid] = home
        # With no home declared, only a place where nothing runs is called a copy.
        self.recovery[cid] = {p for p in places if p != home and (declared or not lit[p])}
        for vm in members:
            vm["env"] = self.cluster_env(c, vm["place"])
        self._warn_home(c, places, lit)
        if export is None or "NODE" in self.pods_without[cid]:
            return
        pods: dict[str, list[dict]] = {}
        for p in export["pods"]:
            if p["node"]:
                pods.setdefault(short(p["node"]).casefold(), []).append(p)
        by_node: dict[str, list[dict]] = {}
        for vm in members:
            node = short(vm["name"]).casefold()
            if not vm["dark"] and (node in listed or node in pods):
                by_node.setdefault(node, []).append(vm)
        for node, machines in by_node.items():
            runs = min(machines, key=lambda vm: (vm["place"] != home, vm["site"]))
            runs["pods"] = [p for p in pods.get(node, []) if p["status"] == "Running"]
            for p in runs["pods"] if runs["phys"] else []:
                self._pod_phys[(cid, p["namespace"], p["name"])] = \
                    f"phys/{runs['place']}/pod/{cid}/{p['namespace']}/{p['name']}"

    def _warn_home(self, c: dict, places: set[str], lit: Counter[str]) -> None:
        """Say where a cluster's home and the machines' power state disagree."""
        cid, home = str(c["id"]), self.home[str(c["id"])]
        on = [self.place_label(p) for p in sorted(places) if lit[p]]
        if home not in places:
            self.warnings.append(
                f"OpenShift cluster {cid} has no machine at its home, {self.place_label(home)}, so "
                "what runs on it is not drawn.")
        elif on and not lit[home]:
            self.warnings.append(
                f"OpenShift cluster {cid}'s machines at its home, {self.place_label(home)}, are all "
                f"powered off or placeholders, while some are powered on at {', '.join(on)}, which "
                "is drawn as a recovery copy. Check which is its home now.")
        elif len(on) > 1:
            self.warnings.append(
                f"OpenShift cluster {cid} has machines powered on at {', '.join(on)}; its home is "
                f"taken to be {self.place_label(home)}.")

    def cluster_env(self, c: dict, place: str) -> str:
        """The environment cluster ``c`` is drawn in at ``place``."""
        return (self.recovery_env if place in self.recovery[str(c["id"])]
                else str(c.get("env") or self.default_env))

    def vm_fields(self, vm: dict) -> dict:
        """What a machine's templates may name."""
        r, t = vm["row"], self.text
        os_name = _f(r, "Guest OS")
        cpus, memory = _f(r, "CPUs", "CPU"), _f(r, "Memory Size", "Memory")
        ips = [i for i in re.split(r"[,\s]+", _f(r, "IP Address", "IP Addresses")) if i]
        srm_cols = [k for k in r if "vcdr" in k]
        srm = (t["srm_placeholder"] if vm["placeholder"]
               else (t["srm_protected"] if any(r[k] for k in srm_cols) else "") if srm_cols else "")
        size = self.say("size", cpus=cpus or "?", memory=memory or "?") if cpus or memory else ""
        return {"name": vm["name"], "hostname": _f(r, "DNS Name", "Host Name"),
                "os": vsphere_lists.guest_display(self.guests, os_name) if os_name else "",
                "guest": os_name, "power": t["power_on"] if vm["on"] else t["power_off"] if vm["off"] else "",
                "state": _f(r, "State"), "cpus": cpus, "memory": memory, "size": size,
                "host": vm["host"], "cluster": vm["cluster"],
                "note": _one_line((self.d.get("notes") or {}).get(vm["name"]) or _f(r, "Notes")),
                "ip": ips[0] if ips else "", "srm": srm, "recovery": vm["recovery"],
                "site": self.site_label(vm["site"]), "env": vm["env"],
                "env_label": self.env_labels.get(vm["env"], vm["env"]),
                "zone": (vm["zone"] or {}).get("label", ""), "col": r}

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
                box["sub"] = self.say("node_sub", pods=f["pods"])
        ids = list(sw) if sw is not None else self.sw_for_vm(f["guest"])
        ids += [s for s in member_sw or [] if s not in ids]
        if ids:
            box["sw"] = ids
        if vm["off"]:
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

        hosts = self.host_records()
        vms = self.machines(hosts)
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

        drawn: list[dict[str, Any]] = [{"key": key, "layer": key[1]} for key in groups]
        self.distinct(drawn, "id", lambda g: "grp/{0}/{2}/{3}".format(*g["key"]),
                      lambda g: g["layer"])
        for g, ((place, layer, env, group), members) in zip(drawn, groups.items(), strict=True):
            zone_counts = Counter((m["zone"] or {}).get("id", "") for m in members)
            ranked = sorted(zone_counts, key=lambda z: (-zone_counts[z], z))
            for zone in ranked:
                part = [m for m in members if (m["zone"] or {}).get("id", "") == zone]
                gid = g["id"] + ("" if zone == ranked[0] else f"@{zone}")
                layer_list(place, layer).setdefault(env, []).append(
                    self.group_box(gid, group, env, zone, part))

        for (cid, place), members in nodes.items():
            c = next(c for c in self.os_clusters if str(c["id"]) == cid)
            box, apps = self.cluster_boxes(c, place, members)
            layer_list(place, self.layer("servers")).setdefault(box["env"], []).append(box)
            if apps is not None:
                layer_list(place, self.layer("software")).setdefault(box["env"], []).append(apps)

        for hw in self.physical(hosts):
            place = hw.pop("_place")
            add_zone(place, hw.pop("_zone"))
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
        self._check_ids(out_places)
        self.warnings += self._warnings()
        envs = sorted({vm["env"] for vm in vms} | {str(c.get("env") or self.default_env)
                                                   for c in self.os_clusters}, key=self._env_rank)
        return {"places": out_places, "software": dict(sorted(self.software.items())),
                "envs": envs, "warnings": self.warnings}

    def _check_ids(self, places: dict[str, dict]) -> None:
        """Stop rather than return two boxes with one id: a link to it would reach either."""
        seen: dict[str, Box] = {}

        def walk(boxes: list[Box]) -> None:
            for b in boxes:
                if b["id"] in seen:
                    raise DeclarationError(
                        f"two boxes have the id {b['id']!r}: {seen[b['id']].get('label')!r} and "
                        f"{b.get('label')!r}. Change the declared cluster, group or place id they "
                        "share.")
                seen[b["id"]] = b
                walk(b.get("children") or [])
        for p in places.values():
            for boxes in p["layers"].values():
                walk(boxes)

    def _warnings(self) -> list[str]:
        """What was not read, and what the picture could not place or identify, one line each."""
        out = [f"Nothing in one vSphere list export is drawn: {u}."
               for u in self.lists.get("unreadable") or []]
        out += [f"Not everything in one vSphere list export is drawn: {g}."
                for g in self.lists.get("gaps") or []]
        read = set(self.lists.get("vms") or {}) | set(self.lists.get("hosts") or {})
        for label in self.d.get("sites") or {}:
            if label not in read:
                out.append(f"The declaration names site {label!r}, but no list with that label was "
                           "read.")
        names = self._read_names() | estate_declaration.values(self.d)
        passed = sorted(k for k in set(self.own_keys) if k.casefold() in names)
        if passed:
            out.append(f"The declaration has {', '.join(map(repr, passed))} as a key, passed over as "
                       "every key starting 'x-' is, but something read has that name, or the "
                       "declaration names it elsewhere.")
        for cid, key in estate_declaration.unused_cluster_keys(self.d):
            out.append(f"OpenShift cluster {cid} declares {key!r}, which is not one of a cluster's "
                       "own keys and which no template names.")
        for c in self.os_clusters:
            label = str(c.get("export") or "")
            if label and label not in self.exported:
                out.append(f"OpenShift cluster {c['id']} names export {label!r}, but no export "
                           "with that label was read, so its namespaces and pods are not drawn.")
        named = {str(c.get("export") or "") for c in self.os_clusters}
        for label, export in self.exported.items():
            if label not in named:
                out.append(f"An OpenShift export labelled {label!r} was read, but no declared "
                           "cluster names it, so it is not drawn.")
                continue
            missing = [k for k in export.get("missing") or [] if k in _DRAWN_KINDS]
            if missing:
                out.append(f"OpenShift export {label!r} has no file for {', '.join(missing)}, so "
                           "what only they would show is not drawn and not counted.")
            for u in export.get("unread") or []:
                out.append(f"OpenShift export file {u['file']} was not read in full: {u['why']}.")
        for (what, name), n in sorted(self._ungraded_hosts.items()):
            out.append(f"{n} host(s) give {what} {name!r}, which no table lists, so they cite no "
                       "entry for it.")
        for name, n in sorted(self._ungraded_guests.items()):
            out.append(f"{n} machine(s) give guest type {name!r}, which no table grades, so they "
                       "cite no operating system support dates.")
        for repo, n in sorted(self._unnamed_images.items()):
            out.append(f"{n} container(s) run image {repo!r}, which no table or declared rule "
                       "ties to a graded product and version, so they cite no software.")
        return out

    def _read_names(self) -> set[str]:
        """Every name in what was read that a key of the declaration can be, in lower case."""
        lists = [(self.lists.get(k) or {}) for k in ("vms", "hosts")]
        rows = [r for sites in lists for site in sites.values() for r in site]
        held = [(o, keys) for e in self.exported.values() for what, keys in (
            ("workloads", ("name", "kind")), ("pods", ("owner", "owner_kind")))
            for o in e.get(what) or []]
        return {name.casefold() for name in (
            *(str(label) for sites in lists for label in sites),
            *(_f(r, k) for r in rows for k in ("Name", "Cluster")),
            *(str(o.get(k) or "") for o, keys in held for k in keys))}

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
        if all(m["off"] for m in members):
            box["off"] = True
        fields = {"label": label, "n": len(members), "env": env,
                  "env_label": self.env_labels.get(env, env),
                  "zone": next(((m["zone"] or {}).get("label", "") for m in members), "")}
        own = {k: defs[k] for k in ("sub", "icon", "role") if defs.get(k)}
        return self.stamp(self.dress(box, "group", fields, own), "group")

    def node_role(self, name: str, export_roles: list[str]) -> str:
        for rx, role in self.node_roles:
            if rx.search(name):
                return role
        return ", ".join(export_roles)

    def cluster_fields(self, c: dict, place: str, export: dict | None) -> dict:
        """What a cluster's templates (and those of its nodes and apps box) may name:
        every scalar the cluster's declaration gives, then what the export says."""
        t, home = self.text, self.home[str(c["id"])]
        label = str(c.get("label") or c["id"])
        # A count is empty, not 0, where the export has no file for it.
        unread = openshift_export.unread_kinds(export) if export else set()

        def count(kind: str, n: int) -> int | str:
            return "" if export is None or kind in unread else n

        e = export or {}
        return {**{k: "" for k in self.cluster_keys},
                **estate_declaration.cluster_scalars(c),
                "id": str(c["id"]), "label": label, "platform": label, "platform_id": str(c["id"]),
                "generation": str(c.get("generation") or ""),
                "version": (export or {}).get("version") or "", "api": (export or {}).get("api") or "",
                "home": self.place_label(home), "site": self.place_label(place),
                "pods": count("pods", sum(1 for p in e.get("pods") or [] if p["status"] == "Running")),
                "routes": count("routes", len(e.get("routes") or [])),
                "operators": count("operators", len(e.get("operators") or [])),
                "exported": t["cluster_exported"] if export else t["cluster_not_exported"],
                "recovery": (self.say("cluster_recovery", site=self.place_label(place),
                                      home=self.place_label(home))
                             if place in self.recovery[str(c["id"])] else "")}

    def cluster_boxes(self, c: dict, place: str, members: list[dict]) -> tuple[Box, Box | None]:
        t, cid = self.text, str(c["id"])
        recovery = place in self.recovery[cid]
        env = self.cluster_env(c, place)
        export = self.export_of(c)
        export_nodes = {short(n["name"]).casefold(): n for n in (export or {}).get("nodes") or []}
        cf = self.cluster_fields(c, place, export)
        node_sw = _ids(c["node_sw"]) if "node_sw" in c else None
        node_boxes = []
        for vm in sorted(members, key=lambda m: m["name"]):
            exported_node = export_nodes.get(short(vm["name"]).casefold())
            extra = {"role": self.node_role(vm["name"], (exported_node or {}).get("roles") or []),
                     "pods": "" if vm["pods"] is None else len(vm["pods"]),
                     "platform": cf["label"], "platform_id": cid}
            node_boxes.append(self.vm_box(vm, "node", extra, sw=node_sw))
        label = cf["label"]
        facts = [[t["fact_version"], cf["version"]]] if cf["version"] else []
        if cf["api"]:
            facts.append([t["fact_api"], cf["api"]])
        if cf["generation"]:
            facts.append([t["fact_generation"], cf["generation"]])
        if recovery:
            facts.append([t["fact_recovery"], cf["recovery"]])
        all_off = all(m["off"] for m in members)
        nodes_box = self.stamp(self.dress(
            {"id": f"{cid}@{place}/nodes", "label": t["nodes_label"], "kindLabel": t["nodes_kind"],
             "sub": self.say("nodes_sub", n=len(node_boxes)), "children": node_boxes},
            "nodes", {**cf, "n": len(node_boxes), "off": t["all_off"] if all_off else ""}), "nodes")
        box: Box = {"id": f"{cid}@{place}", "kindLabel": t["cluster_kind"], "env": env,
                    "label": self.say("recovery_copy_label", label=label) if recovery else label,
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
        if export is None or place != self.home[cid]:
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
        unread = openshift_export.unread_kinds(export)
        counted = "pods" not in unread
        by_group: dict[str, list[str]] = {}
        for ns in export["namespaces"]:
            if self.hide_idle and counted and not running_in[ns]:
                continue
            by_group.setdefault(self.ns_group_of(ns), []).append(ns)
        groups = []
        for g in sorted(by_group, key=lambda g: (self.ns_defs.get(g, {}).get("order") or 0, g)):
            defs = self.ns_defs.get(g, {})
            label = str(defs.get("label") or (t["default_ns_group"] if g == self.ns_default else g))
            gbox: Box = {"id": f"{cid}@{place}/apps/{g}", "kindLabel": t["ns_group_kind"],
                         "label": label,
                         "children": [self.namespace_box(cid, ns, export, pods,
                                                        running_in[ns] if counted else "")
                                      for ns in by_group[g]]}
            own = {k: defs[k] for k in ("icon", "role", "sub") if defs.get(k)}
            fields = {"label": label, "n": len(by_group[g]),
                      "pods": sum(running_in[ns] for ns in by_group[g]) if counted else ""}
            groups.append(self.stamp(self.dress(gbox, "ns_group", fields, own), "ns_group"))
        fields = {**cf, "cluster": cf["label"],
                  "pods": sum(running_in.values()) if counted else "",
                  # The namespaces are those the two files name.
                  "namespaces": ("" if {"pods", "workloads"} <= unread else
                                 sum(len(v) for v in by_group.values()))}
        box = {"id": f"{cid}@{place}/apps", "env": env, "kindLabel": t["apps_kind"],
               "label": self.render("apps", t["running_on"], fields), "children": groups}
        return self.stamp(self.dress(box, "apps", fields), "apps")

    def namespace_box(self, cid: str, ns: str, export: dict, pods: dict, running: int | str) -> Box:
        """A namespace: its workloads; then a box for each owner the workloads export does not
        list (something an operator runs, say) holding that owner's running pods; then each
        running pod with no owner, or whose owner is the node it runs on."""
        t = self.text
        boxes = [{"w": w, "kind": w["kind"]} for w in export["workloads"] if w["namespace"] == ns]
        listed = len(boxes)
        owners: dict[tuple[str, str], list[dict]] = {}
        bare = []
        for name in export["unowned"].get(ns, []):
            p = pods[(ns, name)]
            if p["status"] != "Running":
                continue
            owner, kind = p["owner"], str(p.get("owner_kind") or "")
            if not owner or kind == "Node" or owner == p["node"]:
                bare.append(self.pod_box(cid, p))
            else:
                owners.setdefault((owner, kind), []).append(p)
        for (owner, kind), owned in owners.items():
            images = dict.fromkeys(c["image"] for p in owned for c in p["containers"])
            boxes.append({"kind": kind.casefold() or "owner",
                          "w": {"kind": kind, "name": owner, "namespace": ns, "ready": "",
                                "images": list(images), "pods": [p["name"] for p in owned],
                                "unlisted": True}})
        self.distinct(boxes, "id", lambda b: f"{cid}/{ns}/{b['w']['name']}", lambda b: b["kind"])
        children = [self.workload_box(cid, b["id"], b["w"], pods) for b in boxes]
        children += bare
        label = self.strip_label(ns)
        box = {"id": f"{cid}/{ns}", "label": label, "kindLabel": t["namespace_kind"],
               "facts": [[t["fact_namespace"], ns]], "children": children}
        # The count is what the namespace box holds, so an owner's pods count once
        # between them and a pod on its own counts as a workload of its own. Where
        # no pod's owner is known, it is the workloads the export lists. Where those were not
        # read, running pods' owners are drawn and neither count can be given.
        known = "OWNER" not in self.pods_without[cid]
        read = "workloads" not in openshift_export.unread_kinds(export)
        fields = {"name": ns, "label": label,
                  "workloads": "" if not read else len(children) if known else listed,
                  "owners": len(boxes) - listed if known and read else "",
                  "bare_pods": len(bare) if known else "",
                  "pods": running, "full_name": ns if label != ns else ""}
        return self.stamp(self.dress(box, "namespace", fields), "namespace")

    def workload_box(self, cid: str, box_id: str, w: dict, pods: dict) -> Box:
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
        kind = w["kind"]
        kind_label = (self.workload_kinds.get(kind) or self.workload_kinds.get(kind.casefold())
                      or kind or (t["unlisted_kind"] if w.get("unlisted") else ""))
        fields = {"name": w["name"], "label": label, "full_name": w["name"] if label != w["name"] else "",
                  "kind": kind, "kind_label": kind_label,
                  "role": role, "ready": w["ready"], "revision": w.get("revision") or "",
                  "age": w.get("age") or "", "schedule": w.get("schedule") or "",
                  "image": first, "image_short": _image_short(first) if first else "",
                  "images": ", ".join(w["images"]),
                  "pods": "" if "OWNER" in self.pods_without[cid] else len(running),
                  "namespace": w["namespace"]}
        box: Box = {"id": box_id, "label": label, "kindLabel": t["workload_kind"],
                    "sub": " · ".join(x for x in (role, w["ready"]) if x),
                    "facts": [[t[k], fields[v]] for k, v in (
                        ("fact_kind", "kind_label"), ("fact_ready", "ready"),
                        ("fact_images", "images")) if fields[v]],
                    "children": [self.pod_box(cid, p) for p in running]}
        if not box["sub"]:
            del box["sub"]
        if role:
            box["role"] = role
        if sw:
            box["sw"] = sw
        return self.stamp(self.dress(box, "workload", fields), "workload")

    def pod_box(self, cid: str, p: dict) -> Box:
        t = self.text
        box: Box = {"id": f"pod/{cid}/{p['namespace']}/{p['name']}", "label": p["name"],
                    "kindLabel": t["pod_kind"], "sub": p["status"],
                    "facts": [[t[k], p[v]] for k, v in (("fact_status", "status"),
                                                        ("fact_node", "node")) if p[v]],
                    "children": [self.container_box(cid, p, c, n)
                                 for n, c in enumerate(p["containers"], 1)]}
        alt = self._pod_phys.get((cid, p["namespace"], p["name"]))
        if alt:
            box["alt"], box["view"] = alt, "logical"
        fields = {"name": p["name"], "status": p["status"], "node": p["node"],
                  "node_short": short(p["node"]), "owner": p["owner"],
                  "owner_kind": p.get("owner_kind") or "", "namespace": p["namespace"],
                  "workload": p.get("workload") or "",
                  "containers": "" if "IMAGES" in self.pods_without[cid] else len(p["containers"])}
        return self.stamp(self.dress(box, "pod", fields), "pod")

    def container_box(self, cid: str, pod: dict, c: dict, n: int) -> Box:
        """The ``n``-th container of ``pod``, known by that number where the export names none."""
        t = self.text
        facts = [[t[k], c[v]] for k, v in (("fact_image", "image"), ("fact_registry", "registry"),
                                           ("fact_repository", "repository"), ("fact_tag", "tag"),
                                           ("fact_digest", "digest")) if c[v]]
        box: Box = {"id": f"ctr/{cid}/{pod['namespace']}/{pod['name']}/{c['name'] or n}",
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

    def physical(self, hosts: list[dict]) -> list[Box]:
        """A box per host cluster (and one for the hosts in none) at each site, with its hosts."""
        t = self.text
        hosts_decl = self.d.get("hosts") or {}
        clusters = [{"site": site, "cluster": cluster, "place": self.place(site),
                     "hosts": [h for h in hosts if (h["site"], h["cluster"]) == (site, cluster)]}
                    for site, cluster in sorted({(h["site"], h["cluster"]) for h in hosts})]
        self.distinct(clusters, "id",
                      lambda k: f"hw/{k['place']}/{slug(k['cluster']) or 'standalone'}",
                      lambda k: k["site"], lambda k: k["cluster"])
        out = []
        for k in clusters:
            cluster, site = k["cluster"], k["site"]
            boxes = [self.host_box(h, hosts_decl) for h in k["hosts"]]
            decl = {**(hosts_decl.get("cluster_defaults") or {}),
                    **((hosts_decl.get("clusters") or {}).get(cluster) or {})}
            zone = self.zone_of(cluster, not cluster)
            label = str(decl.get("label") or cluster or t["standalone_cluster"])
            box: Box = {"id": k["id"], "_place": k["place"], "_zone": zone,
                        "label": label, "kindLabel": t["hw_kind"],
                        "sub": self.say("hw_sub", n=len(boxes)), "children": boxes}
            if zone:
                box["zone"] = zone["id"]
            if decl.get("fate"):
                box["fate"] = str(decl["fate"])
            own = {key: decl[key] for key in ("sub", "icon", "role") if decl.get(key)}
            fields = {"cluster": cluster, "label": label, "n": len(boxes),
                      "site": self.site_label(site), "zone": (zone or {}).get("label", "")}
            out.append(self.stamp(self.dress(box, "hw", fields, own), "hw"))
        return out

    def machines_counted(self, site: str) -> bool:
        """Whether the site's machine list says which host each machine is on."""
        rows = (self.lists.get("vms") or {}).get(site)
        return rows is not None and (not rows or any("host" in r for r in rows))

    def host_box(self, h: dict, hosts_decl: dict) -> Box:
        t = self.text
        r, host, place, vms = h["row"], h["short"], h["place"], h["vms"]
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
            else:
                self._ungraded_hosts["server model", model] += 1
        version = vsphere_lists.field(r, "Version")
        if version:
            sid = self.sw_for_line("hypervisor", f"VMware ESXi {version}", "", "VMware ESXi")
            if sid:
                sw.append(sid)
            else:
                self._ungraded_hosts["ESXi version", version] += 1
        fields = {"name": host, "model": model_name, "esxi": version,
                  "cpus": _f(r, "CPU Cores", "CPUs", "Cores"),
                  "memory": _f(r, "Memory Size", "Memory Size (MB)", "Memory Size (GB)", "Memory",
                               "Memory Capacity"),
                  "vms": len(vms) if self.machines_counted(h["site"]) else "",
                  "uptime": _f(r, "Uptime"), "cert": _f(r, "Certificate Valid To"),
                  "cluster": vsphere_lists.field(r, "Cluster"), "site": self.place_label(place),
                  "col": r}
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
            copies = []
            for vm in members:
                copy = self.copy_box(vm)
                if vm["pods"] is not None:
                    copy["children"] = self.node_pods(cid, vm)
                copies.append(copy)
            on_host = h["id"].removeprefix("host/")
            children.append(self._icon(self.stamp({"id": f"phys/{place}/{on_host}/{cid}",
                                                   "label": str(c.get("label") or cid),
                                                   "kindLabel": t["cluster_kind"],
                                                   "children": copies}, "phys"), "cluster"))
        box: Box = {"id": h["id"], "label": host, "kindLabel": t["host_kind"],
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
        if vm["off"]:
            box["off"] = True
        return self._icon(self.stamp(box, "phys"), "node" if vm["os_cluster"] is not None else "vm")

    def node_pods(self, cid: str, vm: dict) -> list[Box]:
        by_ns: dict[str, list[dict]] = {}
        for p in vm["pods"]:
            by_ns.setdefault(p["namespace"], []).append(p)
        out = []
        for ns, pods in sorted(by_ns.items()):
            kids = []
            for p in pods:
                pid = self._pod_phys[(cid, p["namespace"], p["name"])]
                kids.append(self._icon(self.stamp(
                    {"id": pid, "label": p["name"], "kindLabel": self.text["pod_kind"],
                     "alt": f"pod/{cid}/{p['namespace']}/{p['name']}", "view": "physical"},
                    "phys"), "pod"))
            out.append(self._icon(self.stamp(
                {"id": f"{vm['phys']}/{ns}", "label": self.strip_label(ns),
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
