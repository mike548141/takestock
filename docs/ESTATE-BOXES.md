# Estate-map boxes from an inventory

`takestock.estate_boxes.compose` turns two inventories into the boxes an
estate picture draws:

- the vSphere Client's virtual machine and host lists, read by
  `takestock.readers.vsphere_lists.read_folder` (see the `vsphere_lists`
  reader in [`COLLECTORS.md`](COLLECTORS.md#vsphere_lists));
- optionally, the OpenShift command-line exports, read by
  `takestock.readers.openshift_export.read_folder` (see the
  `openshift_export` reader in [`COLLECTORS.md`](COLLECTORS.md#openshift_export)).

It is a library function: no command writes its output. The output is plain
dicts, ready to serialise as JSON:

```python
{"places": {place_id: {"layers": {layer_id: [box, ...]},
                       "zones": [{"id": ..., "label": ...}]}},
 "software": {sw_id: {"name": ..., "version": ..., "eos": ..., "eol": ...,
                      "ext": ..., "extNote": ..., "url": ..., "src": ..., "note": ...}},
 "envs": [env_id, ...],
 "warnings": [...]}
```

`warnings` names what the picture could not identify, one line each: a
declared OpenShift `export` label no export was read for, a guest type no
table grades (with how many machines give it), and an image no table or
`image_software` rule ties to a graded product (with how many containers run
it).

A caller drops each place's layers into the places of its own estate model.
Every box has an `id` and a `label`, and may carry `sub`, `kindLabel`,
`facts` (name and value pairs), `sw` (software ids), `src`, `prov`, `off`
(powered off), `env`, `envTag`, `zone`, `role`, `fate`, `icon`, `alt` (the
id of the same thing drawn elsewhere), `view` (which side of an `alt` pair
the box is) and `children`. An environment section
is a box with `kind: "env"`.

## The declaration

Everything a picture names comes from the inventories or from a
**declaration**: a dict the caller keeps in its own YAML file and loads. The
code holds no organisation's names, labels or rules. With an empty
declaration every label is a name from the exports or one of the neutral
English defaults in `estate_boxes.TEXT`, every site is its own place, and
every machine sits in one default group.

An invented example, for a fictional manufacturer with two computer rooms:

```yaml
sites:                       # the label after the list name in each export's file name
  RoomA: north
  RoomB: {place: south, label: South room}
layers: {servers: servers, software: software, physical: hardware}
environments:
  tokens:                    # matched against each part of a machine name between
    - {token: PRD, env: prod}    # hyphens, underscores, dots and digits, ignoring case
    - {token: TST, env: test}
  default: prod
  recovery: dr
  labels: {prod: Production, test: Test, dr: Recovery}
zones:
  clusters:                  # vSphere cluster -> a column inside the place
    Cluster-A: {id: za, label: Zone A}
  standalone: {id: solo, label: Standalone hosts}
groups:
  rules:                     # the first rule whose regular expression finds the name wins
    - {match: '^db-', group: db, layer: servers}
  defs:
    db: {label: Databases, icon: db, sub: Order records, role: Keeps the orders,
         sw: [widgets-orders], member_sw: [widgets-db-engine]}
  default: {group: other, layer: servers}
notes:
  db-prd-01: Moves to new hosts next year
guest_software:              # a guest type's software ids; the first rule that finds it wins
  - {match: 'Windows Server 2019', sw: widgets-windows}
openshift:
  clusters:
    - prefix: widgets-       # node machines' names start with this
      id: widgets
      label: Widgets platform
      env: prod
      home: north            # the place it normally runs; elsewhere it is a recovery copy
      generation: current
      export: widgets        # the file-name label of its oc exports, if any
      role: Runs the shop
      fate: keep
      sw: openshift-4.16
      node_sw: [widgets-node-os]   # its node machines cite this, not their guest type
      release: Release 4     # any other scalar is a field its templates may name
  node_roles:
    - {match: '-cp-', role: control plane}
    - {match: '-wk-', role: worker}
  namespace_groups:
    rules:
      - {prefix: openshift-, group: platform}
      - {match: '^shop-', group: shop}
    defs:
      platform: {label: Platform services, icon: gear, role: Runs the cluster, order: 9}
      shop: {label: Online shop, order: 1}
    default: apps
  strip_prefixes: [openshift-]
  strip_min: 4               # strip only when at least 4 characters are left
  hide_idle_namespaces: true
  component_roles: {web-api: Order API}
  workload_kinds: {deploymentconfig: deploymentconfig (an older kind)}
  image_software:
    - {match: 'registry\.example\.test/shop/', sw: widgets-shop}
hosts:
  models:
    - {match: '^esx-b', model: ProLiant DL380 Gen11}
  clusters:
    Cluster-A: {label: Room A hosts, sub: Four hosts, fate: Kept}
  cluster_defaults: {fate: Replaced with the room}
icons: {pod: box}
subs:
  vm: ["{note:.70}", "{os}"]
  host: ["{model}", "ESXi {esxi}", "{vms:machine|machines}"]
  workload: ["{role}", "{image_short}", "{pods:pod running|pods running}"]
roles:
  cluster_recovery: "A standby copy of {id}, kept at {site}"
facts:
  vm:
    - [Name, "{name}"]
    - [Cluster, "{cluster}", none (standalone host)]
    - [Note, "{note}"]
text:
  vm_kind: VM
  running_on: "Running on the {cluster!l}"
sources:
  vm: {src: [vSphere list export], prov: [vsphere-lists]}
```

| Key | Says |
|---|---|
| `sites` | which place each vSphere list label draws into; a place id, or `{place, label}` where `label` is used in sentences |
| `layers` | the layer ids for the `servers`, `software` and `physical` views |
| `environments` | how a machine's environment is read from its name, the default, the environment recovery copies are drawn in, and labels and order for the sections |
| `zones` | the zone each vSphere cluster's machines and hosts are drawn in, and the zone for hosts in no cluster |
| `groups` | ordered rules from a machine's name to a group and a layer, each group's label, icon, sub, role, software ids (`sw`, on the group's box) and software ids for each of its machines (`member_sw`), and the group for unmatched machines |
| `notes` | a note per machine, shown in place of the list's `Notes` column |
| `guest_software` | ordered rules from a machine's guest type (as vCenter prints it) to software ids; a guest type no rule finds is graded by the bundled tables |
| `openshift` | the clusters (by node name prefix; `node_sw` replaces their nodes' guest-type ids), node roles, namespace groups, prefixes stripped from namespace and workload labels (`strip_min`: only when that many characters are left; the full name stays a field), whether to leave out namespaces with no running pod, a short role per workload name, a display name per workload kind, and software ids by image |
| `hosts` | a model per host name (where the host list has no `Model` column, or to override it), and per vSphere cluster a label, sub, role, icon and fate, with `cluster_defaults` under them all |
| `icons` | an icon name per kind of box, over the defaults in `ICONS` |
| `subs`, `roles`, `facts` | templates per kind of box (below) |
| `text` | any of the sentences and labels in `TEXT` |
| `sources` | the `src` strings and `prov` ids stamped on each kind of box: `vm`, `group`, `cluster`, `nodes`, `apps`, `ns_group`, `namespace`, `workload`, `pod`, `container`, `hw`, `host`, `phys` |

## What is drawn

| Box | Id | In |
|---|---|---|
| Environment section | `env/<place>/<layer>/<env>` | each layer that has environments |
| Group of machines | `grp/<place>/<env>/<group>`, and `@<zone>` for the part of a group outside its majority zone | servers (or the rule's layer) |
| Virtual machine | `vm/<site label>/<name>` | its group, or its cluster's nodes |
| OpenShift cluster | `<cluster id>@<place>` | servers |
| Its nodes | `<cluster id>@<place>/nodes` | the cluster |
| What runs on it | `<cluster id>@<place>/apps` | software, at the cluster's home only |
| Namespace group | `<cluster id>@<place>/apps/<group>` | the apps box |
| Namespace | `<cluster id>/<namespace>` | its group |
| Workload | `<cluster id>/<namespace>/<workload>` | its namespace |
| Running pod | `pod/<cluster id>/<namespace>/<pod>` | its workload, or its namespace when no workload owns it (it then counts as a workload of its own) |
| Container | `ctr/<cluster id>/<namespace>/<pod>/<container>` | its pod |
| Host cluster | `hw/<place>/<slug of cluster>` | physical |
| Host | `host/<short name>` | its host cluster |
| Machine on a host | `phys/<place>/<name>` | its host |
| Nodes on a host, by cluster | `phys/<place>/<host>/<cluster id>` | the host |
| Pods on a node, by namespace | `phys/<place>/<node>/<namespace>`, pods `phys/<place>/pod/<cluster id>/<namespace>/<pod>` | the node's copy |

**Recovery copies.** A machine powered off at one site while a machine of the
same name runs powered on at another is drawn in the recovery environment,
with a fact saying where it runs. A Site Recovery Manager placeholder is drawn
the same way (the `vsphere_lists` reader leaves placeholders out of its counts;
here they are drawn, because they show where a machine would be recovered to).
A cluster drawn at a place other than its `home` is labelled a recovery copy,
put in the recovery environment and tagged with it; its workloads are drawn
only at its home.

**The two views of one thing.** A machine's box and its copy on a host, and a
pod's box and its copy on a node, name each other in `alt`. Each side also
says which it is in `view`: `physical` on the copy in the physical layer (where
the thing runs), `logical` on the box it copies (where it is used). A renderer
can then word the link for its direction, "show where it runs" from the
logical side and "show it where it is used" from the physical one. No
declaration key is needed: the composer knows which side it drew in the
physical layer.

**Facts.** A machine: hostname, operating system (the guest type's display
name from `data/guest-os-products.yaml`), power, CPUs and memory, host,
cluster, note, first IP address, Site Recovery Manager status where the list
has the column, and why it is a recovery copy. A host: model, ESXi version,
CPUs, memory (the list's `Memory Size` column, or `Memory Size (MB)` or
`(GB)`), machine count, uptime and certificate expiry. A node machine of an
exported cluster also says how many running pods the export schedules on it.
These are the defaults; a declaration's `facts` replaces them per kind.

**Software.** The ids a box cites from the bundled tables come back under
`software`: a guest type's line in `data/software-lifecycle.yaml` (or a
Windows Server release from `data/windows-lifecycle.yaml`), a host's ESXi line
and model (`data/server-models.yaml`, which records no maker's date yet and
says so in each entry's `note`), and the line a container image grades to
(`data/container-images.yaml`). `eos` is the end of full support, `eol` the
end of security fixes, and `ext` with `extNote` a paid extension. Ids a
declaration names (`guest_software`, a group's `sw` and `member_sw`, a
cluster's `sw` and `node_sw`, `image_software`) are the caller's to define in
its own model; a `guest_software` rule that finds a guest type replaces the
tables' grading for it.

## Templates

`subs`, `roles` and `facts` are keyed by kind: `vm`, `node` (a cluster's node
machine; it uses `vm`'s entry where it has none of its own), `group`,
`cluster`, `cluster_recovery` (a cluster drawn away from its home; it uses
`cluster`'s), `nodes`, `apps`, `ns_group`, `namespace`, `workload`, `pod`,
`container`, `hw` and `host`. A kind with no entry keeps the default text
described above. A group's, cluster's or host cluster's own `sub`, `role`
and `icon` win over its kind's template, except on a recovery copy: where
`cluster_recovery` declares a sub or role, that replaces the cluster's own.

A template is Python's `str.format` over the box's fields, with two
additions: `{label!l}` puts the first letter in lower case, and
`{n:machine|machines}` writes a count and the singular or plural word.
Field names follow `str.format`, so `{note:.70}` keeps the first 70
characters and `{col[Memory Size]}` reads any column of the list row
(heading case and spacing ignored). A template may also be a list of parts,
joined by `TEXT["join"]` (` · `); a part is left out when every field it
names is empty. A fact is `[label, template]`, left out when its value is
empty, or `[label, template, shown when empty]`. A template naming a field
the kind does not have stops `compose` with `TemplateError`, so a typing
mistake is never drawn as a blank.

| Kind | Fields |
|---|---|
| `vm` | `name`, `hostname`, `os` (display name), `guest` (as vCenter prints it), `power`, `state` (the list's own word), `cpus`, `memory`, `size`, `host`, `cluster`, `note` (on one line), `ip`, `srm`, `recovery`, `site`, `env`, `env_label`, `zone`, `col` |
| `node` | those of `vm`, and `role`, `pods` (running pods the export schedules on it; empty when not exported), `platform` (its cluster's label), `platform_id` |
| `group` | `label`, `n` (machines), `env`, `env_label`, `zone` |
| `cluster`, `cluster_recovery` | every scalar the cluster's declaration gives (empty where another cluster gives it and this one does not), and `id`, `label`, `generation`, `version`, `api`, `home` and `site` (site labels), `pods`, `routes`, `operators` (counts, empty when not exported), `exported` (`TEXT["cluster_exported"]` or `["cluster_not_exported"]`), `recovery` |
| `nodes` | those of `cluster`, and `n` (nodes), `off` (`TEXT["all_off"]` when every node is powered off) |
| `apps` | those of `cluster`, and `cluster` (its label), `pods`, `namespaces` (counts) |
| `ns_group` | `label`, `n` (namespaces), `pods` |
| `namespace` | `name`, `label`, `full_name` (the name, when the label strips a prefix), `workloads` (the boxes it holds: its workloads, and each running pod no workload owns, which is drawn as a workload of its own), `bare_pods` (those pods alone), `pods` (running) |
| `workload` | `name`, `label`, `full_name`, `kind`, `kind_label`, `role`, `ready`, `revision`, `age`, `schedule`, `image` (the first), `image_short` (its last path segment without a digest), `images`, `pods` (running), `namespace` |
| `pod` | `name`, `status`, `node`, `node_short`, `owner`, `namespace`, `workload`, `containers` (count) |
| `container` | `name`, `image`, `image_short`, `registry`, `repository`, `tag`, `digest`, `pod`, `namespace` |
| `hw` | `cluster`, `label`, `n` (hosts), `site`, `zone` |
| `host` | `name`, `model`, `esxi`, `cpus`, `memory`, `vms` (count), `uptime`, `cert`, `cluster`, `site`, `col` |

**Icons.** By default a machine, node and nodes box is `vm`, a host and host
cluster `host`, a cluster and its apps box `cluster`, a namespace `ns`, and a
workload, pod and container `container`; a group and a namespace group have
none unless their own definition or `icons` gives one. The physical view's copies take the
icon of what they copy. These are generic names a renderer maps to pictures.

**Cannot see.** Anything the exports do not hold: which machine runs which
service (the declaration's groups say so), the network between them, and the
software inside a machine beyond its configured guest type.
