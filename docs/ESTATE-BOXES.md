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
id of the same thing drawn elsewhere) and `children`. An environment section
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
    db: {label: Databases, icon: database, sub: Order records, role: Keeps the orders}
  default: {group: other, layer: servers}
notes:
  db-prd-01: Moves to new hosts next year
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
  component_roles: {web-api: Order API}
  image_software:
    - {match: 'registry\.example\.test/shop/', sw: widgets-shop}
hosts:
  models:
    - {match: '^esx-b', model: ProLiant DL380 Gen11}
  clusters:
    Cluster-A: {label: Room A hosts, sub: Four hosts}
text:
  vm_kind: VM
sources:
  vm: {src: [vSphere list export], prov: [vsphere-lists]}
```

| Key | Says |
|---|---|
| `sites` | which place each vSphere list label draws into; a place id, or `{place, label}` where `label` is used in sentences |
| `layers` | the layer ids for the `servers`, `software` and `physical` views |
| `environments` | how a machine's environment is read from its name, the default, the environment recovery copies are drawn in, and labels and order for the sections |
| `zones` | the zone each vSphere cluster's machines and hosts are drawn in, and the zone for hosts in no cluster |
| `groups` | ordered rules from a machine's name to a group and a layer, each group's label, icon, sub, role and software ids, and the group for unmatched machines |
| `notes` | a note per machine, shown in place of the list's `Notes` column |
| `openshift` | the clusters (by node name prefix), node roles, namespace groups, prefixes stripped from namespace labels (the full name stays in the facts), a short role per workload name, and software ids by image |
| `hosts` | a model per host name (where the host list has no `Model` column, or to override it), and labels per vSphere cluster |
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
| Running pod | `pod/<cluster id>/<pod>` | its workload, or its namespace when no workload owns it |
| Container | `ctr/<cluster id>/<pod>/<container>` | its pod |
| Host cluster | `hw/<place>/<slug of cluster>` | physical |
| Host | `host/<short name>` | its host cluster |
| Machine on a host | `phys/<place>/<name>` | its host |
| Nodes on a host, by cluster | `phys/<place>/<host>/<cluster id>` | the host |
| Pods on a node, by namespace | `phys/<place>/<node>/<namespace>`, pods `phys/<place>/pod/<cluster id>/<pod>` | the node's copy |

**Recovery copies.** A machine powered off at one site while a machine of the
same name runs powered on at another is drawn in the recovery environment,
with a fact saying where it runs. A Site Recovery Manager placeholder is drawn
the same way (the `vsphere_lists` reader leaves placeholders out of its counts;
here they are drawn, because they show where a machine would be recovered to).
A cluster drawn at a place other than its `home` is labelled a recovery copy,
put in the recovery environment and tagged with it; its workloads are drawn
only at its home.

**The two views of one thing.** A machine's box and its copy on a host, and a
pod's box and its copy on a node, name each other in `alt`.

**Facts.** A machine: hostname, operating system (the guest type's display
name from `data/guest-os-products.yaml`), power, CPUs and memory, host,
cluster, note, first IP address, Site Recovery Manager status where the list
has the column, and why it is a recovery copy. A host: model, ESXi version,
CPUs, memory, machine count, uptime and certificate expiry. A node machine of
an exported cluster also says how many running pods the export schedules on
it.

**Software.** The ids a box cites from the bundled tables come back under
`software`: a guest type's line in `data/software-lifecycle.yaml` (or a
Windows Server release from `data/windows-lifecycle.yaml`), a host's ESXi line
and model (`data/server-models.yaml`, which records no maker's date yet and
says so in each entry's `note`), and the line a container image grades to
(`data/container-images.yaml`). `eos` is the end of full support, `eol` the
end of security fixes, and `ext` with `extNote` a paid extension. Ids a
declaration names (a group's `sw`, a cluster's `sw`, `image_software`) are the
caller's to define in its own model.

**Cannot see.** Anything the exports do not hold: which machine runs which
service (the declaration's groups say so), the network between them, and the
software inside a machine beyond its configured guest type.
