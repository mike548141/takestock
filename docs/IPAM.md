# The IP address plan

takestock builds an **IP address plan**: every site, every subnet, and every
address the evidence places in them, each with the source that reported it
and that source's date. It answers an engineer's first questions about a
network: which ranges the organisation holds, where each one lives, what is on
it, and how sure the evidence is.

No single export answers all of those, so the plan joins two kinds of input:

- a **plan file** holding what no export states: the sites, what each subnet
  is for, and which sources to read and how;
- **sources**: exports (CSV files, DNS zone files, saved internet-registry
  answers, the exports of the [products it knows](#readers), or anything a
  plugged-in reader understands) and dated documents.

The sample organisation, Example Widgets Ltd, has a complete plan file and
exports under `examples/example-widgets/`. Every example below comes from it.

## Terms used here

- **Site**: a place or network the organisation runs, holding one or more
  address ranges.
- **Subnet**: a block of addresses inside a site, declared in the plan file
  or by a source.
- **Sighting**: one source saying one address was associated with one name.
- **Placed**: a sighting is placed in the most specific subnet that holds its
  address. A sighting that cannot be placed is **set aside**, with a reason.
- **Evidence class**: how far a source's sightings go (see
  [Evidence classes](#evidence-classes)).

## The rule the plan file follows

**The plan file never asserts an address on its own authority.** A subnet
entry cannot list addresses; the build refuses one that tries. An address
enters the plan only from a source, or from a `documented_addresses` entry
that names a document source with its own date. Every address in the output
can therefore be traced to something outside the plan file.

## Building a plan

```bash
takestock ipam <plan.ipam.yaml> <out_dir> [--exports <dir>] [--lookup-asn] [--workspace <dir>]
```

For the sample, from the repository root:

```console
$ takestock ipam examples/example-widgets/targets/example-widgets.ipam.yaml out \
    --exports examples/example-widgets/exports
out/example-widgets.json
out/example-widgets.csv
out/example-widgets.html
```

The command exits 0 when the plan is written and 2 on an error.

- Source paths in the plan file are read relative to `--exports`. Without
  it they are read from the workspace's `inbox/` (or the directory named by
  `TAKESTOCK_INBOX`).
- `--lookup-asn` first looks the plan's public addresses up with the
  internet registries (see
  [Internet-registry lookups](#internet-registry-lookups)), which sends
  them over the network. Without it, saved answers are read and nothing is
  sent.
- A source whose input is missing stops the build: a plan built from fewer
  exports than it names would read as complete and not be. The one exception
  is a source of kind `asn-lookups`, whose folder may not exist yet.
- The plan is named after its file: `example-widgets.ipam.yaml` writes
  `example-widgets.json`, `.csv` and `.html`.
- The organisation's name and branding come from the target profile beside
  the plan file (`example-widgets.yaml`) when there is one, otherwise from
  the plan file's own `organisation:` block.

## The plan file

The plan file is YAML, named `<stem>.ipam.yaml`, and usually sits in the
workspace's `targets/` beside the target profile. Top-level keys:

| Key | Holds |
|---|---|
| `organisation` | `{name: ...}`, used when no target profile sits beside the file |
| `title`, `subtitle`, `summary` | The page's heading, lead line and opening paragraphs. Each `summary` item is a paragraph, or `{heading, text}` for a paragraph under its own heading (`text` required, no other keys) |
| `audience` | Who the plan is written for, shown under the heading |
| `part`, `author` | A short label shown above the page's title (the part of a larger set the page belongs to, say) and a line shown under it (who prepared it) |
| `sites` | Every site, with its address ranges |
| `subnets` | Every subnet the organisation knows of, with what it is for |
| `host_internal_ranges` | Ranges that exist only inside a machine |
| `sources` | Every export and document to read |
| `documented_addresses` | Addresses known only from a dated document |
| `mirrors` | Pairs of sites laid out alike, to compare |
| `segment_codes` | What the parts of segment names mean |
| `segment_location` | Where in a segment's name its location is written, and what each location is |
| `exposure_chains` | The path a request takes from the internet to a service |
| `actions` | Follow-up items tied to subnets, each with an optional `kind` and `who` |
| `asn_lookup` | Settings for internet-registry lookups |

### Sites

```yaml
sites:
  - id: head-office
    name: Head office
    kind: office
    description: Offices, the server room and the main print room.
    ranges: [192.0.2.0/24, "2001:db8:10::/48"]
  - id: showroom
    name: Showroom
    kind: office
    status: planned
    ranges: ["2001:db8:30::/48"]
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique; subnets and sources refer to it |
| `name` | no | Shown on the page; defaults to the id |
| `kind` | no | Any word (`office`, `warehouse`, `internet-facing`); sites are counted by kind |
| `status` | no | A [lifecycle state](#lifecycle-states): `live` by default. `in use` is read as `live`. Any other state (such as `planned`) is shown beside the name |
| `ranges` | no | The address ranges the site holds. A subnet a source declares is given to the site whose range holds it most specifically, even when the source names another site (see [Which site a declared subnet belongs to](#which-site-a-declared-subnet-belongs-to)) |
| `description`, `location`, `operator` | no | Shown on the site's card |

### Subnets

```yaml
subnets:
  - {cidr: 192.0.2.0/26, site: head-office, environment: production, purpose: Servers,
     vlan: 10, confidence: confirmed}
  - {cidr: 192.0.2.64/26, site: head-office, purpose: Staff devices, vlan: 20,
     addressing: dynamic}
  - {cidr: 192.0.2.192/27, site: head-office, purpose: Network device management, vlan: 99,
     evidence: [network-diagram], only_sources: [network-diagram, asset-register]}
```

| Field | Required | Meaning |
|---|---|---|
| `cidr` | yes | The block; listed once only |
| `site` | yes | A declared site id |
| `purpose`, `environment`, `confidence`, `notes` | no | Free text, shown and written to the CSV |
| `vlan` | no | A number. Two subnets of the same IP version on one VLAN at one site are flagged |
| `addressing` | no | `dynamic`, `pool` or `overlay` mark a subnet whose addresses change hands, so two machine names on one address are expected rather than a conflict; `static` (the default) marks fixed addresses. Any other value is listed under [Checks](#checks) and treated as `static` |
| `scope` | no | `public` or `private`; worked out from the address when absent |
| `evidence` | no | Source ids that vouch for the subnet itself, usually a document |
| `only_sources` | no | Only these sources may place addresses here; others are set aside |
| `status` | no | A [lifecycle state](#lifecycle-states): `live` by default |
| `status_since` | for `retiring` and `retired` | The day the state took effect, `YYYY-MM-DD`. Sources dated before it are history |
| `status_note` | no | A sentence about the state, shown on the subnet's row and written to the CSV and JSON |

`addresses` is not allowed.

### Subnet states

A subnet the plan file does not describe, because a source declares it, can
still be held by the plan file with its state, so that the build knows it is
expected:

```yaml
subnet_states:
  - {cidr: 198.51.100.0/26, status: live}
  - {cidr: 198.51.100.64/26, status: retired, status_since: 2030-02-01,
     status_note: Replaced by the new storage network.}
```

Each entry takes `cidr`, `status`, `status_since` and `status_note`, as a
subnet entry does. A subnet listed under `subnets` carries its state there,
and the build refuses it here.

### Sources

```yaml
sources:
  - id: asset-register
    kind: csv
    label: Asset register export
    path: asset-register.csv
    as_of: 2030-03-01
    as_of_basis: exported
    columns: {ip: Address, name: Device, date: Last seen, mac: MAC, site: Location,
              kind: Type}
    authoritative_for: [warehouse]
    supersedes: [asset-register-previous]
  - id: laptop-checkins
    kind: csv
    label: Laptop check-in log
    path: laptop-checkins.csv
    as_of: 2030-02-28
    as_of_basis: exported
    roams: true
    columns: {ip: IP, name: Computer, date: Seen}
  - id: network-diagram
    kind: document
    label: Network diagram
    as_of: 2030-02-10
    as_of_basis: issued
```

| Field | Meaning |
|---|---|
| `id`, `kind` | Required. `kind` names a [reader](#readers), one of takestock's or one you plug in, or `document` / `record` for a dated document that has no file to read |
| `module` | Which reader to use when takestock and an installed package, or two packages, both offer one for the kind (see [Two readers for one kind](#two-readers-for-one-kind)) |
| `label` | The name shown everywhere; defaults to the id |
| `path` or `paths` | The input, relative to the exports directory unless absolute. Not used by documents |
| `as_of`, `as_of_basis` | The source's date, and what the date means (`exported`, `issued`; default `dated`) |
| `evidence` | `observed` or `named`, to override the reader's default |
| `name_is` | For `csv` sources, what the name column identifies: `machine` (default), `alias` (another name for the address), `label` (a description) or `history` (a machine that has held the address at some time, from a source listing every address a device has reported) |
| `roams` | `true` for a source that reports addresses a machine held anywhere: home networks, hotspots, its own container bridges |
| `authoritative_for` | Site ids for which this source is the reference |
| `supersedes` | Source ids this one replaces |
| `cannot_see` | For a source that `supersedes` another: detail values of sightings or segments it would never list, as `{key: [values]}` (for example `{device_kind: [Printer]}` for a newer register that lists only computers). Compared ignoring case |
| `columns`, `delimiter` | For `csv` sources (see [Readers](#readers)) |
| `site`, `vcenter`, `public_site`, `subnet_in_name` | For the readers of virtual and cloud platforms (see [Readers](#readers)) |

Three of these change how sightings are placed:

- **A roaming source cannot found a subnet.** It can only place an address
  inside a subnet the plan already holds; everything else it reports is set
  aside.
- **Inside a site with an authoritative source**, a roaming source's address
  is accepted only where the authoritative source holds the same address.
  An address another source places there that the authoritative source does
  not list is flagged.
- **A superseding source** marks names only the older source gave as
  previous names, and flags addresses that only the older source reports,
  except where the older source's sighting carries a value the newer one's
  `cannot_see` names: the newer source would not have listed it anyway.
  The same goes for segments: a segment only replaced sources list, which a
  newer source that lists segments of its own does not, is marked
  `superseded_by` that source, kept in the plan with its subnet and the
  older source's date, and left out of the segment and VLAN counts and the
  VLAN check. A newer source that lists no segments at all cannot retire
  one, because its silence says nothing about them.

### Documented addresses

```yaml
documented_addresses:
  - {ip: 192.0.2.193, name: core-sw-01, source: network-diagram,
     note: core switch management interface}
```

`source` must be a declared source of kind `document` or `record`, so the
address carries that document's date.

### Ranges inside a machine

```yaml
host_internal_ranges:
  - {cidr: "2001:db8:ffff::/48", reason: container bridge on staff laptops}
```

An address inside one of these describes no network, so it is set aside with
the reason given.

### Mirrors

```yaml
mirrors:
  - name: Head office and warehouse layouts
    left: {site: head-office, prefix: 192.0.2.0/24}
    right: {site: warehouse, prefix: 198.51.100.0/24}
```

Two prefixes of the same size are compared position by position: each subnet
at an offset inside one is paired with the subnet at the same offset in the
other. A one-sided row is either a real difference or a network no source
saw at one of the sites.

### Segment codes

```yaml
segment_codes:
  lab: {}
  app-db: {meaning: Application databases}
  prd: {meaning: production, environment: production}
  users: Staff devices
```

Segments a reader reports (see [Plugging in a reader](#plugging-in-a-reader))
are often named by a convention whose parts mean something. Each code maps
to a meaning and, optionally, the environment it marks; a plain string is a
meaning on its own. A segment's name is split at hyphens, underscores, dots
and spaces, and parts that are only digits (a VLAN number, or an address
written into the name) are dropped. Each part, or run of up to three parts
joined by hyphens, that matches a code (ignoring case, longest first) is
replaced by its meaning. A code with no meaning is dropped, for a part that
says where a segment is defined rather than what it carries. A part no code
matches is kept as it is.

With the codes above, a segment named `lab-app-db-prd-110` reads as
*Application databases, production*, in the `production` environment. When
any code is declared, every segment carries `meaning`, and a subnet a segment
declares takes that reading as its purpose and the environment as its own.

### Segment locations

```yaml
segment_location:
  separator: "."
  names:
    CL2: the second server cluster
```

Some naming conventions start a segment's name with where it is defined (a
server cluster, a switch stack, a site) and then say what it carries, as in
`CL2.web-prd`. With `separator` set, the text before the first separator
is that segment's `location`, and only the rest of the name is read with the
segment codes. So a location is never read as a purpose, even when it shares
its letters with a code. With the codes above and one more, `ops:
operations`, the name `ops.ops-web-prd` reads *operations, web, production*
in location `ops`, where without `segment_location` it would read
*operations, operations, web, production*. `names` says what each location
is, ignoring case, and is shown as the segment's `location_meaning`. A name without the
separator, or one that begins with it, has no location.

### Exposure chains

```yaml
exposure_chains:
  - name: Public web service
    source: service-design
    hops:
      - {label: public address, address: 203.0.113.5}
      - {label: load balancer, address: 192.0.2.10, name: lb-01}
      - {label: web workers, address: 192.0.2.64/27}
```

An exposure chain is the path a request takes from the internet to a
service, hop by hop, as a declared source describes it. Like a documented
address, it rests on that source and carries its date. Each hop needs a
`label` and an `address`, and a chain needs at least two hops.

A hop's `address` is one address, or a network in CIDR form when the hop is
a group of machines a request may reach any one of, such as the workers
behind a load balancer. A network must be written from its first address
(`192.0.2.64/27`, not `192.0.2.70/27`), because a range with stray host bits
is usually a typing slip. The plan writes such a hop as `network` rather than
`address`, and the page shows it as a network. A network of one address
(`/32`, `/128`) is read as that address, and anything else is refused.

### Actions

```yaml
actions:
  - id: A1
    title: Confirm whether the spare public block is still held
    subnets: [203.0.113.16/28]
    detail: The network diagram lists it, and no export shows anything using it.
    kind: confirm
    who: Network team
```

Each action is listed on its own, and its id is written against every
subnet it names. Two keys are optional and only change how the page shows
the action:

| Key | Meaning |
|---|---|
| `kind` | What closing it takes. `collect` (a gap in what the sources can see), `confirm` (a fact the sources disagree on or only imply), `decide` (a choice someone has to make) and `tidy` (housekeeping) are listed in that order under their own headings; any other word is listed after them under itself |
| `who` | The role that holds the answer, shown on the action |

## Placing addresses

Every sighting is checked in this order:

1. **Describes no network**: a value that is not an address, or a loopback,
   link-local, unspecified or multicast address. Set aside.
2. **Inside a machine**: inside a `host_internal_ranges` entry. Set aside.
3. **Outside every subnet**: set aside. An address outside the plan never
   becomes a subnet of its own.
4. **Restricted subnet**: the subnet's `only_sources` does not include this
   source. Set aside.
5. **Roaming, inside an authoritative site**: the authoritative source does
   not hold the address. Set aside.
6. Otherwise placed in the **most specific** subnet holding it.

Each placed address records every name and source that reported it, its
evidence classes, the first and last dates it was seen in use, the last date
a name or document vouched for it, and any of these flags:

| Flag | Raised when |
|---|---|
| several machine names | two or more machines claim the address in a subnet with fixed addressing. Only `machine` names count: an alias, a label or a past holder from a `history` source never makes a conflict |
| previous names | a superseded source named a different machine |
| not in the authoritative source | the site's authoritative source does not list it |
| only in a superseded source | every source that saw it in use has been replaced, and the newer one no longer reports it |
| source says another site | the source's own site column names a different site |

### How an address was given out

An address also carries `assignment` (`static`, `dynamic`, or `disputed`
when its sources disagree) and `assignment_basis` (each statement, naming
its source) when a source says how it was given out. A reader says so in a
sighting's detail, in either of two ways:

- `allocation`: `static` or `dynamic`, as a cloud platform's list of network
  interfaces states it (the `csv` reader's `assignment` column lands here);
- `dhcp`: true or false, as a host's interface settings state it. DHCP off
  means a fixed address.

An address seen on a VLAN carries `vlans`, from a `vlan` number in a
sighting's detail. A subnet's own VLANs come from the plan file and from
segments, never from its addresses.

## Evidence classes

| Class | Shown as | Means |
|---|---|---|
| `observed` | seen in use | The source saw the address in use |
| `named` | named | A name was configured for the address (a DNS record), which does not show it is in use |
| `documented` | documented | A document says so |

Each reader has a default class, and a source can override it with
`evidence:`. Documents are always `documented`. When the plan counts
addresses, one seen in use by any source counts as seen in use; otherwise
one with a name counts as named; the rest count as documented only.

## Readers

A reader turns one source's files into sightings, segments and declared
subnets. These ship with the package:

| Kind | Reads | A name is |
|---|---|---|
| [`csv`](#csv-default-class-observed) | any CSV, with its columns named in the plan file | as `name_is` says |
| [`dns-zones`](#dns-zones-default-class-named) | zone files and private-zone exports | an alias |
| [`asn-lookups`](#asn-lookups-default-class-named) | saved internet-registry answers | not given |
| [`falcon-host-detail`](#falcon-host-detail) | CrowdStrike Falcon's host management list | a machine |
| [`falcon-host-inventory`](#falcon-host-inventory) | a CrowdStrike Falcon host inventory in the sensor's field names | a machine |
| [`falcon-ip-history`](#falcon-ip-history) | CrowdStrike Falcon's asset lists, with every address an asset has had | a past holder |
| [`rvtools`](#rvtools) | RVTools workbooks | a machine |
| [`vsphere-export`](#vsphere-export) | the vSphere Client's list exports | a machine |
| [`prtg-devices`](#prtg-devices) | PRTG's device table | a label |
| [`azure-network`](#azure-network) | the Azure CLI's network lists | a machine, an alias or a label |
| [`entra-signins`](#entra-signins) | Microsoft Entra sign-in logs | a label |

### `csv` (default class: observed)

Reads any CSV using the source's `columns:` mapping, from the plan's field
names to the file's header names:

| Field | Required | Becomes |
|---|---|---|
| `ip` | yes | The address. A cell may hold several, separated by spaces, commas, semicolons or bars; a token that is not an address is counted and skipped |
| `name` | no | The name the sighting carries |
| `date` | no | The date the address was seen (the `YYYY-MM-DD` the value starts with) |
| `mac`, `site`, `kind` | no | Kept with the sighting; `site` is compared with the subnet's site |
| `assignment` | no | How the address was given out, `static` or `dynamic` (see [How an address was given out](#how-an-address-was-given-out)) |
| `vlan` | no | The VLAN the address was seen on |

A header the mapping names but the file lacks stops the build. `delimiter`
sets the field separator (default `,`).

### `dns-zones` (default class: named)

Reads zone files (`<origin>.zone`), private-zone record-set exports
(`<zone>.json`), or a directory holding `*.zone` files and an optional
`private/` directory of `*.json` exports. It takes:

- every A and AAAA record, as an alias for the address;
- every single-address `ip4:` or `ip6:` mechanism in an SPF record, as an
  authorised mail sender for that name.

### `asn-lookups` (default class: named)

Reads the internet-registry answers `--lookup-asn` saved (see below). It
adds no sightings; it attaches who announces and who holds each public
address and subnet. If nothing has been saved yet, the source carries a
note rather than stopping the build.

### Readers for named products

The readers below are of class `observed` unless the source says otherwise.
Each checks that its files hold what it needs, as the readers of an
observation do:

- **A file that cannot be used stops the build**, with a message naming it: it
  is empty, not UTF-8 text, or damaged; it has no rows, or lacks a column the
  reader needs; or that column holds nothing in any row. Where nothing is a
  possible answer (a virtual platform with no standard networks, a
  subscription with no route tables), an export of nothing is read as none.
- **A file read in part leaves a note** on its source that begins
  `coverage gap:`. It says when an optional column is missing and what is
  lost, how many rows, cells or values were left out, that the file stops
  part-way through a row, or that it holds exactly as many rows as the
  product's publisher says an export stops at. No such note means nothing was
  found wrong, not that the file is whole: one that ends between two rows looks
  complete.

A value where an address should be that is not one (a device watched by its host
name, say) is left out and counted. Workbooks are read without evaluating
formulas, so a cell holding one is read as the formula's text.

A CSV export's headings are matched ignoring case and extra spaces, except where
a section says otherwise. A workbook's headings and a JSON file's property names
are matched exactly.

#### `falcon-host-detail`

The list on the Falcon console's host management page, exported as CSV. Needs
`Hostname` and `Local IP`; also reads `Last Seen`, `Type`, `OS Version`,
`MAC Address`, `Host Groups` and `External IP`. Each machine is placed at its
local address on the day it was last seen. Each external address becomes one
sighting labelled with how many machines leave from it, with the first 25 of
their names in order. A machine that several files list behind one address is
counted once.

#### `falcon-host-inventory`

A CSV with one row per machine in the sensor's own field names, as an event
search query writes it: `ComputerName` and `LocalAddressIP4` are needed, and
`LastSeen`, `ProductType`, `Version`, `MAC` and `MachineDomain` are read.
`LastSeen` is a date written year first, or a count since 1970 in milliseconds
(thirteen digits) or seconds (ten). `ProductType` may be
CrowdStrike's code (1 Desktop, 2 Domain Controller, 3 Server) or a word.
IPv6 addresses are not read.

#### `falcon-ip-history`

One or more of the console's asset lists, exported as CSV with the
`IP address history` column and either `Hostname` or `Discovered asset name`;
`OS version` and `Manufacturer` are read too. A list with no `OS version` is
taken as whole, since a list of assets with no sensor has none. The names are of class `history`:
past holders, which never make a conflict. The list gives no date for each
address, so the source's `as_of` stands.

#### `rvtools`

One or more RVTools workbooks (`.xlsx`). Four sheets are read, and one that is
missing is a coverage gap:

| Sheet | Needs | Gives |
|---|---|---|
| `dvPort` | `Port` | a segment for each distributed port group, with its `Switch` and `VLAN` |
| `vPort` | `Port Group` | a segment for each standard port group. A group is listed once for each host; if its VLAN differs between hosts, the first is used and a coverage gap says so |
| `vNetwork` | `VM`, `IPv4 Address` | each machine's addresses, on the VLAN of the port group in `Network` |
| `vSC_VMK` | `Host`, `IP Address` | each host's own interfaces, with `role: hypervisor host interface` |

The columns of IPv6 addresses are not read.

#### `vsphere-export`

A folder of lists exported from the vSphere Client, under the names it gives
them:

- `dvpgForVCenter_Name.csv` (distributed port groups) needs `Name` and
  `VLAN ID`, and reads `Distributed Switch`. `VLAN access: 20` gives an access
  segment, and `VLAN trunk: 0-4094` a trunk with the VLANs it carries;
- `stdnwsForVCenter_Name.csv` (standard networks) needs `Name`. It has no VLAN
  and names no switch;
- `vmsForDatacenter_Name.csv` (virtual machines) needs `Name` and `IP Address`,
  and gives every IPv4 and IPv6 address each guest reports. It does not say
  which port group an address is on.

All three must be there. With several vCenters in one folder, add a label after
each list's name (`vmsForDatacenter_Name East.csv`) and give it to the source as
`vcenter: East`. Without `vcenter`, the folder may hold only one of each.

A segment from either VMware reader carries `switch_type` (`distributed` or
`standard`) in its detail, for a newer source's `cannot_see`. Port groups whose
name ends in `DVUplinks`, with or without a number after it, are a distributed
switch's own uplinks and are left out. A standard port group with the name of a
distributed one is left out with a coverage gap. Both readers take two options:

| Field | Meaning |
|---|---|
| `site` | The site the segments belong to |
| `subnet_in_name` | How a segment's name states its subnet. Without it, no subnet is read from a name |

Neither product exports a port group's subnet. Where names state it, a pattern
says how:

```yaml
subnet_in_name:
  pattern: '\((?P<network>[\d.]+)/(?P<prefix>\d+)\)'
```

The pattern is a Python regular expression, searched for in the name. With this
one, `users (192.0.2.64/26)` is on `192.0.2.64/26`. The group `network` is
needed; an IPv4 network may stop at the octets the name gives, and the rest are
zero. The prefix length comes from the group `prefix`, or, for names that leave
it out, from `prefix_length:` beside the pattern. A name the pattern does not
match has no subnet, and one it matches that gives no network is a coverage gap.

#### `prtg-devices`

PRTG's device table, as XML or CSV from its HTTP API:

```text
/api/table.xml?content=devices&columns=objid,name,host,group,probe,status&count=50000
```

`objid`, `host`, and `name` or `device` are needed. The name is what a person
called the device, so it labels the address. A device PRTG watches by its host
name has no address in the table, so it is not placed, and a coverage gap counts
such devices. The table's limits are described with
[`prtg_sensors`](COLLECTORS.md#prtg_sensors), which reads the same table.

#### `azure-network`

A folder of JSON lists, as the Azure CLI prints them. At least one must be there,
and each of the others that is missing is a coverage gap:

| File | Printed by | Gives |
|---|---|---|
| `vnets.json` | `az network vnet list` | a declared subnet for each virtual network's ranges, each of its subnets, and each peered network's ranges |
| `nics.json` | `az network nic list` | each interface's private addresses, by its machine's name, or its private endpoint's or its own as an alias |
| `public-ips.json` | `az network public-ip list` | each address, and a declared subnet of that one address |
| `local-gateways.json` | `az network local-gateway list` | each VPN peer's address, and any single address routed to it. A wider range routed to a peer is not added |
| `route-tables.json` | `az network route-table list` | each route's next hop, where it is an address |
| `dns-resolver-endpoints.json` | `az dns-resolver inbound-endpoint list` | each DNS resolver endpoint's address |

Local network gateways are listed one resource group at a time, and resolver
endpoints one resolver at a time: join the lists into one. A resource whose
settings are nested under `properties` is read the same. The lists cover the
subscription they were asked of, and no other. `public_site` names the site the
public addresses belong to when no site's ranges hold them.

#### `entra-signins`

One or more sign-in logs downloaded as CSV from the Microsoft Entra admin
centre. Needs the `IP address` column (headings are matched exactly, apart from
spaces around them), and reads `Date (UTC)`. Each address becomes one sighting
labelled with how many sign-ins came from it, dated by the newest. No account,
application or location is kept. A sign-in that is in two of the source's files
is counted once, and a note says how many were.

Most addresses in such a log are where people were, not the organisation's own.
Mark the source `roams: true`, so that it only places an address inside a subnet
the plan already holds. A log in which no row carries an address, or some do not,
is a coverage gap and does not stop the build.

### Plugging in a reader

A reader is a function `fn(source, paths, harvest)`:

- `source` is the source's plan-file entry, as a dictionary;
- `paths` are its resolved input paths, all of which exist;
- `harvest` is a `takestock.ipam.Harvest` to add to:
  - `harvest.sightings.append(Sighting(ip, name, source["id"], seen, detail, name_is))`;
    `detail` may carry `allocation`, `dhcp` and `vlan`, which the plan reads
    (see [How an address was given out](#how-an-address-was-given-out)), and
    anything else, which is kept with the sighting;
  - `harvest.segments.append(Segment(source["id"], site, name, vlan, subnet, switch, detail))`
    for a layer-2 network (a VLAN or switch port group) the source reports;
    `detail` is optional, and a newer source's `cannot_see` is compared with
    it. Two more fields are optional too: `mode`, how the segment is
    attached (`access`, `trunk`, or empty when the source does not say),
    and `trunk_vlans`, the VLANs a trunk carries as the source writes them
    (`"10,20,30-39"`). Any other mode, or trunk VLANs on a segment that is
    not a trunk, stops the build;
  - `harvest.declared[cidr] = {"source": source["id"], "name": ..., "site": ...}`
    for a subnet the source states exists;
  - `harvest.notes[source["id"]].append("...")` for a line shown beside the
    source.

Register it in code:

```python
from takestock import ipam

def read_switch_export(source, paths, harvest):
    ...

ipam.register_reader("switch-export", read_switch_export, evidence="observed")
```

`optional=True` makes a missing input a note instead of an error. Or ship it
in your own package under the entry-point group `takestock.ipam_readers`,
and takestock finds it when a source names that kind:

```toml
[project.entry-points."takestock.ipam_readers"]
switch-export = "mypackage.readers:read_switch_export"
```

A reader loaded this way takes the defaults (required input, class
`observed`); a source can still set `evidence:`. It is loaded only when a source
needs it.

#### Two readers for one kind

When an installed package offers a reader for a kind takestock reads itself, or
two packages offer one for the same kind, using either would be a guess, so the
build stops and lists them. The source says which it means with `module:`: the
module the package's entry point names, or `takestock` for takestock's own.

```yaml
  - id: monitoring
    kind: prtg-devices
    module: mypackage.readers      # or: takestock
    path: devices.csv
```

`module:` chooses among the readers that are offered; it does not load any other
module. A reader registered in code with `register_reader(..., replace=True)` is
the one used, unless the source gives a `module:`.

When several sources report one segment (the same name at the same site),
its row comes from the newest of them. Where the newest gives it no VLAN and
it is not a trunk, the row keeps the VLAN the newest older source stated, and
`vlan_source` names that source, so the page can show how old the statement
is. A VLAN the newest source states is never replaced, a trunk, which
carries many VLANs, is never given an older single one, and a VLAN an older
source gave a trunk is never kept.

A subnet a source declares that the plan file lacks is added with
`origin: declared by a source`, and its `confidence` follows the source's
evidence class:

- **`measured`** when the source is of class `observed`. A source that reads
  a running system is already trusted to have seen its addresses in use, and
  the networks the same reading lists (a cloud platform's subnets, a
  hypervisor's port groups) are configured on that system, so they are a
  measurement too. Reading them as weaker than the addresses inside them
  would be inconsistent.
- **`declared`** for any other source, whose statement is a claim rather
  than a reading of the system.

A reader whose subnets come from free text someone typed (a subnet written
into a segment's name, say) rather than from the system's configuration can
give its source `evidence: named`, so they read `declared`.

### Which site a declared subnet belongs to

A subnet a source declares goes to the site whose range in the plan file
holds it most specifically. Only when no declared range holds it does the
site the source itself reports stand, and with neither it goes under
"unassigned". The plan file's ranges are the operator's own statement of
where addresses live. A source's site is usually where its export was taken,
which for a platform serving more than one site is not where every network
it lists lives. The segment row itself keeps the site its source reported,
so the two can still be compared.

## Lifecycle states

Sites and subnets share one vocabulary of states:

| State | Means |
|---|---|
| `planned` | To be built, and not in use yet |
| `live` | In use. The default |
| `retiring` | Being taken out of use |
| `retired` | Out of use |

The build compares each subnet's state with what the sources show on or after
its `status_since` date, and lists what it finds under `state_changes` in the
JSON and in the page's Actions view. A change stays listed until the plan
file's state is updated to match it; none of them stops the build. The command
line prints each one, `warning:` for a noisy change and `note:` for an expected
one.

| State | A source dated on or after `status_since` shows it | Reported as |
|---|---|---|
| `planned` | An address seen in use | `planned-now-live`, expected: the subnet is now live, as planned, and its state should move to `live` |
| `live` | Anything | Nothing |
| `retiring`, `retired` | An address seen in use or named, the gateway included, or the subnet itself listed as a segment or declared network | `seen-while-retiring`, noisy: one entry per address, and one per source still listing the subnet |
| none | A subnet a source declares that no entry under `subnets` or `subnet_states` holds | `not-in-plan`, noisy: an unexpected change |

A sighting dated before `status_since` is history and is never reported. One
that is undated, or dated only to the month `status_since` falls in, cannot be
placed before it, so it counts. A document is not counted against a retiring
subnet, because a document written about the retirement names the addresses it
retires.

## Checks

The plan lists what a reviewer should look at, each found in the data:

| Check | Means |
|---|---|
| One address, several machine names | Two or more machines at one address in a subnet with fixed addressing: a record is out of date, or the address is in conflict |
| One VLAN carrying several subnets at a site | Two subnets of the same IP version on one VLAN: usually a typing slip |
| A source places the address at another site | The source's site column disagrees with the plan |
| Missing from the site's authoritative source | The authoritative source does not list an address inside its site |
| Seen only in a source a newer one replaced | The machine may have gone or moved |
| Subnets with no addresses found | Either unused, or used by machines no source covers |
| Subnets known only from documents | Nothing read from the network confirms they exist. A `record` source counts as a document: a public record such as a certificate-transparency log entry shows that a certificate was issued for a name, not that anything answers at the address, so it documents the subnet without confirming it |
| Unknown addressing values | A subnet's `addressing` is not `static`, `dynamic`, `pool` or `overlay`, so it is treated as `static`: usually a typing slip |

The sample is built to trigger every check once, except an unknown
addressing value, which a finished plan file should not have. For example,
its asset register gives `192.0.2.130` to both `print-01` and `print-02` in the fixed
printer subnet, and its laptop check-in log reports a loopback address, an
address inside the container-bridge range, and an address outside every
subnet, each of which is set aside with its reason.

## What it writes

| File | Holds |
|---|---|
| `<stem>.json` | The whole plan: sources, sites, subnets with their addresses and states, segments, mirrors, actions, checks, state changes, counts and what was set aside |
| `<stem>.csv` | One row per subnet: site, purpose, state with its date and note, VLANs, addresses found against usable, confidence, evidence dates and sources, registry details, action ids |
| `<stem>.html` | The plan as one self-contained page |

Before anything is written, local input paths are removed, and the build
refuses to write a value shaped like a credential (a private-key block, an
access key, or a `password=`-style pair). An export carrying one is a
finding to deal with at its source, not something to copy into a plan.

The configuration register can read `<stem>.json` too, when asked: `takestock
cmdb <observation> --ip-plan <stem>.json` makes an item for each machine the
plan names at an address (see
[`CMDB.md`](CMDB.md#machines-from-an-ip-address-plan)). Nothing reads the plan
into the register unless it is named that way.

## The page

The page is drawn entirely from the plan, so it cannot disagree with the
JSON and CSV beside it. It opens with a headline: the address blocks by kind
(subnets; ranges a site holds as a whole, /16 or wider for IPv4 and /48 or
wider for IPv6; single addresses; and container-platform internal networks,
`addressing: overlay`), the sites holding them, the VLANs and how many of the
segments sources report carry one, the addresses seen in use and those only
named, and the actions. `takestock.ipam_view.headline(plan)` returns the same
counts for a caller that wants them. Its sections:

- **Overview**: the summary, the date range of the evidence, an address
  finder, the first actions, links to every kind of state change and every
  check that found something, and how to use the page;
- **Sites**: each site's kind, ranges, subnets, addresses and newest
  evidence, with a link that filters the subnet table to it;
- **Subnets**: every address block, with how many of its usable addresses
  were found (or, for a range holding other subnets, how many they hold),
  its confidence and its actions, and a tag beside its purpose when it is
  not live;
- **Addresses**: every subnet opens to its detail: its state with its date
  and note, where it sits (the subnet
  holding it and the ones it holds), what its confidence word means, how its
  addresses are given out (from its `addressing`; at a site of kind `cloud`,
  by the platform), its internet routing, each source behind it with its date
  and its age when the plan was built, its segments, a map of which
  addresses are in use (IPv4 subnets from /23 to /30), and every address with
  the sources that reported it, its flags and its MAC addresses;
- **VLANs and segments** (with a filter, and a mark on a VLAN carrying
  several subnets at one site), **Mirrored sites**, **Public ranges** and
  **Actions**, each drawn only when there is something to show. A segment's
  row shows its location, its access or trunk mode, and, for a VLAN kept
  from an older source, which source stated it and that source's date. When
  the plan file has `segment_codes`, a table says what each code means.
  Public ranges open with every public address's routing grouped by the
  autonomous system announcing it. Actions open with the state changes,
  grouped by kind, then the plan file's actions grouped by `kind` with
  `who`;
- **To look at**: a card for each check with its count, then every check in
  full, plus the sources read from a system that were a whole calendar month or more old
  when the plan was built (documents are left out: their date is when they
  were written);
- **Set aside**: every sighting not placed, by source and reason;
- **Sources**: each source's kind, evidence class, date, age at the build
  and notes, then how the plan was built: where the data comes from, how an
  address finds its subnet, what the confidence words and dates mean, what
  the plan cannot see, and what the files beside the page hold.

Without scripts the page reads as one long document and prints that way.
With them, the sections become tabs, and one search over the subnet table
takes anything: an address (the table shows the subnet holding it, and a
note says which subnet that is, which names the plan holds for the address,
who reported it and when it was last seen, or, for an address in no subnet,
which special-purpose range holds it: private, a provider's shared range,
link-local, loopback, multicast, documentation, reserved, or an IPv4 address
written in IPv6 form; otherwise, that it is public); a
subnet in CIDR form (every block overlapping it); a MAC address (in any of
the usual spellings: `02:00:00:00:00:10`, `02-00-00-00-00-10`,
`0200.0000.0010`); or words, matched against machine names, purposes, notes,
segment names, sites and source fields, with the matching addresses listed.
`site:`, `env:`, `conf:`, `vlan:`, `source:` and `action:` narrow a search,
and so do buttons for each site, environment and confidence word, and for
blocks with an action, with no address found, or with a VLAN. The rows shown
can be saved as a CSV. The overview's address finder answers the same
question for one address or MAC address. Opening a subnet draws its map.

The view is kept in the page's address, so a copied link opens where it was
copied: `#subnets` opens a section, `#find=192.0.2.10` runs the address
finder, and `#filter=printer` searches the subnet table (with `&site=`,
`&env=`, `&conf=` and `&flag=` for the buttons pressed). A document preview
may show the page inside a sandboxed frame where the address cannot be
changed; there the page works the same, and only the address stays as it
was. Every value from the data is escaped before it reaches the page.

`takestock.ipam_view.render(plan, theme, part=..., author=...)` lets a
caller set the part label and author line in place of the plan's own.

## Internet-registry lookups

`--lookup-asn` asks two public services who announces and who holds each
public address in the plan (and the first address of each public subnet):

- an **IP-to-ASN whois service** that takes bulk queries over the whois
  protocol (TCP port 43) in the Team Cymru bulk verbose format. No host is
  built in: name one in the plan file after reading the service's own
  documentation:

  ```yaml
  asn_lookup:
    whois_host: <the service's whois host>
  ```

  Without it, only RDAP is asked.
- **RDAP** (RFC 9083), the registries' structured replacement for whois. The
  right registry for each address is found from IANA's bootstrap files
  (RFC 9224), fetched with `curl`.

The plan file must declare a source of kind `asn-lookups`; its `path` is the
folder the answers are saved in (`_index.json`, `cymru-<date>.txt`, and one
`rdap/<address>.json` per address). An address already in the index is not
asked again, and later builds read the saved answers without going to the
network.

This sends the plan's public addresses to outside services. Leave the flag
off if that is not acceptable.

## What it cannot see

The plan knows what its sources saw, on the dates they were taken. It holds
no DHCP server configuration, so it knows addresses that were in use, not the
ranges a server hands out. An empty subnet may be unused or simply outside
every source's view.
