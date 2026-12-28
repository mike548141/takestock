# The workspace and the target profile

takestock keeps everything about one organisation in a **workspace**, and is
told what to collect by a **target profile** in it. This guide describes the
workspace layout, how takestock finds it, and every key a target profile and
its overlays can carry. The sample organisation in
`examples/example-widgets/` is the worked example throughout.

## Terms used here

- **Workspace**: a directory holding one organisation's material: its
  profiles, the exports supplied for it, and the observations taken of it.
- **Target profile**: a YAML file under the workspace's `targets/` that says
  what to collect for one organisation.
- **Overlay**: a file beside a profile, named after it, that adds to it:
  `<stem>.dispositions.yaml`, `<stem>.derived-ports.yaml`,
  `<stem>.cmdb-schema-overlay.yaml`, `<stem>.ipam.yaml`,
  `<stem>.daemon-dictionary.yaml`, `<stem>.pqc-positions.yaml`,
  `<stem>.flows.yaml` and `<stem>.software-census.yaml`. An overlay is never
  read as a profile.
- **Inbox**: the directory supplied exports are read from.
- **Observation**: one run's output directory, named by its UTC time stamp.

## The workspace

```text
<workspace>/
  targets/
    example-widgets.yaml                  the target profile
    example-widgets.dispositions.yaml     overlay: the organisation's own decisions
    example-widgets.derived-ports.yaml    overlay: a cleartext probe plan (optional)
    example-widgets.ipam.yaml             overlay: the IP address plan file
    example-widgets.daemon-dictionary.yaml  overlay: the organisation's own process names (optional)
    example-widgets.pqc-positions.yaml    overlay: suppliers' published post-quantum positions (optional)
    example-widgets.flows.yaml            overlay: the information-flow channel map (optional)
    example-widgets.software-census.yaml  overlay: the software census manifest (optional)
  inbox/                                  exports supplied by hand
  observations/
    2030-01-31T0930Z/                     one observation
    latest -> 2030-01-31T0930Z
  data/                                   optional replacements for the bundled data files
```

The sample keeps its exports in `exports/` rather than `inbox/`, so its
commands pass `--inbox exports` (or `--exports exports` for the IP plan).

### Which directory is the workspace

In order:

1. `--workspace DIR` on any subcommand;
2. the `TAKESTOCK_HOME` environment variable;
3. the current directory.

A relative path in either of the first two is read from the current
directory. Keeping the workspace apart from the package means one
installation can serve any number of estates.

### Which directory is the inbox

In order:

1. `--inbox DIR` on `takestock observe` (`takestock ipam` takes
   `--exports DIR` instead, for the plan's sources);
2. the `TAKESTOCK_INBOX` environment variable;
3. `<workspace>/inbox`.

A path in a profile that starts with `inbox/` (such as
`inbox/ssh-audit`) resolves inside whichever inbox is in effect, so the inbox
can move without editing profiles. Any other relative path is read from the
workspace; an absolute path is used as given.

### Bundled data and a workspace's `data/`

The package ships its data files in `src/takestock/data/`: the algorithm
baseline, the disposition rules, the register schema, the requirements
catalogue, the Secure Government Email requirement set, the DNS services
file, the port-encryption table, the daemon dictionary and the lifecycle and
vendor lists.

A workspace may hold its own copy of any of them in `data/`, under the same
file name, and that copy is used instead. **This happens only when the
workspace was named explicitly**, by `--workspace` or `TAKESTOCK_HOME`. A
workspace that is merely the current directory never replaces a data file,
so a stray `data/` folder wherever a command happens to be run cannot change
how anything is graded.

A copy replaces the bundled file whole; nothing is merged. The register
schema can instead be reworded by a schema overlay, which the profile's
`cmdb:` block names (see [`cmdb`](#cmdb)), and the daemon dictionary can be
extended row by row by a profile's
[`<stem>.daemon-dictionary.yaml`](#stemdaemon-dictionaryyaml).

### Observations

`takestock observe` writes `observations/<stamp>/`, where the stamp is the
UTC minute of the run (`2030-01-31T0930Z`), and points `observations/latest`
at it. Inside:

| Path | Holds |
|---|---|
| `assets.json` | Every row, graded and with its disposition |
| `summary.json` | Counts, coverage gaps with their classifications, collector failures, findings, each row's dispensation state, which collectors ran and which did not, and why |
| `bom.cdx.json` | The rows as a CycloneDX 1.6 cryptographic bill of materials. Written last, so its presence marks a finished run |
| `raw/` | Every transcript and reply the collectors kept |

The other commands write beside these by default: `cmdb/`,
`requirements/` and `sge-note.html`.

An observation is never overwritten. Two runs in the same minute into the
same workspace are refused; wait a minute rather than deleting the
directory, which may belong to a run still in progress.

## Naming a profile

Commands that take a target accept a path or a bare name. In order,
takestock tries the path relative to the workspace, the path as given, and
`targets/<name>.yaml`. So, inside the sample workspace, `example-widgets`,
`targets/example-widgets.yaml` and an absolute path all name the same file.

Profiles, overlays, the IP plan file and the YAML data files (except the
register schema) are loaded safely and **refuse a key declared twice** in
one mapping. Plain YAML keeps the second block and drops the first without a
word; takestock stops and names both lines.

## The target profile, key by key

Every key is optional unless a collector you want to run needs it. A key no
collector reads is ignored.

| Key | Holds | Read by |
|---|---|---|
| `name` | A short name for the profile | page titles and the observation record, when `organisation` is absent |
| `organisation` | `{name: ...}`, or a plain string | every HTML output, the observation record |
| `branding` | Colours, fonts and a logo for the HTML outputs | every HTML output |
| `discovery` | The domains to look up, and DKIM selectors | the passive DNS collectors, the SGE note |
| `dns` | Public DNS services, overriding `data/dns-services.yaml` key by key | the DNS and certificate-transparency collectors, and `hsts` for its DNS HTTPS-record lookup |
| `authorisation` | Who authorised active probing, of what, and when | every active collector |
| `scan_targets` | The hosts each active probe may contact, by group | the active collectors |
| `scan_coverage` | Names and suppliers left out of the scan lists on purpose, each with the reason | `takestock scan-coverage` ([below](#scan_coverage)) |
| `plaintext_ports` | Ports to check for cleartext on the published hosts | `plaintext_scan`, `implicit_tls` |
| `ssh_inbox` | Where supplied `ssh-audit` JSON files are | `ssh_audit_inbox` |
| `winrm_inbox` | Where the WinRM configuration export is | `winrm_config` |
| `netdev_inbox` | Where the network device export is, and which device classes to expect | `netdev` |
| `software_inbox` | Where the software inventory export is | `software_inventory` |
| `plugins` | The plug-in collectors to run, each with its input and settings ([`PLUGINS.md`](PLUGINS.md#declaring-a-plug-in-in-the-target-profile)) | the named plug-ins |
| `collectors` | Built-in collectors to turn off, each with the reason | every observation |
| `dns_zones` | Settings for reading supplied zone files | `dns_zones` |
| `third_party` | Outside providers and the domains they operate; for the `privileged_coverage` plug-in also each one's `role` and `uses`; for `nocontrol` also its class and levers | dispositions, `dns_zones`, the `privileged_coverage` plug-in ([`COLLECTORS.md`](COLLECTORS.md#privileged_coverage)), `nocontrol` ([below](#third_party-and-infrastructure)) |
| `infrastructure` | Infrastructure providers and their domains | `dns_zones`, `nocontrol` |
| `asset_classes` | The classes of equipment the organisation runs, each with the instruments meant to serve it | the `estate` plug-in ([`COLLECTORS.md`](COLLECTORS.md#estate)) |
| `endpoint_control_families` | Endpoint control families to leave out, and instruments that evidence a family | the `endpoint_coverage` plug-in ([`COLLECTORS.md`](COLLECTORS.md#endpoint_coverage)) |
| `lifecycle` | Planned migration and vendor support, per host | every observation |
| `sge` | Settings for the Secure Government Email reading | the SGE note and the asset marking |
| `cmdb` | The configuration register's title, schema overlay, reading notes and Jira Assets import | `takestock cmdb --target` |

### `name` and `organisation`

```yaml
name: example-widgets

organisation:
  name: Example Widgets Ltd
```

The organisation's name comes from `organisation.name` (or `organisation`
as a string; `org` is accepted as a synonym), then `name`.

### `branding`

```yaml
branding:
  name: Example Widgets Ltd        # alt text for the logo
  logo: brand/logo.svg             # relative to the profile; embedded in the page
  font: "Example Sans, sans-serif" # a CSS font-family list
  mono: "ui-monospace, monospace"
  palette:                         # light-scheme colour tokens
    accent: "#7a1f4d"
  palette_dark:                    # dark-scheme colour tokens
    accent: "#f0b8d8"
```

Every field is optional; the sample leaves the block empty and gets a
neutral palette and the system font. A palette may set only the tokens the
page shell defines (`bg`, `surface`, `text`, `muted`, `accent`, `border`,
and a foreground and background for each result: `pass_fg`, `pass_bg`,
`fail_fg`, `fail_bg`, `unmeasured_fg`, `unmeasured_bg`); an unknown token
stops the build. An override whose text falls below the WCAG 2.2 AA contrast
minimum is reported as a warning.

### `discovery`

```yaml
discovery:
  domains: [example.com, example.net]
  email_domains: [example.com, example.net]
  dkim_selectors: [mail2030]
```

| Field | Means |
|---|---|
| `domains` | Domains whose certificates (from certificate-transparency logs) and DNSSEC are read. A domain here and not under `email_domains` is a **parked domain**: one that sends and receives no mail. Its SPF, DMARC, wildcard DKIM record and MX are read, and the sub-domain names known beneath it are swept, and both are graded against Secure Government Email's rules for domains that send no mail |
| `email_domains` | Domains whose mail-authentication records (SPF, DKIM, DMARC, MTA-STS, TLS-RPT) are read and graded against Secure Government Email. `takestock comply sge` refuses a profile with none and no parked domain |
| `dkim_selectors` | The organisation's own DKIM selector names, tried before a short list of common defaults. DNS offers no way to list selectors, but supplied zone files can: every `<selector>._domainkey` name they hold beneath an email domain is tried too, and each DKIM reading's `selector_from` says where its selector came from |

### `dns`

Overrides the bundled `data/dns-services.yaml`, key by key. An empty value
leaves the file's value in place.

```yaml
dns:
  resolvers: [192.0.2.53, 198.51.100.53]
  validation_control: <a public zone deliberately signed wrongly>
  ct_search_api: <a certificate-transparency search endpoint>
  caa_issuers: {}
  takeover_namespaces: {}
```

| Field | Means | When empty |
|---|---|---|
| `resolvers` | Recursive resolvers to ask, by address; two or more let a reading be corroborated | The machine's own resolver is asked alone, and the observation records a gap saying so |
| `validation_control` | A zone signed wrongly on purpose: a validating resolver answers SERVFAIL for it | No resolver's DNSSEC validation can be confirmed |
| `ct_search_api` | The certificate-transparency search endpoint ([`COLLECTORS.md`](COLLECTORS.md) gives the query it must answer) | Certificate transparency is not read, and a gap is recorded |
| `caa_issuers` | Certificate-authority names, lower case, mapped to the issuer domains they use in CAA records | Every issuer is reported as unmapped |
| `takeover_namespaces` | DNS suffixes a cloud provider documents as claimable by another customer, mapped to the service | Dangling records are reported without that claim |

The bundled file leaves every key empty. An unconfigured service is a
coverage gap, not a failure, so the run still exits 0 or 1.

`hsts` asks the same `resolvers` for its DNS HTTPS-record lookup. The
top-level `dns_resolvers:` key it once read is retired: a profile that still
carries it makes `hsts` stop with a message saying where the list now goes.

### `authorisation`

Active probes run only with `--scan`, and only while this record is
complete. All three fields must be present and non-empty.

```yaml
authorisation:
  scope: >-
    Loopback addresses, the documentation ranges 192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24 and 2001:db8::/32, and names under example.test. Nothing else.
  authorised_by: Example Widgets Ltd, IT manager (a fictional person)
  date: "2030-01-31"
```

A probe that runs **inside** the network also needs its own record, keyed by
the `scan_targets` group it reads, with the same three fields:

```yaml
authorisation:
  # ... the general record, as above ...
  smb_445:
    scope: File servers on the head-office network
    authorised_by: Infrastructure lead
    date: "2030-01-31"
```

The inside groups are `smb_445`, `rdp_3389`, `ssh_inside`,
`internal_services` and `intel_amt`. A profile that does not declare one of
those groups never hears from its probe; a profile that declares the group,
even empty, must carry its record. See
[`SETUP-SCANNERS.md`](SETUP-SCANNERS.md#the-authorisation-record).

### `scan_targets`

The hosts each active probe may contact, by group. Where an entry gives both
`host` and `ip`, the address is probed and every collector names the row
after the host, with the address in the row's `ip` (see
[`COLLECTORS.md`](COLLECTORS.md#where-active-probes-point)).

| Group | Entry | Read by |
|---|---|---|
| `vpn_gateways` | `{host, ip}`, optionally `site` | `tls_scan` (443), `ike_scan`, `plaintext_scan` |
| `tls_443` | a host name: the organisation's published web hosts | `tls_scan`, `hsts`, `plaintext_scan` |
| `mail_self` | a host name: the organisation's own published mail hosts | `tls_scan`, `hsts`, `plaintext_scan` |
| `saas_443` | `{host}`, optionally `port` (default 443), `vendor`, `service`, `carries`, `domains`: a service an outside provider runs for the organisation | `tls_scan`, `hsts` |
| `smtp_25` | `{host}`, optionally `vendor`, `service`, `carries`, `domains`: an inbound mail gateway | `smtp_starttls`, `spf_senders` |
| `ssh_22` | a host or address, `host:port`, `[v6]:port`, or `{host, ip, port}` (port default 22): an internet-facing SSH listener. Given `host` and `ip`, the address is probed and the row named after the host, with the address beside it | `ssh_audit`, `plaintext_scan` |
| `ssh_inside` | `{host, batch}`, optionally `ip`, `port` (default 22) | `ssh_audit_inside` |
| `smb_445` | a host, or `{host, ip}` | `smb_scan` |
| `rdp_3389` | a host, or `{host, ip, port}` (default 3389) | `rdp_scan` |
| `internal_services` | `{host, port}`, optionally `role`; no `ip`. The port must be one the collector knows | `internal_scan` |
| `intel_amt` | a host, or `{host, ip}` | `intel_amt` |

`vendor`, `service` and `carries` (what information the service carries)
feed the plain-language description each row is given. A `saas_443` or
`smtp_25` host counts as operated by an outside provider when dispositions
are proposed (see [`DISPOSITIONS.md`](DISPOSITIONS.md)), and its `domains`
let `dns_zones` name the provider behind a record.

The inside groups accept at most 60 hosts each; `ssh_inside` at most three
batches of 60. Batches are named by the operator and run one after another.
`internal_services` accepts only the ports listed in
`takestock.collectors.internal_scan.INTERNAL_PORTS`; adding one is a code
change, not a profile edit.

### `scan_coverage`

```yaml
scan_coverage:
  exempt:
    queue.example.org: switched on for one weekend a year, and off when the scans run
    Example Awnings: a paper contract, with no online ordering
```

`takestock scan-coverage <cmdb.json> <target>` compares the configuration
register with the scan lists above. It lists each DNS name in the register that
resolves, or whose resolution was not settled, and that no list holds; and each
`third_party` entry with no `saas_443` or `smtp_25` entry of its own. An entry is
a supplier's when its `vendor` is the same name, setting aside legal forms such as
*Ltd* and notes in brackets, or when its `host` is under one of the supplier's
`domains`. Sharing part of a name is not enough. `exempt` leaves out a name or a
supplier. The reason is needed: an exemption without one is refused.

It exits 1 when it lists anything and 2 when the register holds no host name to
check. It compares lists and does not say whether a probe ran, and a name in any
list counts, whichever port that list is for.

### `plaintext_ports`

```yaml
plaintext_ports: ["21/tcp", "80/tcp", "110/tcp", "465/tcp", "993/tcp"]
```

Single `<port>/<transport>` entries, applied to every host in
`vpn_gateways`, `tls_443`, `mail_self` and `ssh_22`. Ranges, comma lists and
wildcards are refused, as are more than 12 ports on a host, 60 hosts, or 400
host-and-port pairs in all. `implicit_tls` takes its 465, 993 and 995 pairs
from the same plan. A derived-ports overlay, when present, replaces this list
(see below).

### `ssh_inbox`, `winrm_inbox`, `netdev_inbox` and `software_inbox`

Where the ingest collectors find their exports. Each has a default inside
the inbox, so the keys are needed only to move a file.

```yaml
ssh_inbox:
  dir: inbox/ssh-audit                 # ssh-audit -jj JSON, one file per host
winrm_inbox:
  export: inbox/winrm-config.csv       # one row per Windows host
netdev_inbox:
  devices: inbox/netdev-controls.csv   # one row per control on a device or link
  expect: [switch, router, firewall, wireless, out-of-band]
software_inbox:
  export: inbox/software-inventory.csv # one row per product on each machine
```

`netdev_inbox.expect` lists the device classes the export should cover;
each one with no row becomes its own coverage gap. Without it, the five
classes shown are expected. The classes an export may use are `switch`,
`router`, `firewall`, `wireless`, `vpn-gateway`, `out-of-band`, `wan-link`,
`storage` and `other`. The columns each export takes are described in the
module docstrings of `takestock.collectors.winrm_config`,
`takestock.collectors.netdev` and `takestock.collectors.software_inventory`.

### `collectors`

Turns built-in collectors off by name. Each entry under `disabled` maps a
collector's name (as [`COLLECTORS.md`](COLLECTORS.md) lists them) to a sentence
saying why it is off.

```yaml
collectors:
  disabled:
    software_inventory: a plug-in reads the same evidence from another source
```

A collector turned off does not run, whatever its kind and whatever the
command-line flags. The observation records it under `collectors_skipped` in
`summary.json` with the reason `turned off by the target profile: <reason>`,
plug-ins see the same in `ctx.run.skipped`, and one coverage gap names it:

```text
1 collector(s) not run (software_inventory): turned off by the target profile: a plug-in reads the same evidence from another source
```

Its own "export not supplied" gap is never raised, because the collector never
looks for its export. The gap is optional, so it does not mark the observation
incomplete on its own: the profile's reason says the evidence is read some
other way, and takestock does not check that it is. Whatever reads it instead
(a plug-in, say) reports its own gaps.

The block is checked when the profile is loaded. A name that is not a
registered collector stops the command and lists the names that are, so a typo
cannot leave everything running. So does an entry without a reason, and any
key under `collectors` other than `disabled`. Write `disabled`, not `off`:
YAML reads an unquoted `off` as the value false.

`--carry-scan` is refused when the earlier observation ran an active collector
the profile now turns off, because a carry brings in every probe row that
observation holds. Run with `--scan` instead, or take the collector off the
list.

### `dns_zones`

The `dns_zones` collector reads zone files from `inbox/dns-zones/`
(`<zone>.zone`, `private/<zone>.json` record-set exports, and an optional
`_exported-at-utc.txt` holding when the export was taken). Its settings are
all optional:

| Field | Means |
|---|---|
| `resolved_names` | A CSV of names endpoints resolved, to narrow the list of published names nobody measured |
| `resolved_names_column` | That CSV's column of names (default `name`) |
| `proof_prefixes` | Ownership-proof TXT record prefixes, mapped to the service each names |
| `second_level_labels` | Further labels that sit directly under a country code as part of a public suffix (`co`, `com`, `net`, `org`, `ac`, `gov`, `govt`, `gob`, `gouv`, `edu` and `mil` are built in, each listed by the Public Suffix List under country codes) |
| `complete_zones` | Zone files the organisation attests list every name in the zone: a list of `{zone, attested_by, attested_on}`. Over a domain whose zone file is attested complete, the sub-domain sweep's rows for names that send no mail may pass rather than only fail (see [`SECURE-GOVERNMENT-EMAIL.md`](SECURE-GOVERNMENT-EMAIL.md)) |

The supplied zone files' names also feed the `ct_dns` sub-domain sweep.

### `third_party` and `infrastructure`

```yaml
third_party:
  - name: Example Hosting
    domains: [hosting.example.net]
infrastructure:
  - name: Example Networks
    domains: [cdn.example.net]
```

Both name outside organisations and the domains they operate, so a DNS
record pointing into one of those domains is attributed to them. A
`third_party` entry also marks every host under its domains as operated
elsewhere when dispositions are proposed.

A `third_party` entry may also say what kind of supplier it is and what can be
done about its cryptography, which `takestock.nocontrol` reads (see
[`DISPOSITIONS.md`](DISPOSITIONS.md#cryptography-the-organisation-does-not-control)):

```yaml
third_party:
  - name: Example Files
    uses: [file transfer]
    domains: [files.example.net]
    supplier_class: commercial-arrangement
    class_reason: A service agreement with a named account manager.
    levers:
      - lever: contract
        scope: the transfer service's agreement
        basis: decided
        window: dated-renewal
        window_detail: renews in the middle of 2030
      - lever: design-around
        scope: files while in transit
    lever_gap: Whether the agreement covers the archive copies.
```

| Field | Means |
|---|---|
| `uses`, `role` | What the organisation uses the supplier for; carried onto the row |
| `supplier_class` | `commodity-provider` (published terms one customer cannot move; no `contract` lever) or `commercial-arrangement` (all five levers). Unstated is a gap |
| `class_basis`, `class_reason` | `proposed` (the default) or `decided`, and why |
| `levers` | A list, in the order to read them. Each has `lever` (`setting-we-own`, `buy-the-control`, `contract`, `design-around`, `accepted-risk`), `scope` (what it reaches), `basis` (`proposed` by default), `reason`, `window`, `window_basis` (`evidenced` or `inferred`, the default once a window is given), `window_detail` and, for a bought control, `operated_by` |
| `lever`, `lever_scope`, `lever_basis`, `lever_reason` | One lever, read when there is no `levers:` list; the window keys then sit on the entry |
| `lever_gap` | The open question that decides which lever applies |
| `pq_roadmap` | The supplier's post-quantum position as the organisation records it; it wins over a published position |

An entry whose name also appears, by whole words, in an `infrastructure`
entry is a product the organisation runs itself, and gets a derived
`setting-we-own` lever.

### `lifecycle`

```yaml
lifecycle:
  migration_strategy:
    retire: ['^build-01\.example\.test$']
  support_status:
    end-of-support:
      - {match: '^build-01\.example\.test$', ends: "2029-12-31"}
  replaced_by: ['^www\.example\.test$']
  retiring_by: ['^files-01\.example\.test$']
```

Each entry is a regular expression matched against a row's host, then its
name.

| Field | Means |
|---|---|
| `migration_strategy` | `{strategy: [pattern, ...]}`, where a strategy is one of `rehost`, `replatform`, `repurchase`, `refactor`, `retire`, `retain`. A word covering two of them is refused |
| `support_status` | `{status: [pattern or {match, ends}, ...]}`, where a status is one of `supported`, `security-only`, `end-of-support`, `end-of-life`. `ends` records when support ends |
| `replaced_by` | `[pattern, ...]`: rows whose control a planned replacement will remove. A match sets `replaced_by` on the row |
| `retiring_by` | `[pattern, ...]`: rows on a system being migrated off or retired. A match sets `retiring_by` on the row |

All four are recorded beside the grade and never change it. `replaced_by`
and `retiring_by` are what the disposition rules
`accept-replacement-tolerable-control` and
`defer-migration-retiring-infrastructure` read, and both rules claim only a
row that is not weak (see [`DISPOSITIONS.md`](DISPOSITIONS.md)). Only a
person can know either fact, so takestock never sets them itself. A pattern
that matches no row is listed in `summary.json` under
`lifecycle_unmatched`, because it is usually a typing slip or a host since
gone, and an empty match must not read as "nothing qualifies".

### `sge`

```yaml
sge:
  bulk_mail_domains: [bulk.example.net]
```

`bulk_mail_domains` are bulk-mail providers' SPF policy domains. A domain
whose SPF record authorises one of them is annotated as a reason the strict
DKIM alignment recommendation may not apply, without changing its verdict.
See [`SGE-NOTE.md`](SGE-NOTE.md).

### `cmdb`

```yaml
cmdb:
  title: Example Widgets configuration register
  schema_overlay: example-widgets.cmdb-schema-overlay.yaml
  how_to_read:
    - heading: Start with the servers.
      body: The Server sheet lists every server an instrument saw.
  jira_assets: true
  item_noun: IT assets
```

Read only by `takestock cmdb --target <profile>` (and
`takestock.cmdb.profile_options` from Python), never by an observation.
Every key is optional and any other key stops the build. `title` heads the
register; `schema_overlay` names a file, relative to the profile, that
rewords the register schema and may never add a class or relationship;
`how_to_read` replaces the built-in reading notes, as a list or the path of
a YAML file holding one; `jira_assets: true` also writes an import for Jira
Assets; `item_noun` is what the workbook's Read me sheet calls the items
when it counts them (default *configuration items*). The register takes the organisation's name from `organisation`, and
its workbook takes the colours and font of `branding` when that block sets
anything. Each is described in
[`CMDB.md`](CMDB.md#options-a-profile-sets).

## Overlays

An overlay sits beside the profile and takes its name from the profile's
file name: `targets/example-widgets.yaml` has
`targets/example-widgets.dispositions.yaml`, and so on. Each is optional.

### `<stem>.dispositions.yaml`

The organisation's own decisions about what to do with its findings. It may
hold only these sections, and any other top-level key stops loading:

| Section | Holds |
|---|---|
| `programme` | Programme settings, such as `pqc_target_year` |
| `ladder` | A replacement for the default ladder of tracks |
| `rules` | Match-and-propose rules checked before the bundled ones |
| `decisions` | The organisation's own decisions, checked first of all |
| `adoptions` | Bundled rules the organisation adopts as written, by id and hash |
| `dispensations` | Recorded exceptions to mandatory controls, assessed per row on every observation and written to `summary.json` |

The sample records one decision, and one dispensation for the same server
(see [`DISPOSITIONS.md`](DISPOSITIONS.md#dispensations)):

```yaml
decisions:
  - match:
      host_pattern: '^build-01\.example\.test$'
      protocol: ssh
    disposition: accept-replacement-planned
    reason: >
      The build server is being replaced by a hosted build service, so its SSH
      settings are left as they are until it is switched off.
    until: the hosted build service runs every build
    review: "2030-06"
```

Every field is described in [`DISPOSITIONS.md`](DISPOSITIONS.md).

### `<stem>.derived-ports.yaml`

A cleartext probe plan that replaces `plaintext_ports`, section by section,
under one key:

```yaml
derived_ports:
  derived_on: "2030-01-31"
  authority: Infrastructure lead
  probe_list:
    web:
      hosts_from: scan_targets.tls_443
      ports: [80/tcp, 8080/tcp]
      basis: Web hosts commonly answer plain HTTP on these ports.
    budget: {hosts: 2, tcp_pairs: 4, udp_pairs: 0}
```

| Field | Means |
|---|---|
| `probe_list.<section>.hosts_from` | One `scan_targets` group the profile already holds |
| `probe_list.<section>.ports` | Single `<port>/<transport>` entries; at least one must be TCP |
| `probe_list.<section>.basis` | Why these ports, in a sentence. Required |
| `probe_list.budget` | `hosts`, `tcp_pairs` and `udp_pairs`, which must equal what the plan computes |
| `derived_on`, `authority` | When and by whom the plan was derived; recorded with the plan |

A plan is refused if its budget does not match, a host is claimed by two
sections, or it would stop probing a pair the profile's own
`plaintext_ports` authorises. UDP ports are listed but not probed.

### `<stem>.daemon-dictionary.yaml`

Rows the profile adds to the daemon dictionary, the table that turns a
process's binary name into the product behind it. Use it for software the
bundled table does not hold, or to name a binary differently in this
organisation (an in-house build, say). One key, a mapping from each binary
name to its row:

```yaml
daemon_dictionary:
  widgetsrv:
    product: Widget Server
    vendor: Example Co
    category: app-server
    confidence: certain
    notes: the line-of-business server for the order desk
```

| Field | Means |
|---|---|
| the key | The exact process or executable name, case included: letters, digits and `_ . + -` |
| `product`, `vendor` | The product and who publishes it. Required |
| `category` | One of the bundled table's categories (listed in the head of `daemon-dictionary.csv`). Required |
| `confidence` | `certain`, `likely` or `ambiguous`, as in the bundled table. Required |
| `notes` | Anything worth keeping with the row. Optional |

The rows are merged over the bundled table (or over a workspace's own
`data/daemon-dictionary.csv`, when there is one). **An overlay row replaces
the table's row for the same binary whole**: no cell of the replaced row is
kept, so give every field. A binary the table lacks is added. The merged
table is what every plug-in receives as `ctx.dictionary` and what names a
row's product when its reader left the product empty.

The bundled table admits a row only when a public document names the
binary, and cites it in `notes`. An overlay row is the organisation's own
and is not held to that: it may name software no public document lists, and
`notes` may be empty. It keeps the bundled table's columns and words, so a
reader sees one vocabulary whichever table a row came from.

A malformed overlay (not valid YAML, another top-level key, a field the
table does not have, a missing field, a category or confidence outside the
table's words, or a binary named twice) stops `takestock observe` and
`takestock rerun` before anything is written, with the file named, and the
binary when one row is at fault.

### `<stem>.pqc-positions.yaml`

What software providers have published about post-quantum cryptography,
each entry with where it was read and when, for a reader to show beside the
suppliers the organisation depends on (`takestock.pqc_positions`). Entries
here are merged over a bundled `pqc-positions.yaml` when one exists
(takestock ships none yet; a named workspace's `data/pqc-positions.yaml`
counts as one): **an entry with the same `key` replaces the bundled entry
whole**, and any other is added.

```yaml
schema: 1
recheck_after_days: 180        # optional: when an entry without recheck_by falls due
positions:
  - key: example-cloud
    provider: Example Cloud
    aliases: [ECX]
    state: shipped
    since: release 7
    summary: Hybrid key exchange is on by default
    detail: Applies to the managed load balancer
    dimensions: key exchange only
    products: [Example Balancer]
    source: https://example.com/pq
    publisher: Example Cloud
    published: 2030-01-10
    read: 2030-02-01
    recheck_by: 2030-12-01
```

| Field | Means |
|---|---|
| `provider` | Who the position belongs to. Required |
| `key` | The entry's identity, used when merging. Defaults to `provider`; given once per file |
| `aliases` | Other names the provider is known by. Optional |
| `state` | `shipped`, `partial`, `planned` or `silent` (read, and found to say nothing on the question). Required |
| `since` | The release or version that carries it. Optional |
| `summary`, `detail` | What was published, in a line and at length. Optional |
| `dimensions` | Which cryptographic functions the reading covers (key exchange, signatures, data at rest). Optional, and shown with the state whenever it is given |
| `products` | The products the position covers. Recorded, never matched on |
| `source` | Where it was read: a URL. Required |
| `publisher` | Who published that material. Optional |
| `published` | The date the material itself carries. Optional; not later than `read` |
| `read` | The date it was read. Required; not later than today |
| `recheck_by` | The date by which it is worth reading again. Optional; without it the entry falls due `recheck_after_days` after `read` (180 unless the file says otherwise) |

Dates are `YYYY-MM-DD`. An entry past its re-check date is still shown,
and reported: `Positions.stale` lists it with a sentence for a gap, its
payload carries `stale: true`, and its cited sentence ends by saying it is
due for re-checking. A supplier with no entry is *not researched*, which is
not the same as `silent`.

A position is matched to a supplier by **leading words**: the provider's
name (or an alias), legal forms such as `Ltd` set aside, must be the first
whole words of the supplier's name. `Example Cloud` matches `Example Cloud
(managed hosting)` but not `Hosting by Example Cloud`; where two entries
match, the longer name wins. `pqc_positions.resolve` gives what the
profile itself records for a supplier (its `pq_roadmap`) precedence over a
published position.

A malformed file (not valid YAML, another top-level key, another schema, an
unknown field, a missing `provider`, `state`, `source` or `read`, a date that
is not a date, dates in the wrong order, or a key given twice) is refused
with the file named. When one entry is at fault the message names it too:
by its provider once the provider has been read, otherwise by its number in
the list. A key given twice is named by the key.

### `<stem>.flows.yaml`

The channel map for the `flows` plug-in: what each channel token in an
information-sharing register means in terms an instrument can find (a host, a
port or a protocol), the data requests that would close what is unmeasured,
and optionally a classification scale of the organisation's own. Its keys
(`register`, `data_requests`, `classification`, `channels`), the kinds and
the register's columns are described in
[`COLLECTORS.md`](COLLECTORS.md#flows). A map that contradicts itself, or does
not cover a channel the register names, stops the `flows` step, which an
observation records as a gap carrying the error.

### `<stem>.cmdb-schema-overlay.yaml`

Wording for the configuration register's schema, named by the profile's
`cmdb.schema_overlay`. The suffix is a convention, not a requirement: a file
with it is never taken for a profile, and one named otherwise is still read
when the profile names it. What it may hold is in
[`CMDB.md`](CMDB.md#rewording-the-schema-with-an-overlay).

### `<stem>.software-census.yaml`

The software census manifest: the exports to read, by column, and the
vulnerability export and catalogue extract to join. `takestock census` and
`takestock vulnerabilities` read it and write beside it the files the
`software_support` plug-in finds through it. It is described in full in
[`SOFTWARE-CENSUS.md`](SOFTWARE-CENSUS.md).

### `<stem>.ipam.yaml`

The IP address plan file: sites, subnets, sources, documented addresses,
mirrors and actions. It is read by `takestock ipam`, never by an
observation, and is described in full in [`IPAM.md`](IPAM.md). The sample's
is `examples/example-widgets/targets/example-widgets.ipam.yaml`.

## The sample, read through

`examples/example-widgets/targets/example-widgets.yaml` uses most of the
keys above:

- `name`, `organisation` and an empty `branding` block;
- `discovery.email_domains` with `example.com` and `example.net`, and
  `discovery.domains` with those two and `example.org`, which is therefore a
  parked domain;
- a general `authorisation` record, and no inside groups, so no inside probe
  ever runs for it;
- `scan_targets` with published web and mail hosts, one remote-access
  gateway, one inbound mail gateway and one internet-facing SSH listener;
- `plaintext_ports`;
- `ssh_inbox.dir`, pointing at the supplied `ssh-audit` files;
- `software_inbox.export`, pointing at the supplied software inventory;
- a `lifecycle` block marking the build server for retirement and out of
  support;
- a `cmdb` block giving the register a title, a schema overlay
  (`example-widgets.cmdb-schema-overlay.yaml`, which rewords one attribute's
  note, one class's question and one governance role) and a Jira Assets
  import.

Its supplied exports, in `examples/example-widgets/exports/`, are two
`ssh-audit` files, a zone export under `dns-zones/`, a WinRM configuration
export, a network device export and a software inventory, which are what an
offline observation reads (through `ssh_audit_inbox`, `dns_zones`,
`winrm_config`, `netdev` and `software_inventory`), plus the asset register, laptop check-in log and zone file the IP
plan reads.

## Environment variables

| Variable | Sets |
|---|---|
| `TAKESTOCK_HOME` | The workspace |
| `TAKESTOCK_INBOX` | The inbox |
| `TAKESTOCK_CT_TOKEN` | The certificate-transparency search service's API token, if it issues one |
| `TAKESTOCK_SSH_AUDIT`, `TAKESTOCK_IKE_SCAN` | The `ssh-audit` and `ike-scan` executables |
| `TAKESTOCK_IKE_MAX_PROBES`, `TAKESTOCK_IKE_PROBE_DELAY`, `TAKESTOCK_IKE_RETRY`, `TAKESTOCK_IKE_TIMEOUT_MS` | The IKE probe's budget and pacing |
| `TAKESTOCK_HSTS_THIRD_PARTY_READS` | How many times each outside provider's endpoint is read |

The probe settings are described in [`SETUP-SCANNERS.md`](SETUP-SCANNERS.md).
