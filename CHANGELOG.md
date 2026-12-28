# Changelog

Every change a user of takestock would notice is recorded here. The format
follows *Keep a Changelog*, and the version numbers follow *Semantic
Versioning*: while the version starts with 0, a minor release may change the
command line or a file format, and its entry says how.

## [Unreleased]

### Added

- **`takestock census` takes a census of the software an organisation's exports
  name.** A `<stem>.software-census.yaml` manifest names each export and its
  columns: a CSV, a zip file holding one, or a workbook's sheet. RVTools
  workbooks, the vSphere Client's lists, CycloneDX bills of materials, a
  vulnerability export and an earlier observation are read by their own shape.
  It writes one row per source, product and version with the number of machines
  in that source's own unit, says where no version is known, and grades each row
  against the software lifecycle table. A source that cannot be used, or lacks a
  column the manifest names, stops the build; what was left out of the others is
  printed and written to a gaps file on every build. `--grade-only` grades a
  census again without its exports. The `software_support` reader takes the
  files, and a manifest beside a profile is no longer taken for a profile. See
  `docs/SOFTWARE-CENSUS.md`.

- **`takestock vulnerabilities` joins a vulnerability export to CISA's catalogue
  of exploited vulnerabilities**, on the identifier alone. It writes what is open
  per product and version, and a row per catalogued defect with the export's view
  and the catalogue's side by side. `--catalogue` cuts a downloaded catalogue down
  to a dated extract that records its SHA-256, and the join reads the extract, so
  a second run fetches nothing. An extract made for other identifiers than the
  export now names is reported.

- **`takestock scan-coverage` lists what the configuration register knows about
  and no scan list reads**: DNS names, and declared suppliers with no address in
  `saas_443` or `smtp_25`. The profile's new `scan_coverage: exempt:` leaves one
  out, with a reason. It exits 1 when it lists anything.

- **The IP address plan reads eight more kinds of export.** `falcon-host-detail`,
  `falcon-host-inventory` and `falcon-ip-history` (CrowdStrike Falcon's host and
  asset lists), `rvtools` (RVTools workbooks), `vsphere-export` (the vSphere
  Client's list exports), `prtg-devices` (PRTG's device table, XML or CSV),
  `azure-network` (the Azure CLI's network lists) and `entra-signins` (Microsoft
  Entra sign-in logs, reduced to a count for each address). An export that
  cannot be used stops the build and names the file; one read in part leaves a
  note that begins `coverage gap:` and says what was left out. A port group's
  subnet is read from its name only when the source's new `subnet_in_name:` says
  how names state it. See `docs/IPAM.md` § *Readers*.

- **The workbook says why a verdict is weak.** Two columns follow the verdict
  in the Inventory sheet: why it is below acceptable (each cause, what was
  read that shows it, and why it matters) and what would have to change. A TLS
  service's cipher suites are grouped by what is wrong with them, and where
  every cause is an algorithm or version the baseline grades weak, the change
  also says what the rest of the row would then grade. A service an outside
  provider operates names who can make the change. Both are blank when the
  verdict is acceptable or better, and when nothing could be graded. From
  Python, `verdict_reasons.reasons` returns the same causes one by one.

- **The `openshift_export` reader reads plain `oc get` exports.** A folder of
  `<cluster>-<kind>.txt` files (cluster version, nodes, node sizes, pods,
  workloads, routes, services, operator subscriptions) is read without
  contacting a cluster: fixed-width tables cut at their headings, namespaces
  taken from workloads and pods together, each pod matched to the workload
  that owns it by the name that kind of workload gives what it creates (and by
  the owner's kind, with an optional `OWNERKIND` column), a
  deploymentconfig's images read from its current revision's running pods, and
  every image reference split into registry, repository, tag and digest. It writes a row per cluster with its
  release's support status, a row per container image a running pod uses
  that the new image table names, with the product's support status, and a
  scope row. A running digest is paired with its container by name (an
  optional `STATUSNAMES` column), never by position, and is otherwise kept
  with the pod unpaired. Byte-order marks, UTF-16, tabs, `oc`'s own warnings
  and tables with no blank line between them are read, and any part of a file
  that cannot be, an error `oc` printed after a table included, is a coverage
  gap naming the file, never a row.
  `openshift_export.read_folder` returns the reading as dicts,
  `register` gives one row per cluster, workload and image, and
  `python3 -m takestock.readers.openshift_export <folder>` prints it as JSON.
  See `docs/COLLECTORS.md` § *openshift_export*.

- **The `prtg_sensors` reader reads PRTG Network Monitor's sensor table.**
  From the XML or CSV its HTTP API writes, with an optional second table of
  readings and an optional device table, it writes a row for each endpoint with
  a running SSL Security Check (old protocol versions accepted) or SSL
  Certificate sensor (days left, common name, thumbprint), and counts every
  sensor by state,
  the checks that are paused, the devices nothing is watching, and the
  devices reached over SNMP, SSH, WMI, VMware and SQL. A table that is short
  of its own total, stops at one of the API's item limits or part-way through
  a row, lacks a needed column or has rows cut short is a coverage gap, and so
  is a certificate check in a warning or down state whose message does not say
  why in words the reader knows. A device at an IP address is named by the name
  PRTG holds when that name means one device. Several sensors on one endpoint
  are one row that keeps each reading and is flagged `prtg-readings-differ` when
  they do not agree. See `docs/COLLECTORS.md` § *prtg_sensors*.

- **`takestock.estate_boxes.compose` turns an inventory into estate-map
  boxes.** From the vSphere Client's virtual machine and host lists, an
  optional OpenShift reading and a caller's declaration of every name, label
  and rule, it returns boxes by place and layer: machines in environment
  sections and groups (split by zone when a group spans zones), recovery
  copies, OpenShift clusters with their nodes and, at their home, namespaces,
  workloads, pods and containers, and a physical view of hosts with each
  machine and pod linked to its other drawing. With an empty declaration it
  names nothing that is not in the exports. See `docs/ESTATE-BOXES.md`.

- **The estate-box declaration takes templates and icons per kind of box.**
  `subs`, `roles` and `facts` fill each kind's text from its fields
  (`str.format`, plus `{label!l}` for a lower-case first letter and
  `{n:one|many}` for a count and its word; a list of parts drops any part
  whose fields are empty; an unknown field is refused, never drawn blank),
  and `icons` names each kind's icon over generic defaults. Also new:
  `guest_software` rules from a guest type to software ids, a group's
  `member_sw` for its machines, a cluster's `node_sw` and any scalar it
  declares as a template field, a sub and role for recovery copies, a fate,
  role and icon per host cluster with `cluster_defaults`, prefixes stripped
  from workload labels too (`strip_min`), `hide_idle_namespaces`,
  `workload_kinds`, the host list's `Memory Size (MB)` column, and its own
  kind labels for nodes, the nodes box, the apps box and workloads. A pod's
  and a container's ids now carry the namespace
  (`pod/<cluster>/<namespace>/<pod>`), so pods of one name in two
  namespaces no longer share a box, and a deploymentconfig reads its images
  only from its own namespace's pods. A workload reading carries its `age`.

- **Estate boxes word both sides of a linked pair, and count bare pods.**
  Each box of an `alt` pair now carries `view`: `physical` on the copy in the
  physical layer, `logical` on the box it copies, so a renderer can word the
  link for its direction. A namespace's `workloads` field counts what the
  namespace box holds, so a running pod no workload owns, drawn on its own,
  counts as a workload of its own and a namespace of bare pods no longer
  reads "0 workloads"; the new `bare_pods` field counts those pods alone.
  Running pods whose owner the workloads export does not list, such as those
  an operator runs directly, are drawn in one box per owner and count as one
  workload between them; the `owners` field counts those boxes.

- **An estate-box declaration is checked in full before anything is drawn.**
  An unknown key at any level, a value of the wrong shape, a rule without the
  keys it needs, two clusters with one id, a cluster `home` that is no place,
  and a template naming a field or list column that does not exist each stop
  `compose` with `DeclarationError`, which names where the mistake is. A key
  starting `x-` is passed over, at any level. A template can print a box's
  fields and nothing else: attributes and indexes are refused.

- **Estate boxes say what they could not read, place or tell apart.** A count
  whose file or column was not read is empty, not 0. `warnings` gains lists
  and export files not read, exports no cluster names, clusters no machine
  matches, machines a cluster's prefix finds that its export does not list as
  nodes (now drawn as ordinary machines), a cluster whose nodes were found by
  their prefix alone because its export lists none, a cluster's `home` that
  disagrees with its machines' power state, and ESXi versions and server models
  no table lists. Pods are counted only on node machines that are not powered off. Two
  things that would share a box id are each given one of their own, with a
  warning.

- **Estate boxes keep an extension on offer apart from support.** A software
  entry gives a paid extension the vendor sells as `extOffer` and
  `extOfferNote`. `ext` and `extNote` are for an extension actually held, which
  only a caller can know, so `compose` no longer writes them: code that read
  them from its output reads `extOffer` instead, and should not treat it as
  support. `eos` is given only where security fixes end later than full
  support, so a product with one end date has `eol` alone. An
  `image_software` rule now replaces the tables' grading of an image, as a
  `guest_software` rule does for a guest type. `docs/ESTATE-BOXES.md` §
  *What is drawn* defines every date field.

- **Three bundled tables:** `data/container-images.yaml` (public image
  repositories to a product and version), `data/guest-os-products.yaml`
  (vSphere guest type names to a display name and, where the name identifies
  one release or releases with the same support dates, a product) and `data/server-models.yaml` (common server models
  to an id and display name; no maker's end-of-support date is recorded yet,
  and each row says so). `config.load_container_images`,
  `load_guest_os_products` and `load_server_models` read them.

- **The software lifecycle table covers more products:** Red Hat OpenShift
  Container Platform, cert-manager, Grafana, Jenkins long-term support
  baselines, SonarQube Server, Redis, RabbitMQ and Keycloak, from
  endoflife.date. The OpenShift releases with a paid Extended Update Support
  term carry its end date.

- **`takestock mailpath` marks a route that is no longer in use.** A mail
  system in the catalogue or an overlay may carry `in_use_until`, the last
  day it carried mail, and `replaced_by`, the system that took over. Each
  route, trace row and platform row through it is judged against its own
  last date (`paths.route_state`): `historical` when it ended by then,
  `used-after-end` when a message is dated later, `undated` when nothing on
  it carries a date. The page draws historical routes greyed under *No
  longer in use* and leaves them out of the headline counts, keeps a route
  used after its end date with the current ones and says so, and notes the
  state beside a volume row's system. `mailpath.json` gains a `state` on
  every flow, trace and platform row, and `ended_systems`; the schema name
  is unchanged because nothing was removed or renamed.
  `report.render(result, ended=...)` draws an earlier reading again under
  declarations made since. See `docs/MAILPATH.md` § *Routes no longer in
  use*.

- **The DNS record rows carry their re-run commands and a kind.** The CAA,
  DANE and DNSSEC rows are now probes in `takestock.evidence`, and each
  shows the `dig` commands its collector sent: one per question per
  resolver, built by the collector's own `dig_command` (so the command shown
  is the command sent), with a placeholder line for the CAA questions asked
  once per certificate name. The DNSSEC and zone-lookup rows name every
  resolver they asked; the CAA and DANE rows name only the ones that
  answered, so `rerun_for` and `build` take the observation's `resolvers`
  to fill them in. The zone-file reader's rows are given a kind each
  (`ROW_KIND`, `kind_of`): a dangling record or an undelegated zone that
  resolvers were asked about is a probe with its lookups as commands, a row
  read from the zone files alone is an export, and the scope row, which
  reports the lookups' totals beside the zone reading, gets no kind. A
  caller may pass its own `row_kinds`. `digresponse.command` builds the
  command `digresponse.query` sends.

- **`takestock view` and `takestock.report_view` write the report view**,
  `report-view.json`: one observation judged again under the readings in
  force, with its staged report, evidence, comparison with an earlier
  observation and the vocabularies a page draws by, as one JSON document in a
  documented format (`docs/REPORT-VIEW.md`, format version 1) with a bundled
  JSON Schema (`takestock/data/report-view.schema.json`). A page can be built
  from it without importing takestock. The view names no path of the machine
  that wrote it: paths under the inbox, the workspace and the home directory
  are written relative to them, and a view that still holds one is refused.
  `build` reads an observation directory; `assemble` joins parts a caller
  built its own way; `write` writes the file.

- **`takestock.rejudge` judges a stored observation again under the
  readings in force**, in memory: the listener-only marker, the post-quantum
  flags, the Windows support band and its gap, the dispositions and their
  integrity check, the standards reading and citations, the
  information-sharing join and the evidence rung, in that order. With no
  profile the dispositions and the join are left as stored. A `voice` hook is
  told which text fields the dispositions and the standards reading wrote,
  and a `gap_identity` hook can recognise an earlier wording of an
  information-sharing gap.
- **The IP address plan tracks each subnet's lifecycle.** Sites and subnets
  share one vocabulary of states, `planned`, `live`, `retiring` and
  `retired`, and a subnet's state can carry `status_since` and
  `status_note`. A subnet a source declares is held with its state under the
  plan file's new `subnet_states`. The build compares each state with the
  sources dated on or after it and lists what it finds under
  `state_changes`: an address on a retiring or retired subnet, the gateway
  included, or the subnet still listed by a source, is noisy; a subnet no
  plan entry holds is noisy, as an unexpected change; a planned subnet seen
  in use is reported as now live, as planned. The command line prints each
  (`warning:` or `note:`), the page shows a subnet's state on its row and
  detail and lists the changes at the head of the Actions view, the CSV
  gains `status`, `status_since` and `status_note` columns, and `counts`
  gains `subnets_by_status`. See `docs/IPAM.md` § *Lifecycle states*.

- **The configuration register takes lifecycle states people state.** A
  profile's new `cmdb.states` (or `states=` from Python) lists statements:
  the names of the items, a state (`planned`, `live`, `retiring`, `retired`
  or `disposed`), the day it took effect, why, and who says so. Each named
  item takes that state, recorded as a declared, decided fact by the person
  named. The register lists under `state_changes` what the sources show
  against it: a retiring, retired or disposed item a source still describes
  on or after the state's date is noisy; a planned item seen, and a stated
  name no item carries, are notes. `python -m takestock.cmdb` prints each.
  Items gain `lifecycle_since`, `lifecycle_stated_by` and `lifecycle_note`,
  and `register` gains `items_by_lifecycle_state`. **The CSV, workbook and
  Jira Assets import gain three columns after `lifecycle_state`** (in the
  import, *Lifecycle since*, *Lifecycle stated by* and *Lifecycle note*), so a
  consumer that reads columns by position must move. See `docs/CMDB.md` §
  *Lifecycle*.

- **`takestock.stages` builds the architect part and all three parts
  together.** `architect` gathers the estate picture's content and its
  context (`takestock.architecture`), how to read the part, rows per data
  state, the judgement-flag families, the lifecycle and agility summaries,
  the units of work, the remediation view, the profile's declared
  infrastructure and third parties, the no-control section, shared keys, the
  Secure Government Email conformance table and every recorded information
  flow, named. `standards_conformance` reads the rows for the given email
  domains and keeps what it could not measure as its own count and rows;
  `by_requirement` collapses them to one entry per requirement, stating a
  reason, source, citation or detail only when every subject that gives one
  gives the same, and flagging a disagreement over a reason, citation or
  detail. `information_sharing_detail` names each flow's organisation and
  the assets it was measured on, with flow counts by evidence state that
  partition the flows and tables by channel, classification, category and
  the organisations nothing measured reaches. `cmdb_stage` gives a
  configuration register's census: classes by state and items by family,
  zeros kept, and items by populated class. `build` returns the executive,
  architect and engineer parts, and the census only when a register is
  given. New `Wording` fields carry the data-state
  labels, the reading guide, the flow table's column, facet and matrix words
  and its fill-ins, and the census state labels. A caller may pass its own
  remediation view and no-control section, and a `voice` callable rewrites
  the text of the agility block and the conformance table.

- **`takestock.stages`** builds the content of a staged report's executive
  part and the orientation that opens its engineer part, as plain JSON-ready
  dicts any renderer can draw. `executive` gathers the posture (graded, weak
  and ungraded shares, accepted findings, each verdict with its label), the
  lens rows (`takestock.lenses`), evidence depth, where encryption is
  missing (clear text and unverified never added together), the
  hardware/software horizon of the weak findings, the units of work per
  disposition track (a shared effort group counted once), the decisions owed
  by a person, the coverage gaps by kind with their impact and nature
  splits, how much of the declared estate an instrument reads, the trend
  (`takestock.diff.trend`, or for a derived observation the reason there is
  none, with what was read again and when) and the information-sharing join
  with every asset name and leg reduced to a count. It reads no asset's
  name, host or address. `engineer` gives the counts an engineer starts
  from, the assets behind each unit of work and the flows each asset
  carries. Every sentence and label the module writes comes from a
  `Wording` with plain defaults (the blocks it gathers from `depth`, `flows`
  and `diff` keep those modules' own words); tracks are a
  `remediation.TrackTables` and the lens rules a `lenses.Rules`, both
  replaceable; a derived observation is described by a `Derivation`. Text
  the caller supplies (names, notes, a declared programme) passes through as
  given.

- **`takestock.evidence`** builds the evidence a report shows beside each
  graded row, as data: the command that re-checks it, built by the
  collector's own command builder wherever one exists (so the command shown
  is the command sent) and otherwise written to match what the collector
  sends, and its files in `raw/` (a name the run did not write is dropped);
  for a listening service, what is known about fixing its class, in one of
  four states (`researched`, `verdict-only`, `unresearched`,
  `not-modelled`), from the port table and a research document the caller
  names with two maps (its sections by port and by measured protocol); the
  flows recorded as riding it, capped and most sensitive first; and the
  standards and dispensations behind the grade. A row read from an export
  gets no command; every library reader that writes rows is classed as an
  export, as are the two collectors that read a supplied export (`netdev`,
  `winrm_config`); the declared-estate reader is derived. A caller may widen
  the source kinds with readers of its own (`with_sources`), name the
  certificate-transparency search service its observation used
  (`ct_search_api`) and adjust each row's commands (`rerun`), and every
  sentence comes from a `Wording` with plain defaults.

- **`takestock.lenses`** says which of three questions each observed fact
  answers: encryption, endpoint management or privileged access. A fact may
  answer more than one (a device's disk encryption is both encryption and
  endpoint management), so the per-lens counts overlap on purpose.
  `lenses_of` classifies one fact from its `data_state`, `source` and flags;
  `summarise` returns one row per lens, in a fixed order and including a lens
  with no facts: how many of its facts the control does not apply to
  (`not_applicable`, verdict `n/a`) and how many it applies to (`applies`),
  how many of those carry a grade on the baseline's scale (`graded`: `weak`,
  `acceptable`, `strong` or `pqc`) and how many do not (`unknown`), its
  graded share taken over the facts the control applies to, and its count
  graded `weak`. A fact the control does not apply to is counted apart,
  never as graded. The
  rules are a `Rules` value a caller can widen with readers of its own
  (`Rules.with_sources`), and each lens's label and question come from a
  `Wording` with plain defaults.
- **`takestock.architecture`** builds the content of an architecture view,
  with no coordinates in it: `picture` (the estate as declared bands of
  boxes and edges; each box's state, unless the caller declares it, derived
  by counting the observation through its selector: holding, below the
  baseline, or unmeasured, which is never read as passed), `context` (the
  weak findings split by hardware and software binding, beside the caller's
  declared risk trajectory and partners) and `keep_and_change` (the measured
  rows of each kind that usually holds, with their verdicts, and the counts
  of assets carrying each gap's flag (or, for one row, with no grade), with
  its unit and denominator). `node_state`, `matches` and `node_reason` are
  public, and every sentence the builders emit comes from a `Wording` a
  caller may replace.

- **`takestock.workbook`** writes an observation's graded rows and its
  summary as a workbook for people to sort and filter: a Read me, the
  inventory (one row per asset, with the grade, the standards reading,
  evidence depth, the disposition, post-quantum readiness, any MUST-level
  control not met and whether a dispensation stands behind the wait), the
  full reading of each control a row is marked against, a summary of
  verdicts, flags and coverage gaps, and a data dictionary of every column
  and coded value. The header row is frozen and every column filters.
  Verdict, disposition and adverse dispensation cells are styled from a
  `Palette`, and every sheet's column widths come from a `Layout`. Every
  word a reader sees comes from a `Wording` with plain defaults; the Read
  me's paragraphs are templates over facts measured off the rows
  (`readme_facts`), each written only when its fact holds. A
  `row_hook` may adjust each inventory row before it is written,
  `Wording.cell_text` is applied to every text cell, and `after_write` runs
  on the saved file.

- **`takestock diff <before> <after>`** compares two observations through
  their `bom.cdx.json`, prints the comparison as Markdown (or, with
  `--format json`, as JSON with its regressions) and writes it as
  `changes.md` in the later observation. It does not replace a `changes.md`
  whose content differs unless given `--force`, and `--no-write` skips the
  file. It exits 1 when something got worse (a verdict lower on the graded
  scale, a new `weak` asset, or a finding flag gained while the verdict
  held, whatever the kind of change) and 2 when a collector lost coverage,
  since the comparison then cannot say whether the estate changed.
- **`takestock.diff`**, the library behind it. `compare` returns the
  structured comparison: added and removed components, collectors that lost
  coverage (they produced components in the earlier observation and, in the
  later one, produced none or failed, however many they still produced)
  with the components they no longer report listed apart from the
  removals, verdict and flag changes, and every changed component with one
  of eight kinds, which separate an instrument starting or stopping from a
  grade that moved under the same instrument. `regressions`, `exit_code`,
  `render_markdown`, `trend` and `write_what_changed` (a short
  `what-changed.md` summary) build on it, and `find_previous_observation`
  picks the latest earlier observation that finished and is not degraded.
  Every sentence the two writers print comes from a `Wording`, so a caller
  can say the same things in its own words. `side_from_bom` and
  `index_components` (which reads properties under any namespaces it is
  given) let a tool compare observations it lays out differently.

- **Store-once observation archives** (`takestock.obsarchive`). A member of
  the heaviest tier (`evidence/`, `cmdb/`) whose bytes another archive on
  this machine already stores is no longer stored again: its manifest entry
  keeps its path, size, time and hash and gains `held_in`, the stamp of the
  observation whose archive stores it. The lighter tiers are always stored
  in a run's own archive, so the light view a reader unpacks never needs
  another archive. `extract` fetches a held member from its holder (beside
  the manifest or in a folder named with `add_archive_dir`) and checks its
  hash; `archive_matches` checks that the holder's manifest entry lists
  those bytes as stored there (it does not open the holder's archive);
  `check_shape` refuses a `held_in` that is not shaped like a stamp, names
  its own observation, or sits on a member that is not a file.
  `archive_past(..., store_once=True)` is the default, and
  `store_once=False` writes self-contained archives as before.
  `stored_index(manifest, root=...)` maps each stored heavy hash to its
  holder, leaving out archives not on this machine, and `archive(obs, held)`
  takes that map. `archive_past` reads each archive that stores heavy members
  back in full, once a run, before it holds anything in it: one that is
  damaged, stale or failed its own check holds nothing, and is named with the
  reason beside the folders kept. It removes a folder only when the folder's
  own archive and every archive its held members are in have been read back in
  that run and are whole. An archive that is a link to another file can be
  read, and neither `archive_past` nor `repack` holds or removes anything on
  the strength of it, since the file it points at may be written over. Nor
  does `repack` put a set-aside `.pre-repack` file over an archive that is
  already the one the manifest names, unless that archive is a link and the
  set-aside file is the archive itself. `archive_past` keeps a folder that
  differs from an archive other archives hold members in, rather than
  rewriting it, and `held_by(manifest, stamp)` names those archives, since
  removing a holder's archive loses the members held in it.
- **`obsarchive.repack(root, min_free=...)`** rewrites archives written
  without store-once, oldest first, so each heavy file an earlier archive on
  this machine stores is held there, unless another archive holds that
  member in the one being rewritten. An earlier archive is read back in full
  before anything is held in it; one that fails is named in the result with
  the reason, and the next archive storing the same bytes is used, if there
  is one. Each new archive is written beside the
  old, read back in full and checked before it replaces it. The run stops,
  leaving that archive as it was, at one not beside the manifest, one whose
  hash differs from the manifest, one whose rewrite could leave less than
  `min_free` bytes free (on the assumption that the rewrite is no larger
  than the archive it replaces), or one whose rewrite fails a check
  (including one that would leave another archive's held member without its
  holder) or whose new manifest cannot be written, whose partial file is then
  removed. It resumes where it stopped
  and leaves an archive with nothing to hold untouched. A run cut off while
  swapping a new archive in leaves the old one as `<name>.pre-repack`, and
  the next run puts it back, or removes it when the new archive is already
  the one the manifest names. It returns the
  archives repacked and why it stopped.
- **`obsarchive.register_light_prefix(*prefixes)`** adds every member whose
  path starts with a prefix (such as `raw/example-`) to the first tier, so
  it is stored with the results and unpacked with them; `light_prefixes()`
  lists them. A prefix may not reach into `evidence/` or `cmdb/`. An archive
  written before the prefix was registered is unpacked again when an
  earlier unpacking lacks the newly light members.

- **Virtual and cloud resources in the configuration register**
  (`docs/CMDB.md`). A new family, Platform and Storage, holds what software
  runs on or keeps data in that is not a machine: `Storage` (a volume,
  bucket, file share or backup, with `storage_kind` `block`, `object`, `file`
  or `backup`), `Platform Service` (a managed database, serverless function,
  queue or key vault) and `Container Platform`. Location gains `Cloud Region`
  and `Cloud Account`. A new `substrate` attribute says whose hardware is
  beneath an item (`physical`, `virtual-own`, `virtual-provider`,
  `provider-run`), on Server, Host, Virtual Machine and the new classes, and
  `resource_id` with a `resource-id` alias kind (matched after estate names,
  before hostnames) keys a resource by the provider's identifier. A reader marks a row as a cloud resource in `extra`
  (`cloud_resource`, `resource_name`, `cloud_provider`, `cloud_account` and
  the rest); the `azure_resource_graph` reader now does, so its storage
  accounts, disks, snapshots and backup vaults become Storage items and its
  key vaults Platform Service items, each contained in its subscription's
  Cloud Account. A key vault is no longer recorded as a Credential.
  Relationship ends in the schema may name several families or classes, and
  the register's schema block writes them joined by "or". The schema now
  declares 30 classes, so a register writes 31 CSV files.

- **`takestock.nocontrol`: a position on each supplier's cryptography**
  (`docs/DISPOSITIONS.md`). `build(assets, summary, target)` ranks the
  profile's `third_party:` entries by evidence (carries recorded information
  sharing, measured, or only named), attributing hosts with the `falcon_dns`
  reader's own tables, and says for each which of five levers apply given
  the supplier's class (`supplier_class:`), when each can next be pulled, and
  on what basis it was recorded. A product the profile also lists under
  `infrastructure:` gets a derived `setting-we-own` lever. Returns the ranked
  rows, a register of available levers ordered by when they close, gaps with
  their counts and denominators, and requirements for a procurement. Every
  sentence comes from a replaceable `Wording`. New profile fields:
  `supplier_class`, `class_basis`, `class_reason`, `levers`, `lever_gap`
  (`docs/TARGET-PROFILE.md`).

- **The `falcon_dns` reader: outside organisations depended on, from DNS
  lookups** (`docs/COLLECTORS.md`). Reads a CrowdStrike Falcon LogScale export
  of DNS names with lookup counts (the query is in the docs) and puts each
  external name to an organisation, by the profile's own `domains:` first and
  then the vendor table (`settings: vendor_domains:` replaces the bundled one).
  One row per dependency, declared or not (matched to the profile's
  declarations by whole words), one per declared supplier never looked up, one
  for the outside organisations whose every name the vendor table files under a
  category that does not count as a dependency (such as a shared content
  network), one per unattributed domain above a share of the lookups, and a
  scope row. Beside each dependency, the
  declaration's `pq_roadmap:` or the supplier's published position from
  `takestock.pqc_positions`; a dependency with neither is flagged
  `pq-roadmap-unrecorded` (no position on record here), and a position past its
  re-check date is shown and listed in a gap. An `unattributed_share` that is
  not a share from 0 up to 1 is a gap, and the default is used. Settings: `columns`, `vendor_domains`,
  `dependency_categories`, `second_level_labels`, `non_public_suffixes`,
  `unattributed_share`. `summarise` gives its `summary.json` block, and
  `attribution(target, settings)` returns the tables it attributes with, so
  another module can attribute names with the same ones.

- **`takestock.remediation`: units of work, counted once per piece of work**
  (`docs/DISPOSITIONS.md`). `plan(assets, summary=None, *, tracks=None)` turns
  graded rows into one row per unit of work, keyed by `effort_group` where the
  deciding entry declared shared effort and by the asset otherwise. Each row
  says whether it is one decision or many actions (proven only for a single
  asset; otherwise `unverified` with the distinct hosts as the upper bound), and
  carries its size, finding classes, usage, leverage, lifecycle and end
  condition. `kinds` rolls rows up by deciding entry and `decision_owed` prints
  the plan with and without each ungrouped kind counting as one change, never
  replacing the totals. The result also carries a register of the prioritisation
  axes with how far each is modelled, a statement that its order is not a
  recommended sequence, and the coverage the plan was computed over.
  `TrackTables` takes labels, order and out-of-cycle tracks from the bundled
  ladder or an organisation's own. `unit_assets` returns the host behind each
  unit; `source_label` and `SOURCE_LABEL` name collectors and readers for a
  reader.

- **`takestock.fronting`: service findings counted by what could front them**
  (`docs/DISPOSITIONS.md`). `fronting_breakdown(assets, port_table)` counts
  `plaintext:` and `unverified-encryption:` findings by the `frontable` class of
  their protocol in the port table, with the cleartext and not-proven-encrypted
  halves and the distinct hosts beside the total. A protocol the table does not
  list is shown as its own class, and a protocol carrying two answers is
  refused. `python3 -m takestock.fronting <observation-dir>` prints the table.

- **`takestock.pqc_positions`: suppliers' published post-quantum positions**
  (`docs/TARGET-PROFILE.md`). A format for what a software provider has
  published about post-quantum cryptography (`shipped`, `partial`, `planned`
  or `silent`, the release, what it covers) with its provenance: the source
  URL, the publisher, the date the material carries, the date it was read,
  and a `recheck_by` date or a file-wide `recheck_after_days` rule. An entry
  without a source or read date is refused; one past its re-check date is
  still used and is listed in `Positions.stale`, flagged in its payload and
  named as due for re-checking in its cited sentence. Entries come from an
  optional bundled `pqc-positions.yaml` (none ships yet) with the profile's
  own `<stem>.pqc-positions.yaml` merged over it by `key`. `Positions.match`
  matches a supplier by the leading words of its name, and `resolve` gives
  the cited sentence and payload, with the profile's own `pq_roadmap`
  winning. A supplier with no entry is not researched, never `silent`.

- **`takestock.dnsnames`: shared DNS-name helpers** (`docs/ARCHITECTURE.md`).
  The name helpers `dns_zones` used (`suffix_lookup`, `registrable` with a
  profile's extra `second_level_labels`, the declared vendor domains) move
  into one module, joined by `normalise`, `is_public` (single labels and
  reserved or private-network endings are never an outside party's;
  `non_public_suffixes` adds a profile's own internal endings),
  `declared_vendors`
  (every supplier the profile declares across `third_party`,
  `infrastructure` and `scan_targets`, with its kind, uses, `pq_roadmap` and
  domains), and `declared_matches`, which says which declarations a vendor
  name accounts for: every identifying word of the name, legal forms such
  as `Ltd` aside, must be a whole word of the declared name. `dns_zones`
  behaves as before.

- **`config.load_vendor_domains(path)`** reads a named vendor-domain CSV
  instead of the bundled table; the named table replaces the bundled one,
  and a named file that cannot be read is an error rather than an empty
  table.

- **`flows` reader and `takestock.flows`: information flows joined to the
  channels that carry them** (the readers library; `docs/COLLECTORS.md`,
  `docs/TARGET-PROFILE.md`). An annotation that reads an information-sharing
  register (CSV, JSON, or a script assigning the rows to `RAW`) and a
  declared channel map (`<stem>.flows.yaml`), joins them to the rows the
  observation graded, and puts a sentence on each row a channel rides (how
  many recorded flows, to how many organisations, how many at or above a
  sensitivity floor). Every flow lands in one of four kinds (measured,
  partly measured, not tested because no endpoint was supplied, no
  cryptography), a channel may declare a hop no instrument can measure and
  what would settle it, and each data request, unmatched leg and
  unmeasurable hop is a coverage gap naming who holds the answer. A register
  channel the map does not cover stops the step rather than reading as
  untested. Classification is ranked on the New Zealand Protective Security
  Requirements scheme unless the map declares its own scale and floor. The
  join is the plug-in's record in `summary.json`. `.flows.yaml` joins the
  overlay suffixes.

- **`estate` and `endpoint_coverage` readers** (the readers library;
  `docs/COLLECTORS.md`). `estate` checks the classes of equipment a profile
  declares (`asset_classes:`) against the instruments an observation ran and
  writes one row per class: instrumented, partly instrumented, silent, not
  run (a collector the run skipped, or a plug-in whose input was not
  supplied or whose step stopped, a coverage check or late step whose turn
  comes after `estate`'s and so had not run when it read the run, or a plug-in
  given no input that wrote nothing), unmeasured (an instrument that sent no
  probe) or without any instrument, with a coverage gap for each class nothing measured, and
  optionally a comparison with the vendors a discovery export saw.
  `endpoint_coverage` is a coverage check that lists the endpoint control
  families no instrument reaches, and how many of the devices reached each
  family covers (`endpoint_control_families:` excludes families or adds
  instruments that evidence one). Both run late, read only the rows already
  collected, and say that nothing looked, never that an asset failed.

- **`privileged_coverage` and `software_support` readers** (the readers
  library; `docs/COLLECTORS.md`). `privileged_coverage` is a coverage check
  that raises one gap for each declared supplier (`third_party:`) that no row
  in the run speaks to the privileged access of, naming the three questions
  nothing could answer, and one gap for the parties the information-sharing
  register names that no declaration holds; it writes no rows.
  `software_support` reads the files of a software census (a manifest beside
  the profile names them) and writes the software releases past a vendor's
  support date or with a catalogued exploited defect open, keyed on the
  vendor's own version line, each with its end dates and its counts in their
  own units, in the shape `takestock cmdb` reads from `extra.releases`.

- **`takestock mailpath` names message-trace origins**: a sending address the
  system catalogue or an overlay recognises is shown by name beside the
  address, and Exchange Online's placeholder for messages the platform made
  itself (`255.255.255.255`) reads as the platform.

- **`takestock mailpath` reads mail platforms' own records**: a shared
  per-message schema (`takestock.mailpath.platformlog`) that Google
  Workspace's Gmail log events, Microsoft 365's `EmailEvents` and Cloudflare
  Email Routing and Sending (new, `--cloudflare-email`) are normalised into,
  grouped on the page into flows with counts, bytes, transport,
  authentication and outcome; new options read a Microsoft 365 export, a
  Google Workspace pull and Red Sift OnDMARC (saved or live), and the page
  gains sections for each (`docs/MAILPATH.md`, "Platform logs").

- **Microsoft 365 mail flow export and reader** (`takestock.mailpath.m365`;
  `docs/EXCHANGE-ONLINE-EXPORT.md`, `docs/MAILPATH.md`). A read-only Cloud
  Shell script, `data/exports/export-m365-mail-flow.ps1`, exports accepted
  domains, connectors, DKIM signing, mail flow rules (reduced to the names of
  what they set), remote domains, ARC sealers, anti-spam authentication
  actions, the mail flow status report and 90 days of message trace (paged
  within Microsoft's documented limits, never the subject, `-DomainsOnly` to
  drop people's addresses), and optionally 30 days of Defender for Office
  365 `EmailEvents` through Microsoft Graph. `read_bundle` normalises the
  settings and says what was missing or refused; `trace_flows` reads the
  trace through the trace reader; `email_events` turns `EmailEvents` rows into
  one event per message in a shared schema, keeping domains only.

- **`takestock.mailpath.google_workspace`: Google Workspace mail data beyond
  headers** (`docs/MAILPATH.md`, "Source: Google Workspace"). Read-only, on an
  installed-app OAuth grant with PKCE whose refresh token is kept in the macOS
  keychain. From the Reports API's Gmail log events it writes one row per
  message (direction, sender and recipient domains, size, TLS version, SPF,
  DKIM and DMARC results, remote server, delivery outcome; never an address
  or subject) in the shape the mail-path log sources share; from Gmail usage
  reports, daily totals and user counts; from Postmaster Tools API v2, each
  verified domain's daily spam, authentication, TLS and delivery-error rates
  and compliance status. A licence or permission refusal is reported as one.

- **`takestock mailpath`: a map of how mail moves for an organisation's
  domains** (`docs/MAILPATH.md`). From message headers it draws each route
  system by system, with the TLS each receiving server recorded on every
  hand-over, how the message entered the mail system, its DKIM signatures and
  the receiver's SPF, DKIM and DMARC results, the software that made it,
  content signing or encryption, protective markings and sensitivity labels,
  and sizes. From DMARC aggregate reports (RFC 7489 files, or Cloudflare DMARC
  Management fetched live and saved) it lists every system sending as each
  domain. From an Exchange Online message trace it counts messages and bytes
  by direction, origin and connector. From DNS it reads MX, SPF, DMARC, DKIM,
  MTA-STS, TLS reporting, BIMI, DNSSEC and DANE, and `--probe` reads each MX's
  STARTTLS. A bundled catalogue (`data/mail-systems.yaml`) names public mail
  services; an organisation names its own relays in an overlay. Writes
  `mailpath.json` and `mailpath.html`. A mailer string is reduced to its product name, so a
  bulk sender's per-message token does not split one sender into many.

- **`takestock.mailpath.ondmarc`: a Red Sift OnDMARC API connector**
  (`docs/MAILPATH.md`, "Source: Red Sift OnDMARC"). It fetches a domain's
  sources and per-record DMARC rows (or per-address totals where the account
  lacks DMARC Analyst), maps them to DMARC records, keeps OnDMARC's own source
  names and classifications, records every refused call, and saves an archive
  (`python -m takestock.mailpath.ondmarc --out FILE.json`).

- **Readers library: CrowdStrike Falcon drive encryption and coverage**, each
  run when a profile names it in `plugins:` (`docs/COLLECTORS.md`, "The
  CrowdStrike Falcon drive encryption and coverage readers", which gives the
  heartbeat query, the default headings and the public source of each name).
  - `falcon_disk_encryption`: one row per machine from a drive encryption
    export, graded from a status compared whole (`encrypted:` and
    `unencrypted:` words) and the volume counts, partly encrypted machines
    flagged; with `settings: escrow:` the machines the `m365_bitlocker`
    reader's export names are left to it and every other machine is flagged
    `key-custody-unknown`; a scope row.
  - `falcon_estate_coverage`: sensored machines against every asset
    discovery reports, discovered vendors (folded across spellings, a
    floor), sensor versions, criticality (`criticality_unset:`), reduced
    functionality mode, sensors gone quiet (`silent_days:`) and discovered
    devices that cannot take the sensor (`unreviewed:`), each further list
    named in `settings:`; and, when `settings: environment:` names words, how
    many machines the host groups place as production or not.
  - `falcon_environment`: an annotation putting each machine's production or
    non-production label, from the same `environment:` words, on the other
    readers' rows as `extra.environment`, which the configuration register
    reads.
- **Readers library: five CrowdStrike Falcon platform and software
  readers**, each run when a profile names it in `plugins:`
  (`docs/COLLECTORS.md`, "The CrowdStrike Falcon platform and software
  readers", which gives the queries, the default headings and the public
  source of each name). `settings: columns:` names other headings for any
  field, or a list tried in order.
  - `falcon_software`: installed cryptographic software by product and
    release line, graded by a register (takestock's `crypto-software.csv`
    or one named with `register:`) for capability ceilings, with version
    spreads and one row per exact secure-shell server package version.
  - `falcon_vulnerabilities`: a Spotlight vulnerability list read a row at a
    time; open defects per cryptographic product, catalogued exploited
    defects with their due dates, an operating-system census, and a gap when
    machines' criticality is unset.
  - `falcon_system_resources`: firmware versions by manufacturer, and
    machines behind the estate's own newest on the same hardware family.
  - `falcon_windows_os_security`: Windows platform protections, counted per
    protection, with optional unidentified columns, a second reading
    compared machine by machine, and a platform export to check coverage.
  - `falcon_sha1_signed_modules`: one row for the machines loading software
    whose signing data carries SHA-1, and a gap saying where in the chain it
    sits is not established.
- **Readers library: five CrowdStrike Falcon identity, endpoint-event and
  assessment readers**, each run when a profile names it in `plugins:`
  (`docs/COLLECTORS.md`, "The CrowdStrike Falcon identity, endpoint-event and
  assessment readers", which gives the LogScale queries and the public source
  of each event and field name). `settings: columns:` names other headings
  for any export.
  - `falcon_logins`: CSV exports of successful and failed sign-in activity.
    A logon type 8 (NetworkCleartext) record is `weak`; where activity
    concentrates (accounts ranked, never named), local against domain
    accounts, the sign-in paths in use and the failed sign-ins are rows of
    their own, with a scope row.
  - `falcon_accounts`: a CSV of the accounts the sensor saw sign in, one row
    per population: where administrative privilege sits, password age in
    buckets (`fresh_days`, `stale_days`, `date_format` settings; a missing
    date is unknown, never old), service accounts, and a scope row.
  - `falcon_logon_events`: sign-in and local group change events by machine:
    machines taking remote desktop sign-ins, machines that received a logon
    type 8 sign-in, the logon type mix, and group membership changes, with a
    gap when no row names the group. Every row `n/a`.
  - `falcon_endpoint_events`: USB devices connected and removable storage
    mounted, one `n/a` row each; sensor tampering and unsigned access to the
    credential process are counted in a gap, never reported as readings.
  - `falcon_zta`: Zero Trust Assessment events, one row per machine graded on
    seventeen boot, code-signing, in-memory key and DMA protection items
    (`settings: controls:` replaces them), with legacy BIOS called out, every
    item kept in `extra`, and the machine type taken from further exports
    where they agree (`host_types`). JSON or CSV.
- **Readers library: three CrowdStrike Falcon traffic readers**, each run
  when a profile names it in `plugins:` (`docs/COLLECTORS.md`, "The
  CrowdStrike Falcon traffic readers", which gives the LogScale queries and
  the public source of each event and field name). Each reads a CSV of the
  endpoint sensor's network events grouped and counted by a LogScale query;
  `settings: columns:` names other headings, and the count column defaults
  to LogScale's `_count`.
  - `falcon_connections`: outbound connections by destination port, one row
    per port graded by the port-encryption table (`cleartext-egress:`,
    `unverified-egress:`), and a scope row.
  - `falcon_http`: plain HTTP requests the sensor recorded. A port the table
    does not call cleartext gets one `weak` row (`cleartext-http:`); every
    destination gets an `n/a` detail row; a proxy port's requests are split
    into tunnels and plain requests; loopback and no-Host requests are
    counted.
  - `falcon_tls_clienthello`: the TLS version value each program asks for,
    one `n/a` row per program asking for a lower value than the upper one.
    No TLS version is named unless `settings: version_names:` maps the
    values; until then a gap says so and cites CrowdStrike's community
    mapping. Optional `distribution` (is the export the whole event
    population?) and `platforms` (the machines' operating systems) exports.
- **Readers library: CrowdStrike Falcon listening ports.** `falcon` runs
  when a profile names it in `plugins:` (`docs/COLLECTORS.md`, "`falcon`",
  which gives the queries). It reads an export of the sensor's listening-socket
  events, one row per machine and port, and grades each listener by takestock's
  port encryption table as a host listener, named by the daemon dictionary
  (with any profile overlay). With `settings:` it also reads the inbound
  connections each service accepted (a use count, and the program behind a
  port), the sensors' machine names and types, and further exports that type
  the machines. A program holding many unrecognised ports on one machine is
  one row; ports it can say nothing about are counted on one row; an export
  at a query's row limit is read as cut short; and machines with a sensor but
  no listener row are a coverage gap. Settings name other column headings
  (`columns`), the row limit, the dynamic-port threshold and whether the
  sensors report loopback binds.
- **A profile's own daemon-dictionary rows.** A target profile may sit
  beside a `<stem>.daemon-dictionary.yaml` overlay naming process binaries
  the bundled table lacks, or naming one differently, under one key,
  `daemon_dictionary:` (`docs/TARGET-PROFILE.md`). Its rows are merged over
  the bundled table, and an overlay row replaces the bundled row for the same
  binary whole. The merged table is what plug-ins receive as `ctx.dictionary`
  and what names a row's product in `observe` and `rerun`. Rows keep the
  bundled table's columns, categories and confidence words but need no public
  source. A malformed overlay stops `observe` and `rerun` (code
  `rerun-dictionary`) before anything is written.
  `config.load_dictionary()` takes the target as an optional argument; with
  none it returns the bundled table as before.
- **Readers library: an Azure Resource Graph reader.** `azure_resource_graph`
  runs when a profile names it in `plugins:` (`docs/COLLECTORS.md`,
  "`azure_resource_graph`", which gives the queries). It reads a CSV of
  Resource Graph results over storage accounts, managed disks, snapshots,
  Recovery Services vaults and key vaults: one at-rest row per resource with
  the key custody as a flag, a second row per storage account with its
  configured TLS floor for the baseline to grade (a floor not set is graded
  as TLS 1.0, which Microsoft documents an unset floor to permit), flags for anonymous blob access, public
  network access, HTTPS-only off and key vault access policies, and a scope
  row by type and subscription. A second export listing the subscriptions
  says whether every one contributed rows. Settings name other column
  headings (`columns`) and shapes that split long disk names
  (`disk_name_shapes`).
- **Readers library: Windows drive encryption and recovery-key escrow.**
  `m365_bitlocker` runs when a profile names it in `plugins:`
  (`docs/COLLECTORS.md`, "`m365_bitlocker`"). It reads a CSV of
  Intune-managed Windows devices joined to the BitLocker recovery keys held in
  Microsoft Entra ID (a Microsoft Graph PowerShell script for it is given)
  and grades each device: `strong` when encrypted with a key held there,
  `weak` when encrypted with no key held there or not encrypted. Copies kept
  elsewhere (Active Directory Domain Services, a file, paper, a data recovery
  agent) are not read. With `settings:` it also
  reads the Intune encryption report (TPM version, readiness, profile state,
  and an operating-system volume encrypted by a method other than policy's,
  capped at `acceptable`), Intune's device list, Microsoft Entra ID's device
  objects, and another product's drive-encryption export
  (`cross_check:`); where two sources disagree about a device it is graded
  `unknown`. A scope row states how each register counts the devices.
- **Readers library: three Exchange Online mail readers.** Each runs when a
  profile names it in `plugins:` (`docs/COLLECTORS.md`, "The Exchange Online
  mail readers"). `exo_client_access` reads mailbox access settings exported
  with Exchange Online PowerShell: one row per protocol (IMAP, POP, Exchange
  ActiveSync, MAPI, Outlook on the web, Exchange Web Services, ECP) counting
  the mailboxes that have it switched on, and the organisation's
  authenticated SMTP switch: on, it is graded `weak` while Microsoft still
  accepts a password alone on that path and the policy files named show
  none, and `unknown` otherwise; off, `acceptable`. `exo_connector_messages` reads a per-message
  transport CSV and writes one `mail_transport` row per direction and path,
  with deliveries made in clear and mail with government organisations
  counted for the Secure Government Email reading; the government domain
  suffixes are a setting. `exo_outbound_protection` reads outbound message
  counts by security type (DANE, MTA-STS, TLS alone) and, given the
  per-message export, says how much of "TLS alone" went through a connector
  if both exports count the same messages.
- **Readers library: six Microsoft Entra readers.** Each runs when a profile
  names it in `plugins:`, with `input:` and `settings:` naming the exports
  (`docs/COLLECTORS.md`, "The Microsoft Entra readers"). `entra_signins`
  reads the interactive sign-in log, several downloads merged, with the
  directory role assignments: whether each role was used, successful
  single-factor sign-ins by role holders (a failed or interrupted attempt is
  not counted as either), applications with sign-in attempts that had no
  Conditional Access policy in scope, legacy flows and legacy clients. `entra_auth_methods`
  reads the sign-in logs' authentication details: the share of second checks
  that resist phishing, and app passwords. `entra_workload_signins` reads the
  application, managed identity and non-interactive sign-in logs:
  applications signing in with a client secret. `entra_audit` reads the
  audit log, and a download filtered to role management: how each role was
  granted, activated and removed, and repeating failures.
  `entra_privileged_groups` reads the membership of groups holding roles and
  counts everyone who can act with a role once. `entra_app_credentials` reads
  CSVs of application secrets and certificates and grades their lifetimes
  against NIST SP 800-57's cryptoperiods. A download cut short at a row limit
  is recognised from its row count and said to be. Thresholds and name
  patterns are settings with stated defaults.
- **Configuration register**: a discovery source's machine count
  (`extra.discovered`) may be a whole number written as text, such as
  `"40"`, with surrounding spaces ignored; it is counted on the
  population rows as a number is. Any other value is still not counted.
- **Configuration register**: `cmdb: installed_on_from: [<source or plug-in>, ...]`
  in a target profile (or `installed_on_from=` to `build` and
  `build_register`) names the rows whose lists of hosts draw *installed on*,
  by the row's `source` or its `extra.plugin`. Another row's list is left
  unread, so it makes no machine and no edge; its product and release are
  kept, and a row's own host still carries its software. Without the key,
  every row's list is read, as before. When set, the register's JSON records
  it as `register.installed_on_from`. The profile takes a list of non-blank
  names, and `build` and `build_register` a list or a tuple of them; an
  empty list reads none, and anything else is refused.
- **`takestock rerun`**: derive a new observation from an earlier one,
  reading only the named plug-ins again (`--from <observation> --plugin
  <name>`, repeatable). Every other row is written exactly as it was stored,
  with its own date and source; the named plug-ins' new rows take their
  place. Nothing is looked up or probed. `summary.json` gains a `rerun`
  record (the earlier observation, the plug-ins, rows and gaps carried,
  dropped and added, and how many carried rows grading again would have
  stored differently), and `bom.cdx.json` the property
  `takestock:derived_from`. A derived observation is never carried by
  `--carry-scan`, and its certificate-transparency answers are never reused
  as recent ones. The configuration register built from one dates each
  fact, key and relationship by the observation that read its row: a
  carried row by the full observation it was read in, a re-read plug-in's
  row by the observation that read it again, following a chain of derived
  observations; the register's own date is the full observation's
  (`takestock.cmdb.read_dates`).
- **Readers library**: `vsphere_lists` takes `settings: {makers: <csv>}`, a
  table of device maker prefixes (`prefix`, `maker`, and optionally `array`)
  merged over the bundled ones. A row names a prefix's maker in the
  datastore notes, replacing any bundled name, and `array` (`yes`, `true`,
  `y` or `1`; `no`, `false`, `n` or `0`) says whether datastores on it
  count as on a storage array. Rows that cannot be used are a coverage gap;
  so is a table that cannot be read or lacks the `prefix` or `maker`
  columns, and the bundled tables are then used alone.
- **Readers library**: three readers for VMware vSphere estates.
  `vmware` reads a PowerCLI CSV of VM Encryption and vSAN encryption state,
  one row per machine or cluster: a vSAN cluster with encryption off is
  `weak`, a machine with it off is recorded as a fact (its storage may
  encrypt), and encryption on is graded as XTS-AES-256, the one cipher
  vSphere uses; key custody is flagged. `rvtools` reads RVTools workbooks
  (one, or a folder): a census of machines' firmware and secure boot,
  configured guest types and ESXi versions, with templates and Site
  Recovery Manager placeholders left out of the machine count and a scope
  row saying the workbooks hold no encryption data. `vsphere_lists` reads
  the vSphere Client's exported lists of virtual machines, hosts and
  datastores: VM encryption, virtual TPM and virtualisation-based security
  per site, guest types and ESXi versions with their vendor support status
  from a lifecycle table (the bundled one, or one named in `settings:`),
  host certificate expiry as at the export date, and what backs each
  datastore, read from the maker prefix in its device identifier. When
  `settings: {vsphere_lists: <folder>}` names a folder holding a
  virtual-machine list, `vmware` raises no gap for a missing export and
  `rvtools` writes only its firmware rows.
- **Roles**: plain-English roles for the rows of the three VMware readers.
- **IP address plan**: a segment carries how it is attached (`mode`:
  `access` or `trunk`) and, for a trunk, the VLANs it carries
  (`trunk_vlans`), when its reader says. Where the newest source reporting
  a segment gives it no VLAN and it is not a trunk, the segment keeps the
  VLAN an older source stated, with `vlan_source` naming that source.
- **IP address plan**: `segment_location` in the plan file names a
  separator (such as `.`) after which a segment's name says what it
  carries. The text before it is recorded as the segment's `location`, with
  what that location is from `names`, and is not read with the segment
  codes, so a cluster prefix is never read as a purpose.
- **IP address plan**: a `summary` item may be `{heading, text}`, written to
  the JSON as given and shown on the page under its heading. Before, such
  an item was written as the text of the mapping.
- **IP address plan page**: the VLANs and segments table has a *Mode and
  notes* column, and a segment's name shows its location.

- **IP address plan page**: a headline of the address blocks by kind
  (subnets, ranges a site holds, single addresses, container-platform
  internal networks), sites, VLANs, addresses and actions, also returned by
  `ipam_view.headline(plan)`. One search over the subnet table takes an
  address, a subnet, a MAC address or words (machine names, purposes, notes,
  segment names), with `site:`, `env:`, `conf:`, `vlan:`, `source:` and
  `action:`, filter buttons, a count, a CSV of the rows shown and a link to
  the view; an address in no subnet says which special-purpose range holds
  it, or that it is public. Every subnet opens to its
  detail: the subnet holding it and those it holds, what its confidence
  means, how its addresses are given out, its routing, each source with its
  age at the build, its segments, a map of the addresses in use and every
  address with its MAC addresses. Actions take optional `kind` and `who`
  and are grouped by kind. The VLAN table has a filter, marks a VLAN
  carrying several subnets and explains `segment_codes`; public addresses
  are grouped by the autonomous system announcing them; the checks open
  with a card each and list sources a whole calendar month or more old at the build; and
  Sources gains each source's age and how the plan was built.

- **Readers library**: `exchange_online` reads an export of Exchange Online
  settings (accepted domains, DKIM signing, anti-phishing policies and
  rules, preset security policy rules, inbound and outbound connectors,
  quarantine policies), a folder or a zip, one `n/a` row per object and a
  scope row. A PowerShell script in `docs/EXCHANGE-ONLINE-EXPORT.md` writes
  the export; it runs only `Get-*` cmdlets. Its `-IncludeDlp` switch also
  exports mail flow rules and Microsoft Purview data loss prevention
  settings, which nothing reads yet.
- **Secure Government Email**: SGE-DMARC-02 (inbound mail checked for DMARC
  and acted on), SGE-DMARC-R04 (mail failing DMARC kept in a quarantine
  only an administrator releases from) and SGE-DKIM-01 (outbound mail DKIM
  signed) are graded per domain from that export when an observation holds
  one, and stay `no-instrument` when it does not. SGE-DMARC-02 reads the
  anti-phishing policy that governs each domain's recipients and whether
  the route the mail arrives by lets the platform honour DMARC: behind a
  non-Microsoft MX, only with Enhanced Filtering on the receiving connector.
  The requirement set's `measurable` field takes a new value,
  `inside-export`, for these three.
- **Grading**: rows with protocol `mail-policy` carry no cryptography, like
  the DNS mail policy records.

- **Readers library**: `oracle_tde` reads an Oracle Database administrator's
  CSV export of Transparent Data Encryption state (keystore status and type
  from `V$ENCRYPTION_WALLET`, encrypted tablespaces and their algorithms from
  `V$ENCRYPTED_TABLESPACES`, and the count of all tablespaces), one row per
  database, graded `weak` where no keystore is open or nothing is encrypted.
  `docs/COLLECTORS.md` gives a query that writes its columns.
- **Readers library**: `commvault` reads a CSV of Commvault storage policy
  copies' software encryption settings (whether it is on, cipher, key length
  and where the keys are held), one row per copy.
- **Roles**: `database_encryption` and `backup_encryption`.
- **Configuration register**: `takestock cmdb --target <profile>` reads the
  profile's new `cmdb:` block (`title`, `schema_overlay`, `how_to_read`,
  `jira_assets`), its organisation's name and its `branding:` block, when
  that sets anything. The title and organisation head the JSON
  (`register.organisation` is new) and the workbook; `how_to_read` replaces
  the built-in reading notes in both; `branding` gives the workbook its
  colours and font. From Python: `build_register(..., title=,
  organisation=, schema_overlay=, how_to_read=)`, `write_outputs(...,
  theme=, jira_assets=)` and `cmdb.profile_options(target)`. Without them
  nothing changes.
- **Configuration register**: a **schema overlay** rewords the register
  schema without a copy of it: notes, questions and definitions of the
  classes, families, attributes, relationships and vocabulary codes it
  already declares, and who holds each governance role. It never changes the
  model: an overlay that names something the schema does not declare, or
  sets any other field, stops the build with every problem listed. The
  register names the overlay used in `register.schema_overlay`. A file named
  `<stem>.cmdb-schema-overlay.yaml` beside a profile is never read as a
  profile.
- **Configuration register**: with `jira_assets`, the register is also
  written as an external import for Jira Assets, in `cmdb/jira-assets/`:
  `schema-and-mapping.json` (one object type per class, matched on the
  register key, with a reference attribute per kind of relationship) in
  Atlassian's published 2023-10-19 schema-and-mapping format, and
  `data.json`, the items as one data chunk.
- **Observation archives**: `obsarchive.add_archive_dir(...)` names further
  folders to look in for an archived observation whose file is not beside
  its manifest, such as a working copy reading the main copy's archives.
  Every member read is still checked against the manifest. An archive name
  that is not a plain file name is never looked for.
- **Readers library**: takestock ships plug-ins of its own for standard
  formats and named products' exports, in `takestock.readers`. A target
  profile runs one by naming it in `plugins:`, as it names an installed
  plug-in; it never runs otherwise. Named alone, its record in
  `summary.json` has origin `library`. Library readers are not listed under
  `plugins_installed_not_declared`.
- **`sbom` reader** (readers library): CycloneDX software bills of materials
  in JSON, one file or a folder of them. Each component of an application
  whose name marks it as a secure-shell, key management, cryptographic,
  security-token, identity or data-transport library becomes a row, with
  flags for a direct dependency, a pre-release build of a cryptographic or
  identity component, an application that can open SSH connections itself,
  and a library that encrypts its connections by default. One row for each
  application and a scope row follow, and the applications with no bill of
  materials are a coverage gap.
- **Configuration register**: a row can list software releases in
  `extra.releases`, each with its product, version or vendor version line
  and the versions it covers, support status and dates, and the CVE
  identifiers of known exploited defects open against it. Each entry makes a
  Software Product and Software Release; Software Release gains
  `covered_versions`, `exploited_defect_ids` and
  `exploited_defects_past_due`, citing CISA's Known Exploited
  Vulnerabilities Catalog. An entry that lists several versions with no line
  is refused.
- **Configuration register**: machines, Software Products and Applications
  carry `technology_zone`, one of the five technology zones of New Zealand's
  GEANZ Technologies model (`TAP.00`, `TFA.00`, `TI.00`, `TN.00`, `TUD.00`),
  and machines and Applications carry `technology_location`, one of its two
  technology locations (`TLC.00` cloud, `TLO.00` on-premise). A machine row
  states them in `extra.technology_zone` and `extra.technology_location`;
  a product's or application's are for the organisation to fill. A schema
  attribute can name a `vocabulary`, and the build refuses a value outside
  it on any row.
- **Configuration register**: `takestock cmdb --ip-plan <plan>.json` (and
  `ip_plan=` in Python) reads an IP address plan's JSON and makes an item for
  each machine it names at an address, carrying the plan's addresses. It is
  off unless given. Aliases, labels, past holders and addresses only a
  superseded source lists are left out.
- **DNS zone files**: the "names nobody measured" row lists every name the
  served zones publish in `extra.dns_names`, and the configuration register
  makes a DNS Name for each. The observation gains no rows.
- **Configuration register**: a machine with no host type takes its class
  from a network device export's equipment category, so a switch, router,
  firewall, wireless device or VPN gateway is a Network Device rather than an
  untyped Host.
- **Configuration register**: a row that names software and no machine, such
  as a software inventory's row for one product at one version, now makes its
  Software Product and Software Release. The release is installed on each
  machine the row names in `extra.installed_on` (a list, or names separated
  by commas), and a machine only that list names becomes a Host. A name
  holding a space is refused. A row with no `installed_on` may name its
  machines in `extra.hosts` as a list of names; a `hosts` string, such as a
  count of machines or names joined by spaces, is not read. The software
  inventory's rows carry `installed_on` beside their `hosts`; a machine
  name with a space in the export is counted in `hosts_count` and left out
  of `installed_on`, and the scope row gives how many in
  `extra.installed_on_skipped`, so one bad name never stops the build. A
  `version-spread:` row makes no release. (This was first written to read
  `extra.hosts` in any shape; that was never released, so the rename costs
  no user anything.)
- **Software inventory**: the scope row names every product the export lists,
  cryptographic or not, in `extra.software_products`, and the configuration
  register makes a Software Product for each. A product outside the
  cryptographic software register is still not graded.
- **IP address plan**: a source can set `name_is: history` for an export that
  lists every address a device has held. Its names are kept on each address
  as past holders and never count as a second machine.
- **IP address plan**: each address says how it was given out (`static`,
  `dynamic`, or `disputed` when sources disagree) and on what basis, from an
  allocation or DHCP setting a reader reports, and which VLANs it was seen
  on. The `csv` reader takes optional `assignment` and `vlan` columns.
- **IP address plan**: a plan file can declare `segment_codes`, the meanings
  of the parts of segment names, so each segment says what it carries and a
  subnet a segment declares takes that as its purpose; `exposure_chains`, the
  hops from the internet to a service as a declared source describes them;
  and `audience`, who the plan is written for.
- **IP address plan**: a subnet's `addressing` value that the plan does not
  know is listed as a check and treated as `static`, so a typing slip no
  longer silently changes which name conflicts are reported; `static` is now
  a documented value. A superseding source can say with `cannot_see` which
  sightings it would never list, and an address the older source reports
  with one of those values is no longer flagged as only in the older source.
- **IP address plan page**: the address finder also takes a MAC address and
  lists every address it was seen at; the view (section, address search or
  subnet filter) is kept in the page's address so a copied link opens where
  it was copied, and the page still works in a sandboxed preview frame
  where the address cannot change; a plan file's `part` and `author` give a
  label above the title and a line under it.
- **HTML pages**: `htmlpage.page` takes an optional `eyebrow` (a short label
  above the title) and `byline` (a line under it).
- **IP address plan**: an exposure-chain hop may be a network in CIDR form,
  for a group of machines a request can reach any one of. It is written as
  `network` rather than `address` and shown as a network on the page; a
  range with host bits set is still refused.
- **IP address plan**: a segment that only replaced sources list, and that a
  newer source listing segments of its own does not, is marked
  `superseded_by` and left out of the segment and VLAN counts and the VLAN
  check (`counts.segments_superseded` says how many). `Segment` takes an
  optional `detail`, which a newer source's `cannot_see` is compared with.

- **The `falcon_logon_events` reader says which group a change touched.** A
  group change export that carries the group (its number as the sensor writes
  it, eight hexadecimal digits, or its name) now gets, in the
  `Local group membership changes` row, the additions and removals that
  touched the Administrators group and the machines they were on, the same
  for each other group Microsoft documents a name for (the built-in local
  groups and the well-known domain groups, from Microsoft's list of
  well-known security identifiers), and how many rows name a group with no
  documented name. A number that is not on the list stays a number. A shorter
  run of digits is not guessed as hexadecimal or decimal: it is counted as
  unreadable until `settings: group_number_base` says which. A second gap says
  how many rows name no group where only some do. An export without the group
  reads as before. See `docs/COLLECTORS.md` § *falcon_logon_events*.

### Changed

- **Two readers for one kind of IP plan source stop the build.** When an
  installed package offers a reader for a kind takestock reads itself, or two
  packages offer one for the same kind, the build stops and lists them, and the
  source's new `module:` says which to use. Until now takestock's own reader was
  used without a word, and so was the first of two packages' readers. A package
  that already offers a reader for one of the eight new kinds above meets this:
  add `module:` to each source of that kind, naming the package's module or
  `takestock`.

- **The `falcon_logon_events` group change row writes lowercase snake_case
  keys.** Its `extra` keys are now `user_account_added_to_group_events` and
  `group_544_user_group_deleted_hosts` where they were `UserAccountAddedToGroup_events`
  and `group_544_UserGroupDeleted_hosts`, so a reader's output does not read as a
  high-entropy secret to a scanner. The values are unchanged. Two event names that
  read as one key are added together, not one over the other.
  Anything that reads those keys by their old names needs the new ones.

- **The built-in readers of supplied files say what they did not read.**
  `netdev`, `winrm_config`, `software_inventory` and the resolved-name export of
  `dns_zones` are checked as the library's exports are (`READS` in each module),
  so a column that is missing, a row or cell that cannot be read, or a file cut
  part-way is a coverage gap. `dns_zones` names each zone file and private-zone
  export it read only in part, with how many lines or record sets it left out,
  and `ssh_audit_inbox` each file with no algorithm list, or some missing. An
  export that is not UTF-8 no longer stops `ssh_audit_inbox`. A whole file gives
  the rows it gave before. What else changes:
  - A record in a zone file that has no data, holds bytes that are not UTF-8, or
    sits in a bracket or quote that is never closed is left out and counted
    (`ZoneFile.unparsed`); part of it used to be read as a record. A zone file
    with no record in it is never taken as attested complete.
  - `zonefile.read_private`'s error text also says how many record sets it did
    not know the form of.
  - `netdev` and `winrm_config` match a heading written with spaces or hyphens for
    underscores (`Key Custody`, `key-custody`).
  - `takestock.readers` loads the library when it is first asked for, not on
    import.
- **A source that does not answer is never read as "nothing there".** A
  timeout, a SERVFAIL or REFUSED, an HTTP 429 or 5xx, and a port that gives no
  reply are now a coverage gap that names what was not read, out of how many
  (`coverage.unread`), or a collector failure, in every collector that asks a
  live source. See `docs/COLLECTORS.md` § *When a source does not answer*. Some
  rows change where a source did not answer:
  - `dnssec` gives `inconclusive`, not `unsigned` or `island`, when the DS or
    DNSKEY lookup failed, and `caa` and `dane` read such an answer as unreadable,
    not as no record.
  - `ct_dns` leaves `ip_stack` empty for a name whose address lookup failed,
    where it said `unresolved`, and writes no MX row for a domain whose MX lookup
    failed. A transparency search page that is an error, or repeats an earlier
    page, is a failure and not the end of the list.
  - `hsts` reads a 429 or 5xx answer with no policy header as unreadable, not as
    a site that sets no policy.
  - `spf_senders` tells a domain whose SPF lookup failed from one that publishes
    none.
  - A TLS row whose certificate nmap did not give says why in
    `extra.cert_detail`.
- **Every library reader checks its exports against what it declares.** Each reader
  declares what its files must hold (`READS` in its module) and reads them
  against that (`takestock.readers._table`). A file without a column the answer
  rests on, or with headings and no rows, is now not read, and a coverage gap
  names the missing columns, where a renamed column used to read as blank. Rows
  and cells that cannot be read are left out and counted in a gap. In a CSV file
  or a workbook, rows with nothing under a column the answer rests on are counted
  there too, and where that is all that is wrong the gap says every row was
  read. A CSV file whose last row has fewer cells than its headings and than
  the rows before it is read without that row, with a gap saying it stops short;
  where an earlier row is as short and another longer, the row is kept and the
  gap says the file may stop short.
  A file whose row count is exactly a limit its publisher documents is read, with
  a gap saying it may be short. No gap does not show a file to be whole: one that
  ends at the end of a row, on no known limit, looks like a whole one. See
  `docs/COLLECTORS.md` § *When an export is not whole*, which also says which
  readers check their files in their own way. A whole file gives the rows it gave
  before, unless its writer drops the blanks that end a row and its last row is
  the shortest, which is then taken as cut. What else changes:
  - A count that is blank or cannot be read adds nothing to a total. Some
    CrowdStrike Falcon readers took it as 1 and others as 0, without saying so.
  - The Microsoft Entra readers know the two download limits Microsoft publishes
    and no longer treat other round counts as limits. `entra_privileged_groups`
    knows only the two page sizes Microsoft Graph publishes for group members.
  - `falcon_estate_coverage` writes no `Estate coverage` row unless it has read
    both the host list and the discovered asset list. With the second alone it
    reported that no machine had a sensor.
  - `vmware` reports a named export it could not read even when the vSphere lists
    answer its questions.
  - `vsphere_lists` reports a list that is there for one site and not another, and
    takes `settings: sites:`, the sites there should be. `read_folder` has a new
    `gaps` key.
  - `falcon_tls_clienthello`'s `platforms: os_column` defaults to `os_version`.
  - `falcon_software` leaves out a register row with more values than headings
    and says so.
  - `falcon` says when the listener export names no machine or no program,
    `falcon_tls_clienthello` and `falcon_sha1_signed_modules` when theirs names
    no machine, `oracle_tde` when no server is named, `exo_connector_messages`
    when no connector type is, and `winrm_config` when no host name is.
  - `flows` checks a register in CSV the same way. It needs the `channel`
    column, and one that is not UTF-8 text is refused.
    `flows.open_register` returns the flows with what was not read.
  - Several functions inside the reader modules take or return a `Reading`, which
    carries its own gaps, instead of rows and a message.

- **A `general` plug-in that is given an input and returns no row, gap or summary
  gets a coverage gap**, as plug-ins of the other kinds do.

- **`vsphere_lists` grades more guest types.** A guest type no lifecycle line
  matches by its own name is looked up again through
  `data/guest-os-products.yaml`, so a Windows Server guest type is graded
  against the Windows lifecycle table. A guest type that covers several
  releases is still never graded. `vsphere_lists.support` takes an optional
  version; `guest_os_support`, `guest_display`, `read_folder`,
  `is_placeholder` and `powered_on` are new, and
  `lifecycle.windows_product_support` gives a Windows Server or LTSC
  release's band on a date.

- **An IP plan site's `status` defaults to `live`, not `in use`**, and is one
  of the lifecycle states. A plan file that writes `in use` is read as
  `live`; any other word outside the vocabulary is refused, where it was
  shown as written.

- The command builders of the `hsts`, `plaintext_scan`, `ssh_audit` and
  `smb_scan` collectors are public (`curl_command`, `nmap_command`), as
  `rdp_scan`'s and `intel_amt`'s already were; the earlier private names
  still work.

- **Observation archive manifests are schema
  `takestock.observation-archive/2`**: a member may carry `held_in`. A
  version 1 manifest is read as before and is written as version 2 once a
  member carries `held_in`; a manifest under another tool's schema name
  keeps it. A version 1 reader of a store-once manifest would not find the
  held members, all of them in `evidence/` or `cmdb/`.
- **`obsarchive.observations()` reads the manifest once per call**, however
  many archives it lists, where it read it again for every archive once a
  light file was registered. `unpacked` and `extract` take the manifest as
  an optional `manifest=` argument for the same reason.

- **`binding` places the states and protocols takestock's own readers and
  collectors emit** (`docs/ARCHITECTURE.md`). The tables did not name many of
  them, so those readers' weak findings counted as unknown in the hardware or
  software split of `summary.json` unless a registration placed them. Placed as
  hardware: the `platform-integrity` state, and the `firmware`, `vsan-encryption`,
  `vm-encryption`, `datastore`, `datastore-encryption`, `vm-migration`,
  `key-management`, `macsec`, `wan-link`, `key-store` and `storage-encryption`
  protocols. Placed as software: the `identity` state, and the `winrm`, `tde`,
  `database-encryption`, `column-encryption`, `database-backup-encryption`,
  `backup-encryption`, `commvault-backup`, `software`, `egress`, `inventory`,
  `software-lifecycle`, `oauth-client-credential`, `legacy-authentication`,
  `mfa`, `dnssec`, `azure-storage`, `azure-disk`, `azure-backup`, `azure-keyvault`,
  `azure-at-rest`, `kerberos`, `ntlm`, `netlogon`, `ipsec`, `crypto`, `signing` and
  `key-material` protocols. `fde`, `disk-encryption`, `wifi`, `tcp`, `udp` and
  `vulnerability` join the protocols left unplaced with a reason (a row that
  names its software is still placed as software). A `vulnerability` row that
  names its product is software whatever data state it is filed under; without
  this rule it would follow the `platform-integrity` state, which this change
  places as hardware, and before this change both were unplaced. A defect record
  that names no product stays unknown. `binding.PRODUCT_DEFECT_PROTOCOLS` holds
  that rule. `tests/test_binding_coverage.py` fails when a value in the source,
  or in the tables the readers draw from, is neither placed nor given a reason.

- **The register dates and credits an operating-system name by its own
  export, and the read-me's span counts facts dated apart from their row**:
  a row's `os` fact is dated, and recorded, by `extra.os_name_collected_at`
  and credited to `extra.os_name_source_name`
  (`lifecycle.OS_NAME_COLLECTED_AT_KEY`, `OS_NAME_SOURCE_NAME_KEY`) where the
  row gives them, rather than by the row's `collected_at` and `source_name` or
  by the build's keys, which may name another export. The "collected between"
  sentence, `collected_from` and `collected_to`, and `read_again_collected`
  take the dates of a row's `os_collected_at` (where it holds a build) and
  `os_name_collected_at` (where it holds a name) as well as its own
  `collected_at`, so a fact collected after its row no longer falls outside
  the range. `m365_bitlocker` writes the two name keys, from the device list,
  whichever export the build came from.

- **The register dates an operating-system build by when it was collected,
  and credits it to the source it was read from**: a row's `os_version`
  fact is dated, and recorded, by `extra.os_collected_at` where the row
  gives that date, and credited to `extra.os_source_name`
  (`lifecycle.OS_SOURCE_NAME_KEY`) where the row names one, rather than by
  the row's `collected_at` and `source_name`. A build read from a newer
  export than the rest of its row so carries that export's date and name;
  the date is the one compared when sources of the same evidence strength
  give different builds. `m365_bitlocker` names the device list in
  `extra.os_source_name` when the build is read from it.

- **`m365_bitlocker` dates each row by the file it was read from**: a device
  found only in the encryption report is dated by the report and its note
  says the main export does not hold it; the key-storage hardware row is
  dated by the report and the non-Windows row by the device list. A device's
  build is taken from the device list when it has one, so that build and
  edition come from one file, and `extra.os_collected_at` records that file's
  date. `lifecycle.derive_windows_support` derives a band as of
  `extra.os_collected_at` where a row carries it (`OS_COLLECTED_AT_KEY`).

- **`takestock rerun` runs the late steps, coverage checks and annotations
  again**: after the named plug-ins are read again, the plug-ins that read the
  rest of the observation run over the rows as in a full observation, and
  their rows and gaps replace the earlier ones, so a late step's rows and a
  coverage check's gaps describe the rows the derived observation holds. An
  observation now records beside each gap the step it is about
  (`summary.json` `gap_origins`; `coverage.Gap.origin`), and a rerun drops a
  re-run step's earlier gaps by that record, whether or not their text names
  the plug-in, so a reader's old and new wording no longer stand side by side.
  For an observation written before origins were recorded, an earlier gap is
  dropped when it names a step run again, when that observation's own late
  steps, coverage checks and annotations file it again over its stored rows,
  or when it is a gap a step run again files now, worded with other counts.
  The `rerun` record gains `run_over_rows`, `gaps_dropped_by` and
  `gaps_without_origin`, and loses `annotation_gaps_not_carried`; naming a
  late step, coverage check or annotation is still refused, since every rerun
  runs them.

- **The register dates each row by when its data was collected**: every
  fact, key and relationship drawn from a row is dated by the row's own
  `collected_at`, and a row that gives none by the observation that read it
  (for a derived observation, the latest that read its plug-in again, else
  the full observation). This is the same in an ordinary observation and a
  derived one: a plug-in read again by `takestock rerun` is no longer dated
  by the day it was read again, nor moved forward to the full
  observation's date when its export was collected earlier, and an ordinary
  observation's `installed-on` and `release-of` edges and environment
  facts are dated by their rows' collection rather than the observation.
  A row read again is recorded on the day its data was collected, kept
  between the full observation's date and the day it was read again
  (`cmdb.ReadDates.recorded`); carried rows are recorded on the full
  observation's date. The register's JSON gains `register.collected_from`
  and `register.collected_to`, the span of the rows' dates, and
  `register.read_again_collected` (the newest collection of each plug-in
  read again, which `cmdb.read_dates` names given the observation's rows).
  The workbook's Read me states that span: *"The data was collected between
  2030-01-04 and 2030-01-10."* A register without the span says when its
  data was read.

- **The CMDB workbook's Read me gives one date range**: a derived
  observation's read date now reads *"The data was read between 2030-01-10
  and 2030-01-25."* rather than counting the sources read again; the JSON's
  `register.read_on` and `register.read_again` are unchanged.

- **The roadmap is one file per item.** Items live under `docs/roadmap/`,
  each in a numbered section, with its state line first;
  `docs/ROADMAP.md` is now an index generated from them. The index opens
  with a summary table of each section's counts and lists only unfinished
  items; a finished item stays in its own file.
- **Configuration register, the workbook's Read me sheet.** Its third line
  now says when the data was read, in a sentence, instead of the
  observation's time stamp, its recording date and the schema version: for a
  derived observation, *"The data was read on 2030-01-10; 1 of its sources was
  read again on 2030-01-25."* The time stamp, the recording date and the
  schema version stay in the JSON, which also gains `register.read_on` and
  `register.read_again`. The counts line carries thousands separators, and
  calls the items what `cmdb: item_noun:` in a profile (or `item_noun=` to
  `build_register` and `register_payload`) says, in the plural; the default
  is still *configuration items*. The JSON records it as
  `register.item_noun`.

- **Citations, RSA 2048-bit against NZISM 17.2.24.C.01 and 17.2.25.C.01.** The commentary on
  the two controls' different floors is reworded in plainer language; its
  substance is unchanged.

- **SGE-DMARC-02 and SGE-DMARC-R04 behind a third-party MX.** Where a
  domain's MX points to a service in front of Exchange Online and the
  platform does not apply the sender's DMARC policy on that route (no
  enabled inbound connector with Enhanced Filtering for every recipient),
  SGE-DMARC-02 is now *not measured* rather than *not met*, and so is a
  failure of SGE-DMARC-R04: the requirements are the organisation's, and the
  service in front may check DMARC and act on it first. The observed text
  says *"policy: honours DMARC; platform: not applied on this route; the
  service in front of the platform: not measured"*, and the reason keeps
  Enhanced Filtering for Connectors as the change at the platform. A policy
  that ignores DMARC is still *not met* (`docs/COLLECTORS.md`,
  "exchange_online").

- **Plug-ins**: a name a profile gives alone that two different plug-ins
  answer to (the readers library and an installed package, or two packages)
  is no longer run with whichever was found first. It is not run, and its gap
  names who offers it; the profile chooses one with `module:`.
- **Roles**: an application component's role reads "An" before a label
  starting with a vowel ("An authentication and identity component").
- **Daemon dictionary** (`data/daemon-dictionary.csv`) more than doubles in
  size. The new rows cover the standard services of Linux
  distributions, Windows and Windows Server components, Microsoft server
  products, databases and connection poolers, proxies, application
  servers, virtualisation and container runtimes, Kubernetes networking, cloud
  guest agents, monitoring and logging agents, backup software, configuration
  management agents, VNC and other remote-access servers, and host and network
  security sensors. Each row cites the vendor, project or distribution
  document that gives the name. The header now describes how rows are chosen
  and sourced.
- **Vendor domains** (`data/vendor-domains.csv`) gain registered domains
  taken from the providers' own published lists of service domains:
  more of the large cloud and enterprise platforms (Amazon Web Services,
  Apple, Google, Oracle, IBM, SAP, Salesforce), collaboration and
  software-as-a-service platforms, identity and password managers, security
  services, certificate authorities' status domains, Linux distributions'
  mirrors, and language package registries. The header now describes how
  rows are chosen and sourced.
- **Configuration register**: a declared-estate row's `collectors_live` may
  name an instrument by its collector id (a row's `source`) as well as by its
  display name (`source_name`), and a `member-of` edge is drawn either way.
  Before, a row's display name was matched, and its id only when it had no
  display name, so a list of collector ids drew no edge for rows that carry
  both. A machine gets one edge per declared class, where before it got one
  per instrument.
- **Configuration register**: a row whose protocol is `dns` or `dnssec` and
  that names a port is read as a probe of the machine answering DNS there,
  so it makes a Network Service on that machine. Before, it made a DNS Name
  with the machine's name and no service. A DNS or DNSSEC reading with no
  port is still a DNS Name, and a discovery or mail-authentication row stays
  a name row even when it names a port.
- **Configuration register**: `contains` is drawn once per machine and
  Network Service, keeping the strongest evidence among the rows that name
  the service, then the most recent. Before, every row naming the service
  drew its own edge, so a listener two instruments read had two.
- **IP address plan**: a subnet a source declares goes to the site whose
  plan-file range holds it, even when the source reports another site; the
  source's site is used only when no range holds the subnet.
- **IP address plan**: a subnet a source of class `observed` declares reads
  `confidence: measured` (it was `declared`); other sources' subnets still
  read `declared`.

### Fixed

- **An exploited defect no longer goes missing when a product is spelled two ways.**
  `software_support` kept only the last of two vulnerability rows whose product and
  version differed by case or spaces. It now puts them together, keeps every
  identifier, and says so. A support file with no rows no longer stops the reader:
  releases with an exploited defect open are written, with a gap.

- **A workbook's sheet is read to its last row.** `rvtools`, and the IP plan's
  RVTools reader, stopped where the file's own stated size ended, so a workbook that
  stated it wrong lost rows with nothing said.

- **The `sbom` reader counts a component it cannot read.** An entry in a bill of
  materials that is not an object was passed over, and is now in the coverage gap
  for what was left out.

- **A merge in the configuration register keeps its date and reason.** The key
  ledger's redirect line carries both (`at` and `reason`), so a build that
  reads an earlier `keys.jsonl` still lists that ledger's merges in
  `cmdb.json`, where the list went empty before. `at` is the recording date of
  the row at which two items were merged, not the day the build ran. A redirect
  written before this has neither and is not listed.

- **The configuration register gives a certificate the earliest date any source
  read it.** Where two sources in one observation read it on different days,
  `first_discovered` was the later one and marked contested. The date is of the
  certificate whose fingerprint is published: where a host's rows hold two, as
  around a renewal, the other's date is not stated.

- **The configuration register matches a host, DNS or certificate name in any
  capitals.** Two sources that spelled one name `WEB-01` and `web-01` made two
  items. They are now one, shown in the spelling the key ledger recorded first,
  with every spelling kept as an alias. A `keys.jsonl` written before this is
  read as it is and its keys hold; where it has two keys for one name, the next
  build that sees the name merges them into the older and records the redirect.
  Every other identifier is matched as it is written, as before. See
  `docs/CMDB.md` § *Keys and identity*.

- **A source with no reading no longer contests one that has.** In the
  configuration register, an `encryption_verdict` of `unknown`, or a
  `post_quantum_signature` of `gap` or `n/a`, was marked as disagreeing with
  another source's grade, and replaced that grade when it was newer. It now
  ranks with the absences and contests nothing. It stays in the facts, and is
  published when no source says more. The schema lists these codes in a new
  attribute field, `no_reading`. See `docs/CMDB.md` § *When sources disagree*.

- **The zone-file reader no longer claims lookups it did not run.** Before,
  with `dig` missing, the `dns_zones` scope row still said its alias, mail
  and service records "were looked up at" the run's time and that 0 of them
  pointed at a name that does not exist, and set `looked_up_at` and
  `pointers_looked_up` as though they had, while the coverage gap of the
  same run said no target was looked up. Now that row says `NOT LOOKED UP:
  dig is not on PATH, so none of the <n> alias, mail and service records was
  looked up, and whether any of them points at a name that does not exist
  is unknown`, carries the informational flag
  `dns-zone-targets-not-looked-up:<n>`, and holds `pointers_looked_up` 0,
  `pointers_not_looked_up` <n>, an empty `looked_up_at` and a null
  `dangling`. A run with `dig` is unchanged.

- **`obsarchive.repack` keeps a member stored while another archive holds
  it.** Before, when two archives stored the same heavy file and a third
  held its copy in the second, `repack` re-pointed the second's copy to the
  first and reported success, leaving the third holding bytes in an archive
  that no longer stored them: `archive_matches` on the third then reported
  them held elsewhere but not stored there, and a full unpacking of it
  failed. Now a member another archive holds in the one being rewritten
  stays stored in it, and an archive whose only duplicates are such members
  is left untouched. After each rewrite `repack` also checks every held
  member in the manifest against its holder's entry, so a rewrite that
  would leave any archive's held member without its holder stops the run
  (`the rewrite would break another archive: …`), with the archive and the
  manifest left as they were. A problem the manifest already had before the
  rewrite does not stop it; `archive_matches` reports that one.

- **An archive that lacks a file its manifest lists no longer unpacks as if
  whole.** `obsarchive.extract` left the file out and said nothing. It now
  raises `ValueError` naming the file, as it already did for a file whose
  hash differs. `archive_matches` reports an archive it cannot read, instead
  of raising, and a member that is in the archive twice or is of another type
  than the manifest lists. `observations()` leaves out an archive whose
  lightest files do not unpack, with a warning that names it and says why;
  before, it said nothing, or for an archive cut short stopped the whole
  listing.

### Security

- **A crafted observations folder can no longer make takestock delete or
  overwrite files outside it through its archives, its manifest or the
  reports written into it.** Release 0.1.1, below, has this fix for what
  0.1.0 does; this entry also covers members held in another archive and the
  writers 0.1.0 does not have. Reading an `observations/` folder someone else
  supplied trusted what it said about where files go. In 0.1.0, a manifest
  entry whose observation was named by a path could make an ordinary listing
  of past observations delete that folder, a link at `.unpacked` could have an
  unpacking overwrite a file elsewhere, and a link packed where the manifest
  lists a file was unpacked unchecked, so a reader was given the file it
  pointed at. Now `check_shape`, and every function that unpacks, refuse an
  observation that is not a time stamp, a member path that is not a plain
  relative one or is listed twice, an archive not named after its observation
  (`<observation>.tgz`, as `archive` always names it), and a member held in
  another archive from outside `evidence/` and `cmdb/`. Among the members it
  is asked to unpack, `extract` refuses one the manifest does not list there,
  or lists as another type or with another link target; it writes nothing
  through a link, gives a member fetched from another archive its name only
  once its hash has matched, and removes and refuses a listed link that,
  followed, leads outside the observation's folder. An earlier unpacking is
  reused only while it holds no such link, no file with a second name and
  nothing that is not a file, folder or link, and no folder that cannot be
  listed; otherwise it is removed and unpacked again, and unpacking stops if
  it cannot be removed. A file standing where a member goes is removed before
  the member is written.
  `archive_past` and `repack` do nothing while the manifest fails
  `check_shape`. `observations()`, when there is an archive to unpack, and
  `unpacked()` raise `ValueError` when `.unpacked` itself is a link: a person
  who has pointed it at another disk needs to replace it with a real folder.
  The writers that put a report in the observation folder by default
  (`takestock cmdb`, `takestock requirements`, `takestock comply`, the report
  view and the `changes.md` file `takestock diff` writes) remove a file or
  link standing at a name they write before writing it, and stop with an
  error rather than write into an observation folder that, followed through
  a link such as `latest`, leads outside the folder it is named in. The
  register (with its `csv/` and `jira-assets/` folders) and requirements
  writers raise `ValueError` when the folder they write into is a link,
  including one named on the command line.

- **Not fixed yet:** a plain (unarchived) observation folder is read as it
  stands, so a link inside one is followed and the file it points at is read,
  and `takestock rerun` copies it into the new observation. Run takestock
  only over unarchived observations you trust, or check them for links first.

## [0.1.1] — 2026-12-20

A security release. If you run takestock over observations that someone else
gave you, please update.

### Security

- **A crafted observations folder could make takestock 0.1.0 delete, overwrite
  or read files outside it.** takestock 0.1.0 trusted what an `observations/`
  folder's `ARCHIVE-MANIFEST.json` and archives said about where files go, and
  followed links left in the folders it writes reports into. With the rights
  of the person running it, a crafted folder could:
  - **delete a folder elsewhere**, through a manifest entry whose observation
    was a path, whenever past observations were listed. `takestock observe`
    lists them when it looks for an earlier certificate-log answer to reuse,
    and `takestock cmdb` when it dates a certificate by the earliest
    observation that saw it;
  - **overwrite a file elsewhere with bytes the supplier chose**, through a
    link at `observations/.unpacked`, when an archived observation was
    unpacked, whether for a plain listing or for `--carry-scan`; and with a
    single digit, through a link packed under the name of takestock's own
    marker file;
  - **overwrite a file elsewhere with a report**, through a link, or a second
    name for that file, left where `takestock cmdb`, `takestock requirements`
    or `takestock comply` writes into the observation folder, through a link
    standing in for the register's or the requirements' folder or the
    register's `csv` folder, or through an observation folder that is itself
    a link leading elsewhere, such as a crafted `latest`;
  - **have a file from elsewhere read** as if it were part of an archived
    observation, through a link packed where the manifest lists a file,
    through a link the manifest lists, or through links in an
    `observations/.unpacked/<stamp>/` folder supplied with a finished marker.

  Now, when an archive is unpacked, a manifest entry is refused when its
  observation is not a time stamp, its archive is not named after it, or a
  member's path is not a plain relative one or is listed twice. Among the
  members being unpacked, one is refused when the manifest does not list it,
  or lists it as another type or with another link target. No member is
  written through a link, and a listed link that, followed, leads outside the
  observation's folder is removed and refused, and a file standing where a
  member goes is removed before the member is written. An earlier unpacking
  is reused only while it holds no link leading outside it, no file with a
  second name, nothing that is not a file, folder or link, and no folder that
  cannot be listed; otherwise it is removed and unpacked again, and unpacking
  stops if it cannot be removed. The report writers remove a file or link
  standing at a name they write before writing it, the register and
  requirements writers refuse a folder that is a link, and a report is not
  written into an observation folder that a link carries outside the folder
  it is named in.
  `obsarchive.archive_past`, which packs past observations (no command calls
  it), does nothing while the manifest fails `check_shape`.

- **Not fixed in this release:** a plain (unarchived) observation folder is
  read as it stands, so a link inside one is followed and the file it points
  at is read. Run takestock only over unarchived observations you trust, or
  check them for links first.

### Changed

- `obsarchive.unpacked()`, and `obsarchive.observations()` when there is an
  archive to unpack, raise `ValueError` when `.unpacked` itself is a link. Anyone
  who has pointed it at another disk needs to replace it with a real folder.
- The register and requirements writers raise `ValueError` when the folder
  they write into is a link, including one named on the command line. Name
  the real folder instead.
- `takestock cmdb`, `takestock requirements` and `takestock comply` stop with
  an error rather than write a report into an observation folder that,
  followed through a link, leads outside the folder it is named in. A
  `latest` link to an observation beside it is fine; otherwise name where to
  write the report.

## [0.1.0] — 2026-10-17

The first release.

### Added

- **`takestock observe`** takes an observation of an estate: every row found,
  graded against a bundled algorithm baseline, with the coverage gaps (what
  the run could not see), written as JSON and as a CycloneDX 1.6
  cryptographic bill of materials (CBOM).
  - **Passive collectors** read public DNS, mail-authentication records
    (SPF, DKIM, DMARC, MTA-STS, TLS-RPT), and certificate-transparency logs,
    including the names beneath a domain and domains parked for no mail.
  - **Active collectors** probe TLS, mail transport, SSH, HSTS, cleartext
    services, SMB, RDP and IKE, plus services reached from inside a network.
    They run only with `--scan` and a complete authorisation record in the
    target profile, contact only the hosts and ports the profile names, and
    print their plan before contacting anything.
  - **Ingest collectors** read exports someone supplies: SSH audit reports,
    network device configurations, software inventories, DNS zone files and
    Windows remote management settings.
  - `--offline` reads the supplied exports only; `--carry-scan` takes a new
    observation and carries in the probe rows of a recent one, each keeping
    the date it was measured.
  - A target profile can turn a built-in collector off.
- **Plug-in collectors**: a reader for an export takestock does not know can
  live in another package and run as if built in, with a fixed record schema
  for each kind of evidence (see `docs/PLUGINS.md`).
- **Dispositions**: a proposed track, reason and effort size for every graded
  row, read against an organisation's own decisions, ladder, adoptions and
  dispensations kept in an overlay beside the profile. Lifecycle, crypto
  agility, usage and binding facts feed the proposal.
- **`takestock cmdb`** drafts a configuration register: a schema plus every
  configuration item found, with how strongly each fact is known, as JSON, CSV
  and a workbook.
- **`takestock ipam`** builds an IP address plan from a plan file and the
  exports it names, as JSON, CSV and one HTML page.
- **`takestock comply <standard>`** reads an observation against a published
  standard and reports every requirement as met, not met or not measured, as
  a self-contained HTML note or, with `--format text`, as plain text. It
  exits 1 when a requirement stated as *must* is not met.
  `takestock comply --list` names the standards. The first is `sge`, New
  Zealand's Secure Government Email framework. Every standard sits behind
  this one command, and a new one is added by registering it (see
  `docs/ARCHITECTURE.md`, *Adding a standard*).
- **`takestock requirements`** derives requirements from the findings and
  gaps, written from public standards, with tests and an evidence sentence,
  as Markdown, a workbook and JSON.
- **Bundled reference data**: Windows and software lifecycles, daemon and
  service names, port encryption, vendor service domains, cryptographic
  software, the Secure Government Email requirement set and a requirements
  catalogue.
- **Reference documents** for the standards takestock grades against (the
  NZISM, Secure Government Email, the Protective Security Requirements, NCSC
  and NIST guidance, IETF RFCs), the New Zealand laws and policies above them,
  and the government risk scale.
- **A sample organisation**, Example Widgets Ltd, in `examples/`, with every
  name reserved and every address from a documentation range.
- **One exit-code contract** for every command: 0 clean, 1 findings present,
  2 error.
- **A publication guard**, `tools/guard.py`, that refuses a commit carrying an
  address, host name, email address or GUID outside the reserved and
  documentation ranges.
- Type information for programs that embed takestock (`py.typed`), and
  embedding hooks such as declaring a flag adverse.
- Packaging metadata, continuous integration on Python 3.11 to 3.14, and a
  release workflow that publishes to PyPI by trusted publishing.
