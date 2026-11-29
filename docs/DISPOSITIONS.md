# Dispositions: what to do about each finding

A grade says how strong something is. It does not say what to do about it,
when, or how big the job is. takestock answers those with a **disposition**
on every graded row, and, for rows that breach a mandatory control, says
whether a recorded exception covers the decision to wait.

## Terms used here

- **Disposition**: a **track** (where the work sits), a plain-language
  **reason**, an **effort** size and, for an acceptance, what ends it. It sits
  beside the grade and never changes it: a weak cipher on an accepted track
  is still weak.
- **Ladder**: the time-ordered tracks work can be placed on, most urgent
  first. Each step is a **rung**.
- **Fixed tracks**: tracks beside the ladder that say why something is not
  being acted on in the ordinary way.
- **Rule**: a generic match-and-propose entry. Its result is **proposed**.
- **Decision**: an organisation's own entry, made by a person. Its result is
  **decided**.
- **Overlay**: the organisation's file of its own ladder, rules, decisions,
  adoptions and dispensations, beside its target profile.
- **Dispensation**: a recorded, authorised exception to a mandatory control,
  in the sense the New Zealand Information Security Manual (NZISM) uses.

## Where dispositions come from

Two files:

| File | Holds |
|---|---|
| `src/takestock/data/dispositions.yaml` | The default ladder and the generic rules. Ships with the tool; holds nothing about any organisation, and its `decisions:` list is always empty. |
| `targets/<stem>.dispositions.yaml` | The organisation's overlay, beside its target profile `targets/<stem>.yaml`. Optional. |

For each row, the first match wins, in this order:

1. the overlay's **decisions**, then the tool's (which are empty);
2. the overlay's **rules**, then the tool's rules, each list in file order;
3. nothing: the row has no disposition, and its basis is `none`.

A decision's result has basis `decided`. A rule's has basis `proposed`,
unless the organisation has **adopted** that rule (see
[Adopting a generic rule](#adopting-a-generic-rule)).

Because the first match wins, **order is meaning**. Several default rules
exist only to claim rows before a broader rule below them does.

## The ladder

The default ladder has four rungs:

| Track | Label | Means |
|---|---|---|
| `critical` | Critical | Fix immediately, out of cycle. The bar is exploitability, not algorithm strength: the finding must plausibly let someone readily obtain data they are not authorised to see, or get onto the network. A weak algorithm alone is not critical. |
| `wave-1` | Wave 1 | The highest-priority scheduled work |
| `wave-2` | Wave 2 | The next priority, or work that depends on an earlier wave |
| `wave-3` | Wave 3 | The priority after that |

`critical` is marked `out_of_cycle: true`: its work does not wait for a
planning cycle.

No default rule proposes `wave-2` or `wave-3`. Putting work in a later wave
is a programme commitment, and that is the organisation's decision. So are
the waves' dates: the tool supplies none.

An overlay may declare its own `ladder:`, which **replaces** the default.
The replacement must still contain every rung any loaded rule or decision
proposes; loading stops otherwise.

```yaml
ladder:
  - {track: critical, label: Critical, out_of_cycle: true}
  - {track: next-quarter, label: Next quarter}
  - {track: wave-1, label: This year}
```

## The fixed tracks

| Track | Label | Use it when |
|---|---|---|
| `pqc-migrate` | Post-quantum migration | Nothing is weak today, and the classical key exchange or signature still has to move to post-quantum cryptography |
| `retire-planned` | Retire — replacement planned | Acceptable today, and still being withdrawn (SHA-1 used as a MAC, for example) |
| `defer-migration` | Defer — migrating or retiring | The system is being migrated off or retired, and its current exposure is tolerable meanwhile |
| `accept-replacement-planned` | Accept until replaced | A planned replacement will remove the control, and it is tolerable until then |
| `accept-no-alternative` | Accept — no encrypted option | No encrypted alternative exists that the organisation could realistically adopt |
| `no-action` | No action | Nothing is owed |

### Acceptances: what ends them, and when they are looked at again

Three tracks accept a finding rather than schedule its removal:
`accept-replacement-planned`, `accept-no-alternative` and `retire-planned`.
Each should carry two things, and they answer different questions:

- **`until:`** names, in plain language, the condition that ends the
  acceptance ("the provider publishes a usable policy on this endpoint"). An
  acceptance without one is reported as open-ended, which is a weaker claim.
- **`review:`** is the date it is next looked at, `YYYY-MM-DD` or `YYYY-MM`
  (a month review falls due at the end of that month). Once that date has
  passed the acceptance has **lapsed**, and the finding counts in full until
  someone renews it. An acceptance with no review date is reported as such.

## Effort

Every entry with an `effort:` (`S`, `M`, `L` or `XL`) must say how it is
owed, with `effort_scope:`. There is no default.

| `effort_scope` | Means |
|---|---|
| `per-asset` | Each matching row is its own job |
| `per-rule` | Every matching row shares one unit of work, grouped by the entry's `id` |

One configuration change that reaches many servers is one piece of work;
multiplying its size by the number of servers would misstate it. A generic
rule declares `per-rule` only where the fix is single by nature (one policy,
one programme). Where it depends on how an estate is run, the rule says
`per-asset`, and an organisation that manages that class centrally groups it
with a decision in its overlay.

Loading stops if any entry carries `effort:` without `effort_scope:`. An
entry that declares `per-rule` and has no `id` cannot be grouped; takestock
counts its rows as one unit each and reports the problem with
`takestock.disposition.integrity_problems`.

## Post-quantum dates

A row carrying `quantum-vulnerable-kex` or `quantum-vulnerable-signature`
owes the organisation's post-quantum target year, if the overlay sets one:

```yaml
programme:
  pqc_target_year: 2032
```

An entry may set its own `pqc_deadline:` instead. Without either, the
deadline is blank: the tool supplies no date of its own.

## The default rules, in order

| Rule | Proposes | Matches |
|---|---|---|
| `accept-no-alternative-cleartext` | accept-no-alternative | a cleartext service flagged as having no encrypted alternative |
| `cleartext-service` | wave-1 | any other service carrying traffic in clear, except one carrying only device metadata |
| `anonymous-key-exchange` | critical | an anonymous key exchange is accepted |
| `null-cipher` | critical | a NULL cipher suite is accepted |
| `sslv2-or-sslv3-offered` | critical | SSL 2.0 or 3.0 is offered |
| `export-grade-crypto` | critical | an export-grade suite is accepted |
| `cleartext-device-metadata` | wave-1, per rule | cleartext device-discovery traffic (UPnP, SSDP, WSD, mDNS) |
| `accept-no-alternative-provider-hsts` | accept-no-alternative | no usable HSTS policy, on an endpoint the target profile declares an outside provider runs |
| `no-usable-hsts-policy` | wave-1 | no usable HSTS policy anywhere else |
| `dns-zone-unsigned` | wave-1 | a zone that is unsigned, or signed with no DS record at the parent |
| `internet-facing-weak` | wave-1 | anything weak and internet-facing; checked before every softening track below, so none can absorb it |
| `dkim-weak-key` | wave-1 | a DKIM key of 1024 bits or fewer |
| `dmarc-subdomains-unprotected` | wave-1 | a DMARC record with `sp=none` |
| `spf-softfail` | wave-1 | an SPF record ending `~all` |
| `weak-not-internet-facing` | wave-1 | anything else weak |
| `accept-replacement-tolerable-control` | accept-replacement-planned | not weak, and marked `replaced_by` |
| `defer-migration-retiring-infrastructure` | defer-migration, per rule | not weak, and marked `retiring_by` |
| `retire-planned-sha1-still-accepted` | retire-planned, per rule | acceptable or strong, and still using SHA-1 |
| `pqc-migrate-key-establishment` | pqc-migrate, per rule | acceptable or strong, with a classical key exchange |
| `pqc-migrate-signature-only` | pqc-migrate, per rule | acceptable or strong, with a classical signature only |
| `no-action-strong-or-pqc` | no-action | strong or post-quantum, with neither quantum-vulnerability flag |

The two dormant rules (`replaced_by`, `retiring_by`) fire only after a person
marks a row: whether a planned change replaces a control is a judgement only
a person can make. The marks are lists of host or name patterns in the target
profile's `lifecycle:` block (see
[`TARGET-PROFILE.md`](TARGET-PROFILE.md#lifecycle)); a pattern that matches
nothing is reported, not ignored. A mark never softens a weak row: both rules
require a verdict that is not weak, and `internet-facing-weak` and
`weak-not-internet-facing` are checked before them in any case.

Each rule's full `reason:` in the data file is written for the reader of a
report: what the exposure is, why the rung, and what the fix involves. A
report prints it beside the asset, so it never refers to the rule file
itself. Notes for whoever maintains the rules (why one rule must sit above
another, what a rule deliberately does not match) go in a YAML comment
beside the rule, which neither the report nor the rule's hash reads.

## Writing an overlay

The overlay may hold only these sections; any other top-level key stops
loading, so a misspelt section cannot silently drop decisions:

`programme`, `ladder`, `rules`, `decisions`, `adoptions`, `dispensations`.

### Match blocks

Rules, decisions and dispensations select rows with a `match:` block. Every
key in it must hold. An unknown key is an error, never a silent miss.

| Key | Holds when |
|---|---|
| `verdict`, `data_state`, `protocol`, `source` | the row's field is this value or one of this list |
| `internet_facing` | the row's flag equals `true` or `false` |
| `flags_any`, `flags_all`, `flags_none` | the row carries any, all, or none of these flags |
| `flags_prefix_any`, `flags_prefix_none` | some flag, or no flag, starts with one of these prefixes |
| `host_pattern` | this regular expression is found in the row's host |
| `extra_true` | this key in the row's `extra` is truthy |
| `extra_any` | each named `extra` field equals one of the allowed values (case ignored) |
| `primitive_any` | the row uses one of these primitives in its key exchange, signatures, ciphers or hashes; a TLS suite name is split into its parts, so `sha1` reaches a `..._SHA` suite |
| `third_party` | `true` when the target profile declares an outside provider runs the host (`scan_targets.saas_443` and `scan_targets.smtp_25` hosts, and the `domains` of `third_party:` entries); `false` otherwise |

### A decision

```yaml
decisions:
  - id: central-cipher-policy
    when: 2030-02-01
    match:
      protocol: tls
      host_pattern: "\\.example\\.test$"
      flags_any: [cbc-mode]
    disposition: wave-1
    effort: M
    effort_scope: per-rule
    reason: >
      Every web front end takes its cipher list from one central policy, so
      removing CBC suites is one change, made once.
```

An entry needs a `match`, a `disposition` (a rung or a fixed track) and a
`reason`; `effort` and `effort_scope` go together. `until:` and `review:`
belong on acceptances only. `takestock.disposition.validate_rule(entry)`
lists every problem with one entry.

### Adopting a generic rule

An organisation that agrees with a generic rule as written can **adopt** it,
which turns that rule's results from `proposed` into `decided`. An adoption
names the rule by id and records the hash of its exact wording:

```yaml
adoptions:
  - rules: [spf-softfail]
    rule_hashes: {spf-softfail: "sha256:<the rule's current hash>"}
```

Print the current hashes with:

```python
from takestock.disposition import load_dispositions, rule_hash
for rule in load_dispositions().rules:
    print(rule["id"], rule_hash(rule))
```

The hash ignores the rule's id and changes in whitespace. If the rule is
later reworded, the adoption stops applying, the rule's results go back to
`proposed`, and `DispositionRules.adoption_drift()` lists it: an adoption
covers the wording that was read, not whatever the rule later says.

### Recording which set was used

`takestock.disposition.set_digest(rules)` is a short hash of everything that
decides a disposition: programme, ladder, rules, decisions, adoptions and
the target profile's outside-provider declarations. Recorded with an
observation, it lets a later report say whether it judged the rows against
the same set or a changed one (`render_basis`). What was measured does not
change when the dispositions do; what it is judged against does.

## Units of work

A finding count is not a workload. Sixty findings are sixty jobs only if each
needs its own visit; if one configuration change clears all of them they are
one job. `takestock.remediation.plan(assets, summary=None, *, tracks=None)`
counts the work, not the findings, and keeps the two readings apart.

```python
from takestock import remediation
plan = remediation.plan(assets, summary)   # assets: graded CryptoAsset rows
plan["totals"]       # findings, units, work_units, unverified_units, ...
plan["rows"]         # one per unit of work
plan["kinds"]        # the rows rolled up by the entry that decided them
```

**The unit.** A row's key is the asset's `effort_group` when the entry that
decided it declared `effort_scope: per-rule`, and the asset itself otherwise.
The planner invents no other grouping. `remediation.unit_assets(assets)`
returns the host behind each unit, keyed the same way, so a report that must
not name a host can use `plan` and one that may can add the names.

**One decision, or N actions?** Each row says. Only a unit of a single asset
reads as proven. Any other unit reads `unverified`, with an upper bound of the
distinct hosts it touches, because nothing in an observation says whether a
change can be pushed centrally.

**Kinds and the decision owed.** `kinds` groups rows by the deciding entry's
reason. A kind of many ungrouped units says nobody has decided whether one
change covers them, and `decision_owed` prints both the plan as it stands and
the plan if every such kind were one change. Neither replaces `totals`, and
the note beside them says one central change is not no work.

**Tracks.** Rows are labelled, ordered and marked out of cycle from a
`TrackTables`. The default is the bundled ladder; for an organisation's own,
pass `TrackTables.from_rules(load_dispositions_for_target(profile))`. A track
no table knows keeps its slug and sorts last. Tracks that decline to act
(`no-action`, `accept-replacement-planned`, `accept-no-alternative`) are not
work, unless the acceptance has passed its review date. `retire-planned` and
`defer-migration` are work.

**What it does not model.** `remediation.AXES` is the register of the axes a
planner would weigh (size, leverage, lifecycle, usage, risk, complexity, skill,
blast radius, reversibility, owner, change window) with how far each is
modelled, and `remediation.ORDER` says the row order is by track and then by
leverage and is not a recommended sequence. The plan also carries
`coverage`, the population it was computed over: a small number of units is
not evidence of a small problem where whole classes of equipment were never
examined.

`remediation.source_label(source)` gives a collector or reader id a name a
reader can use (`SOURCE_LABEL`); pass `labels=` to extend it with sources of
your own.

### Service findings by what could front them

`takestock.fronting.fronting_breakdown(assets, port_table)` counts the
`plaintext:<protocol>` and `unverified-encryption:<protocol>` findings by the
`frontable` class of their protocol in the port table, with the cleartext and
not-proven-encrypted halves and the distinct hosts beside the total.
`python3 -m takestock.fronting <observation-dir>` prints the table.

## Cryptography the organisation does not control

An outside provider sets the cryptography on its own endpoints, so a finding
there is not fixed the way a finding on the organisation's own machines is.
`takestock.nocontrol.build(assets, summary, target)` turns the profile's
`third_party:` entries into a position on each supplier: how much it matters,
what can be done about it, when, and what that asks of a procurement.

```python
from takestock import nocontrol
section = nocontrol.build(assets, summary, profile)  # {} with no third_party entry
section["rows"]      # one per declared supplier, most important first
section["register"]  # every available lever, soonest-closing first
section["gaps"]      # each with its count, its denominator and the suppliers
section["handoff"]   # requirements for a procurement, each with the count behind it
```

**The ranking is measured.** A supplier whose endpoints carry recorded
information sharing (the `flows` block of `summary.json`, joined by a channel
leg's host) comes first, then one whose endpoints were graded in the
observation, then one the profile names and nothing measured. A host is put
to a supplier with the `falcon_dns` reader's own tables (pass `attribution=`
to supply them; by default they are built from the profile's `falcon_dns`
entry), so the two never disagree about who a supplier is. A host under the
organisation's own domains is never credited to a supplier; where its name is
a supplier's, it is shown beside that supplier's row with basis `name-only`
and the row still reads as not measured. Where one vendor accounts for two
entries, the first declared holds the evidence and the other says so.

**The levers.** Five, in the order to try them: change a setting the
organisation controls (`setting-we-own`), buy a control the supplier already
sells (`buy-the-control`), put it in the agreement (`contract`), design
around the supplier's leg (`design-around`), and accept it on record
(`accepted-risk`). Which exist depends on the supplier's class: a
`commodity-provider` sells on published terms one customer cannot move, so it
has no `contract` lever and the row says why; a `commercial-arrangement`
supplier has all five; an unstated class rules nothing out and is a gap. A
lever declared that the class does not have stays on the row, marked
unavailable, and is counted as a defect. Where the profile also declares the
supplier under `infrastructure:`, a `setting-we-own` lever is added first
with basis `derived`.

**The window** says when a lever can next be pulled: `unsigned`,
`live-workstream`, `dated-renewal`, `re-procurement`, `open`,
`not-established` (the default: the agreement's dates are not on record) and
`none-identified`. A window declared without a `window_basis` is `inferred`.
The register sorts on it, which is a different order from the supplier
ranking.

**Wording.** Every name, description and sentence comes from a
`nocontrol.Wording`. Pass your own (`wording=`) to write in another voice; the
structure and every count stay the same. The profile fields are in
[`TARGET-PROFILE.md`](TARGET-PROFILE.md#third_party-and-infrastructure).

## Dispensations

Deciding that a finding can wait is a priority call. It is not, by itself, a
position on compliance. Where a finding breaches a MUST-level NZISM control,
the manual lets the control go unmet only under a **dispensation**, and says
who grants one and what it must record. Every observation checks each row
against the dispensations the overlay records, on the observation's date,
and writes the result to `summary.json` (see
[Where the assessment is written](#where-the-assessment-is-written)).

### Which rows need one

Only breaches takestock can see count: a row whose grading cites a control
the baseline marks as breached at a binding level. A row with none is
`not-applicable`, which means no breach is **visible to this tool**, not that
none exists. A cited control whose text carries a condition the tool cannot
settle is reported as a **question**, never a breach.

### A dispensation record

```yaml
dispensations:
  - id: DSP-01
    match:
      host_pattern: '^build-01\.example\.test$'
      protocol: ssh
    controls: ["17.2.19.C.01"]
    authority: Accreditation Authority (Example Widgets Ltd, IT manager)
    reason: >
      The build server's operating system ships an SSH server that cannot drop
      the smaller Diffie-Hellman group, and the server is being retired.
    multi_agency_effect: None; the build server serves Example Widgets Ltd only.
    alternative_mitigations: >
      SSH to the build server is accepted only from the administrators' network.
    mitigation_strength: >
      Moderate; it narrows who can reach the weak key exchange, not the
      exchange itself.
    residual_risk: Low, accepted until the hosted build service replaces the server.
    review_by: "2030-06"
```

| Field | Required by | Means |
|---|---|---|
| `match`, `controls` | takestock | Which rows, and which controls, it covers. A record covers a row only if its `controls` include **every** control the row breaches |
| `authority` | NZISM `1.1.64.C.01` (MUST) | Granted by the Accreditation Authority |
| `reason`, `multi_agency_effect`, `alternative_mitigations`, `mitigation_strength`, `residual_risk`, `review_by` | NZISM `1.1.65.C.01` (MUST) | The six elements of the risk assessment. `review_by` must be a date (`YYYY-MM-DD` or `YYYY-MM`) |
| `parties_consulted` | NZISM `1.1.67.C.01` (MUST) | Required only when the record sets `multi_agency: true` |

The record itself is the retained record `1.1.69.C.01` asks for. Annual
review (`1.1.68.C.01`) is a SHOULD.

A dispensation's `match` block uses the same keys as a disposition's.
`third_party` reads the target profile's outside-provider list, which
`takestock observe` supplies. A program calling `dispensation.assess` or
`dispensation.payload` itself must pass the rules loaded for the target
(`rules=`) for the same effect; without them every host counts as the
organisation's own.

### The states

| State | Means | Adverse |
|---|---|---|
| `not-applicable` | No breach of a MUST-level control is visible here | |
| `acting` | Breaches a MUST-level control, and sits on an out-of-cycle rung | |
| `undecided` | Breaches a MUST-level control, and no disposition is recorded | |
| `no-dispensation` | Deferred, and breaches a MUST-level control with no dispensation recorded | yes |
| `incomplete` | A dispensation is recorded but lacks something the manual requires; the missing elements are named | yes |
| `lapsed` | A dispensation is recorded and complete, and its review date has passed | yes |
| `covered` | Deferred under a recorded dispensation | |

The first record whose `match` fits the row and whose `controls` cover every
breach is used. A malformed record is never refused: it is assessed
`incomplete`, naming what is missing, so the gap shows in the report rather
than in an error.

### Where the assessment is written

`takestock observe` assesses every row on the observation's date, using the
overlay's records, the target profile's outside-provider list and the
ladder's out-of-cycle rungs, and writes the result to `summary.json` under
`dispensations`:

| Key | Holds |
|---|---|
| `rows` | One entry per row, in the order of `assets.json`: `asset` (the row's name), `state`, the `breaches` and `questions` behind it, and for a matched record its `record` id, `review_by`, `authority` and any `missing` elements |
| `counts` | Rows per state |
| `by_control` | Rows per breached control |
| `records` | How many dispensation records the overlay holds |
| `asof` | The date assessed against |
| `labels`, `adverse` | Each state's label, and which states are adverse |
| `required`, `review_control`, `retention_control` | The elements a record must carry and the controls behind them |

The states do not change the command's exit code. The sample organisation
records one invented dispensation, `DSP-01`, for its build server's SSH key
exchange, so its offline observation shows one row `covered` and the rest
`not-applicable`.
