# The software census and the vulnerability join

A **software census** lists every product and version an organisation's own
exports name, by the export that named it, with how many things it was seen on
and whether its vendor still supports it. A **vulnerability join** says which of
those products have a known defect open, and which of the defects attackers are
known to have used.

Two commands write them, as CSV files beside a manifest:

```bash
takestock census <stem>.software-census.yaml [--grade-only] [--workspace DIR]
takestock vulnerabilities <stem>.software-census.yaml [--catalogue FILE --downloaded DATE] [--workspace DIR]
```

The [`software_support`](COLLECTORS.md#software_support) reader takes the files
when the manifest sits beside a target profile of the same stem, so that a
release past its support date, or with an exploited defect open, reaches the
configuration register.

Both commands exit 0 when the files are written and 2 when they are not. They
send nothing over the network.

## What stops a build, and what is only said

**A build stops, and writes nothing**, when a source is absent, empty, not
UTF-8, has headings and no rows, or has no value in any row for the product or
the member; when it lacks a column the manifest names; and when the manifest
holds a key it should not. The files of the last build stay as they were. A column
filled only with words for unknown, such as `n/a`, is not one with no value: the
build goes on, what rests on the column is blank or left out, and the gaps file
says so.

**A source read in part is said**: a file that stops part-way through a row,
rows left out or blank, a number or date that could not be read, a sheet that
is missing. Each is printed as `coverage gap:` and written to the **gaps file**,
which every build writes, so one with no rows is the record of a build that lost
nothing it could tell. Its `what` column holds:

- `gap`: something was lost, so the census may be short or a count too low;
- `note`: a count of what was left out by rule, such as a template that is not a
  machine. Nothing was lost.

As with every takestock reader, no gap means that nothing was found wrong, not
that the file is whole ([`COLLECTORS.md`](COLLECTORS.md#when-an-export-is-not-whole)).

## The manifest

`<stem>.software-census.yaml`. Paths of files to read are relative to the
workspace, and one that starts `inbox/` is in the
[inbox](TARGET-PROFILE.md). Paths of files to write are relative to the
manifest. An unknown key is refused.

```yaml
output: fair.csv
products_output: fair-products.csv      # optional
gaps_output: fair-gaps.csv              # this is the default: the output's name with -gaps
sources:
  - id: kiosks
    reader: table
    path: inbox/kiosks.csv
    dated: 2031-05-20                   # the day the export describes; optional
    unit: kiosks
    member: Kiosk
    last_seen: Last heard
    software:
      - {kind: os, product: System, version: System release}
      - {kind: firmware, name: Mainboard, maker: Example Boards, version: Board level, given: Board level}
manual:
  - {source: stall-notes, kind: agent, product: Queue display, version: "4", document: Set-up notes, dated: 2030-06-01}
support:
  as_of: 2031-05-31
  output: fair-support.csv
vulnerabilities:
  export: inbox/defects.csv
  dated: 2031-05-20
  as_of: 2031-05-31
  kev_extract: fair-catalogue.json
  products_output: fair-defects.csv
  kev_output: fair-exploited.csv
```

### Sources

Every source has an `id` of its own and a `reader`. `dated` is the day the
export describes: without it, nothing is counted as recently seen or graded on
the source's own date. `kinds: [firmware]` keeps only those kinds from a
source, for an export another one supersedes in part.

The kinds are `os`, `application`, `package`, `browser_extension`, `firmware`,
`agent`, `library`, `hypervisor`, `platform-service` and `system`.

| `reader` | Reads | Counts |
|---|---|---|
| `table` | A CSV file, a zip file holding one CSV, or a sheet of an Excel workbook, by the columns the source names | what `unit` says, or installs |
| `vulnerabilities` | The export the `vulnerabilities:` block names (give no `path`): every machine's operating system, and each product and version an open record names | hosts |
| `cyclonedx` | A CycloneDX bill of materials in JSON: every component, nested ones included | applications |
| `rvtools` | An RVTools workbook: `vInfo` (operating system), `vTools` (VMware Tools), `vHost` (hypervisor and firmware) and `vSource` (the management server) | virtual machines, hosts, management servers |
| `vsphere-list` | One of the vSphere Client's list exports, told by the name the Client gives the file: `vmsForDatacenter_Name…` (guest operating system, VMware Tools) or `hostsForVCenter_Name…` (ESXi) | virtual machines, or hosts |
| `observation` | An earlier observation's rows that name software, for comparison. Its `id` must begin `observation-`, and `software_support` leaves such rows out | hosts |

Templates, and the placeholders Site Recovery Manager keeps for machines
protected at another site, are not machines and are left out.

#### `table`

The columns are the export's own headings, matched ignoring case, spaces and
hyphens. A key that takes a column also takes a list of them, tried in order on
each row until one holds a value; every column in the list has to be there.

| Key | Holds |
|---|---|
| `member` and `unit` | The column naming what each row is about, and what to call what is counted |
| `installs` | Instead of those: a column of counts, for an export that names no member. A row with no count adds none, and is said |
| `first_seen`, `last_seen` | Columns holding a date, year first, or a time counted since 1970 in seconds or milliseconds |
| `support_end` | A column holding the organisation's own date for the end of support. It is carried as declared, and never used as the vendor's |
| `sheet`, `header_row` | For a workbook: the sheet, and the row its headings are on (default 1) |
| `software` | What each row shows is present: a list, since one row can name several things |

Each entry of `software`:

| Key | Holds |
|---|---|
| `kind` | One of the kinds above |
| `product` | The column naming the product, or |
| `name` | the product itself, where the export is about one and does not name it |
| `version`, `edition` | Columns. An edition is added to the product in brackets |
| `vendor` or `maker` | The column naming the publisher, or the publisher itself |
| `given` | Read the entry only from rows with a value in this column |
| `when`, `unless` | `{column: text}`: read it only from rows where the column contains the text, or does not, ignoring case |

A workbook's formula is read as the value last saved for it. One that was never
calculated is blank. A sheet is read to its last row, whatever size the workbook
says it is.

`Unknown`, `n/a`, `none` and the like are read as nothing, in every column. A row
whose member is one is in no population, and the gaps file says how many there
were.

### Hand-read rows

`manual:` is for a product a person read about in a document that is not an
inventory. `source`, `kind`, `product` and `document` are needed;
`vendor`, `version`, `dated` and `unit` are optional. What is counted is
documents, unless `unit` says otherwise.

### Support

Each census row is matched to a line of the software lifecycle table and graded
twice, on its source's own date and on `as_of`, by
`takestock.lifecycle.derive_census_support`. `as_of` is written in the manifest
so that the same census always gives the same answer.

| Key | Holds |
|---|---|
| `as_of`, `output` | The date, and the file to write |
| `lifecycle` | Another lifecycle table, relative to the workspace. Give `software_support` the same one in its `settings: lifecycle:` |
| `aliases` | `{source, product, version, line}`: the lifecycle line for a spelling the table does not match. One that no census row is spelled as is said |
| `unmatched_kinds` | The kinds listed in the file even where no line matches (default `os`, `hypervisor`, `system` and `platform-service`). Rows of other kinds are counted on the terminal only |

`superseded_by_measurement` and `declaration_notes` are read by
[`software_support`](COLLECTORS.md#software_support).

`--grade-only` grades the census already written again, for a new `as_of` or a
new lifecycle table, without reading the exports. It writes the support file
alone, and what it has to say goes to the terminal only.

A `version` in the manifest needs quotation marks: without them YAML reads `9.10`
as the number 9.1, so a version that is not text is refused.

### Vulnerabilities

The export has one row per machine and defect. By default its columns are those
the [`falcon_vulnerabilities`](COLLECTORS.md#falcon_vulnerabilities) reader
takes, and `os_build` (`host_info.os_build`); `columns:` names others.

| Key | Holds |
|---|---|
| `export`, `dated`, `as_of` | The file, the day it describes, and a second day to compare due dates with |
| `columns` | `{field: heading}`. Fields: `machine`, `os`, `os_build`, `status`, `created`, `cve`, `severity`, `score`, `exploit`, `kev`, `kev_due`, `product`, `versions` |
| `open_statuses`, `closed_statuses` | Words that mean each (default `open`, and `closed`). A status in neither list is in neither count, and the gaps file says how many there were |
| `exploit_in_use` | Exploit statuses that mean an exploit is in use, or how such a status begins. With none given the count is left blank |
| `kev_true`, `kev_false` | Words the export's own catalogue flag uses (default `true`, and `false`) |
| `kev_extract` | The extract of the catalogue, a JSON file |
| `kev_url` | Where the catalogue came from, recorded in the extract (default: CISA's address) |
| `products_output`, `kev_output`, `gaps_output` | The files to write |

**The catalogue** is the Known Exploited Vulnerabilities catalogue, which the
United States Cybersecurity and Infrastructure Security Agency (CISA)
[publishes as JSON](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
Download it, then make the extract:

```bash
takestock vulnerabilities targets/fair.software-census.yaml \
    --catalogue known_exploited_vulnerabilities.json --downloaded 2031-06-02
```

The extract keeps the entries for the identifiers the export names, and records
the catalogue's version, release time, count and SHA-256, the day it was
downloaded and which identifiers it was made for. Without `--catalogue` the
extract is read as it stands. When the export has changed since, the gaps file
says so: a defect the catalogue lists can then be missing from the extract, and
would read as not listed. It says the same when the copy was downloaded before
`as_of`, and names a catalogue entry that gives no date.

A cell that holds several CVE numbers counts for each of them. One whose parts are
joined another way, such as `CVE_2099_1234` or `CVE 2099 1234`, is read as the
same number. Text that looks like a CVE number and cannot be read as one for
certain, such as `2099-1234`, is counted as written and is a gap, since a defect
the catalogue lists can then read as not listed. An identifier of another kind
is counted and noted: the catalogue lists only CVE numbers.

**The join matches the identifier and nothing else.** Which product a defect is
in is the export's own statement. The catalogue's vendor and product are written
beside it and never compared: a difference can mean a flawed component inside
the product, or a mistake in the export, and the join does not tell which.

## The files

**The census** (`output`): one row per source, unit, kind, publisher, product and
version.

| Column | Holds |
|---|---|
| `source`, `source_date`, `kind`, `vendor`, `product`, `version` | As the source has them. A publisher loses its legal form (*Inc.*, *Ltd*) |
| `version_state` | `exact`; `in-name`, where the only version is in an operating system's or hypervisor's own name; or `absent` |
| `population`, `population_unit` | How many different members it was seen on, and what they are |
| `installs` | A count the source gives without naming what it counted |
| `seen_within_90_days` | How many of the population were last seen in the 90 days before the source's date, where it has both |
| `first_seen`, `last_seen`, `declared_support_end`, `source_lines` | The earliest and latest dates, the source's own support date, and how many of its lines the row stands for |

Rows are never merged across sources: two exports that spell a product
differently give two rows, and counts in different units are never added.

**The products file** (`products_output`): one line per kind and product as
spelled, with each source's count beside the others'. A member with two versions
counts once in its source. `versions` and `version_absent` give, for each version
and for none, the largest count any one source has, with its unit.

**The support file** (`support: output`): the census rows with a lifecycle line,
its band and condition on each date, and the pages the dates came from.

**The vulnerability products file** (`vulnerabilities: products_output`): for
each product and version, how many hosts and identifiers are open, the worst
severity and score, how many identifiers have an exploit in use, and which are
in the catalogue, with its dates. Spellings that differ only by case are one row.

**The catalogue file** (`kev_output`): each identifier the catalogue lists or the
export flags, with both sources' view side by side, whether they agree, and
whether the due date had passed on each day. An export's flag that could not be
read on any row is `not read`, never `no`, unless another row says yes.

A cell shaped like a password, key or token stops the write. The message names
the row and does not repeat the cell.

**A cell that begins with `=`, `+`, `-` or `@` is written as the export wrote
it**, as in every CSV file takestock writes. A spreadsheet that opens the file
may run it as a formula, so import the columns as text when the exports come
from machines you do not trust.

## What it cannot see

- Software no export names, and machines no export lists.
- Whether two spellings are one product, except where the lifecycle table says so.
- Whether a defect can be reached, or is mitigated.
- Business impact: every severity is technical.
