# The report view (`report-view.json`)

A page that shows an observation draws on what takestock derives from it: the
graded rows, the coverage gaps, the staged report (executive, architect and
engineer parts), the evidence beside each row and the vocabularies those are
written in. The report view is all of that for one observation, as one JSON
document. A program can build a page from it without importing takestock, and
a test can check a page against a fixture of the same shape.

The format is checked by a JSON Schema that ships with the package,
`takestock/data/report-view.schema.json` (`takestock.report_view.schema()`).

## Producing it

From the command line:

```console
$ takestock view observations/latest --target example-widgets
observations/latest/report-view.json
```

`--out FILE` writes elsewhere, `--previous DIR` compares the observation with
an earlier one of the same target, and `--inbox DIR` names where the
information-sharing register is read from. The command exits 0 when the view
is written and 2 on an unreadable input.

From Python:

```python
from takestock import config, report_view

target = config.load_target("example-widgets")
view = report_view.build(observation_dir, target, previous=None)
report_view.write(view, "report-view.json")
```

`build` reads the observation, judges it again under the readings in force
(below), compares it with `previous` when given, builds the staged report and
the evidence with takestock's own wording, and returns the view. Nothing is
written until `write`. Keyword arguments pass a port table, a baseline, a
`voice` hook for the text the dispositions and the standards reading write, and further arguments for
`stages.build` and `evidence.build`; `label_overrides` replaces any of the
vocabularies.

A caller that builds the staged report or the evidence its own way (with its
own wording, say) re-judges with `takestock.rejudge.rejudge`, builds the
parts, and joins them with `report_view.assemble`.

### Judged again, not read back

The rows in `assets.json` carry the readings in force when the run ended. Some
of those readings rest on data that can change afterwards, so the view applies
them again, in memory, in this order (`takestock.rejudge`):

1. the listener-only marker, from the port table;
2. the post-quantum flags, from the baseline;
3. the Windows support band, its roll-up and the support-horizon gap;
4. the post-quantum readiness roll-up;
5. the dispositions, from the profile's overlay, and their integrity check;
6. the standards reading and the citations;
7. the information-sharing join, from the profile's channel map;
8. the evidence rung.

With no profile, steps 5 and 7 are skipped and the stored tracks and join
stand; `observation.disposition_set.state` is then `not-re-applied`. The
observation directory is never changed.

### No path of the machine

A view may be handed to other programs and end up on a published page, so it
names no place on the machine that built it. Every path under the inbox, the
workspace or the home directory is written relative to it (`inbox/…`, a
workspace-relative path, `~/…`), the run record leaves out any absolute
profile path, and `assemble` refuses a view that still holds one of those
paths.

## The format

A JSON object. Top-level keys, in this order:

| Key | Type | What it holds |
|---|---|---|
| `format` | string | Always `takestock-report-view` |
| `version` | integer | `1` (see *Versions*) |
| `observation` | object | The run record (below) |
| `rows` | array | One object per asset, every `CryptoAsset` field (`docs/ARCHITECTURE.md`, *The data model*), after re-judging |
| `summary` | object | `summary.json` after re-judging, with the plug-in summaries a staged report reads at the top |
| `diff` | object or null | The comparison with `previous` (`takestock.diff.diff_observations`), or null |
| `stages` | object | `takestock.stages.build`: `executive`, `architect`, `engineer`, and `cmdb` when a register was given |
| `evidence` | object | `takestock.evidence.build`, with `rows` index-aligned with the top-level `rows` |
| `labels` | object | The vocabularies (below) |
| `markdown` | array | The field paths whose text may carry Markdown (below) |

### `observation`

| Key | Type | Meaning |
|---|---|---|
| `timestamp` | string | The observation's stamp, `YYYY-MM-DDTHHMMZ` |
| `org` | string | The organisation's name, from the profile |
| `tool` | string | The tool and version that took the observation |
| `target` | string | The profile as the run recorded it (an absolute path is reduced to its file name) |
| `degraded` | boolean | A collector failed |
| `active_scan` | boolean | The run probed the organisation's hosts |
| `failed_collectors` | array of strings | The collectors that failed |
| `carried_scan` | object | Only on a run that carried an earlier scan's rows |
| `dispositions_digest` | string | The disposition set the run recorded |
| `derived_from` | object | Only on a derived observation (`takestock rerun`): the full observation's stamp (`observation`), every reader read again (`readers`), this observation's stamp (`reread`) and each re-read, oldest first (`rereads`: `at`, `readers`, `collected`) |
| `complete` | boolean | No collector failed and no required gap is open |
| `disposition_set` | object | Whether the dispositions applied are the ones the run recorded: `state` (`as-observed`, `changed`, `not-recorded`, `not-re-applied`), the two digests (`observed`, `rendered`), when the view was judged (`rendered_at`), and a `headline` and `note` for a reader (empty when the two agree) |

### `summary`

`summary.json` as the run wrote it, after re-judging, with these keys a page
reads at the top:

- `gaps` and its parallel lists, one value per gap: `gap_kinds`,
  `gap_required`, `gap_impacts`, `gap_impact_kinds`, `gap_harvests`,
  `gap_natures`;
- `estate`, `third_party` and `flows`: the `estate`, `falcon_dns` and `flows`
  plug-ins' own summaries (`{}`, or the empty join for `flows`, when the
  plug-in did not run);
- `lifecycle_warnings`: the rows the lifecycle tables did not match;
- `lifecycle` and `pq_readiness`, as re-judged, and `disposition_integrity`,
  re-judged when a profile was given.

### `labels`

| Key | Holds |
|---|---|
| `verdicts` | The verdict scale, worst first: `weak`, `acceptable`, `strong`, `pqc`, `unknown`, `n/a` |
| `tracks` | Each disposition track and its reader's name, in display order: the profile's ladder, then the fixed tracks |
| `basis_decided` | The disposition basis that marks an organisation's own decision |
| `sources` | Each collector's `source` and the name a reader sees for it |
| `end_conditions` | What ends an acceptance: `until_template` (with `{until}`), `until_note`, `open_text`, `open_note`, `acceptance_tracks` |
| `same_fact` | The note that joins a standards finding on a row to its conformance-table row |
| `gaps` | A coverage gap's labels: `kinds`, `impacts` and `natures` (each value `[label, description]`), and `impact_unwritten` and `nature_unstated` (`kind`, `text`) |

### `markdown`

Each entry is a path from the top of the view, as an array of strings: `[]`
stands for any list index and `*` for any object key. A string at one of these
paths may carry Markdown (emphasis, code spans, links, lists); every other
string is plain text, such as an identifier, a command or a class name, and is
shown as it is. For example `["rows", "[]", "notes"]` and
`["evidence", "fixes", "*", "why"]`.

## Versions

`version` rises when a field is removed or renamed or its meaning changes. A
field added does not raise it, so a reader should ignore keys it does not
know. Every change to the format is recorded in `CHANGELOG.md`; while
takestock's version starts with 0, a minor release may change the format, and
its entry says how.

## A synthetic example

Trimmed: one row, and the larger objects shortened to their opening keys.

```json
{
 "format": "takestock-report-view",
 "version": 1,
 "observation": {
  "timestamp": "2030-02-01T0405Z",
  "org": "Example Widgets Ltd",
  "tool": "takestock 0.1.0",
  "target": "targets/example-widgets.yaml",
  "degraded": false,
  "active_scan": false,
  "failed_collectors": [],
  "dispositions_digest": "sha256:0a1b2c3d4e5f",
  "complete": true,
  "disposition_set": {"state": "as-observed", "observed": "sha256:0a1b2c3d4e5f",
                      "rendered": "sha256:0a1b2c3d4e5f",
                      "rendered_at": "2030-02-01T0500Z", "headline": "", "note": ""}
 },
 "rows": [
  {"name": "www.example.com:443", "data_state": "in-transit", "protocol": "tls",
   "host": "www.example.com", "port": "443", "source": "tls_scan",
   "verdict": "acceptable", "flags": [], "extra": {}}
 ],
 "summary": {"total_assets": 1, "by_verdict": {"acceptable": 1}, "gaps": [],
             "flows": {"channels": [], "by_asset": {}}},
 "diff": null,
 "stages": {"executive": {}, "architect": {}, "engineer": {}},
 "evidence": {"rows": [{"k": "probe", "cmd": [], "raw": [], "fix": "", "fl": null}]},
 "labels": {"verdicts": ["weak", "acceptable", "strong", "pqc", "unknown", "n/a"]},
 "markdown": [["rows", "[]", "notes"]]
}
```
