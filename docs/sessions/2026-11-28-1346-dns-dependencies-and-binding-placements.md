# 2026-11-28 — DNS dependencies, and binding placements for the bundled readers

**Done.** Two changes landed on `main`, each through the commit hooks:

- **`falcon_dns`**, a library reader for a CrowdStrike Falcon LogScale
  export of DNS names with lookup counts (its query is in
  `docs/COLLECTORS.md`). It sets aside names under the profile's own
  domains, then puts each remaining external name to an organisation by the
  vendor table, and writes:
  - one row per dependency, declared or undeclared;
  - one per declared supplier never looked up;
  - one for the organisations filed only under a category that does not
    count as a dependency;
  - one per unattributed domain above a share of the lookups;
  - a scope row with every count.

  Each dependency carries the declaration's `pq_roadmap:` or the supplier's
  published position from `pqc_positions`. With neither, it is flagged
  `pq-roadmap-unrecorded`. A position past its re-check date is shown,
  marked stale, and listed in a gap. `attribution(target, settings)` gives
  other modules the same tables.
- **`binding` places what the bundled readers emit.** The tables did not
  name many of the states and protocols the library's own readers write,
  so those readers' weak findings counted as unknown unless a caller
  registered a placement. The tables now place them as hardware or
  software. A few are left unplaced with a reason (`fde`,
  `disk-encryption`, `wifi`, `tcp`, `udp`, `vulnerability`). A
  vulnerability row that names its product counts as software whatever
  state it is filed under (`PRODUCT_DEFECT_PROTOCOLS`).
  `tests/test_binding_coverage.py` fails when a value the source or the
  readers' tables can emit is neither placed nor given a reason.

**Checked.** `make check` passed after each change, and each new behaviour
has a test on invented organisations under the reserved example domains.
A second reviewer read each change for meaning before it was committed.
The first reads asked for:
- clearer comments;
- sentences that claimed no more than the code does;
- a test for the vulnerability rule.
All three were fixed before the commit.

**Left.**

- `obsarchive` cannot store a file shared by several archives once.
  - Its shape check, `archive_matches` and `extract` have no idea of a
    member held in another archive, and there is no `repack`.
  - A registered light file makes every reader call re-read the
    manifest once per archive, which is slow on a large manifest.
  - `register_light_file` takes a plain name only, not a prefix.
- Some reader sentences still name the tool or its internals where a
  neutral wording would serve any user:
  - the HTTP-requests note says the tool reads a request as sent
    unencrypted;
  - the directory-change reader's next step names its own constant;
  - several sentences say "this run" or "the target profile" where "this
    observation" or "the declared estate" would read better;
  - a few show a `settings:` key in reader text;
  - the Data dictionary says "takestock does not derive it", where
    "the build" would do.
