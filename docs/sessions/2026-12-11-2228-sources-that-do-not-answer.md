# 2026-12-12 — sources that do not answer, and one name in two spellings

Three changes, each in `CHANGELOG.md`:

- **`falcon_logon_events` writes its group-change keys in lower snake case**,
  as the other readers' extra keys are.
- **The built-in readers of supplied files, and every collector that asks a
  live source, say what they did not read.** A timeout, an error answer or a
  damaged file is a coverage gap or a collector failure, never "nothing
  there". `docs/COLLECTORS.md` § *When a source does not answer* is the rule
  in one place.
- **The configuration register matches a host, DNS or certificate name in any
  capitals** (RFC 4343). An older ledger loads unchanged, and two keys for one
  name merge into the older.

**Checked.** The whole test suite, ruff, mypy and the guard passed for each
change. The new tests for sources that do not answer fail against the code
before the change.

**Left.**

- `mailpath/dnsposture.py` still reads a lookup that timed out as no record.
  `mailpath` has no form for a gap, so it needs one first.
- Product names and releases that differ only in their capitals are still two
  items in the register. Whether each such pair is one thing is not settled
  by a rule, as it is for a DNS name.
