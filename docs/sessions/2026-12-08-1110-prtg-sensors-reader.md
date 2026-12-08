# 2026-12-08: a reader for PRTG's sensor table

The new `prtg_sensors` reader reads the sensor table PRTG Network Monitor's
HTTP API writes.

**What changed.**

- `src/takestock/readers/prtg_sensors.py`: a row for each running SSL Security
  Check and SSL Certificate sensor, and counts of sensors by state, paused
  checks, devices nothing is watching, and devices by how PRTG reaches them.
  It takes XML or CSV, and two optional tables: readings and devices.
- `roles.py` and `remediation.py` know the new rows, `docs/COLLECTORS.md` and
  the changelog describe them, and `tools/guard-allow.txt` lists the vendor's
  documentation site.

**Decided.** PRTG's rating for only strong protocols names no version, so it
is recorded and not graded. Its alarm list and its log are not read: the first
is the sensor table filtered, and no row needs the second.

**Checked.** The columns, status numbers, limits and ratings against the
vendor's manual and knowledge base, whose addresses are in the reader. The
tests use invented devices and readings.

**Left.** CSV headings are read in English only.
