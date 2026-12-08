# 2026-12-08: PRTG rows by device and endpoint, and a reading that is missing

**What changed.**

- `prtg_sensors` names a device at an IP address by the name PRTG holds, with
  the address in `ip`, when that name means one device. Otherwise the address
  names the row.
- Sensors of one kind on one endpoint are one row. `extra.sensor_readings`
  keeps each of them, and `prtg-readings-differ` marks a row whose sensors do
  not agree.
- The configuration register no longer treats a source that could not grade
  something as disagreeing with one that did. The schema's new `no_reading`
  field lists the codes, for `encryption_verdict` and
  `post_quantum_signature`.

**Decided.**

- A name on two addresses, or one of two names on an address, names neither:
  the same rule `identity.names_by_address` follows.
- A port written in a sensor's name keeps two services apart and is not
  recorded as the port, since anyone can edit a name.
- A row whose sensors disagree takes the weak reading, or the certificate that
  expires first, and gives every reading in its notes.
- A device kept only to copy sensors from is not told apart. PRTG's device
  templates are files, and no table column marks a device as one.

**Checked.** The table's columns, the two sensors' settings and what a device
template holds, against the vendor's manual. The tests use invented devices
and readings, and were seen to fail before the code changed.

**Left.** `disk_encryption_state` also takes `unknown`, and has no
`no_reading` yet, so there it still contests a grade. So do two absences whose
notes differ.
