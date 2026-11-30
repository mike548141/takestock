# 2026-11-30 — The evidence behind each graded row

**Done.** A new library module and four collector names made public, through
the commit hooks:

- **`takestock.evidence`.** Builds, as data, what a report shows beside each
  graded row. `rerun_for` gives the command that re-checks a probed row and
  the files in `raw/` that hold its output, calling the collector's own
  command builder wherever one exists, so the command shown cannot drift from
  the command sent; a collector with no per-row builder gets a sentence
  saying so, and a row read from an export gets nothing. `fix_record` says
  what is known about fixing a listening service's class, in one of four
  states, from the port table and a research document the caller names:
  `load_research` reads the document's `### ` sections (each a switch, what
  breaks and a verdict) and takes two maps from the caller, the sections by
  port and by measured protocol, so no port is guessed from a heading. A
  measured protocol reaches a section only where no port section does and
  the port table does not call the port encrypted or opportunistic.
  `flows_for` lists the recorded flows riding each asset, capped and most
  sensitive first.
  `build` puts it together with the standards and dispensations behind each
  grade; shared text is carried once and named by key. Every sentence comes
  from a `Wording` with plain defaults. `SOURCE_KIND` classes the probing
  collectors, the two collectors that read a supplied export and every
  library reader that writes rows (as exports, by the source the rows carry),
  and the declared-estate reader (derived);
  `with_sources` widens it with a caller's readers. The
  certificate-transparency command names the search service the caller
  passes (`ct_search_api`, the collector's own setting) or a placeholder,
  and `rerun` lets a caller adjust each row's commands.
- **Public command builders.** `hsts.curl_command`,
  `plaintext_scan.nmap_command`, `ssh_audit.nmap_command` and
  `smb_scan.nmap_command`, beside `rdp_scan.nmap_command` and
  `intel_amt.curl_command`; the collectors call the public names and the
  private ones remain as aliases.

**Checked.** `tests/test_evidence.py` (50) on synthetic rows, a synthetic
port table and a synthetic research document: each command that has a
collector's builder against that builder, the others' shape, the IKE sweep's
placeholders, the search service named or not, the export refusal, every
library reader's kind and the two export-reading collectors', the source
kinds widened; the reader (bold markers dropped, lists kept, a table's rows
kept apart, a part-written section left out, no document); all four states,
the protocol route's limits (encrypted and opportunistic ports included),
slots for two protocols on one port and for a listener-only row; flows
capped and ordered; the payload's keys, the raw-file check, the `rerun` hook
and the wording. The collectors' own tests pass with the renamed builders.
The full suite passed before the commit. A second reader read the change for
meaning before it was committed.

**Left.** The DNS record checks (`caa`, `dane`, `dnssec`, `dns_zones`) and
the software inventory collector have no re-run command and are not in
`SOURCE_KIND`, so their rows carry no kind note. The commands written out
here rather than built by a collector (TLS, IKE, the mail TLS pair, the DNS
lookups, ssh-audit) can drift from what the collector sends: an IPv6 address,
for which the TLS collector adds `-6`, is one such case. `spf_senders` also
probes the relays it finds, which its shown command does not cover.
