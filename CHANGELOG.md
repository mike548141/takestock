# Changelog

Every change a user of takestock would notice is recorded here. The format
follows *Keep a Changelog*, and the version numbers follow *Semantic
Versioning*: while the version starts with 0, a minor release may change the
command line or a file format, and its entry says how.

## [Unreleased]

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
