"""The ``takestock`` command.

Each subcommand is a thin layer over a module that can also be used from
Python: ``observe`` over :mod:`takestock.observe`, ``rerun`` over
:mod:`takestock.rerun`, ``cmdb`` over
:mod:`takestock.cmdb`, ``requirements`` over :mod:`takestock.requirements`,
``comply`` over the standards registered in :mod:`takestock.comply`, and
``ipam`` over :mod:`takestock.ipam` where that module is installed,
``mailpath`` over :mod:`takestock.mailpath.run`, ``diff`` over
:mod:`takestock.diff`, ``view`` over :mod:`takestock.report_view`, ``census`` over
:mod:`takestock.software_census`, ``vulnerabilities`` over
:mod:`takestock.software_vulnerabilities` and ``scan-coverage`` over
:mod:`takestock.scan_coverage`.
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from importlib import import_module
from pathlib import Path

from . import __version__, carry, comply, config, diff, rerun, software_census
from .exits import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, guarded
from .observe import ObserveRefused, Options, observe
from .util import fresh_file, in_observation

EXIT_CODES = f"""\
exit codes:
  {EXIT_CLEAN}  clean: the command did its work and found nothing adverse
  {EXIT_FINDINGS}  findings present: observe (or rerun) found a weak verdict or work for an
     out-of-cycle rung; comply found an unmet MUST requirement;
     requirements derived at least one requirement; diff found a change for the
     worse; scan-coverage found something no scan list reads
  {EXIT_ERROR}  error: bad arguments, an unreadable input, a refused scan, carry or rerun, or an
     observation that could not judge because a collector failed (the
     observation is still written, and summary.json lists the failures); diff
     found a collector that lost coverage, so it cannot judge what changed
"""

DESCRIPTION = ("Take stock of an IT estate: a cryptographic bill of materials, a draft "
               "configuration register, an IP address plan, standards conformance notes "
               "and requirements derived from the findings.")


class _Formatter(argparse.RawDescriptionHelpFormatter):
    """Keeps the exit-code table's layout."""


def _common() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--workspace", metavar="DIR",
                        help="the workspace holding targets/, observations/, inbox/ and "
                             "data/ (default: $TAKESTOCK_HOME, else the current directory)")
    return common


def build_parser() -> argparse.ArgumentParser:
    """The argument parser for every subcommand."""
    common = _common()
    parser = argparse.ArgumentParser(prog="takestock", description=textwrap.fill(DESCRIPTION, 78),
                                     epilog=EXIT_CODES, formatter_class=_Formatter)
    parser.add_argument("--version", action="version", version=f"takestock {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser(
        "observe", parents=[common], formatter_class=_Formatter, epilog=EXIT_CODES,
        help="collect evidence and write an observation",
        description=textwrap.fill(
            "Run the collectors for one target profile and write observations/<UTC stamp>/ "
            "(assets.json, summary.json, bom.cdx.json and raw/). Passive collectors read "
            "public sources; active probes run only with --scan and the profile's "
            "authorisation record; ingest collectors read supplied exports. With "
            "--carry-scan the active probes do not run: the rows an earlier --scan "
            "observation measured are carried in, each keeping the date it was measured.",
            78))
    p.add_argument("target", help="a target profile: a path, or a name under targets/")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--scan", action="store_true",
                      help="also run the active probes (needs `authorisation:` in the profile)")
    mode.add_argument("--offline", action="store_true",
                      help="send nothing over the network: read supplied exports only")
    mode.add_argument("--carry-scan", metavar="OBSERVATION",
                      help="instead of probing, carry the active-probe rows (and their raw "
                           "transcripts) of an earlier --scan observation of this target: a "
                           "stamp under observations/, or a path. Each row keeps the date it "
                           "was measured; passive and ingest collectors run afresh. Carried "
                           "rows graded cleartext-served are re-checked with one plain-HTTP "
                           "request each, which needs the authorisation record. Refused past "
                           "--carry-max-age days")
    p.add_argument("--inbox", metavar="DIR",
                   help="read supplied exports from DIR (default: $TAKESTOCK_INBOX, "
                        "else <workspace>/inbox)")
    p.add_argument("--carry-max-age", metavar="DAYS", type=int,
                   default=carry.CARRY_MAX_AGE_DAYS,
                   help="the oldest an observation may be, in days, and still be carried "
                        f"(default: {carry.CARRY_MAX_AGE_DAYS})")
    p.add_argument("--refresh-ct", action="store_true",
                   help="ask the certificate-transparency service again rather than reuse "
                        "a recent answer from an earlier observation")

    p = sub.add_parser(
        "rerun", parents=[common], formatter_class=_Formatter, epilog=EXIT_CODES,
        help="derive an observation from an earlier one, reading named plug-ins again",
        description=textwrap.fill(
            "Write a new observation that holds every row, gap and raw file of an earlier "
            "observation of this target, except the named plug-ins' rows, which are read "
            "again from their inputs. Only those plug-ins, and the annotations that label "
            "their rows, run: nothing is looked up or probed. Carried rows are written "
            "exactly as they were stored; what grading them again would change is "
            "counted, not applied. summary.json records the observation it was derived "
            "from under `rerun`.", 78))
    p.add_argument("target", help="a target profile: a path, or a name under targets/")
    p.add_argument("--from", dest="base", metavar="OBSERVATION", required=True,
                   help="the earlier observation: a stamp under observations/, or a path")
    p.add_argument("--plugin", dest="plugins", metavar="NAME", action="append", default=[],
                   help="a plug-in to read again, as the profile's `plugins:` list names it "
                        "(repeat for several)")
    p.add_argument("--inbox", metavar="DIR",
                   help="read supplied exports from DIR (default: $TAKESTOCK_INBOX, "
                        "else <workspace>/inbox)")

    p = sub.add_parser("cmdb", parents=[common], help="build the draft configuration register",
                       description="Build the draft configuration register from one "
                                   "observation, as JSON, CSV per class and a workbook.")
    p.add_argument("observation", type=Path, help="an observation directory")
    p.add_argument("out", type=Path, nargs="?", help="where to write (default: <observation>/cmdb)")
    p.add_argument("--keys", type=Path, help="an earlier build's keys.jsonl, so items keep their keys")
    p.add_argument("--ip-plan", type=Path,
                   help="an IP address plan's JSON (from takestock ipam); each machine it names "
                        "at an address becomes an item. Off unless given")
    p.add_argument("--target", metavar="PROFILE",
                   help="a target profile (a path, or a name under targets/) whose cmdb:, "
                        "organisation and branding: blocks set the register's title, "
                        "schema overlay, reading notes, workbook style and Jira Assets import")

    p = sub.add_parser("ipam", parents=[common], help="build an IP address plan",
                       description="Build an IP address plan from a <stem>.ipam.yaml file.")
    p.add_argument("plan", help="the plan file, <stem>.ipam.yaml")
    p.add_argument("out", help="directory to write the plan's JSON, CSV and HTML into")
    p.add_argument("--exports", metavar="DIR",
                   help="directory the plan's source paths are relative to "
                        "(default: the workspace inbox)")
    p.add_argument("--lookup-asn", action="store_true",
                   help="first look up the plan's public addresses with the internet "
                        "registries (sends them over the network)")

    standards = "\n".join("  " + line for line in comply.listing().splitlines())
    p = sub.add_parser(
        "comply", parents=[common], formatter_class=_Formatter, epilog=EXIT_CODES,
        help="read an observation against a standard",
        usage="takestock comply [-h] [--workspace DIR] [--format {html,text}] [--out FILE]\n"
              "                        <standard> <observation> <target>\n"
              "       takestock comply --list",
        description=textwrap.fill(
            "Read one observation against one standard and report every requirement as "
            "met, not met or not measured: as a self-contained HTML note written to a "
            "file (the default), or with --format text as plain text on the terminal.", 78)
        + f"\n\nstandards:\n{standards}")
    p.add_argument("standard", nargs="?", metavar="<standard>",
                   help="the standard's id (see --list)")
    p.add_argument("observation", type=Path, nargs="?", metavar="<observation>",
                   help="an observation directory")
    p.add_argument("target", nargs="?", metavar="<target>",
                   help="the target profile the observation was taken for")
    p.add_argument("--format", choices=("html", "text"), default="html",
                   help="html writes the note and prints its path; text prints the "
                        "report (default: html)")
    p.add_argument("--out", type=Path, metavar="FILE",
                   help="write to FILE (default: html writes the standard's note file "
                        "inside the observation directory, e.g. sge-note.html; text "
                        "prints to the terminal)")
    p.add_argument("--list", action="store_true", help="list the standards and exit")

    p = sub.add_parser("requirements", parents=[common],
                       help="derive requirements from an observation's findings",
                       description="Derive requirements from one observation's findings "
                                   "and gaps, as Markdown, a workbook and JSON.")
    p.add_argument("observation", type=Path, help="an observation directory")
    p.add_argument("out", type=Path, nargs="?",
                   help="where to write (default: <observation>/requirements)")
    p.add_argument("--catalogue", type=Path, help="a requirements catalogue to use instead")

    p = sub.add_parser(
        "mailpath", help="map an organisation's mail paths",
        description="Map how mail moves for an organisation's domains: the routes messages "
                    "took (from header files), who sends as each domain (DMARC aggregate "
                    "reports, saved or fetched from Cloudflare), the platform's volumes "
                    "(an Exchange Online message trace export) and what each domain "
                    "publishes. Writes mailpath.json and mailpath.html.")
    p.add_argument("--organisation", required=True, help="the organisation's name, for the page")
    p.add_argument("--domain", action="append", default=[], required=True, dest="domains",
                   help="a domain to map (repeat)")
    p.add_argument("--owned", action="append", default=[],
                   help="a further domain that counts as the organisation's own (repeat)")
    p.add_argument("--headers", action="append", default=[], type=Path, dest="header_paths",
                   help="a file or directory of message headers (repeat)")
    p.add_argument("--dmarc", action="append", default=[], type=Path, dest="dmarc_paths",
                   help="a DMARC aggregate report, a directory of them, or saved Cloudflare "
                        "rows as .json (repeat)")
    p.add_argument("--cloudflare-zone", action="append", default=[], metavar="DOMAIN=ZONE_ID",
                   help="fetch DMARC rows for this zone from Cloudflare (repeat)")
    p.add_argument("--cloudflare-keychain", default="", metavar="ITEM",
                   help="keychain item holding the Cloudflare token (else $CLOUDFLARE_API_TOKEN)")
    p.add_argument("--trace", action="append", default=[], type=Path, dest="trace_paths",
                   help="an Exchange Online message trace CSV (repeat)")
    p.add_argument("--systems", action="append", default=[], type=Path, dest="overlays",
                   help="a mail-systems overlay naming the organisation's own hosts (repeat)")
    p.add_argument("--cloudflare-email", action="store_true",
                   help="also fetch Cloudflare Email Routing and Sending for the --cloudflare-zone zones")
    p.add_argument("--platform-log", action="append", default=[], type=Path, dest="platform_logs",
                   help="a JSON file of platform-log rows (docs/MAILPATH.md, Platform logs) (repeat)")
    p.add_argument("--m365-bundle", action="append", default=[], type=Path, dest="m365_bundles",
                   help="a Microsoft 365 mail-flow export folder or zip (repeat)")
    p.add_argument("--google-dir", action="append", default=[], type=Path, dest="google_dirs",
                   help="a Google Workspace pull's output folder (repeat)")
    p.add_argument("--ondmarc-archive", action="append", default=[], type=Path, dest="ondmarc_archives",
                   help="a saved Red Sift OnDMARC fetch (repeat)")
    p.add_argument("--ondmarc-domain", action="append", default=[], dest="ondmarc_domains",
                   help="fetch this domain from Red Sift OnDMARC (repeat)")
    p.add_argument("--ondmarc-region", default="", help="the OnDMARC account's region")
    p.add_argument("--ondmarc-keychain", default="", metavar="ITEM",
                   help="keychain item holding the OnDMARC API key (else $ONDMARC_API_KEY)")
    p.add_argument("--since", default="", help="start date for live fetches (YYYY-MM-DD)")
    p.add_argument("--until", default="", help="end date for live fetches (YYYY-MM-DD)")
    p.add_argument("--probe", action="store_true",
                   help="probe each MX host's STARTTLS (makes network connections)")
    p.add_argument("--out", type=Path, required=True, help="output directory")

    p = sub.add_parser(
        "diff", formatter_class=_Formatter, epilog=EXIT_CODES,
        help="compare two observations",
        description=textwrap.fill(
            "Compare two observations of one target through their bom.cdx.json: what was "
            "added, what was removed, and what kind of change each other change was. "
            "Prints the comparison and writes it as changes.md in the later observation. "
            "A collector that produced assets in the earlier observation and, in the "
            "later one, produced none or failed is named first, and the assets it no "
            "longer reports are listed apart from the removals.", 78))
    p.add_argument("before", type=Path, help="the earlier observation directory")
    p.add_argument("after", type=Path, help="the later observation directory")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown",
                   help="print the comparison as Markdown, or as JSON with its regressions "
                        "(default: markdown)")
    write = p.add_mutually_exclusive_group()
    write.add_argument("--no-write", action="store_true",
                       help=f"do not write {diff.CHANGES_FILE}")
    write.add_argument("--force", action="store_true",
                       help=f"replace an existing {diff.CHANGES_FILE} whose content differs")

    p = sub.add_parser(
        "view", parents=[common], help="write an observation's report view",
        description=textwrap.fill(
            "Judge one observation again under the readings in force (the port table, "
            "the baseline, the disposition overlay, the channel map) and write it, with "
            "its staged report, evidence and vocabularies, as one JSON document a page can "
            "be built from (docs/REPORT-VIEW.md). The observation itself is not changed, "
            "and paths under the inbox, the workspace and the home directory are "
            "written relative to them.", 78))
    p.add_argument("observation", type=Path, help="the observation directory")
    p.add_argument("--target", required=True,
                   help="the target profile the observation was taken under (a name or a path)")
    p.add_argument("--out", type=Path,
                   help="the file to write (default: report-view.json in the observation)")
    p.add_argument("--previous", type=Path,
                   help="an earlier observation of the same target to compare against")
    p.add_argument("--inbox", metavar="DIR",
                   help="read supplied exports (the information-sharing register) from DIR")

    p = sub.add_parser(
        "census", parents=[common], help="take a census of the software the exports name",
        description=textwrap.fill(
            "Read the exports a <stem>.software-census.yaml manifest names and write, "
            "beside it, every product and version by the export that named it, each "
            "graded against its vendor's lifecycle, and what could not be read "
            "(docs/SOFTWARE-CENSUS.md). The software_support reader takes the files.", 78))
    p.add_argument("manifest", type=Path, help="the manifest, <stem>.software-census.yaml")
    p.add_argument("--grade-only", action="store_true",
                   help="grade the census already written again, without reading the exports")

    p = sub.add_parser(
        "vulnerabilities", parents=[common],
        help="join a vulnerability export to the catalogue of exploited ones",
        description=textwrap.fill(
            "Read the vulnerability export a census manifest names, join it by "
            "identifier to an extract of CISA's Known Exploited Vulnerabilities "
            "catalogue, and write what is open per product and version and one row per "
            "catalogued defect (docs/SOFTWARE-CENSUS.md). Nothing is fetched.", 78))
    p.add_argument("manifest", type=Path, help="the manifest, <stem>.software-census.yaml")
    p.add_argument("--catalogue", type=Path, metavar="FILE",
                   help="a downloaded copy of the catalogue, to make the extract from first")
    p.add_argument("--downloaded", default="", metavar="DATE",
                   help="the day that copy was downloaded (YYYY-MM-DD); needed with --catalogue")

    p = sub.add_parser(
        "scan-coverage", parents=[common], formatter_class=_Formatter, epilog=EXIT_CODES,
        help="list what the register knows about and no scan list reads",
        description=textwrap.fill(
            "Compare a configuration register's DNS names, and the profile's suppliers, "
            "with the profile's scan_targets lists, and list each one that no list reads "
            "and scan_coverage: exempt: gives no reason for. Nothing is probed.", 78))
    p.add_argument("register", type=Path, help="the register's cmdb.json, from takestock cmdb")
    p.add_argument("target", help="a target profile: a path, or a name under targets/")

    sub.add_parser("version", help="print the version")
    return parser


def _observe(args: argparse.Namespace) -> int:
    if args.inbox:
        config.set_inbox(args.inbox)
    target = config.load_target(args.target)
    options = Options(scan=args.scan, offline=args.offline, refresh_ct=args.refresh_ct,
                      carry_scan=args.carry_scan, carry_max_age_days=args.carry_max_age)
    try:
        result = observe(target, options)
    except ObserveRefused as exc:
        print(f"takestock: REFUSED, nothing written or contacted: {exc}", file=sys.stderr)
        return EXIT_ERROR
    s = result.summary
    print(config.display_path(result.observation))
    print(f"{s['total_assets']} assets; verdicts {s['by_verdict']}; "
          f"{len(s['gaps'])} coverage gap(s); {len(result.findings)} finding(s)")
    if result.failures:
        print(f"takestock: {len(result.failures)} collector failure(s); this observation "
              "could not judge everything it was asked to:", file=sys.stderr)
        for f in result.failures:
            print(f"  · {f}", file=sys.stderr)
    return result.exit_code


def _rerun(args: argparse.Namespace) -> int:
    if args.inbox:
        config.set_inbox(args.inbox)
    target = config.load_target(args.target)
    try:
        result = rerun.rerun(target, args.base, rerun.Options(
            plugins=tuple(args.plugins),
            announce=lambda line: print(line, file=sys.stderr, flush=True)))
    except rerun.RerunRefused as exc:
        print(f"takestock: REFUSED, nothing written: {exc}", file=sys.stderr)
        return EXIT_ERROR
    s = result.summary
    record = s[rerun.SUMMARY_KEY]
    print(config.display_path(result.observation))
    print(f"{s['total_assets']} assets ({record['rows_carried']} carried from "
          f"{record['from_observation']}); verdicts {s['by_verdict']}; "
          f"{len(s['gaps'])} coverage gap(s); {len(result.findings)} finding(s)")
    differ = record["carried_rows_graded_differently"]["rows"]
    if differ:
        print(f"takestock: grading again would store {differ} carried row(s) differently; "
              f"they are kept as stored (summary.json `{rerun.SUMMARY_KEY}`)", file=sys.stderr)
    return result.exit_code


def _cmdb(args: argparse.Namespace) -> int:
    from . import cmdb
    out = args.out or in_observation(args.observation, "cmdb")
    _register, paths = cmdb.build_and_write(args.observation, out,
                                            keys=args.keys, ip_plan=args.ip_plan,
                                            target=args.target)
    for path in paths:
        print(path)
    return EXIT_CLEAN


def _ipam(args: argparse.Namespace) -> int:
    try:
        ipam = import_module(f"{__package__}.ipam")
    except ImportError:
        print("takestock: the ipam module is not installed in this build", file=sys.stderr)
        return EXIT_ERROR
    argv = [args.plan, args.out] + (["--exports", args.exports] if args.exports else [])
    if args.lookup_asn:
        argv.append("--lookup-asn")
    return int(ipam.main(argv))


def _comply(args: argparse.Namespace) -> int:
    if args.list:
        print(comply.listing())
        return EXIT_CLEAN
    if args.standard is None:
        raise ValueError("name a standard (takestock comply --list shows them)")
    comply.get(args.standard)      # an unknown id is refused before any input is read
    if args.observation is None or args.target is None:
        raise ValueError("name the observation directory and the target profile: "
                         f"takestock comply {args.standard} <observation> <target>")
    rendered, written, unmet = comply.run(args.standard, args.observation, args.target,
                                          fmt=args.format, out=args.out)
    print(written if written is not None else rendered)
    return EXIT_FINDINGS if unmet else EXIT_CLEAN


def _requirements(args: argparse.Namespace) -> int:
    from . import requirements
    assets, gaps = requirements.load_observation(args.observation)
    reqs = requirements.derive(assets, requirements.load_catalogue(args.catalogue), gaps)
    paths = requirements.write_outputs(reqs, args.out or in_observation(args.observation, "requirements"),
                                       source=args.observation.resolve().name)
    for p in paths.values():
        print(p)
    print(f"{len(reqs)} requirement(s) derived")
    return EXIT_FINDINGS if reqs else EXIT_CLEAN


def _mailpath(args: argparse.Namespace) -> int:
    from .mailpath import run as mp
    zones = {}
    for z in args.cloudflare_zone:
        domain, sep, zone = z.partition("=")
        if not sep or not zone:
            raise ValueError(f"--cloudflare-zone takes DOMAIN=ZONE_ID, not {z!r}")
        zones[domain.lower()] = zone
    inp = mp.Inputs(organisation=args.organisation, domains=[d.lower() for d in args.domains],
                    owned=args.owned, header_paths=args.header_paths, dmarc_paths=args.dmarc_paths,
                    cloudflare_zones=zones, cloudflare_keychain=args.cloudflare_keychain,
                    trace_paths=args.trace_paths, overlays=args.overlays, probe=args.probe,
                    out=args.out, platform_logs=args.platform_logs,
                    cloudflare_email=args.cloudflare_email, m365_bundles=args.m365_bundles,
                    google_dirs=args.google_dirs, ondmarc_archives=args.ondmarc_archives,
                    ondmarc_domains=args.ondmarc_domains, ondmarc_region=args.ondmarc_region,
                    ondmarc_keychain=args.ondmarc_keychain, since=args.since, until=args.until)
    result = mp.run(inp)
    for path in mp.write(result, args.out):
        print(path)
    ev = result["evidence"]
    print(f"{len(result['flows'])} flow(s) from {ev['headers']['messages_in_scope']} message(s); "
          f"{ev['dmarc']['messages']} message(s) in DMARC reports; "
          f"{ev['trace']['messages']} in the trace; {ev['platform']['messages']} in platform logs")
    return EXIT_CLEAN


def _diff(args: argparse.Namespace) -> int:
    d = diff.diff_observations(args.before, args.after)
    regs = diff.regressions(d)
    md = diff.render_markdown(d)
    if args.format == "json":
        print(json.dumps({**d, "regressions": regs}, indent=2))
    else:
        print(md, end="")
    out = args.after / diff.CHANGES_FILE
    if args.no_write:
        print(f"takestock: --no-write: {config.display_path(out)} not written", file=sys.stderr)
    elif out.exists() and out.read_text(encoding="utf-8") != md and not args.force:
        print(f"takestock: {config.display_path(out)} exists with different content; not "
              "replaced (--force replaces it, --no-write skips it)", file=sys.stderr)
    else:
        # The after-observation may have come from someone else: a link left at
        # the name is replaced, never written through.
        fresh_file(in_observation(args.after, diff.CHANGES_FILE)).write_text(md, encoding="utf-8")
        print(f"takestock: wrote {config.display_path(out)}", file=sys.stderr)
    if d["coverage_lost"]:
        print(f"takestock: {len(d['coverage_lost'])} collector(s) lost coverage, so their "
              "missing assets may not be gone:", file=sys.stderr)
        for x in d["coverage_lost"]:
            print(f"  · {x['source']}: {x['was']} asset(s) before, {x['now']} now "
                  f"({x['reason']})", file=sys.stderr)
    return diff.exit_code(d, regs)


def _view(args: argparse.Namespace) -> int:
    from . import report_view
    if args.inbox:
        config.set_inbox(args.inbox)
    target = config.load_target(args.target)
    view = report_view.build(args.observation, target, args.previous)
    out = report_view.write(view, args.out or fresh_file(
        in_observation(args.observation, report_view.FILE_NAME)))
    print(config.display_path(out))
    print(f"{len(view['rows'])} asset(s); disposition basis "
          f"{view['observation']['disposition_set']['state']}", file=sys.stderr)
    return EXIT_CLEAN


def _print_result(result: software_census.Result) -> int:
    for path in result.paths:
        print(config.display_path(path))
    print(result.counted)
    lost = 0
    for said in result.said:
        for what, text in said.lines:
            lost += what == "gap"
            print(f"{'coverage gap' if what == 'gap' else what}: {said.source}: {text}",
                  file=sys.stderr)
    if lost:
        print(f"takestock: {lost} coverage gap(s)", file=sys.stderr)
    return EXIT_CLEAN


def _census(args: argparse.Namespace) -> int:
    return _print_result(software_census.run(args.manifest, grade_only=args.grade_only))


def _vulnerabilities(args: argparse.Namespace) -> int:
    from . import software_vulnerabilities
    if bool(args.catalogue) != bool(args.downloaded):
        raise ValueError("--catalogue and --downloaded are given together or not at all")
    return _print_result(software_vulnerabilities.run(
        args.manifest, catalogue=args.catalogue, downloaded=args.downloaded))


def _scan_coverage(args: argparse.Namespace) -> int:
    from . import scan_coverage
    found = scan_coverage.check(scan_coverage.load_items(args.register),
                                config.load_target(args.target))
    for u in found.unread:
        print(f"{u.kind}: {u.name}: {u.why}")
    for name in found.idle:
        print(f"takestock: the exemption for {name} matches nothing checked", file=sys.stderr)
    print(f"{len(found.unread)} of {found.checked} names and suppliers are in no scan list and "
          "not exempted")
    return EXIT_FINDINGS if found.unread else EXIT_CLEAN


_COMMANDS = {
    "observe": _observe,
    "rerun": _rerun,
    "cmdb": _cmdb,
    "ipam": _ipam,
    "comply": _comply,
    "requirements": _requirements,
    "mailpath": _mailpath,
    "diff": _diff,
    "view": _view,
    "census": _census,
    "vulnerabilities": _vulnerabilities,
    "scan-coverage": _scan_coverage,
}


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return its exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        return EXIT_CLEAN if exc.code in (0, None) else EXIT_ERROR
    if args.command is None:
        parser.print_help()
        return EXIT_ERROR
    if args.command == "version":
        print(f"takestock {__version__}")
        return EXIT_CLEAN
    if getattr(args, "workspace", None):
        config.set_workspace(args.workspace)
    return guarded(f"takestock {args.command}", _COMMANDS[args.command], args)
