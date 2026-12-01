"""takestock mailpath: a route through a system no longer in use reads as history.

A catalogue entry may say a system was last used on a day (``in_use_until``)
and which system took over (``replaced_by``). Each route through it is judged
against its own last date: on or before that day it is history, after it the
declaration and the reading disagree, and with no date it cannot be judged.

The header fixtures are hand-written shapes of Received lines, as in
``test_mailpath.py``. Every name is under a reserved name, every address is
from a documentation range, and every date is invented.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from takestock.mailpath import paths, report, run, systems

OVERLAY = """systems:
  - name: Example relay
    kind: relay
    host_suffixes: [relay.example.test]
    addresses: [192.0.2.0/28]
    in_use_until: 2030-03-14
    replaced_by: Example gateway
  - name: Example gateway
    kind: gateway
    host_suffixes: [gw.example.net]
"""

# Sent through the organisation's relay, then the gateway, before the change.
OLD = """# labels INBOX
Received: from out1.gw.example.net (out1.gw.example.net. [198.51.100.7]) by mx.example.org
    with ESMTPS id a1 (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256); Sun, 10 Mar 2030 01:02:03 +0000
Received: from relay.example.test (relay.example.test [192.0.2.5]) by in.gw.example.net
    with ESMTPS id a2 (version=TLS1_2 cipher=X); Sun, 10 Mar 2030 01:02:02 +0000
From: A Person <writer@example.test>
Date: Sun, 10 Mar 2030 01:02:01 +0000
"""

# Sent straight to the gateway, after the change.
NEW = """# labels INBOX
Received: from out1.gw.example.net (out1.gw.example.net. [198.51.100.7]) by mx.example.org
    with ESMTPS id b1 (version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256); Wed, 20 Mar 2030 01:02:03 +0000
Received: from smtp.example.test (smtp.example.test [192.0.2.20]) by in.gw.example.net
    with ESMTPS id b2 (version=TLS1_3 cipher=X); Wed, 20 Mar 2030 01:02:02 +0000
From: A Person <writer@example.test>
Date: Wed, 20 Mar 2030 01:02:01 +0000
"""

#: The overlay lines that declare the relay no longer in use.
UNDATED_LINES = "    in_use_until: 2030-03-14\n    replaced_by: Example gateway\n"

ENDED = {"Example relay": {"in_use_until": "2030-03-14", "replaced_by": "Example gateway"}}


def _write(tmp_path: Path, **messages: str) -> tuple[Path, Path]:
    hdr = tmp_path / "h"
    hdr.mkdir()
    for name, text in messages.items():
        (hdr / f"{name}.headers.txt").write_text(text)
    overlay = tmp_path / "o.yaml"
    overlay.write_text(OVERLAY)
    return hdr, overlay


def _run(tmp_path: Path, **messages: str) -> dict:
    hdr, overlay = _write(tmp_path, **messages)
    inp = run.Inputs(organisation="Example", domains=["example.test"], header_paths=[hdr],
                     overlays=[overlay], out=tmp_path / "out")
    return run.run(inp, now=datetime(2030, 4, 1, tzinfo=UTC), resolve=lambda n, t: [])


def test_the_catalogue_reads_an_end_date_and_a_successor(tmp_path):
    p = tmp_path / "o.yaml"
    p.write_text(OVERLAY)
    cat = systems.load([p])
    assert cat.ended() == ENDED
    p.write_text("systems:\n  - name: X\n    in_use_until: '2030-03-14'\n")
    assert systems.load([p]).ended() == {"X": {"in_use_until": "2030-03-14", "replaced_by": ""}}


@pytest.mark.parametrize("body", [
    "    in_use_until: soon\n",
    "    in_use_until: '2030-02-30'\n",
    "    replaced_by: Y\n",
])
def test_an_unusable_end_date_is_refused(tmp_path, body):
    p = tmp_path / "o.yaml"
    p.write_text("systems:\n  - name: X\n" + body)
    with pytest.raises(ValueError):
        systems.load([p])


def test_a_route_is_judged_by_its_own_last_date():
    assert paths.route_state(["A", "B"], "2030-03-20T01:02:03+00:00", ENDED) == {"status": "current"}
    old = paths.route_state(["Example relay", "B"], "2030-03-10T01:02:03+00:00", ENDED)
    assert old["status"] == paths.HISTORICAL
    assert (old["until"], old["replaced_by"], old["systems"]) == (
        "2030-03-14", ["Example gateway"], ["Example relay"])
    # The end day itself still counts as in use.
    assert paths.route_state(["Example relay"], "2030-03-14T23:59:00", ENDED)["status"] == paths.HISTORICAL
    late = paths.route_state(["Example relay"], "2030-03-15T00:00:01", ENDED)
    assert late["status"] == paths.USED_AFTER_END and late["late"] == ["Example relay"]
    assert paths.route_state(["Example relay"], "", ENDED)["status"] == paths.UNDATED
    # A trace origin carries its address after the name.
    assert paths.route_state(["Example relay (192.0.2.5)"], "2030-03-01", ENDED)["status"] == paths.HISTORICAL
    # A system whose own name ends in brackets is matched whole.
    bracketed = {"Example relay (west)": ENDED["Example relay"]}
    assert paths.route_state(["Example relay (west)"], "2030-03-01", bracketed)["status"] == paths.HISTORICAL


def test_a_route_ends_with_the_first_of_its_systems_to_end():
    ended = {**ENDED, "Example gateway": {"in_use_until": "2030-03-01", "replaced_by": ""}}
    state = paths.route_state(["Example relay", "Example gateway"], "2030-03-10", ended)
    assert state["status"] == paths.USED_AFTER_END and state["until"] == "2030-03-01"
    assert state["late"] == ["Example gateway"]


def test_an_earlier_route_is_shown_as_history_and_left_out_of_the_counts(tmp_path):
    result = _run(tmp_path, old=OLD, new=NEW)
    states = {tuple(f["route"]): f["state"]["status"] for f in result["flows"]}
    assert states == {("Example relay", "Example gateway", "example.org"): paths.HISTORICAL,
                      ("internal host smtp", "Example gateway", "example.org"): paths.CURRENT}
    assert result["ended_systems"] == ENDED
    page = report.render(result)
    assert page.count('class="mp-ended"') == 1
    assert "<h4>No longer in use</h4>" in page
    assert page.index("From example.test, until 14 Mar 2030") > page.index("<h4>No longer in use</h4>")
    assert "in use until 14 Mar 2030, then replaced by Example gateway" in page
    assert "<b>1</b><span>outbound messages measured on 1 route," in page
    assert "and 1 on 1 route no longer in use" in page


def test_mail_after_the_end_date_stays_current_and_says_so(tmp_path):
    late = OLD.replace("Sun, 10 Mar", "Wed, 20 Mar")
    result = _run(tmp_path, late=late)
    (flow,) = result["flows"]
    assert flow["state"]["status"] == paths.USED_AFTER_END
    page = report.render(result)
    assert 'class="mp-ended"' not in page and "No longer in use</h4>" not in page
    assert "used after its end date" in page
    assert "declared in use only until 14 Mar 2030" in page


def test_without_an_end_date_nothing_changes(tmp_path):
    hdr, overlay = _write(tmp_path, old=OLD)
    overlay.write_text(OVERLAY.replace(UNDATED_LINES, ""))
    inp = run.Inputs(organisation="Example", domains=["example.test"], header_paths=[hdr],
                     overlays=[overlay], out=tmp_path / "out")
    result = run.run(inp, now=datetime(2030, 4, 1, tzinfo=UTC), resolve=lambda n, t: [])
    assert [f["state"] for f in result["flows"]] == [{"status": "current"}]
    assert result["ended_systems"] == {}
    assert 'class="mp-ended"' not in report.render(result)


def test_volume_rows_from_a_system_no_longer_in_use_say_so():
    row = {"direction": "outbound", "domain": "example.test", "origin": "Example relay (192.0.2.5)",
           "connector": "to relay", "messages": 3, "recipients": 3, "bytes": 0, "sized": 0,
           "counterparty_domains": 2, "statuses": {}, "tls": {}, "first": "2030-03-01",
           "last": "2030-03-12"}
    row["state"] = paths.route_state([row["origin"]], row["last"], ENDED)
    html = report._trace_table([row])
    assert "Example relay (192.0.2.5) · no longer in use: in use until 14 Mar 2030" in html
    platform = {"source": "example-log", "direction": "outbound", "domain": "example.test",
                "far_system": "Example relay", "connector": "", "messages": 2,
                "messages_with_size": 0, "bytes": 0, "tls": {}, "dmarc": {}, "delivery": {},
                "counterparty_domains": 1, "first": "2030-03-16", "last": "2030-03-18"}
    platform["state"] = paths.route_state([platform["far_system"]], platform["last"], ENDED)
    assert "declared in use until 14 Mar 2030, but recorded to 18 Mar 2030" in report._platform_table(
        [platform])


def test_an_earlier_reading_is_drawn_again_under_a_later_declaration(tmp_path):
    hdr, overlay = _write(tmp_path, old=OLD)
    overlay.write_text(OVERLAY.replace(UNDATED_LINES, ""))
    inp = run.Inputs(organisation="Example", domains=["example.test"], header_paths=[hdr],
                     overlays=[overlay], out=tmp_path / "out")
    earlier = run.run(inp, now=datetime(2030, 4, 1, tzinfo=UTC), resolve=lambda n, t: [])
    earlier["trace"] = [{"direction": "outbound", "domain": "example.test",
                         "origin": "Example relay (192.0.2.5)", "connector": "", "messages": 3,
                         "recipients": 3, "bytes": 0, "sized": 0, "counterparty_domains": 2,
                         "statuses": {}, "tls": {}, "first": "2030-03-01", "last": "2030-03-12"}]
    assert 'class="mp-ended"' not in report.render(earlier)
    page = report.render(earlier, ended=ENDED)
    assert page.count('class="mp-ended"') == 1
    assert "<b>0</b><span>outbound messages measured on a route in use; 1 on 1 route no longer" in page
    assert "Example relay (192.0.2.5) · no longer in use: in use until 14 Mar 2030" in page
