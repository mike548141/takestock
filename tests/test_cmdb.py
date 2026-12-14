"""The configuration register: schema, assertion model, identity and the build."""

from __future__ import annotations

import copy
import json

import cmdbfake
import pytest

from takestock import cmdb, config

COLLECTOR = cmdb.Actor(kind=cmdb.COLLECTOR, name="Example scanner", artefact="scan.json")


def _say(value, strength=cmdb.MEASURED, valid_at="2030-01-10", basis=cmdb.PROPOSED,
         actor=COLLECTOR, recorded_at="2030-01-15"):
    return cmdb.Assertion(item="CI-000001", attribute="os", value=value,
                          evidence_strength=strength, valid_at=valid_at,
                          recorded_at=recorded_at, actor=actor, basis=basis)


# ── Schema ─────────────────────────────────────────────────────────────────


def test_the_bundled_schema_holds_together():
    schema = cmdb.load_schema()
    assert schema.problems() == []
    assert len(schema.classes) == 30
    assert schema.unassigned_roles() == []


def test_a_schema_file_with_a_repeated_key_is_refused(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / cmdb.SCHEMA_FILE).write_text(
        "schema_version: 1\nclasses: {}\nclasses: {}\n")
    config.set_workspace(tmp_path)
    with pytest.raises(config.DuplicateKeyError, match="'classes' is declared twice"):
        cmdb.raw_schema()


def test_a_broken_schema_is_refused():
    raw = copy.deepcopy(cmdb.raw_schema())
    raw["classes"]["Server"]["attributes"].append("colour")
    raw["classes"]["Site"]["family"] = "Weather"
    raw["relationships"]["part-of"].pop("note")
    raw["attributes"]["name"]["cites"] = ["no-such-document"]
    problems = cmdb.Schema(raw).problems()
    assert any("'colour'" in p for p in problems)
    assert any("'Weather'" in p for p in problems)
    assert any("part-of" in p and "why" in p for p in problems)
    assert any("no-such-document" in p for p in problems)
    with pytest.raises(cmdb.SchemaError):
        cmdb.Schema(raw).check()


def test_the_vocabularies_match_the_code():
    vocab = cmdb.load_schema().vocabularies
    assert tuple(vocab["evidence_strength"]) == cmdb.EVIDENCE_STRENGTH
    assert tuple(vocab["basis"]) == cmdb.BASES
    assert set(cmdb.absence_reasons()) >= {"not-collected", "not-measured", "not-applicable"}


def test_zones_and_locations_are_the_geanz_model_groups():
    schema = cmdb.load_schema()
    assert set(schema.vocabularies["technology_zone"]) == {
        "TAP.00", "TFA.00", "TI.00", "TN.00", "TUD.00"}
    assert set(schema.vocabularies["technology_location"]) == {"TLC.00", "TLO.00"}
    for attribute in ("technology_zone", "technology_location"):
        assert schema.allowed_values(attribute) == frozenset(schema.vocabularies[attribute])
        assert "geanz-technologies-model" in schema.attributes[attribute]["cites"]
    assert schema.allowed_values("os") is None
    for item_class in ("Server", "Network Device", "Endpoint Device", "Host", "Application"):
        assert {"technology_zone", "technology_location"} <= set(
            schema.class_attributes(item_class))
    # A product can run anywhere, so it has a zone and no location.
    assert "technology_zone" in schema.class_attributes("Software Product")
    assert "technology_location" not in schema.class_attributes("Software Product")


def test_a_resource_with_no_machine_beneath_it_has_a_class_and_is_not_a_machine():
    schema = cmdb.load_schema()
    for item_class in ("Container Platform", "Storage", "Platform Service"):
        assert schema.classes[item_class]["family"] == "Platform and Storage"
        assert {"resource_id", "substrate", "provider"} <= set(
            schema.class_attributes(item_class))
    assert schema.allowed_values("substrate") == frozenset(
        {"physical", "virtual-own", "virtual-provider", "provider-run"})
    assert schema.allowed_values("storage_kind") == frozenset(
        {"block", "object", "file", "backup"})
    for item_class in ("Server", "Host", "Virtual Machine"):
        assert "substrate" in schema.class_attributes(item_class)
    assert {"Cloud Region", "Cloud Account"} <= {
        c for c, spec in schema.classes.items() if spec["family"] == "Location"}
    # The provider's identifier is matched after the organisation's own names
    # and before any name a machine reports about itself.
    ranks = {k: v["rank"] for k, v in schema.vocabularies["alias_kind"].items()}
    assert ranks["estate-name"] < ranks["resource-id"] < ranks["hostname"] < ranks["agent-id"]


def test_a_relationship_end_may_name_several_kinds(tmp_path):
    raw = copy.deepcopy(cmdb.raw_schema())
    assert raw["relationships"]["runs-on"]["to"] == ["Hardware", "Platform and Storage"]
    raw["relationships"]["runs-on"]["to"] = ["Hardware", "Weather"]
    problems = cmdb.Schema(raw).problems()
    assert any("runs-on" in p and "'Weather'" in p for p in problems)
    assert not any("runs-on" in p and "'Hardware'" in p for p in problems)
    payload = cmdb.build_register(cmdbfake.write_observation(tmp_path))
    declared = {r["name"]: r for r in payload["schema"]["relationships"]}
    assert declared["runs-on"]["to"] == "Hardware or Platform and Storage"
    assert declared["release-of"]["to"] == "Software Product"


def test_an_attribute_naming_an_undeclared_vocabulary_is_refused():
    raw = copy.deepcopy(cmdb.raw_schema())
    raw["attributes"]["technology_zone"]["vocabulary"] = "no-such-vocabulary"
    assert any("no-such-vocabulary" in p for p in cmdb.Schema(raw).problems())


def _zoned(tmp_path, zone, location="TLO.00"):
    rows = [cmdbfake._row(name="switch", host="core-01.example.test", source="example_netdev",
                          source_name="Example network device export",
                          extra={"host_type": "switch", "technology_zone": zone,
                                 "technology_location": location})]
    return cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))


def test_a_row_can_state_its_technology_zone_and_location(tmp_path):
    register = _zoned(tmp_path, "TN.00")
    zone = _value(register, "core-01.example.test", "technology_zone")
    assert zone.value == "TN.00" and zone.evidence_strength == cmdb.DECLARED
    location = _value(register, "core-01.example.test", "technology_location")
    assert location.value == "TLO.00" and location.evidence_strength == cmdb.DECLARED


def test_a_zone_or_location_outside_its_vocabulary_is_refused(tmp_path):
    with pytest.raises(ValueError, match="'Network'.*TN.00"):
        _zoned(tmp_path, "Network")
    # Cloud is a location, not a zone, and each list accepts only its own codes.
    with pytest.raises(ValueError, match="technology_zone 'TLC.00'"):
        _zoned(tmp_path / "zone", "TLC.00")
    with pytest.raises(ValueError, match="technology_location 'TI.00'"):
        _zoned(tmp_path / "location", "TI.00", location="TI.00")


def test_a_bad_zone_is_refused_even_where_the_item_does_not_carry_it(tmp_path):
    # A DNS Name carries no zone, and a slip on its row is still not dropped silently.
    rows = [cmdbfake._row(name="www", host="www.example.test", data_state="discovery",
                          protocol="dns", source="example_dns", source_name="Example DNS",
                          extra={"technology_zone": "Network"})]
    with pytest.raises(ValueError, match="'Network'"):
        cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))


@pytest.mark.parametrize("attribute, value", [("technology_zone", "Network"),
                                              ("technology_location", "Cloud")])
def test_a_bad_code_is_refused_on_a_row_that_names_no_item(tmp_path, attribute, value):
    # A software row with no host names no machine; its slip is still refused.
    rows = [cmdbfake._row(name="Example TLS library 41.7.3", data_state="software",
                          software="Example TLS library", version="41.7.3",
                          source="example_inventory", source_name="Example inventory",
                          extra={attribute: value})]
    with pytest.raises(ValueError, match=f"{attribute} '{value}'"):
        cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))


def test_every_class_built_from_nothing_says_so_in_the_census(tmp_path):
    register = cmdb.build(cmdbfake.write_observation(tmp_path))
    census = {row["class"]: row for row in register.census()}
    assert census["Contract"]["items"] == 0 and "declared" in census["Contract"]["empty_because"]
    assert census["Virtual Machine"]["items"] == 0
    assert "unmeasured" in census["Virtual Machine"]["empty_because"]
    assert census["Server"]["empty_because"] == ""


# ── Values and assertions ──────────────────────────────────────────────────


def test_an_absence_is_not_a_value_and_its_code_must_exist():
    assert cmdb.is_absent(cmdb.Absence("not-measured"))
    assert not cmdb.is_absent("")
    assert cmdb.Absence("masked").definition
    with pytest.raises(ValueError):
        cmdb.Absence("probably-fine")


def test_an_assertion_refuses_what_the_model_does_not_know():
    with pytest.raises(ValueError):
        _say("Linux", strength="rumoured")
    with pytest.raises(ValueError):
        _say("Linux", basis="assumed")
    with pytest.raises(ValueError):
        _say("Linux", valid_at="15/01/2030")
    with pytest.raises(ValueError):
        cmdb.Actor(kind=cmdb.PERSON, name=" ")


def test_a_retraction_is_a_new_assertion_and_withdraws_its_target():
    first = _say("Linux")
    withdrawn = cmdb.retraction(first, recorded_at="2030-01-20", actor=COLLECTOR,
                                reason="read from the wrong host")
    log = [first, withdrawn]
    assert cmdb.live(log) == []
    assert cmdb.as_of(log, "2030-01-15") == [first]
    with pytest.raises(ValueError):
        cmdb.retraction(first, recorded_at="2030-01-20", actor=COLLECTOR, reason="")


def test_known_by_and_true_by_are_separate_questions():
    late = _say("Linux", valid_at="2030-01-01", recorded_at="2030-02-01")
    assert cmdb.as_of([late], "2030-01-15") == []
    assert cmdb.as_at([late], "2030-01-15") == [late]


def test_stronger_evidence_wins_and_both_are_kept():
    r = cmdb.resolve([_say("Linux", cmdb.DECLARED, "2030-01-14"), _say("BSD")])
    assert r.value == "BSD" and r.contested and not r.tie and len(r.assertions) == 2


def test_the_freshest_wins_within_one_strength():
    r = cmdb.resolve([_say("Linux", valid_at="2030-01-01"), _say("BSD", valid_at="2030-01-12")])
    assert r.value == "BSD" and not r.tie


def test_a_tie_is_flagged_not_hidden():
    r = cmdb.resolve([_say("Linux"), _say("BSD")])
    assert r.contested and r.tie


def test_a_decided_value_beats_every_instrument():
    person = cmdb.Actor(kind=cmdb.PERSON, name="Register owner")
    r = cmdb.resolve([_say("Linux"), _say("BSD", cmdb.DECLARED, actor=person, basis=cmdb.DECIDED)])
    assert r.value == "BSD" and r.basis == cmdb.DECIDED


def test_an_absence_never_beats_a_value_and_agreement_is_not_a_contest():
    r = cmdb.resolve([_say(cmdb.Absence("not-measured")), _say("Linux", cmdb.INFERRED)])
    assert r.value == "Linux"
    assert not cmdb.resolve([_say("Linux"), _say("Linux", valid_at="2030-01-01")]).contested
    nothing = cmdb.resolve([], "os")
    assert cmdb.is_absent(nothing.value) and nothing.value.reason == "not-collected"


def _grade(value, valid_at="2030-01-10"):
    return _say(value, cmdb.INFERRED, valid_at)


def test_a_source_with_no_reading_does_not_contest_or_replace_one_that_has():
    silent = cmdb.load_schema().no_reading("encryption_verdict")
    assert silent == {"unknown"}
    log = [_grade("strong"), _grade("unknown", "2030-01-14")]
    r = cmdb.resolve(log, no_reading=silent)
    assert (r.value, r.valid_at) == ("strong", "2030-01-10")
    assert not r.contested and not r.tie and len(r.assertions) == 2
    # Two grades still contest, with or without a source that has none.
    r = cmdb.resolve([*log, _grade("weak")], no_reading=silent)
    assert r.contested and r.tie and len(r.assertions) == 3
    # With nothing else to say, what the source wrote is published as it is.
    alone = cmdb.resolve([_grade("unknown")], no_reading=silent)
    assert alone.value == "unknown" and not alone.contested
    # A person who decided on it has said something, so it stands and shows the contest.
    decided = _say("unknown", cmdb.DECLARED, basis=cmdb.DECIDED)
    r = cmdb.resolve([_grade("strong"), decided], no_reading=silent)
    assert r.value == "unknown" and r.contested
    # An attribute that declares no such code is compared as before.
    assert cmdb.load_schema().no_reading("os") == frozenset()
    assert cmdb.resolve(log).contested


def test_a_certificate_one_source_cannot_grade_is_not_a_disagreement(tmp_path):
    def row(source, **over):
        return {"name": f"certificate {source}", "data_state": "certificate", "protocol": "tls",
                "host": "web-01.example.test", "source": source, "source_name": source,
                "flags": [], "extra": {}, **over}

    obs = tmp_path / "2030-01-15T0000Z"
    obs.mkdir()
    (obs / "assets.json").write_text(json.dumps([
        row("log", collected_at="2030-01-10", verdict="acceptable", pq_sig="classical"),
        row("watcher", collected_at="2030-01-14", verdict="unknown", pq_sig="gap")]))
    payload = cmdb.build_register(obs)
    (item,) = [i for i in payload["items"] if i["class"] == "Certificate"]
    cells = item["attributes"]
    assert cells["encryption_verdict"]["value"] == "acceptable"
    assert cells["post_quantum_signature"]["value"] == "classical"
    assert not {"encryption_verdict", "post_quantum_signature"} & {
        c["attribute"] for c in payload["conflicts"]}
    # Both statements are still in the facts.
    assert sorted(f["value"] for f in payload["facts"]
                  if f["attribute"] == "encryption_verdict") == ["acceptable", "unknown"]


def test_no_reading_must_be_a_list_of_codes():
    raw = copy.deepcopy(cmdb.raw_schema())
    raw["attributes"]["encryption_verdict"]["no_reading"] = "unknown"
    assert any("no_reading" in p for p in cmdb.Schema(raw).problems())


def test_a_strength_is_capped_at_what_the_attribute_can_carry():
    schema = cmdb.load_schema()
    assert cmdb.capped_strength(schema, "encryption_verdict", cmdb.MEASURED) == cmdb.INFERRED
    assert cmdb.capped_strength(schema, "os", cmdb.REPORTED) == cmdb.REPORTED
    assert cmdb.capped_strength(schema, "hostname", cmdb.MEASURED) == cmdb.MEASURED


# ── Identity ───────────────────────────────────────────────────────────────


def test_a_key_survives_a_rename_and_is_never_reused():
    ledger = cmdb.KeyLedger()
    key = ledger.key_for([("hostname", "web-01.example.test"), ("agent-id", cmdbfake.AGENT)])
    assert ledger.key_for([("hostname", "web-99.example.test"), ("agent-id", cmdbfake.AGENT)]) == key
    assert key.startswith("CI-") and "web" not in key
    assert ledger.mint() != key


def test_a_merge_needs_a_date_and_a_reason_and_the_old_key_redirects():
    ledger = cmdb.KeyLedger()
    a = ledger.key_for([("hostname", "web-01.example.test")])
    b = ledger.key_for([("agent-id", cmdbfake.AGENT)])
    both = [("hostname", "web-01.example.test"), ("agent-id", cmdbfake.AGENT)]
    with pytest.raises(ValueError):
        ledger.key_for(both)
    kept = ledger.key_for(both, merged_at="2030-01-15", reason="one row named both")
    assert kept == a and ledger.redirect(b) == a
    assert ledger.merges == [{"at": "2030-01-15", "reason": "one row named both",
                              "kept": a, "retired": b}]


def test_a_merge_keeps_its_date_and_reason_in_the_ledger_the_next_build_reads():
    ledger = cmdb.KeyLedger()
    names = [("hostname", "web-01.example.test"), ("agent-id", cmdbfake.AGENT), ("serial", "SN-7")]
    keys = [ledger.key_for([n]) for n in names]
    ledger.key_for(names[:2], merged_at="2030-01-15", reason="one row named both")
    again = cmdb.KeyLedger.from_records(json.loads(json.dumps(ledger.records())))
    assert again.merges == ledger.merges and again.records() == ledger.records()
    again.key_for(names[1:], merged_at="2030-02-15", reason="a later row named both")
    third = cmdb.KeyLedger.from_records(again.records())
    assert [(m["at"], m["reason"], m["kept"], m["retired"]) for m in third.merges] == [
        ("2030-01-15", "one row named both", keys[0], keys[1]),
        ("2030-02-15", "a later row named both", keys[0], keys[2])]
    # A ledger written before the two were kept still redirects, and claims neither.
    bare = cmdb.KeyLedger.from_records([{k: v for k, v in r.items() if k not in ("at", "reason")}
                                        for r in third.records()])
    assert bare.merges == [] and bare.redirect(keys[1]) == keys[0]
    assert {"redirect": keys[1], "to": keys[0]} in bare.records()


def test_a_mac_address_is_never_an_identifier():
    with pytest.raises(ValueError, match="never be an identifier"):
        cmdb.KeyLedger().key_for([("mac-address", "00:00:5e:00:53:01")])


def test_keys_outlive_a_rebuild(tmp_path):
    obs = cmdbfake.write_observation(tmp_path)
    first = cmdb.build(obs)
    ledger = cmdb.KeyLedger.from_records(first.ledger.records())
    again = cmdb.build(obs, ledger=ledger)
    labels = {k: i.label for k, i in first.items.items()}
    assert {k: i.label for k, i in again.items.items()} == labels
    assert ledger.mint() not in labels


@pytest.mark.parametrize(("kind", "lower", "upper", "same"), [
    ("hostname", "web-01.example.test", "WEB-01.Example.TEST", True),
    ("estate-name", "www.example.test", "WWW.example.test", True),
    ("estate-name", "certificate:www.example.test", "certificate:WWW.EXAMPLE.TEST", True),
    ("estate-name", "web-01.example.test:443/tcp", "WEB-01.example.test:443/tcp", True),
    ("estate-name", "credential:build-key", "credential:Build-Key", False),
    ("estate-name", "cloud:Example:main:bucket:logs", "cloud:Example:main:bucket:Logs", False),
    ("estate-name", "product:widget", "product:Widget", False),
    ("resource-id", "example/main/aB1", "example/main/ab1", False),
    ("agent-id", "a1b2", "A1B2", False),
    ("serial", "sn-7f", "SN-7F", False),
])
def test_only_host_dns_and_certificate_names_match_in_any_capitals(kind, lower, upper, same):
    ledger = cmdb.KeyLedger()
    key = ledger.key_for([(kind, lower)])
    assert (ledger.key_for([(kind, upper)]) == key) is same
    if same:
        assert [a.identifier for a in ledger.aliases(key)] == [lower, upper]


def _old_record(key, *aliases):
    return {"key": key, "aliases": [{"kind": k, "identifier": i, "source": "example",
                                     "first_seen": "2030-01-01", "last_seen": "2030-01-01"}
                                    for k, i in aliases]}


def test_a_ledger_holding_one_name_twice_keeps_its_keys_and_merges_into_the_older():
    old = [_old_record("CI-000001", ("hostname", "web-01")),
           _old_record("CI-000002", ("hostname", "WEB-01"), ("hostname", "WEB-02")),
           _old_record("CI-000003", ("hostname", "web-02")),
           _old_record("CI-000004", ("hostname", "db-01"))]
    ledger = cmdb.KeyLedger.from_records(old)
    assert ledger.records() == old
    with pytest.raises(ValueError, match="merged_at"):
        ledger.key_for([("hostname", "WEB-01")])
    assert ledger.key_for([("hostname", "WEB-01")], merged_at="2030-01-15") == "CI-000001"
    assert ledger.merges == [{"at": "2030-01-15", "kept": "CI-000001", "retired": "CI-000002",
                              "reason": "the same hostname in different capitals"}]
    # The retired key's other name still finds the third item it is also on.
    assert ledger.key_for([("hostname", "web-02")], merged_at="2030-01-15") == "CI-000001"
    assert ledger.redirect("CI-000003") == "CI-000001"
    assert ledger.key_for([("hostname", "db-01")]) == "CI-000004"


def _rows_in_two_spellings():
    by_name = {row["name"]: row for row in cmdbfake.rows()}
    out = []
    for name in ("endpoint www.example.test", "certificate www.example.test", "tls app-01"):
        upper = copy.deepcopy(by_name[name])
        upper.update(host=upper["host"].upper(), source="example_scan",
                     source_name="Example port scan")
        out += [by_name[name], upper]
    return out


def test_one_name_in_two_spellings_is_one_item_shown_one_way(tmp_path):
    rows = _rows_in_two_spellings()
    first = cmdb.build(cmdbfake.write_observation(tmp_path / "a", assets=rows))
    names = {(i.item_class, i.label) for i in first.items.values() if i.family != "Software"}
    assert names == {("DNS Name", "www.example.test"), ("Certificate", "www.example.test"),
                     ("Server", "app-01.example.test"),
                     ("Network Service", "app-01.example.test 443/tcp")}
    assert not [(k, a) for k, attrs in first.resolved().items()
                for a, r in attrs.items() if a in ("name", "hostname") and r.contested]
    certificate = next(k for k, i in first.items.items() if i.item_class == "Certificate")
    assert len([e for e in first.edges
                if e.kind == "presents" and e.to_key == certificate]) == 2

    # The next build reads the other spelling first and shows the same names and keys.
    ledger = cmdb.KeyLedger.from_records(first.ledger.records())
    again = cmdb.build(cmdbfake.write_observation(tmp_path / "b", assets=rows[::-1]),
                       ledger=ledger)
    assert {k: i.label for k, i in again.items.items()} == {
        k: i.label for k, i in first.items.items()}
    published = again.resolved()
    assert {r[a].value for r in published.values() for a in ("name", "hostname") if a in r} == {
        "www.example.test", "app-01.example.test", "app-01.example.test 443/tcp",
        "OpenSSL", "OpenSSL 3.0.13"}
    assert not again.ledger.merges


# ── The build ──────────────────────────────────────────────────────────────


@pytest.fixture()
def built(tmp_path):
    return cmdb.build(cmdbfake.write_history(tmp_path))


def _item(register, label):
    return next(i for i in register.items.values() if i.label == label)


def _value(register, label, attribute):
    item = _item(register, label)
    return register.resolved()[item.key][attribute]


def test_rows_become_items_of_the_right_class(built):
    classes = {i.label: i.item_class for i in built.items.values()}
    assert classes["app-01.example.test"] == "Server"
    assert classes["laptop-01.example.test"] == "Endpoint Device"
    assert classes["printer-01.example.test"] == "Host"
    assert classes["www.example.test"] in ("DNS Name", "Certificate")
    assert classes["app-01.example.test 443/tcp"] == "Network Service"
    assert classes["OpenSSL 3.0.13"] == "Software Release"
    assert classes["Example Hosting Co"] == "Vendor"
    assert classes["example.net"] == "Unattributed Dependency"
    assert classes["build-signing-key"] == "Credential"
    assert classes["Linux servers"] == "Declared Asset Class"
    assert "the export's own scope note" not in classes
    assert sum(1 for i in built.items.values() if i.label == "www.example.test") == 2


def test_two_sources_naming_one_machine_make_one_item(built):
    servers = [i for i in built.items.values() if i.item_class == "Server"]
    assert len(servers) == 1
    assert {a.kind for a in servers[0].aliases} == {"hostname", "agent-id"}


def test_probes_of_one_named_address_make_one_machine_carrying_the_address(tmp_path):
    # Rows as the collectors name them for an entry {host: files-01..., ip: 192.0.2.45}.
    rows = [cmdbfake._row(name=f"{label} files-01.example.test:{port}", protocol=proto,
                          host="files-01.example.test", ip="192.0.2.45", port=port,
                          source=source, source_name=source)
            for label, proto, port, source in (("SMB signing", "smb", "445", "smb_scan"),
                                               ("RDP", "rdp", "3389", "rdp_scan"),
                                               ("SSH", "ssh", "22", "ssh_audit"))]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    machines = [i for i in register.items.values() if i.label == "files-01.example.test"]
    assert len(machines) == 1
    assert not [i for i in register.items.values() if i.label.startswith("192.0.2.45")]
    address = register.resolved()[machines[0].key]["address"]
    assert {x.value for x in address.assertions} == {"192.0.2.45"}


def _classes_by_label(register):
    found: dict[str, set[str]] = {}
    for item in register.items.values():
        found.setdefault(item.label, set()).add(item.item_class)
    return found


def _contains(register):
    return [(register.items[e.from_key].label, register.items[e.to_key].label)
            for e in register.edges if e.kind == "contains"]


def test_a_dns_reading_is_a_name_and_a_dns_listener_is_a_machines_service(tmp_path):
    rows = [
        # A zone file's service record and a DNSSEC reading of a zone's apex
        # are about names, whatever their data state.
        cmdbfake._row(name="DNS SRV _http._tcp.example.test", data_state="discovery",
                      protocol="dns", host="_http._tcp.example.test", source="example_zones",
                      source_name="Example zone files", verdict="n/a"),
        cmdbfake._row(name="DNSSEC example.test", protocol="dnssec", host="example.test",
                      source="example_dnssec", source_name="Example DNSSEC reader"),
        # A probe of a port that answers DNS is about the machine listening.
        cmdbfake._row(name="dns ns-01", protocol="dns", host="ns-01.example.test", port="53",
                      source="example_scan", source_name="Example port scan",
                      extra={"transport": "udp", "host_type": "server"}),
    ]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _classes_by_label(register) == {
        "_http._tcp.example.test": {"DNS Name"},
        "example.test": {"DNS Name"},
        "ns-01.example.test": {"Server"},
        "ns-01.example.test 53/udp": {"Network Service"}}
    assert _contains(register) == [("ns-01.example.test", "ns-01.example.test 53/udp")]


@pytest.mark.parametrize("name_first", [True, False])
def test_a_name_and_a_machine_spelled_alike_are_two_items_in_either_order(tmp_path, name_first):
    name = cmdbfake._row(name="endpoint web-02.example.test", data_state="discovery",
                         protocol="tls", host="web-02.example.test", source="ct_dns",
                         source_name="Certificate transparency", verdict="n/a")
    probe = cmdbfake._row(name="tls web-02", protocol="tls", host="web-02.example.test",
                          port="443", source="example_scan", source_name="Example port scan")
    rows = [name, probe] if name_first else [probe, name]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _classes_by_label(register) == {
        "web-02.example.test": {"DNS Name", "Host"},
        "web-02.example.test 443/tcp": {"Network Service"}}
    assert _contains(register) == [("web-02.example.test", "web-02.example.test 443/tcp")]


def test_a_probe_of_an_address_makes_a_service_on_a_host_at_that_address(tmp_path):
    rows = [cmdbfake._row(name="http 192.0.2.80", protocol="http", host="192.0.2.80",
                          port="80", source="example_scan", source_name="Example port scan",
                          flags=["plaintext:http"])]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _classes_by_label(register) == {"192.0.2.80": {"Host"},
                                           "192.0.2.80 80/tcp": {"Network Service"}}
    assert _contains(register) == [("192.0.2.80", "192.0.2.80 80/tcp")]


def test_rows_naming_one_listener_draw_one_contains_edge_with_the_strongest_evidence(tmp_path):
    rows = [
        cmdbfake._row(name="hsts web-03", protocol="hsts", host="web-03.example.test",
                      port="443", source="example_inventory", source_name="Example inventory",
                      collected_at="2030-01-14", extra={"evidence_strength": "reported"}),
        cmdbfake._row(name="tls web-03", protocol="tls", host="web-03.example.test",
                      port="443", source="example_scan", source_name="Example port scan",
                      collected_at="2030-01-12"),
        cmdbfake._row(name="tls web-03 again", protocol="tls", host="web-03.example.test",
                      source="example_scan", source_name="Example port scan",
                      collected_at="2030-01-13", extra={"service": "443/tcp"}),
    ]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    edges = [e for e in register.edges if e.kind == "contains"]
    assert len(edges) == 1
    assert (edges[0].evidence_strength, edges[0].valid_at) == (cmdb.MEASURED, "2030-01-13")
    assert edges[0].actor.name == "Example port scan"


def _installed_on(register):
    return {(register.items[e.from_key].label, register.items[e.to_key].label)
            for e in register.edges if e.kind == "installed-on"}


def test_software_with_no_host_still_makes_its_product_and_release(tmp_path):
    rows = [cmdbfake._row(name="Example TLS library 41.7.3", data_state="software",
                          software="Example TLS library", version="41.7.3",
                          source="example_inventory", source_name="Example inventory")]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    classes = {i.label: i.item_class for i in register.items.values()}
    assert classes == {"Example TLS library": "Software Product",
                       "Example TLS library 41.7.3": "Software Release"}
    assert _value(register, "Example TLS library 41.7.3", "version").value == "41.7.3"
    assert {e.kind for e in register.edges} == {"release-of"}


def test_an_inventory_row_naming_its_hosts_installs_the_release_on_each(tmp_path):
    rows = [
        cmdbfake._row(name="Example TLS library 41.7.3", data_state="software",
                      software="Example TLS library", version="41.7.3",
                      source="example_inventory", source_name="Example inventory",
                      extra={"installed_on": "app-02.example.test, build-02.example.test"}),
        # A row with no installed_on may list its machines in hosts.
        cmdbfake._row(name="Example TLS library 39.2.8", data_state="software",
                      software="Example TLS library", version="39.2.8",
                      source="example_inventory", source_name="Example inventory",
                      extra={"hosts": ["build-02.example.test"]}),
        # A count of the versions in service is not an install.
        cmdbfake._row(name="Example TLS library version spread", data_state="software",
                      software="Example TLS library", source="example_inventory",
                      source_name="Example inventory", flags=["version-spread:2"],
                      extra={"hosts": "app-02.example.test, build-02.example.test"}),
        cmdbfake._row(name="tls app-02", host="app-02.example.test", port="443",
                      protocol="tls", source="example_scan", source_name="Example port scan",
                      extra={"host_type": "server"}),
    ]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _installed_on(register) == {
        ("Example TLS library 41.7.3", "app-02.example.test"),
        ("Example TLS library 41.7.3", "build-02.example.test"),
        ("Example TLS library 39.2.8", "build-02.example.test")}
    classes = {i.label: i.item_class for i in register.items.values()}
    # The machine a probe typed keeps its class; one only the inventory names is a Host.
    assert classes["app-02.example.test"] == "Server"
    assert classes["build-02.example.test"] == "Host"
    assert "Example TLS library" in classes and "Example TLS library " not in classes
    assert sum(1 for c in classes.values() if c == "Software Release") == 2
    counts = {p.instrument: p.count for p in register.populations}
    assert counts["Example inventory"] == 2 and counts["Example port scan"] == 1


def test_a_hosts_count_or_a_space_joined_list_names_no_machine(tmp_path):
    rows = [cmdbfake._row(name=f"Example TLS library {version}", data_state="software",
                          software="Example TLS library", version=version,
                          source="example_agent", source_name="Example endpoint agent",
                          extra={"hosts": hosts})
            for version, hosts in (("41.7.3", "3"),
                                   ("41.9.0", "app-04.example.test app-05.example.test"),
                                   ("42.0.1", ["app-04.example.test app-05.example.test"]),
                                   ("42.1.0", [3]))]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert not [i for i in register.items.values() if i.family == "Hardware"]
    assert _installed_on(register) == set()


@pytest.mark.parametrize("listed", ["app-04.example.test app-05.example.test",
                                    ["app-04.example.test", "app-05 .example.test"], 3])
def test_an_installed_on_entry_that_is_not_a_host_name_is_refused(tmp_path, listed):
    rows = [cmdbfake._row(name="Example TLS library 41.7.3", data_state="software",
                          software="Example TLS library", version="41.7.3",
                          source="example_inventory", source_name="Example inventory",
                          extra={"installed_on": listed})]
    with pytest.raises(ValueError, match="Example inventory: extra.installed_on is not a list"):
        cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))


def test_the_software_inventory_rows_reach_the_register(tmp_path):
    from takestock.collectors import software_inventory
    from takestock.model import dump_assets
    export = tmp_path / "software.csv"
    export.write_text("host,product,version\n"
                      "app-02.example.test,OpenSSL,3.0.13\n"
                      "build-02.example.test,OpenSSL,3.0.13\n"
                      "build-02.example.test,OpenSSL,1.1.1w\n"
                      "app-02.example.test,Example Drawing Tool,3.0.13\n")
    assets, _gaps = software_inventory.collect({"software_inbox": {"export": str(export)}})
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=dump_assets(assets)))
    assert _installed_on(register) == {("OpenSSL 3.0.13", "app-02.example.test"),
                                       ("OpenSSL 3.0.13", "build-02.example.test"),
                                       ("OpenSSL 1.1.1w", "build-02.example.test")}
    products = sorted(i.label for i in register.items.values()
                      if i.item_class == "Software Product")
    assert products == ["Example Drawing Tool", "OpenSSL"]


def test_a_machine_name_with_a_space_in_an_inventory_export_does_not_stop_the_build(tmp_path):
    from takestock.collectors import software_inventory
    from takestock.model import dump_assets
    export = tmp_path / "software.csv"
    export.write_text("host,product,version\n"
                      "app-02.example.test,OpenSSL,3.0.13\n"
                      "app 02 (old),OpenSSL,3.0.13\n")
    assets, _gaps = software_inventory.collect({"software_inbox": {"export": str(export)}})
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=dump_assets(assets)))
    assert _installed_on(register) == {("OpenSSL 3.0.13", "app-02.example.test")}


def _release_list(*entries, **kw):
    return cmdbfake._row(name="release list", data_state="software",
                         source="example_lifecycle", source_name="Example lifecycle reader",
                         extra={"releases": list(entries)}, **kw)


_LINE = {"product": "Example TLS library", "line": "41.x", "versions": ["41.7.3", "41.9.0"],
         "support": {"status": "security-only", "end_of_support": "2031-06-30",
                     "end_of_life": "2033-06-30", "as_of": "2030-01-12"},
         "exploited": {"identifiers": ["CVE-2099-4826193", "CVE-2099-4826194"], "past_due": 1,
                       "as_of": "2030-01-11"}}


def test_a_listed_release_line_carries_its_versions_support_and_defects(tmp_path):
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=[_release_list(_LINE)]))
    classes = {i.label: i.item_class for i in register.items.values()}
    assert classes == {"Example TLS library": "Software Product",
                       "Example TLS library 41.x": "Software Release"}
    facts = register.resolved()[_item(register, "Example TLS library 41.x").key]
    assert facts["covered_versions"].value == "41.7.3; 41.9.0"
    assert facts["version"].value.reason == "not-applicable"
    assert facts["support_status"].value == "security-only"
    assert facts["support_status"].evidence_strength == cmdb.INFERRED
    assert facts["end_of_support"].value == "2031-06-30"
    assert facts["end_of_support"].valid_at == "2030-01-12"
    assert facts["end_of_life"].evidence_strength == cmdb.DECLARED
    assert facts["exploited_defect_ids"].value == "CVE-2099-4826193; CVE-2099-4826194"
    assert facts["exploited_defect_ids"].evidence_strength == cmdb.REPORTED
    assert facts["exploited_defects_past_due"].value == 1
    assert facts["exploited_defects_past_due"].valid_at == "2030-01-11"
    assert {e.kind for e in register.edges} == {"release-of"}


def test_a_listed_single_version_is_the_release_a_machine_row_names(tmp_path):
    entry = {"product": "OpenSSL", "versions": ["3.0.13"], "exploited": {"identifiers": []}}
    rows = cmdbfake.rows() + [_release_list(entry)]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    releases = [i for i in register.items.values() if i.label == "OpenSSL 3.0.13"]
    assert len(releases) == 1
    facts = register.resolved()[releases[0].key]
    assert facts["version"].value == "3.0.13"
    assert facts["exploited_defect_ids"].value.reason == "not-applicable"
    assert ("OpenSSL 3.0.13", "app-01.example.test") in _installed_on(register)


def test_a_listed_release_takes_its_label_and_falls_back_to_the_row_date(tmp_path):
    entry = {"product": "Example TLS library", "line": "41.x", "versions": ["41.7.3"],
             "label": "Example TLS library long-term line",
             "support": {"status": "supported", "as_of": "next week"},
             "exploited": {"identifiers": ["CVE-2099-4826193"], "past_due": True,
                           "as_of": "15/01/2030"}}
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=[_release_list(entry)]))
    facts = register.resolved()[_item(register, "Example TLS library long-term line").key]
    # A date that is not an ISO date gives way to the row's own date.
    assert facts["support_status"].valid_at == cmdbfake.DAY
    assert facts["exploited_defect_ids"].valid_at == cmdbfake.DAY
    # A yes-or-no is not a count, so it is not recorded as one.
    assert "exploited_defects_past_due" not in facts


@pytest.mark.parametrize("entry, message", [
    ({"versions": ["1.0"]}, "names no product"),
    ({"product": "Example agent", "versions": ["1.0", "1.1"]}, "no version line"),
    ("Example agent 1.0", "not a mapping"),
])
def test_a_release_entry_that_does_not_hold_together_is_refused(tmp_path, entry, message):
    with pytest.raises(ValueError, match=message):
        cmdb.build(cmdbfake.write_observation(tmp_path, assets=[_release_list(entry)]))


def test_a_release_list_that_is_not_a_list_is_refused(tmp_path):
    row = _release_list()
    row["extra"]["releases"] = {"product": "Example agent", "versions": ["1.0"]}
    with pytest.raises(ValueError, match="not a list of releases"):
        cmdb.build(cmdbfake.write_observation(tmp_path, assets=[row]))


def test_a_listed_product_is_a_product_with_no_release(tmp_path):
    rows = [cmdbfake._row(name="inventory scope", data_state="software",
                          source="example_inventory", source_name="Example inventory",
                          verdict="n/a",
                          extra={"software_products": ["Example Drawing Tool, Desktop",
                                                       "Example TLS library"]})]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    classes = {i.label: i.item_class for i in register.items.values()}
    assert classes == {"Example Drawing Tool, Desktop": "Software Product",
                       "Example TLS library": "Software Product"}
    assert _value(register, "Example TLS library", "name").value == "Example TLS library"
    assert register.edges == []


def test_a_declared_equipment_category_types_the_machine(tmp_path):
    def device(host, category, **extra):
        return cmdbfake._row(name=f"{host} management", host=host, protocol="ssh",
                             source="example_netdev", source_name="Example device export",
                             extra={"netdev_device_class": category, **extra})
    rows = [device("core-sw-02.example.test", "switch"),
            device("edge-fw-02.example.test", "Firewall"),
            device("ap-02.example.test", "wireless"),
            device("bmc-02.example.test", "out-of-band"),
            device("odd-02.example.test", "other"),
            # A host type, where a row gives one, still decides.
            device("mgmt-02.example.test", "router", host_type="server")]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    classes = {i.label: i.item_class for i in register.items.values()}
    assert classes == {"core-sw-02.example.test": "Network Device",
                       "edge-fw-02.example.test": "Network Device",
                       "ap-02.example.test": "Network Device",
                       "bmc-02.example.test": "Host",
                       "odd-02.example.test": "Host",
                       "mgmt-02.example.test": "Server"}


def test_the_network_device_export_types_its_devices(tmp_path):
    from takestock.collectors import netdev
    from takestock.model import dump_assets
    export = tmp_path / "netdev.csv"
    export.write_text("device,control,device_class,state\n"
                      "core-sw-02.example.test,ssh-mgmt,switch,enabled\n"
                      "ap-02.example.test,wifi,wireless,enabled\n")
    assets, _gaps = netdev.collect({"netdev_inbox": {"devices": str(export)}})
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=dump_assets(assets)))
    classes = {i.label: i.item_class for i in register.items.values()}
    assert classes["core-sw-02.example.test"] == "Network Device"
    assert classes["ap-02.example.test"] == "Network Device"


def test_a_name_row_listing_names_makes_a_dns_name_for_each(tmp_path):
    rows = [cmdbfake._row(name="zone names", data_state="discovery", protocol="dns",
                          source="example_zones", source_name="Example zone files",
                          verdict="n/a",
                          extra={"dns_names": ["intranet.example.test.", "www.example.test"]}),
            *cmdbfake.rows()[:1]]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    names = [i for i in register.items.values() if i.item_class == "DNS Name"]
    assert sorted(i.label for i in names) == ["intranet.example.test", "www.example.test"]
    # A name another row also reads is one item carrying both rows' facts.
    www = _value(register, "www.example.test", "address")
    assert www.value == "192.0.2.10, 2001:db8::10"
    assert _value(register, "intranet.example.test", "name").value == "intranet.example.test"


PLAN = {"schema": 1, "title": "Example plan", "built_on": "2030-01-20", "subnets": [
    {"cidr": "192.0.2.0/26", "addresses": [
        {"ip": "192.0.2.10", "machine_names": ["app-01"], "evidence": ["observed", "named"],
         "last_observed": "2030-01-12", "last_documented": "2030-01-05", "sightings": [
             {"source": "inventory", "name": "app-01.example.test", "name_is": "machine"},
             {"source": "old-inventory", "name": "web-01.example.test", "name_is": "machine"},
             {"source": "dns", "name": "www.example.test", "name_is": "alias"}]},
        {"ip": "192.0.2.45", "machine_names": ["lt-02"], "evidence": ["observed"],
         "last_observed": "2030-01-11", "sightings": [
             {"source": "checkins", "name": "lt-02.example.test", "name_is": "machine"}]},
        {"ip": "192.0.2.11", "machine_names": ["old-app"], "evidence": ["observed"],
         "only_in_superseded": "Old inventory", "sightings": [
             {"source": "old-inventory", "name": "old-app.example.test", "name_is": "machine"}]},
        {"ip": "192.0.2.12", "machine_names": [], "evidence": ["documented"], "sightings": [
            {"source": "diagram", "name": "core-sw-09", "name_is": "label"}]}]},
    {"cidr": "2001:db8::/64", "addresses": [
        {"ip": "2001:db8::10", "machine_names": ["app-01"], "evidence": ["documented"],
         "last_documented": "2030-01-05", "sightings": [
             {"source": "inventory", "name": "app-01.example.test (dual stack)",
              "name_is": "machine"}]}]}]}


def _plan_file(tmp_path):
    path = tmp_path / "example-plan.json"
    path.write_text(json.dumps(PLAN))
    return path


def test_an_ip_plan_is_read_only_when_named(tmp_path):
    obs = cmdbfake.write_observation(tmp_path)
    plain = cmdb.build(obs)
    assert not [a for a in plain.assertions if a.actor.name == "Example plan"]
    assert "lt-02.example.test" not in {i.label for i in plain.items.values()}


def test_an_ip_plan_makes_an_item_for_each_machine_it_names(tmp_path):
    register = cmdb.build(cmdbfake.write_observation(tmp_path), ip_plan=_plan_file(tmp_path))
    classes = {i.label: i.item_class for i in register.items.values()}
    # A machine only the plan names is a Host; one a probe typed keeps its class.
    assert classes["lt-02.example.test"] == "Host"
    assert classes["app-01.example.test"] == "Server"
    # Past holders, aliases, labels and superseded entries are not machines.
    for absent in ("web-01.example.test", "old-app.example.test", "core-sw-09"):
        assert absent not in classes
    address = _value(register, "app-01.example.test", "address")
    said = next(a for a in address.assertions if a.actor.name == "Example plan")
    assert said.value == "192.0.2.10, 2001:db8::10"
    assert said.evidence_strength == cmdb.REPORTED and said.valid_at == "2030-01-12"
    assert said.actor.artefact == "example-plan.json"
    assert said.actor.artefact_digest.startswith("sha256:")
    counts = {p.instrument: p.count for p in register.populations}
    assert counts["Example plan"] == 2


def test_the_command_line_takes_an_ip_plan(tmp_path):
    from takestock import cli
    obs = cmdbfake.write_observation(tmp_path)
    assert cli.main(["cmdb", str(obs), str(tmp_path / "out"),
                     "--ip-plan", str(_plan_file(tmp_path))]) == 0
    written = json.loads((tmp_path / "out" / "cmdb.json").read_text())
    assert "lt-02.example.test" in {i["name"] for i in written["items"]}


def test_a_file_that_is_not_an_ip_plan_is_refused(tmp_path):
    path = tmp_path / "not-a-plan.json"
    path.write_text(json.dumps({"title": "no subnets"}))
    with pytest.raises(ValueError, match="no list of subnets"):
        cmdb.build(cmdbfake.write_observation(tmp_path), ip_plan=path)


def test_the_sample_ip_plan_reaches_the_register(tmp_path):
    from pathlib import Path

    from takestock import ipam
    sample = Path(__file__).resolve().parents[1] / "examples" / "example-widgets"
    plan = ipam.build_plan(sample / "targets" / "example-widgets.ipam.yaml",
                           sample / "exports", built_on="2030-03-02")
    written = ipam.write_outputs(plan, tmp_path / "ipam")["json"]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=[]), ip_plan=written)
    hosts = sorted(i.label for i in register.items.values() if i.item_class == "Host")
    # old-app is listed only by a superseded inventory, and file-01 is a past holder.
    assert hosts == ["app-01", "db-01", "fw-01", "lt-01", "print-01", "print-02",
                     "scanner-01", "web-01", "wh-app-01", "wh-db-01"]
    assert _value(register, "app-01", "address").value == "192.0.2.10, 2001:db8:10:1::10"


def test_disagreeing_sources_are_both_published(built):
    os = _value(built, "app-01.example.test", "os")
    assert os.contested and os.tie
    assert {a.value for a in os.assertions} == {"Linux", "Linux 6"}


def test_lifecycle_never_claims_live(built):
    states = {i.lifecycle_state for i in built.items.values()}
    assert "live" not in states
    assert _item(built, "Linux servers").lifecycle_state == "planned"


def test_every_assertion_names_the_artefact_it_came_from(built):
    assert all(a.actor.artefact == f"{cmdbfake.STAMP}/assets.json" for a in built.assertions)
    assert all(a.actor.artefact_digest.startswith("sha256:") for a in built.assertions)


def test_attributes_land_only_on_classes_that_carry_them(built):
    schema = built.schema
    for a in built.assertions:
        assert a.attribute in schema.class_attributes(built.items[a.item].item_class)


def test_certificate_columns(built):
    cert = next(i for i in built.items.values()
                if i.item_class == "Certificate" and i.label == "www.example.test")
    attrs = built.resolved()[cert.key]
    assert attrs["issuing_ca"].value == "Example Issuing CA 2"
    assert attrs["key_length"].value == "2048 bits"
    assert attrs["certificate_sha256"].value == cmdbfake.CERT_SHA
    assert attrs["encryption_verdict"].evidence_strength == cmdb.INFERRED
    assert attrs["post_quantum_signature"].value == "classical"
    ec = next(i for i in built.items.values() if i.label == "api.example.test")
    assert built.resolved()[ec.key]["key_length"].value == "256 bits (P-256)"


def test_first_discovered_reads_the_earlier_observation(built):
    certs = {i.label: built.resolved()[i.key] for i in built.items.values()
             if i.item_class == "Certificate"}
    assert certs["www.example.test"]["first_discovered"].value == "2030-01-01"
    assert certs["api.example.test"]["first_discovered"].value == cmdbfake.DAY


def _first_seen(tmp_path, *rows, stamp=cmdbfake.STAMP):
    """The published fingerprint and the date it was first seen, from (source, day, fingerprint,
    evidence) rows for one host."""
    assets = [cmdbfake._row(name=f"certificate {source}", host="www.example.test", source=source,
                            data_state="certificate", protocol="tls", collected_at=day,
                            extra={"cert_sha256": sha, "evidence_strength": how})
              for source, day, sha, how in rows]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, stamp, assets))
    [found] = [r for r in register.resolved().values() if "first_discovered" in r]
    return found["certificate_sha256"].value, found["first_discovered"]


OLD, NEW = "ab" * 32, "cd" * 32


def test_a_certificate_two_sources_read_was_first_seen_on_the_earlier_day(tmp_path):
    for stamp in (cmdbfake.STAMP, "a-folder-with-no-date"):
        sha, first = _first_seen(tmp_path, ("example_log", "2030-01-04", OLD, "inferred"),
                                 ("example_scan", "2030-01-05", OLD, "measured"), stamp=stamp)
        assert (sha, first.value, first.contested) == (OLD, "2030-01-04", False)


def test_a_renewed_certificate_does_not_take_the_old_ones_date(tmp_path):
    for i, order in enumerate((1, -1)):
        rows = (("example_log", "2029-03-04", OLD, "measured"),
                ("example_scan", "2030-01-05", NEW, "measured"))
        sha, first = _first_seen(tmp_path / str(i), *rows[::order])
        assert (sha, first.value, first.contested) == (NEW, "2030-01-05", False)


def test_the_date_and_the_fingerprint_published_are_one_certificates(tmp_path):
    """The stronger reading gives the fingerprint, so it gives the date, though another is newer."""
    sha, first = _first_seen(tmp_path, ("example_scan", "2030-01-04", OLD, "measured"),
                             ("example_log", "2030-01-05", NEW, "inferred"))
    assert (sha, first.value) == (OLD, "2030-01-04")


def test_a_register_still_lists_an_earlier_builds_merges(tmp_path):
    def agent(name, **fields):
        extra = {"agent_id": cmdbfake.AGENT, "host_type": "Server"}
        return cmdbfake._row(name=name, data_state="at-rest", source="example_agent", extra=extra,
                             **fields)
    rows = [cmdbfake._row(name="tls", host="web-01.example.test", port="443", protocol="tls"),
            agent("agent"), agent("both", host="web-01.example.test")]
    obs = cmdbfake.write_observation(tmp_path, assets=rows)
    first = cmdb.build_register(obs)
    assert len(first["merges"]) == 1
    keys = tmp_path / "keys.jsonl"
    keys.write_text("".join(json.dumps(r) + "\n" for r in first["key_ledger"]))
    assert cmdb.build_register(obs, keys=keys)["merges"] == first["merges"]


def test_merges_are_listed_by_date_whatever_order_the_ledger_holds_them_in(tmp_path):
    obs = cmdbfake.write_observation(tmp_path, assets=[
        cmdbfake._row(name="tls", host="web-01.example.test", port="443", protocol="tls")])
    ledger = cmdb.KeyLedger()
    keys = [ledger.key_for([("serial", f"SN-{n}")]) for n in range(3)]
    ledger.merges += [{"at": at, "reason": "one row named both", "kept": keys[0], "retired": old}
                      for at, old in (("2030-01-09", keys[1]), ("2030-01-02", keys[2]))]
    ledger._redirects.update({k: keys[0] for k in keys[1:]})
    path = tmp_path / "keys.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in ledger.records() if r.get("key") not in keys[1:]))
    assert [m["at"] for m in cmdb.build_register(obs, keys=path)["merges"]] == [
        "2030-01-02", "2030-01-09"]


def test_a_name_carries_its_addresses_and_exposure(built):
    name = next(i for i in built.items.values()
                if i.item_class == "DNS Name" and i.label == "www.example.test")
    attrs = built.resolved()[name.key]
    assert attrs["address"].value == "192.0.2.10, 2001:db8::10"
    assert attrs["internet_facing"].value is True


def test_a_domain_carries_its_name_servers_and_dmarc_reporting_address(tmp_path):
    def mail_row(protocol, host, **extra):
        return cmdbfake._row(name=f"{protocol} {host}", data_state="email-auth",
                             protocol=protocol, host=host, source="ct_dns",
                             source_name="Public DNS", verdict="n/a", extra=extra)
    extra = [
        mail_row("ns", "example.test", name_servers=["ns1.example.net", "ns2.example.net"]),
        mail_row("dmarc", "example.test",
                 record="v=DMARC1; p=reject; rua=mailto:reports@example.test"),
        mail_row("ns", "mail.example.test", name_servers=[]),
        mail_row("dmarc", "mail.example.test", record="v=DMARC1; p=reject"),
        mail_row("dmarc", "old.example.test", present=False, record=""),
    ]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=cmdbfake.rows() + extra))
    assert _value(register, "example.test", "name_servers").value == (
        "ns1.example.net, ns2.example.net")
    assert _value(register, "example.test", "dmarc_report_address").value == (
        "mailto:reports@example.test")
    not_apex = _value(register, "mail.example.test", "name_servers").value
    assert not_apex.reason == "not-applicable" and "parent zone" in not_apex.note
    no_rua = _value(register, "mail.example.test", "dmarc_report_address").value
    assert no_rua.reason == "not-applicable" and "no rua= tag" in no_rua.note
    assert _value(register, "old.example.test", "dmarc_report_address").value.reason == (
        "not-applicable")
    # A name nothing read for either is left open, never blank.
    [www] = [i for i in cmdb.register_payload(register)["items"]
             if i["class"] == "DNS Name" and i["name"] == "www.example.test"]
    for attribute in ("name_servers", "dmarc_report_address"):
        assert www["attributes"][attribute]["absent"] == "not-collected"


def test_relationships_drawn(built):
    kinds = {e.kind for e in built.edges}
    assert kinds == {"contains", "installed-on", "release-of", "presents", "member-of"}
    installed = next(e for e in built.edges if e.kind == "installed-on")
    assert installed.count == 1 and installed.unit
    presents = [e for e in built.edges if e.kind == "presents"]
    assert len(presents) == 1 and "transparency" in presents[0].qualifier
    members = {built.items[e.from_key].label for e in built.edges if e.kind == "member-of"}
    assert members == {"app-01.example.test", "laptop-01.example.test"}


def _declared(name, live):
    return cmdbfake._row(name=name, data_state="estate", source="estate",
                         extra={"estate_class": name, "estate_state": "instrumented",
                                "collectors_live": live})


def _seen_by(host, source, source_name):
    return cmdbfake._row(name=f"disk {host}", host=host, data_state="at-rest",
                         source=source, source_name=source_name, verdict="strong",
                         extra={"host_type": "laptop"})


def _members(register):
    return {(register.items[e.from_key].label, register.items[e.to_key].label)
            for e in register.edges if e.kind == "member-of"}


def test_a_declared_class_may_name_its_instrument_by_collector_id(tmp_path):
    rows = [_declared("Staff laptops", ["example_agent"]),
            _seen_by("laptop-07.example.test", "example_agent", "Example endpoint agent")]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _members(register) == {("laptop-07.example.test", "Staff laptops")}


def test_an_instrument_named_two_ways_for_two_classes_joins_neither(tmp_path):
    # Its id is live for one class and its display name for another: one
    # instrument live for two classes says nothing about which a machine is in.
    rows = [_declared("Staff laptops", ["example_agent"]),
            _declared("Kiosks", ["Example endpoint agent"]),
            _seen_by("laptop-07.example.test", "example_agent", "Example endpoint agent")]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _members(register) == set()


def test_a_listener_carries_its_grading_and_depth(built):
    attrs = _value(built, "printer-01.example.test 9100/tcp", "evidence_depth")
    assert attrs.value == "posture"
    https = built.resolved()[_item(built, "app-01.example.test 443/tcp").key]
    assert https["evidence_depth"].value == "strength"
    assert https["port"].value == "443" and https["transport"].value == "tcp"


def test_declared_and_derived_values_say_so(built):
    vendor = _value(built, "Example Hosting Co", "vendor_name")
    assert vendor.evidence_strength == cmdb.DECLARED
    env = _value(built, "app-01.example.test", "environment")
    assert env.value == "production" and env.evidence_strength == cmdb.INFERRED
    custody = _value(built, "laptop-01.example.test", "key_custody")
    assert cmdb.is_absent(custody.value) and custody.value.reason == "not-measured"
    support = _value(built, "OpenSSL 3.0.13", "support_status")
    assert support.value == "supported" and support.evidence_strength == cmdb.INFERRED


def test_populations_are_held_side_by_side(built):
    counts = {p.instrument: p.count for p in built.populations}
    assert counts == {"Example endpoint agent": 2, "Example port scan": 2,
                      "Example discovery service": 40, "every instrument together": 3}
    assert all(p.contested and p.unit == "machines" for p in built.populations)


def _discovery_count(tmp_path, value):
    rows = cmdbfake.rows()
    for row in rows:
        if "discovered" in row["extra"]:
            row["extra"]["discovered"] = value
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    return {p.instrument: p.count for p in register.populations}.get("Example discovery service")


@pytest.mark.parametrize("value", [40, "40", " 40 ", "40\n"])
def test_a_discovery_count_may_be_a_whole_number_written_as_text(tmp_path, value):
    assert _discovery_count(tmp_path, value) == 40


@pytest.mark.parametrize("value", ["forty", "40.0", "4 0", "-40", "", "\u0664\u0660", True, 40.0, None, [40]],
                         ids=["word", "decimal", "spaced", "negative-text", "empty", "non-ascii-digits",
                              "boolean", "float", "none", "list"])
def test_anything_else_is_not_counted(tmp_path, value):
    assert _discovery_count(tmp_path, value) is None


def test_a_registered_source_strength_applies(tmp_path, monkeypatch):
    monkeypatch.setattr(cmdb, "_SOURCE_STRENGTH", {})
    cmdb.register_source_strength("example_agent", cmdb.REPORTED)
    register = cmdb.build(cmdbfake.write_observation(tmp_path))
    hostname = _value(register, "laptop-01.example.test", "hostname")
    assert hostname.evidence_strength == cmdb.REPORTED
    with pytest.raises(ValueError):
        cmdb.register_source_strength("x", "hearsay")


def test_the_same_observation_builds_the_same_register(tmp_path):
    obs = cmdbfake.write_observation(tmp_path)
    first, second = cmdb.build_register(obs), cmdb.build_register(obs)
    assert json.dumps(first, default=str) == json.dumps(second, default=str)
    assert first["register"]["recorded_at"] == cmdbfake.DAY


def test_a_torn_observation_is_refused(tmp_path):
    obs = cmdbfake.write_observation(tmp_path)
    (obs / "summary.json").write_text(json.dumps({"total_assets": 3}))
    with pytest.raises(ValueError, match="incomplete"):
        cmdb.build(obs)


def test_the_payload_carries_the_schema_and_never_a_blank(tmp_path):
    payload = cmdb.build_register(cmdbfake.write_observation(tmp_path))
    assert payload["schema"]["version"] == "1.0.0"
    assert len(payload["census"]) == 30
    for item in payload["items"]:
        declared = cmdb.load_schema().class_attributes(item["class"])
        assert list(item["attributes"]) == declared
        for cell in item["attributes"].values():
            assert cell["absent"] or cell["value"] is not None
    counts = payload["register"]["counts"]
    assert counts["configuration_items"] == len(payload["items"])
    assert counts["contested_attributes"] == len(payload["conflicts"]) >= 1
    reasons = {r["relationship"] for r in payload["relationships_not_drawn"]}
    assert "runs-on" in reasons and "contains" not in reasons


def _os_facts(register, host):
    item = _item(register, host).key
    return {(a.value, a.valid_at, a.actor.name) for a in register.assertions
            if a.item == item and a.attribute == "os_version"}


def test_an_os_build_is_dated_and_credited_by_the_export_it_came_from(tmp_path):
    rows = [
        # A row joining two exports: its own date and source are the older
        # one's, and its build came from the newer one, collected on 2030-01-12.
        cmdbfake._row(name="disk laptop-07", host="laptop-07.example.test",
                      data_state="at-rest", source="example_escrow",
                      source_name="Example key escrow export", collected_at="2030-01-05",
                      verdict="strong",
                      extra={"host_type": "Laptop", "os_version": "7.2.41",
                             "os_collected_at": "2030-01-12",
                             "os_source_name": "Example device list, file dated 2030-01-12"}),
        cmdbfake._row(name="agent laptop-07", host="laptop-07.example.test",
                      data_state="at-rest", source="example_agent",
                      source_name="Example endpoint agent", collected_at="2030-01-09",
                      verdict="strong",
                      extra={"host_type": "Laptop", "os_version": "6.9.12"}),
        # A collection date that is not a date leaves the row's own.
        cmdbfake._row(name="disk laptop-08", host="laptop-08.example.test",
                      data_state="at-rest", source="example_escrow",
                      source_name="Example key escrow export", collected_at="2030-01-05",
                      verdict="strong",
                      extra={"host_type": "Laptop", "os_version": "7.2.41",
                             "os_collected_at": "not recorded"}),
    ]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))
    assert _os_facts(register, "laptop-07.example.test") == {
        ("7.2.41", "2030-01-12", "Example device list, file dated 2030-01-12"),
        ("6.9.12", "2030-01-09", "Example endpoint agent")}
    # The newer build is published; the row's other facts keep its own date
    # and source, and a row naming no source for its build keeps its own.
    published = _value(register, "laptop-07.example.test", "os_version")
    assert (published.value, published.actor) == (
        "7.2.41", "Example device list, file dated 2030-01-12")
    item = _item(register, "laptop-07.example.test").key
    assert {a.valid_at for a in register.assertions
            if a.item == item and a.attribute == "hostname"
            and a.actor.name == "Example key escrow export"} == {"2030-01-05"}
    assert _os_facts(register, "laptop-08.example.test") == {
        ("7.2.41", "2030-01-05", "Example key escrow export")}


def test_an_os_name_is_dated_and_credited_by_the_export_it_came_from(tmp_path):
    named = {"host_type": "Laptop", "os": "Examplix", "os_version": "7.2.41",
             # The build came from the older export; the name from the newer one.
             "os_collected_at": "2030-01-05",
             "os_name_collected_at": "2030-01-12",
             "os_name_source_name": "Example device list, file dated 2030-01-12"}
    rows = [
        cmdbfake._row(name="disk laptop-07", host="laptop-07.example.test",
                      data_state="at-rest", source="example_escrow",
                      source_name="Example key escrow export", collected_at="2030-01-05",
                      verdict="strong", extra=named),
        # A name date that is not a date leaves the row's own.
        cmdbfake._row(name="disk laptop-08", host="laptop-08.example.test",
                      data_state="at-rest", source="example_escrow",
                      source_name="Example key escrow export", collected_at="2030-01-05",
                      verdict="strong",
                      extra={**named, "os_name_collected_at": "not recorded",
                             "os_name_source_name": ""}),
    ]
    register = cmdb.build(cmdbfake.write_observation(tmp_path, assets=rows))

    def facts(host, attribute):
        item = _item(register, host).key
        return {(a.value, a.valid_at, a.actor.name) for a in register.assertions
                if a.item == item and a.attribute == attribute}

    # The name takes its own export's date and name, not the build's or the row's.
    assert facts("laptop-07.example.test", "os") == {
        ("Examplix", "2030-01-12", "Example device list, file dated 2030-01-12")}
    assert facts("laptop-07.example.test", "os_version") == {
        ("7.2.41", "2030-01-05", "Example key escrow export")}
    assert facts("laptop-08.example.test", "os") == {
        ("Examplix", "2030-01-05", "Example key escrow export")}
