"""Every reader of a supplied file says what it must hold, and says so when one does not.

Two checks. The first reads each library reader's source: a module that opens a
file declares it in ``READS`` and reads it through
:mod:`takestock.readers._table`, or is named here with the reason it checks the
file itself. The second runs each of them, and each built-in collector that
reads a supplied file, over a small synthetic export of its own, damages one
thing at a time, and expects exactly one more coverage gap than the whole
export gives.
"""

from __future__ import annotations

import ast
import csv
import dataclasses
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import openpyxl  # type: ignore[import-untyped]
import pytest
from dnsfake import RESOLVERS, dig_text
from entra_helpers import ctx

from takestock import config, coverage
from takestock.collectors import dns_zones, netdev, software_inventory, ssh_audit, winrm_config
from takestock.readers import (
    MODULES,
    _table,
    azure_resource_graph,
    commvault,
    entra_app_credentials,
    entra_audit,
    entra_auth_methods,
    entra_privileged_groups,
    entra_signins,
    entra_workload_signins,
    exo_client_access,
    exo_connector_messages,
    exo_outbound_protection,
    falcon,
    falcon_accounts,
    falcon_connections,
    falcon_disk_encryption,
    falcon_dns,
    falcon_endpoint_events,
    falcon_environment,
    falcon_estate_coverage,
    falcon_http,
    falcon_logins,
    falcon_logon_events,
    falcon_sha1_signed_modules,
    falcon_software,
    falcon_system_resources,
    falcon_tls_clienthello,
    falcon_vulnerabilities,
    falcon_windows_os_security,
    falcon_zta,
    m365_bitlocker,
    oracle_tde,
    prtg_sensors,
    rvtools,
    vmware,
    vsphere_lists,
)

READERS = Path(_table.__file__).parent

#: Readers that open a file themselves and check it themselves, and why. Each has tests of its
#: own for the files its case here does not hold.
OWN_CHECK: dict[str, str] = {
    "cyclonedx": "a bill of materials in JSON",
    "exchange_online": "JSON files with a manifest of counts (test_reader_exchange_online.py)",
    "falcon_windows_os_security": "a second reading in JSON",
    "falcon_zta": "events in JSON, or in a CSV of any of three shapes",
    "openshift_export": "fixed-width tables printed by oc",
    "prtg_sensors": "tables in XML or CSV, some with a total of their own",
    "rvtools": "sheets of Excel workbooks",
    "software_support": "a YAML manifest beside the profile, which names the CSV files",
}

#: The built-in collectors that read a supplied table. Zone files and ssh-audit's JSON are text,
#: damaged further down.
BUILT_IN = {"netdev": netdev, "winrm_config": winrm_config,
            "software_inventory": software_inventory, "dns_zones": dns_zones}

#: takestock modules outside ``readers/`` that a reader imports and that open a file, and why.
OPENED_ELSEWHERE: dict[str, str] = {
    "config": "takestock's own tables, and the target profile",
    "flows": "a register in JSON or in a page; one in CSV is read through _table (test_flows.py)",
    "model": "results it writes",
}

#: Calls that open or parse a file, by the name called.
OPENS = frozenset({"open", "read_text", "read_bytes", "DictReader", "reader", "ZipFile",
                   "load_workbook", "iterparse"})


def unchecked_calls(source: str) -> list[str]:
    """The calls in a module that open a file without :func:`_table.read_checked`."""
    out = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Name) and ast.unparse(f) in OPENS:
            out.append(f"{ast.unparse(f)} at line {node.lineno}")
        elif isinstance(f, ast.Attribute):
            owner = ast.unparse(f.value) if isinstance(f.value, ast.Name) else ""
            if f.attr in OPENS:
                out.append(f"{owner}.{f.attr} at line {node.lineno}")
    return out


def _source(name: str) -> str:
    return (READERS / f"{name}.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", MODULES)
def test_a_reader_that_opens_a_file_declares_it(name):
    found = unchecked_calls(_source(name))
    assert not found or name in OWN_CHECK, (
        f"{name} opens a file without saying what it must hold ({'; '.join(found)}): declare it "
        "in READS and read it with _table.read_checked or _table.open_checked")
    module = __import__(f"takestock.readers.{name}", fromlist=["READS"])
    if found or "_checked(" in _source(name):
        assert module.READS, f"{name} declares nothing in READS"
        assert all(isinstance(s, _table.ReadSpec) for s in module.READS.values())


@pytest.mark.parametrize("name", sorted(set(BUILT_IN) - {"dns_zones"}))
def test_a_built_in_collector_opens_its_table_checked(name):
    assert not unchecked_calls(Path(BUILT_IN[name].__file__).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", OWN_CHECK)
def test_a_reader_named_as_checking_its_own_file_opens_one(name):
    assert name in MODULES and unchecked_calls(_source(name)), f"take {name} out of OWN_CHECK"


def test_the_shared_helpers_open_no_file_unchecked():
    for path in READERS.glob("_*.py"):
        if path.name not in ("_table.py", "__init__.py"):
            assert not unchecked_calls(path.read_text(encoding="utf-8")), path.name


def test_each_label_named_is_one_a_case_holds():
    for reader, name, field in CHANGES_A_LABEL:
        assert CASES[reader].files[name].row[field]


def helpers(source: str) -> set[str]:
    """The takestock modules outside ``readers/`` that a module in it imports."""
    out = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.level == 2:
            names = [a.name for a in node.names]
            out |= {f"{node.module}.{n}" for n in names} | {node.module} if node.module else set(names)
    return {m for m in out if (READERS.parent / (m.replace(".", "/") + ".py")).exists()}


def test_a_file_opened_by_a_module_a_reader_imports_is_seen():
    found = {m for path in READERS.glob("*.py") for m in helpers(path.read_text(encoding="utf-8"))}
    opens = {m for m in found if unchecked_calls(
        (READERS.parent / (m.replace(".", "/") + ".py")).read_text(encoding="utf-8"))}
    assert {"flows", "config", "collectors.software_inventory"} <= found
    assert opens == set(OPENED_ELSEWHERE), "check the file with _table, or name the module and why"


@pytest.mark.parametrize("call", [
    "path.open()", "open(path)", "csv.DictReader(f)", "zipfile.ZipFile(path)",
    "openpyxl.load_workbook(path)", "path.read_text()"])
def test_each_way_of_opening_a_file_is_seen(call):
    assert unchecked_calls(f"x = {call}")


# ── each reader, over an export with one thing wrong ────────────────────────

CONTEXT = dataclasses.replace(ctx(falcon_logon_events.PLUGIN, None),
                              port_table=config.load_port_encryption(),
                              baseline=config.load_baseline())


@dataclasses.dataclass
class File:
    """One export: where the reader is told of it, and a row as field to value.

    ``{n}`` in a value is the row's number. ``at`` is ``input``, ``folder``
    for a file in the folder the input names, or the path of a setting, its
    keys joined by dots. ``absent`` is what the gap says when the file is not
    there, where that is not the file's name.
    """

    at: str
    row: Mapping[str, str]
    heads: Mapping[str, Any]
    rows: int = 4
    absent: str = ""


@dataclasses.dataclass
class Case:
    module: Any
    files: dict[str, File]
    settings: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    #: The main input as text, for a reader that checks that file itself.
    given: str = ""
    #: How a built-in collector is run, from the target profile and the workspace.
    collect: Callable[[dict, Path], Any] | None = None


def _own(module: Any) -> dict[str, dict[str, str]]:
    """Headings for a reader whose fields are the headings themselves."""
    return {name: {f: f for f in spec.fields()} for name, spec in module.READS.items()}


def _case(module: Any, rows: Mapping[str, Mapping[str, str]], at: Mapping[str, str],
          settings: Mapping[str, Any] | None = None, heads: Mapping[str, Any] | None = None,
          absent: Mapping[str, str] | None = None) -> Case:
    heads = heads or module.HEADINGS
    return Case(module, {k: File(at[k], row, heads.get(k, heads), absent=(absent or {}).get(k, ""))
                         for k, row in rows.items()}, settings or {})


_SIGNIN = {"account": "user-{n}", "machine": "pc-{n}", "sensor_id": "a{n}", "logon_type": "10",
           "count": "{n}"}
_HOST = {"machine": "pc-{n}", "sensor_id": "a{n}", "groups": "Live"}
_EVENT = {"Date (UTC)": "2030-01-0{n}T00:00:00Z", "Request ID": "r{n}", "Correlation ID": "c{n}",
          "Status": "Success", "Application": "Example", "Application ID": "app-{n}",
          "Resource": "Example", "Conditional Access": "Success"}
_AUDIT = {"Date (UTC)": "2030-01-0{n}T00:00:00Z", "Category": "UserManagement",
          "Service": "Core Directory", "Activity": "Update user", "Result": "success",
          "ResultReason": "", "ActorType": "User"}
_BLANK = dict.fromkeys(entra_audit.READS["role_changes"].fields(), "")
_APP = {"AppId": "app-{n}", "AppDisplayName": "Example {n}", "PermissionsOfInterest": ""}
_MESSAGE = {"date_utc": "2030-01-0{n}", "direction": "Outbound", "tls_version": "TLS1.3",
            "connector_name": "Relay", "connector_type": "Partner",
            "sender_address": "sales@gadgets.example", "recipient_address": "orders@widgets.example"}
_PLATFORM = {"machine": "pc-{n}", "os": "Windows 99"}
_PLATFORM_HEADS = {"machine": "hostname", "os": "os_version"}
_TYPE = {"sensor_id": "a{n}", "machine_type": "Server"}
CASES: dict[str, Case] = {
    # Every listener is on one machine, so that a row left out changes no other gap's count.
    "falcon": _case(
        falcon,
        {"listeners": {"host": "pc-1", "sensor_id": "a1", "port": "{n}/tcp", "program": "agent",
                       "bind_scope": "all-interfaces", "address_family": "ipv6", "events": "{n}"},
         "accepts": {"host": "pc-1", "sensor_id": "a1", "port": "{n}/tcp", "program": "agent",
                     "events": "{n}"},
         "hosts": {"sensor_id": "a1", "host": "pc-1", "os": "Example OS",
                   "machine_type": "Server"},
         "host_types": _TYPE},
        {"listeners": "input", **{k: k for k in ("accepts", "hosts", "host_types")}},
        heads=falcon._TABLES),
    "falcon_zta": dataclasses.replace(
        _case(falcon_zta, {"host_types": _TYPE}, {"host_types": "host_types"}),
        given=json.dumps([{
            "aid": "a1", "hostname": "pc-1", "os_version": "Example OS", "event_platform": "Win",
            "product_type_desc": "Server",
            "assessments": dict.fromkeys(falcon_zta.CONTROLS, "yes")}])),
    "falcon_windows_os_security": _case(
        falcon_windows_os_security,
        {"machines": {"machine": "pc-{n}", "mac": "x", **{
            field: "Enabled" for field, _ in falcon_windows_os_security.CONTROLS}},
         "platforms": _PLATFORM},
        {"machines": "input", "platforms": "platforms.file"},
        heads={"machines": falcon_windows_os_security.HEADINGS, "platforms": _PLATFORM_HEADS}),
    "falcon_logins": _case(
        falcon_logins,
        dict.fromkeys(falcon_logins.READS, {
            "account": "user-{n}", "account_type": "Domain", "logon_type": "Interactive",
            "attempts": "{n}", "suspicious": "No"}),
        {"successful": "input", "failed": "failed"}),
    "falcon_software": _case(
        falcon_software,
        {"applications": {"machine": "pc-{n}", "agent_id": "a{n}", "product": "openssl",
                          "version": "3.{n}", "last_used": ""},
         "register": {"product": "Product {n}", "match": "product{n}", "branch": "1",
                      "provides": "tls", "max_tls": "TLSv1.3",
                      "citation": "https://www.example.test/", "note": ""}},
        {"applications": "input", "register": "register"},
        heads={"applications": falcon_software.HEADINGS,
               "register": _own(falcon_software)["register"]}),
    "falcon_dns": _case(
        falcon_dns, {"names": {"name": "pc-{n}.internal", "lookups": "{n}"}}, {"names": "input"},
        heads=falcon_dns.HEADINGS),
    "falcon_tls_clienthello": _case(
        falcon_tls_clienthello,
        {"handshakes": {"machine": "pc-{n}", "agent_id": "a{n}", "server_name": "www.example.test",
                        "version": "3", "program": "agent", "count": "{n}"},
         "distribution": {"count": "{n}"}, "platforms": _PLATFORM},
        {"handshakes": "input", "distribution": "distribution", "platforms": "platforms.file"},
        settings={"platforms": {"host_column": "hostname"}},
        heads={"handshakes": falcon_tls_clienthello.HEADINGS,
               "distribution": falcon_tls_clienthello.HEADINGS, "platforms": _PLATFORM_HEADS}),
    "falcon_sha1_signed_modules": _case(
        falcon_sha1_signed_modules,
        {"events": {"machine": "pc-1", "agent_id": "a1", "count": "{n}"},
         "platforms": _PLATFORM},
        {"events": "input", "platforms": "platforms.file"},
        heads={"events": falcon_sha1_signed_modules.HEADINGS, "platforms": _PLATFORM_HEADS}),
    "falcon_logon_events": _case(
        falcon_logon_events,
        {"logons": _SIGNIN, "failures": _SIGNIN,
         "group_changes": {"event": "UserAccountAddedToGroup", "machine": "pc-{n}",
                           "sensor_id": "a{n}", "account": "500", "group": f"{544:08X}",
                           "count": "{n}"}},
        {"logons": "input", "failures": "failures", "group_changes": "group_changes"}),
    "falcon_accounts": _case(
        falcon_accounts,
        {"accounts": {"account_type": "Local", "last_logon": "Interactive",
                      "password_set": "2030-01-0{n}", "admin": "Yes"}}, {"accounts": "input"}),
    "falcon_connections": _case(
        falcon_connections,
        {"connections": {"agent_id": "a{n}", "machine": "pc-{n}", "port": "23", "count": "{n}"}},
        {"connections": "input"}),
    "falcon_http": _case(
        falcon_http,
        {"requests": {"agent_id": "a{n}", "machine": "pc-{n}", "host_header": "www.example.test",
                      "port": "8080", "program": "agent.exe", "count": "{n}"}},
        {"requests": "input"}),
    "falcon_endpoint_events": _case(
        falcon_endpoint_events,
        {"devices": {"event": "DcUsbDeviceConnected", "machine": "pc-{n}", "sensor_id": "a{n}",
                     "manufacturer": "Example", "product": "Stick", "count": "{n}"},
         "sensor_events": {"event": "Other", "machine": "pc-{n}", "sensor_id": "a{n}",
                           "count": "{n}"}},
        {"devices": "input", "sensor_events": "sensor_events"}),
    "falcon_disk_encryption": _case(
        falcon_disk_encryption,
        {"drives": {"machine": "pc-{n}", "platform": "Windows", "status": "Encrypted",
                    "encrypted_count": "1", "unencrypted_count": "0", "encrypted_drives": "C:",
                    "unencrypted_drives": ""},
         "escrow": {"DeviceName": "pc-{n}"}},
        {"drives": "input", "escrow": "escrow"},
        heads={"drives": falcon_disk_encryption.HEADINGS, "escrow": {"DeviceName": "DeviceName"}}),
    "m365_bitlocker": _case(
        m365_bitlocker,
        {"escrow": {"DeviceName": "pc-{n}", "IsEncrypted": "True", "EscrowRecordFound": "True",
                    "EscrowRecordCount": "1", "NewestEscrowDateUtc": "2030-01-0{n}",
                    "RiskState": "", "SerialNumber": "S{n}", "OSVersion": "99.9",
                    "Manufacturer": "Example", "Model": "One", "ComplianceState": "compliant",
                    "ManagementAgent": "mdm"},
         "encryption_report": {"Device name": "pc-{n}", "Encryption status": "Encrypted",
                               "TpmSpecificationVersion": "2.0", "Encryption readiness": "Ready",
                               "BitLocker State": "", "Profile state summary": "Compliant"},
         "managed_devices": {"Device name": "pc-{n}", "OS": "Windows",
                             "OS version": "99.9", "SkuFamily": "Pro"},
         "directory_devices": {"operatingSystem": "Windows", "isManaged": "True",
                               "trustType": "AzureAd"},
         "escrow_missing": {"DeviceName": "pc-{n}"},
         "cross_check": {"host": "pc-{n}", "status": "Encrypted"}},
        {"escrow": "input", "cross_check": "cross_check.file",
         **{k: k for k in ("encryption_report", "managed_devices", "directory_devices",
                           "escrow_missing")}},
        heads={**_own(m365_bitlocker), "cross_check": {"host": "Device name",
                                                       "status": "Encryption status"}}),
    "falcon_estate_coverage": _case(
        falcon_estate_coverage,
        {"hosts": {**_HOST, "sensor_version": "8.2.{n}", "machine_type": "Server",
                   "platform": "Linux", "criticality": "High"},
         "discovered": {"manufacturer": "Example Ltd"},
         "rfm": {"machine": "pc-{n}", "sensor_id": "a{n}", "rfm": "no"},
         "heartbeats": {"sensor_id": "a{n}", "timestamp": "2030-01-0{n}T00:00:00Z",
                        "count": "{n}"},
         "unsupported": {"name": "cam-{n}", "manufacturer": "Example Ltd", "confidence": "Low",
                         "review_status": "Pending", "last_seen": "2030-01-0{n}"}},
        {"hosts": "input", **{k: k for k in ("discovered", "rfm", "heartbeats", "unsupported")}},
        settings={"unreviewed": "pending", "environment": {"production": ["live"]}},
        heads=falcon_estate_coverage.TABLES),
    "falcon_environment": _case(
        falcon_environment, {"hosts": _HOST}, {"hosts": "input"},
        settings={"environment": {"production": ["live"]}}, heads=falcon_estate_coverage.TABLES),
    "entra_signins": _case(
        entra_signins,
        {"signins": {**_EVENT, "Username": "user-{n}@example.test", "Compliant": "true",
                     "Client app": "Browser", "Authentication Protocol": "none",
                     "Original transfer method": "none", "Sign-in error code": "0",
                     "Authentication requirement": "Multifactor authentication"},
         "roles": {"RoleDisplayName": "Example Reader", "PrincipalType": "User",
                   "PrincipalUserPrincipalName": "user-{n}@example.test"}},
        {"signins": "input", "roles": "roles"}, heads=_own(entra_signins)),
    "entra_auth_methods": _case(
        entra_auth_methods, dict.fromkeys(entra_auth_methods.READS, {
            "Date": "2030-01-0{n}T00:00:00Z", "Request ID": "r{n}", "Succeeded": "true",
            "Authentication method": "Password", "Result detail": "Correct password",
            "Authentication method detail": "Password in the cloud"}),
        {"interactive": "input", "noninteractive": "noninteractive"},
        heads=_own(entra_auth_methods)),
    "entra_workload_signins": _case(
        entra_workload_signins,
        {"service_principals": {
            **_EVENT, "Service principal ID": "sp-{n}", "Service principal name": "app-{n}",
            "Credential key ID": "k{n}", "Credential thumbprint": ""},
         "managed_identities": {**_EVENT, "Service principal ID": "mi-{n}",
                                "Service principal name": "app-{n}"},
         "noninteractive": {**_EVENT, "Username": "user-{n}@example.test",
                            "Client app": "Browser", "Client credential type": "none"},
         "app_credentials": {"KeyId": "k{n}", "CredentialType": "Password"}},
        {"service_principals": "input", **{k: k for k in (
            "managed_identities", "noninteractive", "app_credentials")}},
        heads=_own(entra_workload_signins)),
    "entra_audit": _case(
        entra_audit,
        {"audit": {**_BLANK, **_AUDIT}, "role_changes": {
            **_BLANK, **_AUDIT, "Category": "RoleManagement", "Activity": "Add member to role",
            "Target1Type": "Role", "Target1DisplayName": "Example Reader"}},
        {"audit": "input", "role_changes": "role_changes"}, heads={f: f for f in _BLANK}),
    "entra_privileged_groups": _case(
        entra_privileged_groups,
        {"members": {"group_id": "g{n}", "group_name": "Group {n}", "member_id": "m{n}",
                     "member_type": "User", "member_upn": "user-{n}@example.test",
                     "account_enabled": "true"},
         "roles": {"RoleDisplayName": "Example Reader", "PrincipalId": "g{n}",
                   "PrincipalType": "Group", "PrincipalDisplayName": "Group {n}"}},
        {"members": "input", "roles": "roles"}, heads=_own(entra_privileged_groups)),
    "entra_app_credentials": _case(
        entra_app_credentials,
        {"credentials": {**_APP, "CredentialType": "Password", "CredentialOwner": "Application",
                         "CredentialDisplayName": "key", "StartDateTimeUtc": "2030-01-0{n}",
                         "EndDateTimeUtc": "2031-01-0{n}"},
         "applications": {**_APP, "ApplicationCreatedDateUtc": "2029-01-0{n}",
                          "ServicePrincipalCreatedDateUtc": "2029-01-0{n}"},
         "permissions": {"AppId": "app-{n}", "PermissionValue": "Example.Read",
                         "ResourceName": "Example"}},
        {"credentials": "input", "applications": "applications", "permissions": "permissions"},
        heads=_own(entra_app_credentials)),
    "azure_resource_graph": _case(
        azure_resource_graph,
        {"resources": {"name": "vault{n}", "type": "microsoft.keyvault/vaults",
                       "subscription": "s{n}", **dict.fromkeys((
                           "tls_floor", "https_only", "public_network", "anonymous_blob",
                           "key_source", "disk_encryption", "disk_encryption_set", "rbac"), "")},
         "subscriptions": {"subscriptionId": "s{n}", "name": "Subscription {n}"}},
        {"resources": "input", "subscriptions": "subscriptions"},
        heads={"resources": azure_resource_graph.HEADINGS,
               "subscriptions": _own(azure_resource_graph)["subscriptions"]}),
    "falcon_vulnerabilities": _case(
        falcon_vulnerabilities,
        {"vulnerabilities": {
            "machine": "pc-{n}", "os": "Example OS", "machine_type": "Server",
            "criticality": "High", "status": "open", "created": "2030-01-0{n}T00:00:00Z",
            "cve": "CVE-2030-X{n}", "description": "A flaw.", "severity": "LOW", "score": "2.{n}",
            "exploit": "0", "kev": "true", "kev_due": "2031-01-0{n}", "product": "openssl",
            "versions": "9.{n}"}},
        {"vulnerabilities": "input"}),
    "falcon_system_resources": _case(
        falcon_system_resources,
        {"machines": {"machine": "pc-{n}", "os": "Example OS", "bios_manufacturer": "Example",
                      "bios_version": "X1 Ver. {n}"}}, {"machines": "input"}),
    "commvault": _case(
        commvault,
        {"copies": {"storage_policy": "Policy {n}", "storage_pool": "Pool", "copy_name": "One",
                    "enabled": "Yes", "cipher": "AES", "key_length": "256",
                    "key_management": "CommServe database"}},
        {"copies": "input"}, heads=commvault.COLUMNS),
    "oracle_tde": _case(
        oracle_tde,
        {"databases": {"db_name": "DB{n}", "db_unique_name": "DB{n}", "host": "db-{n}",
                       "wallet_status": "OPEN", "wallet_type": "FILE", "algorithm": "AES256",
                       "encrypted": "{n}", "tablespaces": "9"}},
        {"databases": "input"}, heads=oracle_tde.COLUMNS),
    "vmware": _case(
        vmware,
        {"machines": {"scope": "vm", "name": "vm-{n}", "encrypted": "yes", "key_provider": "keys",
                      "key_provider_type": "Standard", "cipher": ""}},
        {"machines": "input"}, heads=vmware.COLUMNS),
    "exo_client_access": _case(
        exo_client_access,
        {"mailboxes": {**{p[0]: "True" for p in exo_client_access.PROTOCOLS}, "Cmdlet": "Example",
                       "RecipientTypeDetails": "UserMailbox",
                       "SmtpClientAuthenticationDisabled": "True"},
         "transport": {"SmtpClientAuthenticationDisabled": "True"},
         "policies": {"Name": "Policy {n}"}},
        {"mailboxes": "input", "transport": "transport", "policies": "policies"},
        heads=_own(exo_client_access)),
    "exo_connector_messages": _case(
        exo_connector_messages, {"messages": _MESSAGE}, {"messages": "input"},
        heads=_own(exo_connector_messages)),
    "exo_outbound_protection": _case(
        exo_outbound_protection,
        {"counts": {"Date": "2030-01-0{n}", "SecurityType": "TLS-only",
                    "CountOfSecuredMessages": "{n}"}, "messages": _MESSAGE},
        {"counts": "input", "messages": "messages"}, heads=_own(exo_outbound_protection)),
    "vsphere_lists": _case(
        vsphere_lists,
        {vsphere_lists.VM_LIST: {
            "Name": "vm-{n}", "State": "Powered On", "Managed By": "", "Guest OS": "Example OS",
            "Encryption": "No", "TPM": "false", "VBS": "false"},
         vsphere_lists.HOST_LIST: {
             "Name": "esx-{n}", "Version": "8.0.9", "Cluster": "c",
             "Certificate Valid To": "Mar {n}, 2031 10:15 AM"},
         vsphere_lists.DATASTORE_LIST: {
             "Name": "ds-{n}", "Type": "VMFS 6", "Device": "", "Capacity": "{n} TB",
             "Access": "Multiple hosts"},
         "makers": {"prefix": "A0B1C{n}", "maker": "Example Storage"}},
        {**dict.fromkeys(vsphere_lists.LISTS, "folder"), "makers": "makers"},
        settings={"sites": ["(unnamed)"]}, heads=_own(vsphere_lists),
        absent={vsphere_lists.VM_LIST: "no virtual machine list for (unnamed)",
                vsphere_lists.HOST_LIST: "no host list for (unnamed)",
                vsphere_lists.DATASTORE_LIST: "no datastore list for (unnamed)"}),
}

ZONE = """$ORIGIN example.test.
@ IN SOA ns1 host (1 2
                   3 4 5)
www IN A 192.0.2.1
note IN TXT "a note"
"""


def _zones(target: dict, root: Path) -> Any:
    folder = root / "inbox" / "dns-zones"
    folder.mkdir(parents=True, exist_ok=True)
    if not list(folder.glob("*.zone")):
        (folder / "example.test.zone").write_text(ZONE, encoding="utf-8")
    return dns_zones.collect(target, root, [], reader=lambda *_: dig_text("NOERROR"),
                             resolvers=RESOLVERS)


CASES |= {
    "netdev": dataclasses.replace(_case(
        netdev,
        {"devices": {"device": "sw-{n}", "control": "ssh-mgmt", "device_class": "switch",
                     "state": "enabled", "algorithms": "aes256-ctr", "key_custody": "device"}},
        {"devices": "netdev_inbox.devices"}, settings={"netdev_inbox": {"expect": []}}),
        collect=netdev.collect),
    "winrm_config": dataclasses.replace(_case(
        winrm_config,
        {"export": {"hostname": "app-{n}", "host_id": "a{n}",
                    **dict.fromkeys(winrm_config.SETTINGS, "false")}},
        {"export": "winrm_inbox.export"}), collect=winrm_config.collect),
    "software_inventory": dataclasses.replace(_case(
        software_inventory,
        {"export": {"host": "app-{n}", "product": "OpenSSL", "version": "3.0.{n}"}},
        {"export": "software_inbox.export"}, heads=software_inventory._COLUMNS),
        collect=software_inventory.collect),
    "dns_zones": dataclasses.replace(_case(
        dns_zones, {"resolved_names": {"name": "www-{n}.example.test"}},
        {"resolved_names": "dns_zones.resolved_names"}, heads={"name": "name"}),
        collect=_zones),
}

# Fewer devices than machines, so that a host row left out does not also open a coverage gap.
CASES["falcon_estate_coverage"].files["discovered"].rows = 2


def test_every_reader_that_declares_a_file_has_a_case():
    declared = {n for n in MODULES if hasattr(
        __import__(f"takestock.readers.{n}", fromlist=["READS"]), "READS")}
    assert declared | set(BUILT_IN) == set(CASES) | set(OWN_CHECK)
    for name, case in CASES.items():
        assert set(case.files) <= set(case.module.READS), name
        assert set(case.files) == set(case.module.READS) or name in OWN_CHECK, name


def _first(heading: Any) -> str:
    return str(heading[0]) if isinstance(heading, (list, tuple)) else str(heading)


def table(file: File) -> list[list[str]]:
    """The export as rows of cells, its first column one no reader reads."""
    fields = [f for f in file.row if f in file.heads]
    return [["Unused", *(_first(file.heads[f]) for f in fields)]] + [
        ["x", *(file.row[f].replace("{n}", str(n)) for f in fields)]
        for n in range(1, file.rows + 1)]


def _write(path: Path, rows: list[list[str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows(rows)


def outcome(tmp_path: Path, case: Case, damaged: str = "",
            damage: Callable[[Path, list[list[str]]], None] = _write,
            ) -> tuple[list[str], list[coverage.Gap]]:
    """What the reader writes and its gaps, with ``damage`` writing the file ``damaged``."""
    settings: dict[str, Any] = {k: v for k, v in case.settings.items()}
    given: Path | None = None
    if case.given:
        given = tmp_path / "given.txt"
        given.write_text(case.given, encoding="utf-8")
    for name, file in case.files.items():
        path = tmp_path / ("folder" if file.at == "folder" else "") / f"{name}.csv"
        path.parent.mkdir(exist_ok=True)
        path.unlink(missing_ok=True)
        (damage if name == damaged else _write)(path, table(file))
        if file.at == "input":
            given = path
        elif file.at == "folder":
            given = path.parent
        else:
            *outer, last = file.at.split(".")
            place = settings
            for key in outer:
                place[key] = dict(place.get(key) or {})
                place = place[key]
            place[last] = str(path)
    if case.collect:
        records, gaps = case.collect(settings, tmp_path)[:2]
        return [repr(r) for r in records], list(gaps)
    context = dataclasses.replace(CONTEXT, plugin=case.module.PLUGIN, input=given,
                                  settings=settings)
    out = case.module.PLUGIN.step(context)
    return [*(repr(r) for r in out.records), repr(out.annotations)], list(out.gaps)


def run(tmp_path: Path, case: Case, damaged: str = "",
        damage: Callable[[Path, list[list[str]]], None] = _write) -> list[coverage.Gap]:
    """The reader's gaps over its export, with ``damage`` writing the file ``damaged``."""
    return outcome(tmp_path, case, damaged, damage)[1]


def _new(tmp_path: Path, case: Case, name: str,
         damage: Callable[[Path, list[list[str]]], None]) -> list[coverage.Gap]:
    before = {str(g) for g in run(tmp_path, case)}
    return [g for g in run(tmp_path, case, name, damage) if str(g) not in before]


def _renamed(*headings: str) -> Callable[[Path, list[list[str]]], None]:
    def damage(path: Path, rows: list[list[str]]) -> None:
        _write(path, [[f"renamed {h}" if h in headings or not headings else h for h in rows[0]],
                      *rows[1:]])
    return damage


FILES = [pytest.param(case, name, id=f"{reader}-{name}")
         for reader, case in CASES.items() for name in case.files]


def _heads(case: Case, name: str, group: _table.Fields) -> list[str]:
    file = case.files[name]
    fields = (group,) if isinstance(group, str) else group
    return [_first(file.heads[f]) for f in fields if f in file.row]


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_whole_export_says_nothing(tmp_path, case, name):
    said = " ".join(run(tmp_path, case))
    assert f"{name}.csv" not in said


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_missing_column_is_one_gap_that_names_it(tmp_path, case, name):
    spec = case.module.READS[name]
    for group in [*spec.needed, *spec.optional]:
        heads = _heads(case, name, group)
        assert heads, f"the case has no value for {group}"
        new = _new(tmp_path, case, name, _renamed(*heads))
        assert len(new) == 1, (group, new)
        assert heads[0] in new[0] and f"{name}.csv" in new[0]
        assert new[0].impact and new[0].harvest


#: Columns whose loss alone changes a row and gives no gap, and why none is owed. Nothing is
#: counted, matched or graded by any of them.
CHANGES_A_LABEL: dict[tuple[str, str, str], str] = {
    ("falcon_windows_os_security", "machines", "mac"): "the scope row lists the columns not read",
    ("entra_workload_signins", "service_principals", "Service principal name"):
        "the row is named by the application, which is the other column that will do",
    ("commvault", "copies", "storage_policy"): "the row is named by the pool",
    ("commvault", "copies", "storage_pool"): "the row is named by the policy",
    ("commvault", "copies", "copy_name"): "the row is named by the policy alone",
    ("oracle_tde", "databases", "db_unique_name"): "the row is named by the other name",
    ("oracle_tde", "databases", "db_name"): "the row is named by the other name",
    ("vmware", "machines", "key_provider"): "the row says the provider is not recorded",
    ("exo_client_access", "mailboxes", "Cmdlet"): "the scope row says the command is unrecorded",
    ("netdev", "devices", "device_class"): "the row is flagged device-class-unstated",
    ("winrm_config", "export", "host_id"): "the row is joined by the host's name",
}


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_column_read_beside_another_is_missed_only_where_it_changes_nothing(tmp_path, case, name):
    """One of several that will do, or one the reader reports itself: renamed alone, it gives the
    rows it gave before, or a gap."""
    spec = case.module.READS[name]
    reader = case.module.__name__.rpartition(".")[2]
    file = case.files[name]
    rows, gaps = outcome(tmp_path, case)
    for field in dict.fromkeys([*(f for g in spec.needed if not isinstance(g, str) for f in g),
                                *spec.also]):
        if (reader, name, field) in CHANGES_A_LABEL or not (file.row.get(field) and field in file.heads):
            continue
        got, said = outcome(tmp_path, case, name, _renamed(_first(file.heads[field])))
        new = {str(g) for g in said} - {str(g) for g in gaps}
        assert got == rows or len(new) == 1, (field, new)


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_needed_column_blank_after_the_first_row_is_counted_and_said(tmp_path, case, name):
    spec = case.module.READS[name]
    for group in spec.needed:
        if group in spec.may_be_blank or group in spec.keys or group in spec.counts:
            continue
        heads = _heads(case, name, group)

        def damage(path: Path, rows: list[list[str]], heads: list[str] = heads) -> None:
            blank = {rows[0].index(h) for h in heads}
            _write(path, [*rows[:2], *(["" if i in blank else c for i, c in enumerate(r)]
                                       for r in rows[2:])])

        left = case.files[name].rows - 1
        new = [g for g in _new(tmp_path, case, name, damage)
               if f"{name}.csv" in g or group in spec.says_blank]
        assert len(new) == 1, (group, new)
        if group not in spec.says_blank:
            assert f"{left} row{'s have' if left > 1 else ' has'} nothing under {heads[0]}" in new[0]


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_file_with_no_heading_known_is_one_gap_that_repeats_none_of_it(tmp_path, case, name):
    new = _new(tmp_path, case, name, _renamed())
    assert len(new) == 1, new
    assert "none of its headings" in new[0] and "renamed" not in new[0]


def _workbook(path: Path, rows: list[list[str]]) -> None:
    book = openpyxl.Workbook()
    book.active.title = "vInfo"
    for row in rows:
        book.active.append(row)
    book.save(path)


#: ``openshift_export`` is not here: it gives the first line it could not read, to find it by.
@pytest.mark.parametrize(("module", "key", "write"), [
    (falcon_zta, "", _write), (prtg_sensors, "", _write), (prtg_sensors, "readings", _write),
    (prtg_sensors, "devices", _write), (rvtools, "", _workbook)])
def test_a_reader_that_checks_its_own_table_repeats_none_of_a_first_row_of_data(
        tmp_path, module, key, write):
    path = tmp_path / ("given.xlsx" if write is _workbook else "given.csv")
    write(path, [["77", "private note", "ok"], ["78", "private note", "ok"]])
    main = path
    if key:
        main = tmp_path / "sensors.csv"
        _write(main, [["ID", "Type", "Status", "Parent ID"], ["1", "Ping", "3", "2"]])
    out = module.PLUGIN.step(dataclasses.replace(
        CONTEXT, plugin=module.PLUGIN, input=main, settings={key: str(path)} if key else {}))
    said = [g for g in out.gaps if path.name in g]
    assert said and not any("private" in g or "77" in g for g in out.gaps), said


def _absent(path: Path, rows: list[list[str]]) -> None:
    """No file."""


def _empty(path: Path, rows: list[list[str]]) -> None:
    path.write_bytes(b"")


def _utf16(path: Path, rows: list[list[str]]) -> None:
    _write(path, rows)
    path.write_bytes(path.read_text(encoding="utf-8").encode("utf-16"))


def _not_text(path: Path, rows: list[list[str]]) -> None:
    _write(path, rows)
    path.write_bytes(path.read_bytes() + b"\xff\xff\xff")


def _headings_only(path: Path, rows: list[list[str]]) -> None:
    _write(path, rows[:1])


def _last_row_cut(path: Path, rows: list[list[str]]) -> None:
    _write(path, [*rows[:-1], rows[-1][:1]])


def _last_cell_cut(path: Path, rows: list[list[str]]) -> None:
    _write(path, [*rows[:-1], rows[-1][:-1]])


def _cut_past_every_column(path: Path, rows: list[list[str]]) -> None:
    """In a column no reader reads, after all those it does."""
    _write(path, [[*rows[0], "Comment", "Updated"], *([*r, "y", "z"] for r in rows[1:-1]),
                  [*rows[-1], "y"]])


def _row_cut(path: Path, rows: list[list[str]]) -> None:
    _write(path, [rows[0], [*rows[1], "", "extra"], *rows[2:]])


def _open_quote(path: Path, rows: list[list[str]]) -> None:
    _write(path, rows[:-1])
    with path.open("a", encoding="utf-8") as fh:
        fh.write('"' + ",".join(rows[-1]))


@pytest.mark.parametrize("damage", [_absent, _empty, _utf16, _not_text, _headings_only, _last_row_cut,
                                    _last_cell_cut, _cut_past_every_column, _row_cut, _open_quote])
@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_damaged_file_is_one_gap_that_names_it(tmp_path, case, name, damage):
    if damage is _headings_only and case.module.READS[name].empty_is_an_answer:
        pytest.skip("headings with no rows are an answer here")
    if damage is _utf16 and case.module.READS[name].utf16:
        assert run(tmp_path, case, name, damage) == run(tmp_path, case)
        return
    new = _new(tmp_path, case, name, damage)
    assert len(new) == 1, new
    assert ((damage is _absent and case.files[name].absent) or f"{name}.csv") in new[0]
    if damage in (_last_row_cut, _last_cell_cut, _cut_past_every_column, _open_quote):
        assert "stops short" in new[0]


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_cell_that_cannot_be_read_is_counted_and_said(tmp_path, case, name):
    spec = case.module.READS[name]
    for field in (*spec.counts, *spec.numbers, *spec.dates, *spec.forms):
        head = _first(case.files[name].heads[field])

        def damage(path: Path, rows: list[list[str]], head: str = head) -> None:
            at = rows[0].index(head)
            _write(path, [rows[0], [*rows[1][:at], "n/k", *rows[1][at + 1:]], *rows[2:]])

        new = _new(tmp_path, case, name, damage)
        assert len(new) == 1, (field, new)
        assert f"1 cell under {head}" in new[0]


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_row_about_nothing_is_counted_and_said(tmp_path, case, name):
    for group in case.module.READS[name].keys:
        heads = _heads(case, name, group)

        def damage(path: Path, rows: list[list[str]], heads: list[str] = heads) -> None:
            blank = {rows[0].index(h) for h in heads}
            _write(path, [rows[0], ["" if i in blank else c for i, c in enumerate(rows[1])],
                          *rows[2:]])

        new = _new(tmp_path, case, name, damage)
        assert len(new) == 1, (group, new)
        assert "1 row with nothing under" in new[0]


@pytest.mark.parametrize(("case", "name"), FILES)
def test_a_file_that_stops_on_a_limit_may_be_short(tmp_path, case, name, monkeypatch):
    spec = case.module.READS[name]
    if not spec.limits:
        pytest.skip("no limit is known for this export")
    rows = case.files[name].rows
    for stop, expected in ((rows, 1), (rows + 1, 0)):
        monkeypatch.setitem(case.module.READS, name, dataclasses.replace(
            spec, limits=(dataclasses.replace(spec.limits[0], rows=stop),)))
        said = [g for g in run(tmp_path, case) if "may be short" in g and f"{name}.csv" in g]
        assert len(said) == expected, said


@pytest.mark.parametrize("case", CASES.values(), ids=CASES)
def test_each_limit_gives_its_source(case):
    for spec in case.module.READS.values():
        for limit in spec.limits:
            assert limit.rows > 0 and limit.what and limit.past
            assert limit.source.startswith("https://")


# ── the supplied files that are not tables ──────────────────────────────────

PRIVATE = [
    {"fqdn": "internal.example.", "type": "x/SOA", "soaRecord": {"host": "ns1.example.test"}},
    {"fqdn": "app.internal.example.", "type": "x/A", "ttl": 60,
     "aRecords": [{"ipv4Address": "192.0.2.5"}]}]
SSH = {"target": "web-01.example.test:22", "banner": {"software": "Example"},
       **{key: [{"algorithm": f"example-{key}"}] for key in ssh_audit.LISTS}}


def _text_gaps(root: Path, at: str, content: bytes) -> list[str]:
    """The gaps of the collector that reads the file ``at``, with ``content`` in it."""
    files = {"inbox/dns-zones/example.test.zone": ZONE.encode(),
             "inbox/dns-zones/private/internal.example.json": json.dumps(PRIVATE).encode(),
             "inbox/ssh-audit/web-01.json": json.dumps(SSH).encode(), at: content}
    for name, held in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(held)
    found = (ssh_audit.collect_inbox({"ssh_inbox": {"dir": str(root / "inbox/ssh-audit")}}, root)
             if "ssh-audit" in at else _zones({}, root))
    return [g for g in found[1] if "Any internal DNS zone" not in g]


def _json(value: object) -> bytes:
    return json.dumps(value).encode()


TEXT = {
    "inbox/dns-zones/example.test.zone": (ZONE.encode(), {
        "empty": (b"", "0 record(s) read"),
        "utf16": (ZONE.encode("utf-16"), "0 record(s) read and"),
        "another format": (b"<html>\n<p>Sign in\n</html>\n", "0 record(s) read and 3 line(s)"),
        "not text": (ZONE.encode() + b"x IN TXT \"\xff\xff\"\n", "3 record(s) read and 1 line(s)"),
        "an unknown record": (ZONE.encode() + b"x IN NEWTYPE 1\n", "3 record(s) read and 1 line(s)"),
        "a record cut short": (ZONE.encode() + b"x IN A", "3 record(s) read and 1 line(s)"),
        "a quote never closed": (ZONE.encode() + b'x IN TXT "cut', "3 record(s) read and 1 line(s)"),
        "a bracket never closed": (ZONE.replace(")", "").encode(), "0 record(s) read and 4 line(s)"),
    }),
    "inbox/dns-zones/private/internal.example.json": (_json(PRIVATE), {
        "empty": (b"", "private/internal.example.json: "),
        "not text": (b"\xff\xff", "private/internal.example.json: "),
        "cut": (_json(PRIVATE)[:-9], "private/internal.example.json: "),
        "another format": (_json({"value": PRIVATE}), "not a JSON list of record sets"),
        "nothing in it": (b"[]", "it holds no record set"),
        "an object that is none": (_json([*PRIVATE, "x"]), "1 of its 3 record set(s)"),
        "a renamed field": (_json([PRIVATE[0], {**PRIVATE[1], "type": "x/AAAA"}]),
                            "1 of its 2 record set(s)"),
        "a time to live in words": (_json([PRIVATE[0], {"type": "x/A", "ttl": "an hour"}]),
                                    "1 of its 2 record set(s)"),
    }),
    "inbox/ssh-audit/web-01.json": (_json(SSH), {
        "empty": (b"", "not parseable ssh-audit JSON"),
        "not text": (b"\xff\xff" + _json(SSH), "not parseable ssh-audit JSON"),
        "cut": (_json(SSH)[:-9], "not parseable ssh-audit JSON"),
        "another format": (b'{"hosts": []}', "none of ssh-audit's algorithm lists"),
        "a list missing": (_json({k: v for k, v in SSH.items() if k != "mac"}),
                           "no MAC algorithm list"),
        "a list of another form": (_json({**SSH, "kex": [{"renamed": "x"}]}),
                                   "no key-exchange algorithm list"),
    }),
}


@pytest.mark.parametrize("at", TEXT)
def test_a_whole_text_file_says_nothing(tmp_path, at):
    assert _text_gaps(tmp_path, at, TEXT[at][0]) == []


@pytest.mark.parametrize(("at", "damage"), [(at, d) for at in TEXT for d in TEXT[at][1]])
def test_a_damaged_text_file_is_one_gap_that_names_it(tmp_path, at, damage):
    content, said = TEXT[at][1][damage]
    [gap] = _text_gaps(tmp_path, at, content)
    assert Path(at).name in gap and said in gap
    assert coverage.kind_of(gap)
