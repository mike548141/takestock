"""takestock's library of readers: plug-ins for exports of named products and standard formats.

Each module here holds one reader, written to the plug-in contract
(:mod:`takestock.plugins`, ``docs/PLUGINS.md``) exactly as a reader in another
package would be. The difference is only where it lives: these ship with
takestock, so every installation has them, and a target profile names one in
its ``plugins:`` list by name alone, as it would an installed plug-in. Like any
plug-in, a library reader runs only when a profile names it.

takestock finds them here, from its own package, rather than through
installed package metadata, so a source checkout and an installed copy find
the same readers. A plug-in of the same name offered by an installed package
as well is not run by name: the profile must say which one it means (see
``docs/PLUGINS.md``).

To add a reader: its module here, with a ``PLUGIN``; the module named in
:data:`MODULES`; what each of its files must hold, in the module's ``READS``,
and each file read against it (:mod:`takestock.readers._table`); its section in
``docs/COLLECTORS.md``; tests on synthetic fixtures, and a case in
``tests/test_readers_declare_what_they_read.py``, which fails for a reader that
opens a file and declares nothing.
"""

from __future__ import annotations

from functools import cache
from importlib import import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..plugins import Plugin

#: The library's modules, in the order their readers are listed.
MODULES: tuple[str, ...] = ("cyclonedx", "oracle_tde", "commvault", "exchange_online", "vmware",
                            "rvtools", "vsphere_lists", "openshift_export", "prtg_sensors",
                            "entra_signins", "entra_auth_methods",
                            "entra_workload_signins", "entra_audit", "entra_privileged_groups",
                            "entra_app_credentials", "exo_client_access",
                            "exo_connector_messages", "exo_outbound_protection",
                            "azure_resource_graph", "m365_bitlocker", "falcon",
                            "falcon_connections", "falcon_http", "falcon_tls_clienthello",
                            "falcon_software", "falcon_vulnerabilities",
                            "falcon_system_resources", "falcon_windows_os_security",
                            "falcon_sha1_signed_modules", "falcon_dns",
                            "falcon_zta", "falcon_accounts", "falcon_logins",
                            "falcon_logon_events", "falcon_endpoint_events",
                            "falcon_disk_encryption", "falcon_estate_coverage",
                            "falcon_environment", "estate", "endpoint_coverage", "flows",
                            "privileged_coverage", "software_support")


@cache
def _load() -> list[Plugin]:
    from ..plugins import Plugin
    out = []
    for name in MODULES:
        plugin = import_module(f"{__name__}.{name}").PLUGIN
        if not isinstance(plugin, Plugin):
            raise TypeError(f"{__name__}.{name}.PLUGIN is not a takestock Plugin")
        out.append(plugin)
    return out


#: Every reader in the library. A profile may also name them all with
#: ``module: takestock.readers:PLUGINS``. Loaded when first asked for, so that a built-in
#: collector, which the readers import, can itself use :mod:`takestock.readers._table`.
PLUGINS: list[Plugin]


def __getattr__(name: str) -> list[Plugin]:
    if name != "PLUGINS":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return _load()


def library() -> dict[str, Plugin]:
    """The library's readers, by plug-in name."""
    return {p.name: p for p in _load()}


def is_library_reader(plugin: object) -> bool:
    """Whether ``plugin`` is one of the library's own readers (the same object, not a namesake)."""
    return any(plugin is p for p in _load())
