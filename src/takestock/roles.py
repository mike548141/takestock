"""Plain-language role descriptions for assets.

Every asset carries a ``role``: one sentence saying what the thing is and why
a reader should care, written for someone who is not a cryptographer.
Collectors call the function for their kind of asset rather than writing the
sentence themselves, so the same kind of asset is always described the same
way. Each function returns "" when it has nothing to describe, and a caller
leaves the role blank rather than inventing one.
"""

from __future__ import annotations

import re

# Hostname categories, checked in order; the first match wins. Each is a set
# of whole words looked for in the host's name (the labels before the
# registered domain). These are common naming conventions, not exhaustive.
# A non-production marker is checked before the application and database
# kinds: a test copy of an application is a test system first, so
# ``demo.portal.example.test`` is non-prod, not an application.
HOST_CATEGORIES: tuple[tuple[str, frozenset[str]], ...] = (
    ("vpn", frozenset({"vpn", "remote", "ra"})),
    ("sign-in", frozenset({"auth", "sso", "login", "idp", "sts", "signin"})),
    ("devops", frozenset({"git", "scm", "ci", "build", "registry", "artifacts", "repo"})),
    ("container-platform", frozenset({"k8s", "kube", "kubernetes", "containers"})),
    ("non-prod", frozenset({"sandbox", "preprod", "staging", "stage", "test", "dev", "demo",
                            "uat", "lab", "beta", "nonprod", "qa"})),
    ("app", frozenset({"app", "apps", "portal"})),
    ("database", frozenset({"db", "sql", "database"})),
)


def _name_words(host: str) -> set[str]:
    """The words in a hostname's own labels, with and without a trailing number.

    ``app-db2.eu.example.com`` gives ``{"app", "db2", "db", "eu"}``: the last
    two labels are treated as the registered domain and ignored, so the
    domain's own name never decides the category.
    """
    labels = host.lower().strip(".").split(".")
    own = labels[:-2] if len(labels) > 2 else labels[:1]
    words = {w for w in re.split(r"[^a-z0-9]+", ".".join(own)) if w}
    return words | {w.rstrip("0123456789") for w in words} - {""}


def classify_host(host: str) -> str:
    """A coarse category for a hostname, judged from the name alone.

    Returns one of the keys of :data:`HOST_CATEGORIES`, or ``other``.
    """
    words = _name_words(host)
    for category, markers in HOST_CATEGORIES:
        if words & markers:
            return category
    return "other"


# What each category means to a reader. ``other`` has no gloss on purpose: a
# clause that says nothing is left off rather than repeated on every row.
_CATEGORY_GLOSS = {
    "vpn": "the remote-access service people connect through from outside the network",
    "sign-in": "the sign-in service people go through to reach applications",
    "devops": "a system the software teams use to build and store code",
    "container-platform": "the container platform that runs applications",
    "app": "an application people use",
    "database": "a database system",
    "non-prod": "a test or pre-production system, not the live service",
}


def _gloss(stem: str, category: str) -> str:
    meaning = _CATEGORY_GLOSS.get(category, "")
    return f"{stem} — {meaning}" if meaning else stem


def discovered_endpoint(host: str, category: str = "") -> str:
    """A name found in certificate-transparency logs but not probed."""
    if not host:
        return ""
    return _gloss("Web address found in public certificate records", category)


def certificate(host: str, category: str = "") -> str:
    """A certificate published for ``host``."""
    if not host:
        return ""
    return _gloss("Website certificate published for this address", category)


_EMAIL_ROLES = {
    "mx": "Mail routing record for {domain} — the servers that receive its email",
    "spf": "Email sender policy for {domain} — which servers are allowed to send mail "
           "using this domain name",
    "dmarc": "Email fraud policy for {domain} — what receiving servers do with mail that "
             "fails the sender checks",
    "null-mx": "Mail refusal record for {domain} — whether a domain that takes no email "
               "says so in DNS, so that mail sent to it fails at once",
    "dkim-wildcard": "Signing key record for {domain} — whether a domain that sends no email "
                     "publishes the empty key that tells receivers no mail from it is ever "
                     "signed",
    "mta-sts": "Email transport security policy for {domain} — tells other mail servers to "
               "encrypt when they deliver here",
    "caa": "Certificate issuing policy for {domain} — which certificate providers are "
           "allowed to issue certificates for it",
    "ns": "Name servers for {domain} — the DNS servers that publish its records, which "
          "is who hosts its DNS",
    "tls-rpt": "Encryption failure reporting for {domain} — where other mail servers send "
               "word when they could not deliver to it securely",
    "dane": "Mail server certificate records for {domain} — whether its own DNS names the "
            "certificate that delivering mail servers should expect, as well as relying on "
            "the certificate providers",
    "spf-senders": "Authorised sending surface for {domain} — everyone the sender policy "
                   "permits to send mail as this domain, after following every policy it "
                   "refers to",
    # Records on names beneath the domain that send no mail of their own.
    "ned-spf": "Sender policies on the sub-domains of {domain} — whether each name beneath "
               "it denies senders of its own, which the parent's own policy does not do "
               "for it",
    "ned-dkim": "Signing keys on the sub-domains of {domain} — whether each name beneath it "
                "publishes the empty key that tells receivers no mail from it is ever "
                "signed",
    "ned-dmarc": "Fraud policy records on the sub-domains of {domain} — whether each name "
                 "beneath it publishes its own sp= tag, which the standard says should "
                 "only ever appear at the organisational level",
    # Names beneath the domain that show signs of handling mail.
    "subdomain-mail": "Mail-handling sub-domains of {domain} — names beneath it that send or "
                      "receive mail, read for the sender policy and fraud policy an email "
                      "domain must publish",
}


def dns_zone_signing(domain: str) -> str:
    """DNSSEC signing for ``domain``."""
    return (f"Signed DNS for {domain} — whether the answers it publishes carry a "
            "signature that lets a resolver detect a forged or altered answer"
            if domain else "")


def email_record(protocol: str, domain: str) -> str:
    """A mail-authentication or mail-policy DNS record for ``domain``."""
    template = _EMAIL_ROLES.get(protocol, "")
    return template.format(domain=domain) if (template and domain) else ""


def spf_named_relay(host: str, named_by: list[str]) -> str:
    """A relay that an SPF record permits to send mail."""
    if not host:
        return ""
    which = ", ".join(named_by)
    for_whom = f" by {which}" if which else ""
    return (f"Mail relay {host}, permitted to send{for_whom} — measured on the port it "
            "RECEIVES on, which is not the same as how it encrypts when it sends")


def email_signing_key(domain: str, selector: str) -> str:
    """A DKIM public key published for ``domain`` under ``selector``."""
    if not domain:
        return ""
    published = f' (published as "{selector}")' if selector else ""
    return (f"Email signing key (DKIM) for {domain}{published} — proves a message really "
            "came from this domain")


def vpn_gateway(entry: dict) -> str:
    """A remote-access VPN gateway; ``entry`` may name its ``site``."""
    site = str(entry.get("site") or "").strip()
    where = f" ({site} site)" if site else ""
    return (f"Remote-access VPN gateway{where} — how people reach the internal "
            "network from outside it")


# The target-profile groups whose hosts are the organisation's own published
# TLS services.
PUBLISHED_TLS_GROUPS = ("tls_443", "mail_self")


def published_hosts(target: dict) -> list[str]:
    """Hosts listed in the target profile's published-service groups, de-duplicated."""
    st = target.get("scan_targets", {}) or {}
    out: list[str] = []
    seen: set[str] = set()
    for group in PUBLISHED_TLS_GROUPS:
        for host in st.get(group) or []:
            h = str(host or "").strip()
            if h and h not in seen:
                seen.add(h)
                out.append(h)
    return out


def public_endpoint(host: str) -> str:
    """An internet-facing service the organisation publishes."""
    if not host:
        return ""
    return _gloss("Public internet-facing service", classify_host(host))


def vendor_endpoint(entry: dict) -> str:
    """A service an outside provider operates, from a target-profile entry.

    ``entry`` may carry ``vendor``, ``service`` and ``carries`` (what
    information rides it).
    """
    host = str(entry.get("host") or "").strip()
    if not host:
        return ""
    vendor = str(entry.get("vendor") or "").strip()
    service = str(entry.get("service") or "").strip()
    carries = str(entry.get("carries") or "").strip()
    what = service or "Third-party service"
    by = f", operated by {vendor}" if vendor else ""
    for_what = f" — carries {carries}" if carries else ""
    return (f"{what}{by}{for_what}. Vendor-operated: a weak floor here is a "
            f"procurement requirement, not a setting the organisation can change")



_OPERATOR = re.compile(r", operated by (.+?)(?= — carries |\. Vendor-operated: )")


def operator_of(role: str) -> str:
    """The provider named in a role :func:`vendor_endpoint` wrote, or an empty string."""
    found = _OPERATOR.search(role)
    return found.group(1) if found else ""


def ssh_service(host: str) -> str:
    """An SSH listener."""
    if not host:
        return ""
    return ("Remote administration access — the encrypted channel "
            "administrators log in through")


def remote_desktop_service(host: str) -> str:
    """A remote desktop (RDP) listener."""
    if not host:
        return ""
    return ("Remote desktop access — the screen-sharing login people use to "
            "work on this computer from elsewhere, and whether it asks who they "
            "are before showing a login screen")


def scan_target_roles(target: dict) -> dict[str, str]:
    """Roles for every host or address the target profile declares, keyed by it."""
    st = target.get("scan_targets", {}) or {}
    out: dict[str, str] = {}
    for gw in st.get("vpn_gateways", []) or []:
        if not isinstance(gw, dict):
            continue
        key = gw.get("ip") or gw.get("host")
        if key:
            out[str(key)] = vpn_gateway(gw)
    for host in published_hosts(target):
        out[host] = public_endpoint(host)
    for entry in st.get("saas_443", []) or []:
        if isinstance(entry, dict) and entry.get("host"):
            out[str(entry["host"])] = vendor_endpoint(entry)
    for entry in st.get("smtp_25", []) or []:
        if isinstance(entry, dict) and entry.get("host"):
            out[str(entry["host"])] = vendor_endpoint(entry)
    for entry in st.get("ssh_22", []) or []:
        key = (entry.get("ip") or entry.get("host")) if isinstance(entry, dict) else entry
        if key:
            out[str(key)] = ssh_service(str(key))
    for entry in st.get("smb_445", []) or []:
        key = (entry.get("ip") or entry.get("host")) if isinstance(entry, dict) else entry
        if key:
            out[str(key)] = file_sharing_service(str(key))
    return out


def listening_service(product: str, host: str, machine_kind: str = "") -> str:
    """A service seen listening on a host."""
    if not (product and host):
        return ""
    return f"{product} running on a {machine_kind}" if machine_kind else product


def file_sharing_service(host: str) -> str:
    """An SMB file-sharing listener."""
    if not host:
        return ""
    return ("File-sharing service (Server Message Block, SMB) — how computers "
            "reach shared folders, and how directory servers hand out logon "
            "policy")


def application_dependency(kind: str) -> str:
    """A component an application declares in its software bill of materials."""
    article = "An" if kind[:1].lower() in "aeiou" else "A"
    return (f"{article} {kind} component the application declares it is built with — "
            f"a capability of the application, not a measurement of it running")


def application_sbom_subject() -> str:
    """The application whose software bill of materials was read."""
    return ("The application whose declared software bill of materials was "
            "read — the one layer no infrastructure scanner can see")


def application_sbom_scope() -> str:
    """The scope row for an application bill-of-materials ingest."""
    return ("What the application-layer ingest covers — the declared dependency "
            "lists of the applications read, not every application in the estate "
            "and not any running service")


def database_encryption(ident: str) -> str:
    """A database's encryption of its stored data."""
    if not ident:
        return ""
    return (f"Encryption of the stored data of the database {ident} — whether its data "
            "files could be read if they were copied off its server")


def backup_encryption(ident: str) -> str:
    """The encryption of the backups a backup policy writes."""
    if not ident:
        return ""
    return (f"Encryption of the backups written under the policy {ident} — whether the "
            "stored copies could be read without its keys")


def virtual_storage_encryption(ident: str, is_cluster: bool) -> str:
    """vSphere's encryption of one virtual machine's disks, or of a vSAN cluster's datastore."""
    if not ident:
        return ""
    if is_cluster:
        return (f"Encryption of the vSAN cluster {ident}'s datastore — whether the disks "
                "holding its virtual machines could be read if taken away")
    return (f"Encryption of the virtual machine {ident} — whether its virtual disk files "
            "could be read if copied off the datastore")


def vm_encryption_population(machines: int) -> str:
    """How many of a vCenter's virtual machines vSphere itself encrypts."""
    return (f"Whether vSphere encrypts the files of each of {machines} virtual machine(s) "
            "itself, apart from anything the storage beneath does")


def virtual_tpm_population(machines: int) -> str:
    """How many virtual machines have a virtual Trusted Platform Module."""
    return (f"Whether each of {machines} virtual machine(s) has a virtual TPM, the chip "
            "that holds a machine's disk-encryption key and its record of how it started")


def virtualisation_security_population(machines: int) -> str:
    """How many Windows virtual machines have virtualisation-based security enabled."""
    return (f"Whether the settings of {machines} Windows virtual machine(s) let Windows "
            "isolate its sign-in secrets from the rest of the machine")


def virtual_guest_os_population(machines: int) -> str:
    """The virtual machines configured as one guest operating system."""
    return (f"Which operating system {machines} virtual machine(s) are configured as, "
            "from their settings rather than from inside the guest")


def hypervisor_host_certificate() -> str:
    """The certificate a virtualisation host presents to its management tools."""
    return ("The certificate a virtualisation host presents to the administrators and "
            "tools that manage it")


def hypervisor_host_population(hosts: int) -> str:
    """The virtualisation hosts running one hypervisor version."""
    return (f"Which hypervisor version {hosts} host(s) run, the layer every virtual "
            "machine on them depends on")


def datastore_population(datastores: int) -> str:
    """What a vCenter's datastores are stored on."""
    return (f"Where {datastores} datastore(s) holding virtual machines' disks are stored: "
            "on a storage array, or on disks inside a host")


def vsphere_lists_scope() -> str:
    """The scope row for a set of vSphere Client list exports."""
    return ("What the vSphere Client's list exports cover, when they were made, and what "
            "they cannot show")


def container_platform_version(nodes: int) -> str:
    """The release a container platform cluster runs."""
    return (f"Which release a container platform cluster of {nodes} node(s) runs, the layer "
            "every application on it depends on")


def container_image_population(pods: int) -> str:
    """The running pods using one container image."""
    return (f"Which release of a product {pods} running pod(s) ship in their container image, "
            "read from the image's name and tag")


def openshift_export_scope() -> str:
    """The scope row for a set of OpenShift command-line exports."""
    return ("What the OpenShift command-line exports cover, when they were made, and what "
            "they cannot show")


def monitored_tls_service() -> str:
    """A service whose SSL and TLS versions the monitoring platform checks."""
    return ("A service the monitoring platform connects to, to see which encryption protocol "
            "versions it still accepts")


def monitored_certificate() -> str:
    """A certificate the monitoring platform watches for expiry."""
    return "A certificate the monitoring platform watches, so it can warn before it expires"


def monitoring_tls_checks() -> str:
    """How many certificate and TLS checks the monitoring platform has, and runs."""
    return ("How many services the monitoring platform checks for expiring certificates and "
            "old protocols, and where those checks are switched off")


def monitoring_method(devices: int) -> str:
    """The devices the monitoring platform signs in to or queries one way."""
    return (f"How the monitoring platform reaches {devices} device(s), each of which it signs "
            "in to or queries with details it holds")


def monitoring_coverage() -> str:
    """What the monitoring platform watches, and what it has stopped watching."""
    return ("What the monitoring platform is watching, what is paused, and which devices "
            "nothing is watching")


def virtual_machine_boot_population(machines: int) -> str:
    """The powered-on virtual machines with one firmware and secure-boot state."""
    return (f"How {machines} virtual machine(s) start: whether their firmware checks what "
            "they load before the operating system runs")


def virtual_estate_scope() -> str:
    """The scope row for a virtualisation inventory."""
    return ("What the virtualisation inventory covers, when it was taken, and that it "
            "holds no encryption data")


def dns_zone_scope(zones: int) -> str:
    """The scope row for a set of DNS zone files."""
    return (f"Every record configured in the organisation's {zones} DNS zone(s) — what "
            f"the zone files show, when they were taken, and what they cannot show")


def dns_zone_dangling_record(owner: str, target: str) -> str:
    """A published DNS record pointing at a name that does not exist."""
    if not owner:
        return ""
    return (f"A published DNS record at {owner} that points to {target}, a name "
            f"which does not exist")


def dns_zone_not_delegated(zone: str) -> str:
    """A held DNS zone its parent does not delegate to."""
    if not zone:
        return ""
    return (f"A DNS zone held for {zone} whose records nobody is sent to, "
            f"because the parent zone does not point to it")


def dns_zone_unmeasured_names(names: int) -> str:
    """Published DNS names no other instrument measured."""
    return (f"Names published in DNS that no other instrument here measured — "
            f"{names} name(s)")


def dns_zone_services(services: int) -> str:
    """Outside services the organisation's DNS records name."""
    return (f"Outside services the organisation's DNS records name — {services} — through "
            f"ownership proofs and pointers to their hosts")


# ── Microsoft Entra: sign-ins, roles, audit and application credentials ──

def signin_assignment_usage(holders: int) -> str:
    """Whether the holders of one directory role used it."""
    return (f"Whether the {holders} account(s) or group(s) holding one administrator role "
            "used it in the period read")


def signin_unmeasurable(role_count: int) -> str:
    """Directory roles held only by groups or service principals."""
    return (f"{role_count} administrator role(s) held only by groups or service principals, "
            "whose use a sign-in log cannot show")


def signin_policy_coverage(uncovered: int) -> str:
    """An application with sign-in attempts no Conditional Access policy covered."""
    return (f"One application with sign-in attempts that had no access policy in scope, "
            f"{uncovered} of them")


def legacy_signin_flow(count: int) -> str:
    """A legacy sign-in flow that cannot ask for a second check."""
    return f"An older way of signing in that cannot ask for a second check, used {count} time(s)"


def legacy_client_signins(count: int) -> str:
    """Sign-ins from mail and desktop clients that cannot ask for a second check."""
    return (f"Sign-ins from older mail and desktop clients that cannot ask for a second check, "
            f"{count} of them")


def signin_unmatched_names(accounts: int) -> str:
    """Accounts named like administrator accounts that hold no directory role."""
    return (f"{accounts} account(s) named like administrator accounts that hold no directory "
            "role in the roster read")


def signin_scope() -> str:
    """The scope row for a sign-in log."""
    return "What the sign-in log covers, over what period, and what it cannot show"


def auth_method_mix(population: str) -> str:
    """The mix of sign-in checks a population used."""
    return f"Which checks people used to prove who they were, across the {population} read"


def app_password_signins(count: int) -> str:
    """Sign-ins where an app password stood in for the second check."""
    return (f"Sign-ins where a fixed app password stood in for the second check, {count} "
            "time(s)")


def workload_signin_credential(kind: str) -> str:
    """An application signing in as itself."""
    return f"An application that signs in as itself, with no person present, using {kind}"


def delegated_signin_credential(kind: str) -> str:
    """An application acting for signed-in people, proving its own identity."""
    return f"An application acting for signed-in people that proves its own identity with {kind}"


def workload_signin_scope(population: str) -> str:
    """The scope row for an application or managed identity sign-in log."""
    return f"What the sign-in log of {population} covers, over what period, and what it cannot show"


def privileged_group(role_count: int, members: int) -> str:
    """A group that holds directory roles."""
    held = "them" if role_count > 1 else "it"
    return (f"A group holding {role_count} administrator role(s): each of its {members} "
            f"member(s) can act with {held}")


def privileged_population() -> str:
    """Everyone who can act with a directory role."""
    return ("Everyone who can act with an administrator role in the directory, counted once "
            "whether the role is theirs directly or through a group")


def privilege_history(activations: int, standing: int) -> str:
    """How one directory role was granted over the period read."""
    if standing:
        return f"How one administrator role was granted: {standing} time(s) with no end date"
    return (f"How one administrator role was granted: {activations} time(s) on demand, each "
            "for a limited period")


def failing_automation(subjects: int) -> str:
    """An automated directory job that keeps failing."""
    return (f"An automated job that keeps failing, holding up {subjects} person or object "
            "record(s)")


def audit_scope() -> str:
    """The scope row for a directory audit log."""
    return "What the directory's record of changes covers, over what period, and what it cannot show"


def application_credential(kind_word: str, directory_write: bool = False) -> str:
    """A secret or certificate an application signs in with."""
    what = {"secret": "A client secret", "certificate": "A certificate"}.get(
        kind_word, "A credential")
    able = ", and that can change what the directory holds" if directory_write else ""
    return f"{what} an application uses to sign in to the directory as itself{able}"


def application_credential_absent(directory_write: bool = False) -> str:
    """An application listed with no credential of its own."""
    able = " that can change what the directory holds" if directory_write else ""
    return f"An application{able}, with no secret or certificate of its own in the export"


def application_credential_scope() -> str:
    """The scope row for an application credential export."""
    return "What the export of applications' sign-in credentials covers, and what it cannot show"


def mail_flow(direction: str, path: str, messages: int, direct: str = "") -> str:
    """One mail path: which way the mail went, by which route, and how much of it."""
    verb = {"Outbound": "sent", "Inbound": "received"}.get(direction, "moved")
    via = "directly, with no connector" if path == direct else f'through "{path}"'
    return f"Mail {verb} {via}, {messages:,} message(s) in the period read"


def mail_flow_scope() -> str:
    """The scope row for a per-message mail transport export."""
    return "What the per-message mail transport export covers, and what it cannot show"


def mail_outbound_protection(messages: int) -> str:
    """Outbound mail by whether the receiving server was checked against a policy it publishes."""
    return (f"Mail sent, and whether each receiving server was checked against a policy its "
            f"domain publishes, {messages:,} message(s) in the period read")


def mailbox_access_method(what: str, enabled: int, total: int) -> str:
    """One way into a mailbox, and how many mailboxes have it switched on."""
    return f"{what}, switched on for {enabled:,} of {total:,} mailbox(es)"


def mail_submission_setting() -> str:
    """The organisation-wide switch for authenticated SMTP submission."""
    return ("The organisation-wide switch for sending mail by signing in to the mail service "
            "from a program or device (authenticated SMTP submission)")


def mailbox_access_scope() -> str:
    """The scope row for a mailbox access settings export."""
    return ("What the mailbox access settings export covers: which mailboxes were read, when, "
            "by which command, and what it cannot show")


def cloud_resource_encryption(kind: str, ident: str) -> str:
    """One Azure resource's stored-data record, said by what the resource is."""
    if not ident:
        return ""
    return {
        "storage account": (f"Stored-data encryption for the Azure storage account {ident}: "
                            "whose key encrypts what it holds, and whether it can be read "
                            "anonymously or reached from any network"),
        "managed disk": (f"Stored-data encryption for the Azure managed disk {ident}, a "
                         "virtual machine's drive, and whose key protects it"),
        "disk snapshot": (f"Stored-data encryption for the Azure disk snapshot {ident}, a "
                          "point-in-time copy of a drive with its own encryption setting"),
        "backup vault": (f"The Azure Recovery Services vault {ident}, where backup copies "
                         "are kept"),
        "key vault": (f"The Azure key vault {ident}, and how access to the keys and secrets "
                      "it holds is authorised"),
    }.get(kind, "")


def cloud_storage_tls_floor(ident: str) -> str:
    """The configured TLS floor of an Azure storage account (a setting, not a handshake)."""
    if not ident:
        return ""
    return (f"The oldest TLS version the Azure storage account {ident} is configured to "
            "accept")


def cloud_resource_scope() -> str:
    """The scope row for an Azure Resource Graph export."""
    return ("What the Azure Resource Graph export covers: which resource types and "
            "subscriptions were read, and what it cannot show")


def key_custody(device: str) -> str:
    """One device's drive encryption, and whether a copy of its recovery key is held."""
    if not device:
        return ""
    return ("Drive encryption on this device, and whether a copy of its recovery key is held "
            "elsewhere: what keeps a stolen device unreadable and a failed one recoverable")


def endpoint_at_rest_population() -> str:
    """The scope row reconciling the device registers that count the same devices."""
    return ("How many devices each device register counts, and which register answers which "
            "question about drive encryption")


def key_storage_hardware() -> str:
    """The TPM versions the devices report."""
    return ("The security chip (TPM) in each device that holds its drive-encryption key so "
            "the key cannot be copied off the device")


def unassessed_device_encryption() -> str:
    """Managed devices whose encryption the reader cannot check."""
    return ("Managed devices that are not Windows, whose own report that their storage is "
            "encrypted cannot be checked here")


def outbound_connections(protocol: str, machines: int, seen: int) -> str:
    """Connections the estate's machines made out to one kind of service."""
    if not protocol:
        return ""
    who = f"{machines:,} of {seen:,} machines" if seen else f"{machines:,} machines"
    return f"Connections the estate's own machines made out to a {protocol} service: {who}"


def outbound_connections_scope() -> str:
    """The scope row for an outbound connection export."""
    return "What the outbound connection export covers, and what it cannot show"


def cleartext_web_port(port: str, machines: int) -> str:
    """Readable web requests sent on one destination port."""
    if not port:
        return ""
    return (f"Readable web requests the estate's machines sent on port {port}: "
            f"{machines:,} machine{'' if machines == 1 else 's'}")


def cleartext_web_destination(host: str, port: str, machines: int) -> str:
    """Readable web requests sent to one named destination."""
    if not host:
        return ""
    return (f"Readable web requests the estate's machines sent to {host} on port {port}: "
            f"{machines:,} machine{'' if machines == 1 else 's'}")


def web_proxy_split(port: str) -> str:
    """How a proxy port's requests divide between encrypted tunnels and plain requests."""
    if not port:
        return ""
    return f"How the web requests on port {port} divide between encrypted tunnels and plain requests"


def loopback_web_requests(machines: int) -> str:
    """Web requests that never left the sending machine."""
    return (f"Web requests that stayed inside the machine that sent them: "
            f"{machines:,} machine{'' if machines == 1 else 's'}")


def unnamed_web_requests(machines: int) -> str:
    """Web requests recorded with no destination name."""
    return (f"Web requests recorded without a destination name: "
            f"{machines:,} machine{'' if machines == 1 else 's'}")


def web_requests_scope() -> str:
    """The scope row for an export of plain HTTP requests."""
    return "What the export of plain web requests covers, and what it cannot show"


def outbound_tls_program(program: str, machines: int) -> str:
    """One program's outbound encrypted connections."""
    if not program:
        return ""
    return (f"Encrypted connections out from {machines:,} of the estate's machines, made by "
            f"{program}")


def outbound_tls_scope() -> str:
    """The scope row for an export of outbound TLS handshakes."""
    return ("What the estate's machines asked for when they opened encrypted connections out: "
            "which machines are counted, and what the export cannot say")


_MACHINE_KINDS = {
    "workstation": "{os} laptop or desktop",
    "desktop": "{os} laptop or desktop",
    "server": "{os} server",
    "domain controller": ("Windows domain controller — one of the machines that holds the "
                          "organisation's staff accounts and passwords"),
}


def machine_kind(os_name: str, machine_type: str) -> str:
    """A machine described by its operating system and type (workstation, server, ...)."""
    template = _MACHINE_KINDS.get((machine_type or "").strip().lower(), "")
    if not template:
        return f"{os_name} machine" if os_name else ""
    return template.format(os=os_name or "").strip()


def dynamic_port_run(product: str, host: str, ports: int) -> str:
    """One program on one machine holding many short-lived ports, counted as one row."""
    if not (product and host and ports):
        return ""
    return (f"{product} on this computer, holding {ports:,} ports the port table does not "
            "list — the pattern of a program that gives each session a port of its own — "
            "counted here as one entry rather than listed individually")


def unclassified_binds(binds: int, hosts: int) -> str:
    """The count of listening ports that could not be matched to a known service."""
    if not binds:
        return ""
    return (f"A count of {binds:,} listening ports across {hosts:,} computers that could "
            "not be matched to any known service — listed as a single total so they are "
            "accounted for without crowding out the real findings")


def loopback_listeners_unseen(hosts: int, reported: bool | None) -> str:
    """The note on services reachable only from their own machine: unseeable (``reported``
    False), reported and none seen (True), or not established either way (None)."""
    if reported is False:
        return (f"A note that services which accept connections only from the machine they run "
                f"on cannot be seen by the endpoint software this inventory reads, across all "
                f"{hosts:,} computers — so none appear above, and that is a limit of the "
                "measurement rather than a statement that none exist")
    if reported:
        return (f"A note that no service accepting connections only from its own machine was "
                f"reported across {hosts:,} computers, by endpoint software that does report "
                "such services")
    return (f"A note that no service accepting connections only from its own machine was "
            f"reported across {hosts:,} computers, and that whether the endpoint software "
            "reports such services was not established")


# ── CrowdStrike Falcon platform and software readers ────────────────────────

def crypto_library_line(product: str, machines: int) -> str:
    """One release line of a cryptographic product, installed on some machines."""
    if not product:
        return ""
    return (f"One release line of {product}, software that provides cryptography to the "
            f"programs that use it, installed on {machines:,} "
            f"machine{'' if machines == 1 else 's'}")


def crypto_library_spread(product: str) -> str:
    """How many versions of one cryptographic product are in service at once."""
    if not product:
        return ""
    return (f"How many different versions of {product} are in service at once: the more there "
            "are, the more separate upgrades a change of algorithm needs")


def ssh_server_package(machines: int) -> str:
    """One exact version of the secure-shell server package, with the machines carrying it."""
    return (f"One exact version of the secure-shell server package, installed on {machines:,} "
            f"machine{'' if machines == 1 else 's'}, named on the row")


def crypto_library_scope_row() -> str:
    """The scope row for an installed-software export."""
    return ("What the installed-software reading covers: the cryptographic products its "
            "register lists, and nothing outside that list")


def crypto_product_defects(product: str, machines: int) -> str:
    """The open vulnerabilities in one product that provides cryptography."""
    if not product:
        return ""
    return (f"The open vulnerabilities in {product}, which provides cryptography, across "
            f"{machines:,} machine{'' if machines == 1 else 's'}: one upgrade to plan")


def catalogued_exploited_defect(machines: int, overdue: bool) -> str:
    """A vulnerability in the known exploited vulnerabilities catalogue, open on some machines."""
    return (f"A vulnerability known to be exploited, open on {machines:,} "
            f"machine{'' if machines == 1 else 's'}, "
            + ("past the catalogue's due date for fixing it" if overdue else
               "with a due date for fixing it set by the catalogue"))


def operating_system_census(os_name: str, machine_type: str, machines: int) -> str:
    """How many machines run one operating system in one role."""
    if not os_name:
        return ""
    kind = (machine_type or "").strip().lower()
    return (f"How many machines run {os_name}"
            + (f" as a {kind}" if kind and kind != "unknown" else "")
            + f": {machines:,}, the count an upgrade of that platform is sized against")


def vulnerability_export_scope() -> str:
    """The scope row for a vulnerability export."""
    return ("What the vulnerability export covers, and that its severities are technical, not "
            "a ranking by business impact")


def firmware_version_population(machines: int) -> str:
    """How many machines run one firmware version."""
    return (f"How many machines run this firmware version: {machines:,}, a population rather "
            "than a finding")


def firmware_census_scope() -> str:
    """The scope row for a firmware export."""
    return ("What the firmware census covers, and that 'behind' means behind the estate's own "
            "newest, never behind the manufacturer")


def platform_protection_population(subject: str, readings: int) -> str:
    """How many readings report one Windows platform protection on or off."""
    if not subject:
        return (f"Readings of a Windows platform setting whose meaning is not established, "
                f"across {readings:,} readings, counted but placed against no control")
    return f"Across {readings:,} readings of Windows machines, {subject}"


def platform_protection_scope() -> str:
    """The scope row for a Windows platform protection export."""
    return ("What the Windows platform protection export covers, and whether it reaches every "
            "Windows machine")


def sha1_signed_software(machines: int) -> str:
    """Machines loading software whose signing data carries SHA-1."""
    return (f"Software whose signing data carries the SHA-1 algorithm, loaded on "
            f"{machines:,} machine{'' if machines == 1 else 's'}")


# ── CrowdStrike Falcon sign-ins, accounts, endpoint events and platform integrity ──

def signin_activity_cleartext(records: int) -> str:
    """Sign-ins of logon type 8, which hand the receiving machine a password it can read."""
    return (f"Sign-ins that handed the receiving computer a readable password (Windows logon "
            f"type 8): {records:,} record{'' if records == 1 else 's'}")


def signin_activity_concentration() -> str:
    """How much of all sign-in activity the busiest accounts carry."""
    return ("How much of all sign-in activity a handful of accounts carry, which is where a "
            "stolen password is worth most")


def signin_activity_account_kind() -> str:
    """Sign-ins by local accounts against domain accounts."""
    return ("Whether the accounts people and programs sign in with can be disabled from the "
            "directory (domain accounts) or only on each computer (local accounts)")


def signin_activity_paths() -> str:
    """The kinds of sign-in in use."""
    return "The kinds of sign-in in use: at the keyboard, remote desktop, services and others"


def signin_activity_failures() -> str:
    """Failed sign-ins and the export's own suspicious marking."""
    return "Failed sign-ins, and how many the security platform itself marked suspicious"


def signin_activity_scope() -> str:
    """The scope row for sign-in activity exports."""
    return ("What this record of sign-in activity covers: computers running the endpoint "
            "sensor, not every sign-in")


def account_population(what: str) -> str:
    """A population of observed accounts, described by ``what``."""
    return f"Accounts seen signing in on computers with the endpoint sensor: {what}" if what else ""


def account_population_scope() -> str:
    """The scope row for an account export."""
    return ("What this list of accounts covers: accounts seen signing in, a sample of the "
            "directory rather than all of it")


def signin_events_remote(machines: int) -> str:
    """Computers that accepted remote desktop sign-ins."""
    return (f"Computers that accepted remote desktop sign-ins, where a stolen password gives "
            f"hands-on control: {machines:,}")


def signin_events_cleartext(machines: int) -> str:
    """Computers that received a sign-in of logon type 8."""
    return (f"Computers that received a sign-in handing over a readable password (Windows "
            f"logon type 8): {machines:,}")


def signin_events_scope() -> str:
    """The scope row for sign-in event exports."""
    return "What the per-computer record of sign-in events covers, and what it cannot show"


def signin_events_groups(machines: int) -> str:
    """Computers whose local group membership changed."""
    return (f"Computers where membership of local groups, where administrator rights are "
            f"granted, changed: {machines:,}")


def removable_storage(machines: int) -> str:
    """Computers where removable storage was mounted."""
    return (f"Computers where removable storage such as a USB stick was mounted: {machines:,} "
            "(evidence it is used, not of whether it is allowed)")


def usb_devices(machines: int) -> str:
    """Computers where USB devices were connected."""
    return (f"Computers where USB devices were connected, of whatever kind, not only "
            f"storage: {machines:,}")


def platform_integrity(host: str, machine: str) -> str:
    """One computer's own report on its start-up, code-signing and memory protections."""
    who = machine or "Computer"
    name = f" {host}" if host else ""
    return (f"{who}{name}: whether it checks what it starts, insists on signed code and "
            "protects the passwords and keys held in its memory")


def drive_encryption(machine: str) -> str:
    """One machine's drive encryption, as an endpoint sensor reports it."""
    if not machine:
        return ""
    return ("Drive encryption on this computer: whether what is stored on it stays "
            "unreadable if it is lost or stolen")


def drive_encryption_scope() -> str:
    """The scope row for a drive encryption export."""
    return "What the record of drive encryption covers, and what it cannot say"


def estate_coverage() -> str:
    """Discovered assets against the machines an endpoint sensor runs on."""
    return "How much of everything on the network the endpoint sensor has looked inside"


def discovered_vendors() -> str:
    """The manufacturers discovery names."""
    return "What kinds of equipment are on the network, as far as discovery can tell"


def sensor_version_spread() -> str:
    """The versions of the endpoint sensor in service."""
    return "How current the measuring instrument itself is, not a finding about the estate"


def asset_criticality() -> str:
    """Whether machines carry a criticality value."""
    return "Whether machines are ranked by what an attacker would gain from taking them"


def environment_label() -> str:
    """How many machines can be told apart as production or not."""
    return ("How many machines can be told apart into live and not live, so remediation "
            "can be ordered live-first")


def sensor_rfm() -> str:
    """Sensors in reduced functionality mode."""
    return ("Which covered machines report their sensor in reduced functionality mode, "
            "counted as covered all the same")


def sensor_heartbeat() -> str:
    """How recently each sensor reported."""
    return ("Which covered machines are still reporting in, and which sensors the host "
            "list no longer carries")


def unsupported_devices() -> str:
    """Discovered devices an endpoint sensor cannot run on."""
    return "Which devices on the network the endpoint sensor cannot be put on at all"


def third_party_vendor(vendor: str, domains: int, declared: bool) -> str:
    """One outside organisation the machines look names up for, or one the profile declares."""
    if not vendor:
        return ""
    if not declared:
        return ("An outside organisation the machines reach for that nobody has written down "
                "as a supplier, so nothing has asked how it protects what it carries")
    if domains:
        return ("An outside organisation written down as a supplier, and seen here in the "
                "names the machines look up")
    return ("An outside organisation written down as a supplier, which the machines were not "
            "seen looking up in this export")


def third_party_incidental(count: int) -> str:
    """Outside organisations whose every name the vendor table files outside the dependency categories."""
    return ("Outside organisations whose every name the vendor table files under a category "
            "that does not count as a dependency, such as a shared content network")


def unattributed_domain() -> str:
    """An outside domain looked up often that no table or declaration places."""
    return ("An outside domain the machines look up often, which nothing here can put an "
            "organisation behind")


def third_party_scope() -> str:
    """What the record of outside dependencies covers."""
    return "What the record of outside dependencies covers, and what it cannot say"
