# Collectors

A **collector** gathers one kind of evidence and returns it as rows, together
with a list of what it could not vouch for. This guide lists every collector
takestock registers: what it reads or probes, what it needs in the target
profile, which external tools it uses, and what it cannot see.

Installing the external tools, and the authorisation record active probes
need, are in [`SETUP-SCANNERS.md`](SETUP-SCANNERS.md). Readers for standard
formats and named products' exports ship with takestock as its
[readers library](#the-readers-library). A reader for an export
takestock has no collector for can be written as a plug-in, in its own
package, and run in an observation as if it were built in; see
[`PLUGINS.md`](PLUGINS.md).

## Terms used here

- **Target profile**: the YAML file in the workspace's `targets/` that says
  what to collect for one organisation: its domains, the hosts it authorises
  probes against, and settings.
- **Row**: one finding, such as a TLS endpoint, a certificate or a DMARC
  record, graded later against the algorithm baseline.
- **Coverage gap**: a question a collector was meant to answer and could
  not, recorded so a report never reads as more complete than it is.
- **Kind**: how a collector gathers evidence.

| Kind | Means |
|---|---|
| `passive` | Reads public sources (DNS, mail-authentication records, certificate-transparency logs) or supplied files, and sends nothing to the organisation's hosts |
| `active` | Sends probes to hosts. Runs only when the target profile carries an `authorisation:` record; without one it contacts nothing and reports the refusal |
| `ingest` | Reads exports someone supplied in the inbox |

The registry is `takestock.collectors.REGISTRY`. Each entry names the
collector, its module, its kind and its entry point; modules are imported
only when asked for, so a collector whose tools are missing does not stop
the others loading.

## Summary

| Collector | Kind | Reads or probes | Needs in the profile | Tools |
|---|---|---|---|---|
| `ct_dns` | passive | certificate-transparency logs; MX, SPF, DMARC, MTA-STS, TLS-RPT and DKIM records; SPF, DMARC, wildcard DKIM and null MX on parked domains; a sweep of the sub-domain names beneath each email and parked domain | `discovery.domains`, `discovery.email_domains` | `dig`, `curl` |
| `spf_senders` | passive | each email domain's SPF record, expanded | `discovery.email_domains` | `dig` |
| `dnssec` | passive | DNSSEC signing and validation | `discovery.domains` or `email_domains` | `dig` |
| `dane` | passive | TLSA records for each mail server | as `dnssec` | `dig` |
| `caa` | passive | CAA records, against the certificates found | as `dnssec` | `dig` |
| `dns_zones` | passive | supplied zone files, checked against public DNS | optional `dns_zones:` settings | `dig` |
| `tls_scan` | active | TLS versions, cipher suites, key exchange and certificate on HTTPS endpoints | `scan_targets.vpn_gateways`, `tls_443`, `mail_self`, `saas_443` | `nmap`, `openssl` |
| `ike_scan` | active | IKE proposals a remote-access gateway accepts | `scan_targets.vpn_gateways` | `ike-scan` |
| `ssh_audit` | active | SSH algorithms on internet-facing listeners | `scan_targets.ssh_22` | `ssh-audit`, or `nmap` |
| `plaintext_scan` | active | whether named ports carry traffic in clear | `plaintext_ports`, or a derived-ports overlay | `nmap`, `curl` |
| `hsts` | active | the Strict-Transport-Security header | `scan_targets.tls_443`, `mail_self`, `saas_443` | `curl`, `dig` |
| `smtp_starttls` | active | STARTTLS on the inbound mail gateways | `scan_targets.smtp_25` | `openssl`; `nmap` for the certificate |
| `implicit_tls` | active | TLS on ports 465, 993 and 995 | the cleartext probe plan | `openssl`; `nmap` for the certificate |
| `smb_scan` | active, inside | SMB dialects and message signing | `scan_targets.smb_445` and `authorisation.smb_445` | `nmap` |
| `rdp_scan` | active, inside | whether remote desktop requires authentication first | `scan_targets.rdp_3389` and `authorisation.rdp_3389` | `nmap` |
| `ssh_audit_inside` | active, inside | SSH algorithms on internal hosts, in batches | `scan_targets.ssh_inside` and `authorisation.ssh_inside` | `ssh-audit`, or `nmap` |
| `internal_scan` | active, inside | TLS, STARTTLS and cleartext on named internal services, one host and port at a time | `scan_targets.internal_services` and `authorisation.internal_services` | `nmap`, `openssl`, `curl` |
| `intel_amt` | active, inside | whether Intel AMT firmware answers on 16992 and 16993, and over what | `scan_targets.intel_amt` and `authorisation.intel_amt` | `curl`; `nmap` and `openssl` for the TLS row |
| `ssh_audit_inbox` | ingest | `ssh-audit` JSON files someone ran and supplied | optional `ssh_inbox.dir` | none |
| `winrm_config` | ingest | a WinRM configuration export: whether each Windows host requires encrypted remote administration | optional `winrm_inbox.export` | none |
| `netdev` | ingest | a network device export: cryptographic controls on switches, routers, firewalls and management equipment | optional `netdev_inbox.devices` and `netdev_inbox.expect` | none |
| `software_inventory` | ingest | a software inventory: which cryptographic providers are installed, at which versions | optional `software_inbox.export` | none |

**Inside** probes run inside the organisation's network. Each needs its own
named, dated authorisation record as well as the profile's general one, and
each host must be named one at a time.

## Shared settings

### DNS services

The DNS and certificate-transparency collectors read
`src/takestock/data/dns-services.yaml` (or a workspace copy in `data/`), and
the target profile's `dns:` mapping overrides it key by key:

| Key | Used for | When empty |
|---|---|---|
| `resolvers` | Recursive resolvers to ask, by address. Two or more let a finding be corroborated | The machine's own resolver is asked, alone |
| `validation_control` | A public zone deliberately signed wrongly, to test whether a resolver validates DNSSEC | No resolver's validation can be confirmed, and `dnssec` records that instead of a reading |
| `ct_search_api` | A certificate-transparency search endpoint (see `ct_dns`) | Certificate transparency is not read, and the run records a coverage gap |
| `caa_issuers` | Certificate-authority names, lower case, mapped to the issuer domains they use in CAA records | Every issuer is reported as unmapped, never as unauthorised |
| `takeover_namespaces` | DNS suffixes a cloud provider documents as claimable by another customer, mapped to the service | Dangling records are reported without that claim |

The shipped file leaves every key empty. Fill them from the services'
own documentation.

### Where active probes point

Active probes read host lists from `scan_targets:` in the target profile:

| Group | Holds | Read by |
|---|---|---|
| `vpn_gateways` | Remote-access gateways: `{host, ip}` | `tls_scan`, `ike_scan`, `plaintext_scan` |
| `tls_443` | The organisation's published web hosts | `tls_scan`, `hsts`, `plaintext_scan` |
| `mail_self` | The organisation's own published mail hosts | `tls_scan`, `hsts`, `plaintext_scan` |
| `saas_443` | Services an outside provider runs for the organisation: `{host, port, vendor, ...}` | `tls_scan`, `hsts` |
| `smtp_25` | Inbound mail gateways: `{host, vendor, ...}` | `smtp_starttls` |
| `ssh_22` | Internet-facing SSH listeners: a host or address, `host:port`, `[v6]:port`, or `{host, ip, port}` | `ssh_audit`, `plaintext_scan` |
| `ssh_inside` | Internal SSH hosts: `{host, batch, port}` | `ssh_audit_inside` |
| `smb_445` | Internal file servers: a host or `{host, ip}` | `smb_scan` |
| `rdp_3389` | Internal remote-desktop hosts: a host or `{host, ip, port}` | `rdp_scan` |
| `internal_services` | Internal services: `{host, port, role}`, from a fixed list of ports | `internal_scan` |
| `intel_amt` | Internal machines whose management firmware to check: a host or `{host, ip}` | `intel_amt` |

Where an entry gives both `host` and `ip`, the address is probed. Every
active collector names its rows by one rule:

- a row's `host` is the host name when the profile gives one, and the address
  only when it gives nothing else;
- its `ip` is the probed address when the row is named by a host name, and is
  blank otherwise. It never holds a host name;
- its name reads `<label> <host>:<port>`.

A collector that probes hosts drawn from several groups (`plaintext_scan`,
`implicit_tls`) finds the name for an address in any `{host, ip}` entry in
`scan_targets`. An address that two entries give two different names stays
named by its address. The configuration register keys a machine by `host`
and records its address from `ip`, so two collectors that probed one entry
add to one item rather than making two.

Every key the profile can carry is listed in
[`TARGET-PROFILE.md`](TARGET-PROFILE.md).

### When a source does not answer

A command that times out or does not run, a resolver that answers SERVFAIL or
REFUSED, a web or search service that answers 429 or 5xx, and a port that
gives no reply are all **unread**, never "nothing there". Nothing is graded
from one. Each collector files a coverage gap that names what was not read and
gives the count out of everything asked, or a collector failure that names the
host or domain. Only an answer of NOERROR or NXDOMAIN shows that a DNS record
is absent. Beyond a tool's own retries nothing is asked again: run the
observation again.

## The passive collectors

### `ct_dns`

**Reads** two public sources, neither of which touches the organisation's
hosts:

- **Certificate transparency.** Every publicly trusted certificate is logged.
  For each domain under `discovery.domains`, it pages through the configured
  search service and writes one row per name found (with whether it resolves
  over IPv4, IPv6 or both) and one certificate row for the most recent
  certificate on each name. The raw answers are kept in the observation as
  `raw/ct-<domain>.json`, with a page record beside them.
- **Mail authentication.** For each domain under `discovery.email_domains`,
  it reads the MX, SPF, DMARC, MTA-STS (record and policy file), TLS-RPT and
  DKIM records, then sweeps the sub-domain names beneath the domain for the
  denying SPF, empty DKIM and DMARC records a name that sends no mail should
  publish. The names come from the transparency read, the zone files supplied
  in `inbox/dns-zones/` (owner names, and the names between an owner and the
  domain), the profile's `discovery` lists and `scan_targets`, and the names
  sender policies point at (`a:`, `mx:`, `include:`, `redirect=`). Each row
  keeps every name's sources in `extra.name_sources` and counts them in
  `extra.names_by_source`. Where the profile attests a domain's zone file
  complete (`dns_zones.complete_zones`), the rows carry that reading in
  `extra.population` and list in `extra.names_disagreeing_with_zone` any name
  the live reading and the files disagree on.
- **Name servers.** For every email and parked domain it reads the NS
  records, in a row of protocol `ns` named `NS <domain>`, whose
  `extra.name_servers` lists the hosts named (lower case, sorted): who hosts
  the domain's DNS. A settled lookup with no NS record in the answer (a name
  that is not the top of its own zone) gives an empty list. The lookup settles
  or fails as the SPF and DMARC lookups do.
- **The MTA-STS policy fetch.** When `_mta-sts.<domain>` answers, the policy
  is fetched from `https://mta-sts.<domain>/.well-known/mta-sts.txt` with
  `curl`, which validates the certificate and does not follow redirects. The
  `mta-sts` row keeps `extra.policy_http_status` (absent an answer, `null`),
  `extra.policy_certificate_valid` (`false` when `curl` refused the
  certificate, exit code 60 or 51; `null` when the fetch never reached it),
  `extra.policy_fetch_error` (`curl`'s own words) and, from a 200 answer only,
  `extra.policy_version`, `extra.policy_max_age`, `extra.mode` and `extra.mx`.
  A policy RFC 8461 would not accept (a certificate that does not validate, an
  answer other than 200, or no `version: STSv1` or valid `max_age`) carries
  the flag `mta-sts-policy-invalid`. The certificate is validated against the
  trust store of the machine running takestock, so a machine whose own store
  is broken would read every policy host as invalid; the row keeps `curl`'s
  message so a reader can tell.
- **Parked domains.** A domain under `discovery.domains` and not under
  `discovery.email_domains` is *parked*: it sends and receives no mail. For
  each one it reads SPF and DMARC the same way as for an email domain; the
  TXT record at `*._domainkey.<domain>`, in a row of protocol `dkim-wildcard`
  named `DKIM wildcard <domain>`, whose `extra.present` says whether a
  `v=DKIM1` record is published there and `extra.blank` whether it is the
  empty key `v=DKIM1; p=` (flag `no-dkim-wildcard` when absent,
  `dkim-wildcard-not-blank` when it is not the empty key); and
  MX, recording whether the domain publishes a **null MX** (an MX record of
  `0 .`, RFC 7505) in a row of protocol `null-mx`, named `Null MX <domain>`.
  Its flag is one of `null-mx:published`, `null-mx:no-mx`,
  `null-mx:mail-exchangers` (real mail servers, so the domain receives mail)
  and `null-mx:alongside-other-mx` (which RFC 7505 §3 forbids). It then
  sweeps the sub-domain names the transparency read found beneath the parked
  domain, as for an email domain, into the same three rows (`ned-spf`,
  `ned-dkim`, `ned-dmarc`). Every row for a parked domain, the sweep's
  included, carries `extra.parked: true`. The DKIM and MX lookups settle or
  fail as the SPF and DMARC lookups do, and a failure line names the domain as
  parked.

  Each sweep's rows list in `extra.names_nonexistent` the names read that
  answered NXDOMAIN. A receiver gives such a name the parent's DMARC `np=`
  policy (RFC 9989 §4.7) rather than its `sp=` policy.

  Each sweep also reads the DMARC record of every name between a swept name
  and the domain, which a receiver's policy discovery passes (the DNS Tree
  Walk of RFC 9989 §4.10), whether or not the logs listed that name. The
  `ned-dmarc` row keeps them in `extra.intermediate_dmarc` (name to record,
  `""` for none), the reads that did not settle in
  `extra.intermediate_unsettled`, and the swept names with no DMARC record of
  their own in `extra.names_without_own_dmarc`.

  Each sweep also writes a row of protocol `subdomain-mail`, named
  `Mail-handling sub-domains of <domain>`, whose `extra.names` holds, for each
  swept name that shows signs of handling mail, its SPF, DMARC and MX records,
  whether it exists, and why it was judged to handle mail. Each such name is
  then read as an email domain is: `mta_sts` (the `_mta-sts` TXT record and,
  when it is published, the policy file, with the same fields as an email
  domain's `mta-sts` row), `tls_rpt` (the `_smtp._tls` TXT record, its
  `published` and `rua`), `dkim` (each selector tried that answered: its
  `selector`, `key_bits`, `public_key`, the name it was read `via`, and
  `selector_from`), and
  `dkim_selectors_tried`. A lookup that did not settle leaves its reading out
  and is named, with the replies, in the name's `not_read` and in
  `extra.names_mail_records_not_read`. Only a name whose
  lookups were all answered and whose resolvers agreed is counted either way;
  the rest are listed in `extra.names_unread` and `extra.names_unsettled`, and
  are not read further.
  The sweep's absence control is trusted when it comes back NXDOMAIN, or when a
  published wildcard answered it with exactly the wildcard's own record and a
  random name under the reserved `invalid` domain came back NXDOMAIN;
  `extra.control_basis` says which (`nxdomain` or `wildcard`). A resolver that
  answers that reserved name with records invents answers, and the basis is
  then `resolver-synthesises`, with the control untrusted.

**Missing records.** The SPF, DMARC, MTA-STS and TLS-RPT records are each
asked of every configured resolver, keeping each resolver's response code.

- When the lookup **settles** (at least one resolver replied, and every reply
  was `NOERROR` or `NXDOMAIN`), a row is written whether or not the record
  exists. A missing SPF or DMARC record gives an **absence row**:
  `extra.present` is `false`, the row carries the flag `no-spf-record` or
  `no-dmarc-record`, and `extra.lookup` holds the name asked and each
  resolver's reply and time. A missing MTA-STS or TLS-RPT record gives a row
  saying it is not published.
- When the lookup **does not settle** (a reply carried another code, such as
  `SERVFAIL`, or no resolver replied), no row is written for that record and
  the run records one failure line per domain:

  ```text
  ct_dns example.test: DNS lookups that did not settle for DMARC (_dmarc.example.test: SERVFAIL), so those records are not measured: neither present nor absent is claimed
  ```

  It is a collector failure, so `observe` exits 2, and it is kept apart from
  the certificate-transparency failures.

DKIM is the exception: a selector that does not answer gives no row,
because selectors are guessed.

**Settings.** `ct_search_api` (see [DNS services](#dns-services)) must answer
`<endpoint>?domain=<name>&include_subdomains=true&expand=dns_names&expand=issuer&expand=pubkey`
with a JSON list of issuances, paged by `after=<id>`. An API token, if the
service issues one, is read from `TAKESTOCK_CT_TOKEN`, or on macOS from a
keychain item named `takestock-ct-token`; without one the service is asked
anonymously. `discovery.dkim_selectors` lists the organisation's own DKIM
selectors, tried before a short list of common defaults.

**DKIM selectors from zone files.** DNS offers no way to list DKIM
selectors, but a zone file holds every owner name. When zone files are
supplied (the `dns_zones` inbox folder), every `<selector>._domainkey.<name>`
they hold, where `<name>` is the email domain or a name beneath it, adds
`<selector>` to the selectors tried for that domain and its swept
sub-domains, after the profile's and before the defaults. The wildcard
`*._domainkey` is not a selector and is left out. Each DKIM row's
`extra.selector_from`, and each `selector_from` in a sub-domain's `dkim`
readings, lists where the selector came from: `target profile`, `zone file`
or `common default` (more than one when it was named in more than one
place).

**Rate limits.** Search services limit how often they may be asked. A
recent answer (up to two days old) whose read finished is reused from an
earlier observation instead of asking again, and reported as reused with its
age. When the service says "wait", the remaining domains can be parked and
finished later in the same run.

**Cannot see.** Names that never appeared in a public certificate (an
internal name, or a sub-domain nobody serves TLS on); whether a server
actually presents a logged certificate; DKIM selectors nobody named and no
supplied zone file holds, since DNS offers no way to list them. A selector a
zone file holds that public DNS does not answer gives no row, as for any
selector.

### `spf_senders`

**Reads** each email domain's SPF record and expands it through every
`include:`, `redirect=`, `a` and `mx` term, writing one row per domain that
describes the whole authorised sending surface: named hosts, address ranges,
the policies traversed, and where the record stands against RFC 7208's
limits of ten DNS-consuming terms and two lookups that return nothing.

When run with probing switched on and a probe supplied by the program that
calls it, it also checks STARTTLS on each relay the SPF record names (hosts
already listed under `scan_targets.smtp_25` are not probed twice). It
checks the authorisation record itself before probing: without a complete
one it contacts nothing and records the refusal as a gap.

A relay certificate is read as `smtp_starttls` reads one; without `nmap` it
is not read, and that is recorded as a coverage gap rather than a failure.

**Cannot see.** Which of the authorised senders actually send. A relay probe
measures what the relay accepts when it **receives**, never what it
negotiates when it **delivers**.

### `dnssec`

**Reads**, for every domain under `discovery.domains` and
`discovery.email_domains`, whether several resolvers authenticated its SOA
record, the DS record at the parent, the zone's DNSKEY records, its
signature validity windows, and how it proves a name does not exist (NSEC
or NSEC3).

A resolver's "authenticated" flag counts only if that resolver validates. So
each resolver is first asked about the validation control zone; only those
that answer SERVFAIL count as validators.

Each domain lands in one state: `signed` (DS at the parent, keys in the
zone, two or more validators authenticated it), `unsigned`, `island` (keys
in the zone, no DS at the parent), `bogus` (validators refuse every answer),
or `inconclusive` / `unreadable`. Algorithm and digest strength follow the
DNSSEC algorithm implementation requirements (RFC 8624 and its successors).

**Cannot see.** Anything without `dig`: the collector then reads nothing
and says so.

### `dane`

**Reads** the MX records of the same domains, then each mail server's TLSA
records at `_25._tcp.<mail server>` through several resolvers: which
servers publish one, whether the answers were authenticated, and whether the
certificate usages are ones an SMTP client may use (DANE-TA and DANE-EE
only, RFC 7672 §3.1.3).

The Secure Government Email framework sets no DANE requirement, so a domain
without DANE is recorded as a fact, not graded as failing.

### `caa`

**Reads** each domain's CAA record set through several resolvers: which
authorities it allows, whether wildcards follow the same list, whether a
reporting address (`iodef`) is published, and whether issuance is bound to
an account (`accounturi`, RFC 8657).

It then compares today's record with the certificates `ct_dns` found, so it
runs after `ct_dns`. For each certificate it finds the record set that
governs that name (climbing from the name towards the root, RFC 8659 §3) and
asks whether the certificate's issuer is on it, using `caa_issuers` to map
issuer names to CAA identifiers.

**Cannot see.** History: DNS keeps none, so a certificate issued before the
record changed can disagree with it honestly. An issuer missing from
`caa_issuers` is reported as unmapped, never as unauthorised.

### `dns_zones`

**Reads** zone files someone supplied in the inbox, under
`inbox/dns-zones/`: `<zone>.zone` files, `private/<zone>.json` record-set
exports for private zones, and an optional `_exported-at-utc.txt` holding
when the export was taken. It is registered as passive: it sends nothing to
the organisation's hosts, and its only queries go to the configured
resolvers. It reports:

- **dangling records**: an alias, mail or service record whose target no
  longer exists, confirmed by two or more resolvers answering NXDOMAIN, and
  flagged where the target sits in a namespace listed in
  `takeover_namespaces`;
- **undelegated zones**: a zone held for a sub-domain whose parent has no NS
  record pointing to it, so none of its records is ever served;
- **names nobody measured**: published names no other row of the run covers.
  The same row lists every published name (an address or alias record in a
  served zone) in `extra.dns_names`, so the configuration register holds one
  DNS Name for each without a row per name;
- **outside services**: services named by ownership-proof TXT records or as
  the target of a pointer, mapped to their operator where the profile or
  `data/vendor-domains.csv` knows it (the proof token itself is never kept);
- a **scope row** with record counts, duplicate SPF records, and whether
  the files' apex CAA agrees with the public CAA reading.

**Settings**, all optional, under `dns_zones:` in the profile:
`resolved_names` (a CSV of names endpoints resolved, to narrow "names nobody
measured"), `resolved_names_column` (default `name`), `proof_prefixes`
(TXT key to service name) and `second_level_labels` (further labels that sit
directly under a country code as part of a public suffix).

**Cannot see.** Zones held only on internal directory DNS servers, which a
public export never contains; this is always recorded as a gap. Without
`dig`, dangling targets cannot be checked and the gap says so. The scope row
says so too: its note reads `NOT LOOKED UP`, it carries
`dns-zone-targets-not-looked-up:<n>`, and it records no lookup time and no
count of dangling records. A target too few resolvers gave a usable answer for
is named in a gap.

**When a file is not whole.** One gap names each file that was not read in
full, with how much was left out: lines of a zone file that are not a record
the reader knows, hold no data or are not UTF-8, everything after a bracket or
quote that is never closed, a zone file with no record in it, and a private
export that is not JSON, holds nothing, or has record sets in another form. The
records that were read are used. `resolved_names` is checked as
[the library's exports](#when-an-export-is-not-whole) are.

## The active collectors

Every active collector checks the authorisation record before it contacts
anything. A missing or incomplete record produces one failure line,
`REFUSED, nothing contacted`, and no rows.

With `--carry-scan`, none of them runs: their rows are carried, unchanged and
dated when measured, from an earlier `--scan` observation of the same target,
and only a carried `plaintext_scan` row graded cleartext-served on an HTTP
port is re-checked (see `docs/ARCHITECTURE.md`, *Carrying earlier probe
rows*).

### `tls_scan`

**Probes** each endpoint in `scan_targets.vpn_gateways` (port 443),
`tls_443` and `mail_self` (port 443), and `saas_443` (its `port`, default
443):

1. enumerates versions and cipher suites with nmap's `ssl-enum-ciphers`;
2. confirms each version from TLS 1.0 to 1.3 with a pinned `openssl
   s_client` handshake, because `ssl-enum-ciphers` cannot enumerate TLS 1.3;
3. makes one default handshake, with Python's own TLS library, to read the
   key-exchange group the server actually chose;
4. reads the certificate with nmap's `ssl-cert`.

Raw transcripts are written beside the observation, with session secrets
redacted.

**Cannot see.** The chosen group says only what the server picked from what
this client offered: if the local TLS library offers no post-quantum group,
the row cannot say whether the server would have chosen one. A version the
pinned handshake could not ask about is flagged as unknown, not absent; one
the local `openssl` would not offer is recorded as
`unknown-client-cannot-offer`, never as refused (see
[SETUP-SCANNERS.md](SETUP-SCANNERS.md)). Without `nmap` the scan does not
run and the run records one failure saying so. An `nmap` run that fails for
one endpoint gives it an `unknown` row saying the scan did not complete,
never one that reads like a silent port.

### `ike_scan`

**Probes** each gateway in `scan_targets.vpn_gateways` with `ike-scan`, using
a bounded number of probes:

1. **the preferred transform**: offers IKEv1 Main Mode transforms weakest
   first, then strongest first, for each authentication method in turn. If
   both orders get the same answer, the gateway enforces its own preference;
   if not, the client chooses, and a client that offers a weak transform
   first gets it;
2. **the floor and ceiling on each axis**: holding the preferred transform
   fixed, varies encryption, hash and Diffie-Hellman group one at a time. An
   accepted value weaker than the preferred one is a **downgrade surface**:
   an attacker on the path can force it;
3. **an IKEv2 answer**: one `IKE_SA_INIT` with ike-scan's default offer.

**Settings**, from the environment: `TAKESTOCK_IKE_SCAN` (the executable,
else `ike-scan` on `PATH`), `TAKESTOCK_IKE_MAX_PROBES`,
`TAKESTOCK_IKE_PROBE_DELAY` (seconds), `TAKESTOCK_IKE_RETRY` and
`TAKESTOCK_IKE_TIMEOUT_MS`.

**Cannot see.** A sweep that ran out of budget, hit an error, or got silence
where the gateway otherwise answers refusals is reported as a failure,
because its minimum and maximum then cover what was asked, not what the
gateway accepts. Without `ike-scan`, each gateway gets an `unknown` row and a
coverage gap.

### `ssh_audit`

**Probes** the listeners in `scan_targets.ssh_22` for their host keys, key
exchange, ciphers and MACs. It never attempts a login.

**Entries** take any of these forms; the port defaults to 22:

```yaml
scan_targets:
  ssh_22:
    - ssh.example.test                 # a host or address
    - ssh.example.test:2222            # host:port
    - "[2001:db8::22]:2222"            # an IPv6 address with a port, in brackets
    - {host: ssh2.example.test, ip: 203.0.113.22, port: 22}
```

A bare IPv6 address is taken whole, because its colons cannot be told from a
port separator. In the mapping form the address is probed and the row is
named after the host, with the address beside it.

**Tools.** `ssh-audit` is preferred (`TAKESTOCK_SSH_AUDIT` names it, else
`PATH`). Without it the probe falls back to nmap's `ssh2-enum-algos`, which
reads the same algorithm lists but not the banner, key sizes or known
vulnerabilities, and the row says so. With neither, each host gets an
`unknown` row saying no probe was sent.

### `plaintext_scan`

**Answers** one question per host and port: is something listening here that
carries its traffic in clear? It never sweeps ports. Every host and port
comes from the target's own files, and the whole plan is printed (and saved
beside the observation) before anything is contacted.

**The plan** comes from, in order:

1. a `probe_list:` in the derived-ports overlay beside the profile,
   `targets/<stem>.derived-ports.yaml`:

   ```yaml
   derived_ports:
     probe_list:
       web:
         hosts_from: scan_targets.tls_443
         ports: [80/tcp, 8080/tcp]
         basis: Web hosts commonly answer plain HTTP on these ports.
       budget: {hosts: 2, tcp_pairs: 4, udp_pairs: 0}
   ```

   Each section names one `scan_targets` group the profile already
   authorises, single `<port>/<transport>` entries, and a `basis` saying why
   those ports. The `budget` must match what the plan computes, so a host
   list edited without redoing the arithmetic is caught;
2. otherwise the profile's own `plaintext_ports:` list, applied to every host
   in `vpn_gateways`, `tls_443`, `mail_self` and `ssh_22`.

Applied this way, an `ssh_22` entry contributes its host only: the port in
`host:port` or `[v6]:port` is dropped, and a `{host, ip}` entry contributes
its address (the rows are still named after the host). A derived section's
`hosts_from` group is read the same way, and two entries for one host in a
group are one host.

**Refuses** (contacting nothing): ranges, comma lists or wildcards in a port;
more than 12 ports on a host, 60 hosts, or 400 host-and-port pairs in all
(refused, never truncated); a section with no basis or no TCP port; a host
claimed by two sections; a budget that does not match; and a derived plan
that would stop probing a pair the profile's own list authorises.

**Measures** with one slow `nmap -sT` connect scan per host, with the
`http-title` script. Where that reads a page on an HTTP port, one explicit
`curl http://` request confirms it, because nmap retries over TLS by itself
and a page title alone does not prove cleartext.

**Cannot see.** UDP ports are listed in the plan but not probed: the
collector speaks one scan type, an ordinary TCP connection. Port 25, and
ports where `data/port-encryption.csv` says encryption is inherent, produce
no cleartext row: whether they are encrypted is not the question, and how
strongly is for a scanner that grades encryption (`smtp_starttls` for port 25,
`implicit_tls` for 465, 993 and 995).
A port that gave no answer is unmeasured, never read as closed.

### `hsts`

**Probes** each host in `tls_443` and `mail_self`, then each `saas_443` host,
with one HTTPS request to `/` using `curl`, and grades the
`Strict-Transport-Security` header (RFC 6797):

| Header | Grade |
|---|---|
| absent, malformed, or `max-age=0` | weak |
| `max-age` under one year | acceptable, flagged |
| `max-age` of one year or more | acceptable; `includeSubDomains` and `preload` recorded |
| no HTTPS answer | unknown |

The grade never reaches `strong`: HSTS limits a downgrade of the first
request; it does not make the session stronger. The collector also records
the HTTP version that answered, any `Alt-Svc` advertisement, and the DNS
HTTPS record (RFC 9460), so a reader can see whether HTTP/3 is advertised.
DNS is asked of the resolvers every DNS collector shares (`resolvers` in the
profile's `dns:` block), else the system's resolver.

A provider's endpoint is often many machines behind one name, so each
`saas_443` host is read several times (default 3,
`TAKESTOCK_HSTS_THIRD_PARTY_READS`) and the weakest reading is reported, with
a flag when they disagree. Cookies, authorisation headers and per-request
trace ids are redacted from the saved capture.

### `smtp_starttls`

**Probes** each gateway in `scan_targets.smtp_25` with
`openssl s_client -starttls smtp`, once per version from TLS 1.0 to 1.3, and
records which versions the gateway agreed and which suite and key-exchange
group it chose.

**Concludes** a measured cleartext finding when a gateway answers EHLO
without offering STARTTLS. **Cannot see** every suite a gateway would accept:
a pinned handshake shows the one it chose at that version, so the row records
a preference, not a floor. A gateway that could not be reached is reported as
a failure, never as clean.

**The certificate.** Where a session was agreed, nmap's `ssl-cert` reads the
certificate's key, names and expiry, and a certificate that does not carry
the name the gateway was reached by is flagged `cert-name-mismatch`. Without
`nmap` the TLS rows still stand, but the certificate is not read: each such
row's notes say its key, names and expiry are unknown (not clean),
`extra.cert_detail` reads `not read: nmap is not on PATH`, and the run
records one failure line naming every endpoint affected.

### `implicit_tls`

**Probes** ports 465 (SMTPS), 993 (IMAPS) and 995 (POP3S), where TLS starts
with the first byte (RFC 8314), with a direct handshake per TLS version, and
reads the certificate. It takes its host-and-port pairs from the cleartext
probe plan, so it contacts nothing that plan has not named, and a plan that
`plaintext_scan` refuses is refused here too. It keeps four answers apart: a
session agreed (graded), something answered without completing a handshake
(flagged), connection refused (nothing listens), and no answer (unmeasured,
never read as closed).

The certificate is read, and a missing `nmap` reported, as for
`smtp_starttls`.

### `smb_scan` (inside)

**Probes** each host in `scan_targets.smb_445` with nmap's `smb-protocols`,
`smb2-security-mode` and `smb-security-mode` scripts on 445/tcp, and writes
two rows per host:

- **SMB dialects**: every dialect the server accepted, graded on the weakest
  (SMB1 is weak);
- **SMB signing**: required is acceptable; enabled but not required is
  acceptable with a flag, because a client that does not insist gets an
  unsigned session; disabled is weak.

It never authenticates, lists shares or users, or runs a vulnerability
script. nmap also sends one NetBIOS name query to 137/udp before
negotiating, and the printed budget says so.

### `rdp_scan` (inside)

**Probes** each entry in `scan_targets.rdp_3389` (port 3389 unless the entry
gives one) with nmap's `rdp-enum-encryption` script, which offers each
remote-desktop security layer in turn. The question is whether
**network-level authentication** (NLA: authentication before a session
exists) is enforced:

| The server accepts | Grade |
|---|---|
| native RDP security or plain TLS | weak: anyone is shown a login screen before authenticating |
| only CredSSP | acceptable (never strong: the TLS underneath is not measured here) |
| no negotiation data | unknown |

Native RDP security's own ciphers are recorded and graded too. It never
sends a credential or attempts a login.

### `ssh_audit_inside` (inside)

**Probes** internal SSH hosts listed in `scan_targets.ssh_inside`. Each entry
names a `host` and a `batch` (and optionally a `port`): batches are named by
the operator, never assigned by the tool, and run one after another (at most
three batches of 60 hosts), one host at a time with a pause between hosts
and a longer one between batches. The whole plan is printed before anything
is contacted. Tools as for `ssh_audit`.

### `internal_scan` (inside)

**Probes** named services inside the network for TLS, STARTTLS and
cleartext, one host and port at a time. It reads
`scan_targets.internal_services` and needs `authorisation.internal_services`
beside the profile's general record. Each entry names one host and one port,
and optionally a `role`, which becomes the row's description:

```yaml
scan_targets:
  internal_services:
    - {host: dir-01.example.test, port: 636}
    - {host: mail-01.example.test, port: 143, role: Staff mailbox retrieval}
```

**Refuses** (contacting nothing): a port that is not on the allow-list
below, an `ip:` key (name the host to probe in `host:`), a port that is not
one number, a host named twice on the same port, and lists over the
cleartext probe's ceilings (60 hosts, 12 ports on a host, 400 pairs). Adding
a port is a code change, not a profile edit.

**The allow-list**, and how each kind of port is measured:

| Kind | Ports | Measured with |
|---|---|---|
| TLS from the first byte | 443, 465, 636, 993, 995, 3269, 5986, 8443 | As `tls_scan` measures 443: nmap's suite enumeration, one pinned `openssl` handshake per version, one default handshake and nmap's `ssl-cert`. An open port that completes no handshake is then asked one plain `http://` request with `curl` |
| LDAP with StartTLS | 389 | nmap's `ssl-enum-ciphers` and `ssl-cert`, which send the StartTLS operation themselves. No pinned handshake is made, so TLS 1.3 is marked unknown |
| STARTTLS mail | 25, 110, 143, 587 | Two rows. The session row: nmap's suite enumeration over STARTTLS plus one pinned `openssl -starttls` handshake per version. The sign-in row: the capability list read on the plain connection |
| HTTP | 80, 5985, 8080 | One port-state probe with nmap, then one explicit `http://` request with `curl` |

**The sign-in row** asks whether a password is invited before encryption:
IMAP `LOGIN` without `LOGINDISABLED`, or `AUTH=PLAIN` / `AUTH=LOGIN`; POP3
`USER`, or a `PLAIN` or `LOGIN` SASL mechanism; SMTP `AUTH PLAIN` or
`AUTH LOGIN`. Any of these makes the row weak, flagged
`cleartext-auth-offered:<protocol>`, read against RFC 3501 § 6.2.3 (IMAP),
RFC 4954 § 4 (SMTP) and NZISM 16.1.33.C.01. A STARTTLS service whose
capability list names no STARTTLS is a measured cleartext finding.

**On the WinRM ports** (5985 and 5986) it also sends one unauthenticated
`POST /wsman` and records the authentication schemes the `401` answer
offers, including whether Basic is offered over plain HTTP. That moves no
verdict: an offered scheme is not an accepted one.

**Tools.** `nmap` always; `openssl` when the plan has a TLS or STARTTLS
port; `curl` when it has a TLS or HTTP port. If any needed tool is missing,
no pair is probed and the run records one failure saying so. The plan is
printed, and saved as `raw/internal-budget.txt`, before anything is
contacted.

**Cannot see.** A `400` answer to a plain request is not taken as cleartext,
because a TLS server commonly answers that way on its TLS port. A sign-in
row says what the service advertises, not what it would accept from a client
that ignored the list. A pair for which nmap produced no port table gets an
`unknown` row and a failure line, never a clean one. It never authenticates
or sends a credential.

### `intel_amt` (inside)

**Asks** whether Intel Active Management Technology (AMT), the out-of-band
management interface built into some machines' firmware, answers on the
network. AMT runs below the operating system on its own ports, so a listener
inventory taken from the operating system cannot show whether the firmware
answers. It reads `scan_targets.intel_amt` (a host, or `{host, ip}`; the
address is probed and reported) and needs `authorisation.intel_amt`.

**Sends** one unauthenticated `GET /` per port with `curl`: 16992 as
`http://`, 16993 as `https://` with the certificate not checked, because the
question is identification, not trust. Hosts go one at a time, two seconds
apart. The ports are fixed in code; a profile cannot add one. Where the 16993
request reached something, the `tls_scan` measurement follows as a second
row, `Intel AMT TLS <host>:16993`, graded by the baseline. It never sends a
credential, answers a Digest challenge, or tests for a vulnerability.

**Recognises** AMT by the `Server:` header, against the strings nmap's
service-detection database uses for it: `Intel(R) Active Management
Technology <version>`, `Intel(R) Standard Manageability <version>` and `AMT`.

| Outcome (`extra.amt_outcome`) | Means | `extra.amt_listener_finding` |
|---|---|---|
| `amt-answered` | AMT's `Server:` header came back. On 16992 the row is graded weak through the port table, which records that port as the management interface in clear; on 16993 the row stays `unknown` and the TLS row carries the strength | `confirmed` |
| `other-http` | An HTTP answer from something that is not AMT | `not-confirmed` |
| `no-http-answer` | A connection was made and no HTTP answer came back | `not-confirmed` |
| `no-connection` | Refused or no route; `curl` does not say which | `not-confirmed` |
| `no-answer` | The attempt timed out, so nothing is measured | `unmeasured` |

The listener finding is there to compare with a listener inventory.

**Tools.** `curl`; without it nothing is probed and the run records one
failure. `nmap` and `openssl` for the TLS row; without either, the TLS row is
skipped on every host, one failure says so, and the `curl` rows stand. A
host name that does not resolve is a failure for that host, and its ports
are not probed.

**Cannot see.** A `not-confirmed` is scoped to where the probe ran from: AMT
answers only on the interface its firmware is provisioned on, so it is
narrower than "AMT is off".

## The ingest collectors

### `ssh_audit_inbox`

**Reads** `ssh-audit -jj` JSON files someone ran against hosts takestock
cannot reach, one file per host, from `inbox/ssh-audit/` (or the folder
named by `ssh_inbox.dir`). Each file's `target` field names the host; the
file's modification date is recorded as when the evidence was collected.

**Cannot see** anything not supplied: a missing or empty folder is recorded
as a coverage gap saying the internal SSH configuration was not checked. A
file that is not `ssh-audit` JSON, or has none of its algorithm lists in it, is
left out and is a gap; so is each file that lacks some of the lists, or has a
list in a form the reader does not know, though what it does hold is read.

### `winrm_config`

**Reads** a Windows Remote Management (WinRM) configuration export and says,
per Windows host, whether the host *requires* encrypted remote
administration. WinRM listens on 5985 (HTTP) and 5986 (HTTPS). A listener on
5985 proves neither an exposure nor its absence: with the default Negotiate
authentication (Kerberos, or NTLM where Kerberos is not available) WinRM
encrypts each message itself, so the session is protected although the HTTP
transport is plain. Two service settings switch that protection off, and only
the configuration shows them.

**The export** is a CSV, `inbox/winrm-config.csv` unless
`winrm_inbox.export` names another file, one row per host. Columns are
matched ignoring case, with spaces and hyphens read as underscores:

| Column | Holds |
|---|---|
| `hostname` (or `computername`, `host`, `name`) | The host |
| `host_id` (or `device_id`, `asset_id`) | Optional: a stable identifier that survives a rename; preferred for matching rows |
| `allow_unencrypted_service`, `basic_service` | The two settings that decide the verdict |
| `allow_unencrypted_client`, `basic_client`, `credssp_service`, `https_listener` | Context |

Each setting reads `true` or `false` (also `1`/`0`, `yes`/`no`, `on`/`off`,
`enabled`/`disabled`). PowerShell gives them from
`Get-Item WSMan:\localhost\Service\AllowUnencrypted` and its siblings under
`Service\Auth` and `Client`.

**Grading**, one row per host on port 5985:

| Verdict | When |
|---|---|
| weak | The service accepts unencrypted messages, Basic authentication is enabled on the service, or the host as a client will send unencrypted messages. None of these is a Windows default |
| acceptable | Both deciding service settings were read and both are protective. Never strong: these are on/off settings, not graded algorithms |
| unknown | A deciding setting is blank or unreadable. A blank cell is a setting nobody collected, never a setting that is off |

Basic authentication on the **client** is on by default in Windows, so it is
recorded and explained but never flagged. CredSSP on the service is flagged
`winrm-credssp-service` (it passes the caller's credentials on to further
systems) without moving the verdict, which is about encryption. An HTTPS
listener is recorded and moves nothing: it does not close the plain-HTTP
path. The row is dated by the export file's modification date.

**Coverage gaps.** The file is checked as [the library's
exports](#when-an-export-is-not-whole) are: it needs a host column, and lacking
one of the four context settings, or holding a value in one that is neither on
nor off, is a gap. A missing or unreadable export is one gap. So are rows
that name no host or repeat one (the first row for a host wins), hosts whose
deciding settings are blank, and hosts another collector in the same run saw
listening on 5985 that the export does not cover. That last check reads the
run's other rows, so `winrm_config` runs after the probes.

### `netdev`

**Reads** cryptographic controls on network and out-of-band management
equipment (switches, routers, firewalls, wireless controllers, server
management processors, wide-area links) from a supplied export, one row per
**control** on one device or link. No outside probe reaches these settings.
The export uses a small vendor-neutral vocabulary: whoever holds the
configuration writes each control down in it, and nothing here parses a
vendor's configuration language, so a change between firmware releases
cannot silently stop a control being found.

**The export** is a CSV, `inbox/netdev-controls.csv` unless
`netdev_inbox.devices` names another file. Columns are matched ignoring case,
with spaces and hyphens read as underscores:

| Column | Holds |
|---|---|
| `device` | Required: the device or link name |
| `control` | Required: one of the controls below |
| `device_class` | `switch`, `router`, `firewall`, `wireless`, `vpn-gateway`, `out-of-band`, `wan-link`, `storage` or `other` |
| `state` | `enabled` or `disabled` and their synonyms (`on`, `off`, `yes`, `no`, `configured`, `cleartext` and the like); blank or `unknown` is unknown |
| `algorithms` | `;`-separated tokens, bare (`aes256-ctr`) or placed in a baseline table (`ssh_kex=curve25519-sha256`) |
| `key_custody` | Who holds the keys (`device`, `hsm`, ...) |
| `vendor`, `peer`, `site`, `evidence`, `collected_on` | Context. `collected_on` dates the row; otherwise the file's modification date does |

| Control | What it is | Graded as |
|---|---|---|
| `ssh-mgmt` | The administrative login service | SSH key exchange, cipher, MAC and host key |
| `tls-mgmt` | The management web service | TLS versions, key exchange, signatures, ciphers, hashes |
| `ipsec` | An encrypted tunnel to another network | IKE encryption, Diffie-Hellman group, PRF |
| `macsec` | Link encryption between two devices | Cipher |
| `wifi` | A wireless network's over-the-air protection | Cipher, hash |
| `radius` | The network access authentication service | As `tls-mgmt` |
| `snmp` | The monitoring service | Cipher, hash |
| `wan-link` | A link across a network someone else runs | Cipher |
| `at-rest` | Data stored on the equipment | Cipher |
| `key-storage` | Whether a hardware key store holds the keys | Not graded: recorded as `hardware-key-store:present`, `absent` or `unknown` |

Common spellings are mapped to the names the baseline grades, as naming
differences only: MACsec `gcm-aes-128` and `gcm-aes-256` to AES-GCM, Wi-Fi
`ccmp` to AES-128-CCM and `gcmp-256` to AES-256-GCM, `tkip` and `wep` to RC4,
and an `open` network to no cipher. A bare token is placed only when the
tables that know it agree on its grade; otherwise it is flagged
`ungraded:netdev:<token>`.

**Grading** is the baseline's. Two verdicts no table can express are set
here: a control recorded **off** is weak (`encryption-off`), and a control
recorded **on** that names no algorithm stays unknown, flagged
`algorithms-not-recorded`. A control that names only some of the tables it
should is flagged `algorithms-partial:<table>`; that flag never changes the
verdict. A weak management service (`ssh-mgmt`, `tls-mgmt`, `snmp`) carries
advice on putting it behind a management network or jump host, or a reverse
proxy, where the device offers nothing stronger.

**Coverage.** `netdev_inbox.expect` lists the device classes the export
should cover (default: switch, router, firewall, wireless, out-of-band).
With no export there is one gap for the file and one per expected class.
With an export, each expected class that has no row is its own gap, rows
naming no device or no control are a gap, and a **scope row** states what the
export covers (controls, devices, classes present and absent) without
claiming a share of the estate. The file is checked as [the library's
exports](#when-an-export-is-not-whole) are; without a `state`, `algorithms` or
`key_custody` column it is read, with a gap saying what is then not known. A
missing or unreadable export never stops the run.

### `software_inventory`

**Reads** a software inventory: one row per product installed on one
machine, as any inventory tool or a spreadsheet can produce. The probes
measure what a service negotiates; this reads what it negotiates *with*: the
TLS libraries, language runtimes and other cryptographic providers installed
on each machine.

**The export** is a CSV, `inbox/software-inventory.csv` unless
`software_inbox.export` names another file. Header names are matched
ignoring case, spaces, hyphens and underscores, and the first spelling
present wins:

| Column | Also read as | Holds |
|---|---|---|
| `host` | `hostname`, `computer name`, `computer`, `machine`, `device`, `server` | Required: the machine, by name or address |
| `product` | `product name`, `name`, `software`, `application`, `display name`, `package` | Required: the product as the inventory spells it |
| `version` | `product version`, `software version`, `display version`, `package version` | The installed version |
| `vendor` | `publisher`, `manufacturer` | Context |
| `path` | `install path`, `install location`, `location`, `file path` | Context: where the copy is installed |

**Matching.** Each product is matched against
`src/takestock/data/crypto-software.csv`. The first entry whose `match`
expression matches the start of the product name, ignoring case, names the
provider; a product no entry matches is counted on the scope row, named
in its product list, and not graded. An entry with a `branch` describes one release line of
its provider. It applies to a version that equals the branch, or continues
it with something other than a digit, once a packaging epoch such as `1:` is
set aside:

| Branch | Takes | Does not take |
|---|---|---|
| `1.0` | `1.0`, `1.0.2`, `1:1.0.2-fips` | `1.01` |
| `3` | `3.0.0` | `30.0` |

When several branches match, the longest wins, so `1.0.0` can describe a
narrower line than `1.0`. The entry's `max_tls` is the highest TLS version
that line can negotiate, and its `citation` is the public source for it.

**Rows.** One per provider and version, named `<provider> <version>`, with
the number of machines that carry it in `hosts_count` and their names in
`extra.hosts`, and again as a list in `extra.installed_on`, which the
configuration register reads. A machine name with a space in it cannot be one
host name, so it is counted in `hosts_count` and left out of `installed_on`.
The row has no `host` of its own, because it describes every machine on the
list. Machines are named by the one rule above: an address
that `scan_targets` pairs with a host name is reported by that name, so a
machine listed once by name and once by address is counted once.

| The release line | Flag | Verdict |
|---|---|---|
| caps below the baseline's floor (the lowest TLS version it grades better than weak) | `capability-ceiling:<max_tls>` | weak: nothing it negotiates can reach the floor |
| caps below TLS 1.3, at or above the floor | `capability-ceiling:<max_tls>` | unknown |
| reaches TLS 1.3 | none | unknown |
| is not on record for this version | `ungraded:crypto-software:<provider> <version>` | unknown |

A verdict stays unknown wherever the ceiling is not itself weak, because an
installed version says the most a service using it can do, not the least it
will accept. A provider found at two or more versions gets one more row,
`<provider> version spread`, flagged `version-spread:<n>` and graded `n/a`.
These are the two flags the agility reading places: a ceiling puts the row
in `replacement`, a spread in `library`.

**Lifecycle.** Each provider and version is graded against
`data/software-lifecycle.yaml` by the same function that grades any software
inventory row (`lifecycle.derive_census_support`), as a library and as an
application, under the provider's name and each spelling the export used, on
the export file's modification date. Exactly one matching lifecycle line
sets `support_status` (and `support_end` where the line gives a date it holds
to); none, or more than one, leaves both blank. A status declared in the
profile's `lifecycle:` block still wins.

**Coverage gaps.** The file is checked as [the library's
exports](#when-an-export-is-not-whole) are. A missing or unreadable export, one
with no host or no product column, and one with no data rows are each one gap,
and the collector then writes no rows. Rows naming no machine or no product are a
gap, and so are provider rows with no version (each kept as
`<provider> (version not recorded)`, flagged `version-unrecorded`). A
**scope row** states how many rows and machines the export lists and how
many rows named a provider, without claiming a share of the estate. It
names every product the export lists, cryptographic or not, in
`extra.software_products`: a provider by its register name, any other
product as the export first spells it. When machine names were left out of
`installed_on`, `extra.installed_on_skipped` gives how many machines and why.

**Cannot see.** A provider the register does not list; a library compiled
into another program, since an inventory lists installed packages, not what
a binary contains; and what any service using an installed provider actually
negotiates, which is for the probes.

## The readers library

takestock also ships readers for standard formats and for the exports of
named products, in `takestock.readers`. Each is a plug-in
([`PLUGINS.md`](PLUGINS.md)) that comes with takestock: a target profile
runs one by naming it in its `plugins:` list, and never otherwise. Its
`input:` there says which file or folder it reads, in place of the reader's
default.

```yaml
plugins:
  - name: sbom
    input: inbox/sbom          # a folder of CycloneDX JSON files, or one file
```

| Reader | Kind | Reads | Default input |
|---|---|---|---|
| `sbom` | `general` | CycloneDX software bills of materials (JSON): the cryptographic, identity and transport components an application declares | `inbox/sbom` |
| `oracle_tde` | `database-encryption` | An Oracle Database administrator's CSV export of Transparent Data Encryption state: keystore status and type, and encrypted tablespaces | none: name it with `input:` |
| `commvault` | `backup-encryption` | A CSV of Commvault storage policy copies' software encryption: cipher, key length and key custody | none: name it with `input:` |
| `exchange_online` | `general` | An export of Exchange Online settings (anti-phishing policies and rules, connectors, quarantine policies, DKIM signing), read for three Secure Government Email requirements | none: name it with `input:` |
| `vmware` | `general` | A CSV of vSphere VM Encryption and vSAN encryption state, one row per virtual machine or vSAN cluster, written with PowerCLI | none: name it with `input:` |
| `rvtools` | `general` | RVTools workbooks: virtual machines' firmware and secure boot, configured guest types and ESXi versions (no encryption data) | none: name a workbook or a folder with `input:` |
| `vsphere_lists` | `general` | The vSphere Client's exported lists of virtual machines, hosts and datastores: VM encryption, virtual TPM, virtualisation-based security, guest types, ESXi versions, host certificate expiry and what backs each datastore | none: name the folder with `input:` |
| `openshift_export` | `general` | Plain `oc get` exports of OpenShift clusters: each cluster's release and the products in its running container images, with their support status | none: name the folder with `input:` |
| `prtg_sensors` | `general` | PRTG Network Monitor's sensor table: what its certificate and TLS protocol checks read, which checks and devices are paused or unwatched, and how many devices it reaches over SNMP, SSH, WMI, VMware and SQL | none: name it with `input:` |
| `entra_signins` | `general` | Microsoft Entra interactive sign-in logs with the directory role assignments: whether each role was used, single-factor sign-ins, applications outside Conditional Access, legacy flows and clients | none: name it with `input:` |
| `entra_auth_methods` | `general` | Microsoft Entra sign-in logs' authentication details: the mix of sign-in checks, phishing-resistant or not, and app passwords | none: name it with `input:` |
| `entra_workload_signins` | `general` | Microsoft Entra application, managed identity and non-interactive sign-in logs: applications signing in with a client secret, legacy clients | none: name it with `input:` |
| `entra_audit` | `general` | The Microsoft Entra audit log: how directory roles were granted and removed, and repeating failures | none: name it with `input:` |
| `entra_privileged_groups` | `general` | The membership of groups holding directory roles, with the role assignments: everyone who can act with a role, counted once | none: name it with `input:` or `settings: members:` |
| `entra_app_credentials` | `general` | CSVs of Microsoft Entra application credentials: client secret or certificate, lifetime, expiry and permissions | none: name it with `input:` |
| `exo_client_access` | `general` | Exchange Online mailbox access switches (IMAP, POP, ActiveSync, MAPI, Outlook on the web, EWS) per protocol, and the organisation's authenticated SMTP switch | none: name it with `input:` or `settings: mailboxes:` |
| `exo_connector_messages` | `mail-transport` | A per-message Exchange Online mail transport CSV: the TLS version each message negotiated, by direction and path, and mail with government organisations | none: name it with `input:` |
| `exo_outbound_protection` | `general` | Exchange Online outbound message counts by security type (DANE, MTA-STS, TLS alone) | none: name it with `input:` |
| `azure_resource_graph` | `general` | Azure Resource Graph query results: stored-data encryption key source for storage accounts, managed disks and snapshots, storage accounts' TLS floors and public exposure settings, key vaults' authorisation model | none: name it with `input:` |
| `m365_bitlocker` | `general` | A CSV of Intune-managed Windows devices joined to the BitLocker recovery keys held in Microsoft Entra ID, with the Intune encryption report, device lists and an optional second drive-encryption source: whether each drive is encrypted and whether its recovery key is held | none: name it with `input:` |
| `falcon_connections` | `general` | A CrowdStrike Falcon LogScale export of outbound connections by destination port: which unencrypted protocols the estate's machines use, and how often | none: name it with `input:` |
| `falcon_http` | `general` | A CrowdStrike Falcon LogScale export of plain HTTP requests the sensor recorded: destinations spoken to in plain HTTP, and proxy tunnels against plain requests | none: name it with `input:` |
| `falcon_tls_clienthello` | `general` | A CrowdStrike Falcon LogScale export of outbound TLS handshakes: which programs ask for a lower TLS version value than the newest | none: name it with `input:` |
| `falcon` | `general` | CrowdStrike Falcon listening-socket events: each machine's listening ports graded by the port encryption table, the program and product behind them, how much each is used, and the machine's type | none: name it with `input:` |
| `falcon_software` | `general` | A CrowdStrike Falcon export of installed applications: cryptographic software by release line, capability ceilings, how many versions are in service, and secure-shell server package versions | none: name it with `input:` |
| `falcon_vulnerabilities` | `general` | A CrowdStrike Falcon Spotlight vulnerability list: open defects in cryptographic software, catalogued exploited defects with their due dates, and an operating-system census | none: name it with `input:` |
| `falcon_system_resources` | `general` | A CrowdStrike Falcon export of machines' firmware: BIOS and UEFI versions, and machines behind the estate's own newest on the same hardware | none: name it with `input:` |
| `falcon_windows_os_security` | `general` | A CrowdStrike Falcon export of Windows platform protections (Secure Boot, virtualisation-based security, Credential Guard, device-memory protections): readings per protection, with an optional second reading compared | none: name it with `input:` |
| `falcon_sha1_signed_modules` | `general` | A CrowdStrike Falcon LogScale export of module-signature events carrying SHA-1, by machine | none: name it with `input:` |
| `falcon_dns` | `general` | A CrowdStrike Falcon LogScale export of DNS names looked up, with counts: the outside organisations depended on, declared or not, with each supplier's published post-quantum position where one is on record | none: name it with `input:` |
| `falcon_logins` | `general` | CSV exports of sign-in activity on machines with the CrowdStrike Falcon sensor: logon type 8 sign-ins, where sign-in activity concentrates, local against domain accounts, the sign-in paths in use and failed sign-ins | none: name it with `input:` |
| `falcon_accounts` | `general` | A CSV of the accounts the CrowdStrike Falcon sensor saw sign in: where administrative privilege sits, and how old the passwords are | none: name it with `input:` |
| `falcon_logon_events` | `general` | CrowdStrike Falcon LogScale exports of sign-in and local group change events: which machines take remote desktop sign-ins or received a logon type 8 sign-in, and where local group membership changed | none: name it with `input:` |
| `falcon_endpoint_events` | `general` | CrowdStrike Falcon LogScale exports of USB and removable storage events, and of sensor tampering and unsigned credential-process access (held as a gap) | none: name it with `input:` |
| `falcon_zta` | `general` | CrowdStrike Falcon Zero Trust Assessment events: each machine's boot verification, code-signing enforcement, in-memory key protection and DMA protection | none: name it with `input:` |
| `falcon_disk_encryption` | `general` | A CrowdStrike Falcon export of drive encryption per machine: encrypted, unencrypted or partly encrypted, with machines a key-custody export covers left to `m365_bitlocker` | none: name it with `input:` |
| `falcon_estate_coverage` | `general` | CrowdStrike Falcon host, discovered asset, heartbeat and unsupported asset exports: sensored machines against everything discovery sees, sensor versions, reduced functionality mode, silent sensors, criticality, and machines placed as production or not from host groups | none: name it with `input:` |
| `falcon_environment` | `annotation` | The CrowdStrike Falcon host list's host groups: each machine's production or non-production label, put on the other readers' rows that name it | none: name it with `input:` |
| `estate` | `general` | The profile's declared asset classes against the instruments the observation ran: one row per class saying whether anything measured it, and a gap for each class nothing did | none: it reads the profile's `asset_classes:` |
| `endpoint_coverage` | `coverage-check` | A short list of endpoint control families against every row the observation produced: families no instrument reaches, and how many of the devices reached each family covers | none: it reads the rows already collected |
| `privileged_coverage` | `coverage-check` | The profile's declared suppliers against the rows the observation produced: one gap per supplier no row speaks to the privileged access of, and one for the parties the information-sharing register names that no declaration knows | none: it reads the profile's `third_party:` and the register `flows` reads |
| `software_support` | `general` | A software census's files: the software releases past a vendor's support date or with a catalogued exploited defect open, each with the vendor's line, its end dates and its counts in their own units | none: the profile's `<stem>.software-census.yaml` names the files |
| `flows` | `annotation` | An information-sharing register joined to the channels the observation measured: the sentence of what rides each row, a gap for each data request, unmatched leg and unmeasurable hop, and the whole join in `summary.json` | none: the profile's `<stem>.flows.yaml` names the register |

A reader with no default input still runs when the profile gives it none,
and records in its own coverage gap that no export was read. A profile that
names an input which does not exist gets takestock's general gap for a
missing input instead.

#### When an export is not whole

Each reader, and each [ingest collector](#the-ingest-collectors) that reads a
table, declares what its files must hold (`READS` in its module) and
checks every file as it reads it. What it did not read is a coverage gap that
says what that means for the answer and what to do. The *Coverage gaps* lists
below add only what is particular to a reader.

| What is wrong with the file | What the reader does |
|---|---|
| It is absent, empty or not text, has headings and no rows (unless none is a plain answer), or lacks a column the answer would be wrong without, or that column holds nothing readable in any row | The file is not read: one gap, naming the missing columns and the headings it does have |
| Its last row has fewer cells than the headings and than every row before it, or ends before a column the answer would be wrong without, or a quoted cell is never closed | It is read up to there, and one gap says it stops short. Where no row has as many cells as there are headings, the last is compared with the longest |
| Its last row is shorter than the longest row, and an earlier row is as short; or its last line is two or more blank cells, and fewer than a row has | It is read, the last row included, and one gap says it may stop short |
| Its row count is exactly a limit in the table below | It is read, and one gap says it may be short. A whole answer can have that many rows, so it is never said to be short |
| Some rows lack a needed cell, have more values than there are headings, or do not say what they are about | Those rows are left out and counted in one gap |
| Some rows have nothing under a column the answer would be wrong without | The rows are kept, and the same gap says how many there were |
| Some counts, numbers or dates cannot be read | The row is kept and the value is in no total; the same gap says how many there were. A count is never taken as 0 or 1 |
| It lacks a column that only makes the answer thinner | It is read, and one gap says what is then not known |

Where a column is there under another heading, and the reader takes `settings:
columns:`, name the heading there.

Some programs leave out the blank cells that end a row. A whole file from one
of them whose last row is the shortest is taken as cut and loses that row,
because a cut file looks the same. The gap says why the row was left
out; write the last row's blank cells in, and it is read.

**No gap means that nothing was found wrong, not that the file is whole.** A
file that ends at the end of a row, on a row count that is not in the table
below, cannot be told from a whole one. Neither can one cut inside the last
cell of a row whose cells are not quoted, nor, where no row has as many cells
as there are headings, one whose last row was cut to as many as the longest.
Only a total from the source shows that rows are missing.

A reader of something other than a plain CSV file has a check of its own, and
its section says what it reports: JSON, XML, the pages `oc` prints, and the
Zero Trust export, whose CSV form is not checked for a cut last row or for
blank cells. A workbook's rows are counted as a CSV file's are.

| Export | Rows it may stop on | Published by |
|---|---|---|
| CrowdStrike Falcon LogScale query | 200 and 200,000 (`sort()` and `table()`); 20,000 and 1,000,000 (`groupBy()`) | LogScale documentation: [`sort()`](https://library.humio.com/crowdstrike-query-language/functions-sort.html), [`groupBy()`](https://library.humio.com/crowdstrike-query-language/functions-groupby.html) |
| Microsoft Entra sign-in log, audit log | 100,000; 250,000 | [How to download logs in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-download-logs) |
| Azure Resource Graph | 1,000 (a query's default); 55,000 (the portal's CSV) | [Work with large data sets](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data) |
| Microsoft Graph group members, per group | 100; 999 | [List group members](https://learn.microsoft.com/en-us/graph/api/group-list-members) |
| PRTG table | 500; 50,000 | PRTG's manual, cited in `prtg_sensors`' section |

The Microsoft and LogScale pages were read on 9 December 2026, New Zealand
time. No published limit is known to the readers for any other export, so its
row count says nothing about whether it is whole.

### `sbom`

**Reads** CycloneDX software bills of materials in JSON
([the specification](https://cyclonedx.org/specification/overview/), also
published by Ecma International): one file, or every `*.json` file directly inside a
folder, in name order. Build tools for most languages can write one. A file
whose `bomFormat` is not `CycloneDX` is not read.

**Classes.** Each component's name, and its group where the ecosystem has
one, is split into words at `.`, `-`, `_`, `/`, `@`, `:`, `+` and spaces, and
the words are looked up in six classes, in this order; the first class with a
match wins. The words are common package names across ecosystems, listed in
`takestock/readers/cyclonedx.py` (`CLASSES`).

| Class | Label | Pre-release flagged |
|---|---|---|
| `ssh` | secure-shell | yes |
| `key-management` | key and secret management | yes |
| `primitives` | cryptographic library | yes |
| `tokens` | security-token | yes |
| `identity` | authentication and identity | yes |
| `transport` | data-transport client (databases, caches, message queues) | no |

Whole words only, so `example-cryptic-names` is not a cryptographic library.
Components nested inside other components are read too.

**Rows.** For each bill of materials, one row per classified component,
named `<component> <version>`, then one for the application, named
`Application <name> <version>` from `metadata.component` (the file's name,
less its last extension, when the document names none). After every file, one scope row, `Application-layer
SBOM scope`. All have data state `discovery` and protocol `software`. A
component row is `unknown` and the others `n/a`: a bill of materials says
what is present, not how it is used.

| Flag | On |
|---|---|
| `sbom-declared-dependency`, `sbom-provides:<class>` | every component row |
| `sbom-direct-dependency` | a component the application lists itself in the `dependencies` graph |
| `sbom-prerelease-crypto` | a pre-release version (`-beta.1`, `-rc.2`, `-preview`, `-SNAPSHOT`, `2.0b1`, `.dev3`) of a component in a flagged class |
| `sbom-app-can-originate:ssh` | an `ssh` component: the application can open SSH connections itself |
| `sbom-encrypts-by-default` | a library whose documented default is to encrypt its connections, from the version that default began (`ENCRYPTS_BY_DEFAULT`, each entry with its public source). It never improves a verdict, because a connection string can turn it off |
| `sbom-subject`, `sbom-scope` | the application row, the scope row |

Every flag but `sbom-prerelease-crypto` is informational. A component row's
`extra` holds `sbom_subject`, `provides`, `purl` and `spec_version`; the
application row's holds the counts of its components, of those classified,
of those with an integrity hash and of its direct dependencies; the scope
row's, the bills of materials read and the components and classified
components across them.

**Dates.** Each application's rows are dated by its document's
`metadata.timestamp`, when the bill of materials was made, else by the
file's modification date. The scope row summarises what was read and is
undated.

**Coverage gaps.** A file that is not JSON or not CycloneDX, or that lists no
component or none with a name; components with no name, which are left out; a
folder with no `.json` file; and, whenever at least one was read, the
applications with no bill of materials here, because each one describes only
the software it was made from.

**Cannot see.** What the running application does: a listed library may
never be called, and a feature may be off. Components no class matches,
which are counted and not reported. The XML form of CycloneDX, and a
document's `cryptoProperties`, `services` and `vulnerabilities`.

### `oracle_tde`

**Reads** a CSV export of Oracle Database's Transparent Data Encryption
(TDE) state, one row per database, made by a database administrator from
the dynamic performance views Oracle Database Reference documents:
`V$ENCRYPTION_WALLET` (the keystore), `V$ENCRYPTED_TABLESPACES` (each
encrypted tablespace and its algorithm), `DBA_TABLESPACES` (every
tablespace), `V$DATABASE` and `V$INSTANCE`. It needs only read access to
those views (`SELECT_CATALOG_ROLE` should be enough). This query writes the columns
the reader reads; save its result as CSV with headings, for example with
SQLcl's `SET SQLFORMAT CSV` or SQL*Plus's `SET MARKUP CSV ON`:

```sql
SELECT d.name              AS db_name,
       d.db_unique_name    AS db_unique_name,
       i.host_name         AS host,
       w.wallet_type       AS wallet_type,
       w.status            AS wallet_status,
       w.wallet_order      AS wallet_order,
       w.wrl_parameter     AS wrl_parameter,
       e.algorithms        AS tablespace_encryption_alg,
       NVL(e.encrypted, 0) AS encrypted_tablespace_count,
       t.total             AS tablespace_count
FROM v$database d
CROSS JOIN v$instance i
LEFT JOIN v$encryption_wallet w ON 1 = 1
CROSS JOIN (SELECT LISTAGG(alg, '/') WITHIN GROUP (ORDER BY alg) AS algorithms,
                   SUM(n) AS encrypted
            FROM (SELECT encryptionalg AS alg, COUNT(*) AS n
                  FROM v$encrypted_tablespaces
                  WHERE encryptedts = 'YES'
                  GROUP BY encryptionalg)) e
CROSS JOIN (SELECT COUNT(*) AS total FROM dba_tablespaces) t;
```

Run it on each database. In a multitenant container database, run it in each
pluggable database and add a `pdb_name` column holding that database's name,
so each row is told apart. A database with more than one keystore gives one
row per keystore. The query was written from Oracle's documentation of the
views and has not been run here against a database.

| Column | From | Read for |
|---|---|---|
| `db_name`, `db_unique_name`, `pdb_name` | `V$DATABASE`, and the pluggable database's name | The row's name: the unique name, else the name, else the host |
| `host` | `V$INSTANCE.HOST_NAME` | The row's host |
| `wallet_type` | `V$ENCRYPTION_WALLET.WALLET_TYPE` | Key custody |
| `wallet_status` | `V$ENCRYPTION_WALLET.STATUS` | Whether the keystore is open |
| `wallet_order`, `wrl_parameter` | `V$ENCRYPTION_WALLET` | Kept in `extra`; the location is a directory or a key manager's address, never a key |
| `tablespace_encryption_alg` | `V$ENCRYPTED_TABLESPACES.ENCRYPTIONALG`, joined with `/` | The algorithms graded |
| `encrypted_tablespace_count`, `tablespace_count` | counts of the two tablespace views | Whether any, and how many, tablespaces are encrypted |

Headings are matched without regard to case, spaces or hyphens, and common
synonyms are read too (Oracle's own `status`, `encryptionalg`, `con_name`,
`host_name`; `COLUMNS` in `takestock/readers/oracle_tde.py`).

**Rows.** One per database, named `Oracle TDE <name>` (with `(<pluggable
database>)` when there is one), data state `at-rest`, protocol `tde`,
software `Oracle Database`. A row with no values is skipped.

| State | Verdict | Flags |
|---|---|---|
| No keystore status, or `NOT_AVAILABLE` | `weak` | `tde-not-enabled` |
| `CLOSED` | `weak` | `wallet-closed` |
| Any other status that is not open (`UNDEFINED`, for example) | `weak` | `wallet-status:<status>` |
| Open, and no tablespace encrypted | `weak` | `tde-not-enabled`, `no-encrypted-tablespaces` |
| Open, with encrypted tablespaces | each algorithm's grade, the weakest standing | `weak-algorithm:3DES168`, `unrecognised-algorithm:<name>`, `partial-encryption:<n>-of-<m>-tablespaces` |

`OPEN`, `OPEN_NO_MASTER_KEY` and `OPEN_UNKNOWN_MASTER_KEY_STATUS` are open.
`ENCRYPTIONALG` gives a cipher and key length but not the mode, and Oracle
documents different tablespace modes in different releases (CFB before
23ai, XTS by default in later releases), so `AES128`, `AES192` and `AES256` are all graded
as the baseline's unsized `aes_cbc`, AES without authentication, never as a
sized at-rest entry. `3DES168` is `3des`. Any other algorithm leaves the
verdict `unknown`. Key custody is a flag, never a verdict:
`key-custody:file-local` for a `FILE` keystore (a software keystore, kept as a file),
`key-custody:hsm` for `HSM` or `OKV`, and `key-custody:<type>` otherwise.

**Dates.** The export carries no date, so each row is dated by the file's
modification date.

**Coverage gaps.** No input given, or a file that is not read: one gap saying
no export was read.

**Cannot see.** Column encryption, which these views do not report; how the
keystore itself is protected; backups, exports and archived redo kept
elsewhere; and any database not in the export.

### `commvault`

**Reads** a CSV of the software encryption settings of Commvault storage
policy (or plan) copies, one row per copy. Commvault sets software
encryption on each copy: in the copy's properties, an **Encrypt Data** check
box with a **Cipher** list and a **Key Length** list (Commvault
documentation, *Configuring Software Encryption on a Primary Copy*, and the
same for a secondary copy). Commvault publishes no single report whose
columns are documented to carry these settings for every copy, so the
backup administrator records them in these columns:

| Column | Holds |
|---|---|
| `storage_policy` | The storage policy or plan |
| `copy_name` | The copy, such as `Primary`; blank for a policy with one copy |
| `storage_pool` | The storage pool, where it is named apart from the policy (optional) |
| `encryption_enabled` | `Yes` or `No` |
| `cipher` | As the Cipher list names it: `AES`, `Blowfish`, `Twofish`, `Serpent`, `GOST` or `3-DES` |
| `key_length` | `128`, `192` or `256` |
| `key_management` | Where the keys are held: `CommServe` (the default), `Via Media Password`, or the external key manager's name |

For example:

```csv
storage_policy,copy_name,encryption_enabled,cipher,key_length,key_management
Example-Daily,Primary,Yes,AES,256,CommServe
Example-Daily,Secondary,Yes,AES,128,Via Media Password
Example-Offsite,Primary,No,,,
```

Headings are matched without regard to case, spaces or hyphens, and common
synonyms are read too (`plan`, `algorithm`, `key_size`; `COLUMNS` in
`takestock/readers/commvault.py`).

**Rows.** One per copy, named `Commvault backup encryption <policy>` (the
storage pool when no policy is given) with `(<copy>)` when one is named;
data state `at-rest`, protocol `commvault-backup`, software `Commvault`.

| Setting | Verdict | Flags |
|---|---|---|
| Off (`No`, `false`, `disabled`, `none` and the like), or neither a setting nor a cipher recorded | `weak` | `encryption-off` |
| A setting that is neither on nor off | `weak` | `encryption-status:<value>` |
| On, or a cipher recorded with no setting | the cipher's grade | `weak-algorithm:<cipher>` when it grades `weak`; `ungraded:symmetric:<name>` when the baseline does not grade it, and `ungraded:symmetric:` with no name when encryption is on and no cipher is recorded |

AES with a 256-bit key is graded as the baseline's `aes256_cbc` and AES with
another key length as `aes_cbc` (Commvault's *Supported Algorithms for
Software Encryption* gives AES's mode as CBC); `Rijndael` is AES; Blowfish,
Twofish, Serpent, GOST and 3-DES are graded by name. Key custody is a flag,
never a verdict: `key-custody:commserve-db`, `key-custody:media-password`,
or `key-custody:<name>` for any other value.

**Dates.** The settings carry no date, so each row is dated by the file's
modification date.

**Coverage gaps.** No input given, or a file that is not read: one gap saying
no export was read.

**Cannot see.** Hardware encryption done by a tape drive; encryption of data
on its way to the backup; whether copies are immutable; and any policy or
copy missing from the CSV.

### `exchange_online`

**Reads** the folder, or a zip of it, that
the script in [`EXCHANGE-ONLINE-EXPORT.md`](EXCHANGE-ONLINE-EXPORT.md)
writes. The script is read-only: it runs nine Exchange Online PowerShell
`Get-*` cmdlets and writes each one's objects, whole, to `<cmdlet>.json`, with
a `manifest.json` recording each cmdlet's count or error. Run it in
PowerShell with the ExchangeOnlineManagement module, signed in with an
account that can read Exchange Online configuration.
The script has not been run by takestock's own tests: the reader's fixture is
written by hand to the shape the script writes.

```yaml
plugins:
  - name: exchange_online
    input: inbox/exchange-online-settings-2030-01-31T0900Z.zip  # secretscan:allow: a file name
```

| Cmdlet | What is read from it |
|---|---|
| `Get-AcceptedDomain` | Each domain, and which one is the tenant's initial domain |
| `Get-DkimSigningConfig` | Whether DKIM signing is enabled for each domain, and its status |
| `Get-AntiPhishPolicy` | Each policy's DMARC handling (`HonorDmarcPolicy`, `DmarcRejectAction`, `DmarcQuarantineAction`), its spoof intelligence action (`AuthenticationFailAction`) and quarantine policy (`SpoofQuarantineTag`), and whether it is the default or a preset policy |
| `Get-AntiPhishRule` | Which custom policy applies to whom (`SentTo`, `SentToMemberOf`, `RecipientDomainIs` and their exceptions), its `Priority` and `State` |
| `Get-EOPProtectionPolicyRule`, `Get-ATPProtectionPolicyRule` | The same for the Standard and Strict preset security policies |
| `Get-InboundConnector` | Whether each connector is enabled, and its Enhanced Filtering settings (`EFSkipLastIP`, `EFSkipIPs`, `EFUsers`) and sender certificate name |
| `Get-OutboundConnector` | Whether each connector is enabled and hands mail to smart hosts, and for which domains or mail flow rule |
| `Get-QuarantinePolicy` | Whether recipients may release (`PermissionToRelease`) or only request release (`PermissionToRequestRelease`) of mail held under each policy |

The script's `-IncludeDlp` switch also exports the mail flow rules and the
Microsoft Purview data loss prevention policies and sensitivity labels.
**takestock does not read those yet.** The Purview half needs
`Connect-IPPSSession`, which Microsoft says *"isn't available in PowerShell 7
on Linux clients"* (nor on macOS), so it needs Windows.

**Rows.** One per object read, named `Exchange Online <setting> <name>`
(for example `Exchange Online inbound connector From the mail gateway`), and
a scope row, `Exchange Online settings export scope`, recording when the
export was taken and each cmdlet's count, failure or absence. Every row has
data state `email-auth`, protocol `mail-policy` and verdict `n/a`: a setting
carries no cryptographic primitive to grade. `extra` holds `setting` and the
properties above, in lower case with words joined by `_`. Rows are dated by
the manifest's `pulled_utc`, else the file's modification date.

**What it settles.** The [Secure Government Email reading](SGE-NOTE.md)
grades three requirements from these rows, which are otherwise
`no-instrument`: one row per domain for each.

| Requirement | Met when | Not met when | Left unsettled when |
|---|---|---|---|
| SGE-DMARC-02, inbound mail checked for DMARC and acted on (must) | every anti-phishing policy that governs the domain's recipients has `HonorDmarcPolicy` true, with `Reject` or `Quarantine` for a sender's `p=reject` and `Quarantine` or `MoveToJmf` (the Junk Email folder) for `p=quarantine`, **and** the domain's MX records point to Microsoft 365, or to another service whose mail arrives on an enabled inbound connector with Enhanced Filtering on for every recipient | a policy that certainly governs recipients ignores DMARC | the observation holds no MX reading; an Enhanced Filtering connector is not tied to the MX host (below); a policy that fails governs only recipients a rule names; the MX points to another service and no enabled connector has Enhanced Filtering, or only for listed recipients, so the platform does not apply the setting and the answer turns on that service, which the export does not reach (observed *"policy: honours DMARC; platform: not applied on this route; the service in front of the platform: not measured"*, with Enhanced Filtering named as the change at the platform) |
| SGE-DMARC-R04, mail failing DMARC goes to an administrator quarantine (should) | the actions in effect quarantine or reject, and the quarantine policy in effect does not let recipients release | an action in effect is `MoveToJmf` (the Junk Email folder), or the quarantine policy lets recipients release, on a route where the platform applies the setting, or whichever way an unsettled route turns | the quarantine policy is not in the export; the answer turns on an unsettled route; the platform would let failing mail reach a recipient, but the MX points to another service and the platform does not apply the setting on that route, so that service may reject or quarantine the mail first |
| SGE-DKIM-01, all outbound mail DKIM signed (must) | signing is enabled (with status `Valid`, where a status is recorded), or the domain is the tenant's initial domain, and no enabled outbound connector hands mail to smart hosts | signing is off, the domain sends mail, and no enabled outbound connector hands mail to smart hosts | signing is off and the domain sends no mail, or nothing shows whether it does; an enabled outbound connector hands mail to smart hosts, where the service beyond may sign or not |

How each is decided, from Microsoft Learn:

- **Which policy governs whom.** Microsoft's order of precedence is the
  Strict preset, the Standard preset, custom policies by priority (*"a lower
  number indicates a higher priority"*), then the default policy, which
  *"applies to all recipients"* (*Preset security policies*; *Anti-phishing
  policies*). A preset with no enabled rule applies to no one (*"Until you
  turn on the profiles and assign users to them, the Standard and Strict
  preset security policies are assigned to no one"*), and nor does a
  disabled custom rule. Different types of recipient condition combine with
  AND, so a rule limited by domain alone takes every recipient of its
  domains, and the walk stops there. A rule naming users or groups takes
  some recipients: the export holds no group membership, so a failing policy
  behind such a rule, or after one, leaves the row unsettled rather than
  failed.
- **The route.** *"If the MX record for the Microsoft 365 domain points to a
  non-Microsoft service or device that sits in front of Microsoft 365, the
  Honor DMARC policy setting is applied only if Enhanced Filtering for
  Connectors is enabled for the connector that receives inbound messages"*
  (*Anti-phishing policies*). Microsoft 365's own MX hosts end
  `mail.protection.outlook.com`, `mail.eo.outlook.com`,
  `mail.protection.outlook.de` or `mx.microsoft` (*How SMTP DNS-based
  Authentication of Named Entities (DANE) works*).
  Enhanced Filtering is on when `EFSkipLastIP` is true, or when it is false
  and `EFSkipIPs` lists addresses; with an empty `EFUsers` it *"is applied to
  all recipients"*, and with a list it *"is effective only on messages where
  all recipients are specified here"* (*Enhanced filtering for connectors*).
  A connector is tied to the MX host when its `TlsSenderCertificateName`
  covers the host's name. The reader does not resolve addresses, so a
  connector identified only by its sender addresses leaves the row
  unsettled.
- **The actions.** With `HonorDmarcPolicy` true, `DmarcRejectAction` and
  `DmarcQuarantineAction` act on a sender's `p=reject` and `p=quarantine`;
  false, *"The AuthenticationFailAction parameter specifies the action to take
  on the message"* (*Set-AntiPhishPolicy*). Where the route does not apply
  the setting, the reading takes the false case. *"If you select Quarantine
  the message as an action, the system uses the quarantine policy selected
  for spoof intelligence protection"*: `SpoofQuarantineTag`, whose default is
  `DefaultFullAccessPolicy` or `NotificationEnabledPolicy`, both Full access
  (*Quarantine policies*).
- **Request release counts as met.** A quarantine policy that lets
  recipients only request release leaves the release to an administrator:
  Microsoft says Limited access lets users do anything *"except release them
  from quarantine without admin approval"* (*Quarantine policies*), which is
  the framework's *"release only by administrators"*. Whether the
  administrator reviews before approving is not in the export.
- **Signing.** For a custom domain *"Currently, no DKIM signing occurs for
  outbound mail from custom domains"* until signing is configured, so a
  domain with no signing configuration is unsigned; the initial domain is
  signed automatically (*How to use DKIM for email in your custom domain*).
  Whether a domain sends mail is read from the profile (listed under
  `discovery.email_domains`, or parked), then its SPF record (senders named,
  or `v=spf1 -all` alone). With no such evidence, an unsigned domain is
  unsettled, never passed.

**Coverage gaps.** No input, an input that is neither a folder nor a zip, or
one holding none of the nine readings: one gap saying no export was read. A
cmdlet the manifest records as failed is a could-not-test gap quoting its
error; one with no file is a not-collected gap.

**Cannot see.** Anything outside Exchange Online: a mail gateway in front of
it (its own DMARC handling and quarantine) or on the outbound path (whether
it signs again or breaks the signature), and other services that send as the
organisation's domains. The overrides Microsoft lists for the DMARC setting
(safe sender lists, the spoof intelligence insight, the Tenant Allow/Block
List, allowed sender lists in anti-spam policies, mail flow rules) and group
membership are not exported.

Pages read, on Microsoft Learn (learn.microsoft.com), by title:
*Anti-phishing policies in Microsoft 365*; *Preset security policies*;
*Quarantine policies*; *Enhanced filtering for connectors in Exchange Online*;
*How to use DKIM for email in your custom domain*; *How SMTP DNS-based
Authentication of Named Entities (DANE) works*; *About the Exchange Online
PowerShell V3 module*; and the Exchange PowerShell cmdlet pages for each
cmdlet the script runs and for Set-AntiPhishPolicy, Set-AntiPhishRule,
Set-InboundConnector and Set-OutboundConnector.

### `vmware`

**Reads** a CSV of vSphere's two encryption controls for data at rest, one
row per virtual machine or vSAN cluster: **VM Encryption** (set per machine
through its storage policy; it encrypts the machine's disks, configuration
file and core dumps) and **vSAN data-at-rest encryption** (set per cluster;
it encrypts everything on the cluster's datastore). Both need a key
provider configured in vCenter, and both use one fixed cipher, XTS-AES-256
(Broadcom's vSphere 8.0 documentation, *How vSphere Virtual Machine
Encryption Protects Your Environment* and *How vSAN Data-At-Rest Encryption
Works*).

| Column | Holds |
|---|---|
| `scope` | `vm` for a virtual machine; `vsan-cluster` (or `vsan`, `cluster`) for a vSAN cluster |
| `name` | The machine or cluster |
| `encrypted` | `Yes` or `No` (`true`, `enabled` and their opposites are read too) |
| `key_provider` | The key provider's name in vCenter |
| `key_provider_type` | `Standard` (a key server reached over KMIP), `Trusted` (vSphere Trust Authority) or `Native Key Provider` |
| `cipher` | Optional; blank is read as the XTS-AES-256 vSphere uses |

Headings are matched without regard to case, spaces or hyphens, and common
synonyms are read too (`vm_name`, `kms`, `algorithm`; `COLUMNS` in
`takestock/readers/vmware.py`). This PowerCLI script writes the columns from
each machine's `Config.KeyId` (set only on an encrypted machine; its
`ProviderId.Id` names the key provider) and each vSAN cluster's
configuration. Fill in `key_provider_type` from vCenter's list of key
providers. It was written from VMware's API and PowerCLI documentation and
has not been run here; check the vSAN property names against your PowerCLI
version.

```powershell
Connect-VIServer -Server vcenter.example.test
$rows = foreach ($vm in Get-VM) {
    $key = $vm.ExtensionData.Config.KeyId
    [pscustomobject]@{
        scope = 'vm'; name = $vm.Name
        encrypted = if ($key) { 'Yes' } else { 'No' }
        key_provider = if ($key) { $key.ProviderId.Id } else { '' }
        key_provider_type = ''; cipher = ''
    }
}
$rows += foreach ($cluster in Get-Cluster | Where-Object VsanEnabled) {
    $config = Get-VsanClusterConfiguration -Cluster $cluster
    [pscustomobject]@{
        scope = 'vsan-cluster'; name = $cluster.Name
        encrypted = if ($config.EncryptionEnabled) { 'Yes' } else { 'No' }
        key_provider = "$($config.KmsCluster)"
        key_provider_type = ''; cipher = ''
    }
}
$rows | Export-Csv -NoTypeInformation -Path vmware-encryption.csv
```

**Rows.** One per line, named `VMware vSphere VM Encryption <name>` (protocol
`vm-encryption`) or `VMware vSAN <name>` (protocol `vsan-encryption`), data
state `at-rest`.

| Recorded | Verdict | Flags |
|---|---|---|
| A machine with encryption off, or nothing recorded | `n/a` | `vm-encryption-off`: a fact, not a grade, because the storage beneath may encrypt its files |
| A vSAN cluster with encryption off, or nothing recorded | `weak` | `encryption-off` |
| A setting that is neither on nor off | `weak` | `encryption-status:<value>` |
| On, or a key provider or cipher with no setting | the cipher's grade (`aes256_xts` is `strong`) | `ungraded:symmetric:<name>` for a cipher the baseline does not grade, left `unknown` |

Key custody is a flag, never a verdict: `key-custody:native-key-provider`,
`key-custody:trust-authority`, `key-custody:external-kms`, or
`key-custody:<name>` when only the key provider's name is recorded.

**Settings.** `vsphere_lists:` names the folder of vSphere Client list
exports the `vsphere_lists` reader reads. When it holds a virtual-machine
list, which reports each machine's encryption, a missing export here is not
a gap.

```yaml
plugins:
  - name: vmware
    input: inbox/vmware-encryption.csv
    settings: {vsphere_lists: inbox/vsphere}
```

**Dates.** The export carries no date, so each row is dated by the file's
modification date.

**Coverage gaps.** No input given: one gap saying no export was read, unless
the named list exports answer it. An export that is named and not read is a gap
either way.

**Cannot see.** Encryption done by a storage array or by the disks beneath a
datastore; whether vMotion traffic or memory is encrypted; how the key
provider protects its keys; and any machine or cluster not in the export.

### `rvtools`

**Reads** RVTools workbooks. RVTools is a free Windows tool that reads a
vCenter or ESXi host through the vSphere API and writes a workbook with one
sheet per subject, named `RVTools_export_all_<date>_<time>.xlsx` by default.
The input is one workbook or a folder of them (every `.xlsx` directly inside
it, in name order). With more than one vCenter, put a label before the
default name (`SiteA_RVTools_export_all_…`): the text before `_RVTools` is the
row's site, and the date in the name is the export's date.

| Sheet | Columns read |
|---|---|
| `vInfo` | `VM`, `Powerstate`, `Template`, `SRM Placeholder`, `Firmware`, `EFI Secure boot`, `OS according to the configuration file` |
| `vHost` | `Host`, `ESX Version` |

An RVTools workbook has no column for VM encryption, a key provider or a
cipher, so every row is a census graded `n/a`, and the scope row says so.
Templates and Site Recovery Manager placeholders (stand-ins at a recovery
site for machines that run elsewhere) are rows in `vInfo` and are not
counted as machines.

**Rows**, all data state `platform-integrity`, protocol `firmware`:

| Row | Over | Flags |
|---|---|---|
| `VM firmware EFI, secure boot on` | machines powered on | `vm-firmware-census:<n>` |
| `VM firmware EFI, secure boot off` | machines powered on | `vm-firmware-census:<n>`, `secure-boot-off:<n>` |
| `VM firmware BIOS (legacy)`: no secure boot is possible without a firmware change | machines powered on | `vm-firmware-census:<n>`, `legacy-bios:<n>` |
| `VM firmware <value>` for any other value | machines powered on | `vm-firmware-census:<n>` |
| one per `ESX Version` | hosts | `esxi-version-census:<n>` |
| `Guest OS <type>`, as configured, not as measured inside the guest | machines | `guest-os-census:<n>` |
| `Virtual estate scope`: rows, templates, placeholders, machines, powered on, hosts, per site | all | `scope-rvtools-no-encryption-data` |

**Settings.** `vsphere_lists:`, as for `vmware`. When the named folder holds
a virtual-machine list, the vSphere Client's lists are read for machines,
hosts, guest types and ESXi versions, so only the firmware rows are written
here, with a shorter scope row.

**Dates.** Every row is dated by the oldest workbook's date, and its notes
say it describes the estate as it was then.

**Coverage gaps.** A folder with no workbook, or a workbook that cannot be
opened, has no `vInfo` rows or lacks a `vInfo` column the rows rest on; a
workbook whose `vHost` sheet is not read, whose hosts are then said to be
missing from the counts. With no input, nothing is written: an
inventory answers no cryptographic question by itself.

**Cannot see.** Encryption of any kind; what runs inside a guest; and any
vCenter not exported.

### `vsphere_lists`

**Reads** the vSphere Client's own exports of its inventory lists. Each list
(a datacenter's virtual machines, a vCenter's hosts, its datastores) has an
**Export** action that saves the columns on screen as a CSV file, named
after the list: `vmsForDatacenter_Name`, `hostsForVCenter_Name` and
`datastoresForVCenter_Name`. The input is a folder of them. With more than
one vCenter, add a label after the list name
(`vmsForDatacenter_Name SiteA.csv`): it is the row's site, taken from the
file and never from a machine's name, since a machine replicated from
another vCenter keeps its name. Show these columns before exporting:

| List | Columns read |
|---|---|
| Virtual machines | `Name`, `State`, `Guest OS`, `Managed By`, `Encryption`, `TPM`, `VBS`, and Site Recovery Manager's `com.vmware.vcDr:::protected` attribute if shown |
| Hosts | `Name`, `Cluster`, `Version`, `Certificate Valid To` |
| Datastores | `Name`, `Type`, `Device`, `Access`, `Capacity` |

Headings are matched without regard to case or line breaks. Site Recovery
Manager placeholders (`Managed By` naming Site Recovery Manager) are left
out of every count but the scope row's.

**Rows.**

| Row | Verdict | Flags |
|---|---|---|
| `VM encryption, <site> vCenter`: machines with VM Encryption on and off | `n/a`, or the cipher's grade when any machine is encrypted | `vsphere-vm-census:<n>`, `vm-encryption-off:<n>` (a fact, not a grade), `ungraded:vm-encryption:<value>` |
| `Virtual TPM, <site> vCenter` | `n/a` | `vsphere-vm-census:<n>`, `vtpm-absent:<n>` |
| `Virtualisation-based security setting, <site> vCenter`, over Windows machines | `n/a` | `vsphere-vm-census:<n>`, `vbs-enabled:<n>` |
| `vSphere guest OS <type>`, with its support status | `n/a` | `guest-os-census:<n>` |
| `ESXi host certificate <host>` | `unknown` | `expired` or `expiry-soon` as at the export date; `not-assessed:certificate-key-and-signature` |
| `VMware ESXi <version>`, with its support status | `n/a` | `esxi-version-census:<n>` |
| `Datastores, <site> vCenter` | `n/a` | `datastore-census:<n>` |
| `vSphere list exports scope` | `n/a` | `scope-vsphere-lists` |

A virtual TPM, like VM encryption, needs a key provider in vCenter
(Broadcom, *Enable vTPM for an Existing Virtual Machine*: "You must create a
key provider before you can add a vTPM").

**Support status** is looked up in a software lifecycle table in the format
of `data/software-lifecycle.yaml`, by the guest type (kind `os`) or by
`VMware ESXi <version>` (kind `hypervisor`), exact matches only, on the
export's date. A guest type no line matches by its own name is looked up
again through `data/guest-os-products.yaml`, which gives each guest type a
short display name and, where it names exactly one release line, the product:
a Windows Server release (graded against `data/windows-lifecycle.yaml`) or a
product and version in the software lifecycle table. A guest type that covers
several releases ("Oracle Linux 4/5/6/7", "Other 3.x or later Linux") is never
graded. The bundled table is used unless `settings:` names another:

```yaml
plugins:
  - name: vsphere_lists
    input: inbox/vsphere
    settings: {lifecycle: data/my-lifecycle.yaml}
```

**Datastores.** A device's NAA identifier (`naa.6…`, `naa.5…`) carries its
maker's IEEE organisationally unique identifier. A datastore on a
storage-array maker's prefix (`ARRAY_MAKERS` in
`takestock/readers/vsphere_lists.py`, from the IEEE registry) or on a
virtual-volume container counts as on an array; any other prefix counts as
disks inside a host, and none as not placed. Datastores on disks inside
hosts are a coverage gap, because the list does not say whether those disks
encrypt. The notes name each prefix's maker from the bundled tables
(`ARRAY_MAKERS` and `DEVICE_MAKERS`), or show the prefix itself when neither
names it.

A maker table of your own, named with `makers:` in `settings:`, is merged
over the bundled tables. It is a CSV with a heading row: `prefix` (six hex
digits, with or without `:` or `-` between pairs), `maker` (the name the
notes give), and, optionally, `array` (whether datastores on that prefix
count as on an array: `yes`, `true`, `y` or `1` for yes, `no`, `false`, `n`
or `0` for no, in any case). A row replaces any bundled name for its prefix;
with `array` left blank, a bundled prefix keeps its placement and any other
counts as disks inside a host. Rows that cannot be used are listed in a
coverage gap and left out. A table whose heading row lacks `prefix` or
`maker`, or that cannot be read, is a coverage gap, and the bundled tables
are used alone.

```yaml
plugins:
  - name: vsphere_lists
    input: inbox/vsphere
    settings: {makers: data/my-makers.csv}
```

```csv
prefix,maker,array
00:11:22,Example Storage Ltd,yes
334455,Example Disks Ltd,
```

**Dates.** The exports carry no date, so every row is dated by the oldest
file's modification date, and certificate expiry is counted from that date.

**Sites.** A list that is in the folder for one site and not for another is a
coverage gap. `settings: sites:` names the sites there should be, as the file
names write them, so a site with no file at all is a gap too:

```yaml
    settings: {sites: [north, south]}
```

**Coverage gaps.** An export that is not read; a list missing for a site; a
lifecycle table or maker table named in `settings:` that cannot be read; a
maker table without the `prefix` and `maker` columns; maker table rows that
cannot be used; datastores on disks inside hosts. With no input, or none of the
three lists in the folder and no `sites:`, nothing is written.

**Cannot see.** The key provider setting itself; which datastore holds which
machine's disks; whether any storage encrypts; anything inside a guest; and a
host certificate's key, algorithm and issuer.

### `openshift_export`

**Reads** the plain text `oc get` prints, saved to files, for one or more
OpenShift clusters. Nothing contacts a cluster. The input is a folder holding
one set of files per cluster, each named `<cluster>-<kind>.txt`; the cluster
label is the file name's, never anything inside the files.

| File | Holds the output of |
|---|---|
| `<cluster>-cluster.txt` | the API server's URL on the first line, then `oc get clusterversion` |
| `<cluster>-nodes.txt` | `oc get nodes -o wide` |
| `<cluster>-node-sizes.txt` | `oc get nodes -o custom-columns=NAME:.metadata.name,CPU:.status.capacity.cpu,MEMORY:.status.capacity.memory,OS:.status.nodeInfo.operatingSystem` |
| `<cluster>-pods.txt` | `oc get pods -A -o custom-columns=NAMESPACE:.metadata.namespace,POD:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName,OWNER:.metadata.ownerReferences[0].name,CONTAINERS:.spec.containers[*].name,IMAGES:.spec.containers[*].image,DIGESTS:.status.containerStatuses[*].imageID,STATUSNAMES:.status.containerStatuses[*].name,OWNERKIND:.metadata.ownerReferences[0].kind`; the last two columns are optional (see *Digests* and *Whose pod it is*) |
| `<cluster>-workloads.txt` | `oc get deployment,deploymentconfig,statefulset,daemonset,cronjob -A -o wide` |
| `<cluster>-routes.txt` | `oc get route -A` |
| `<cluster>-services.txt` | `oc get svc -A` |
| `<cluster>-operators.txt` | `oc get subscriptions -A`, or `oc get operators` |

`oc` prints fixed-width tables, and each is read by its heading: a run of
words separated by single spaces is one column, and each row is cut where the
heading's columns start. The workloads file holds one table per kind. A line
is a heading only when it names the columns that kind of file needs and, inside
a table, is in capitals as `oc` writes one, so a table with no blank line before
it is still found, and warnings `oc` printed into the file are passed over. A
row laid out to other widths is read cell by cell when it has one cell per
column. Tabs, Windows line endings, and UTF-8 or
UTF-16 with or without a byte-order mark are read too.

A file that is missing is listed in a coverage gap. So is whatever could not
be read in a file that is there: a table without the columns it needs (a
namespaced kind saved without `-A`, for one), a line that fits no heading or
gives a name Kubernetes would not allow (an error `oc` printed after a table,
for one), a repeated row, or a nodes, pods, workloads or cluster file with
nothing in it.
The gap names the file and quotes the first such line, and those lines give no
rows.

**The reading.** Per cluster: the API URL and release; the nodes, with sizes,
roles and OS image; every namespace a workload or a pod is in; the workloads,
with kind, namespace, readiness, age and images; the pods, each matched to its
workload; the containers, with each image reference split into registry,
repository, tag and digest; and the routes, services and operator
subscriptions as rows. A deploymentconfig's table names no image, so its
images are read from the running pods of its current revision in its own
namespace (owner `<name>-<revision>`). What could not be read is under
`unread`.

**Whose pod it is.** A pod belongs to the workload in its namespace whose kind
gives what it creates the name of the pod's owner:

| Workload | Its pods' owner |
|---|---|
| deployment | a ReplicaSet, `<name>-<hash>`: 5 to 10 of the characters `4` to `9`, `b`, `c`, `d` and `f` |
| deploymentconfig | a ReplicationController, `<name>-<revision>` |
| cronjob | a Job, `<name>-<scheduled time>`: 8 digits, or 10 on old releases |
| statefulset, daemonset | itself, `<name>` |

An owner whose name only extends a workload's name is something else (an
index an operator runs as `web-search` beside a deployment `web`), and its
pods stay under their namespace with their owner's name. With the optional
`OWNERKIND` column the owner's kind must agree as well. Without it, anything
whose name happens to have one of the forms above cannot be told from what that
workload creates: an operator's resource with exactly a statefulset's or
daemonset's name, for one, or a Job someone called `<name>-12` beside a
deploymentconfig of that name. A Job started by hand from a cronjob has a name
of its own, so its pods are given to no workload.

**Digests.** `CONTAINERS` and `IMAGES` follow the pod spec's container order,
but `DIGESTS` follows the container statuses, which the kubelet lists by
container name, and a container with no status yet has no entry; the two
lists cannot be paired by position. A running digest is given to a container
by name, through the optional `STATUSNAMES` column, or when the pod has
exactly one container. Any other digest is kept with the pod, unpaired
(`digests`), rather than guessed onto a container.

`openshift_export.read_folder` returns the reading as
dicts, `openshift_export.register` gives one row per cluster, workload and
distinct image, and `python3 -m takestock.readers.openshift_export <folder>`
prints the reading as JSON.

**Rows.**

| Row | Verdict | Flags |
|---|---|---|
| `OpenShift cluster <cluster>`, its release with its support status | `n/a` | `openshift-nodes:<n>` |
| `Container image <repository>:<tag>`, for each image a *running* pod uses and the image table names, read as a product and version with its support status; an image only stopped, finished or pending pods use gets no row | `n/a` | `container-image-census:<running pods>` |
| `OpenShift exports scope` | `n/a` | `scope-openshift-export` |

**Images.** `data/container-images.yaml` maps public image repositories
(cert-manager, Grafana, Jenkins, SonarQube, PostgreSQL, Redis, RabbitMQ,
Keycloak, Python, Node.js, the Red Hat Universal Base Images and OpenShift's
own release and component images) to a product, the version taken from the
tag or from the repository's name. A tag gives a version only when it starts
with one and then ends or goes on with `-`, `_` or `+`, so a tag that is a
commit hash gives none. An image it does not name, or one
referenced by digest alone, is not graded. **Support status** is looked up in
the software lifecycle table by product and version, exact matches only, on
the export's date, as `vsphere_lists` does; `settings: {lifecycle: ...}`
names another table.

**Dates.** The exports carry no date, so every row is dated by the oldest
file's modification date.

**Coverage gaps.** Files missing for a cluster; files not read in full; a node
table without a node that pods run on, which may be short; a lifecycle table
named in `settings:` that cannot be read. With no input, or no export files in
the folder, nothing is written.

**Cannot see.** What runs inside a container, the contents of an image and
its known vulnerabilities, network policy, secrets, and any cluster no file
was saved for.

The vSphere lists and this reading can also be drawn as estate-map boxes:
see [`ESTATE-BOXES.md`](ESTATE-BOXES.md).

### `prtg_sensors`

**Reads** the sensor table of PRTG Network Monitor (Paessler), saved from its
HTTP API. A sensor is one check on one device. Two kinds read transport
security from where PRTG sits, which can be inside the network: *SSL
Security Check*, which tries each protocol version, and *SSL Certificate*.
Nothing contacts PRTG. The one table that holds everything is:

```text
/api/table.xml?content=sensors&columns=objid,sensor,device,parentid,type,status,lastcheck,lastvalue,message&count=50000
```

| Column | Needed | Used for |
|---|---|---|
| `objid`, `type`, `status` | yes | the sensor, what it checks and its state |
| `parentid` or `device` | one of them | the device it is on |
| `lastvalue`, `message` | for the certificate and protocol rows | the reading, and the channels in alert |
| `lastcheck` | no | each reading's date; the file's date without it |
| `sensor` or `name` | no | the sensor's name |

`/api/table.csv` is read too, with English headings. Messages are read in
English in either form. XML is the better choice: it carries the table's
total, so a short file shows. The columns,
status numbers and limits are from Paessler's manual,
[*Live Multiple Object Property or Status*](https://www.paessler.com/manuals/prtg/live_multiple_object_property_status).

```yaml
plugins:
  - name: prtg_sensors
    input: inbox/prtg/sensors.xml
    settings:
      readings: inbox/prtg/sensor-values.xml   # only if input lacks lastvalue and message
      devices: inbox/prtg/devices.csv          # content=devices, columns=objid,name,host
```

`readings:` is a second sensor table, joined on `objid`. `devices:` gives each
check the address it watches and shows devices with no sensor. Without it, a
device is known by its name alone.

**Which asset a row is about.** A device at a host name is named by the host
name. A device at an IP address is named by the first of these, with the
address in `ip`:

1. the host name `scan_targets` pairs with the address in the target profile;
2. the name PRTG holds, when it means one device. PRTG does not ask for names
   to be unique, so a name is not used when the address has a second name,
   when the name is on a second address, or when it is itself an address or
   another device's address;
3. the address.

PRTG's names are in `extra.devices` either way. A loopback address is a
different machine on each probe, so those devices are named by PRTG's name
and never joined.

**One endpoint, one row.** Certificate sensors on one address are one row, and
so are protocol sensors, with every running sensor in `extra.sensor_readings`.
The table has no port column, so only a port written in a sensor's name, as
`(Port 8443)`, tells two services at one address apart. It is kept in
`extra.port_in_sensor_name` and never becomes the row's port, because anyone
can edit a name. Where the sensors read different things, the row is flagged
`prtg-readings-differ` (a fact) and its notes give each reading. The row is
`weak` if any of them is, and the certificate that expires first leads. Expiry
dates a day apart are not a difference, because the sensor counts whole days.

**Rows.**

| Row | Verdict | Flags |
|---|---|---|
| `PRTG TLS protocol check <host>`, or `<host> (port <n>)`, for the running SSL Security Checks on one endpoint | `weak` when an old version is accepted, else `unknown` | `deprecated-protocol:<version>` for each version the message names, or `tls-old-protocol-accepted` when it names none; `prtg-tls-rating:strong-only` or `prtg-tls-rating:none-accepted` (facts) |
| `PRTG certificate check <host>`, or `<host> (port <n>)`, for the running SSL Certificate sensors on one endpoint | `unknown` | `expired` or `expiry-soon` from the days left at the last check; `cert-name-mismatch`, `cert-root-not-trusted`, `cert-revoked`, `cert-key-length-in-alert` from the channels in alert; `not-assessed:certificate-key-and-signature` |
| `PRTG certificate and TLS checks` | `n/a` | `prtg-tls-checks:<n>`, `prtg-tls-checks-paused:<n>` |
| `PRTG monitoring over <method>` (SNMP, SSH, WMI, VMware, SQL), told from the sensor type's name | `n/a` | `prtg-method-devices:<n>` |
| `PRTG sensor coverage`: sensors by state, devices with none running and devices with none | `n/a` | `prtg-sensors:<n>`, `prtg-sensors-paused:<n>` |

A sensor that is Up, Warning, Down or Unusual is *running*: it is checking,
whatever it found. The same counts are in `summary.json` under
`prtg_sensors`, so two observations can be compared.

**What a good rating does not say.** *Only Strong Protocols Available* names
no version. Paessler's knowledge base rates TLS 1.1 as strong while the
sensor's channel is labelled weak, and a sensor can be set to accept TLS 1.0
without a warning
([how the ratings are decided](https://helpdesk.paessler.com/en/support/solutions/articles/76000063558)).
So that rating is recorded and not graded. *No Secure Protocol Available* can
come from a firewall or a wrong port, so it is not graded either. The version
list is left empty on every row, because the message names only the versions
in alert.

**Coverage gaps.** No table read, or one without a needed column; an XML
table holding fewer objects than its own total; a CSV holding exactly 500 or
50,000 rows, the API's default and documented most, or stopping part-way
through a row; rows cut short, with no
ID or repeating one, or with nothing to say which device a sensor is on or what
address a device has; a status number PRTG does not document; a table named in
`settings:` that could not be used; two tables that do not hold the same
sensors or devices; a running certificate or protocol check with no value the
reader knows; a running certificate check in a warning or down state whose
message does not say why in words the reader knows; an old version accepted
and not named; addresses whose checks
are all paused; and the SNMP version, which the table does not carry.

**Not read, on purpose.** PRTG's alarm list is the sensor table filtered to
the states in alert, so it adds no sensor. Its log (`content=messages`) is a
history of state changes, and no row here needs one.

**Cannot see.** The port a check connects to, and the ciphers; a
certificate's key, algorithm and issuer; the accounts PRTG signs in with;
which of several services at one address a paused check was for; devices
nobody added to PRTG or the exporting account cannot see; whether one private
address reached through two probes is two machines; and whether a table was
saved from a filtered page. Nor can it tell a device kept only to copy sensors
from: PRTG's own
[device templates](https://www.paessler.com/manuals/prtg/create_device_template)
are files that do not hold the device, and no column marks a device as one, so
its paused checks count like any other's. From a message, only the channels in
alert and the certificate's name and thumbprint reach a row, because a pause
note can name a person.

### The Microsoft Entra readers

Six readers read what Microsoft Entra ID records about sign-ins, directory
roles and application credentials. Four read the activity logs the Microsoft
Entra admin centre downloads as CSV (Monitoring & health → Sign-in logs, or
Audit logs → Download; Microsoft's *How to download logs in Microsoft Entra
ID*). A download holds up to 100,000 sign-in records or 250,000 audit
records; a file holding exactly that many may be short, and its rows and scope
row say so. Two read CSV exports written with Microsoft Graph PowerShell, in the
columns below.

Every reader is `general` and has no default input. With none given it still
runs and records in its own coverage gap what was not read. A setting that
names a file may be a path, a list of paths, or a pattern (`*`, `?` or `[`
in the file name); where one file is wanted, the last match in name order is
read, so a date in each file's name picks the newest. Rows count accounts
rather than list them. The one place a person's name could appear is a
failure message in `entra_audit` (see there).

```yaml
plugins:
  - name: entra_signins
    input: inbox/entra/interactive-signins.csv
    settings:
      also: [inbox/entra/interactive-signins-2030-*.csv]
      roles: [inbox/entra/roles-active.csv, inbox/entra/roles-eligible.csv]
  - name: entra_auth_methods
    input: inbox/entra/interactive-authdetails.csv
    settings: {noninteractive: inbox/entra/noninteractive-authdetails.csv}
  - name: entra_workload_signins
    input: inbox/entra/application-signins.csv
    settings:
      managed_identities: inbox/entra/managed-identity-signins.csv
      noninteractive: inbox/entra/noninteractive-signins.csv
      app_credentials: inbox/entra/app-credentials.csv
  - name: entra_audit
    input: inbox/entra/audit.csv
    settings: {role_changes: inbox/entra/audit-rolemanagement-*.csv}
  - name: entra_privileged_groups
    settings:
      members: inbox/entra/members-*.csv
      roles: [inbox/entra/roles-active.csv, inbox/entra/roles-eligible.csv]
  - name: entra_app_credentials
    input: inbox/entra/app-credentials.csv
    settings:
      applications: inbox/entra/applications.csv
      permissions: inbox/entra/app-permissions.csv
```

#### The role assignment exports

`entra_signins` and `entra_privileged_groups` read who holds each directory
role from two CSVs, active and eligible assignments, in the columns
`RoleDisplayName`, `PrincipalId`, `PrincipalDisplayName`,
`PrincipalUserPrincipalName` and `PrincipalType` (the Graph `@odata.type`,
such as `#microsoft.graph.group`). This Microsoft Graph PowerShell script
writes them. It was written from Microsoft's Graph PowerShell documentation
and has not been run here; eligible assignments need Privileged Identity
Management.

```powershell
Connect-MgGraph -Scopes 'RoleManagement.Read.Directory','Directory.Read.All'
$names = @{}
Get-MgRoleManagementDirectoryRoleDefinition -All | ForEach-Object { $names[$_.Id] = $_.DisplayName }
function Rows($assignments) {
    foreach ($a in $assignments) {
        $p = Get-MgDirectoryObject -DirectoryObjectId $a.PrincipalId
        [pscustomobject]@{
            RoleDisplayName = $names[$a.RoleDefinitionId]; PrincipalId = $a.PrincipalId
            PrincipalDisplayName = $p.AdditionalProperties.displayName
            PrincipalUserPrincipalName = $p.AdditionalProperties.userPrincipalName
            PrincipalType = $p.AdditionalProperties.'@odata.type'
        }
    }
}
Rows (Get-MgRoleManagementDirectoryRoleAssignment -All) |
    Export-Csv -NoTypeInformation -Path roles-active.csv
Rows (Get-MgRoleManagementDirectoryRoleEligibilitySchedule -All) |
    Export-Csv -NoTypeInformation -Path roles-eligible.csv
```

### `entra_signins`

**Reads** the interactive sign-in log (`input:`), and further downloads of
it named under `settings: also:`, merged with a sign-in held by two files
counted once (by request ID, time, status, error code and correlation ID).
Columns read: `Date (UTC)`, `Request ID`, `Correlation ID`, `Username`,
`Application`, `Status`, `Sign-in error code`, `Client app`, `Authentication
Protocol`, `Original transfer method`, `Compliant`, `Authentication
requirement` and `Conditional Access`. Beside it, `settings: roles:` names
the role assignment exports. A sign-in log cannot show an account that never
signs in, so unused assignments are measured against the roles; without them
the reader says so in a gap. A holder has used a role, and a sign-in
completed on a single factor, only where `Status` is `Success`: Microsoft's
*Learn about the sign-in log activity details* says an attempt whose first
factor failed records `singleFactorAuthentication`, because it never reached
the check that would ask for a second. Failed and interrupted attempts are
counted apart in the notes. The administrator-named accounts row counts an
account that appears in the log, and only its successful sign-ins as use. The
per-application rows count attempts, successful or not: Microsoft's same page
notes that an interrupted sign-in can show no Conditional Access policy
applied.

**Rows** (data state `identity` unless noted):

| Row | Verdict | Flags |
|---|---|---|
| `<role> — assignment usage`, per role with a holder that has a sign-in name | `weak` if a holder's successful sign-in completed on a single factor, else `unknown` | `signin-privileged-used:<n>`, `signin-privileged-unused:<n>`, `signin-single-factor:<n>`, `signin-noncompliant-device:<n>`, `signin-break-glass-unused:<n>` (emergency accounts, meant to be unused), `signin-principal-unmatchable:<n>` (groups and service principals) |
| `Administrative powers whose use cannot be measured here`: roles held only by groups or service principals | `unknown` | `signin-principal-unmatchable:<n>` |
| `<application> — sign-ins outside access policy` | `unknown` | `signin-policy-not-applied:<n>` |
| `<flow> — legacy authentication flow` (`ropc`, `devicecode`) | `weak` | `signin-legacy-flow:<flow>:<n>` |
| `Administratively-named accounts with no recorded entitlement` | `unknown` | `signin-unmatched-admin-shape:<n>` |
| `Legacy mail and client protocols — interactive sign-ins` | `weak` if any, else `n/a` | `signin-legacy-client:<type>:<n>` or `signin-legacy-client-none` |
| `Sign-in evidence scope` (data state `discovery`) | `n/a` | `signin-scope-window:`, `signin-scope-ceiling:` or `signin-scope-span:`, `signin-scope-files:`, `signin-scope-hole:` |

A legacy client is any `Client app` value other than the two Microsoft's
*How to Use Conditions in Conditional Access Policies* counts as modern
(Browser; Mobile apps and desktop clients) and `Unknown`; that page says
legacy clients do not support multifactor authentication, which NZISM v3.9
16.7.42.C.01 (MUST) requires for user accounts on cloud-based services.

**Settings.**

| Setting | Default | Means |
|---|---|---|
| `also` | none | More downloads of the interactive log to merge |
| `roles` | none | The role assignment exports |
| `admin_names` | prefixes `admin`, `adm-`, `adm_`, `adm.`, `svc-`, `svc_`, `srv-`, `srv_`, `sync_`; suffixes `-adm`, `_adm`, `-admin`, `_admin`; contains `breakglass` | Name patterns (before `@`) for administrator accounts, as `{prefixes: [...], suffixes: [...], contains: [...]}`; each list given replaces the default |
| `policy_gap_min_rows` | 20 | An application's uncovered sign-in attempts earn a row at this count… |
| `policy_gap_min_share` | 0.05 | …or at this share of its own sign-ins… |
| `policy_gap_share_floor` | 5 | …with at least this many behind the share |

**Coverage gaps.** No log read; no role exports read; downloads that may be
short, and whether the earliest is one of them (how long a role has gone unused
before it is not known); accounts named like administrators that hold no
directory role (roles granted outside the directory's role list are not read).

**Cannot see.** Non-interactive, application and managed identity sign-ins
(`entra_workload_signins`); Azure resource, Intune and per-application
administrator roles; anything before the first row read.

### `entra_auth_methods`

**Reads** the sign-in logs downloaded "with only the authentication details
included": the interactive one as `input:`, the non-interactive one under
`settings: noninteractive:`. Columns: `Request ID`, `Date`, `Authentication
method`, `Authentication method detail`, `Succeeded`, `Result detail`,
`Requirement`; one row per authentication step.

**Rows.** `Authentication methods used — <population>`, `n/a`, with
`authmethod-phishing-resistant:<n>`, `authmethod-other-second-factor:<n>`,
`authmethod-scope-window:` and `authmethod-scope-ceiling:` or
`authmethod-scope-span:`; the counts of every method in `extra`.
Phishing-resistant methods are those Microsoft's built-in "Phishing-resistant
MFA strength" allows (*Overview of Conditional Access Authentication
Strengths*): Windows Hello for Business or platform credential, FIDO2
security key (a method starting `passkey` too) and certificate-based
authentication (multifactor). NZISM v3.9 16.7.42.C.06 and C.05 ask for them
(SHOULD), so the mix is stated, not graded. `Previously satisfied` steps are
counted apart. Where an app password stood in for the second factor, `App
passwords standing in for a second check — <population>`, `weak`,
`authmethod-app-password:<n>`. Agent IDs and masked phone numbers in the
detail column are never written.

**Coverage gaps.** Each population not read.

### `entra_workload_signins`

**Reads** the application (service principal) sign-in log as `input:`, the
managed identity log under `settings: managed_identities:`, the
non-interactive user sign-in log under `settings: noninteractive:`, and,
optionally, the credential export `entra_app_credentials` reads under
`settings: app_credentials:` (its `KeyId` and `CredentialType` columns, to
test the secret reading below).

**Rows.**

| Row | Verdict | Flags |
|---|---|---|
| `application signing in with a secret — <name> [<application ID start>]` | `unknown` | `workload-signin-secret:<n>`, `workload-signin-certificate:<n>` |
| `Application sign-in evidence scope` (`discovery`) | `n/a` | `workload-scope-window:`, `workload-scope-ceiling:` or `workload-scope-span:` |
| `Managed identity sign-in evidence scope` (`discovery`) | `n/a` | the same, and `workload-managed-identities:<n>` |
| `Legacy mail and client protocols — non-interactive sign-ins` | as for `entra_signins` | |
| `application acting for people with a secret — <name> [<application ID start>]` | `unknown` | `delegated-client-secret:<n>` |
| `Non-interactive sign-in evidence scope` (`discovery`) | `n/a` | `workload-scope-…` |

The application log records a `Credential key ID` for a credentialed sign-in
and a `Credential thumbprint` only for a certificate, so a key ID with no
thumbprint is read as a client secret; the scope row says how many key IDs
the credential export confirms. The non-interactive log's `Client credential
type` is read as recorded. A secret is not graded on its construction alone.

**Coverage gaps.** Each log not read.

### `entra_audit`

**Reads** the audit log as `input:`, and a download filtered to the
`RoleManagement` category under `settings: role_changes:`, which, when read,
is the only source of role history. Columns read: `Date (UTC)`, `Category`,
`Service`, `Activity`, `Result`, `ResultReason`, `ActorType`,
`ActorDisplayName`, `ActorUserPrincipalName`, `ActorServicePrincipalName`,
and for targets 1 to 3 `Target<n>Type`, `Target<n>DisplayName`,
`Target<n>UserPrincipalName` and `Target<n>ModifiedProperty<i>Name`,
`…OldValue`, `…NewValue`.

**Rows.**

| Row | Verdict | Flags |
|---|---|---|
| `<role> — privilege activation history` | `weak` if granted with no end date, else `unknown` | `dirlog-role-activated:<n>`, `dirlog-role-actors:<n>`, `dirlog-role-granted-standing:<n>`, `dirlog-role-revoked:<n>` |
| `<service> · <activity> — repeating failure` (protocol `provisioning`) | `weak` if it names people or objects it holds up, or reaches `failure_material_share`; else `unknown` | `dirlog-automation-failing:<n>`, `dirlog-automation-affected:<n>`, `dirlog-automation-onset-unobserved` |
| `Directory change-record scope`, `Role-change record scope` (`discovery`) | `n/a` | `dirlog-scope-window:`, `dirlog-scope-ceiling:` or `dirlog-scope-span:`, `dirlog-privilege-share:<n>` |

Activity names are Microsoft's (`ACTIVATION_ACTS` in
`takestock/readers/entra_audit.py`); one not listed is counted as
unclassified and named in a gap. A PIM activation also appears as "Add member
to role" written by the PIM service, and is counted as the activation, not
as a grant. Failures are grouped by service, activity and the message, with
quoted names, email addresses, `Identifier:` values, GUIDs, times and numbers
replaced and the far system's `Error:` detail cut off; the grouped message is
written in the row's notes. A name written in a message any other way is not
replaced and can appear there.

**Settings.** `failure_min_rows` (default 3): the rows a failure group needs
for a row. `failure_material_share` (default 0.01): the share of the download
that makes a group naming nobody `weak`.

**Coverage gaps.** No audit log; no unfiltered log beside the filtered one;
role history that a download limit may have cut short; the largest repeating failure
starting before the first day read; unclassified activity names.

### `entra_privileged_groups`

**Reads** the membership of the groups that hold directory roles (`input:`,
or `settings: members:`) and the role assignment exports (`settings:
roles:`). Membership columns: `group_id`, `group_name`, `member_id`,
`member_type`, `member_upn` and `account_enabled`. This script writes them
from the role exports above (written from the Graph PowerShell
documentation, not run here):

```powershell
Connect-MgGraph -Scopes 'GroupMember.Read.All','Directory.Read.All'
$groups = Import-Csv roles-active.csv, roles-eligible.csv |
    Where-Object PrincipalType -like '*group' | Select-Object -ExpandProperty PrincipalId -Unique
$rows = foreach ($g in $groups) {
    $name = (Get-MgGroup -GroupId $g).DisplayName
    foreach ($m in Get-MgGroupTransitiveMember -GroupId $g -All) {
        [pscustomobject]@{
            group_id = $g; group_name = $name; member_id = $m.Id
            member_type = $m.AdditionalProperties.'@odata.type'
            member_upn = $m.AdditionalProperties.userPrincipalName
            account_enabled = $m.AdditionalProperties.accountEnabled
        }
    }
}
$rows | Export-Csv -NoTypeInformation -Path "members-$(Get-Date -Format yyyy-MM-dd).csv"
```

**Rows** (no flags: the counts move whenever someone joins or leaves a group,
so they are in `extra`, `hosts_count` and `usage_count`): `<group> —
administrative group membership` or `<group> — administrative group with no
members listed`, `unknown`; and `Privileged population — everyone who can act
with administrative power`, `n/a`, with every count a set of object IDs:
people with a role directly, through a group, and both; the same for Global
Administrator; the largest group; nested groups; guest accounts (`#EXT#`).

**Coverage gaps.** No membership export; no role exports; rows with no
account state; nested groups; a group whose member count is a page size a
directory query stops on (100 or 999).

### `entra_app_credentials`

**Reads** CSVs of application registrations' credentials (`input:`), the
applications (`settings: applications:`) and their permissions (`settings:
permissions:`):

| File | Columns |
|---|---|
| Credentials | `AppDisplayName`, `AppId`, `KeyId`, `CredentialType` (`Password` or `Certificate`), `CredentialOwner`, `CredentialDisplayName`, `StartDateTimeUtc`, `EndDateTimeUtc`, `PermissionsOfInterest` (application permissions, separated by `;`) |
| Applications | `AppDisplayName`, `AppId`, `ApplicationCreatedDateUtc` (blank when the tenant holds only a service principal for it), `ServicePrincipalCreatedDateUtc`, `PermissionsOfInterest` |
| Permissions | `AppId`, `PermissionValue`, `ResourceName` |

This script writes the credentials file (written from the Graph PowerShell
documentation, not run here). The reader never reads `KeyId` or a secret's
hint; `KeyId` is there for `entra_workload_signins`. The script leaves
`PermissionsOfInterest` blank: the `credential-minting-permission` flag
fires only where that column names the application's permissions, so fill it
from the application's app role assignments if you want the flag.

```powershell
Connect-MgGraph -Scopes 'Application.Read.All'
function Row($app, $type, $c) {
    [pscustomobject]@{
        AppDisplayName = $app.DisplayName; AppId = $app.AppId; KeyId = $c.KeyId
        CredentialType = $type; CredentialOwner = 'Application'
        CredentialDisplayName = $c.DisplayName
        StartDateTimeUtc = $c.StartDateTime.ToUniversalTime().ToString('o')
        EndDateTimeUtc = $c.EndDateTime.ToUniversalTime().ToString('o')
        PermissionsOfInterest = ''
    }
}
$rows = foreach ($app in Get-MgApplication -All) {
    foreach ($c in $app.PasswordCredentials) { Row $app 'Password' $c }
    foreach ($c in $app.KeyCredentials) { Row $app 'Certificate' $c }
}
$rows | Export-Csv -NoTypeInformation -Path app-credentials.csv
```

**Grading.** A client secret is flagged `credential-shared-secret` and does
not set the verdict. A credential valid longer than NIST SP 800-57 Part 1
Rev. 5 §5.3.6's cryptoperiod for its key type (730 days for a client secret,
a symmetric authentication key; 1,096 for a certificate's private signature
key) is `weak` with `credential-lifetime-excessive:<years>y`, otherwise
`acceptable`. Also flagged: `credential-never-expires` (valid a century or
more), `credential-unrotated:<years>y`, `credential-expired`,
`credential-key-unknown` (always: the export holds no key algorithm, size or
storage, so nothing is graded `strong`), `credential-date-unreadable`,
`credential-minting-permission:<permission>` (`Application.ReadWrite.All`,
`AppRoleAssignment.ReadWrite.All`), and `shared-credential:<n>` where one
certificate name and validity, to the second, is on several applications.
An application with no credential is `unknown`, flagged
`credential-held-by-publisher` (a service principal only) or
`credentials-not-visible`. Rows: `application <secret|certificate> — <name>
[<application ID start>]`, `application with no visible credential — …` and
`Application credential scope`, data state `key-material`, protocol
`oauth-client-credential`.

**Settings.** `date_format`: a `strptime` format for the dates (default
ISO 8601); a date that does not match is never guessed. `scope:
directory-write` says the export covers only applications holding directory
write permissions: the scope row is flagged `scope-directory-write-only`.

**Coverage gaps.** No export read; key strength (always, with the credential
rows); dates that could not be read.

### The Exchange Online mail readers

Three readers read Exchange Online exports about mail: which ways into a
mailbox are switched on (`exo_client_access`), what transport encryption each
message negotiated (`exo_connector_messages`), and whether outbound mail
authenticated the receiving domain (`exo_outbound_protection`). They read
CSV files and complement `exchange_online`, which reads the platform's
DKIM, DMARC and quarantine settings. None has a default input; with none
given, each still runs and records in its own coverage gap what was not read.
No row lists a mailbox or an address: rows count them.

```yaml
plugins:
  - name: exo_client_access
    settings:
      mailboxes: inbox/exchange/mailboxes-*.csv
      transport: inbox/exchange/transport-*.csv
      policies: inbox/exchange/authentication-policies-*.csv
  - name: exo_connector_messages
    input: inbox/exchange/message-transport.csv
  - name: exo_outbound_protection
    input: inbox/exchange/outbound-security-types.csv
    settings: {messages: inbox/exchange/message-transport.csv}
```

### `exo_client_access`

**Reads** three CSVs that this Exchange Online PowerShell script writes, each
with the day it ran in its name. It was written from Microsoft's
ExchangeOnlineManagement documentation and has not been run here. It reads
settings only. The authentication policy file is written only when a policy
exists, so where `policies:` is named and no file is found, the reader takes
it that there is no policy. Where `policies:` is not named, policies were not
read, and the SMTP row is `unknown` rather than `weak`, as when a policy is
read but which mailboxes it covers is not known: name `policies:` (a pattern
is fine) for the SMTP row to be graded.

```powershell
Connect-ExchangeOnline
$day = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$kind = @{}
Get-EXOMailbox -ResultSize Unlimited -Properties RecipientTypeDetails |
    ForEach-Object { $kind[[string]$_.PrimarySmtpAddress] = $_.RecipientTypeDetails }
Get-EXOCasMailbox -ResultSize Unlimited -Properties PrimarySmtpAddress,SmtpClientAuthenticationDisabled |
    ForEach-Object {
        [pscustomobject]@{
            PrimarySmtpAddress = $_.PrimarySmtpAddress
            RecipientTypeDetails = $kind[[string]$_.PrimarySmtpAddress]
            ImapEnabled = $_.ImapEnabled; PopEnabled = $_.PopEnabled
            ActiveSyncEnabled = $_.ActiveSyncEnabled; MAPIEnabled = $_.MAPIEnabled
            OWAEnabled = $_.OWAEnabled; EwsEnabled = $_.EwsEnabled; ECPEnabled = $_.ECPEnabled
            SmtpClientAuthenticationDisabled = $_.SmtpClientAuthenticationDisabled
            Cmdlet = 'Get-EXOCasMailbox'
        }
    } | Export-Csv -NoTypeInformation -Path "mailboxes-$day.csv"
Get-TransportConfig | Select-Object SmtpClientAuthenticationDisabled |
    Export-Csv -NoTypeInformation -Path "transport-$day.csv"
$policies = @(Get-AuthenticationPolicy)
if ($policies.Count) {
    $policies | Select-Object Name, AllowBasicAuthSmtp, AllowBasicAuthImap, AllowBasicAuthPop |
        Export-Csv -NoTypeInformation -Path "authentication-policies-$day.csv"
}
```

| File | Setting | Columns read |
|---|---|---|
| Mailboxes | `input:` or `mailboxes:` | `RecipientTypeDetails`, `ImapEnabled`, `PopEnabled`, `ActiveSyncEnabled`, `MAPIEnabled`, `OWAEnabled`, `EwsEnabled`, `ECPEnabled`, `Cmdlet`, and `SmtpClientAuthenticationDisabled` when present (blank: the mailbox follows the organisation setting) |
| Organisation | `transport:` | `SmtpClientAuthenticationDisabled` (the first row) |
| Authentication policies | `policies:` | one row per policy; only the count is used |

A setting may be a path, a list or a pattern. With a pattern, the mailbox
file read is the one with the latest date in its name, and the organisation
and policy files are those with the same date; when none has it, none is
read, because another day's setting describes a different moment. A setting
naming one file is read as it is.

**Rows.** `Mailbox access — <protocol>` for IMAP, POP, Exchange ActiveSync,
MAPI (Outlook for Windows), Outlook on the web, Exchange Web Services and ECP:
how many mailboxes have it on, off or unrecorded, split by mailbox kind.
`Mail submission by password — organisation setting`, and `Mailbox access
settings — scope`. Data state `identity`.

**Grading.** Microsoft has retired password-only sign-in for IMAP, POP,
ActiveSync, MAPI and Exchange Web Services, so those rows are `acceptable`.
Outlook on the web is not on Microsoft's list; it is used in a browser,
which Conditional Access counts as a modern authentication client, and its
row is `acceptable` on that basis and says so. IMAP and POP switched on are
flagged `exo-legacy-protocol-enabled:<protocol>`: Microsoft calls them legacy
protocols, security defaults switch them off, and on is the default for every
mailbox. ECP is `unknown`: Microsoft documents its switch as on-premises
only. Authenticated SMTP submission on for the organisation is
`weak`, flagged `exo-smtp-auth-enabled-tenant-wide`: until the end of
December 2026 Microsoft accepts a password alone on that path, and NZISM v3.9
16.7.42.C.01 (MUST) requires multifactor authentication for user accounts on
cloud-based services. It is `unknown` instead when an authentication policy
exists, or when the export is dated after 2026-12-31, when Microsoft's default
changes. The export's date is the date in the mailbox file's name or, without
one, the file's modification date; the scope row states both, each labelled,
and each row's `collected_at` is the modification date. Off for the
organisation is `acceptable`.

**Coverage gaps.** No mailbox file read; the organisation file not read; a
policy file that is named and not read, which leaves authenticated SMTP
`unknown`; mailbox SMTP overrides not in the file; the organisation-level
Exchange Web Services switch; which clients use these protocols (the sign-in
logs').

### `exo_connector_messages`

**Reads** a CSV with one row per message, both directions, in the columns
`date_utc`, `direction` (`Inbound` or `Outbound`), `sender_address`,
`recipient_address`, `connector_name` (blank for mail delivered without a
connector), `connector_type` and `tls_version` (`TLS1.3`, `TLS1.2`, `TLS1.1`,
`TLS1.0`, or `No Tls`), plus `message_id` and `tls_cipher`, which are not
read. The reader was written to the columns of a per-message report
downloaded from the Exchange admin centre; Microsoft's documentation does not
list them, so check a file's heading row against this list. The file may be
UTF-16 with or without a byte-order mark, or UTF-8.

**Rows.** `<Direction> mail — <connector>` (or `direct (no connector)`) for
each path, with the message count, the TLS versions seen, the counterparty
domain count and, for each message delivered in clear, its date and the
counterparty's domain; and `Per-message mail transport scope` with the
dates covered. Addresses are read for their domain and never kept. The
reader's kind is `mail-transport`, so every row's source is
`mail_transport` and the [Secure Government Email reading](SGE-NOTE.md) reads
them.

**Grading.** TLS 1.3 `strong`, TLS 1.2 `acceptable`, TLS 1.1, TLS 1.0 and no
TLS `weak`; a path takes its weakest. Flags: `mail-cleartext-delivery:<count>`,
`mail-legacy-tls:<version>`, `ungraded:mail-tls-version:<versions>`.

**Settings.** `government_suffixes`: the domain endings that mark a
counterparty as a government organisation, for SGE-ITLS-01 (default
`.govt.nz`, `.mil.nz` and `.parliament.nz`). The profile's own domains
(`discovery.domains` and `discovery.email_domains`) are never counted as one.
The count is a lower bound: a government organisation mailing from another
domain is missed.

**Coverage gaps.** No export read; messages with no direction or TLS version,
which are left out.

### `exo_outbound_protection`

**Reads** a CSV of outbound message counts, one row per hour and security
type, in the columns `Date`, `SecurityType` (`DANE`, `MTA-STS`, both, or
`TLS-only`) and `CountOfSecuredMessages`, exported from the Exchange admin
centre's outbound mail reports. `settings: messages:` names the per-message
export `exo_connector_messages` reads, if there is one.

**Row.** `Outbound mail — delivery protection by recipient policy`, `n/a`:
how many messages were delivered under a policy the receiving domain
publishes (MTA-STS or DANE) and how many were encrypted without that check.
With the per-message export, it counts how many outbound messages on the same
dates went through a connector, where the connector's settings, not the
recipient's policy, decide whether the receiver is authenticated, so "TLS
alone" is not read as "unauthenticated". How much of "TLS alone" that
explains is stated as holding only if both exports count the same messages.
How the combined DANE and MTA-STS value is spelt is not documented: the
reader places `DANE and MTA-STS` and `DANE+MTA-STS`, and any other value,
another spelling of it included, is counted apart and flagged
`ungraded:mail-security-type:<types>`.

**Coverage gaps.** No export read.

### `azure_resource_graph`

**Reads** a CSV of Azure Resource Graph query results, one row per resource,
covering storage accounts, managed disks, disk snapshots, Recovery Services
vaults and key vaults: whose key encrypts the stored data, each storage
account's TLS floor and HTTPS-only setting, anonymous blob access, public
network access, and each key vault's authorisation model. `settings:
subscriptions:` names a second export listing the subscriptions, so the
scope row can say whether every subscription contributed a row.

```yaml
plugins:
  - name: azure_resource_graph
    input: inbox/azure/resources.csv
    settings:
      subscriptions: inbox/azure/subscriptions.csv
      # Only for an export written with other headings: field: heading.
      # columns: {tls_floor: "TLS minimum"}
      # Optional: shapes that split a long disk name into three parts.
      # disk_name_shapes: ['(?P<machine>.+?)_(?P<role>disk\d+)_(?P<uid>[0-9a-f]{32})']
```

These two queries write the files. They were written from Microsoft's
resource reference pages and have not been run here. Run each in Resource
Graph Explorer in the Azure portal and download the results as CSV. The
queries only read. Microsoft's *Overview of Azure Resource Graph* says a
query needs "at least `read` access to the resources you want to query".
The subscription list runs under the same access, so it cannot show
subscriptions the caller cannot read; what it adds is the listed
subscriptions that contributed no row, because they hold none of the
queried types or were not read.

```kusto
resources
| where type in~ ('microsoft.storage/storageaccounts', 'microsoft.compute/disks',
                  'microsoft.compute/snapshots', 'microsoft.recoveryservices/vaults',
                  'microsoft.keyvault/vaults')
| project name, type, subscriptionId,
          minimumTlsVersion = tostring(properties.minimumTlsVersion),
          supportsHttpsTrafficOnly = tostring(properties.supportsHttpsTrafficOnly),
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          allowBlobPublicAccess = tostring(properties.allowBlobPublicAccess),
          keySource = tostring(properties.encryption.keySource),
          encryptionType = tostring(properties.encryption.type),
          diskEncryptionSetId = tostring(properties.encryption.diskEncryptionSetId),
          enableRbacAuthorization = tostring(properties.enableRbacAuthorization)
```

```kusto
resourcecontainers
| where type == 'microsoft.resources/subscriptions'
| project name, subscriptionId
```

| Field | Default heading | Read from |
|---|---|---|
| `name`, `type`, `subscription` | `name`, `type`, `subscriptionId` | every resource |
| `tls_floor` | `minimumTlsVersion` | storage account: `TLS1_0` to `TLS1_3` (the reference lists `TLS1_3`, and says a minimum of TLS 1.3 is not supported) |
| `https_only` | `supportsHttpsTrafficOnly` | storage account |
| `public_network` | `publicNetworkAccess` | every type; on a disk or snapshot it controls exporting the disk |
| `anonymous_blob` | `allowBlobPublicAccess` | storage account |
| `key_source` | `keySource` | storage account: `Microsoft.Storage` or `Microsoft.Keyvault` |
| `disk_encryption` | `encryptionType` | disk or snapshot: `EncryptionAtRestWithPlatformKey`, `…WithCustomerKey`, `…WithPlatformAndCustomerKeys` |
| `disk_encryption_set` | `diskEncryptionSetId` | disk or snapshot |
| `rbac` | `enableRbacAuthorization` | key vault |

Headings match ignoring case, spaces and hyphens; `settings: columns:` names
another heading for any field. A blank cell, or one holding `null`, is read
as not set.

**Rows.**

| Row | Data state, protocol | Grade |
|---|---|---|
| `Azure storage account <name>` | at rest, `azure-storage` | `strong` with `key-custody:platform-managed` or `customer-managed`; another key source `unknown`, `ungraded:storage-key-source:<value>`. Flags `blob-public-access` (anonymous blob access allowed), `public-network-access:enabled` or `:unset` |
| `Azure storage account <name> TLS floor` | in transit, `tls` | the configured floor, by the baseline's TLS version table; not set is graded as TLS 1.0, what Microsoft documents an unset floor to permit, and flagged `tls-floor-unset`; HTTPS-only off flagged `https-only-off` |
| `Azure managed disk <name>`, `Azure disk snapshot <name>` | at rest, `azure-disk` | `strong` with `key-custody:platform-managed`, `customer-managed` or `platform-and-customer`; another type `unknown`, `ungraded:disk-encryption-type:<value>` |
| `Azure backup vault <name>` | at rest, `azure-backup` | `unknown`, `not-assessed:backup-vault-encryption`: the query reads no encryption property for this type |
| `Azure key vault <name>` | key material, `azure-keyvault` | `n/a`; access policies flagged `kv-access-policy-authorisation`, not set `not-assessed:key-vault-authorisation` |
| `Azure resource <name>` | at rest, `azure-at-rest` | any other type: `unknown`, `ungraded:azure-resource-type:<type>` |
| `Azure resource-graph encryption scope` | at rest, `azure-at-rest` | `n/a`, `scope-queried-types-only`: counts by type and subscription, and the custody and exposure totals |

**In the configuration register.** Each storage account, disk, snapshot and
backup vault becomes a `Storage` item and each key vault a `Platform Service`
item, contained in a `Cloud Account` for its subscription. The rows say so in
`extra`: `cloud_resource`, `resource_name` (a disk's or snapshot's split
where a `disk_name_shapes` pattern splits it, as its row name is),
`cloud_provider`
(`Microsoft Azure`), `cloud_account`, `service_kind` (the resource type),
`substrate` (`provider-run`), `storage_kind` (`block` for a disk, `backup` for
a snapshot or vault, none for a storage account, which can hold blobs, shares,
queues and tables) and, where read, `key_custody`. The export has no full
resource identifier, so each item is keyed on its name within its subscription
and type.

What the grades rest on, from Microsoft's documentation (learn.microsoft.com,
read on 4 November 2026, New Zealand time):

- *Azure Storage encryption for data at rest*: data in Azure Storage is
  encrypted with 256-bit AES, and "You can't disable Azure Storage
  encryption". *Server-side encryption of Azure managed disks*: data in
  managed disks is encrypted with 256-bit AES, and snapshots are encrypted
  with platform-managed keys by default. The export carries the key source,
  not the cipher, so `strong` rests on these pages.
- *Microsoft.Storage/storageAccounts* (resource reference): the minimum TLS
  version's "default interpretation is TLS 1.0", and "Minimum TLS version 1.3
  version is not supported"; HTTPS-only's "default value is true since API
  version 2019-04-01".
- *Enforce a minimum required version of Transport Layer Security (TLS)*:
  "The storage account permits requests sent with TLS version 1.0 or greater
  if the property isn't set", and "When a storage account requires a minimum
  TLS version, any request that uses an older version fails". The same page
  says "Azure Storage supports two versions of the TLS protocol: 1.2 and
  1.3", so the TLS floor row records the configured floor and what Microsoft
  documents it to mean, not what the service negotiates.
- *Firewall rules and network access for Azure Blob, Data Lake, Queue, and
  Table Storage*: "By default, storage accounts allow connections from any
  network". The export carries no network rules, so public network access
  not set is flagged rather than read as either value.
- *Remediate anonymous read access to blob data*: "When a container is
  configured for anonymous access, any client can read data in that
  container", and a container can be so configured only where the account
  allows anonymous access.
- *Microsoft.Compute/disks* and *Microsoft.Compute/snapshots* (resource
  reference): a disk's `publicNetworkAccess` is the "Policy for controlling
  export on the disk", so it is recorded, never graded.
- *Azure role-based access control (Azure RBAC) vs. access policies*: "Azure
  RBAC is the recommended authorization system for the Azure Key Vault data
  plane", and "The access policy model is a legacy authorization system".

**Disk names.** `settings: disk_name_shapes:` lists regular expressions with
the named groups `machine`, `role` and `uid`. A disk or snapshot whose name
matches one in full is shown with the three parts separated by spaces, and
`extra` keeps each part (`azure_disk_machine`, `azure_disk_role`,
`azure_disk_uid`), so the name can be rebuilt exactly. A long name joining
words, digits and a hexadecimal suffix can read to a secret scanner as a
credential; split, it is less likely to. A shape that is not a regular expression, or
lacks a group, is ignored, and the scope row says how many were.

**Dates.** The export carries no date, so each row is dated by the file's
modification date.

**Coverage gaps.** No export read: one gap. An export read: one gap saying
that no database (and so no database's transparent data encryption) is among
the types queried, so the storage answer is not the database answer.

**Cannot see.** Network rules and private endpoints; who holds key vault
roles or access policies; customer-managed keys' own properties; databases;
any type the query does not name.

### `m365_bitlocker`

Whether each Windows device's drive is encrypted, and whether a copy of its
BitLocker recovery key is held in Microsoft Entra ID. Microsoft's *BitLocker
recovery overview* (learn.microsoft.com) lists, among the events that put a
device into BitLocker recovery, clearing the TPM and a new motherboard with a
new TPM; without a recovery copy, the drive's data may then not be
recoverable, so the reader grades the two together. The same page says a
recovery password may also be kept in Active Directory Domain Services (AD
DS), in a text file or on paper, and that a data recovery agent certificate
can unlock a drive. This reader reads none of those: "no key held" below
means no copy in Microsoft Entra ID.

```yaml
plugins:
  - name: m365_bitlocker
    input: inbox/intune/bitlocker-escrow.csv
    settings:
      encryption_report: inbox/intune/encryption-report.csv
      managed_devices: inbox/intune/devices.csv
      directory_devices: inbox/entra/devices.csv
      escrow_missing: inbox/intune/bitlocker-escrow-no-key.csv   # optional
      cross_check:                                              # optional
        file: inbox/other-tool/drive-encryption.csv
        name: othertool
        label: Other Tool
        host_column: Computer
        status_column: Disk protection
        encrypted: Encrypted
```

**Reads**, as `input:`, a CSV with one row per Intune-managed Windows device,
which this Microsoft Graph PowerShell script writes. It was written from
Microsoft's documentation (*List managedDevices*, *List recoveryKeys*, *List
devices* and the *managedDevice*, *bitlockerRecoveryKey* and *device* resource
types, on learn.microsoft.com) and has not been run here. It lists recovery
keys with `BitlockerKey.ReadBasic.All`, which Microsoft's *List recoveryKeys*
page names as the least privileged permission; that operation does not return
the key itself. Signed in with delegated permissions, as here, the same page
requires the account to be the registered owner of the device a key was backed
up from, or to hold one of these Microsoft Entra roles: Cloud device
administrator, Helpdesk administrator, Intune service administrator, Security
administrator, Security reader or Global reader. Run it with one of those
roles: an account without one may be refused, or may see only the keys of
devices it owns; in the second case every other device would read as having
no key held. Keys are listed for every
volume type; the script keeps only operating-system volume keys (`volumeType`
1, `operatingSystemVolume`, on the *bitlockerRecoveryKey* page), so
`EscrowRecordCount` and `EscrowRecordFound` describe the OS drive.
`CreatedDateTime` is when a key was backed up to Microsoft Entra ID.

```powershell
Connect-MgGraph -Scopes 'DeviceManagementManagedDevices.Read.All','BitlockerKey.ReadBasic.All'
$keys = @{}
Get-MgInformationProtectionBitlockerRecoveryKey -All |
    Where-Object { [string]$_.VolumeType -in @('1', 'operatingSystemVolume') } |
    ForEach-Object {
        $id = [string]$_.DeviceId
        if (-not $keys.ContainsKey($id)) { $keys[$id] = @() }
        $keys[$id] += $_
    }
Get-MgDeviceManagementManagedDevice -All |
    Where-Object { $_.OperatingSystem -eq 'Windows' } |
    ForEach-Object {
        $id = [string]$_.AzureAdDeviceId
        $held = if ($id -and $keys.ContainsKey($id)) { @($keys[$id]) } else { @() }
        $newest = $held | Sort-Object CreatedDateTime -Descending | Select-Object -First 1
        $risk = if (-not $_.IsEncrypted) { 'NotEncryptedOrUnknown' }
                elseif ($held.Count) { 'EncryptedEscrowConfirmed' }
                else { 'EncryptedNoEscrowRecord' }
        [pscustomobject]@{
            DeviceName = $_.DeviceName
            IsEncrypted = $_.IsEncrypted
            EscrowRecordFound = [bool]$held.Count
            EscrowRecordCount = $held.Count
            NewestEscrowDateUtc = if ($newest) {
                $newest.CreatedDateTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
            RiskState = $risk
            OSVersion = $_.OsVersion
            SerialNumber = $_.SerialNumber
            Manufacturer = $_.Manufacturer
            Model = $_.Model
            ComplianceState = $_.ComplianceState
            ManagementAgent = $_.ManagementAgent
        }
    } | Export-Csv -NoTypeInformation -Path 'bitlocker-escrow.csv'
```

The device objects for `directory_devices:` (`Device.Read.All`), with the
headings the reader reads:

```powershell
Get-MgDevice -All |
    Select-Object @{n='operatingSystem';e={$_.OperatingSystem}},
                  @{n='isManaged';e={$_.IsManaged}},
                  @{n='isCompliant';e={$_.IsCompliant}},
                  @{n='trustType';e={$_.TrustType}} |
    Export-Csv -NoTypeInformation -Path 'directory-devices.csv'
```

| File | Setting | Columns read |
|---|---|---|
| Devices and their keys | `input:` or `escrow:` | `DeviceName`, `IsEncrypted`, `EscrowRecordFound`, `EscrowRecordCount`, `NewestEscrowDateUtc` (ISO 8601, or a slash date whose order the column settles), `RiskState` (corroborates only), `SerialNumber`, `Manufacturer`, `Model`, `OSVersion`, `ComplianceState`, `ManagementAgent` |
| Intune encryption report, exported as CSV from the admin centre | `encryption_report:` | `Device name`, `TpmSpecificationVersion`, `Encryption readiness`, `Encryption status`, `Profile state summary`, `BitLocker State` |
| Intune device list | `managed_devices:` | `Device name`, `OS`, `OS version` and `SkuFamily` (the build and edition, when present) |
| Microsoft Entra ID device objects | `directory_devices:` | `operatingSystem`, `isManaged`, `isCompliant`, `trustType` (counts only) |
| The main file filtered to devices with no key held in Microsoft Entra ID | `escrow_missing:` | `DeviceName`, checked against the main file |
| Another product's drive-encryption status | `cross_check:` | the `host_column` and `status_column` it names |

A user principal name or display name in any file is never read into a row.

**Rows.** One per device, `Disk encryption and key custody <DEVICE>`:
`strong` when the drive is encrypted and a key is held in Microsoft Entra ID;
`weak` and `key-escrow-missing` when encrypted with no key held there (the
note says first that the encryption is not the finding); `weak` and
`drive-unencrypted`, or `drive-unencrypted-or-unknown` where the `RiskState`
label itself admits the state may be unknown, when not encrypted; `unknown`
with an `ungraded:` flag when a column holds a value the reader does not
recognise. A device found only in the encryption report is graded from its
`Encryption status`: `Encrypted`, `Not encrypted`, or, for any other value,
`unknown` with `ungraded:device-encryption:<value>`; on a device that is also
in the main file, such a value is flagged
`encryption-report-status-unread:<value>` and not compared. A device whose
operating-system volume is encrypted by a method other than policy's
(Microsoft's encryption report page lists "The encryption method of the OS
volume doesn't match the BitLocker policy.") is flagged
`fde-cipher-policy-drift` and capped at `acceptable`. Where two sources
disagree about whether a drive is encrypted, the row is `unknown` and flagged
`encryption-source-conflict:<source>`. Flags also name a TPM version below
2.0, readiness other than *Ready*, and a profile state other than
*Compliant*. A scope row, `Endpoint at-rest population reconciliation`
(`n/a`), states each register's count and the disagreements between them;
`Endpoint key-storage hardware` (`n/a`) counts TPM versions; `Managed
non-Windows device encryption` (`unknown`) counts enrolled devices that are
not Windows, whose own report that they are encrypted cannot be checked
here.

**Dates.** Each row is dated by the file its facts were read from: a device
row by the main file, or, for a device found only in the encryption report,
by the report, with a note that the main file does not hold it; the hardware
row by the encryption report; the non-Windows row by the device list. A
device's build and edition come from one file where one holds both: the
device list, the only file with an edition, gives the build as well when it
has one, `extra.os_collected_at` records that file's date, as of which a
Windows support band is derived, and `extra.os_source_name` names that file
as a row's `source_name` would. The operating-system name is always the device
list's, so `extra.os_name_collected_at` and `extra.os_name_source_name` give its
date and name whichever file the build came from. Where the device list has an edition but no
build, the main file's build is used, and the row records each one's date
(`os_version_collected_at`, `sku_family_collected_at`).

**`cross_check:`** compares each device with another product's
drive-encryption export: `file`; `name` (default `cross_check`), used in the
conflict flag and the scope row's `<name>_hosts` and `<name>_only_hosts`;
`label` for sentences; `row_key` (default `<name>_drive_encryption`), the
`extra` key carrying that source's status on each device row;
`host_column` (a heading or a list, default `Device name`, `DeviceName`,
`Computer`, `Computer name`); `status_column` (default
`Encryption status`); and `encrypted`, the value or values meaning
encrypted (default `Encrypted`). `file` may be a path, a list or a pattern,
like the other settings. Device names are matched ignoring case. The other
source's devices with no row here are counted on the scope row and not graded;
a reader of that source can use `escrowed_devices(path)` in the module, which
gives the device names this one covers, to avoid counting them twice.

**Coverage gaps.** No main export read; the encryption report not named or
not readable; a `cross_check:` file that cannot be read.

### The CrowdStrike Falcon traffic readers

`falcon_connections`, `falcon_http` and `falcon_tls_clienthello` read the
network events CrowdStrike's Falcon endpoint sensor records, exported from
LogScale (Falcon Next-Gen SIEM) as CSV by a query that groups the events and
counts them. Each reader's section gives its query. The queries were written
from the public sources below and have not been run here; adapt them to your
tenant if a field is named differently there.

The grouped columns carry the sensor's own field names, which are each
reader's default headings. The count column is named by the query:
`groupBy()` with no function counts the events into `_count` (LogScale
documentation, *groupBy()*: "The default is to use count() as an aggregate
function", returned "in the _count field by default"), and `_count` is the
default heading. `settings: columns:` names another heading for any field,
so an export from a query of your own is read as it is:

```yaml
    settings:
      columns: {count: events}    # field: heading
```

Headings match ignoring case, spaces and hyphens. The events of a row
whose count is blank or cannot be read are in no total, and a coverage gap says
how many rows that is. Machines are counted and never named in a row.

Where each event and field name comes from (read on 4 November 2026, New
Zealand time):

| Name | Public source |
|---|---|
| `NetworkConnectIP4`, `NetworkConnectIP6` events; `aid`, `RemotePort`, `ImageFileName`, `ComputerName`, `ContextProcessId`, `TargetProcessId` | CrowdStrike's community content repository on GitHub, `CrowdStrike/logscale-community-content`: the FLTR core package's queries (*Network Events - Windows Process Connections to a Specific Port*, which joins a connection's `ContextProcessId` to the process event's `TargetProcessId` to name its `ImageFileName`) and its *Search - By Process Context* dashboard |
| `HttpRequest` event | the same package's *Search - By IP Address* dashboard |
| `HttpHost` (the request's Host header), and `HttpRequest` carrying `aid`, `RemotePort` and `ContextProcessId` | Elastic's CrowdStrike integration on GitHub (`elastic/integrations`, `packages/crowdstrike`): the Falcon Data Replicator field list and its sample `HttpRequest` event |
| `TlsClientHello` event, with `DomainName` | CrowdStrike's *Next-Gen SIEM reference dashboard* in the community repository, which reads the destination name from `DomainName` on `TlsClientHello` events |
| `TlsVersion` on `TlsClientHello`, and what its values mean | Elastic's sample `TlsClientHello` event carries `TlsVersion`; CrowdStrike's community repository maps its values 0, 1, 2 and 3 to TLS 1.0 to 1.3, in the query transform `Log-Sources/CrowdStrike/FLTR/standalone-content/transforms/TlsVersion.logscale` and in `Queries-Only/Cool-Query-Friday/mappings.csv` |
| `_count`, `groupBy()`, `in()` | the LogScale documentation's pages on the *CrowdStrike Query Language* functions `count()`, `groupBy()` and `in()` |

The community repository says its content is "not meant as replacements for
the official documentation". The event and field names it uses are taken as
names; the meaning of `TlsVersion`'s values is left as a setting
(`falcon_tls_clienthello` below). No public source was found placing
`ImageFileName` or `ComputerName` on the `HttpRequest` or `TlsClientHello`
event itself. So the program column is optional in both readers, and their
queries below add `ImageFileName` by the process join the community query
uses; and the queries group by `aid`, not `ComputerName`. CrowdStrike's
community queries add `ComputerName` with a saved function (for example
`$"crowdstrike/fltr-core:zComputerName"()` in the FLTR core package), which
a query can add before its last `groupBy()` to name machines. Each reader
falls back to `aid` when a row has no machine name.

### `falcon_connections`

Which destination ports the estate's own machines connect out to, how many
machines and how often: which unencrypted protocols are in use, not merely
present. One row per destination port, graded by takestock's port-encryption
table over TCP.

```yaml
plugins:
  - name: falcon_connections
    input: inbox/falcon/connections.csv
```

```
#event_simpleName=/^NetworkConnectIP[46]$/
| in(field="RemotePort", values=["21", "23", "25", "80"])
| groupBy([aid, RemotePort], limit=max)
```

List the ports you want graded in `in()`; the port-encryption table's
`cleartext` and `opportunistic` rows are the useful ones. Without the filter
every port is read, and a port the table calls encrypted gives an `n/a` row.

| Field | Default heading |
|---|---|
| `agent_id` | `aid` |
| `machine` | `ComputerName` (used when a row has no `aid`) |
| `port` | `RemotePort` |
| `count` | `_count` |

**Rows.**

| Row | Grade |
|---|---|
| `Outbound <protocol> (<port>/tcp)`, protocol from the table (`port-<n>` when the table has no row) | table posture cleartext: `weak`, `cleartext-egress:<protocol>` and `cleartext-exposure:<what>`; opportunistic: `unknown`, `unverified-egress:<protocol>` (the export cannot say whether the upgrade happened); encrypted: `n/a`; no row: `unknown`, `ungraded:port-encryption:<port>` |
| `Outbound connection scope` (`egress`) | `n/a`, `scope-cleartext-ports-only` |

`extra` gives the connections, the machines, the machines in the export and
their share. The flag family is `cleartext-egress:`, not `plaintext:`, which
counts listening services. **Cannot see:** a share of all traffic (where the
query selects ports, as the one above does, there is no denominator); where the far end is (no address
is grouped, so an internal service and one on the internet look alike);
whether the traffic was readable, which the grade takes from the port's
convention. **Coverage gap:** no export read.

### `falcon_http`

Plain HTTP requests the sensor recorded. Its `HttpRequest` event carries the
request's Host header in readable form, which a request inside TLS does not
expose on the connection, so the reader takes each event as a request sent
unencrypted. That is an inference from what the event carries; the sources
above do not say when the sensor writes the event. The Host header also
names the destination.

```yaml
plugins:
  - name: falcon_http
    input: inbox/falcon/http.csv
```

```
(#event_simpleName=HttpRequest) OR (#event_simpleName=ProcessRollup2)
| #event_simpleName match {
    ProcessRollup2 => pid := TargetProcessId ;
    HttpRequest => pid := ContextProcessId ;
  }
| selfJoinFilter([aid, pid], where=[{#event_simpleName=HttpRequest},
                                    {#event_simpleName=ProcessRollup2}], prefilter=true)
| groupBy([aid, pid], function=[
    {#event_simpleName=ProcessRollup2 | selectLast([ImageFileName])},
    {#event_simpleName=HttpRequest | groupBy([HttpHost, RemotePort], limit=max)}
  ], limit=max)
| groupBy([aid, HttpHost, RemotePort, ImageFileName],
          function=sum(_count, as=_count), limit=max)
```

The process join names the sending program, as the community query does for
connections. `selfJoinFilter()` keeps only the requests whose process-start
event (`ProcessRollup2`) falls inside the search's time range, so requests
from a program started before the range drop out of the joined export. Without it, group the `HttpRequest` events alone by `aid`,
`HttpHost` and `RemotePort`; the rows then name no program. `HttpPath` is deliberately not
grouped: a path can carry tokens.

| Field | Default heading |
|---|---|
| `agent_id` | `aid` |
| `machine` | `ComputerName` (used when a row has no `aid`) |
| `host_header` | `HttpHost` |
| `port` | `RemotePort` |
| `program` | `ImageFileName` (optional; the file name at the end of the path is shown) |
| `count` | `_count` |

Each request is placed in one of four kinds: a **tunnel** (the Host names
port 443 on a connection to another port, the form of a `CONNECT` request to
a forward proxy; the export carries no method, so this rests on the target's
form alone), **loopback** (`localhost`, a name under `.localhost`, which RFC
6761 reserves for loopback, or a loopback address), **no Host**, or
**cleartext** (everything else). A link-local destination (RFC 3927 for IPv4,
RFC 4291 for IPv6) is flagged `http-link-local`.

**Rows.** The grade sits on the port, once: these requests are a subset of
the connections `falcon_connections` grades by port.

| Row | Grade |
|---|---|
| `Cleartext HTTP on <port>/tcp`, for a port the port-encryption table does not call cleartext | `weak`, `cleartext-http:<port>`, `cleartext-exposure:content`; its destinations listed |
| `Cleartext HTTP to <host>:<port>`, one per destination | `n/a`, `cleartext-http-detail:<port>`; `extra.graded_on` names the row that grades it (`falcon_connections`' for a port the table calls cleartext) |
| `Proxy traffic on <port>/tcp — tunnelled against plain requests` (`http-proxy`), on each port that carried a tunnel | `n/a`, `http-connect-tunnel:<port>`: tunnels, plain requests, no-Host and loopback requests, with shares |
| `HTTP on the loopback interface` | `n/a`, `http-loopback` |
| `HTTP requests with no Host recorded` | `unknown`, `http-host-unrecorded` |
| `HTTP request export scope` | `n/a`, `scope-observed-not-enumerated` |

The rule reads the port table, not `falcon_connections`' rows, so a port the
table calls cleartext that the connection export does not hold is graded by
neither reader; the scope row says so. **Cannot see:** a share of all web
traffic (the export counts no encrypted request); where a destination is; what a
request carried. **Coverage gap:** no export read.

### `falcon_tls_clienthello`

The TLS version the estate's own programs ask for when they open an
encrypted connection, from the sensor's `TlsClientHello` event: the other
direction from a scan, which reads what a service offers. Which programs ask
for less than the newest version is the set a raised minimum version would
affect first.

```yaml
plugins:
  - name: falcon_tls_clienthello
    input: inbox/falcon/tls-clienthello.csv
    settings:
      distribution: inbox/falcon/tls-versions.csv     # optional
      # platforms: {file: inbox/hosts.csv, host_column: Name, os_column: Platform}
      # version_names: {"0": TLS 1.0, "1": TLS 1.1, "2": TLS 1.2, "3": TLS 1.3}
```

```
(#event_simpleName=TlsClientHello) OR (#event_simpleName=ProcessRollup2)
| #event_simpleName match {
    ProcessRollup2 => pid := TargetProcessId ;
    TlsClientHello => pid := ContextProcessId ;
  }
| selfJoinFilter([aid, pid], where=[{#event_simpleName=TlsClientHello},
                                    {#event_simpleName=ProcessRollup2}], prefilter=true)
| groupBy([aid, pid], function=[
    {#event_simpleName=ProcessRollup2 | selectLast([ImageFileName])},
    {#event_simpleName=TlsClientHello | groupBy([DomainName, RemotePort, TlsVersion], limit=max)}
  ], limit=max)
| groupBy([aid, DomainName, RemotePort, TlsVersion, ImageFileName],
          function=sum(_count, as=_count), limit=max)
```

The join keeps only the handshakes whose process-start event
(`ProcessRollup2`) falls inside the search's time range, so handshakes from a
long-running program started before the range drop out. The joined export
then falls short of the unjoined `distribution` total below, and the scope
row describes it as a selection of the events, not the whole population.

and, for `distribution`, the same events grouped by version alone:

```
#event_simpleName=TlsClientHello
| groupBy([TlsVersion], limit=max)
```

| Field | Default heading |
|---|---|
| `machine` | `ComputerName` (optional; `platforms` matches on it) |
| `agent_id` | `aid` (used when a row has no machine name) |
| `server_name` | `DomainName` |
| `port` | `RemotePort` |
| `version` | `TlsVersion` |
| `program` | `ImageFileName` (optional; a program is keyed by its full path) |
| `count` | `_count` |

**The version values.** `settings: values:` lists the values placed, lowest
first (default `0`, `1`, `2`, `3`, the values CrowdStrike's community mapping
covers). The last is the *upper* value and every other listed value is
*lower*; a value not listed is counted on the scope row and placed nowhere.
The reader names no TLS version for a value unless `settings:
version_names:` maps it. CrowdStrike's community repository reads 0 to 3 as
TLS 1.0 to 1.3 (sources above), and the same repository says its content is
not a replacement for the official documentation, so adopting that reading
is the profile's choice: the commented line above does so.

**Rows.**

| Row | Grade |
|---|---|
| `Outbound handshakes — <program>`, one per program that asked for a lower value (`software` is the program) | `n/a`, `outbound-tls-lower-tier:<handshakes>`, and `outbound-tls-lower-tier-only` when it asked for nothing at the upper value |
| `Outbound handshake scope` | `n/a`; `scope-enum-unnamed` while no names are set, `scope-reconciled-to-whole-event-population` when the distribution export's total is within 2 per cent of this export's |

No row is graded: the event records what a client asked for, not what was
agreed. **`distribution`** says whether the export holds every machine that
produced the event or a selection. **`platforms`** names any CSV with one row
per machine and its operating system: `os_column` (default `os_version`), `host_column`
(a heading or a list tried in order, default the `machine` heading); names
are matched ignoring case, in full or by a dotted name's first label, and the
scope row gives the machines' operating systems. It matches on the machine
name, so the main export needs a `ComputerName` column, which the query above
does not group: add it as the shared section describes. Where a row has no
machine name it is keyed by `aid`, which matches a platform export only if
`host_column` names a column of agent IDs. Each file setting may be a
path, a list or a pattern; the last match in name order is read.

**Coverage gaps.** No export read; a version value the reader cannot place; and,
while `version_names` is not set, one gap saying the versions are unnamed, with
where a mapping is published.
**Cannot see:** what the server chose; handshakes the sensor did not record.

### `falcon`

**Reads** a CSV of the network services listening on each machine that runs
a CrowdStrike Falcon sensor, from the sensor's `NetworkListenIP4` and
`NetworkListenIP6` events: one row per machine, port, address family and
bind scope. With `settings:` it also reads the inbound connections those
services accepted (`accepts`), one row per sensor saying what kind of machine
it is on (`hosts`), and further exports that type the machines
(`host_types`, a list).

```yaml
plugins:
  - name: falcon
    input: inbox/falcon/listeners.csv
    settings:
      accepts: inbox/falcon/accepts.csv
      hosts: inbox/falcon/hosts.csv
      # Optional: other exports typing each sensor's machine, read in order.
      # host_types: [inbox/falcon/host-list.csv]
      # Only for exports written with other headings: export: {field: heading}.
      # A field may name a list of headings; the first holding a value is read.
      # columns: {listeners: {port: "Port"}, host_types: {sensor_id: ["Sensor", "aid"]}}
      # Optional, with their defaults:
      # row_limit: 20000
      # dynamic_port_run: 20
      # loopback_binds_reported: false   # true or false, only once established for these sensors
```

These three queries write the files. They were written from CrowdStrike's
public query examples and the CrowdStrike Query Language reference (both
listed below) and have not been run here: run each in Falcon's event search
over the period wanted and download the results as CSV. The join keeps a
listener whose program it cannot find (`mode=left`); the reference does not
say whether `groupBy()` then keeps it with the program blank, so check that
on a first run. The first query keeps every port. A filter such as
`LocalPort<49152` leaves out the dynamic range RFC 6335 sets aside (49152 to
65535); the reader counts the short-lived ports that remain without listing
them.

```
// Listening sockets, one row per machine, port, address family and bind scope
in(field="#event_simpleName", values=[NetworkListenIP4, NetworkListenIP6])
| case {
    #event_simpleName=NetworkListenIP6 | address_family:="ipv6" | bind_address:=LocalAddressIP6;
    * | address_family:="ipv4" | bind_address:=LocalAddressIP4;
  }
| case {
    bind_address=/^(0\.0\.0\.0|::|0:0:0:0:0:0:0:0)$/ | bind_scope:="all-interfaces";
    bind_address=/^(127\.|::1$|0:0:0:0:0:0:0:1$)/ | bind_scope:="localhost";
    bind_address=* | bind_scope:="interface";
    * | bind_scope:="unknown";
  }
| case { Protocol=6 | transport:="tcp"; Protocol=17 | transport:="udp"; * | transport:=Protocol; }
| port:=format("%s/%s", field=[LocalPort, transport])
| join({#event_simpleName=ProcessRollup2}, field=[aid, ContextProcessId],
       key=[aid, TargetProcessId], include=[ImageFileName], mode=left, limit=200000)
| regex("(?<program>[^\\/|\\\\]*)$", field=ImageFileName, strict=false)
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([aid, ComputerName, port, program, address_family, bind_scope],
          function=count(as=events), limit=max)
```

```
// Inbound connections accepted, one row per machine, port and program
in(field="#event_simpleName", values=[NetworkReceiveAcceptIP4, NetworkReceiveAcceptIP6])
| case { Protocol=6 | transport:="tcp"; Protocol=17 | transport:="udp"; * | transport:=Protocol; }
| port:=format("%s/%s", field=[LocalPort, transport])
| join({#event_simpleName=ProcessRollup2}, field=[aid, ContextProcessId],
       key=[aid, TargetProcessId], include=[ImageFileName], mode=left, limit=200000)
| regex("(?<program>[^\\/|\\\\]*)$", field=ImageFileName, strict=false)
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([aid, ComputerName, port, program], function=count(as=events), limit=max)
```

```
// One row per sensor: its machine name, operating system and machine type
readFile("aid_master_main.csv")
| select([aid, ComputerName, Version, ProductType])
```

| Export | Field | Default heading | What it holds |
|---|---|---|---|
| listeners, accepts | `host`, `sensor_id` | `ComputerName`, `aid` | the machine name and the sensor ID |
| listeners, accepts | `port` | `port` | `port/transport` (`443/tcp`); a bare port takes `transport` |
| listeners, accepts | `transport` | `transport` | `tcp`, `udp`, or the protocol number (`6`, `17`) |
| listeners, accepts | `program` | `program` | the listening program's file name |
| listeners, accepts | `events` | `events` | how many events the row stands for |
| listeners | `bind_scope` | `bind_scope` | `all-interfaces`, `interface`, `localhost` or `unknown` |
| listeners | `address_family` | `address_family` | `ipv4` or `ipv6` (also `4`, `6`, or the event name) |
| listeners | `bind_address`, `bound_v4`, `bound_v6` | `bind_address`, `LocalAddressIP4`, `LocalAddressIP6` | the bound address, read when `bind_scope` is not given |
| hosts | `sensor_id`, `host` | `aid`, `ComputerName` | the sensor and its machine name |
| hosts | `os`, `machine_type` | `Version`, `ProductType` | the operating system, and the machine type: `1` Desktop, `2` Domain Controller, `3` Server, or those words (`Workstation` is read as a desktop) |
| host_types | `sensor_id`, `machine_type` | `aid`, `ProductType` | as in `hosts` |

Headings match ignoring case, spaces and hyphens; `settings: columns:` names
another heading, or a list of them, for any field of any export.

Where the field names come from (read on 4 November 2026, New Zealand time):

- CrowdStrike's public query collection,
  [`CrowdStrike/logscale-community-content`](https://github.com/CrowdStrike/logscale-community-content)
  on GitHub: *Listening Programs with low port numbers* (`NetworkListenIP4`,
  `LocalPort`, `Protocol`, `aid`, `ComputerName`, `ContextProcessId`,
  `ProcessRollup2`, `TargetProcessId`, `ImageFileName`, and
  `aid_master_main.csv` with `ProductType` and `Version`);
  *Process Events - Identify Low Port Bindings* (the join from a listener's
  `ContextProcessId` to the process's `TargetProcessId`, `LocalAddressIP4`,
  and the program's file name taken from `ImageFileName`); *Scope Network
  Accept Events* (`NetworkReceiveAcceptIP4`); *zCommunityId*
  (`LocalAddressIP6`); *Show Sensor Update Policies* (`readFile` of
  `aid_master_main.csv`); and the Cool Query Friday `mappings.csv`
  (`ProductType` 1 Desktop, 2 Domain Controller, 3 Server; `Protocol` 6 TCP,
  17 UDP).
- Elastic's public CrowdStrike integration,
  [`elastic/integrations`](https://github.com/elastic/integrations),
  `packages/crowdstrike/data_stream/fdr`: its event categorisation names
  `NetworkListenIP6` and `NetworkReceiveAcceptIP6`, and its sample events
  show `NetworkListenIP6` carrying `LocalAddressIP6`, `LocalPort`,
  `Protocol` and `ContextProcessId` (`_dev/test/pipeline/test-fdr.log`). The
  same samples write the IPv6 wildcard address long-hand
  (`0:0:0:0:0:0:0:0`), so the query and the reader match both spellings.
- The CrowdStrike Query Language reference at library.humio.com:
  [`groupBy()`](https://library.humio.com/crowdstrike-query-language/functions-groupby.html)
  (its `limit` defaults to 20,000 groups, at most 1,000,000 or `max`, and at
  the limit it "may return incomplete results") and `join()` (several fields
  in `field` and `key`, `mode=left` keeps every event of the main query,
  and the subquery holds at most 200,000 rows).

**Which listeners become rows.** A listening port is a row when the port has
a row in takestock's port encryption table (`port-encryption.csv`), or when
the program behind it is named. The program is the listener row's own; else
the accept export's for the same machine and port; else the one program the
accept export names for that port across every machine, unless the daemon
dictionary marks it `ambiguous` (a runtime such as `java`, which names no
service). A port with neither is counted, not listed. A program holding more
unrecognised ports on one machine than `dynamic_port_run` is read as giving
each session a port of its own, and those ports are one row.

**Rows.**

| Row | Data state | Grade |
|---|---|---|
| `<product> on <machine>:<port>/<transport>` (`listener` when no product is known) | in transit | by the port encryption table, as a host listener: a cleartext protocol `weak` with `plaintext:<protocol>`; an out-of-band management port seen only on the host has its exposure recorded as unmeasured; `loopback-only` when every sighting was bound to loopback |
| `<product> on <machine> — <n> dynamically allocated ports` | in transit | not graded; no cryptographic claim is made about these ports |
| `Unclassified listener binds (<n> across <m> computers)` | discovery | `n/a`: the count of ports not listed |
| `Loopback-only listeners: none in the CrowdStrike export` | discovery | `n/a`, written when no listener in the export is bound to loopback only; with `loopback_binds_reported: true` it says the sensors report such listeners and none was seen, and otherwise that whether they report them was not established |
| `Loopback-only listeners are not observable through CrowdStrike` | discovery | `n/a`, written instead when `loopback_binds_reported: false` |

Each listener row's `extra` holds the `service`, the dictionary's
`confidence`, the widest `bind_scope` and every scope seen
(`bind_scopes_seen`), the `address_family` (`dual-stack` when seen on both),
the event count (`binds`), the sensor ID (`aid`), the machine's `os` and
`host_type`, and, where only a total across every machine is known, its
`estate_connections`. `usage_count` is the accepted connections on that
machine and port; a total across every machine is never written as one
machine's. A machine name shared by several sensors is shown with the start
of each sensor ID.

**Bind scope.** A listener seen several ways keeps the widest scope:
`all-interfaces`, then `interface`, `unknown`, `localhost`. Without a
`bind_scope` column the reader works the scope out from the address, reading
only the field of the row's own address family.

**Machine types.** Where every `host_types` export gives a sensor the same
type, compared ignoring case, and it differs from `hosts`, theirs is kept.

**Coverage gaps.** No listener export; one that may be short (its row count
equals `row_limit`, or is a whole multiple of 10,000 at or above it); rows with
no readable address; no address family; IPv4 rows only; no accept export, one
that may be short, or one with no machine column; machines in `hosts` with no
listener row; and, optional, no `hosts` export.

**Cannot see.** A listener bound to loopback only, where the sensors do not
report them; listeners outside the query's period; what a port actually
negotiates (the table gives the protocol's convention, and an active probe
settles it); the product behind a program the daemon dictionary does not
know.

### The CrowdStrike Falcon platform and software readers

`falcon_software`, `falcon_vulnerabilities`, `falcon_system_resources`,
`falcon_windows_os_security` and `falcon_sha1_signed_modules` read what is
installed on the machines a Falcon sensor runs on, and how those machines are
set up: cryptographic software, its open vulnerabilities, firmware versions,
Windows platform protections and SHA-1 in software signing.

Their inputs come from three kinds of source, and each reader's default
headings follow the one documented publicly:

- **A LogScale query** (`falcon_software`, `falcon_sha1_signed_modules`):
  the section gives the query. It was written from the public sources below
  and has not been run here; adapt it if a field is named differently in
  your tenant. The count column is LogScale's `_count`, as for the traffic
  readers above.
- **An API record flattened to CSV** (`falcon_vulnerabilities`,
  `falcon_system_resources`): the default headings are the field names of
  the CrowdStrike API's records, with a nested field's path joined by dots
  (`host_info.hostname`), as Elastic's CrowdStrike integration documents
  them.
- **The Falcon console's own export** (`falcon_windows_os_security`, and any
  of the others when exported from the console): no public list of the
  console's headings was found, so name them with `settings: columns:`.

In all five, `settings: columns:` names another heading for any field, or a
list of headings tried in order (the first holding a value is read), and
headings match ignoring case, spaces and hyphens:

```yaml
    settings:
      columns: {machine: [ComputerName, Device], version: "Release"}   # field: heading(s)
```

Where each name comes from (read on 4 November 2026, New Zealand time):

| Name | Public source |
|---|---|
| `InstalledApplication` event; `aid`, `AppName`, `AppVersion`, `AppVendor`; adding `ComputerName` with `$"crowdstrike/fltr-core:zComputerName"()` | CrowdStrike's community content repository on GitHub, `CrowdStrike/logscale-community-content`: the FLTR core package's queries *Installed Application Events - Find SSL Versions* and *Installed Application Events - Heat Map of SSL Versions*, and the FLTR tutorial's *The Basics - Field Extraction* dashboard. The first query's own comment says the event "Requires Discover or Spotlight" |
| Spotlight vulnerability record fields: `host_info.hostname`, `host_info.os_version`, `host_info.product_type_desc`, `host_info.asset_criticality`, `status`, `created_timestamp`, `cve.id`, `cve.description`, `cve.severity`, `cve.base_score`, `cve.exploit_status`, `cve.cisa_info.is_cisa_kev`, `cve.cisa_info.due_date`, `app.product_name_normalized`, `app.product_name_version` | Elastic's CrowdStrike integration on GitHub (`elastic/integrations`, `packages/crowdstrike/data_stream/vulnerability`): its field list (`fields/fields.yml`) and sample records (`_dev/test/pipeline/test-vulnerability.log`), which show `status` `open` and `cve.severity` `MEDIUM` |
| Host record fields: `hostname`, `os_version`, `bios_manufacturer`, `bios_version`, `mac_address` | the same integration's `host` data stream, sample record `_dev/test/pipeline/test-host.log` |
| `ModuleCertificateInfo2` event, a Windows event carrying `aid` | the same integration's Falcon Data Replicator samples (`data_stream/fdr/_dev/test/pipeline/test-fdr-new-events.log`), where the event has `event_platform` `Win` |
| `sha1RSA`, Windows's name for SHA-1 with RSA (object identifier 1.2.840.113549.1.1.5) | Microsoft Learn, *PKCS #7 EOBO Encoded ASN.1*, which labels that identifier `sha1RSA` in a decoded certificate |
| A quoted string with no field name matches the text in any field of the event, `@rawstring` included | the LogScale documentation, *Query Filters* (free-text filters) |
| Searches are case-sensitive by default ("By default, repository queries in LogScale are case-sensitive") | the LogScale knowledge base, *How-To: Case-Insensitive Searches* |
| `@rawstring`, the field holding an event's original text | the LogScale documentation, *Field Naming and Standards* (its table of metadata fields) |
| CRITICAL, HIGH, MEDIUM, LOW | CVSS v3.1 specification (FIRST), qualitative severity rating scale |

The community repository says its content is "not meant as replacements for
the official documentation", and Elastic's integration is a third party's
reading of CrowdStrike's API. Values whose meaning no public source gave are
settings with no default meaning: which `cve.exploit_status` values mean an
exploit is in use (`exploit_in_use`), status words other than `open`
(`open_statuses`), and criticality words meaning unset
(`criticality_unset`).

### `falcon_software`

The cryptographic software installed on each machine, one row per product
and release line: which machines carry a release line that cannot negotiate
a current protocol at all, and how many versions of each library are in
service at once.

```yaml
plugins:
  - name: falcon_software
    input: inbox/falcon/installed-apps.csv
    settings:
      # register: inbox/my-crypto-software.csv   # default: takestock's crypto-software.csv
      # weak_below: TLSv1.3                       # default: the baseline's floor
      # ssh_server_packages: [openssh-server]
```

```
#event_simpleName=InstalledApplication
| $"crowdstrike/fltr-core:zComputerName"()
| groupBy([aid, ComputerName, AppName, AppVersion], limit=max)
```

| Field | Default heading |
|---|---|
| `agent_id` | `aid` (used when a row names no machine) |
| `machine` | `ComputerName` |
| `product` | `AppName` |
| `version` | `AppVersion` |
| `last_used` | `last_used` (optional; see below) |

**Matching.** Each application name is matched against the register
(takestock's `crypto-software.csv`, or the CSV `register:` names, with the
same columns). The first entry whose `match` expression matches the start of
the name, ignoring case, names the product. Software no entry matches is not
reported; the scope row says the register is the limit.

**Release lines.** A version's line is its first component, or its first two
when the first is `1`, once a packaging epoch (`1:`) and a distribution
release suffix (`-4.fc99`) are set aside: `1.4.17` is line `1.4`, `7.12.4` is
line `7`. Note that this differs from `software_inventory`, which grades
each version against the longest matching `branch`: here a row is one line,
and it is graded only by a register entry whose `branch` is exactly that
line.

**Rows.**

| Row | Grade |
|---|---|
| `<product> <line>` | `max_tls` below `weak_below`: `weak`, `capability-ceiling:<max_tls>`; below TLS 1.3 but not below `weak_below`: `unknown`, same flag; TLS 1.3: `acceptable`; no entry for the line: `unknown`, `ungraded:crypto-software:<product> <line>` |
| `<product> version spread`, when a product is found at two or more versions | `n/a`, `version-spread:<n>` |
| `OpenSSH server <version>`, one per exact version of a package in `ssh_server_packages`, machines named in `extra.hosts` | `unknown`, `sshd-version-census:<n>` and `ungraded:crypto-software:OpenSSH <line>` |
| `Cryptographic software scope` | `n/a`, `scope-register-limited` |

`extra.installed_on` lists the machines a row counts. With a `last_used`
column in the export, a line's `extra` also counts its installs with that
column filled and blank (`installs_with_usage_data`,
`installs_never_used`); a blank is read as no recorded use, which no public
source confirms. An export without the column counts neither. **Cannot
see:** software the register does not list; a library compiled into another
program; what any service using it negotiates. **Coverage gaps:** no export
read; a register that cannot be read, or rows of it left out.

### `falcon_vulnerabilities`

Open vulnerabilities in the software that provides cryptography, the
exploited-vulnerabilities catalogue's dated defects, and a census of
operating systems, from a Falcon Spotlight vulnerability list (one record per
machine and defect). The file can be large: it is read a row at a time,
holding only the fields below, and a field holding a long block of text with
line breaks in it is read whole.

```yaml
plugins:
  - name: falcon_vulnerabilities
    input: inbox/falcon/vulnerabilities.csv
    settings:
      # open_statuses: [open]            # status words counted as open
      # exploit_in_use: []               # exploit_status values meaning an exploit is in use
      # kev_true: ["true"]               # is_cisa_kev values meaning catalogued
      # criticality_unset: []            # criticality words meaning unset (blank always is)
      # packages: [["openssl(-libs)?", tls], ...]   # replaces the package list
      # components: {"windows kerberos": kerberos}  # replaces the component list
```

| Field | Default heading |
|---|---|
| `machine` | `host_info.hostname` |
| `os`, `machine_type` | `host_info.os_version`, `host_info.product_type_desc` |
| `criticality` | `host_info.asset_criticality` |
| `status`, `created` | `status`, `created_timestamp` |
| `cve`, `description` | `cve.id`, `cve.description` |
| `severity`, `score` | `cve.severity`, `cve.base_score` |
| `exploit` | `cve.exploit_status` |
| `kev`, `kev_due` | `cve.cisa_info.is_cisa_kev`, `cve.cisa_info.due_date` |
| `product`, `versions` | `app.product_name_normalized`, `app.product_name_version` |

`exploit_in_use` values match a record whose `exploit` equals or begins with
one of them, ignoring case. **Cryptographic products** are packages whose
whole name matches a `packages` pattern (the default list holds common Linux
distribution package names for TLS, SSH, Kerberos, IPsec and key-handling
libraries), or a Microsoft component named in the advisory text in the form
"... in Windows <component> allows ..." and listed in `components` (by default
Kerberos, Netlogon, NTLM, Schannel, Cryptographic Services, CryptoAPI,
BitLocker, the IKE extension and SMB, each written `Windows <name>` as the
advisory text writes it).

**Rows.**

| Row | Grade |
|---|---|
| `<product> — open defects` | `weak` when a record has an exploit in use or is catalogued, else `unknown`; `crypto-defect-open:<n>`, `crypto-defect-attribution:package-name` or `advisory-prose`, and `crypto-defect-exploited:<n>`, `crypto-defect-catalogued:<n>` where they apply |
| `<CVE> — catalogued exploited defect`, each open catalogued identifier | `weak`; `exploited-defect-overdue:<date>` when the due date is before the newest record's date, else `exploited-defect-due:<date>` |
| `<os> (<type>)`, each operating system and machine type | `n/a`, `os-census:<n>` |
| `Vulnerability evidence scope` | `n/a`, `scope-technical-severity-only`, `scope-defect-window:<first>..<last>` |

Only open records count toward products, catalogued defects and each
operating system's open records; every record counts toward the scope row's
total and the census of machines. **Coverage gap:** no export read; and
`criticality` unset on any record, since the export then ranks defects by
technical severity alone. **Cannot see:** whether a defect is reachable, or
mitigated; any business impact the export does not carry.

### `falcon_system_resources`

BIOS and UEFI firmware versions, one row per manufacturer and version, and
which machines run firmware older than the newest the estate itself runs on
the same hardware family.

```yaml
plugins:
  - name: falcon_system_resources
    input: inbox/falcon/firmware.csv
```

| Field | Default heading |
|---|---|
| `machine` | `hostname` |
| `os` | `os_version` |
| `bios_manufacturer` | `bios_manufacturer` |
| `bios_version` | `bios_version` |

A version's hardware family is its leading token (`Q91` in `Q91 Ver.
3.41`); families are never compared with each other. Within a family an
order is claimed only when every version has the same shape once digit runs
are set aside, and versions are then compared number by number.

| Row | Grade |
|---|---|
| `Firmware <manufacturer> <version>` | `n/a`, `firmware-census:<n>`; `firmware-behind-estate-peers:<n>` when `n` newer versions run in the same family; `firmware-spread-unordered` when the family's versions are numbered more than one way |
| `Firmware census scope` | `n/a`, `scope-no-firmware-currency-baseline` |

All of these flags are informational. **Cannot see:** whether any version is
its manufacturer's current release (takestock holds no firmware release
list); machines without a sensor. **Coverage gap:** no export read.

### `falcon_windows_os_security`

Windows platform protections, one row per protection: how many readings
report it on, off or not available, and, with a second export, how often the
two readings agree.

```yaml
plugins:
  - name: falcon_windows_os_security
    input: inbox/falcon/windows-protections.csv
    settings:
      columns: {machine: Device, secure_boot_enabled: "Boot check", vbs: "Isolation"}
      # on: [enabled]   off: [disabled]   unavailable: [not available, unavailable]
      # unidentified: ["Some other status"]
      # compare: {file: inbox/falcon/other.json, host_field: name, signals_field: signals,
      #           pairs: {vbs: isolation_on}}
      # platforms: {file: inbox/falcon/firmware.csv, host_column: hostname, os_column: os_version}
```

| Field (default heading = the field) | The protection, in Microsoft's terms |
|---|---|
| `machine` (`hostname`), `mac` (`mac_address`) | the machine, and its network adapter (read only to leave it out of the unread columns) |
| `secure_boot_enabled`, `secure_boot_requested` | Secure Boot on, and requested |
| `vbs` | virtualisation-based security |
| `credential_guard` | Credential Guard |
| `system_guard` | System Guard |
| `kernel_dma_protection` | Kernel DMA Protection |
| `iommu` | IOMMU protection |
| `uefi_memory_protection` | UEFI memory protection |
| `secure_mor_requested` | the Memory Overwrite Request |

The right-hand column names the Windows feature each field is for, as Microsoft
Learn names it; no public source was found saying how the export's columns
measure those features.

A control whose column is not in the export gets no row, and the scope row
lists it. `unidentified` lists further columns to count without claiming
what they measure: each is flagged `platform-control-not-identified` and
raised as a gap. `compare` reads a JSON list of records, each holding its
fields or holding them as JSON text under `@rawstring`; `host_field` is
required, `signals_field` defaults to the record itself, `pairs` maps a
control (an `unidentified` column by its heading) to the signal that reads
it, and `yes` and `no` default to `yes`, `true` and `no`, `false`. Only
readings that are on or off on both sides are compared. `platforms` names a
CSV of every sensored machine and its operating system, so the scope row can
say whether any Windows machine is missing from this export.

| Row | Grade |
|---|---|
| `Windows platform protection — <heading>` | `n/a`, `platform-control-readings:<n>`; `platform-control-off-everywhere` when no reading is on and some are off; `platform-control-reading-contested` when the second reading disagrees more often than it agrees |
| `Windows platform protection scope` | `n/a`, `scope-windows-only` |

Every figure counts readings, not machines: a machine with two network
adapters can be read twice. **Coverage gaps:** no export read; one per
`unidentified` column. **Cannot see:** machines without a sensor; what a
column measures beyond its heading.

### `falcon_sha1_signed_modules`

Which machines load software whose signing data carries SHA-1, from the
sensor's `ModuleCertificateInfo2` events matching the text `sha1RSA`.

```yaml
plugins:
  - name: falcon_sha1_signed_modules
    input: inbox/falcon/sha1-signed-modules.csv
    settings:
      # platforms: {file: inbox/falcon/firmware.csv, host_column: hostname, os_column: os_version}
      # top_machines: 10
```

```
#event_simpleName=ModuleCertificateInfo2 "sha1RSA"
| $"crowdstrike/fltr-core:zComputerName"()
| groupBy([aid, ComputerName], limit=max)
```

| Field | Default heading |
|---|---|
| `machine` | `ComputerName` |
| `agent_id` | `aid` (used when a row names no machine) |
| `count` | `_count` |

The public sources above name the event and show it carrying `aid`, but none
shows which of its fields hold the certificates' algorithm names (Elastic's
sample event holds hashes and flags, no certificate list). So the search
rests on the algorithm's name appearing in the event's text; check that on a
first run, and read an empty result as unestablished, not as no SHA-1.

Machines are matched by name ignoring case and any domain suffix. **One
row**, `Software signed with SHA-1, loaded on the machines`, carries
`hashes: sha1` (so the baseline grades SHA-1 as anywhere else), `unknown`,
flagged `sha1-signing-position-unresolved`, with the events, machines, the
median and busiest machine's counts and the busiest machines by name. With
`platforms`, it says how many of the machines run Windows, how many do not,
how many the platform export does not list, and how many Windows machines
that export lists (each machine once). **Coverage gaps:** no export read; and
always one saying where SHA-1 sits in the chain is not established. **Cannot
see:** whether SHA-1 is a module's own signature, the older half of a double
signature, or a certificate higher in the chain; which modules or publishers.

### `falcon_dns`

Which outside organisations the estate's machines look names up for, from
the sensor's `DnsRequest` events: each one a dependency the profile declares,
one it does not, or an organisation the vendor table files under a category
that does not count as a dependency. Beside each dependency, what the
supplier has published about post-quantum cryptography, where that is on
record.

```yaml
plugins:
  - name: falcon_dns
    input: inbox/falcon/dns-lookups.csv
    settings:
      # vendor_domains: inbox/vendor-domains.csv      # replaces the bundled table
      # dependency_categories: [cloud, saas, identity, security]
      # second_level_labels: [ltd]
      # non_public_suffixes: [.corp.example]
      # unattributed_share: 0.001
```

```
#event_simpleName=DnsRequest
| groupBy([DomainName], limit=max)
```

| Field | Default heading |
|---|---|
| `name` | `DomainName` |
| `lookups` | `_count` |

The event and its `DomainName` field are named by the FLTR core package's
query *DNS Events - Java Generating DNS Requests* in CrowdStrike's community
repository (`#event_simpleName=DnsRequest DomainName!="wpad"`), read on 29
November 2026, New Zealand time. A name whose count is blank or cannot be
read is still counted, and its lookups are in no total. `groupBy()` names its count `_count`
(the LogScale documentation, cited above for the traffic readers).

**How a name is placed.** A single label, or a name with an ending
`dnsnames.NON_PUBLIC_SUFFIXES` lists (reserved and private-network endings,
each with its basis) or `non_public_suffixes` adds, is counted as not public.
A name under the profile's `discovery.domains` or `discovery.email_domains`
is the organisation's own. Any other name is external, and is put to an
organisation by the profile's own `domains:` on a `third_party:`,
`infrastructure:` or `scan_targets` entry first, then by the vendor table
(`vendor_domains` names a CSV in the bundled table's columns, which replaces
it), each by the longest listed suffix of the name. A name neither places is
grouped under a best guess at its registered domain (`second_level_labels`
adds labels to the guess), and a group earns a row of its own once it holds
`unattributed_share` of the external lookups.

Each of an organisation's names takes the vendor table's category for it,
or `declared` when only the profile's `domains:` place it. The organisation
counts as a dependency when one of those categories is `declared` or is in
`dependency_categories` (default: every category of the bundled table except
`cdn`); the rest are named together on one incidental row. The table's
category wins over a declaration, so a declared supplier whose every name the
table files under `cdn` is incidental, and its declaration still counts as
seen. A dependency is
matched to the profile's declarations by whole words: each identifying word
of the vendor's name (legal forms such as `Inc` set aside) must be a whole
word of a declared name, so `Tera Labs` is never taken for a declared
`Terabyte Cloud`.

**Post-quantum positions.** The declaration's own `pq_roadmap:` wins; else a
published position from the positions files (`takestock.pqc_positions`: the
bundled file, then the profile's `<stem>.pqc-positions.yaml`). A dependency
with neither is flagged `pq-roadmap-unrecorded`: no position on record here,
which is not the same as a supplier that published nothing. A position past
its re-check date on the day the reader runs is still shown, says so, and is
listed in a gap. The run date decides, not the export's, because the question
is whether the supplier's stated position is still current.

**Rows** (all `third-party`, `dependency`): `Third-party dependency: <vendor>`
per dependency (`third-party-observed:<vendor>`, `n/a`, or
`third-party-undeclared:<vendor>`, `unknown`), and per `third_party:` supplier
never looked up (`third-party-not-observed:<vendor>`, `n/a`); `Names resolved
that are not organisational dependencies` (`third-party-incidental`);
`Unattributed external domain: <domain>` (`dns-name-unattributed:<domain>`,
`unknown`); `Third-party dependency scope` (`scope-dns-evidence-only`) with
every count and share. `summary.json` carries the dependencies, declared and
undeclared, those not seen, those with and without a position, the positions
by state, the unattributed domains and the attributed share. **Coverage
gaps:** no export read; the undeclared organisations, by name; the
dependencies with no position; the stale positions shown; an
`unattributed_share` that is not a share from 0 up to 1 (the default is then
used). **Cannot see:**
whether a connection followed a lookup, what it carried or how it was
protected; machines without a sensor; organisations reached by address; and
which lookups were a person browsing rather than the organisation's own
systems, where workstations carry the sensor.

`falcon_dns.attribution(target, settings)` returns the vendor table,
declarations, domain map, own domains and positions exactly as the reader
builds them, so another module attributing names (a host a scan reached, say)
uses the same table as these rows.

### The CrowdStrike Falcon identity, endpoint-event and assessment readers

`falcon_logins`, `falcon_accounts`, `falcon_logon_events`,
`falcon_endpoint_events` and `falcon_zta` read what CrowdStrike's Falcon
endpoint sensor records about sign-ins, accounts, devices and each
machine's own protections. Two of them read exports from the Falcon
console's lists; the other three read the results of LogScale (Falcon
Next-Gen SIEM) queries, given in each reader's section. The queries were
written from the public sources below and have not been run here; adapt
them to your tenant if a field is named differently there.

**Headings.** Each reader keeps, per export, the fields it reads and a
default heading for each. `settings: columns: {<export>: {<field>:
<heading>}}` names another heading, or a list of headings of which the
first holding a value is read. Headings match ignoring case, spaces and
hyphens. No public description of the console exports' headings was found,
so the console readers' default headings are plain names of takestock's
own, and an export from the console is read by naming its headings. The
query readers' defaults are the sensor's own field names, and `_count` for
the count column (`groupBy()` with no function counts into `_count`, as the
traffic readers' section above cites).

**Logon types** are read by Microsoft's number or name, as Microsoft lists
them for security event 4624 (*4624(S) An account was successfully logged
on*, learn.microsoft.com): 0 `System`, 2 `Interactive`, 3 `Network`,
4 `Batch`, 5 `Service`, 7 `Unlock`, 8 `NetworkCleartext`, 9 `NewCredentials`,
10 `RemoteInteractive`, 11 `CachedInteractive`, 12 `CachedRemoteInteractive`,
13 `CachedUnlock`. A name matches ignoring
case, spaces, hyphens and underscores, so `Remote interactive` is type 10.
For type 8 the same page says the user's password "was passed to the
authentication package in its unhashed form", that "the built-in
authentication packages all hash credentials before sending them across the
network", and that "the credentials don't traverse the network in plaintext".
So a type 8 sign-in handed the receiving machine a password it could read.
Whether that password crossed the network readable is a separate question,
which turns on the protocol that carried it (an inference here, not
Microsoft's statement); none of these exports shows the protocol.

**Machines** are counted by name ignoring case, or by sensor ID (`aid`)
where a row has no name; accounts are counted, never named, except that
`falcon_logon_events` names the machines that received a type 8 sign-in.

Where each event and field name comes from (read on 4 November 2026, New
Zealand time):

| Name | Public source |
|---|---|
| `ZeroTrustHostAssessment` events (`event_type`), with `aid` and `scores.os`, `scores.sensor`, `scores.overall`; `selectFromMax()` | CrowdStrike's community content repository on GitHub, `CrowdStrike/logscale-community-content`: *Zero Trust Host Assessment Scores* (`Queries-Only/Helpful-CQL-Queries`) |
| `assessments.firmware_is_uefi` on that event | the same repository's Cool Query Friday of 29 October 2021, *CPU, RAM, Disk, Firmware, TPM 2.0, and Windows 11* |
| the event's `hostname`, `os_version`, `product_name`, `product_type_desc`, `event_platform`, and its `assessments` and `scores` objects | Elastic's CrowdStrike integration on GitHub (`elastic/integrations`, `packages/crowdstrike/data_stream/fdr`): its sample `ZeroTrustHostAssessment` event, from a macOS machine |
| the Windows assessment item names `falcon_zta` grades (`secure_boot_enabled`, `uefi_memory_protection`, `hsti_available`, `smm_protections`, `hvci_enabled`, `hvci_strict_mode`, `kmci_enabled`, `test_signing_disabled`, `secure_kernel_running`, `credential_guard_running`, `vsm_available`, `secure_mor_available`, `dma_guard_enabled`, `iommu_available`, `iommu_in_use`, `mbec_available`) | a sample Windows `ZeroTrustHostAssessment` event in the security vendor Sekoia's public integration documentation on GitHub (`SEKOIA-IO/documentation`: the raw event samples of its *CrowdStrike Falcon Telemetry* integration, `_shared_content/operations_center/integrations/generated/10999b99-9a8d-4b92-9fbd-01e3fac01cd5_sample.md`). This is a third party's sample, not CrowdStrike's documentation, and no public definition of each item was found: what each one tests is read from its name |
| `@timestamp` (milliseconds since 1 January 1970, UTC) and `@rawstring` (the event's original text) | the LogScale documentation, *Event Fields* (library.humio.com) |
| `UserLogon` and `UserLogonFailed2` events, with `UserName`, `LogonType`, `aid`, and `ComputerName` on `UserLogon` | the community repository's *Failed and Successful User Logon Events* (`Queries-Only/Helpful-CQL-Queries`); Elastic's sample `UserLogon` and `UserLogonFailed2` events (`_dev/test/pipeline/test-fdr.log`) |
| `UserAccountAddedToGroup`, with `GroupRid`, `UserRid` and `ComputerName` | the community repository's *User Added to Group* (`Queries-Only/Helpful-CQL-Queries`) |
| `DcUsbDeviceConnected`, with `DeviceManufacturer` and `DeviceProduct` | the community repository's FLTR device control package (*USB Device Control Activity* dashboard) and the FLTR core package's `zUsbNormalize` query |
| the event names `UserLogonFailed`, `UserAccountRemovedFromGroup`, `UserGroupDeleted`, `SensorTampering`, `LsassHandleFromUnsignedModule` and `RemovableMediaVolumeMounted` | Elastic's CrowdStrike integration's event categorisation (`packages/crowdstrike/data_stream/fdr/elasticsearch/ingest_pipeline/categorize.yml`), which lists each by name |
| `aid_master_main.csv` with `ComputerName`, read with `match()` | as in `falcon`'s section above |

The community repository says its content is "not meant as replacements for
the official documentation". No public source was found placing `GroupRid`
or `UserRid` on `UserAccountRemovedFromGroup` or `UserGroupDeleted`,
`DeviceManufacturer` or `DeviceProduct` on `RemovableMediaVolumeMounted`, or
`ComputerName` on the group, device and sensor events; so the queries add the
machine name from `aid_master_main.csv`, and a row without the group or the
device is read as not naming it. The LogScale reference for `groupBy()` does
not say whether it keeps an event that lacks a grouped field; check that on
a first run.

### `falcon_logins`

**Reads** two CSVs of sign-in activity on machines with the sensor, one row
per account and sign-in record, such as the Falcon console's successful and
failed login lists: `input:` the successful sign-ins, `settings: failed:`
the failed ones. Either may be given alone.

```yaml
plugins:
  - name: falcon_logins
    input: inbox/falcon/logins-successful.csv
    settings:
      failed: inbox/falcon/logins-failed.csv
      columns:
        successful: {account: "<heading>", account_type: "<heading>",
                     logon_type: "<heading>", attempts: "<heading>"}
        failed: {account: "<heading>", account_type: "<heading>",
                 logon_type: "<heading>", attempts: "<heading>",
                 suspicious: "<heading>"}
      # ranks: 5     # how many of the busiest accounts get a share
```

| Field | Default heading | What it holds |
|---|---|---|
| `account` | `account` | the account name (counted, never written to a row) |
| `account_type` | `account_type` | `Local` or `Domain` |
| `logon_type` | `logon_type` | the logon type, by Microsoft's number or name |
| `attempts` | `attempts` | how many sign-in attempts the record stands for |
| `suspicious` (failed only) | `suspicious` | whether the export marks the record suspicious (yes, true or 1) |

**Rows** (data state `identity`, protocol `login`):

| Row | Grade |
|---|---|
| `Cleartext network logons`, written when any record is logon type 8 | `weak`, `cleartext-credential-logon`; `extra` the successful and failed records and the attempts |
| `Authentication concentration` | `n/a`, `identity-concentration:<the two busiest accounts' share, %>`; `extra` the accounts, attempts and each of the busiest accounts' share (`rank_<n>_share`) |
| `Local versus domain authentication` | `weak` and `local-authentication-majority:<attempts>` when local accounts made more successful attempts than domain accounts; else `acceptable` |
| `Authentication paths in use` | `n/a`; `extra` the attempts per logon type as the export writes it |
| `Failed authentication` | `n/a`, and `suspicious-failed-logins:<n>` when the export marks any record suspicious, carried through and not re-judged |
| `Login activity scope` | `n/a`, `scope-observed-not-enumerated` |

**Cannot see.** A sign-in that never touched a machine with the sensor, such
as a program signing in to a cloud service; the protocol a type 8 sign-in
travelled over. **Coverage gap:** neither export read.

### `falcon_accounts`

**Reads** a CSV of accounts the sensor saw sign in, one row per account,
such as the Falcon console's account list. One row per population, never per
account.

```yaml
plugins:
  - name: falcon_accounts
    input: inbox/falcon/accounts.csv
    settings:
      columns:
        accounts: {account_type: "<heading>", last_logon: "<heading>",
                   password_set: "<heading>", admin: ["<heading>", "<another>"]}
      # Optional, with their defaults:
      # fresh_days: 90
      # stale_days: 365
      # date_format: ""    # a strptime format; ISO 8601 when not set
```

| Field | Default heading | What it holds |
|---|---|---|
| `account_type` | `account_type` | `Local` or `Domain` |
| `last_logon` | `last_logon_type` | the logon type of the account's last successful sign-in |
| `password_set` | `password_last_set` | when its password was last set |
| `admin` | `admin` | whether it holds administrative privilege (yes, true or 1) |

**Rows** (data state `identity`, protocol `account`; never `strong`):

| Row | Grade |
|---|---|
| `Privileged accounts` | `weak` and `privilege-outside-directory:<n>` when more administrative accounts are local than domain accounts; else `acceptable`. Always `privileged-accounts:<n>`; `admin-remote-interactive:<n>` for those whose last sign-in was remote interactive |
| `Privileged account credential age`, `Account credential age (all observed accounts)` | each account in one bucket by password age at the file's date: within `fresh_days`, within `stale_days`, older, or no date (`extra.age_fresh`, `age_within_year`, `age_stale`, `age_unknown`; they add up to the population). `weak` and `password-stale:<n>` when any is older; `credential-age-unknown:<n>` for those with no date |
| `Service accounts` (last sign-in a service logon), written when there are any | `unknown` when at least half carry no password date, since the export cannot tell a password that rotates from one that never changed; else `acceptable` |
| `Account inventory scope` | `n/a`, `scope-observed-not-enumerated` |

A blank date, or one that cannot be read, is an unknown age, never an old
one. **Cannot see.** Accounts that never signed in on a machine with the
sensor: the domain accounts here are a sample of the directory, not an
enumeration of it. **Coverage gap:** no export read.

### `falcon_logon_events`

**Reads** three LogScale exports that say where sign-ins landed: successful
sign-ins (`input:`), failed sign-ins (`settings: failures:`) and local group
membership changes (`settings: group_changes:`). Every row is `n/a`: the
cleartext finding is graded once, by `falcon_logins`.

```yaml
plugins:
  - name: falcon_logon_events
    input: inbox/falcon/logons.csv
    settings:
      failures: inbox/falcon/logon-failures.csv
      group_changes: inbox/falcon/group-changes.csv
      # group_number_base: hex    # only where numbers are not written as eight hex digits
```

```
// Successful sign-ins, one row per machine, account and logon type
#event_simpleName=UserLogon
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([aid, ComputerName, UserName, LogonType], limit=max)
```

```
// Failed sign-ins, grouped the same way
#event_simpleName=/^UserLogonFailed2?$/
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([aid, ComputerName, UserName, LogonType], limit=max)
```

```
// Local group membership changes, one row per event, machine, account and group
in(field="#event_simpleName",
   values=[UserAccountAddedToGroup, UserAccountRemovedFromGroup, UserGroupDeleted])
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([#event_simpleName, aid, ComputerName, UserRid, GroupRid], limit=max)
```

| Export | Field | Default heading |
|---|---|---|
| sign-ins, failures | `sensor_id`, `machine`, `account`, `logon_type`, `count` | `aid`, `ComputerName`, `UserName`, `LogonType`, `_count` |
| group changes | `event`, `sensor_id`, `machine`, `account`, `group`, `group_name`, `count` | `#event_simpleName`, `aid`, `ComputerName`, `UserRid`, `GroupRid`, `GroupName`, `_count` |

The exports are `logons`, `failures` and `group_changes` under `settings:
columns:`.

**Which group.** `group` is the group's number and `group_name` its name; an
export may carry either, or both. The number is read as the sensor writes it:
eight hexadecimal digits, so `00000220` is 544, and any value after `0x`. A
shorter run of digits (`220`) could be hexadecimal or decimal, so it is not
read, and the row counts it as a number it cannot read; `settings:
group_number_base: hex` or `decimal` says how the export writes its numbers,
and then every such value is read that way. A value with a character that is
not a hexadecimal digit is a name, and a `BUILTIN\` prefix is dropped. Where
a row gives both, the number is used. A number is named only where Microsoft's
list of well-known security identifiers names it, 45 groups: the built-in local
groups (`S-1-5-32-544` Administrators, 545 Users, 555 Remote Desktop Users and
so on) and the domain groups (512 Domain Admins to 527, 553, 571 and 572). The
list, with its address, is in `readers/_windows_groups.py`. A number it does
not list, such as an
account's (500, 501, 502) or a group someone created (1000 and above), stays a
number and is never given a name. A name is matched to the list ignoring case.
The export carries no domain identifier, so a number does not show whether the
group is the machine's own or a domain's.

**Rows** (data state `identity`, all `n/a`):

| Row | Flag and `extra` |
|---|---|
| `Machines accepting remote interactive sign-ins` (logon type 10) | `remote-interactive-hosts:<n>`; the machines, accounts and events, and the machines with any sign-in |
| `Machines receiving cleartext sign-ins` (logon type 8), written at zero too | `cleartext-logon-receivers:<n>`; the succeeded and failed events and the receiving machines by name |
| `Sign-in event scope` | `scope-observed-not-enumerated`; the events per logon type, the machines that recorded a network logon (type 3), and the failures with no logon type |
| `Local group membership changes` | `local-group-changes:<machines>`; the events and machines per event name, the rows identifying the account, whether any row names the group, and `standard` NZISM v3.9 16.6.10.C.02 (SHOULD: log "system user and group additions, deletions and modification to permissions"). Where rows name the group, the notes say how many additions and removals touched Administrators (544) and on how many machines, then the same for each other documented group, then how many rows name a group with no documented name. In `extra`: `group_<number>_<event>_events` and `_hosts` and `group_<number>_hosts` for 544 and every other documented group that appears, `groups_documented`, `group_rows_documented`, `group_rows_undocumented`, `group_events_undocumented`, `groups_undocumented`, `group_rows_unidentified` (no group), `group_rows_unreadable` (a number whose base is not clear) and `group_number_base` |

**Coverage gaps.** No sign-in export; no group change export; and a group
change export in which no row names the group, since then how many changes
touched an administrators group is unknown. Where only some rows name it, the
row and a second gap say how many do not, and the counts are a floor. **Cannot see.** Sign-ins to
machines without the sensor or to cloud services; the time of each event
(the exports hold counts, and the period is the query's).

### `falcon_endpoint_events`

**Reads** USB devices connected and removable storage mounted (`input:`),
and sensor tampering and unsigned access to the credential process
(`settings: sensor_events:`), each a LogScale export.

```yaml
plugins:
  - name: falcon_endpoint_events
    input: inbox/falcon/devices.csv
    settings:
      sensor_events: inbox/falcon/sensor-events.csv
```

```
// USB devices and removable storage, one row per event, machine and device
in(field="#event_simpleName", values=[DcUsbDeviceConnected, RemovableMediaVolumeMounted])
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([#event_simpleName, aid, ComputerName, DeviceManufacturer, DeviceProduct], limit=max)
```

```
// Sensor tampering and unsigned access to the credential process, per event and machine
in(field="#event_simpleName", values=[SensorTampering, LsassHandleFromUnsignedModule])
| match(file="aid_master_main.csv", field=aid, include=[ComputerName], strict=false)
| groupBy([#event_simpleName, aid, ComputerName], limit=max)
```

| Export | Field | Default heading |
|---|---|---|
| devices | `event`, `sensor_id`, `machine`, `manufacturer`, `product`, `count` | `#event_simpleName`, `aid`, `ComputerName`, `DeviceManufacturer`, `DeviceProduct`, `_count` |
| sensor_events | `event`, `sensor_id`, `machine`, `count` | `#event_simpleName`, `aid`, `ComputerName`, `_count` |

**Rows** (data state `discovery`, protocol `endpoint-event`, all `n/a`):

| Row | Flag and `extra` |
|---|---|
| `Removable storage mounted` | `removable-storage-mounted:<machines>`; the events, machines, rows, rows naming the device, and `standard` NZISM v3.9 13.3.6.C.02 (MUST: "prevent unauthorised media from connecting to a system") |
| `USB devices connected` | `usb-devices-connected:<machines>`; the events, machines and named makers. Whatever kind of USB device the event records, not only storage |

**The sensor event counts are a gap, not rows.** Either event type is what
interference or credential theft would produce, and either may also have an
ordinary cause; the export carries nothing that tells them apart, so the
counts go into one
`not-measured` gap until the events are triaged against the platform's
detections. **Coverage gaps:** no device export; no sensor event export; the
counts. **Cannot see.** Whether a device was authorised or blocked, what was
copied, or whether the media was encrypted: the rows are evidence of use,
not of a device control.

### `falcon_zta`

**Reads** the sensor's `ZeroTrustHostAssessment` events: each machine's
answers, `yes` or `no`, to the assessment's items. One row per machine, from
its latest event.

```yaml
plugins:
  - name: falcon_zta
    input: inbox/falcon/zero-trust.json
    settings:
      # Optional: other exports typing each sensor's machine, read as falcon reads them.
      # host_types: [inbox/falcon/host-list.csv]
      # columns: {host_types: {sensor_id: "<heading>", machine_type: "<heading>"}}
      # controls: {<item>: <flag>}   # replaces the graded items below
```

```
// Each machine's latest assessment, as its raw event
event_type=ZeroTrustHostAssessment
| groupBy([aid], function=selectFromMax(field="@timestamp", include=[@timestamp, @rawstring]),
          limit=max)
```

Download the results as JSON (an array, or one object per line) or CSV. A
row may hold the event as JSON under `@rawstring`, be the event itself, or
hold it flattened as `assessments.<item>` and `scores.<name>` columns. More
than one event per machine is fine: the one with the latest `@timestamp` is
kept. A row with no readable event or sensor ID is counted in a gap.

**The grade** reads sixteen Windows items and `firmware_is_uefi`, in four
groups: verifying what the machine boots (`secure_boot_enabled`,
`firmware_is_uefi`, `uefi_memory_protection`, `hsti_available`,
`smm_protections`), enforcing code signatures while it runs
(`hvci_enabled`, `hvci_strict_mode`, `kmci_enabled`,
`test_signing_disabled`, `secure_kernel_running`), protecting key material
in memory (`credential_guard_running`, `vsm_available`,
`secure_mor_available`) and guarding that memory against direct memory
access (`dma_guard_enabled`, `iommu_available`, `iommu_in_use`,
`mbec_available`). Each `no` raises its own flag (`no-secure-boot`,
`test-signing-enabled` and so on; the reader's `CONTROLS` lists them).

| Row | Grade |
|---|---|
| `Platform integrity — <machine>` (data state `platform-integrity`) | `weak` when a graded item answers `no`; `acceptable` when every graded item the machine carries answers `yes` (never `strong`: these are switches); `unknown` with `unreadable-assessment:<item>` for an answer that is neither, or with `not-assessed:platform-integrity` when the machine carries no graded item. An item the machine lacks is `not-assessed:<item>`, never a `no`. `firmware_is_uefi` answering `no` adds `secure-boot-impossible-legacy-bios`: Secure Boot needs UEFI, so the remedy is new firmware or hardware |

`extra` holds every assessment item (as `zta.<item>`), the `scores`, the
sensor ID, the operating system and product, and the machine type: the
assessment's `product_type_desc`, unless every `host_types` export gives the
sensor one other type (ignoring case), with the assessment's kept as
`host_type_reported` and the basis as `host_type_basis`.

**Coverage gaps.** No export read; rows that could not be read; machines
carrying no graded item, by platform. **Cannot see.** Machines without the
sensor; what each item tests beyond its name (no public definition was
found); disk encryption, which these items do not cover.

### The CrowdStrike Falcon drive encryption and coverage readers

`falcon_disk_encryption`, `falcon_estate_coverage` and the annotation
`falcon_environment` read what the Falcon console and sensor say about the
machines themselves: whether their drives are encrypted, how many machines
carry the sensor against everything discovery sees, how far the "covered"
count can be trusted, and, from host groups, which machines are production.

**Headings.** Most of these inputs are console list exports, and no public
description of the console's headings was found, so their default headings
are plain names of takestock's own; name an export's own with `settings:
columns:`. The host list's defaults are the field names of the API's host
record as Elastic's integration shows it, except `groups` and
`criticality`: that record's `groups` holds group IDs, not names, and it
carries no criticality. Headings match ignoring case, spaces and hyphens,
and a cell holding `--` is read as blank.

Where each name comes from (read on 4 November 2026, New Zealand time):

| Name | Public source |
|---|---|
| Host record fields: `hostname`, `device_id`, `agent_version`, `product_type_desc`, `platform_name`, `reduced_functionality_mode` (shown as `no`), and `groups` holding group IDs | Elastic's CrowdStrike integration on GitHub (`elastic/integrations`, `packages/crowdstrike/data_stream/host`), sample record `_dev/test/pipeline/test-host.log` |
| `SensorHeartbeat` event, carrying `aid` | the same integration's Falcon Data Replicator samples (`data_stream/fdr/_dev/test/pipeline/test-fdr.log`) and its event categorisation (`elasticsearch/ingest_pipeline/categorize.yml`) |
| `@timestamp` (milliseconds since 1 January 1970, UTC); `_count`, `groupBy()`, `selectLast()` (`selectLast([@timestamp])` is equivalent to `max(@timestamp)`) | the LogScale documentation (*Event Fields*, and the *CrowdStrike Query Language* function pages at library.humio.com) |
| `could-not-test`, `not-measured` | takestock's configuration register schema (`cmdb-schema.yaml`, `absence_reason`) |

No public CrowdStrike description of reduced functionality mode was found,
so these readers say only that such a machine counts as covered.
The value `yes` meaning a sensor is in the mode is read as the opposite of
the sample's `no` (`settings: rfm_yes:` names others).

### `falcon_disk_encryption`

**Reads** a CSV with one row per machine (or per machine and network
adapter) giving its drive encryption state, such as the console's drive
encryption view.

```yaml
plugins:
  - name: falcon_disk_encryption
    input: inbox/falcon/drive-encryption.csv
    settings:
      # Optional: the m365_bitlocker reader's main export, so its devices are not reported twice.
      # escrow: inbox/intune/bitlocker-keys.csv
      # encrypted: [encrypted]       # status words meaning encrypted (the default)
      # unencrypted: [unencrypted]   # and not encrypted (the default)
      # columns: {machine: "<heading>", status: "<heading>"}
```

| Field | Default heading |
|---|---|
| `machine` | `hostname` |
| `platform` | `platform` |
| `status` | `encryption_status` |
| `encrypted_count` | `encrypted_drives_count` |
| `unencrypted_count` | `unencrypted_drives_count` |
| `encrypted_drives` | `encrypted_drives` |
| `unencrypted_drives` | `unencrypted_drives` |

The status is compared whole, ignoring case, so `Unencrypted` is never read
as encrypted.

| Row | Grade |
|---|---|
| `Drive encryption <machine>` (at rest, `fde`) | `strong` when the status is encrypted and no volume is unencrypted; `weak` with `drive-unencrypted` when the status is unencrypted, or volumes are unencrypted and none encrypted; `weak` with `drive-partially-encrypted:<n>` when both; `unknown` with `ungraded:drive-encryption:<status>` otherwise. `key-custody-unknown` when an `escrow` export is read and does not name the machine |
| `Drive encryption scope` | `n/a`, `scope-platform-limited`; `scope-yielded-to-key-custody:<n>` for the rows left to the key-custody reader. `extra.machines` and `hosts_count` are the export's row count, rows with no machine name included; `extra.distinct_hosts` is the machines |

**Recovery keys.** A machine the `escrow` export names is left to
`m365_bitlocker`, which reports its encryption and recovery keys together;
it is counted on the scope row. The informational flags are
`key-custody-unknown`, `scope-platform-limited` and
`scope-yielded-to-key-custody:`. **Coverage gaps.** No export read; and,
without an `escrow` export, the recovery-key half unanswered. **Cannot
see.** Machines and platforms the export does not list; where a recovery
key is held, without `escrow`.

### `falcon_estate_coverage`

**Reads** the sensor-managed host list (`input:`) and, each optional, the
lists named in `settings:` below. Every row is `n/a` (data state
`discovery`, protocol `inventory`).

```yaml
plugins:
  - name: falcon_estate_coverage
    input: inbox/falcon/hosts.csv
    settings:
      discovered: inbox/falcon/discovered-assets.csv   # every asset discovery reports
      # rfm: inbox/falcon/hosts-with-rfm.csv          # when the host list lacks the mode
      heartbeats: inbox/falcon/heartbeats.csv          # the query below
      unsupported: inbox/falcon/unsupported-assets.csv
      # silent_days: 7
      # criticality_unset: [<the console's word for no criticality>]
      # unreviewed: [<the review status meaning not yet reviewed>]
      environment: &environment
        production: [live]
        non_production: [pre live, sandbox]
      # columns: {hosts: {groups: "<heading>"}, discovered: {manufacturer: "<heading>"}}
  - name: falcon_environment
    input: inbox/falcon/hosts.csv
    settings:
      environment: *environment
```

| Export | Field | Default heading |
|---|---|---|
| `hosts` (and `rfm`) | `machine`, `sensor_id` | `hostname`, `device_id` |
| `hosts` | `sensor_version`, `machine_type`, `platform` | `agent_version`, `product_type_desc`, `platform_name` |
| `hosts` | `groups`, `criticality` | `host_groups`, `criticality` (takestock's own) |
| `hosts` (and `rfm`) | `rfm` | `reduced_functionality_mode` |
| `discovered` | `manufacturer` | `manufacturer` |
| `heartbeats` | `sensor_id`, `timestamp`, `count` | `aid`, `@timestamp`, `_count` |
| `unsupported` | `name`, `manufacturer`, `confidence`, `review_status`, `last_seen` | the same names |

The heartbeat query, one row per sensor with its latest heartbeat:

```
#event_simpleName=SensorHeartbeat
| groupBy([aid], function=[selectLast([@timestamp]), count()], limit=max)
```

It was written from the sources above and has not been run here; adapt it
if a field is named differently in your tenant.

| Row | Flags |
|---|---|
| `Estate coverage` | `estate-coverage:<percent>`: sensored machines (counted by sensor ID, else name) against discovered assets |
| `Discovered device vendors` | `vendor-unattributed:<n>`: rows naming no manufacturer, so every vendor count is a floor; names are folded across company suffixes and punctuation |
| `Sensor version spread` | `sensor-versions:<n>`, with how many sensors are not on the newest version present (versions compared number by number), and the machine types and platforms |
| `Asset criticality assignment` | `criticality-unassigned:<n>`: values listed in `criticality_unset` (no default) |
| `Environment labelling`, when `environment` names words | `environment-census:<n>` machines placed; `environment-contested:<n>` |
| `Sensor reduced-functionality mode` | `sensor-rfm:<n>`, naming the machines; read from `rfm`, else from the host list when it has the column |
| `Sensor heartbeat recency` | `sensor-silent:<n>`: latest heartbeat more than `silent_days` (default 7) before the newest in the file; with sensors not in the host list, and host-list machines that sent none |
| `Discovered devices that cannot take the sensor` | `unsupported-discovered:<n>`, with vendors, confidence values, and how many were reviewed when `unreviewed` is set |

Every flag but `criticality-unassigned:` is informational.

**Environments.** A group name is compared as lower-case words (anything not
a letter or digit separates them), and each word or phrase in `environment`
matches whole words. Non-production phrases are matched first and taken
out, so `pre live` marks `Pre-Live Kiosks` non-production without its
`live` counting as well. A machine in groups on both sides resolves to production
and is marked contested: labelling a live machine non-production would move
it down a remediation queue. Group names are what the console's operators
chose, so the label is inferred, never reported. With no words named there
is no environment row and no label.

**Coverage gaps.** The host list, the discovered list or both not read, since
`Estate coverage` needs both and is then not written; the discovered assets
that carry no sensor (`extent-unknown`), when there are any; and each of `rfm`,
`heartbeats` and `unsupported` not read. **Cannot see.** Inside any machine
without the sensor; what a sensor still does in reduced functionality mode;
which discovered devices belong to the organisation; the heartbeat query's
start (the file holds each sensor's latest heartbeat only).

### `falcon_environment`

An **annotation** ([`PLUGINS.md`](PLUGINS.md)): it writes no rows, and after
grading puts `extra.environment` on every other reader's row that names a
machine in the host list, from the same `environment` setting as
`falcon_estate_coverage` (share it with a YAML anchor, as above). takestock's
configuration register reads the key as each machine's `environment`.

A row is matched by its `extra.aid` (sensor ID), then by its `host`,
ignoring case; a name worn by several sensors whose labels disagree matches
nothing. Rows that are not about a machine are never labelled: certificates,
credentials (`key-material`), third parties, mail authentication, declared
asset classes (`estate`) and `ct_dns` name rows.

The label holds `value` (`production`, `non-production` or blank),
`absent` (for a blank value: `could-not-test` for a machine in no group,
`not-measured` for one whose groups name no environment), `note`,
`contested` (`yes` or blank), `valid_at` (the host list's file date),
`source` and `source_name`. **Coverage gap:** a host list that gives no rows.

### Readers of the run itself: `estate`, `endpoint_coverage` and `privileged_coverage`

These three read no export. They run late, after every other step, and read
the rows the observation has already produced (`docs/PLUGINS.md`, *When steps
run*). Each raises gaps that say **nothing looked**; none judges an asset.

### `estate`

A `general` plug-in. It checks a declaration the profile holds, **the
declared asset classes**, against the run, and writes one row per class.
Every other check notices an instrument that exists and fails or comes back
short; none notices a class of equipment that nothing was ever pointed at,
because such a class writes no rows and fails nothing.

```yaml
plugins:
  - name: estate
    settings: {key: asset_classes}      # optional: the profile key that holds the list
asset_classes:
  - name: Edge firewalls
    crypto: [IPsec VPN, TLS management interface]
    collect: ike_scan/tls_scan
  - name: Backup appliances
    crypto: [data at rest]
    collect: none
```

| Entry field | Means |
|---|---|
| `name` | The class |
| `crypto` | The cryptography the class is expected to hold. Shown on the row; never graded |
| `collect` | The instruments meant to serve the class, separated by `/`, each as the `source` its rows carry: a built-in collector's module name (`tls_scan`) or a plug-in's name. `none`, `-` or blank says a person looked and no instrument serves the class. A hyphen reads as an underscore, and a `(planned)` marker is ignored |

`settings:` takes `key` (the profile key holding the list, default
`asset_classes`) and `discovered_vendors` (a mapping of vendor name to the
number of devices a discovery export saw, see below).

**The row** has `data_state` `estate`, source `estate`, no date (a
declaration is not an observation) and no cryptographic content. It answers
one question, whether an instrument is pointed at the class and produced
anything. `extra.estate_state` is one of:

| State | Means | Verdict | Gap kind |
|---|---|---|---|
| `no-instrument` | the declaration names no instrument, or only ones this run does not have | `unknown` | not-collected |
| `instrument-not-run` | every named instrument exists and did not run: a collector the run skipped (offline, or no probing authorised), or a declared plug-in that did not run or had not run when `estate` read the run (see below) | `unknown` | could-not-test |
| `instrument-unmeasured` | every named instrument ran, but sent no probe because it had no scanner, so it wrote only placeholder rows (`source_class` `unknown`) | `unknown` | not-collected |
| `instrument-silent` | every named instrument exists and wrote nothing | `unknown` | could-not-test |
| `instrument-partial` | some named instruments wrote rows and others did not | `unknown` | could-not-test, low-fidelity |
| `instrumented` | every named instrument wrote rows | `n/a` | none |

Placeholder rows are not counted as output, so an instrument that sent no
probe never makes its class read `instrumented`. The row also holds
`declared_crypto`, `collectors_declared`, `collectors_live`,
`collectors_silent`, `collectors_unbuilt`, `collectors_unprobed`,
`attributed_assets`, `declared_planned` and `dark`.

**Attribution is derived, never guessed.** An instrument named by exactly one
class is exclusive to it, and its rows are that class's (flag
`estate-evidenced:<n>`). An instrument several classes name is shared (flag
`instrument-shared:<name>`) and claims no count. No host name, address or
vendor string is read to place a row in a class. A `(planned)` marker on an
instrument the run has is reported (`declaration-stale:planned-but-built:<name>`)
and not believed.

**Which instruments exist** comes from the run record: every registered
collector's module and every declared plug-in are *built*; a collector the
observation skipped is *skipped* unless another entry for the same module ran,
and a declared plug-in that did not run is *skipped* too. An instrument that
never ran has not "produced nothing", so a plug-in named in a class's `collect`
reads `instrument-not-run`, not `instrument-silent`, when any of

* the run records it as `not-run`: the file named as its `input:` was not
  supplied, or its step stopped;
* the run records it as `ran`, the profile gave it no `input:`, it has no
  default one, and it wrote no rows: its step was called with nothing to read
  and said so in its own gap; or
* the run records it as `pending`: its turn comes after `estate`'s (a coverage
  check or a late step listed after it), so it had not run when `estate` read
  the run, though it does run later in the same observation.

The second is judged only for takestock's own readers that write rows (a
coverage check or an annotation writes none by design, and a plug-in the
profile names by `module:` or `path:` has a default input `estate` cannot see),
and only when it wrote nothing: a plug-in given no input that read its settings
and wrote rows is *instrumented*. A plug-in given an input that wrote nothing
ran and found nothing, so it stays `instrument-silent`.

The third is worded as what it is. Where every instrument a class names did
not run, the row, its note and its gap say the plug-in *had not run when
`estate` read the run (its turn comes after `estate`'s)*, never that it "was
not run in this observation", and the gap's
remedy is to declare the plug-in before `estate` or to read the class from that
plug-in's own record. The row carries `extra.collectors_not_yet` naming it. It
keeps the state `instrument-not-run` and the flag `instrument-not-run:<name>`:
nothing from that plug-in was counted, which is what the state says. In a
class where another named instrument ran, the flag still reads
`instrument-not-run:<name>`. A *silent* class's gap says the plug-in had not
run yet, but its note lists it among the instruments that produced nothing. A
*partial* class's note and gap list it among those that produced none. It is
judged only for takestock's own readers, named in the profile without
`module:` or `path:`, whose kind is known. An annotation is not judged: it runs
after grading, so it is always `pending` when `estate` reads, and a class that
names one reads as before (`instrument-silent`). `estate`'s own entry is
`pending` for as long as it reads, and is not counted: a class that names
`estate` reads as `instrument-silent`, since it has written no rows when it
reads.

**The other direction.** With `discovered_vendors` supplied, a vendor no
class names is a gap carrying its count. With none supplied, a gap says the
declaration was not checked against what is on the network.

The plug-in's record in `summary.json` holds `declared_classes`, `dark`,
`dark_count`, `by_state`, `stale_declarations` and `not_run`.

**Cannot see.** Whether an instrument that wrote rows measured the *right*
equipment: a row count is not coverage of a class, which is why a shared
instrument claims no count.

### `endpoint_coverage`

A `coverage-check` plug-in: it writes no rows, so no verdict, count or
denominator elsewhere moves. It keeps a short working list of endpoint control
families (`takestock.readers.endpoint_coverage.FAMILIES`, takestock's own
list and not any framework's) and says, for each, whether any instrument
produced evidence of it and for how many of the devices the run reached.

| Family | Evidenced by (`source`) |
|---|---|
| `agent-coverage` | `falcon_estate_coverage` |
| `platform-integrity` | `falcon_zta` |
| `disk-encryption` | `falcon_disk_encryption`, `m365_bitlocker` |
| `key-escrow` | `m365_bitlocker` |
| `software-inventory` | `falcon_software` |
| `patch-state` | `falcon_vulnerabilities` |
| `remote-management` | `winrm_config` |
| `fleet-trend`, `configuration-baseline`, `application-control`, `removable-media`, `device-retirement` | none shipped: add one with `evidence:` or exclude the family |

```yaml
plugins:
  - name: endpoint_coverage
endpoint_control_families:
  exclude: [removable-media]                    # a control this organisation does not operate
  evidence:
    configuration-baseline: [compliance_report]  # a plug-in's rows that evidence a family
```

An id in either list that names no family is reported as a gap, because a
typo would otherwise suppress nothing and read as a clean answer.

**Devices.** A row is a reading of a device when its `source` is one a family
names and it carries `extra.aid` (a sensor identifier) or a `host`. Two
identifiers on one row are one machine, merged across rows, so two exports
naming a machine differently are not counted twice. A row with neither (a
fleet count, a product total) is aggregate and adds no device.

**Gaps**, each starting `Endpoint coverage —`:

| Gap | When | Kind, nature |
|---|---|---|
| `control family unreached` | no instrument wrote a row for the family; carries the device count | not-collected, no-data |
| `control family fleet-level only` | rows exist and none names a device | extent-unknown, low-fidelity |
| `control family partly reached` | the family covers `n` of `N` devices | extent-unknown, no-data |
| `support horizon` | devices with no support status for the operating system they run | extent-unknown, low-fidelity |
| `management record` | devices a sensor reached that no device-management export (`m365_bitlocker`) lists; silent when no such export ran | extent-unknown, no-data |
| `profile` | an id in `endpoint_control_families:` names no family | could-not-test |

The support gap is read after the profile's `lifecycle: support_status:`
block and the bundled Windows table are applied to copies of the rows, the
same two steps an observation applies afterwards, so it reads what the
finished rows will carry. A device with no row from a family's instrument
is a device nothing measured, never a device that failed the control.

**Cannot see.** A control no listed instrument reads, until a profile adds
one; whether a device outside a management export is managed by something
else.

### `privileged_coverage`

A `coverage-check` plug-in: it writes no rows, so no count, verdict or
denominator elsewhere moves. It asks one question of each declared supplier:
who can act with privilege inside it, how that privilege is granted and
removed, and what happens to it when the relationship ends. No instrument
that probes a listener can answer that for a hosted service, because the
tenancy exposes none, so the gap is not a probe that failed. It is a
question nothing in the run can answer, and more scanning will not change
that.

```yaml
plugins:
  - name: privileged_coverage
    settings:
      privileged_sources: [vendor_admin_export]   # optional: more instruments whose rows answer
      declared_lists: [asset_classes, partners]   # optional: lists whose names count as declared
third_party:
  - name: Translation Co
    role: language-services
    uses: [document translation]
    domains: [translation.example.net]
```

**One gap per supplier.** The `third_party:` list is finite, so each gap names
its supplier, what the profile says it is used for, the three questions, and
the population (`one of n declared suppliers out of N`). Kind `not-collected`,
nature `low-fidelity`: a record exists and is too coarse to settle the
question. A supplier is *answered*, and raises none, when any row in the
privileged lens has a `host` that is one of its declared domains or a name
under one; this is deliberately generous, because a gap for a supplier with
partial evidence would overstate what is missing. The lens is a row whose
`data_state` is `identity`, whose `source` is `falcon_accounts`,
`falcon_logins`, `falcon_logon_events`, `entra_app_credentials` or one
`privileged_sources` names, or that carries a flag starting `privileged-`,
`privilege-`, `admin-`, `credential-` or `shared-credential`. With no
`third_party:` list there is no population and no supplier gap: the check
never says that privileged access as a whole is unmeasured.

**One gap for the parties no declaration knows.** The information-sharing
register `flows` reads (at the path its channel map declares) names outside
parties. A party that shares no word of more than three characters with a
supplier's name or domains, or with a name in the lists `declared_lists`
names (default `asset_classes` and `infrastructure`), has never been asked
who inside it can act. It is one gap, not one per party, because the party
column can mix organisations with categories of people. The count is exact and
the first twelve names are given. Kind `extent-unknown`, nature `no-data`. Values
that name no organisation (blank, `n/a`, `none`, `tbc`, `unspecified`, `-`)
are not parties, and a party spelt twice counts once. With no register, or one
that cannot be read, the check is silent: `flows` already says so.

Every gap starts `Privileged access coverage —`, a prefix no other check uses.

**Cannot see.** Who administers a hosted service, or whether a party the
register names holds data at all.

### `software_support`

A `general` plug-in. It reads the files a software census produced and writes
the rows takestock's configuration register turns into **Software Release**
items (`docs/CMDB.md`, *Releases a row lists*), so a release reaches the
register with its vendor's support date and any catalogued exploited defect
open against it.

**The inputs** are four CSV files and a manifest that names them. The manifest
is `<profile stem>.software-census.yaml` beside the target profile, found by
convention:

```yaml
output: census.csv                    # one row per source, product and version
support:
  output: census-support.csv          # each census row graded against a vendor lifecycle
  as_of: 2030-03-01                   # the date every band is read on
  superseded_by_measurement:          # optional
    - {line: wdg-os-3, declared_source: portfolio,
       measured_sources: [agent-hosts], measured_product: Widget OS}
  declaration_notes:                  # optional: one sentence for a lifecycle line
    - {line: wdg-os-3, note: "Support is extended by contract."}
vulnerabilities:
  products_output: vuln-products.csv  # exploit counts per product and version
  kev_output: vuln-catalogue.csv      # one row per catalogued defect
  dated: 2030-02-10                   # the date of the vulnerability export
```

Paths are relative to the manifest. The columns read are:

| File | Columns |
|---|---|
| census | `source`, `source_date`, `kind`, `vendor`, `product`, `version`, `population`, `population_unit`, `installs`, `seen_within_90_days` |
| support | `source`, `kind`, `product`, `version`, `line`, `matched_by`, `as_of`, `band_at_as_of`, `condition_at_as_of`, `holds_until`, `vendor_sources` (what `takestock.lifecycle.derive_census_support` writes) |
| vulnerability products | `product`, `version`, `hosts_open`, `cves_open`, `kev_listed_cves`, `kev_detail` (`CVE-2099-1 (added 2030-01-02, due 2030-01-23); …`) |
| catalogue | `cve`, `catalogue_vendor`, `catalogue_product`, `known_ransomware_use`, `hosts_open` |

Other columns are ignored. `takestock census` and `takestock vulnerabilities`
write these files from the organisation's exports
([`SOFTWARE-CENSUS.md`](SOFTWARE-CENSUS.md)), and another tool may. `settings:
lifecycle:` names the lifecycle table the support bands were read from,
relative to the workspace; by default it is `data/software-lifecycle.yaml`
(takestock's, or a workspace copy), which also supplies each line's own product
names and end dates.

**A release is written only where a decision hangs on it:** the vendor band on
the manifest's `as_of` is end-of-support or end-of-life, or security-only only
under a paid condition (which means the unconditional date has passed); or the
vulnerability export names a catalogued identifier open on at least one host.
Every other spelling stays a counted population on the scope row.

**A release is the vendor's version line.** Every spelling the lifecycle table
maps to one line becomes one release, named by the vendor's own product names
in the table and never by a pattern matched over the spellings; it lists the
spellings it covers and their counts. A spelling mapped to no line, or to
more than one, stays its own release and carries the reason. A count is in
its source's own unit (hosts, devices, virtual machines, systems, installs,
documents) and is never summed across sources; defect identifiers are
unioned across a line's spellings, never added.

**Whose attribution.** The join matches an identifier on the export's own
product and carries the catalogue's own vendor and product beside it, never
matched on. Where they differ that is a fact about the export, and every row
that states a count says so.

**Rows.** One per release (`data_state` `discovery`, protocol
`software-lifecycle`, source `software_support`, dated the manifest's `as_of`),
with `extra.releases` in the shape the register reads and `extra.software_release`
holding the populations, the reason it was written and the attribution; then
one scope row, `extra.software_support_scope`, counting the census rows and
spellings, the releases and the spellings left as populations. A declaration a
hand-kept source makes is *superseded*, and carries no support finding, where the
named measuring sources have census rows for the measured product and none of
their support rows grades to the declared line.

**Gaps.** No manifest, or an output it names that is not read, is one
`not-collected` gap and no rows. A support file with headings and no rows is
read, with a gap: the releases with an exploited defect open are still written.
Vulnerability rows for one spelling, case and spaces aside, are put together with
every identifier kept, and a gap says so; another names a row that counts more
catalogued defects than it names. A lifecycle table named by `settings:` that is
missing, is not valid YAML or is not a mapping is one `could-not-test` gap and no
rows. A number that cannot be read is in no population.
Census rows whose source starts `observation-` restate an earlier run and are
ignored.

**Cannot see.** Which version a machine runs where the census names only a
product; a defect the export does not catalogue; support a vendor has extended
by a contract nobody has shown.

### `flows`

An `annotation` plug-in. A register of what the organisation shares (one row
per **flow**: which outside party, which direction, what classification,
which **channels** it travels by) says what leaves and to whom. An observation
says how strong the channels are. `flows` joins them, so a finding reads "this
old cipher on the supplier link underlies 7 recorded flows that carry customer
records to 3 partners" rather than naming a protocol alone.

```yaml
plugins:
  - flows                     # settings: {map: path} names another map file
```

The join key is one thing: a **declared channel map**,
`targets/<stem>.flows.yaml` beside the profile, which says what each channel
token in the register means in terms an instrument can find: a host (and
optionally a port) or a protocol. Party, direction, classification and
compliance flag ride along and are never matched on. The map is judgement
written down, not measurement, and nothing here upgrades it to evidence.

**The register** is one of:

* a CSV file (`.csv`) with a header row;
* a JSON file holding an array of rows, or an object whose `flows` key holds
  one;
* a page or script that assigns the array to a constant named `RAW`
  (`const RAW = [...];`).

A CSV file is checked [as the readers' exports are](#when-an-export-is-not-whole):
it needs a `channel` column, and what is not read of it is a coverage gap.

Rows are mappings of these columns, read by name. Any further column is kept
untouched in the payload's `extra`.

| Column | Means |
|---|---|
| `flow_id` | The flow's identifier. Defaults to its position |
| `direction` | `Inbound` or `Outbound`, case ignored |
| `external_party` | The organisation at the other end |
| `channel` | One channel token, or several separated by `;`: a flow naming three rides all three |
| `classification` | The flow's classification, by default one of the New Zealand Protective Security Requirements levels: `UNCLASSIFIED`, `IN-CONFIDENCE`, `SENSITIVE`, `RESTRICTED`, `CONFIDENTIAL`, `SECRET`, `TOP SECRET`. A trailing `???` is a marker some registers use for an unknown or doubtful value; it is kept as `classification_certain: false`, and a blank value is also not certain |
| `compliance_flag` | The register's own compliance column, cross-tabulated against the kinds below |

```json
[
  {"flow_id": "F01", "direction": "Outbound", "external_party": "Acme Freight",
   "channel": "Partner file drop; Courier", "classification": "IN-CONFIDENCE",
   "compliance_flag": "compliant", "purpose": "orders"}
]
```

**The map** (`<stem>.flows.yaml`, an overlay: never read as a profile):

```yaml
register:                                  # echoed into the payload, as text
  path: inbox/flows-register.csv           # default inbox/information-flows.json
  source: Example Widgets flows, January 2030
  issued: 2030-01-15
data_requests:                             # who could answer each request id
  R1: {title: Customer portal address list, owner: the web team, asked: 2030-01-20}
  R2: {title: Scanner vendor connection statement, owner: the logistics team}
classification:                            # optional: replaces the default scheme
  scale: [OFFICIAL, OFFICIAL-SENSITIVE, SENSITIVE]   # lowest first
  floor: OFFICIAL-SENSITIVE                # from here a flow counts as sensitive
channels:
  Partner file drop:
    kind: measured
    legs:
      - {leg: file server, host: files-01.example.test, port: 22}
  Build handover:
    kind: measured-partial
    legs:
      - {leg: build server, host: build-01.example.test}
    unmeasured:
      - {what: how keys for encrypted archives are exchanged, gap: R2, scope: control}
  Warehouse sync:
    kind: measured-partial
    legs:
      - {leg: sync gateway, host: sync-01.example.test, protocol: https}
      - leg: handheld-uplink
        measurable: false
        would_measure: the scanner vendor's statement of how handhelds connect
        gap: R2
  Customer portal:
    kind: unjoined
    gap: R1
  Courier:
    kind: not-cryptographic
```

| Kind | Means | Needs |
|---|---|---|
| `measured` | every declared leg joins to a row this observation graded. It may still name blind spots | at least one leg, none unmeasurable |
| `measured-partial` | the measured legs do not stand for the whole channel, and the map says which part they miss | a blind spot with `scope: control`, or a leg with `measurable: false` |
| `unjoined` | the register names nothing a scanner could be pointed at: a data request, never a verdict | a `gap:` request id, and no legs |
| `not-cryptographic` | telephone, paper, post: shown so the classes still add up | nothing else |

A **leg** selects rows by `host` (case ignored), `port` and `protocol` (or
`protocols:`), ANDed; a leg with a host and no port matches every port on it,
and a leg must name a host or a protocol. A leg declared `measurable: false`
names none of them and must say what would settle it in `would_measure:`: a
handheld device that only dials out accepts no connection, so no instrument
sees that hop however long the scan list grows. It joins nothing, and raises its own gap carrying
`would_measure` as the way out. **An unmeasured entry** says what is not
measured and the request id that would close it; its `scope` is `leg` (another
hop), `control` (something riding on a measured transport, such as the cipher on an
archive) or `routing` (not knowing which of several paths is taken).

Every flow lands in exactly one kind (the best-evidenced of the channels it
rides), so the four counts add up to the register's rows.

**Two guards.** A channel token in the register with no row in the map
**raises** and stops the run: reading it as `unjoined` would be silent, and a
coverage figure that quietly dropped would already have circulated. A map that
contradicts itself (an unknown kind, a `measured` channel with no leg, an
`unjoined` one with legs, a `measured-partial` that names nothing partial, a
request with no owner) raises too. A declared leg that matches no row does
**not** raise: it is recorded as unjoined and filed as a gap, and the run
finishes.

**What it writes.** `extra.flows`, one sentence on each row a channel's legs
select ("3 recorded information flows to 2 organisations, 2 at IN-CONFIDENCE
or above — channel: Partner file drop"). Gaps: one per data request (what it
would unblock, how many flows travel that way, and who owes the answer, or
that nobody has been asked), one per declared leg that matched no row
(could-not-test), and one per unmeasurable hop (not-collected). A register the
map names but the inbox lacks is one not-collected gap, never a zero. With no
map there is neither gap nor annotation. The plug-in's record in
`summary.json` holds the whole join: `flows`, `channels`, `by_asset`,
`requests`, `totals` (counts by kind, parties counted as distinct sets and
never summed across channels, sensitive and uncertain flows, directions,
classifications outside the scale) and `compliance_by_class`.

`takestock.flows` holds the same in code (`parse_register`, `open_register`,
`build_channel_map`, `build_requests`, `join`, `build`, `annotate`).

**Cannot see.** That an unjoined channel is insecure (it is unmeasured), that
a measured channel is safe end to end (the legs are the ones somebody
declared; `blind_spots` names the rest), or whether the map's judgement that
a channel is a host is right.
