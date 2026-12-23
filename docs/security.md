# Security

## Threat model and limitations

Email senders, MIME structure, archives, XML and all report fields are untrusted.
The IMAP server, operating system, configured CA files, database administrator
and deployment source are trusted infrastructure. Report contents can be
forged even when transport TLS works. This tool is not an authenticity verifier
or an automatic DMARC policy enforcer.

No implementation can guarantee that attackers will never harm a system.
Keep Debian security updates current, restrict networks/accounts, monitor
capacity and failures, and protect/test backups.

## Transport and credentials

- IMAP uses verified TLS, without plaintext or certificate bypasses.
- Local MariaDB uses a Unix socket; TCP MariaDB requires CA validation and
  hostname verification in both Python and PHP. Use server-side `REQUIRE SSL`
  accounts and a firewall restricted to application hosts as defense in depth.
- Python uses Debian's `python3-mysqldb` and native MariaDB client library.
  Debian's driver exposes TLS enforcement through native client option files:
  the importer creates a mode-0600 temporary file containing only
  `ssl-enforce=1`, `ssl-verify-server-cert=1` and a TLS 1.2/1.3 restriction.
  It passes the configured CA separately, and removes the file immediately
  after connecting, including on failure. No credentials enter that file.
  TLS-disabled servers and untrusted/mismatched certificates are rejected.
  PHP independently requests verified TLS and checks the session cipher.
- Use distinct least-privilege database accounts. The web account is SELECT
  only; importer permissions cannot modify/delete stored reports.
- Keep secrets outside the document root in root-owned, group-readable files
  (0640). Do not pass passwords in shell arguments, log XML/credentials, or
  commit live configurations. CA certificates are public; database server
  private keys do not belong on application hosts.

## Input and resource controls

| Limit | Maximum |
| --- | --- |
| Encoded email | 20 MiB |
| XML document, including stored UTF-8 serialization | 8 MiB |
| Expanded content per email | 20 MiB |
| Reports per email / entries per ZIP | 20 |
| MIME parts | 100 |
| XML depth / nodes | 32 / 200,000 |
| Expanded XML name / attributes per element | 512 characters / 64 |
| XML text, tail or attribute value | 4,096 characters |
| Records per report | 20,000 |
| Message count per record | 1 through 2,147,483,647 |

Limits combine; XML node limits may be reached before record limits. Archives
are never extracted to disk; nested archives, encrypted ZIP entries, DTDs and
entities are rejected. Only structurally validated fields feed aggregation.
The importer systemd service adds memory/CPU/time/process limits and a read-only
filesystem with no elevated capabilities.

Reported IMAP size is checked before body fetch, but a malicious trusted IMAP
server can lie about literal sizes. Service resource limits remain necessary.
Large or sustained valid traffic can still exhaust storage: enforce mailbox
quotas, database capacity alerts, log rotation and retention procedures.

## Web boundary

Apache protects every application/asset URL with Basic authentication over
HTTPS. The dedicated site redirects HTTP without asking for credentials;
existing-host deployments retain their own HTTP-to-HTTPS policy. A dedicated FPM
pool runs as `dmarc-web`; its private Unix socket must not be exposed over TCP
or reused for unauthenticated sites. PHP additionally checks HTTPS and
`REMOTE_USER`; do not populate these from untrusted forwarded headers.

For an existing host, include `dmarc-existing.conf` only inside its HTTPS
virtual host and retain its HTTP-to-HTTPS policy. Authentication and response
headers are scoped to `/dmarc` and `/dmarc/…`, not unrelated URLs. Review
overlapping aliases, catch-all rewrites, proxies, PHP handlers and logging.
Never expose the public directory through a second unauthenticated alias.

SQL uses bound parameters; pagination is validated integer input. Displayed
values and retained XML are HTML-escaped. XML is never parsed by PHP or served
as active XML. Responses disallow script, external resource and frame loading.
Bootstrap CSS is maintained locally by Debian and served behind the same
authentication, with no CDN or JavaScript runtime.

Application queries have a 10-second MariaDB deadline, at most 366 days of
filter range and bounded page sizes. Aggregate scans still grow with data
volume. Put the dashboard behind a VPN/IP allowlist if practical; add
authentication rate limiting at the web/network layer.

Reverse names are untrusted metadata, not proof of ownership, authorization
or DMARC alignment. The importer invokes `/usr/bin/getent` without a shell,
only for validated IP addresses. System DNS/NSS configuration (including
hosts-file aliases) determines the results; no forward-confirmation check is
implied. Returned names are normalized/validated and limited to 16 per IP.
Each lookup has a two-second timeout and importer DNS work has a 30-second
total budget. Errors are logged, cached and do not block report ingestion;
deferred entries remain pending. The explicit backfill command has per-lookup
timeouts but no total DNS budget. PHP performs no DNS queries and escapes
cached names. Keep resolver access/configuration restricted and monitor
cache status and lookup logs. DNS names are stale until explicitly refreshed.

## Deployment and updates

Review ZIP exports before running their installer as root. Extract as an
unprivileged user, never straight into the live application directory. The
script checks expected inputs/destination symlinks, preserves existing
configuration and never automatically modifies the database. Root-owned code
and framework files must not be writable by runtime users.

Only `/opt/dmarc/www` may be a DocumentRoot or web Alias target. Its sibling
`/opt/dmarc/app` and Python source must remain private; credentials stay in
`/etc/dmarc`. The FPM pool permits only the web/helper paths and required
configuration, CA and socket locations, not the entire installation tree.

An installer is not a sandbox for a malicious export or a hostile local user.
Keep its extracted source inaccessible to untrusted writers during deployment.
Files are replaced individually, so use a maintenance window and retain the
previous export/configuration for rollback.

## Privacy and incident response

Source IPs, domains, contact information and report XML may be sensitive.
Restrict dashboard/database/backups, define a retention policy and review
applicable privacy obligations. Access logs omit query strings. Import logs
identify UIDs rather than embedding attacker-controlled report text.

On suspected compromise: isolate affected services, preserve protected logs,
disable the timer, rotate affected IMAP/database/Basic-auth credentials,
investigate the host, restore known-good code/data as necessary, and verify
certificate trust/access boundaries before reactivation.
