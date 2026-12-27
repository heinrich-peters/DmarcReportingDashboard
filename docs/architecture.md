# Architecture

## Components and trust boundaries

```text
Mail partners (untrusted XML/ZIP/gzip)
  -> dedicated report mailbox folder
  -> IMAPS with certificate verification
  -> Python importer (unprivileged dmarc user, systemd oneshot + timer)
  -> MariaDB (local Unix socket OR remote host:port over verified TLS)
  -> PHP-FPM (unprivileged dmarc-web user, SELECT-only database account)
  -> Apache (HTTPS + HTTP Basic authentication)
  -> authenticated browser
```

The importer and dashboard are independent clients of the same database.
Neither exposes an administration API. Database setup, account management and
data deletion are separate administrator responsibilities.

Runtime packages come only from Debian 13's default repository. Python uses
`python3-defusedxml` and `python3-mysqldb`; PHP uses PDO MySQL. The dashboard uses
Bootstrap 5 from `libjs-bootstrap5`, served by an authenticated Apache Alias to
`/usr/share/bootstrap-html/css/bootstrap.min.css`. No framework is downloaded
at runtime, copied into the repository, or loaded from a CDN. Bootstrap
JavaScript is unnecessary for the read-only UI and is not loaded.

Apache can serve a dedicated hostname or mount the dashboard at `/dmarc/`
inside an existing HTTPS virtual host. The latter uses a path-scoped Include
without changing the host's document root, certificates or unrelated URLs.
Relative application links, stylesheet URLs and the bundled shield/mail/chart
favicon support either mode. The favicon is served locally behind the same
authentication, with multiple resolutions from 16 to 256 pixels in one ICO.

## Ingestion pipeline

1. Connect to the configured mailbox over verified IMAPS, authenticate, and
   select the folder read-only or read-write according to `processed_action`.
2. Derive a mailbox key from host, port, user, folder and UIDVALIDITY. Use a
   durable UID checkpoint; scan at most 500 UID positions per run.
3. Check message size before fetching with BODY.PEEK. Decode recognized XML,
   gzip and ZIP attachments without extracting archive files to disk.
4. Enforce size, count and structural limits. Reject DTDs/entities. Accept
   legacy RFC 7489 aggregate reports and RFC 9990's
   `urn:ietf:params:xml:ns:dmarc-2.0` namespace.
5. Validate fields used for aggregation: report identity/period/domain,
   policy, IP addresses, positive bounded counts and aligned SPF/DKIM results.
   This is not a full XSD validator. Retain the remaining XML, including raw
   authentication results and override reasons, as escaped detail text.
6. Store all reports from one email in one transaction. Reject conflicting
   duplicate report identities; ignore repeated identical content.
7. Record the email outcome. If configured, move successfully imported
   messages only after commit, using UID MOVE. Retain pending moves for retry.

Malformed input gets a failed receipt and does not block later messages.
Database/network failures fail the run rather than masquerading as success.
The [operations guide](operation.md) explains retry and recovery semantics.

## Database model

| Table | Purpose |
| --- | --- |
| `reports` | Organization/contact/ID, policy domain, UTC interval, published policy, content fingerprint and retained XML |
| `records` | Report-associated source IPs, message counts, dispositions, aligned results and Header From domains |
| `sender_dns` | Cached system reverse names, lookup status and check time per source IP |
| `mailboxes` | UID checkpoint per mailbox identity and UIDVALIDITY |
| `messages` | Durable imported/ignored/failed receipts and pending archive operations |

Records reference reports with cascading deletion. Runtime accounts cannot
delete data. Reports are immutable to the importer; only receipt/checkpoint
tables and sender-name metadata are updated. The importer and DNS backfill
take the same MariaDB advisory lock to prevent concurrent maintenance/import
runs. Existing deployments need the sender-DNS migration.

The report identity is a hash of organization, lowercased contact, report ID
and normalized policy domain, not the date alone. The content fingerprint
ignores indentation and attribute ordering, but not element ordering.

## Dashboard

The PHP application requires Apache-provided `REMOTE_USER` and HTTPS and
accepts GET/HEAD only. Prepared SQL queries use a separate read-only account.
The Bootstrap layout provides date and policy-domain filters, weighted totals,
paginated domain/partner report groups, sender IPs, reporting partners and
escaped XML. Each group combines the policy domain, organization and contact
email across the selected interval, showing distinct report counts, weighted
message totals, separate DMARC and aligned SPF/DKIM pass/fail counts, and the
earliest/latest reporting boundaries. Column headings sort all groups before
pagination, initially by domain. The top sender list also shows weighted
DMARC, aligned SPF and aligned DKIM failure counts. The same classification
and weighting are used in summary cards, grouped rows and individual-report lists.
Drill-down links retain the date/domain filters and lead to paginated
individual reports and sender records.

Sender reverse names are cached separately in `sender_dns`, keyed by source
IP with lookup status/time and up to 16 normalized names. They appear alongside
source IPs in the top sender list and individual report records. New report imports
enrich previously unseen or pending IPs using Debian's `getent hosts`
(`libc-bin`). Each lookup is limited to two seconds, with a total 30-second
DNS budget per importer invocation; deferred IPs remain pending. DNS failure
does not roll back valid reports. PHP only reads cached names and never
performs lookups. A separate backfill command processes existing IPs in
100-address batches with per-address commits and can refresh cached results.
Existing databases require the sender-DNS migration and additional grants.

DMARC passes if **either aligned SPF or aligned DKIM passes**, using
`policy_evaluated`, not raw authentication results or disposition. Date filters
count overlapping reports in full: aggregate counts cannot be prorated.
Distinct report IDs with overlapping periods can overlap statistically.

## Deployment layout

| Location | Contents |
| --- | --- |
| `/opt/dmarc/dmarc/` | Root-owned Python source |
| `/opt/dmarc/www/` | Public entry point and application CSS only |
| `/opt/dmarc/app/` | Private PHP database helper, outside document root |
| `/etc/dmarc/` | Separate importer/dashboard secret configuration |
| `/etc/dmarc/certs/` | Optional database CA PEM; no server private key |
| `/usr/share/bootstrap-html/css/` | Debian-maintained Bootstrap assets |
| `/etc/systemd/system/dmarc-import.*` | Sandboxed importer service and timer |
| `/usr/share/doc/dmarc/` | Installed documentation and SQL examples |

Application code is kept together under `/opt/dmarc`, but only `www/` is
exposed by Apache. The source export's `public/` files are installed into
`www/`; its private `app/` remains a sibling so PHP's relative helper import
is unchanged. Runtime users cannot modify these root-owned code files.

MariaDB may be local or remote; neither the importer nor the web host needs
a local database server for remote deployments. See
[installation](installation.md) and [security](security.md).
