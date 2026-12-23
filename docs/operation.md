# Operation

## Routine checks

The timer polls every five minutes with a small random delay. The importer runs
as `dmarc` and the read-only dashboard as `dmarc-web`.

```sh
systemctl status dmarc-import.timer
sudo -A journalctl -u dmarc-import.service
systemctl list-timers dmarc-import.timer
```

Monitor run failures, processing lag, mailbox quotas, database space, certificate
expiry and Apache/PHP logs. The dashboard shows the latest processed receipt
and failed-receipt count; this is **not** a heartbeat for a healthy empty
mailbox. Configure external service monitoring and log rotation.

A run scans at most **500 UID positions**, not 500 extant messages. Large
mailboxes or UID gaps can require many runs to catch up. It handles up to 100
pending archive/retry receipts before scanning new UIDs. The database advisory
lock prevents overlapping importer runs.

For a manual run, use the same unprivileged account:

```sh
sudo -A runuser -u dmarc -- sh -c 'cd /opt/dmarc && /usr/bin/python3 -B -m dmarc.ingest'
```

For remote databases, both runtime accounts need network access to the configured
host/port and read access to the CA PEM. Expired/untrusted/mismatched certificates
must fail; fix the certificate or trust configuration, not verification.

## Message outcomes

- **Imported:** all recognized attachments validated and committed atomically.
- **Ignored:** no supported report attachments; never archived.
- **Failed:** any recognized report is malformed, conflicting or over a limit;
  no report from that message is committed. A failed receipt is recorded and
  the source message remains available for investigation.

Known malformed messages do not prevent later UIDs from being processed.
New rejection warnings and operational failures return a nonzero result.
Errors intentionally exclude attacker-controlled filenames/XML and secrets.
Investigate the UID in a trusted mail client; never open untrusted attachments
with privileged tools.

To retry up to 100 failed receipts in the current UIDVALIDITY:

```sh
sudo -A runuser -u dmarc -- sh -c 'cd /opt/dmarc && /usr/bin/python3 -B -m dmarc.ingest --retry-failed'
```

Persistently invalid early UIDs stay at the front of the retry batch. Investigate
them instead of blindly rerunning retries. Transport/database failures do not
advance the checkpoint beyond uncommitted processing.

## Leave versus archive

`processed_action = "leave"` selects the mailbox read-only and uses BODY.PEEK:
no flags or messages are changed.

`processed_action = "archive"` requires an existing different `archive_folder`
and UID MOVE support. Database commit precedes the move. Failed moves remain
pending for subsequent runs; a lost successful MOVE response can safely be
retried because nonexistent UIDs are a successful no-op. No COPY/delete/
EXPUNGE fallback is used, avoiding removal of unrelated deleted messages.

Changing leave to archive only affects newly processed messages. Changing back
to leave pauses existing pending moves. The tool never retroactively archives
all old receipts or automatically deletes source mail.

UIDVALIDITY, host, port, user or folder changes produce a fresh mailbox identity
and checkpoint. Reports remain deduplicated. A changed identity does not retry
pending moves from the old mailbox.

## Interpreting dashboard data

- Totals are weighted by report `count`, not the number of XML records.
- DMARC passes when either aligned SPF or aligned DKIM passes.
- The summary, domain/partner groups and individual-report lists show separate
  DMARC, aligned SPF and aligned DKIM pass/fail message counts. SPF/DKIM
  failures include authentication or alignment failures; they are not the raw
  authentication results retained in report XML. One mechanism can fail while
  DMARC passes through the other. Messages passing both are counted only once
  in DMARC pass totals.
- `none` disposition does not imply pass; overrides may change disposition.
- Filters use policy domain, not Header From subdomains, and UTC intervals.
- Overlapping reports are counted whole, not prorated to the chosen dates.
- The Reports list has one row per policy domain + reporting organization +
  contact email for the selected dates. Counts are distinct reports; message,
  DMARC, SPF and DKIM pass/fail totals are weighted by record `count`.
  The period columns show the earliest start and latest end, not a guarantee
  of uninterrupted coverage. Use **View reports** to open the individual
  reports, which also show the per-report message counts for each mechanism.
  Open a report identifier to see sender records and retained XML.
  These links and back links preserve the selected date/domain filters.
- Distinct report IDs can overlap statistically. Duplicate identity with
  changed content is rejected; it is not automatically replaced or merged.
- All report contents are receiver claims; spoofed reporting is possible.

No automatic sending-policy changes are performed.

## Sender reverse DNS: migration and backfill

The sending-IP table displays cached reverse names beneath each IP. These are
system resolver results (DNS/NSS, including local hosts-file aliases), not
verified sender identities. Lookups happen during import, not during page
loads. Missing names, lookup failures and pending lookups are shown separately.
Names and negative/error results are cached until an explicit refresh; pending
entries are retried when seen in a new report or by the backfill command.

For an **existing database**, first back up the database/configuration. Stop
the importer and apply the following before deploying the new code:

```sh
sudo -A systemctl stop dmarc-import.timer dmarc-import.service
sudo -A mariadb dmarc < sql/migrations/001_sender_dns.sql
sudo -A mariadb <<'SQL'
GRANT SELECT (source_ip) ON dmarc.records TO 'dmarc_import'@'localhost';
GRANT SELECT, INSERT, UPDATE ON dmarc.sender_dns TO 'dmarc_import'@'localhost';
GRANT SELECT ON dmarc.sender_dns TO 'dmarc_view'@'localhost';
SQL
sudo -A bash deploy/install.sh update
```

Use your database/account names and account host instead of these defaults.
For a remote database, run the migration/grants on that server or use a
certificate-verified administrator connection as described in the installation
guide. The migration is idempotent and adds a source-IP index and DNS-cache
table. Fresh installations already include both in the schema/grants examples.
Do not rerun the `CREATE USER` statements from the initial grants example.

Fill names for existing records, as the unprivileged importer account, without
re-importing mail:

```sh
sudo -A runuser -u dmarc -- sh -c 'cd /opt/dmarc && /usr/bin/python3 -B -m dmarc.backfill_dns --config /etc/dmarc/importer.toml'
```

This command makes no IMAP connection. It takes the existing importer lock, so
keep the timer stopped until it finishes. Every unique IP is processed once;
each result is committed independently. It can be interrupted and rerun to
resume missing/pending entries. Use `--limit 1000` for a bounded batch, then
repeat the default command for subsequent batches. Use `--refresh` to recheck
previously attempted names, including negative/error results; a refresh starts
from the beginning. DNS calls still have a two-second timeout, but this
explicit maintenance command has no 30-second total budget.

The command logs resolved, unavailable and missing-name totals. It exits
nonzero on resolver timeouts/system errors or operational failures; normal
negative lookups are not errors. Negative results reflect the system resolver's
answer and cannot reliably distinguish NXDOMAIN from every transient resolver
failure. The importer logs enrichment failures but continues importing reports.
Up to 16 valid, deduplicated names are retained per IP; larger results are
limited with a warning.

After reviewing the results, activate the deployment and resume scheduled
imports:

```sh
sudo -A bash deploy/install.sh update --skip-packages --activate
```

## Updates and rollback

1. Back up the entire database and protected configuration; test restoration.
2. Extract a new **trusted** ZIP as an unprivileged user and review changes.
3. Read its release/schema instructions. No automatic database migrations are
   attempted. For this release, apply the
   [sender-DNS schema/grant migration](#sender-reverse-dns-migration-and-backfill)
   before updating/activating code.
   The importer now uses Debian's `python3-mysqldb`; the installer checks that
   `MySQLdb` is importable. Database settings, credentials and stored data do
   not change. If using `--skip-packages`, ensure this package is installed.
   The old PyMySQL driver is no longer used, but the updater deliberately
   does not uninstall it because other applications may need it.
4. Deploy and activate:

   ```sh
   cd DmarcReportingDashboard-main
   sudo -A bash deploy/install.sh update --activate
   ```

   Use `--skip-packages` only if all required dependencies are installed. The
   script has no Git dependency and is usable from any extracted export path.
5. Compare each `.dist` file with your local configuration **before** activation
   if updating from an older deployment:

   - Apache: authenticated Alias for packaged Bootstrap.
   - Existing-host deployment: merge `dmarc-existing.conf.dist` into the
     included snippet; keep all URL prefixes consistent if using a custom path.
   - FPM: allow the private PHP helper and database CA paths in `open_basedir`.
   - Web paths: Apache must expose `/opt/dmarc/www`, and FPM must allow
     `/opt/dmarc/www` plus the private `/opt/dmarc/app` helper directory.
   - Importer/dashboard: choose socket or host/port/CA, not both.

   For those changes, run `update` without `--activate`, merge the `.dist`
   changes, then run `update --skip-packages --activate`. Local credentials and
   settings are never overwritten by the updater.
   Apache mode is remembered in `/etc/dmarc/apache-mode`. Existing-host mode
   does not enable a dedicated site or modify your host file.
6. Confirm the timer, logs, 401 authentication boundary and dashboard rendering.

The updater stops a running importer before replacing modules. A non-activating
successful update restores a previously running timer but does not reload web
services. `--activate` reloads PHP-FPM/Apache and starts a test import before
enabling the timer. Deploy in a maintenance window: files are replaced atomically
one at a time, not as a single cross-service release. No unattended rollback
is attempted. If deployment fails, the importer timer stays stopped; resolve
the issue before restarting it.

For rollback, redeploy the previous reviewed export and restore its compatible
configuration as necessary. If a release has schema changes, follow its explicit
rollback/restore procedure. Do not rerun the initial schema over existing tables.
Keep database backups separate from the checkout/export.

### Migrating the web directories to /opt/dmarc

Older deployments placed public files under `/var/www/dmarc/public` and helpers
under `/var/www/dmarc/app`. The installer now writes them to `/opt/dmarc/www`
and `/opt/dmarc/app`, alongside the Python importer. No database or credentials
are moved or changed.

1. Back up your web configurations and any locally customized old code.
2. Run `update` **without `--activate`** to install the new layout. Old web
   files and local configuration are deliberately left untouched.
3. Merge the generated `.dist` files into the selected Apache configuration
   and FPM pool. Update DocumentRoot/Alias and Directory paths to
   `/opt/dmarc/www`; update FPM's `open_basedir` to include `/opt/dmarc/www`
   and `/opt/dmarc/app`. Also review any paths in your existing host file.
   Never point an Alias or DocumentRoot at `/opt/dmarc` itself.
4. Run `update --skip-packages --activate`. The installer refuses activation
   if the selected managed Apache configuration or FPM pool still uses legacy
   web paths, instead of claiming success while serving stale code.
5. Verify authentication, the dashboard, Bootstrap CSS and report details.
   Confirm the importer still runs as before.
6. Only after successful cutover, inspect the old directory and remove any
   obsolete aliases or files explicitly. The installer does not delete old
   files or customizations on your behalf.

The same migration applies to dedicated and existing-host modes. Credentials
remain in `/etc/dmarc`; keep both code directories root-owned and non-writable
by the importer and web users.

## Backup, retention and recovery

Back up all application tables with a consistent MariaDB backup, plus protected
configuration, Apache credentials, certificates and required CA PEM files.
Encrypt/restrict backup access and test restoration. In archive mode, losing
the database cannot be repaired from the source folder alone.

Retention is manual. As a database administrator, delete selected `reports`
by a reviewed `end_epoch` cutoff within a transaction; associated records
cascade. Keep receipts/checkpoints unless intentionally rebuilding history.
Deleting stored reports does not make processed messages automatically reimport.
Sender-DNS cache rows are independent of report deletion and also contain IPs.
To remove orphaned cache entries during administrator-managed retention:

```sql
DELETE d FROM sender_dns d
LEFT JOIN records r ON r.source_ip=d.source_ip
WHERE r.source_ip IS NULL;
```

Retained data includes IPs, domains, contacts, complete normalized report XML
and receipts. Set an appropriate retention/privacy policy and monitor growth.
Do not grant delete or schema rights to either runtime account.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Dashboard 401 | Apache Basic credentials/password-file permissions |
| Dashboard 403 | HTTPS and Apache `REMOTE_USER`; allowed HTTP method |
| Dashboard 503 | PHP/backend logs, config permissions, DB grants/connectivity/CA |
| Unstyled dashboard | `libjs-bootstrap5`, authenticated asset URL, merged Apache `.dist` |
| PHP cannot load database helper/CA | FPM `open_basedir` and ownership; merge new pool template |
| IMAP failure | Folder wire name, account access, certificate trust, UID MOVE support |
| TLS database error | Correct host/port, server TLS configuration, CA and certificate SAN |
| Failed receipts | Investigate reported mailbox UIDs, limits and duplicate conflicts |
| Missing DNS names | Apply DNS schema/grants migration; run backfill; inspect cache status and system resolver logs/configuration |
| Timer stopped after update | Resolve explicit installer error and rerun activation |
