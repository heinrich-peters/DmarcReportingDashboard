# DMARC reporting dashboard

A Debian 13 application that imports DMARC aggregate reports from an IMAPS
folder into MariaDB and displays them in an authenticated, read-only PHP
dashboard styled with Debian's locally installed Bootstrap 5 package.

- Python importer for XML, gzip and ZIP attachments, including multiple
  reports per partner, domain and day.
- Legacy RFC 7489 and current RFC 9990 aggregate-report namespaces.
- Transactional ingestion, duplicate/conflict detection, UID checkpoints,
  failed receipts and configurable leave/archive behavior.
- Local Unix-socket **or remote host/port MariaDB with verified TLS**.
- Date/domain filters, weighted DMARC results, sender IPs, reporting partners,
  paginated reports and escaped XML details.
- Apache HTTPS/Basic authentication, dedicated unprivileged service users,
  restricted database grants and bounded input processing.
- Debian packages only: no pip, Composer, JavaScript CDN or external analytics.

The importer uses Debian's `python3-mysqldb` (`MySQLdb`); no second Python
database driver is needed. PHP uses its own PDO MySQL driver.

## Documentation

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Components, data flow, schema and trust boundaries |
| [Installation / deployment](docs/installation.md) | Debian setup, ZIP exports, local/remote databases, TLS, Apache and activation |
| [Operation](docs/operation.md) | Scheduling, retries, updates, backups, retention and troubleshooting |
| [Security](docs/security.md) | Threat model, controls, resource limits and deployment responsibilities |

## Dashboard preview

Rendered from the real PHP application with synthetic sample data, including
separate DMARC/aligned SPF/aligned DKIM counts and cached sender names:

![Desktop dashboard preview](docs/images/dashboard-preview.png)

[Mobile preview](docs/images/dashboard-mobile.png)

Partner-specific reports:

![Partner-specific reports preview](docs/images/partner-reports-preview.png)

[Mobile partner reports](docs/images/partner-reports-mobile.png)
(table scrolled horizontally to show the authentication counts).

## ZIP-export installation and updates

Extract a trusted export as an unprivileged user, review it, then:

```sh
cd DmarcReportingDashboard-main
sudo -A bash deploy/install.sh install
# Configure IMAP/database credentials, schema/grants, HTTPS and Basic auth
# as described in docs/installation.md, then:
sudo -A bash deploy/install.sh update --skip-packages --activate
```

For subsequent releases, run `update --activate` from the newly extracted
export. No Git metadata is required. Existing secrets/settings and database
data are preserved; compare `.dist` templates before activation.

Application code lives under `/opt/dmarc`: Apache exposes only `www/`, with
private PHP helpers in `app/` and credentials under `/etc/dmarc`. Older
`/var/www/dmarc` deployments require the documented
[path migration](docs/operation.md#migrating-the-web-directories-to-optdmarc).

An existing HTTPS host can be used instead of a dedicated hostname: select
`--apache-mode existing` and include the supplied
[Apache snippet](deploy/apache-existing.conf) inside that host's HTTPS
`VirtualHost`. The dashboard is mounted at `/dmarc/`; the mode is remembered
for updates. See the [deployment guide](docs/installation.md#option-b-use-an-existing-host-file).

No system can guarantee immunity from attacks. Read the security guide before
production deployment. Failure/forensic reports, sender/report authenticity
verification, OAuth-only IMAP and automatic policy changes are not included.

Protocol references: [dmarc.org](https://dmarc.org/resources/specification/)
and [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html).
