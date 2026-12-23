# Installation and deployment

## Prerequisites

- Debian 13 (trixie), administrator privileges and systemd for live deployment.
- An IMAPS account restricted to a report folder; optionally an existing
  archive folder and IMAP UID MOVE support.
- Local or remote MariaDB, with administrator access for initial schema/grants.
- A dedicated dashboard hostname or an existing HTTPS site with a trusted
  certificate/private key.
- A reviewed, trusted ZIP export of this repository, or a checkout.

Runtime services run as unprivileged users. Installation does not guarantee
security: review the [security guide](security.md) and keep Debian updated.

## 1. Extract and install files

Extract the ZIP **as an unprivileged user**, inspect its contents and review the
script before running it as root. The script does not invoke Git and does not
need executable bits to survive the ZIP export:

```sh
unzip DmarcReportingDashboard-main.zip
cd DmarcReportingDashboard-main
sudo -A bash deploy/install.sh install
```

If `unzip` is missing, install Debian's `unzip` package first. Never execute an
untrusted export with administrator permissions. No automatic extraction as
root, download, or execution of remote scripts is performed.

The installer installs these Debian packages:

```text
python3 python3-defusedxml python3-mysqldb apache2 apache2-utils
php8.4-fpm php8.4-mysql libjs-bootstrap5 ca-certificates mariadb-client
```

It creates `dmarc` and `dmarc-web` system users and copies root-owned code,
units, documentation and configuration templates to their standard paths.
Python source is installed under `/opt/dmarc/dmarc`, the export's `public/`
files under `/opt/dmarc/www`, and private PHP helpers under `/opt/dmarc/app`.
Only `www/` is web-accessible; credentials stay under `/etc/dmarc`.

The Python database driver is `MySQLdb` from Debian's `python3-mysqldb`.
No additional Python database driver is required; the PHP dashboard continues
to use PDO MySQL.
Reverse lookups use `getent` from Debian's essential `libc-bin` package; no
additional Python DNS package is needed.

It deliberately does **not** create a database, invent passwords, issue
certificates or enable the application site/import timer on the first install.
Debian package installation may start its default Apache/FPM services; review
the default site and firewall before installation on an exposed host.

Options:

| Option | Meaning |
| --- | --- |
| `--skip-packages` | Skip apt when all dependencies are already installed |
| `--activate` | Validate configurations, enable site, reload FPM/Apache, run importer and enable timer |
| `--apache-mode dedicated` | Dedicated dashboard virtual host (default) |
| `--apache-mode existing` | Mount under `/dmarc/` in an existing HTTPS virtual host |
| `--destdir /absolute/path` | File-only staging for inspection/testing; no packages, users or services |

The `update` action requires an existing installation. Both actions preserve
existing secrets and Apache/FPM configuration, writing fresh templates alongside
them with a `.dist` suffix. Code, systemd units and documentation are refreshed.
The script stops an existing timer/import run before replacing code; restores a
previously active timer after a successful non-activating run; and leaves it
stopped with an explicit error on failure. It does not roll back partial file
updates. See [update and rollback](operation.md#updates-and-rollback).
The selected Apache mode is saved in `/etc/dmarc/apache-mode`; later updates
reuse it unless you explicitly select a different mode.
For installations using the older `/var/www/dmarc` layout, follow the
[web-directory migration procedure](operation.md#migrating-the-web-directories-to-optdmarc)
before activating an update.
Existing deployments must also apply the
[sender-DNS schema/grant migration](operation.md#sender-reverse-dns-migration-and-backfill)
before deploying/activating this version. No report re-import is needed.

## 2. Database setup

### Local Unix socket

If using a local database, install/start Debian's `mariadb-server` separately:

```sh
sudo -A apt-get install mariadb-server
sudo -A mariadb < sql/schema.sql
```

Keep the default socket entry in both configurations:

```toml
# /etc/dmarc/importer.toml, inside [database]
socket = "/run/mysqld/mysqld.sock"
name = "dmarc"
user = "dmarc_import"
password = "YOUR_IMPORT_DATABASE_PASSWORD"
```

```ini
; /etc/dmarc/dashboard.ini
socket = "/run/mysqld/mysqld.sock"
name = "dmarc"
user = "dmarc_view"
password = "YOUR_VIEW_DATABASE_PASSWORD"
```

### Remote host and port

Create the schema on the remote server using its normal administrator process.
The initial [schema](../sql/schema.sql) creates database `dmarc`. Do not rerun
it as an update/migration against an existing populated database.

Configure MariaDB's listener, TLS certificate/key and firewall on the database
host. Bind only the required private interfaces. The server certificate must
match the DNS name or IP used by both clients. Copy only the CA PEM to
`/etc/dmarc/certs/database-ca.pem` on the application host (root-owned, mode
0644 is sufficient for a public CA certificate).

**Remove `socket`** and use these entries instead:

```toml
# /etc/dmarc/importer.toml, inside [database]
host = "db.example.net"
port = 3306
ssl_ca = "/etc/dmarc/certs/database-ca.pem"
name = "dmarc"
user = "dmarc_import"
password = "YOUR_IMPORT_DATABASE_PASSWORD"
```

```ini
; /etc/dmarc/dashboard.ini
host = "db.example.net"
port = 3306
ssl_ca = "/etc/dmarc/certs/database-ca.pem"
name = "dmarc"
user = "dmarc_view"
password = "YOUR_VIEW_DATABASE_PASSWORD"
```

Exactly one of nonempty `socket` or `host` is required. TCP defaults to port
3306; valid ports are 1-65535. Use a DNS name or literal IP, not `localhost`
(PHP treats `localhost` as a Unix socket). TCP always requires a readable CA
file and certificate/hostname verification; there is no insecure-TLS switch or
plaintext fallback. Self-signed/private-CA deployments must provide their CA.
The supplied FPM pool allows CA files under `/etc/dmarc/certs`; if a different
socket/CA path is required, review its `open_basedir` setting.

### Least-privilege accounts

Create a protected copy of [the grants example](../deploy/grants.sql.example).
Replace both password placeholders with distinct strong passwords. For a remote
database replace **each** `'localhost'` account host with the specific application
host source IP and add `REQUIRE SSL` to both CREATE USER statements:

```sql
-- Illustrative account host only; use the actual application host IP.
CREATE USER 'dmarc_import'@'192.0.2.10'
    IDENTIFIED BY 'YOUR_IMPORT_DATABASE_PASSWORD' REQUIRE SSL;
CREATE USER 'dmarc_view'@'192.0.2.10'
    IDENTIFIED BY 'YOUR_VIEW_DATABASE_PASSWORD' REQUIRE SSL;
```

Use the table-specific GRANT statements from the example with the same account
hosts. Do not grant administrative rights or use unrestricted `%` host accounts.
Execute the protected SQL using your administrator connection, then remove the
temporary secret file. Do not pass passwords in command arguments or shell
history. TOML and INI quoting rules differ; edit each configuration accordingly.

Secrets must remain `root:dmarc` and `root:dmarc-web` respectively, mode 0640.
The updater preserves existing file contents/permissions. Back up these files
securely. The installer does not manage accounts or schema migrations.

## 3. IMAP configuration

Edit `/etc/dmarc/importer.toml`:

- `imap.host`, `port` (default 993), `user`, `password`.
- `folder`: exact printable ASCII IMAP wire name; use modified UTF-7 for
  non-ASCII folder names.
- `processed_action`: `leave` (read-only, default) or `archive`.
- `archive_folder`: required existing, different destination for archive mode.

Only certificate-verified IMAPS is supported. Import your mail server's CA into
Debian's trust store if necessary. There is no plaintext/STARTTLS mode or TLS
bypass. This initial client supports username/password, not OAuth-only IMAP.

## 4. Apache HTTPS and authentication

Choose **one** of the following options. Both retain the dedicated unprivileged
FPM pool and require HTTP Basic authentication over HTTPS.

### Option A: dedicated hostname (default)

Review `/etc/apache2/sites-available/dmarc.conf`:

1. Replace `dmarc.example.net` with the permanent dashboard hostname.
2. Set valid HTTPS certificate/key paths. Keep the private key administrator-only.
   The site enables HSTS, so use a hostname intended to remain HTTPS.
3. Keep the document root at `/opt/dmarc/www`, never at `/opt/dmarc` or the
   repository root. Private PHP helpers, credentials and importer source must
   not be web-accessible.
4. Keep the Bootstrap Alias to the Debian package file. Both the application and
   `/assets/bootstrap.min.css` are covered by the same HTTP authentication.

### Option B: use an existing host file

Select existing-host mode during install or update:

```sh
sudo -A bash deploy/install.sh install --apache-mode existing
# For an already installed application, use update instead of install.
```

The installer provides `/etc/apache2/dmarc-existing.conf`. Add this line
**inside your existing HTTPS `<VirtualHost>`**, after generic routing/PHP rules:

```apache
<VirtualHost *:443>
    # Keep your existing ServerName, certificates, document root and other rules.
    # ...
    Include /etc/apache2/dmarc-existing.conf
</VirtualHost>
```

The dashboard then lives at `https://your-existing-host.example/dmarc/`.
No new hostname, certificate or site file is required. The snippet does not
change the host's document root, TLS policy or unrelated URLs, and it protects
only `/dmarc` and `/dmarc/…`, including its local Bootstrap stylesheet.
It routes dashboard PHP through the dedicated DMARC FPM pool rather than the
host's generic PHP handler. Its Alias exposes only `/opt/dmarc/www/`, not the
whole installation directory.

- Include it only in the HTTPS virtual host, **not** globally or inside the
  HTTP virtual host. Keep the existing host's HTTP-to-HTTPS redirection.
- If an existing front-controller rewrite or reverse proxy catches every URL,
  add an exclusion for `/dmarc/` in those existing rules. Review overlapping
  Alias/Location rules and put the Include after generic rules.
- To use a different mount path, replace **every** `/dmarc` URL prefix in the
  snippet (redirect, Aliases, authentication and PHP LocationMatch expressions).
  Relative application links/assets work without PHP changes.
- Keep existing host access logs from recording sensitive query strings.
  The snippet deliberately does not override shared logging/TLS settings.
- If switching from the dedicated site, disable it explicitly with
  `sudo -A a2dissite dmarc` before activation. Existing-host activation never
  enables the dedicated site or rewrites your existing host file.

### Authentication (both options)

Create the password file interactively:

```sh
sudo -A htpasswd -cB /etc/apache2/dmarc.htpasswd dashboard-admin
sudo -A chown root:www-data /etc/apache2/dmarc.htpasswd
sudo -A chmod 0640 /etc/apache2/dmarc.htpasswd
```

Use `htpasswd -B` **without `-c`** for additional users. The supplied dedicated
FPM pool uses the `dmarc-web` user and a private Unix socket. Do not expose it
over TCP or route unauthenticated sites to it. Do not use forwarded HTTP
headers to fabricate PHP's HTTPS or `REMOTE_USER` values.

## 5. Activate and verify

After configuring credentials, schema, grants, CA/certificates and hostname:

```sh
sudo -A bash deploy/install.sh update --skip-packages --activate
sudo -A journalctl -u dmarc-import.service
systemctl list-timers dmarc-import.timer
```

Activation validates PHP/FPM/Apache, enables the dedicated site (only in
dedicated mode), reloads web services, and
requires the first importer run to succeed before starting the timer. Failures
are explicit; fix the reported issue and rerun. No passwords are prompted for
by the installer itself. HTTPS/IMAP/database secrets remain in protected files.
In existing-host mode it checks that Apache loads the supplied Include before
reloading. The saved mode is reused; no extra option is needed for later updates.

Staging checklist:

- HTTP redirects to HTTPS without asking for Basic credentials over plaintext.
- Unauthenticated requests to the page and Bootstrap CSS return 401.
- Authenticated requests render styled HTML, never PHP source.
- Database reads and imports work with the intended restricted accounts.
- For remote MariaDB, valid CA/hostname succeeds; incorrect CA/hostname fails.
- Read-only IMAP does not change flags; archive mode moves only after commit.
- Existing-host mode: `/dmarc/`, its assets and report links work, while the
  host's unrelated pages/assets keep their original authentication and behavior.

## Development tests

```sh
sudo -A apt-get install pycodestyle shellcheck
python3 -m unittest discover -v
python3 -m pycodestyle dmarc tests
shellcheck deploy/install.sh
bash -n deploy/install.sh
php -l public/index.php
php -l app/database.php
systemd-analyze verify deploy/dmarc-import.service deploy/dmarc-import.timer
```

Installer tests create/extract a ZIP and stage install/update in a temporary
directory, without root or service changes. Integration tests require a
**disposable**, local MariaDB administrator socket:

```sh
DMARC_TEST_SOCKET=/path/to/disposable/mysql.sock python3 -m unittest tests.test_integration -v
```

They create/delete uniquely named databases/users. For TCP/TLS tests also set
`DMARC_TEST_DB_HOST`, `DMARC_TEST_DB_PORT` and `DMARC_TEST_DB_CA`. For isolated
TLS-disabled-server rejection testing, additionally set
`DMARC_TEST_DB_PLAIN_PORT` to a disposable server's non-TLS port. Set
`DMARC_TEST_DB_WRONG_HOST` to a resolvable hostname absent from the test server
certificate to check hostname rejection. For isolated
real web-stack tests set `DMARC_TEST_APACHE`, `DMARC_TEST_FPM` and
`DMARC_TEST_APACHE_MODULES` to the Apache/FPM binaries and Apache module folder.
These tests use temporary paths, loopback ports and unprivileged workers.
They require OpenSSL and Debian's PHP CLI configuration with PDO MySQL enabled.
