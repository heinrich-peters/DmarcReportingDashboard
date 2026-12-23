#!/bin/bash
# Run from a reviewed, extracted repository export; no Git metadata is required.
set -euo pipefail
umask 022

usage() {
    cat <<'EOF'
Usage: bash deploy/install.sh install|update [--skip-packages] [--activate]
                             [--apache-mode dedicated|existing]
       bash deploy/install.sh install|update --destdir /absolute/staging/path

install          Install files and create missing configuration templates.
update           Refresh code, documentation and systemd units; preserve config.
--skip-packages  Use already installed Debian dependencies.
--activate       Validate and enable the site, reload FPM/Apache, start timer.
--apache-mode    dedicated (default) or existing HTTPS site with /dmarc/ Include.
                 The selected mode is saved and reused by later updates.
--destdir PATH   File-only staging: no packages, users, services or activation.

Extract a trusted ZIP export as an unprivileged user, review it, then run this
script as root for live deployment. Existing secrets, Apache/FPM configuration,
and data are never overwritten. New templates are written alongside as .dist.
Database creation/migrations, credentials and HTTPS certificates are manual.
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; exit 0; fi
action=${1:-}
[[ $action == install || $action == update ]] || { usage >&2; exit 2; }
shift
destdir=
skip_packages=false
activate=false
apache_mode=
while (($#)); do
    case $1 in
        --skip-packages) skip_packages=true ;;
        --activate) activate=true ;;
        --apache-mode)
            (($# >= 2)) || die "--apache-mode requires dedicated or existing"
            apache_mode=$2
            [[ $apache_mode == dedicated || $apache_mode == existing ]] \
                || die "--apache-mode must be dedicated or existing"
            shift
            ;;
        --destdir)
            (($# >= 2)) || die "--destdir requires a path"
            destdir=$2
            shift
            [[ $destdir == /* && $destdir != / ]] || die "Use an absolute non-root staging path"
            ;;
        *) die "Unknown option: $1" ;;
    esac
    shift
done
[[ -z $destdir || $activate == false ]] || die "Staging cannot activate services"
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
if [[ -n $destdir ]]; then
    mkdir -p -- "$destdir"
    destdir=$(realpath -e -- "$destdir")
    [[ $destdir != / ]] || die "Staging cannot target the filesystem root"
else
    ((EUID == 0)) || die "Live deployment requires root"
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ $ID == debian && $VERSION_ID == 13 ]] || die "This installer targets Debian 13"
    command -v flock >/dev/null || die "flock (util-linux) is required"
    exec 9>/run/lock/dmarc-deploy.lock
    flock -n 9 || die "Another deployment is running"
fi
mode_file=$destdir/etc/dmarc/apache-mode
[[ ! -L $mode_file ]] || die "Symlinked Apache mode file"
if [[ -z $apache_mode ]]; then
    if [[ -f $mode_file ]]; then
        apache_mode=$(cat -- "$mode_file")
    else
        apache_mode=dedicated
    fi
fi
[[ $apache_mode == dedicated || $apache_mode == existing ]] || die "Invalid saved Apache mode"

files=(
    dmarc/__init__.py dmarc/ingest.py dmarc/reports.py dmarc/storage.py
    dmarc/dns.py dmarc/backfill_dns.py
    public/index.php public/style.css public/favicon.ico app/database.php
    config/importer.toml.example config/dashboard.ini.example
    deploy/apache.conf deploy/apache-existing.conf deploy/php-fpm.conf
    deploy/dmarc-import.service deploy/dmarc-import.timer
    deploy/grants.sql.example sql/schema.sql sql/migrations/001_sender_dns.sql
    docs/architecture.md docs/installation.md docs/operation.md docs/security.md
)
for file in "${files[@]}"; do
    [[ -f $source_dir/$file && ! -L $source_dir/$file ]] || die "Missing or symlinked source: $file"
done
[[ -z $(find "$source_dir/dmarc" "$source_dir/public" "$source_dir/app" \
    "$source_dir/config" "$source_dir/deploy" "$source_dir/docs" "$source_dir/sql" \
    -type l -print -quit) ]] || die "Source directories must not contain symlinks"
for directory in dmarc public app config deploy docs sql; do
    [[ ! -L $source_dir/$directory ]] || die "Symlinked source directory: $directory"
done

if [[ -z $destdir ]]; then
    if [[ $skip_packages == false ]]; then
        apt-get update
        apt-get install -y --no-install-recommends \
            python3 python3-defusedxml python3-mysqldb apache2 apache2-utils \
            php8.4-fpm php8.4-mysql libjs-bootstrap5 ca-certificates mariadb-client
    fi
    for tool in python3 php php-fpm8.4 apache2ctl systemctl getent; do
        command -v "$tool" >/dev/null || die "Missing dependency: $tool"
    done
    python3 -c 'import defusedxml, MySQLdb'
    php -r 'exit(extension_loaded("pdo_mysql") ? 0 : 1);'
    [[ -r /usr/share/bootstrap-html/css/bootstrap.min.css ]] || die "Install libjs-bootstrap5"
    for user in dmarc dmarc-web; do
        if ! getent passwd "$user" >/dev/null; then
            adduser --system --group --no-create-home --home /nonexistent "$user"
        fi
        getent group "$user" >/dev/null || die "Missing group: $user"
        [[ $(id -u "$user") != 0 ]] || die "Runtime users must be unprivileged"
    done
fi

if [[ $action == update ]]; then
    [[ -f $destdir/opt/dmarc/dmarc/ingest.py ]] || die "No installation found; use install"
fi
# Refuse symlinked destinations, including parent directories.
for path in /opt/dmarc/dmarc /opt/dmarc/www /opt/dmarc/app \
    /etc/dmarc/certs /etc/systemd/system /etc/apache2/sites-available \
    /etc/php/8.4/fpm/pool.d /usr/share/doc/dmarc; do
    resolved=$(realpath -m -- "$destdir$path")
    [[ $resolved == "$destdir$path" ]] || die "Symlinked destination: $path"
done

resume_timer=false
timer_stopped=false
finish() {
    result=$?
    if ((result != 0)); then
        printf 'Deployment failed. Review the error above; no database changes were made.\n' >&2
        if [[ $timer_stopped == true ]]; then
            printf 'Importer timer is stopped. Resolve the failure before restarting it.\n' >&2
        fi
    fi
}
trap finish EXIT

if [[ -z $destdir ]]; then
    if systemctl is-active --quiet dmarc-import.timer; then
        resume_timer=true
    fi
    if [[ $(systemctl show -p LoadState --value dmarc-import.timer) != not-found ]]; then
        systemctl stop dmarc-import.timer
        timer_stopped=true
    fi
    # Stop an existing run before replacing Python modules.
    if [[ $(systemctl show -p LoadState --value dmarc-import.service) != not-found ]]; then
        systemctl stop dmarc-import.service
    fi
fi

copy_file() {
    local source=$1 target=$destdir$2 mode=${3:-0644} group=${4:-root}
    [[ ! -L $target ]] || die "Refusing symlink target: $target"
    mkdir -p -- "$(dirname -- "$target")"
    local temporary
    temporary=$(mktemp "$(dirname -- "$target")/.dmarc-install.XXXXXX")
    if [[ -z $destdir ]]; then
        install -o root -g "$group" -m "$mode" -- "$source_dir/$source" "$temporary"
    else
        install -m "$mode" -- "$source_dir/$source" "$temporary"
    fi
    mv -fT -- "$temporary" "$target"
}

template() {
    local source=$1 target=$2 mode=${3:-0644} group=${4:-root}
    if [[ -e $destdir$target || -L $destdir$target ]]; then
        [[ -f $destdir$target && ! -L $destdir$target ]] || die "Invalid existing config: $target"
        copy_file "$source" "$target.dist" "$mode" "$group"
        printf 'Preserved %s; compare %s.dist\n' "$target" "$target"
    else
        copy_file "$source" "$target" "$mode" "$group"
    fi
}

for file in __init__.py ingest.py reports.py storage.py dns.py backfill_dns.py; do
    copy_file "dmarc/$file" "/opt/dmarc/dmarc/$file"
done
for file in index.php style.css favicon.ico; do
    copy_file "public/$file" "/opt/dmarc/www/$file"
done
copy_file app/database.php /opt/dmarc/app/database.php
mkdir -p -- "$destdir/etc/dmarc/certs"
template config/importer.toml.example /etc/dmarc/importer.toml 0640 dmarc
template config/dashboard.ini.example /etc/dmarc/dashboard.ini 0640 dmarc-web
template deploy/apache.conf /etc/apache2/sites-available/dmarc.conf
template deploy/apache-existing.conf /etc/apache2/dmarc-existing.conf
template deploy/php-fpm.conf /etc/php/8.4/fpm/pool.d/dmarc.conf
mode_temporary=$(mktemp "$destdir/etc/dmarc/.apache-mode.XXXXXX")
printf '%s\n' "$apache_mode" > "$mode_temporary"
chmod 0644 "$mode_temporary"
mv -fT -- "$mode_temporary" "$mode_file"
for file in dmarc-import.service dmarc-import.timer; do
    copy_file "deploy/$file" "/etc/systemd/system/$file"
done
for file in architecture installation operation security; do
    copy_file "docs/$file.md" "/usr/share/doc/dmarc/$file.md"
done
copy_file sql/schema.sql /usr/share/doc/dmarc/schema.sql
copy_file sql/migrations/001_sender_dns.sql /usr/share/doc/dmarc/001_sender_dns.sql
copy_file deploy/grants.sql.example /usr/share/doc/dmarc/grants.sql.example

apache_config=/etc/apache2/sites-available/dmarc.conf
if [[ $apache_mode == existing ]]; then
    apache_config=/etc/apache2/dmarc-existing.conf
fi
legacy_web_paths=false
for config in "$apache_config" /etc/php/8.4/fpm/pool.d/dmarc.conf; do
    if grep -Eq '^[[:space:]]*[^#;[:space:]].*/var/www/dmarc/(public|app)' "$destdir$config"; then
        printf 'WARNING: %s still uses legacy web paths; merge its .dist template before activation.\n' "$config" >&2
        legacy_web_paths=true
    fi
done

if [[ -z $destdir ]]; then
    php -l /opt/dmarc/www/index.php
    php -l /opt/dmarc/app/database.php
    systemctl daemon-reload
    if [[ $activate == true ]]; then
        [[ $legacy_web_paths == false ]] \
            || die "Migrate Apache/FPM to /opt/dmarc/www and /opt/dmarc/app before activation"
        [[ -s /etc/apache2/dmarc.htpasswd ]] || die "Create the Apache password file before activation"
        for config in /etc/dmarc/importer.toml /etc/dmarc/dashboard.ini; do
            if grep -q 'REPLACE_WITH_' "$config"; then
                die "Configure credentials in $config before activation"
            fi
        done
        a2enmod ssl headers proxy proxy_fcgi auth_basic authn_file authz_user
        if [[ $apache_mode == dedicated ]]; then
            a2ensite dmarc
        else
            [[ ! -e /etc/apache2/sites-enabled/dmarc.conf ]] \
                || die "Disable the dedicated dmarc site before activating existing-host mode"
            includes=$(apache2ctl -t -D DUMP_INCLUDES)
            grep -Fq '/etc/apache2/dmarc-existing.conf' <<< "$includes" \
                || die "Include /etc/apache2/dmarc-existing.conf inside your HTTPS VirtualHost first"
        fi
        php-fpm8.4 --test
        apache2ctl configtest
        systemctl enable --now php8.4-fpm apache2
        systemctl reload php8.4-fpm apache2
        systemctl start dmarc-import.service
        systemctl enable --now dmarc-import.timer
        timer_stopped=false
    elif [[ $resume_timer == true ]]; then
        systemctl start dmarc-import.timer
        timer_stopped=false
    fi
fi
printf '%s complete. Existing secrets and database data were preserved.\n' "$action"
printf 'Apache mode: %s\n' "$apache_mode"
printf 'Review docs/installation.md and all .dist files before activation.\n'
