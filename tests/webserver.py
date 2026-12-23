"""Optional, isolated Apache/FPM harness using the shipped configurations."""

import base64
import grp
import http.client
import os
import pwd
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class WebServer:
    def __init__(self, path, database, existing_host=False):
        self.path = Path(path)
        self.http_port = available_port()
        self.https_port = available_port()
        self.mount = "/dmarc/" if existing_host else "/"
        self.password = secrets.token_hex(16)
        self.processes = []
        self.logs = []
        user = pwd.getpwnam("nobody") if os.geteuid() == 0 else (
            pwd.getpwuid(os.geteuid())
        )
        self.user = user.pw_name
        self.group = grp.getgrgid(user.pw_gid).gr_name
        self.path.chmod(0o755)
        public = self.path / "www"
        shutil.copytree(ROOT / "public", public)
        shutil.copytree(ROOT / "app", self.path / "app")
        config = self.path / "dashboard.ini"
        config.write_text(
            "\n".join(f'{key}="{value}"' for key, value in database.items())
        )
        if os.geteuid() == 0:
            os.chown(config, user.pw_uid, user.pw_gid)
        config.chmod(0o600)
        certificate = self.path / "cert.pem"
        key = self.path / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(certificate), "-days", "1",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
        ], check=True, capture_output=True)
        hashed = subprocess.run(
            ["openssl", "passwd", "-apr1", "-stdin"],
            input=self.password + "\n", text=True, capture_output=True,
            check=True,
        ).stdout.strip()
        password_file = self.path / "htpasswd"
        password_file.write_text("tester:" + hashed + "\n")
        password_file.chmod(0o644)
        pool = (ROOT / "deploy/php-fpm.conf").read_text()
        pool = pool.replace("dmarc-web", self.user).replace(
            "listen.owner = www-data", "listen.owner = " + self.user
        ).replace(
            "listen.group = www-data", "listen.group = " + self.group
        ).replace(
            "group = " + self.user, "group = " + self.group
        ).replace(
            "/run/php/dmarc.sock", str(self.path / "fpm.sock")
        ).replace(
            "/opt/dmarc/www", str(public)
        ).replace(
            "/opt/dmarc/app", str(self.path / "app")
        ).replace(
            "/etc/dmarc/dashboard.ini", str(config)
        ).replace(
            "/run/mysqld",
            str(Path(database.get(
                "socket", "/run/mysqld/mysqld.sock"
            )).parent),
        ).replace(
            "/etc/dmarc/certs",
            str(Path(database["ssl_ca"]).parent) if database.get("ssl_ca")
            else "/etc/dmarc/certs",
        )
        pool += "\nenv[DMARC_DASHBOARD_CONFIG] = " + str(config) + "\n"
        fpm_config = self.path / "fpm.conf"
        fpm_config.write_text(
            "[global]\nerror_log = " + str(self.path / "fpm-error.log")
            + "\n" + pool
        )

        def apache_paths(template):
            return template.replace(
                "*:80", "127.0.0.1:" + str(self.http_port)
            ).replace(
                "*:443", "127.0.0.1:" + str(self.https_port)
            ).replace(
                "dmarc.example.net", "localhost:" + str(self.https_port)
            ).replace(
                "/opt/dmarc/www", str(public)
            ).replace(
                "/run/php/dmarc.sock", str(self.path / "fpm.sock")
            ).replace(
                "/etc/ssl/certs/dmarc-fullchain.pem", str(certificate)
            ).replace(
                "/etc/ssl/private/dmarc-key.pem", str(key)
            ).replace(
                "/etc/apache2/dmarc.htpasswd", str(password_file)
            ).replace("${APACHE_LOG_DIR}", str(self.path))

        site = apache_paths((ROOT / "deploy/apache.conf").read_text())
        if existing_host:
            include = self.path / "dmarc-existing.conf"
            include.write_text(apache_paths(
                (ROOT / "deploy/apache-existing.conf").read_text()
            ))
            existing = self.path / "existing-site"
            existing.mkdir()
            (existing / "index.html").write_text("Existing website")
            (existing / "dmarc-other").mkdir()
            (existing / "dmarc-other/index.html").write_text("Unrelated path")
            (existing / "assets").mkdir()
            (existing / "assets/bootstrap.min.css").write_text(
                "Existing asset"
            )
            site = f"""
            <VirtualHost 127.0.0.1:{self.http_port}>
                ServerName localhost
                DocumentRoot "{existing}"
            </VirtualHost>
            <VirtualHost 127.0.0.1:{self.https_port}>
                ServerName localhost:{self.https_port}
                DocumentRoot "{existing}"
                SSLEngine on
                SSLCertificateFile "{certificate}"
                SSLCertificateKeyFile "{key}"
                <FilesMatch "\\.php$">
                    SetHandler "proxy:unix:/missing.sock|fcgi://localhost/"
                </FilesMatch>
                <Location />
                    Require all granted
                </Location>
                Include "{include}"
            </VirtualHost>
            <Directory "{existing}">
                Require all granted
                DirectoryIndex index.html
            </Directory>
            """
        modules = Path(os.environ["DMARC_TEST_APACHE_MODULES"])
        header = (
            f'ServerRoot "{self.path}"\n'
            f'PidFile "{self.path / "apache.pid"}"\n'
            f'ErrorLog "{self.path / "apache-error.log"}"\n'
            f'Listen 127.0.0.1:{self.http_port}\n'
            f'Listen 127.0.0.1:{self.https_port}\n'
            f'User {self.user}\nGroup {self.group}\nServerName localhost\n'
        )
        for module in (
            "mpm_event", "authn_core", "authn_file", "authz_core",
            "authz_user", "auth_basic", "headers", "socache_shmcb",
            "ssl", "proxy", "proxy_fcgi", "dir", "alias", "mime",
        ):
            header += (
                f'LoadModule {module}_module '
                f'"{modules / ("mod_" + module + ".so")}"\n'
            )
        header += (
            "TypesConfig /etc/mime.types\n"
            "<Directory />\nRequire all denied\n</Directory>\n"
        )
        apache_config = self.path / "apache.conf"
        apache_config.write_text(header + site)
        self.apache_command = [
            os.environ["DMARC_TEST_APACHE"], "-f", str(apache_config)
        ]
        self.fpm_command = [
            os.environ["DMARC_TEST_FPM"], "-y", str(fpm_config),
            "-c", "/etc/php/8.4/cli/php.ini",
        ]
        self.environment = dict(os.environ)
        self.environment["PHP_INI_SCAN_DIR"] = "/etc/php/8.4/cli/conf.d"

    def start(self):
        for command in (self.fpm_command + ["-t"],
                        self.apache_command + ["-t"]):
            subprocess.run(
                command, env=self.environment, check=True, capture_output=True
            )
        for name, command in (
            ("fpm", self.fpm_command + ["-F"]),
            ("apache", self.apache_command + ["-DFOREGROUND"]),
        ):
            log = open(self.path / (name + "-process.log"), "w")
            self.logs.append(log)
            self.processes.append(subprocess.Popen(
                command, env=self.environment, stdout=log,
                stderr=subprocess.STDOUT,
            ))
        for _ in range(100):
            if any(process.poll() is not None for process in self.processes):
                raise RuntimeError("Web validation process exited; check logs")
            try:
                status, _, _ = self.request(self.mount)
                if status == 401 and (self.path / "fpm.sock").exists():
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError("Web validation did not become ready")

    def request(self, path, auth=False, tls=True, password=None, method="GET",
                binary=False):
        headers = {}
        if auth:
            token = base64.b64encode(
                ("tester:" + (password or self.password)).encode()
            ).decode()
            headers["Authorization"] = "Basic " + token
        if tls:
            context = ssl.create_default_context(cafile=self.path / "cert.pem")
            client = http.client.HTTPSConnection(
                "localhost", self.https_port, context=context, timeout=5
            )
        else:
            client = http.client.HTTPConnection(
                "localhost", self.http_port, timeout=5
            )
        try:
            client.request(method, path, headers=headers)
            response = client.getresponse()
            body = response.read()
            return (
                response.status, dict(response.getheaders()),
                body if binary else body.decode(),
            )
        finally:
            client.close()

    def close(self):
        for process in reversed(self.processes):
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for log in self.logs:
            log.close()
