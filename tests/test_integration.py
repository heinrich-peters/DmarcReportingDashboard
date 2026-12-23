"""Opt-in tests against a disposable MariaDB server and Apache/FPM."""

import json
import os
import secrets
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import MySQLdb

from dmarc.reports import ReportError, parse_report
from dmarc.storage import Store
from tests.test_reports import report_xml


ROOT = Path(__file__).resolve().parents[1]
SOCKET = os.environ.get("DMARC_TEST_SOCKET")


@unittest.skipUnless(SOCKET, "Set DMARC_TEST_SOCKET to a disposable server")
class DatabaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin = MySQLdb.connect(
            unix_socket=SOCKET, user="root", autocommit=True,
            charset="utf8mb4",
        )
        suffix = secrets.token_hex(4)
        cls.name = "dmarc_test_" + suffix
        cls.import_user = "import_" + suffix
        cls.view_user = "view_" + suffix
        cls.password = secrets.token_hex(24)
        with cls.admin.cursor() as cursor:
            schema = (ROOT / "sql/schema.sql").read_text()
            for statement in schema.replace("dmarc", cls.name).split(";"):
                if statement.strip():
                    cursor.execute(statement)
            grants = (ROOT / "deploy/grants.sql.example").read_text()
            grants = grants.replace(
                "dmarc_import", cls.import_user
            ).replace("dmarc_view", cls.view_user).replace(
                "dmarc.", cls.name + "."
            ).replace(
                "REPLACE_WITH_IMPORT_DATABASE_PASSWORD", cls.password
            ).replace("REPLACE_WITH_VIEW_DATABASE_PASSWORD", cls.password)
            for statement in grants.split(";"):
                if statement.strip():
                    cursor.execute(statement)
        cls.config = {
            "socket": SOCKET, "name": cls.name,
            "user": cls.import_user, "password": cls.password,
        }

    @classmethod
    def tearDownClass(cls):
        with cls.admin.cursor() as cursor:
            cursor.execute("DROP DATABASE `" + cls.name + "`")
            for user in (cls.import_user, cls.view_user):
                cursor.execute("DROP USER %s@'localhost'", (user,))
        cls.admin.close()

    def setUp(self):
        with self.admin.cursor() as cursor:
            cursor.execute("USE `" + self.name + "`")
            cursor.execute("DELETE FROM records")
            cursor.execute("DELETE FROM reports")
            cursor.execute("DELETE FROM messages")
            cursor.execute("DELETE FROM mailboxes")
        self.store = Store(self.config)
        self.store.lock()
        self.key = "a" * 64
        self.store.initialize(self.key)
        self.addCleanup(self.store.close)

    def scalar(self, sql):
        with self.admin.cursor() as cursor:
            cursor.execute(sql)
            return cursor.fetchone()[0]

    def test_duplicates_and_conflicts_are_atomic(self):
        first = parse_report(report_xml())
        self.store.ingest(self.key, 1, [first], True)
        self.store.ingest(self.key, 2, [first], False)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM reports"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM records"), 1)
        with self.assertRaises(ReportError):
            self.store.ingest(self.key, 3, [
                parse_report(report_xml("new")),
                parse_report(report_xml(count=99)),
            ], True)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM reports"), 1)
        self.assertFalse(self.store.status(self.key, 3))
        self.store.failed(self.key, 3, "invalid_report")
        self.assertEqual(self.store.pending(self.key, True), ((1,), (3,)))
        self.store.archived(self.key, 1)
        self.assertEqual(self.store.pending(self.key, False), ())
        self.store.advance(self.key, 500)
        self.assertEqual(self.store.initialize(self.key), 500)
        self.assertEqual(self.store.initialize("b" * 64), 0)

    def test_grants_prevent_view_writes_and_import_deletes(self):
        viewer = MySQLdb.connect(
            unix_socket=SOCKET, user=self.view_user, password=self.password,
            database=self.name, autocommit=True,
        )
        self.addCleanup(viewer.close)
        with viewer.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM reports")
            with self.assertRaises(MySQLdb.OperationalError):
                cursor.execute("DELETE FROM reports")
        with self.assertRaises(MySQLdb.OperationalError):
            self.store.execute("DELETE FROM reports")

    def test_native_database_error_rolls_back_whole_message(self):
        with self.assertRaises(MySQLdb.IntegrityError):
            self.store.ingest(
                "c" * 64, 1, [parse_report(report_xml("rollback"))], False
            )
        self.assertEqual(
            self.store.execute("SELECT COUNT(*) FROM reports"), ((0,),)
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM records"), 0)

    def php(self, parameters=None, user="tester", https="on",
            config=None, method="GET", database_config=None):
        if not shutil.which("php"):
            self.skipTest("PHP CLI required")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dashboard.ini"
            connection = database_config or dict(
                self.config, user=self.view_user
            )
            path.write_text("\n".join(
                f'{key}="{value}"' for key, value in connection.items()
            ))
            path.chmod(0o600)
            environment = dict(os.environ)
            environment.update({
                "DMARC_DASHBOARD_CONFIG": config or str(path),
                "DMARC_TEST_QUERY": json.dumps(parameters or {}),
                "DMARC_TEST_USER": user, "DMARC_TEST_HTTPS": https,
                "DMARC_TEST_METHOD": method,
            })
            script = """
            $_GET = json_decode(getenv('DMARC_TEST_QUERY'), true);
            $_SERVER['REMOTE_USER'] = getenv('DMARC_TEST_USER');
            $_SERVER['HTTPS'] = getenv('DMARC_TEST_HTTPS');
            $_SERVER['REQUEST_METHOD'] = getenv('DMARC_TEST_METHOD');
            register_shutdown_function(function () {
                fwrite(STDERR, '\\nSTATUS=' . (http_response_code() ?: 200));
            });
            require $argv[1];
            """
            return subprocess.run(
                ["php", "-d", "display_errors=0", "-r", script,
                 str(ROOT / "public/index.php")],
                capture_output=True, text=True, env=environment, check=True,
            )

    def test_dashboard_totals_details_and_escaping(self):
        xml = report_xml().replace(
            b"Example Reporter", b"&lt;script&gt;alert(1)&lt;/script&gt;"
        )
        failing = report_xml("failure", 8).replace(
            b"<spf>pass</spf>", b"<spf>fail</spf>"
        )
        self.store.ingest(self.key, 1, [
            parse_report(xml), parse_report(failing),
        ], False)
        parameters = {
            "start": "2026-12-01", "end": "2026-12-31",
            "domain": "example.org",
        }
        response = self.php(parameters)
        self.assertIn("STATUS=200", response.stderr)
        self.assertIn("<strong>20</strong>", response.stdout)
        self.assertIn("<strong>12</strong>", response.stdout)
        self.assertIn("<strong>8</strong>", response.stdout)
        self.assertNotIn("<script>", response.stdout)
        self.assertIn("&lt;script&gt;", response.stdout)
        identifier = self.scalar("SELECT MIN(id) FROM reports")
        detail = self.php({"id": str(identifier)})
        self.assertIn("STATUS=200", detail.stderr)
        self.assertIn("2001:db8::1", detail.stdout)
        self.assertIn("auth_results", detail.stdout)
        self.assertNotIn("<script>", detail.stdout)
        empty = self.php(dict(parameters, domain="other.example"))
        self.assertIn("<strong>0</strong>", empty.stdout)

    def test_dashboard_rejects_bad_input_and_missing_authentication(self):
        for parameters in (
            {"domain": "' OR 1=1 --"}, {"start": "2026-02-31"},
            {"end": "2024-01-01"}, {"page": "0"},
            {"domain": ["example.org"]}, {"id": "-1"},
        ):
            with self.subTest(parameters=parameters):
                self.assertIn("STATUS=400", self.php(parameters).stderr)
        for options in ({"user": ""}, {"https": ""}):
            self.assertIn("STATUS=403", self.php(**options).stderr)
        self.assertIn("STATUS=405", self.php(method="POST").stderr)
        self.assertIn("STATUS=404", self.php({"id": "999999"}).stderr)
        unavailable = self.php(config="/nonexistent/dmarc-test.ini")
        self.assertIn("STATUS=503", unavailable.stderr)
        self.assertNotIn(self.password, unavailable.stdout)

    @unittest.skipUnless(
        all(os.environ.get(key) for key in (
            "DMARC_TEST_DB_HOST", "DMARC_TEST_DB_PORT", "DMARC_TEST_DB_CA"
        )), "Set DMARC_TEST_DB_HOST, DMARC_TEST_DB_PORT and DMARC_TEST_DB_CA"
    )
    def test_tcp_tls_connections_and_invalid_ca(self):
        config = dict(self.config)
        del config["socket"]
        config.update({
            "host": os.environ["DMARC_TEST_DB_HOST"],
            "port": int(os.environ["DMARC_TEST_DB_PORT"]),
            "ssl_ca": os.environ["DMARC_TEST_DB_CA"],
        })
        remote = Store(config)
        try:
            self.assertTrue(remote.execute(
                "SHOW SESSION STATUS LIKE 'Ssl_cipher'"
            )[0][1])
            self.assertIn(remote.execute(
                "SHOW SESSION STATUS LIKE 'Ssl_version'"
            )[0][1], ("TLSv1.2", "TLSv1.3"))
            remote.ingest(
                self.key, 7, [parse_report(report_xml("tcp-tls"))], False
            )
        finally:
            remote.close()
        viewer = dict(config, user=self.view_user)
        result = self.php(database_config=viewer)
        self.assertIn("STATUS=200", result.stderr)
        untrusted = dict(
            config, ssl_ca="/etc/ssl/certs/ca-certificates.crt"
        )
        with self.assertRaises(MySQLdb.Error):
            Store(untrusted)
        result = self.php(database_config=dict(untrusted, user=self.view_user))
        self.assertIn("STATUS=503", result.stderr)
        # With an IP-only test certificate, localhost. resolves but mismatches.
        if os.environ.get("DMARC_TEST_DB_WRONG_HOST"):
            mismatch = dict(
                config, host=os.environ["DMARC_TEST_DB_WRONG_HOST"]
            )
            with self.assertRaises(MySQLdb.Error):
                Store(mismatch)
            self.assertIn("STATUS=503", self.php(
                database_config=dict(mismatch, user=self.view_user)
            ).stderr)
        if os.environ.get("DMARC_TEST_DB_PLAIN_PORT"):
            plaintext = dict(
                config, port=int(os.environ["DMARC_TEST_DB_PLAIN_PORT"])
            )
            with self.assertRaises(MySQLdb.OperationalError) as rejected:
                Store(plaintext)
            self.assertEqual(rejected.exception.args[0], 2026)
        if all(os.environ.get(key) for key in (
            "DMARC_TEST_APACHE", "DMARC_TEST_FPM", "DMARC_TEST_APACHE_MODULES"
        )):
            from tests.webserver import WebServer

            with tempfile.TemporaryDirectory(prefix="dmarc-tls-web-") as path:
                server = WebServer(path, viewer)
                try:
                    server.start()
                    status, _, body = server.request("/", auth=True)
                    self.assertEqual(status, 200, body)
                    self.assertIn("DMARC reporting dashboard", body)
                finally:
                    server.close()

    def test_php_rejects_ambiguous_or_insecure_database_config(self):
        for transport in (
            {"host": "db.example.net", "socket": SOCKET},
            {"host": "db.example.net"},
            {"host": "localhost", "ssl_ca": "/ca.pem"},
            {"host": "db;port=3307", "ssl_ca": "/ca.pem"},
            {"host": "db.example.net", "port": "70000", "ssl_ca": "/ca.pem"},
        ):
            config = {
                "name": self.name, "user": self.view_user,
                "password": self.password, **transport,
            }
            with self.subTest(transport=transport):
                self.assertIn("STATUS=503", self.php(
                    database_config=config
                ).stderr)

    @unittest.skipUnless(
        all(os.environ.get(key) for key in (
            "DMARC_TEST_APACHE", "DMARC_TEST_FPM", "DMARC_TEST_APACHE_MODULES"
        )),
        "Set DMARC_TEST_APACHE, DMARC_TEST_FPM and DMARC_TEST_APACHE_MODULES"
    )
    def test_real_https_apache_authentication_and_fpm(self):
        from tests.webserver import WebServer

        with tempfile.TemporaryDirectory(prefix="dmarc-web-") as directory:
            server = WebServer(directory, dict(
                self.config, user=self.view_user
            ))
            try:
                server.start()
                status, headers, body = server.request("/", tls=False)
                self.assertEqual(status, 301)
                self.assertTrue(headers["Location"].startswith("https://"))
                for path in (
                    "/", "/style.css", "/assets/bootstrap.min.css",
                    "/favicon.ico",
                ):
                    status, headers, _ = server.request(path)
                    self.assertEqual(status, 401)
                    self.assertIn("Basic", headers["WWW-Authenticate"])
                self.assertEqual(server.request(
                    "/", auth=True, password="wrong-test-password"
                )[0], 401)
                status, headers, body = server.request("/", auth=True)
                self.assertEqual(status, 200, body)
                self.assertIn("DMARC reporting dashboard", body)
                self.assertNotIn("<?php", body)
                self.assertIn("default-src 'none'",
                              headers["Content-Security-Policy"])
                self.assertIn("img-src 'self'",
                              headers["Content-Security-Policy"])
                self.assertIn('rel="icon" href="favicon.ico"', body)
                self.assertIn("no-store", headers["Cache-Control"])
                self.assertIn("max-age=", headers["Strict-Transport-Security"])
                status, headers, body = server.request(
                    "/style.css", auth=True
                )
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith("text/css"))
                status, headers, body = server.request(
                    "/favicon.ico", auth=True, binary=True
                )
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith("image/"))
                self.assertTrue(body.startswith(b"\x00\x00\x01\x00"))
                status, headers, body = server.request(
                    "/assets/bootstrap.min.css", auth=True
                )
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith("text/css"))
                self.assertEqual(body, Path(
                    "/usr/share/bootstrap-html/css/bootstrap.min.css"
                ).read_text())
                status, _, body = server.request("/", auth=True)
                self.assertIn('href="assets/bootstrap.min.css"', body)
                self.assertEqual(server.request(
                    "/?page=0", auth=True
                )[0], 400)
                self.assertEqual(server.request(
                    "/", auth=True, method="POST"
                )[0], 403)
                for path in ("/app/database.php", "/dmarc/ingest.py"):
                    self.assertEqual(
                        server.request(path, auth=True)[0], 404, path
                    )
            finally:
                server.close()

    @unittest.skipUnless(
        all(os.environ.get(key) for key in (
            "DMARC_TEST_APACHE", "DMARC_TEST_FPM", "DMARC_TEST_APACHE_MODULES"
        )),
        "Set DMARC_TEST_APACHE, DMARC_TEST_FPM and DMARC_TEST_APACHE_MODULES"
    )
    def test_existing_https_host_scopes_dashboard_to_subpath(self):
        from tests.webserver import WebServer

        self.store.ingest(
            self.key, 1, [parse_report(report_xml("existing-host"))], False
        )
        identifier = self.scalar("SELECT MIN(id) FROM reports")
        with tempfile.TemporaryDirectory(prefix="dmarc-shared-") as directory:
            server = WebServer(
                directory, dict(self.config, user=self.view_user),
                existing_host=True,
            )
            try:
                server.start()
                for path, expected in (
                    ("/", "Existing website"),
                    ("/dmarc-other/", "Unrelated path"),
                    ("/assets/bootstrap.min.css", "Existing asset"),
                ):
                    status, headers, body = server.request(path)
                    self.assertEqual(status, 200, path)
                    self.assertEqual(body, expected)
                    self.assertNotIn("WWW-Authenticate", headers)
                    self.assertNotIn("Cache-Control", headers)
                status, headers, _ = server.request("/dmarc/", tls=False)
                self.assertEqual(status, 404)
                self.assertNotIn("WWW-Authenticate", headers)
                for path in (
                    "/dmarc/", "/dmarc/index.php", "/dmarc/style.css",
                    "/dmarc/assets/bootstrap.min.css", "/dmarc/favicon.ico",
                ):
                    status, headers, _ = server.request(path)
                    self.assertEqual(status, 401, path)
                    self.assertIn("Basic", headers["WWW-Authenticate"])
                status, headers, _ = server.request("/dmarc", auth=True)
                self.assertEqual(status, 301)
                self.assertTrue(headers["Location"].endswith("/dmarc/"))
                status, _, body = server.request("/dmarc/", auth=True)
                self.assertEqual(status, 200, body)
                self.assertIn('href="assets/bootstrap.min.css"', body)
                self.assertIn('rel="icon" href="favicon.ico"', body)
                self.assertIn(f'href="?id={identifier}"', body)
                for path in (
                    "/dmarc/style.css", "/dmarc/assets/bootstrap.min.css",
                ):
                    status, headers, _ = server.request(path, auth=True)
                    self.assertEqual(status, 200, path)
                    self.assertTrue(
                        headers["Content-Type"].startswith("text/css")
                    )
                status, headers, body = server.request(
                    "/dmarc/favicon.ico", auth=True, binary=True
                )
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith("image/"))
                self.assertTrue(body.startswith(b"\x00\x00\x01\x00"))
                status, _, body = server.request(
                    f"/dmarc/?id={identifier}", auth=True
                )
                self.assertEqual(status, 200, body)
                self.assertIn("existing-host", body)
                self.assertEqual(server.request(
                    "/dmarc/?page=0", auth=True
                )[0], 400)
                self.assertEqual(server.request(
                    "/dmarc/", auth=True, method="POST"
                )[0], 403)
                for path in (
                    "/dmarc/app/database.php", "/dmarc/dmarc/ingest.py",
                ):
                    self.assertEqual(
                        server.request(path, auth=True)[0], 404, path
                    )
            finally:
                server.close()


if __name__ == "__main__":
    unittest.main()
