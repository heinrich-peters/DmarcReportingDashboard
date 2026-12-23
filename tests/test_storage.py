import stat
import unittest
from pathlib import Path
from unittest.mock import patch

import MySQLdb

from dmarc.storage import Store, validate_database_config


class DatabaseConfigTests(unittest.TestCase):
    def setUp(self):
        self.credentials = {
            "name": "dmarc", "user": "import", "password": "test-password",
        }

    def test_socket_and_tcp_configurations(self):
        validate_database_config(dict(
            self.credentials, socket="/run/mysqld/mysqld.sock"
        ))
        validate_database_config(dict(
            self.credentials, host="db.example.net", port=3307,
            ssl_ca="/etc/dmarc/certs/database-ca.pem",
        ))

    def test_invalid_or_ambiguous_connections_rejected_before_connect(self):
        for transport in (
            {}, {"socket": "relative.sock"},
            {"socket": "/run/mysql.sock", "host": "db.example.net"},
            {"host": "localhost", "ssl_ca": "/ca.pem"},
            {"host": "db.example.net"},
            {"host": "db;port=3307", "ssl_ca": "/ca.pem"},
            {"host": "db.example.net", "ssl_ca": "relative.pem"},
            {"host": "db.example.net", "ssl_ca": "/ca.pem", "port": 0},
            {"host": "db.example.net", "ssl_ca": "/ca.pem", "port": 65536},
            {"host": "db.example.net", "ssl_ca": "/ca.pem", "port": True},
        ):
            with self.subTest(transport=transport), patch(
                "dmarc.storage.MySQLdb.connect"
            ) as connection:
                with self.assertRaises(ValueError):
                    Store(dict(self.credentials, **transport))
                connection.assert_not_called()

    def test_tcp_uses_certificate_and_hostname_verification(self):
        captured = {}

        def connect(**options):
            defaults = Path(options["read_default_file"])
            captured["path"] = defaults
            captured["text"] = defaults.read_text()
            captured["mode"] = stat.S_IMODE(defaults.stat().st_mode)

        with patch(
            "dmarc.storage.MySQLdb.connect", side_effect=connect
        ) as call:
            Store(dict(
                self.credentials, host="db.example.net", port=3307,
                ssl_ca="/etc/dmarc/certs/database-ca.pem",
            ))
        self.assertEqual(captured["mode"], 0o600)
        self.assertFalse(captured["path"].exists())
        self.assertIn("ssl-enforce=1", captured["text"])
        self.assertIn("ssl-verify-server-cert=1", captured["text"])
        self.assertIn("tls-version=TLSv1.2,TLSv1.3", captured["text"])
        self.assertNotIn(self.credentials["password"], captured["text"])
        options = call.call_args.kwargs
        self.assertEqual(options["ssl"], {
            "ca": "/etc/dmarc/certs/database-ca.pem",
        })
        self.assertEqual(options["read_default_group"], "client")
        self.assertEqual(
            (options["host"], options["port"]), ("db.example.net", 3307)
        )
        self.assertNotIn("unix_socket", options)

    def test_tls_option_file_removed_when_connection_fails(self):
        paths = []

        def connect(**options):
            paths.append(Path(options["read_default_file"]))
            raise MySQLdb.OperationalError(2026, "TLS unavailable")

        with patch("dmarc.storage.MySQLdb.connect", side_effect=connect):
            with self.assertRaises(MySQLdb.OperationalError):
                Store(dict(
                    self.credentials, host="db.example.net", ssl_ca="/ca.pem"
                ))
        self.assertFalse(paths[0].exists())


if __name__ == "__main__":
    unittest.main()
