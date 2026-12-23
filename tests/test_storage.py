import ssl
import unittest
from unittest.mock import patch

import pymysql

from dmarc.storage import Store, TLSConnection, validate_database_config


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
                "dmarc.storage.TLSConnection"
            ) as connection:
                with self.assertRaises(ValueError):
                    Store(dict(self.credentials, **transport))
                connection.assert_not_called()

    def test_tcp_uses_certificate_and_hostname_verification(self):
        context = ssl.create_default_context()
        with patch(
            "dmarc.storage.ssl.create_default_context", return_value=context
        ) as create_context, patch(
            "dmarc.storage.TLSConnection"
        ) as connection:
            Store(dict(
                self.credentials, host="db.example.net", port=3307,
                ssl_ca="/etc/dmarc/certs/database-ca.pem",
            ))
        create_context.assert_called_once_with(
            cafile="/etc/dmarc/certs/database-ca.pem"
        )
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        options = connection.call_args.kwargs
        self.assertEqual(options["host"], "db.example.net")
        self.assertEqual(options["port"], 3307)
        self.assertIsNone(options["unix_socket"])
        self.assertIs(options["ssl"], context)

    def test_non_tls_server_rejected_before_authentication(self):
        client = TLSConnection(
            defer_connect=True, ssl=ssl.create_default_context()
        )
        client.server_capabilities = 0
        with patch.object(
            pymysql.connections.Connection, "_request_authentication"
        ) as authenticate:
            with self.assertRaises(pymysql.OperationalError):
                client._request_authentication()
        authenticate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
