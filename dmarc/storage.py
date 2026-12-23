"""MariaDB persistence over a local socket or certificate-verified TLS."""

import re
import ssl

import pymysql
from pymysql.constants import CLIENT

from dmarc.reports import Report, ReportError


def validate_database_config(config):
    for key in ("user", "password", "name"):
        if not isinstance(config.get(key), str) or not config[key]:
            raise ValueError("Missing or invalid database field: " + key)
    if not re.fullmatch(r"[A-Za-z0-9_]+", config["name"]):
        raise ValueError("Invalid database name")
    local = config.get("socket", "")
    host = config.get("host", "")
    if not isinstance(local, str) or not isinstance(host, str):
        raise ValueError("Database socket and host must be strings")
    if bool(local) == bool(host):
        raise ValueError("Configure exactly one database socket or host")
    if local:
        if not local.startswith("/") or "\0" in local:
            raise ValueError("Database socket must be an absolute path")
    else:
        if (not re.fullmatch(r"[A-Za-z0-9._:-]+", host)
                or host.lower() == "localhost"):
            raise ValueError("Use a database DNS name or IP, not localhost")
        port = config.get("port", 3306)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid database port")
        ca = config.get("ssl_ca")
        if not isinstance(ca, str) or not ca.startswith("/"):
            raise ValueError("TCP database access requires an absolute ssl_ca")


class TLSConnection(pymysql.connections.Connection):
    def _request_authentication(self):
        # PyMySQL 1.1 otherwise falls back to plaintext on non-TLS servers.
        if self.ssl and not self.server_capabilities & CLIENT.SSL:
            raise pymysql.OperationalError(2026, "Database TLS is required")
        super()._request_authentication()


class Store:
    def __init__(self, config):
        validate_database_config(config)
        context = None
        if config.get("host"):
            context = ssl.create_default_context(cafile=config["ssl_ca"])
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.connection = TLSConnection(
            unix_socket=config.get("socket") or None,
            host=config.get("host", "localhost"),
            port=config.get("port", 3306), ssl=context,
            user=config["user"],
            password=config["password"], database=config["name"],
            charset="utf8mb4", autocommit=False, connect_timeout=10,
            read_timeout=30, write_timeout=30,
            init_command="SET time_zone='+00:00'",
        )

    def execute(self, query, parameters=()):
        with self.connection.cursor() as cursor:
            cursor.execute(query, parameters)
            return cursor.fetchall()

    def lock(self):
        result = self.execute("SELECT GET_LOCK('dmarc-import', 0)")
        if result != ((1,),):
            raise RuntimeError("Another importer is running")

    def initialize(self, key: str) -> int:
        self.execute(
            "INSERT INTO mailboxes (mailbox_key) VALUES (%s) "
            "ON DUPLICATE KEY UPDATE mailbox_key=VALUES(mailbox_key)", (key,)
        )
        self.connection.commit()
        return self.execute(
            "SELECT last_uid FROM mailboxes WHERE mailbox_key=%s", (key,)
        )[0][0]

    def status(self, key: str, uid: int):
        return self.execute(
            "SELECT status, archive_pending FROM messages "
            "WHERE mailbox_key=%s AND uid=%s", (key, uid)
        )

    def pending(self, key: str, retry_failed: bool):
        clause = "archive_pending=1"
        if retry_failed:
            clause += " OR status='failed'"
        return self.execute(
            "SELECT uid FROM messages WHERE mailbox_key=%s AND (" + clause
            + ") ORDER BY uid LIMIT 100", (key,)
        )

    def add_report(self, report: Report):
        existing = self.execute(
            "SELECT fingerprint FROM reports WHERE identity_hash=%s",
            (report.identity,),
        )
        if existing:
            if existing[0][0] != report.fingerprint:
                raise ReportError("Conflicting duplicate report identity")
            return
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO reports "
                "(identity_hash, fingerprint, organization, reporter_email, "
                "report_identifier, domain, begin_epoch, end_epoch, "
                "published_policy, xml_document) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (report.identity, report.fingerprint, report.organization,
                 report.email, report.report_id, report.domain, report.begin,
                 report.end, report.policy, report.xml),
            )
            report_id = cursor.lastrowid
            cursor.executemany(
                "INSERT INTO records (report_id, source_ip, message_count, "
                "disposition, dkim, spf, header_from) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                [(report_id, row.source_ip, row.count, row.disposition,
                  row.dkim, row.spf, row.header_from)
                 for row in report.records],
            )

    def receipt(self, key, uid, status, archive=False, error=None):
        self.execute(
            "INSERT INTO messages "
            "(mailbox_key, uid, status, error_code, archive_pending) "
            "VALUES (%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE "
            "status=VALUES(status), error_code=VALUES(error_code), "
            "archive_pending=VALUES(archive_pending), "
            "processed_at=CURRENT_TIMESTAMP",
            (key, uid, status, error, archive),
        )

    def ingest(self, key, uid, reports, archive):
        try:
            for report in reports:
                self.add_report(report)
            self.receipt(
                key, uid, "imported" if reports else "ignored",
                bool(reports) and archive,
            )
            self.connection.commit()
        except (ReportError, pymysql.MySQLError):
            self.connection.rollback()
            raise

    def failed(self, key, uid, code):
        self.connection.rollback()
        self.receipt(key, uid, "failed", error=code)
        self.connection.commit()

    def archived(self, key, uid):
        self.execute(
            "UPDATE messages SET archive_pending=0 "
            "WHERE mailbox_key=%s AND uid=%s", (key, uid)
        )
        self.connection.commit()

    def advance(self, key, uid):
        self.execute(
            "UPDATE mailboxes SET last_uid=GREATEST(last_uid,%s) "
            "WHERE mailbox_key=%s", (uid, key)
        )
        self.connection.commit()

    def close(self):
        self.connection.close()
