"""Opt-in tests against a disposable MariaDB server and Apache/FPM."""

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import unittest
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import MySQLdb

from dmarc.backfill_dns import backfill
from dmarc.dns import DNSResult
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
            cursor.execute("DELETE FROM sender_dns")
        lookup = patch(
            "dmarc.dns.ReverseDNS.lookup",
            return_value=DNSResult((), "not_found"),
        )
        self.dns_lookup = lookup.start()
        self.addCleanup(lookup.stop)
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

    def test_sender_names_are_cached_and_do_not_change_message_totals(self):
        self.dns_lookup.side_effect = [
            DNSResult(("mail.example", "mx.example"), "resolved"),
            DNSResult((), "not_found"),
            DNSResult((), "timeout"),
        ]
        reports = [
            parse_report(report_xml(str(index)).replace(
                b"2001:db8::1", ip.encode()
            ))
            for index, ip in enumerate((
                "2001:db8::1", "2001:db8::1",
                "2001:db8::2", "2001:db8::2", "2001:db8::3",
            ))
        ]
        self.store.ingest(self.key, 1, reports, False)
        self.assertEqual(self.dns_lookup.call_count, 3)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM sender_dns"), 3)
        self.assertEqual(self.store.status(self.key, 1), (("imported", 0),))
        parameters = {"start": "2026-12-01", "end": "2026-12-31"}
        response = self.php(parameters)
        self.assertIn("STATUS=200", response.stderr)
        self.assertIn("<strong>60</strong>", response.stdout)
        self.assertIn('text-body-secondary">mail.example, mx.example</span>',
                      response.stdout)
        self.assertIn("No reverse DNS name", response.stdout)
        self.assertIn("DNS lookup unavailable", response.stdout)
        with self.admin.cursor() as cursor:
            cursor.execute("SELECT report_identifier, id FROM reports")
            identifiers = dict(cursor.fetchall())
        for identifier, expected in (
            ("0", "mail.example, mx.example"),
            ("2", "No reverse DNS name"),
            ("4", "DNS lookup unavailable"),
        ):
            with self.subTest(identifier=identifier):
                detail = self.php({"id": str(identifiers[identifier])})
                self.assertIn("STATUS=200", detail.stderr)
                self.assertIn(
                    f'text-body-secondary">{expected}</span>', detail.stdout
                )
        with self.admin.cursor() as cursor:
            cursor.execute("DELETE FROM sender_dns WHERE source_ip='2001:db8::3'")
            cursor.execute(
                "UPDATE sender_dns SET hostnames=%s "
                "WHERE source_ip='2001:db8::1'",
                (json.dumps(["<script>untrusted</script>"]),),
            )
        pending = self.php({"id": str(identifiers["4"])})
        self.assertIn("DNS lookup pending", pending.stdout)
        response = self.php(parameters)
        self.assertNotIn("<script>", response.stdout)
        self.assertIn(
            "&lt;script&gt;untrusted&lt;/script&gt;", response.stdout
        )
        detail = self.php({"id": str(identifiers["0"])})
        self.assertNotIn("<script>", detail.stdout)
        self.assertIn("&lt;script&gt;untrusted&lt;/script&gt;", detail.stdout)
        with self.admin.cursor() as cursor:
            cursor.execute(
                "UPDATE sender_dns SET hostnames='[]' "
                "WHERE source_ip='2001:db8::1'"
            )
        self.assertIn(
            "STATUS=503", self.php({"id": str(identifiers["0"])}).stderr
        )

    def test_dns_backfill_is_resumable_and_can_refresh_cached_results(self):
        reports = [
            parse_report(report_xml(str(index)).replace(
                b"2001:db8::1", f"2001:db8::{index}".encode()
            )) for index in range(1, 4)
        ]
        self.store.ingest(self.key, 1, reports, False)
        with self.admin.cursor() as cursor:
            cursor.execute("DELETE FROM sender_dns")
        self.dns_lookup.reset_mock()
        self.dns_lookup.return_value = DNSResult(
            ("restored.example",), "resolved"
        )
        self.assertEqual(backfill(self.store, limit=2)["resolved"], 2)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM sender_dns"), 2)
        self.assertEqual(backfill(self.store)["resolved"], 1)
        self.assertEqual(backfill(self.store).total(), 0)
        self.assertEqual(self.dns_lookup.call_count, 3)
        self.dns_lookup.return_value = DNSResult((), "pending")
        self.assertEqual(backfill(self.store, refresh=True)["pending"], 3)
        self.assertEqual(self.scalar(
            "SELECT COUNT(*) FROM sender_dns WHERE checked_at IS NULL"
        ), 3)
        self.dns_lookup.return_value = DNSResult(
            ("retried.example",), "resolved"
        )
        self.assertEqual(backfill(self.store)["resolved"], 3)
        self.assertEqual(self.scalar(
            "SELECT COUNT(*) FROM sender_dns WHERE checked_at IS NOT NULL"
        ), 3)

    def test_dns_schema_upgrade_is_idempotent(self):
        self.store.connection.rollback()
        with self.admin.cursor() as cursor:
            cursor.execute("DROP TABLE sender_dns")
            cursor.execute("ALTER TABLE records DROP INDEX records_source_ip")
            migration = (
                ROOT / "sql/migrations/001_sender_dns.sql"
            ).read_text()
            for _ in range(2):
                for statement in migration.split(";"):
                    if statement.strip():
                        cursor.execute(statement)
        self.store.ingest(
            self.key, 1, [parse_report(report_xml("migrated"))], False
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM sender_dns"), 1)

    def table(self, response, identifier):
        self.assertIn("STATUS=200", response.stderr)
        marker = f'<table id="{identifier}"'
        self.assertIn(marker, response.stdout)
        return response.stdout.split(marker, 1)[1].split("</table>", 1)[0]

    def links(self, markup):
        return [
            parse_qs(urlsplit(unescape(href)).query, keep_blank_values=True)
            for href in re.findall(r'href="([^"]+)"', markup)
        ]

    def assert_counts(self, markup, *values):
        pattern = r"\s*".join(
            r"<td(?:\s[^>]*)?>" + re.escape(value) + r"</td>"
            for value in values
        )
        self.assertRegex(markup, pattern)

    def test_report_groups_aggregate_domains_partners_and_filters(self):
        extra_record = report_xml("extra", 3).split(
            b"<record>", 1
        )[1].split(b"</record>", 1)[0]
        first = report_xml(
            "&lt;script&gt;first&lt;/script&gt;"
        ).replace(
            b"</feedback>", b"<record>" + extra_record
            + b"</record></feedback>"
        )
        failing = report_xml("failure", 8).replace(
            b"<spf>pass</spf>", b"<spf>fail</spf>"
        ).replace(
            b"1797984000", b"1798070400"
        ).replace(b"1798070399", b"1798156799")
        other_org = report_xml("other-org", 7).replace(
            b"Example Reporter", b"Another Reporter"
        )
        other_email = report_xml("other-email", 11).replace(
            b"reports@example.net", b"other@example.net"
        )
        other_domain = report_xml("other-domain", 13).replace(
            b"Example.ORG", b"other.example"
        )
        outside = report_xml("outside", 99).replace(
            b"1797984000", b"1801440000"
        ).replace(b"1798070399", b"1801526399")
        self.store.ingest(self.key, 1, [
            parse_report(xml) for xml in (
                first, failing, other_org, other_email, other_domain, outside
            )
        ], False)
        filters = {
            "start": "2026-12-01", "end": "2026-12-31", "domain": "",
        }
        table = self.table(self.php(filters), "report-groups")
        self.assertEqual(table.count("<tr>"), 6)
        row = next(
            row for row in table.split("<tr>")
            if ">example.org</td>" in row
            and "<td>Example Reporter<span" in row
            and ">reports@example.net</span>" in row
        )
        self.assert_counts(row, "2", "23", "15", "8")
        self.assertIn("2026-12-23 00:00:00", row)
        self.assertIn("2026-12-24 23:59:59", row)
        selected = {
            key: values[0] for key, values in self.links(row)[0].items()
        }
        self.assertEqual(
            {key: selected[key] for key in filters}, filters
        )
        members = self.php(selected)
        table = self.table(members, "group-reports")
        self.assertEqual(table.count("<tr>"), 4)
        self.assertNotIn("<script>", members.stdout)
        self.assertIn("&lt;script&gt;first&lt;/script&gt;", table)
        self.assertNotIn("other-org", table)
        self.assertNotIn("other-email", table)
        self.assertNotIn("other-domain", table)
        self.assertNotIn("outside", table)
        self.assertIn(
            {key: [value] for key, value in filters.items()},
            self.links(members.stdout),
        )
        detail_parameters = {
            key: values[0] for key, values in self.links(table)[0].items()
        }
        detail = self.php(detail_parameters)
        self.assertIn("STATUS=200", detail.stderr)
        self.assertIn("Validated report XML", detail.stdout)
        self.assertIn(
            {key: [value] for key, value in selected.items()},
            self.links(detail.stdout),
        )
        filtered = self.table(
            self.php(dict(filters, domain="other.example")), "report-groups"
        )
        self.assertEqual(filtered.count("<tr>"), 3)
        self.assertNotIn(">example.org</td>", filtered)
        narrowed = self.table(self.php(dict(
            selected, start="2026-12-23", end="2026-12-23"
        )), "group-reports")
        self.assertEqual(narrowed.count("<tr>"), 3)
        self.assertNotIn("failure", narrowed)
        groups = self.table(self.php(dict(
            filters, start="2026-12-23", end="2026-12-23"
        )), "report-groups")
        self.assert_counts(groups, "1", "15", "15", "0")

    def test_partner_report_counts_use_alignment_and_message_weights(self):
        records = []
        for dkim, spf, count in (
            ("fail", "pass", 1200), ("pass", "fail", 7),
            ("pass", "pass", 5), ("fail", "fail", 9),
        ):
            xml = report_xml(count=count).replace(
                b"<dkim>fail</dkim>", f"<dkim>{dkim}</dkim>".encode()
            ).replace(
                b"<spf>pass</spf>", f"<spf>{spf}</spf>".encode()
            )
            records.append(
                b"<record>" + xml.split(b"<record>", 1)[1].split(
                    b"</record>", 1
                )[0] + b"</record>"
            )
        mixed = (
            report_xml("mixed").split(b"<record>", 1)[0]
            + b"".join(records) + b"</feedback>"
        )
        failed = report_xml("failed", 8).replace(
            b"<spf>pass</spf>", b"<spf>fail</spf>"
        )
        self.store.ingest(self.key, 1, [
            parse_report(mixed), parse_report(failed),
        ], False)
        identifier = str(self.scalar("SELECT MIN(id) FROM reports"))
        filters = {"start": "2026-12-01", "end": "2026-12-31"}
        overview = self.php(filters)
        for label, count in (
            ("DMARC pass", "1,212"), ("DMARC fail", "17"),
            ("Aligned SPF pass", "1,205"), ("Aligned SPF fail", "24"),
            ("Aligned DKIM pass", "12"), ("Aligned DKIM fail", "1,217"),
        ):
            with self.subTest(label=label):
                self.assertIn(
                    f"<h2>{label}</h2><strong>{count}</strong>",
                    overview.stdout,
                )
        groups = self.table(overview, "report-groups")
        self.assert_counts(
            groups, "2", "1,229", "1,212", "17", "1,205", "24", "12", "1,217"
        )
        senders = self.table(overview, "top-senders")
        self.assertIn("Aligned SPF<br>fail", senders)
        self.assertIn("Aligned DKIM<br>fail", senders)
        self.assert_counts(senders, "1,229", "17", "24", "1,217")
        table = self.table(self.php({
            "group": identifier, "start": "2026-12-01", "end": "2026-12-31",
        }), "group-reports")
        self.assertIn('scope="colgroup">DMARC</th>', table)
        self.assertIn('scope="colgroup">Aligned SPF</th>', table)
        self.assertIn('scope="colgroup">Aligned DKIM</th>', table)
        self.assertEqual(table.count("<tr>"), 4)
        mixed_row = next(
            row for row in table.split("<tr>") if ">mixed</a>" in row
        )
        failed_row = next(
            row for row in table.split("<tr>") if ">failed</a>" in row
        )
        self.assert_counts(
            mixed_row, "1,212", "9", "1,205", "16", "12", "1,209"
        )
        self.assert_counts(failed_row, "0", "8", "0", "8", "0", "8")

    def test_group_and_member_pagination_are_separate_and_stable(self):
        reports = []
        for index in range(101):
            reports.append(parse_report(report_xml(f"member-{index}")))
            reports.append(parse_report(report_xml(
                f"other-{index}"
            ).replace(b"Example.ORG", f"g{index:03d}.example".encode())))
        self.store.ingest(self.key, 1, reports, False)
        filters = {
            "start": "2026-12-01", "end": "2026-12-31", "domain": "",
        }

        def page_links(parameters, table_id):
            response = self.php(parameters)
            body = self.table(response, table_id).split("<tbody>", 1)[1]
            return self.links(body), response

        first, response = page_links(
            dict(filters, page="1"), "report-groups"
        )
        second, _ = page_links(dict(filters, page="2"), "report-groups")
        self.assertEqual((len(first), len(second)), (100, 2))
        groups = [link["group"][0] for link in first + second]
        self.assertEqual(len(set(groups)), 102)
        self.assertIn(
            {key: [value] for key, value in dict(filters, page="2").items()},
            self.links(response.stdout),
        )
        identifier = str(self.scalar(
            "SELECT MIN(id) FROM reports WHERE domain='example.org'"
        ))
        selected = dict(filters, group=identifier)
        first, response = page_links(
            dict(selected, page="1"), "group-reports"
        )
        second, previous = page_links(
            dict(selected, page="2"), "group-reports"
        )
        self.assertEqual((len(first), len(second)), (100, 1))
        identifiers = [link["id"][0] for link in first + second]
        self.assertEqual(len(set(identifiers)), 101)
        for link in first + second:
            self.assertNotIn("page", link)
            for key, value in selected.items():
                self.assertEqual(link[key], [value])
        self.assertIn(
            {key: [value] for key, value in dict(selected, page="2").items()},
            self.links(response.stdout),
        )
        self.assertIn(
            {key: [value] for key, value in dict(selected, page="1").items()},
            self.links(previous.stdout),
        )

    def test_group_sorting_is_numeric_stable_and_preserved_across_pages(self):
        reports = [
            parse_report(report_xml(str(index), index + 1).replace(
                b"Example.ORG", f"g{index:03d}.example".encode()
            ))
            for index in range(101)
        ]
        self.store.ingest(self.key, 1, reports, False)
        filters = {"start": "2026-12-01", "end": "2026-12-31"}
        default = self.table(self.php(filters), "report-groups")
        self.assertIn('aria-sort="ascending"', default)
        self.assertLess(default.index(">g000.example</td>"),
                        default.index(">g001.example</td>"))
        parameters = dict(filters, sort="messages", direction="desc", page="1")
        response = self.php(parameters)
        first = self.table(response, "report-groups")
        second = self.table(self.php(dict(parameters, page="2")), "report-groups")
        self.assertLess(first.index(">g100.example</td>"),
                        first.index(">g099.example</td>"))
        self.assertIn(">g000.example</td>", second)
        self.assertIn(
            {key: [str(value)] for key, value in dict(parameters, page="2").items()},
            self.links(response.stdout),
        )
        header_links = self.links(first.split("<tbody>", 1)[0])
        self.assertIn(
            {key: [value] for key, value in dict(
                filters, domain="", sort="messages", direction="asc"
            ).items()},
            header_links,
        )
        for key in (
            "domain", "partner", "reports", "messages", "dmarc_pass",
            "dmarc_fail", "spf_pass", "spf_fail", "dkim_pass", "dkim_fail",
            "period_start", "period_end",
        ):
            with self.subTest(sort=key):
                result = self.php(dict(filters, sort=key, direction="desc"))
                table = self.table(result, "report-groups")
                body = table.split("<tbody>", 1)[1]
                expected = (
                    "g100.example" if key in (
                        "domain", "messages", "dmarc_pass", "spf_pass", "dkim_fail"
                    ) else "g000.example"
                )
                self.assertIn(f">{expected}</td>", body.split("</tr>", 1)[0])

    def test_dashboard_rejects_bad_input_and_missing_authentication(self):
        for parameters in (
            {"domain": "' OR 1=1 --"}, {"start": "2026-02-31"},
            {"end": "2024-01-01"}, {"page": "0"},
            {"domain": ["example.org"]}, {"id": "-1"},
            {"group": "-1"}, {"group": ["1"]}, {"group": "1 OR 1=1"},
            {"sort": "r.domain DESC"}, {"sort": ["domain"]},
            {"direction": "desc, r.id"}, {"direction": ["asc"]},
        ):
            with self.subTest(parameters=parameters):
                self.assertIn("STATUS=400", self.php(parameters).stderr)
        for options in ({"user": ""}, {"https": ""}):
            self.assertIn("STATUS=403", self.php(**options).stderr)
        self.assertIn("STATUS=405", self.php(method="POST").stderr)
        self.assertIn("STATUS=404", self.php({"id": "999999"}).stderr)
        self.assertIn("STATUS=404", self.php({"group": "999999"}).stderr)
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
                self.assertIn(f"group={identifier}", body)
                self.assertIn("View reports", body)
                status, _, body = server.request(
                    f"/dmarc/?group={identifier}", auth=True
                )
                self.assertEqual(status, 200, body)
                self.assertIn(f"id={identifier}", body)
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
