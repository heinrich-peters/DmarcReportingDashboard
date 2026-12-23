import subprocess
import unittest
from unittest.mock import patch

import MySQLdb

from dmarc.backfill_dns import main
from dmarc.dns import DNSResult, ReverseDNS


class ReverseDNSTests(unittest.TestCase):
    def test_ipv6_names_and_aliases_are_normalized_and_deduplicated(self):
        response = subprocess.CompletedProcess([], 0, stdout=(
            b"2001:db8::1 MX.Example.ORG. alias.example.org\n"
            b"2001:db8::1 mx.example.org\n"
        ))
        with patch("dmarc.dns.subprocess.run", return_value=response) as run:
            result = ReverseDNS().lookup("2001:0db8:0:0:0:0:0:1")
        self.assertEqual(result, DNSResult(
            ("alias.example.org", "mx.example.org"), "resolved"
        ))
        self.assertEqual(
            run.call_args.args[0],
            ["/usr/bin/getent", "hosts", "2001:db8::1"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 2.0)

    def test_missing_reverse_name_is_an_explicit_negative_result(self):
        with (
            patch("dmarc.dns.subprocess.run", return_value=(
                subprocess.CompletedProcess([], 2, stdout=b"")
            )),
            self.assertLogs("dmarc", level="INFO"),
        ):
            result = ReverseDNS().lookup("192.0.2.1")
        self.assertEqual(result, DNSResult((), "not_found"))

    def test_failures_and_untrusted_responses_are_reported(self):
        for outcome, expected in (
            (subprocess.TimeoutExpired("getent", 2), "timeout"),
            (OSError("private resolver details"), "error"),
            (subprocess.CompletedProcess([], 1, stdout=b""), "error"),
            (subprocess.CompletedProcess([], 0, stdout=b""), "error"),
            (subprocess.CompletedProcess(
                [], 0, stdout=b"192.0.2.1 <script>\n"
            ), "error"),
            (subprocess.CompletedProcess(
                [], 0, stdout=b"192.0.2.2 wrong.example\n"
            ), "error"),
        ):
            with self.subTest(outcome=outcome):
                options = (
                    {"side_effect": outcome} if isinstance(outcome, Exception)
                    else {"return_value": outcome}
                )
                with (
                    patch("dmarc.dns.subprocess.run", **options),
                    self.assertLogs("dmarc", level="WARNING") as logged,
                ):
                    result = ReverseDNS().lookup("192.0.2.1")
                self.assertEqual(result, DNSResult((), expected))
                self.assertNotIn(
                    "private resolver details", str(logged.output)
                )
                self.assertNotIn("<script>", str(logged.output))

    def test_budget_bounds_timeout_and_defers_further_lookups(self):
        resolver = ReverseDNS(budget=2.0)
        with (
            patch("dmarc.dns.time.monotonic", side_effect=[0, 1.5, 2, 2.5]),
            patch("dmarc.dns.subprocess.run", side_effect=[
                subprocess.CompletedProcess(
                    [], 0, stdout=b"192.0.2.1 mail.example\n"
                ),
                subprocess.TimeoutExpired("getent", 0.5),
            ]) as run,
            self.assertLogs("dmarc", level="WARNING"),
        ):
            self.assertEqual(resolver.lookup("192.0.2.1").status, "resolved")
            self.assertEqual(resolver.lookup("192.0.2.2").status, "timeout")
            self.assertEqual(resolver.lookup("192.0.2.3").status, "pending")
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args.kwargs["timeout"], 0.5)

    def test_reverse_name_results_are_bounded(self):
        names = " ".join(f"mx{i:02d}.example" for i in range(17))
        with (
            patch("dmarc.dns.subprocess.run", return_value=(
                subprocess.CompletedProcess(
                    [], 0, stdout=f"192.0.2.1 {names}\n".encode()
                )
            )),
            self.assertLogs("dmarc", level="WARNING"),
        ):
            result = ReverseDNS().lookup("192.0.2.1")
        self.assertEqual(len(result.hostnames), 16)

    def test_invalid_ip_never_reaches_system_resolver(self):
        with patch("dmarc.dns.subprocess.run") as run:
            with self.assertRaises(ValueError):
                ReverseDNS().lookup("--invalid")
        run.assert_not_called()

    def test_backfill_reports_database_errors_without_sensitive_details(self):
        with (
            patch("sys.argv", ["backfill_dns"]),
            patch("dmarc.backfill_dns.load_config",
                  return_value={"database": {}}),
            patch("dmarc.backfill_dns.logging.basicConfig"),
            patch("dmarc.backfill_dns.Store", side_effect=(
                MySQLdb.OperationalError(2003, "private-details")
            )),
            self.assertLogs("dmarc", level="ERROR") as logged,
        ):
            self.assertEqual(main(), 1)
        self.assertNotIn("private-details", str(logged.output))


if __name__ == "__main__":
    unittest.main()
