import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import MySQLdb

from dmarc.ingest import (
    fetch_mail, load_config, main, process, quote_mailbox, run,
)
from dmarc.reports import MAX_MAIL, ReportError
from tests.test_reports import mail_with, report_xml


class IngestTests(unittest.TestCase):
    def test_native_database_errors_hide_sensitive_details(self):
        with (
            patch("sys.argv", ["ingest"]),
            patch("dmarc.ingest.load_config", return_value={}),
            patch("dmarc.ingest.logging.basicConfig"),
            patch(
                "dmarc.ingest.run",
                side_effect=MySQLdb.OperationalError(2003, "private-details"),
            ),
            self.assertLogs("dmarc", level="ERROR") as logged,
        ):
            self.assertEqual(main(), 1)
        self.assertNotIn("private-details", "\n".join(logged.output))

    def test_oversize_mail_not_fetched(self):
        client = Mock()
        client.uid.return_value = (
            "OK", [f"1 (RFC822.SIZE {MAX_MAIL + 1})".encode()]
        )
        with self.assertRaises(ReportError):
            fetch_mail(client, 1)
        client.uid.assert_called_once_with("FETCH", "1", "(RFC822.SIZE)")

    def test_config_rejects_world_readable_secret_file(self):
        with tempfile.NamedTemporaryFile() as config:
            os.chmod(config.name, 0o644)
            with self.assertRaises(ValueError):
                load_config(config.name)

    def test_mailbox_quoting_and_command_injection(self):
        self.assertEqual(quote_mailbox('A "B"'), '"A \\"B\\""')
        with self.assertRaises(ValueError):
            quote_mailbox("INBOX\r\nDELETE other")

    def test_commit_precedes_archive_and_failed_move_stays_pending(self):
        client = Mock()
        client.uid.return_value = ("NO", [b"archive unavailable"])
        store = Mock()
        store.status.side_effect = [(), (("imported", True),)]
        mail = {"processed_action": "archive", "archive_folder": "Archive"}
        with patch("dmarc.ingest.fetch_mail", return_value=mail_with(
            ("r.xml", report_xml())
        )):
            with self.assertRaises(RuntimeError):
                process(client, store, "key", 42, mail, False)
        store.ingest.assert_called_once()
        store.archived.assert_not_called()
        store.failed.assert_not_called()

    def test_pending_archive_retries_without_reimport(self):
        store = Mock()
        store.status.return_value = (("imported", True),)
        client = Mock()
        client.uid.return_value = ("OK", [b"moved"])
        process(client, store, "key", 42, {
            "processed_action": "archive", "archive_folder": "Archive"
        }, False)
        store.ingest.assert_not_called()
        client.uid.assert_called_once_with("MOVE", "42", '"Archive"')
        store.archived.assert_called_once_with("key", 42)

    def test_leave_mode_never_moves_even_with_old_pending_archive(self):
        store = Mock()
        store.status.return_value = (("imported", True),)
        client = Mock()
        process(client, store, "key", 42, {
            "processed_action": "leave"
        }, False)
        client.uid.assert_not_called()

    def test_invalid_message_recorded_and_not_archived(self):
        store = Mock()
        store.status.return_value = ()
        with patch("dmarc.ingest.fetch_mail", return_value=mail_with(
            ("bad.xml", b"broken")
        )), self.assertLogs("dmarc", level="WARNING"):
            failed = process(Mock(), store, "key", 7, {
                "processed_action": "archive", "archive_folder": "Archive"
            }, False)
        self.assertTrue(failed)
        store.failed.assert_called_once_with("key", 7, "invalid_report")
        store.ingest.assert_not_called()
        store.archived.assert_not_called()

    def test_run_uses_readonly_selection_peek_and_bounded_uid_window(self):
        client = Mock()
        client.__enter__ = Mock(return_value=client)
        client.__exit__ = Mock(return_value=False)
        client.login.return_value = ("OK", [])
        client.capability.return_value = ("OK", [b"IMAP4rev1 MOVE"])
        client.select.return_value = ("OK", [b"2"])
        client.response.side_effect = [
            ("UIDVALIDITY", [b"100"]), ("UIDNEXT", [b"9000"])
        ]
        client.uid.return_value = ("OK", [b""])
        store = Mock()
        store.initialize.return_value = 10
        store.pending.return_value = []
        with patch("dmarc.ingest.Store", return_value=store), patch(
            "dmarc.ingest.imaplib.IMAP4_SSL", return_value=client
        ):
            result = run({
                "imap": {"host": "imap.example", "port": 993,
                         "user": "test", "password": "test",
                         "folder": "INBOX", "processed_action": "leave"},
                "database": {},
            })
        self.assertEqual(result, 0)
        client.select.assert_called_once_with('"INBOX"', readonly=True)
        client.uid.assert_called_once_with("SEARCH", None, "UID", "11:510")
        self.assertEqual(store.advance.call_args.args[1], 510)


if __name__ == "__main__":
    unittest.main()
