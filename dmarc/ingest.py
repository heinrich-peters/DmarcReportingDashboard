"""Scheduled IMAPS client with durable UID receipts and optional UID MOVE."""

import argparse
import hashlib
import imaplib
import json
import logging
import os
import re
import ssl
import stat
import tomllib
from contextlib import closing

import pymysql

from dmarc.reports import MAX_MAIL, ReportError, attachment_reports
from dmarc.storage import Store, validate_database_config


LOG = logging.getLogger("dmarc")
UID_WINDOW = 500


def load_config(path):
    with open(path, "rb") as stream:
        mode = os.fstat(stream.fileno()).st_mode
        if not stat.S_ISREG(mode) or mode & 0o007 or mode & 0o020:
            raise ValueError(
                "Config must be a non-world-readable regular file"
            )
        config = tomllib.load(stream)
    mail = config["imap"]
    database = config["database"]
    for section, keys in (
        (mail, ("host", "user", "password", "folder")),
        (database, ("user", "password", "name")),
    ):
        for key in keys:
            if not isinstance(section.get(key), str) or not section[key]:
                raise ValueError("Missing or invalid config field: " + key)
    validate_database_config(database)
    action = mail.get("processed_action", "leave")
    if action not in ("leave", "archive"):
        raise ValueError("processed_action must be leave or archive")
    mail["processed_action"] = action
    if action == "archive":
        if not isinstance(mail.get("archive_folder"), str):
            raise ValueError("archive_folder is required")
        if mail["archive_folder"] == mail["folder"]:
            raise ValueError("Archive and source folders must differ")
        quote_mailbox(mail["archive_folder"])
    quote_mailbox(mail["folder"])
    port = mail.get("port", 993)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid IMAPS port")
    mail["port"] = port
    return config


def quote_mailbox(value: str) -> str:
    # Require IMAP wire names (modified UTF-7) instead of guessing encodings.
    if not value or any(ord(char) < 32 or ord(char) > 126 for char in value):
        raise ValueError("Mailbox must be a printable ASCII IMAP wire name")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def checked(result):
    status, data = result
    if status != "OK":
        raise RuntimeError("IMAP operation failed")
    return data


def response_number(client, name):
    _, values = client.response(name)
    if not values or not values[0] or not values[0].isdigit():
        raise RuntimeError("Missing IMAP " + name)
    return int(values[0])


def fetch_mail(client, uid):
    data = checked(client.uid("FETCH", str(uid), "(RFC822.SIZE)"))
    if data == [None]:
        return None
    size = re.search(rb"RFC822\.SIZE (\d+)", b" ".join(
        item for item in data if isinstance(item, bytes)
    ))
    if not size:
        raise RuntimeError("Missing IMAP message size")
    if int(size[1]) > MAX_MAIL:
        raise ReportError("Message size limit exceeded")
    data = checked(client.uid("FETCH", str(uid), "(BODY.PEEK[])"))
    bodies = [
        item[1] for item in data
        if isinstance(item, tuple) and isinstance(item[1], bytes)
    ]
    if not bodies and data == [None]:
        return None
    if len(bodies) != 1 or len(bodies[0]) > MAX_MAIL:
        raise ReportError("Unexpected IMAP message body size")
    return bodies[0]


def process(client, store, key, uid, mail, retry_failed):
    previous = store.status(key, uid)
    archive = mail["processed_action"] == "archive"
    if not previous or (previous[0][0] == "failed" and retry_failed):
        try:
            raw = fetch_mail(client, uid)
            if raw is None:
                LOG.warning("UID %d no longer exists", uid)
                return False
            reports = attachment_reports(raw)
            store.ingest(key, uid, reports, archive)
            LOG.info("UID %d: accepted %d reports", uid, len(reports))
        except ReportError:
            # Do not log attacker-controlled XML, filenames or report values.
            LOG.warning(
                "UID %d rejected: invalid, conflicting or over limit", uid
            )
            store.failed(key, uid, "invalid_report")
            return True
        previous = store.status(key, uid)
    if archive and previous and previous[0][1]:
        checked(client.uid(
            "MOVE", str(uid), quote_mailbox(mail["archive_folder"])
        ))
        store.archived(key, uid)
        LOG.info("UID %d: archive completed", uid)
    return False


def run(config, retry_failed=False):
    mail = config["imap"]
    archive = mail["processed_action"] == "archive"
    context = ssl.create_default_context()
    with closing(Store(config["database"])) as store:
        store.lock()
        with imaplib.IMAP4_SSL(
            mail["host"], mail["port"], ssl_context=context, timeout=30
        ) as client:
            checked(client.login(mail["user"], mail["password"]))
            capabilities = b" ".join(checked(client.capability())).upper()
            checked(client.select(
                quote_mailbox(mail["folder"]), readonly=not archive
            ))
            if archive and b"MOVE" not in capabilities.split():
                raise ValueError("Archiving requires IMAP UID MOVE support")
            validity = response_number(client, "UIDVALIDITY")
            uid_next = response_number(client, "UIDNEXT")
            key = hashlib.sha256(json.dumps([
                mail["host"], mail["port"], mail["user"], mail["folder"],
                validity,
            ]).encode()).hexdigest()
            last_uid = store.initialize(key)
            failed = False
            pending = store.pending(key, retry_failed)
            for (uid,) in pending:
                failed |= process(
                    client, store, key, uid, mail, retry_failed
                )
            upper = min(last_uid + UID_WINDOW, uid_next - 1)
            if upper > last_uid:
                data = checked(client.uid(
                    "SEARCH", None, "UID", f"{last_uid + 1}:{upper}"
                ))
                if len(data) != 1 or not isinstance(data[0], bytes):
                    raise RuntimeError("Invalid IMAP search response")
                uids = data[0].split()
                if len(uids) > UID_WINDOW:
                    raise RuntimeError("IMAP search exceeds window")
                for value in uids:
                    if (not value.isdigit()
                            or not last_uid < int(value) <= upper):
                        raise RuntimeError("IMAP returned an out-of-range UID")
                    failed |= process(
                        client, store, key, int(value), mail, retry_failed
                    )
                store.advance(key, upper)
            return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/etc/dmarc/importer.toml")
    parser.add_argument(
        "--retry-failed", action="store_true",
        help="Retry up to 100 failed receipts in the current UIDVALIDITY",
    )
    arguments = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s %(message)s"
    )
    try:
        return run(load_config(arguments.config), arguments.retry_failed)
    except (OSError, ValueError, KeyError, RuntimeError,
            imaplib.IMAP4.error, pymysql.MySQLError) as exc:
        LOG.error(
            "Import failed (%s); check config, connectivity and service logs",
            type(exc).__name__,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
