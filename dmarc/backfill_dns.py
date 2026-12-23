"""Backfill cached sender reverse names without re-importing reports."""

import argparse
import logging
from collections import Counter
from contextlib import closing

import MySQLdb

from dmarc.ingest import load_config
from dmarc.storage import Store


LOG = logging.getLogger("dmarc")


def backfill(store: Store, refresh: bool = False,
             limit: int | None = None) -> Counter[str]:
    if limit is not None and limit < 1:
        raise ValueError("Limit must be positive")
    store.lock()
    counts: Counter[str] = Counter()
    last_ip = ""
    while limit is None or counts.total() < limit:
        size = min(100, limit - counts.total()) if limit is not None else 100
        missing = (
            "" if refresh else
            " AND (d.source_ip IS NULL OR d.status='pending')"
        )
        addresses = store.execute(
            "SELECT DISTINCT r.source_ip FROM records r "
            "LEFT JOIN sender_dns d ON d.source_ip=r.source_ip "
            "WHERE r.source_ip>%s" + missing
            + " ORDER BY r.source_ip LIMIT " + str(size), (last_ip,),
        )
        if not addresses:
            break
        for (source_ip,) in addresses:
            status = store.resolve_ip(source_ip, refresh=refresh)
            store.connection.commit()
            counts[status] += 1
            last_ip = source_ip
    LOG.info(
        "DNS backfill: processed=%d resolved=%d not_found=%d "
        "timeout=%d error=%d pending=%d",
        counts.total(), counts["resolved"], counts["not_found"],
        counts["timeout"], counts["error"], counts["pending"],
    )
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/etc/dmarc/importer.toml")
    parser.add_argument("--refresh", action="store_true",
                        help="Also recheck previously attempted lookups")
    parser.add_argument("--limit", type=int,
                        help="Maximum unique IPs to process in this run")
    arguments = parser.parse_args()
    if arguments.limit is not None and arguments.limit < 1:
        parser.error("--limit must be positive")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        config = load_config(arguments.config)
        with closing(Store(config["database"], dns_budget=None)) as store:
            counts = backfill(store, arguments.refresh, arguments.limit)
        return 1 if any(
            counts[status] for status in ("timeout", "error", "pending")
        ) else 0
    except (OSError, ValueError, KeyError, RuntimeError, MySQLdb.Error) as exc:
        LOG.error(
            "DNS backfill failed (%s); check configuration, grants and logs",
            type(exc).__name__,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
