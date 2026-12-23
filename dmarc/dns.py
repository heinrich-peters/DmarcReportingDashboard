"""Bounded reverse-name enrichment using Debian's system resolver."""

import ipaddress
import logging
import subprocess
import time
from dataclasses import dataclass
from typing import Literal

from dmarc.reports import ReportError, domain_name


LOG = logging.getLogger("dmarc")
LookupStatus = Literal["resolved", "not_found", "timeout", "error", "pending"]


@dataclass(frozen=True)
class DNSResult:
    hostnames: tuple[str, ...]
    status: LookupStatus


class ReverseDNS:
    def __init__(self, budget: float | None = 30.0):
        self.remaining = budget
        self.warned = False

    def lookup(self, source_ip: str) -> DNSResult:
        address = ipaddress.ip_address(source_ip)
        if self.remaining is not None and self.remaining <= 0:
            if not self.warned:
                LOG.warning("DNS lookup budget exhausted; IPs stay pending")
                self.warned = True
            return DNSResult((), "pending")
        timeout = (
            min(2.0, self.remaining) if self.remaining is not None else 2.0
        )
        started = time.monotonic()
        try:
            result = subprocess.run(
                ["/usr/bin/getent", "hosts", str(address)],
                capture_output=True, timeout=timeout, check=False,
            )
            if result.returncode == 2:
                LOG.info("No reverse name available for source IP %s", address)
                return DNSResult((), "not_found")
            if result.returncode != 0:
                LOG.warning("Reverse lookup failed for source IP %s", address)
                return DNSResult((), "error")
            names = set()
            for line in result.stdout.decode("utf-8").splitlines():
                fields = line.split()
                if (len(fields) < 2
                        or ipaddress.ip_address(fields[0]) != address):
                    raise ValueError("Invalid system resolver response")
                names.update(domain_name(name) for name in fields[1:])
            if not names:
                raise ValueError("Empty system resolver response")
            if len(names) > 16:
                LOG.warning("Reverse names limited to 16 for IP %s", address)
            return DNSResult(tuple(sorted(names)[:16]), "resolved")
        except subprocess.TimeoutExpired:
            LOG.warning("Reverse lookup timed out for source IP %s", address)
            return DNSResult((), "timeout")
        except (OSError, ValueError, ReportError) as exc:
            LOG.warning(
                "Reverse lookup failed for IP %s (%s)",
                address, type(exc).__name__,
            )
            return DNSResult((), "error")
        finally:
            if self.remaining is not None:
                self.remaining -= time.monotonic() - started
