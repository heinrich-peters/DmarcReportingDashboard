"""Decode mail attachments and validate the fields used for aggregation."""

import gzip
import hashlib
import io
import ipaddress
import json
import re
import zipfile
import zlib
from dataclasses import dataclass
from email import policy
from email.errors import MessageError
from email.parser import BytesParser
from xml.etree.ElementTree import Element, ParseError

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException


MAX_MAIL = 20 * 1024 * 1024
MAX_XML = 8 * 1024 * 1024
MAX_EXPANDED = 20 * 1024 * 1024
MAX_REPORTS = 20
MAX_RECORDS = 20000
NAMESPACES = (
    "",
    "urn:ietf:params:xml:ns:dmarc",
    "urn:ietf:params:xml:ns:dmarc-2.0",
)


class ReportError(ValueError):
    """An attachment is invalid or exceeds an ingestion limit."""


@dataclass(frozen=True)
class Record:
    source_ip: str
    count: int
    disposition: str
    dkim: str
    spf: str
    header_from: str


@dataclass(frozen=True)
class Report:
    identity: str
    fingerprint: str
    organization: str
    email: str
    report_id: str
    domain: str
    begin: int
    end: int
    policy: str
    records: tuple[Record, ...]
    xml: str


def domain_name(value: str) -> str:
    """Normalize domain names without doing DNS lookups."""
    try:
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ReportError("Invalid domain encoding") from exc
    if len(value) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.split(".")
    ):
        raise ReportError("Invalid domain name")
    return value


def child(parent: Element, name: str, ns: str) -> Element:
    matches = parent.findall(ns + name)
    if len(matches) != 1:
        raise ReportError("Missing or repeated field: " + name)
    return matches[0]


def text(parent: Element, name: str, ns: str, limit: int = 255) -> str:
    node = child(parent, name, ns)
    value = (node.text or "").strip()
    if len(node) or not value or len(value) > limit:
        raise ReportError("Invalid text field: " + name)
    return value


def integer(parent: Element, name: str, ns: str, maximum: int) -> int:
    value = text(parent, name, ns, 12)
    if not re.fullmatch(r"[0-9]+", value):
        raise ReportError("Invalid integer field: " + name)
    number = int(value)
    if number > maximum:
        raise ReportError("Integer exceeds limit: " + name)
    return number


def choice(parent: Element, name: str, ns: str, options: tuple) -> str:
    value = text(parent, name, ns)
    if value not in options:
        raise ReportError("Invalid enumeration: " + name)
    return value


def parse_report(data: bytes) -> Report:
    """Accept legacy and current namespaces, preserving unmodelled XML."""
    if not data or len(data) > MAX_XML:
        raise ReportError("XML size limit exceeded")
    try:
        depth = nodes = 0
        parser = ElementTree.iterparse(
            io.BytesIO(data), events=("start", "end"),
            forbid_dtd=True, forbid_entities=True, forbid_external=True,
        )
        for event, node in parser:
            if event == "start":
                depth += 1
                nodes += 1
                if depth > 32 or nodes > 200000:
                    raise ReportError("XML complexity limit exceeded")
                if (len(node.tag) > 512 or len(node.attrib) > 64
                        or any(len(key) > 512 or len(value) > 4096
                               for key, value in node.attrib.items())):
                    raise ReportError("XML name or attribute limit exceeded")
            else:
                depth -= 1
                if max(len(node.text or ""), len(node.tail or "")) > 4096:
                    raise ReportError("XML text limit exceeded")
        root = parser.root
    except (ParseError, DefusedXmlException, LookupError) as exc:
        raise ReportError("Unsafe or malformed XML") from exc
    ns = next(
        ("{" + uri + "}" if uri else "" for uri in NAMESPACES
         if root.tag == ("{" + uri + "}" if uri else "") + "feedback"),
        None,
    )
    if ns is None:
        raise ReportError("Unsupported report root or namespace")
    metadata = child(root, "report_metadata", ns)
    published = child(root, "policy_published", ns)
    organization = text(metadata, "org_name", ns)
    email = text(metadata, "email", ns, 320)
    report_id = text(metadata, "report_id", ns)
    date_range = child(metadata, "date_range", ns)
    begin = integer(date_range, "begin", ns, 253402300799)
    end = integer(date_range, "end", ns, 253402300799)
    if end < begin:
        raise ReportError("Reversed report interval")
    domain = domain_name(text(published, "domain", ns))
    assessment = choice(
        published, "p", ns, ("none", "quarantine", "reject")
    )
    records = []
    for entry in root.findall(ns + "record"):
        row = child(entry, "row", ns)
        evaluated = child(row, "policy_evaluated", ns)
        identifiers = child(entry, "identifiers", ns)
        child(entry, "auth_results", ns)
        try:
            source_ip = text(row, "source_ip", ns)
            if "%" in source_ip:
                raise ValueError("Scoped IPs are not report source addresses")
            address = str(ipaddress.ip_address(source_ip))
        except ValueError as exc:
            raise ReportError("Invalid source IP") from exc
        count = integer(row, "count", ns, 2147483647)
        if count == 0:
            raise ReportError("Message count must be positive")
        records.append(Record(
            address, count,
            choice(evaluated, "disposition", ns,
                   ("none", "quarantine", "reject", "pass")),
            choice(evaluated, "dkim", ns, ("pass", "fail")),
            choice(evaluated, "spf", ns, ("pass", "fail")),
            domain_name(text(identifiers, "header_from", ns)),
        ))
        if len(records) > MAX_RECORDS:
            raise ReportError("Record count limit exceeded")
    if not records:
        raise ReportError("Report contains no records")
    identity = hashlib.sha256(json.dumps(
        [organization, email.lower(), report_id, domain],
        ensure_ascii=True,
    ).encode()).hexdigest()
    # Ignore indentation and attribute ordering, not report content.
    fingerprint = hashlib.sha256()
    for node in root.iter():
        normalized = (
            node.tag, sorted(node.attrib.items()), (node.text or "").strip(),
            (node.tail or "").strip(), len(node),
        )
        fingerprint.update(
            json.dumps(normalized, ensure_ascii=True).encode()
        )
    serialized = ElementTree.tostring(root, encoding="utf-8")
    if len(serialized) > MAX_XML:
        raise ReportError("Serialized XML size limit exceeded")
    return Report(
        identity, fingerprint.hexdigest(), organization, email, report_id,
        domain,
        begin, end, assessment, tuple(records),
        serialized.decode("utf-8"),
    )


def bounded_read(stream) -> bytes:
    data = stream.read(MAX_XML + 1)
    if len(data) > MAX_XML:
        raise ReportError("Expanded attachment size limit exceeded")
    return data


def attachment_reports(raw: bytes) -> list[Report]:
    """Never extract files or recursively unpack compressed attachments."""
    if len(raw) > MAX_MAIL:
        raise ReportError("Message size limit exceeded")
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except (ValueError, RecursionError, MessageError) as exc:
        raise ReportError("Malformed MIME message") from exc
    documents = []
    total = parts = 0
    try:
        for part in message.walk():
            parts += 1
            if parts > 100:
                raise ReportError("MIME part limit exceeded")
            if part.defects:
                raise ReportError("Malformed MIME part")
            if part.is_multipart():
                continue
            name = (part.get_filename() or "").lower()
            kind = part.get_content_type()
            if not (name.endswith((".xml", ".gz", ".zip"))
                    or kind in ("application/zip", "application/gzip",
                                "application/x-gzip", "application/xml",
                                "text/xml")):
                continue
            content = part.get_payload(decode=True)
            if part.defects or not isinstance(content, bytes):
                raise ReportError("Invalid attachment encoding")
            if content.startswith(b"PK") or name.endswith(".zip"):
                with zipfile.ZipFile(io.BytesIO(content)) as archive:
                    entries = archive.infolist()
                    if not entries or len(entries) > MAX_REPORTS:
                        raise ReportError("ZIP entry limit exceeded")
                    for entry in entries:
                        if (entry.is_dir()
                                or not entry.filename.lower().endswith(".xml")
                                or entry.flag_bits & 1
                                or entry.file_size > MAX_XML):
                            raise ReportError("Unsupported ZIP entry")
                        with archive.open(entry) as stream:
                            document = bounded_read(stream)
                        total += len(document)
                        if total > MAX_EXPANDED:
                            raise ReportError(
                                "Expanded message limit exceeded"
                            )
                        documents.append(document)
            else:
                if content.startswith(b"\x1f\x8b") or name.endswith(".gz"):
                    with gzip.GzipFile(fileobj=io.BytesIO(content)) as stream:
                        document = bounded_read(stream)
                else:
                    document = content
                total += len(document)
                documents.append(document)
            if total > MAX_EXPANDED or len(documents) > MAX_REPORTS:
                raise ReportError("Expanded message limit exceeded")
    except (OSError, EOFError, zipfile.BadZipFile, NotImplementedError,
            RuntimeError, RecursionError, zlib.error, MessageError) as exc:
        raise ReportError("Invalid compressed attachment or MIME") from exc
    return [parse_report(document) for document in documents]
