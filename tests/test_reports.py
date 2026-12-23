import gzip
import io
import unittest
import zipfile
from email.message import EmailMessage
from unittest.mock import patch

from dmarc.reports import (
    ReportError, attachment_reports, domain_name, parse_report,
)


def report_xml(identifier="report-1", count=12, namespace=""):
    namespace = f' xmlns="{namespace}"' if namespace else ""
    return f"""<feedback{namespace}>
      <report_metadata>
        <org_name>Example Reporter</org_name>
        <email>reports@example.net</email>
        <report_id>{identifier}</report_id>
        <date_range><begin>1797984000</begin><end>1798070399</end></date_range>
      </report_metadata>
      <policy_published><domain>Example.ORG</domain><p>reject</p>
        <adkim>r</adkim><aspf>r</aspf></policy_published>
      <record><row><source_ip>2001:db8::1</source_ip><count>{count}</count>
        <policy_evaluated><disposition>none</disposition>
          <dkim>fail</dkim><spf>pass</spf>
          <reason><type>local_policy</type><comment>Example</comment></reason>
        </policy_evaluated></row>
        <identifiers><header_from>Example.ORG</header_from></identifiers>
        <auth_results>
          <dkim><domain>example.net</domain><selector>mail</selector>
            <result>pass</result></dkim>
          <spf><domain>example.org</domain><scope>mfrom</scope>
            <result>pass</result></spf>
        </auth_results>
      </record></feedback>""".encode()


def mail_with(*attachments):
    mail = EmailMessage()
    mail["Subject"] = "Aggregate report"
    mail.set_content("Report attached")
    for name, content in attachments:
        mail.add_attachment(
            content, maintype="application", subtype="octet-stream",
            filename=name,
        )
    return mail.as_bytes()


def zip_data(name, content):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
    return data.getvalue()


class ReportTests(unittest.TestCase):
    def test_legacy_and_current_namespaces(self):
        for namespace in ("", "urn:ietf:params:xml:ns:dmarc",
                          "urn:ietf:params:xml:ns:dmarc-2.0"):
            with self.subTest(namespace=namespace):
                result = parse_report(report_xml(namespace=namespace))
                self.assertEqual(result.domain, "example.org")
                self.assertEqual(result.records[0].count, 12)
                self.assertEqual(result.records[0].spf, "pass")
                self.assertIn("auth_results", result.xml)
                self.assertIn("local_policy", result.xml)

    def test_zip_gzip_and_multiple_attachments(self):
        raw = mail_with(
            ("report.gz", gzip.compress(report_xml("gzip"))),
            ("report.zip", zip_data("../../not-extracted.xml",
                                    report_xml("zip"))),
        )
        self.assertEqual(
            [report.report_id for report in attachment_reports(raw)],
            ["gzip", "zip"],
        )

    def test_invalid_second_attachment_rejects_entire_message(self):
        with self.assertRaises(ReportError):
            attachment_reports(mail_with(
                ("good.xml", report_xml()), ("bad.xml", b"<broken")
            ))

    def test_dtd_and_entities_are_rejected(self):
        for prefix in (
            b'<!DOCTYPE feedback>',
            b'<!DOCTYPE feedback [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
        ):
            with self.subTest(prefix=prefix), self.assertRaises(ReportError):
                parse_report(prefix + report_xml())

    def test_bad_values_and_duplicate_fields(self):
        xml = report_xml()
        for invalid in (
            report_xml(count=-1), report_xml(count=0),
            report_xml(count=2147483648),
            xml.replace(b"2001:db8::1", b"not-an-ip"),
            xml.replace(b"2001:db8::1", b"fe80::1%lo"),
            xml.replace(b"<spf>pass</spf>", b"<spf>unknown</spf>"),
            xml.replace(
                b"</org_name>", b"</org_name><org_name>two</org_name>"
            ),
            xml.replace(b"<begin>1797984000", b"<begin>1798084000"),
            xml.replace(b"<feedback>", b'<feedback xmlns="urn:untrusted">'),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ReportError):
                parse_report(invalid)

    def test_namespace_lookalike_does_not_override_core_field(self):
        xml = report_xml().replace(
            b"<dkim>fail</dkim>",
            b'<fake:dkim xmlns:fake="urn:attacker">pass</fake:dkim>',
        )
        with self.assertRaises(ReportError):
            parse_report(xml)

    def test_unknown_encoding_and_namespace_expansion_are_rejected(self):
        for data in (
            b'<?xml version="1.0" encoding="unknown-test-encoding"?>'
            + report_xml(),
            report_xml().replace(
                b"</feedback>",
                b'<extension xmlns:x="' + b"x" * 1024
                + b'"><x:item/></extension></feedback>',
            ),
        ):
            with self.subTest(data=data), self.assertRaises(ReportError):
                parse_report(data)

    def test_expanded_size_and_xml_depth_limits(self):
        raw = mail_with(("report.gz", gzip.compress(b"X" * 2048)))
        with patch("dmarc.reports.MAX_XML", 1024):
            with self.assertRaises(ReportError):
                attachment_reports(raw)
        with self.assertRaises(ReportError):
            parse_report(b"<x>" * 33 + b"</x>" * 33)

    def test_cumulative_expansion_limit(self):
        raw = mail_with(
            ("a.gz", gzip.compress(report_xml("a"))),
            ("b.gz", gzip.compress(report_xml("b"))),
        )
        with patch("dmarc.reports.MAX_EXPANDED", len(report_xml()) + 10):
            with self.assertRaises(ReportError):
                attachment_reports(raw)

    def test_corrupt_archives_and_nested_zip_rejected(self):
        for name, data in (
            ("bad.gz", b"\x1f\x8bgarbage"),
            ("bad.zip", b"PKgarbage"),
            ("nested.zip", zip_data("nested.gz", b"garbage")),
        ):
            with self.subTest(name=name), self.assertRaises(ReportError):
                attachment_reports(mail_with((name, data)))

    def test_identity_conflict_detection_ignores_indentation(self):
        first = parse_report(report_xml())
        second = parse_report(report_xml().replace(b"  ", b""))
        changed = parse_report(report_xml(count=15))
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertEqual(first.identity, changed.identity)
        self.assertNotEqual(first.fingerprint, changed.fingerprint)

    def test_idna_and_invalid_domains(self):
        self.assertEqual(
            domain_name("b\u00fccher.example"), "xn--bcher-kva.example"
        )
        for domain in ("-bad.example", "bad..example", "a/" * 100):
            with self.assertRaises(ReportError):
                domain_name(domain)

    def test_non_report_mail_ignored(self):
        message = EmailMessage()
        message.set_content("No report")
        self.assertEqual(attachment_reports(message.as_bytes()), [])


if __name__ == "__main__":
    unittest.main()
