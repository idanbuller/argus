"""Email plane tests: header extraction, auth parsing, attachment hashing, signal detection."""

import base64
import hashlib
import shutil
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import email_core as ec  # noqa: E402

WORK = HERE / ".testwork"

PHISH = """From: "Microsoft 365" <security@microsoft-verify.top>
Reply-To: attacker@evil.example
To: cfo@corp.example
Subject: URGENT: verify your password immediately
Date: Sat, 13 Dec 2026 09:00:00 +0000
Message-ID: <abc123@microsoft-verify.top>
Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=microsoft-verify.top;
 dkim=fail header.d=microsoft-verify.top; dmarc=fail header.from=microsoft-verify.top
Received: from unknown (unknown [203.0.113.77]) by mx.corp.example with SMTP;
 Sat, 13 Dec 2026 09:00:01 +0000
Received: from relay.attacker.example (relay.attacker.example [198.51.100.23])
 by unknown with ESMTP; Sat, 13 Dec 2026 08:59:59 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUND"

--BOUND
Content-Type: text/plain; charset="utf-8"

Your mailbox will be suspended. Verify here: http://203.0.113.77/login
or https://microsoft-verify.top/reset

--BOUND
Content-Type: application/pdf; name="invoice.pdf.exe"
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

{payload}
--BOUND--
"""


class EmailTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self.payload = base64.b64encode(b"MZ fake exe bytes").decode()
        self.eml = self.tmp / "phish.eml"
        self.eml.write_text(PHISH.format(payload=self.payload), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_headers_and_domains(self):
        r = ec.parse(self.eml)
        self.assertEqual(r["headers"]["subject"], "URGENT: verify your password immediately")
        self.assertEqual(r["from_domain"], "microsoft-verify.top")
        self.assertEqual(r["reply_to_domain"], "evil.example")
        self.assertEqual(len(r["sha256"]), 64)

    def test_authentication_results(self):
        r = ec.parse(self.eml)
        self.assertEqual(r["authentication"], {"spf": "fail", "dkim": "fail", "dmarc": "fail"})

    def test_received_chain(self):
        r = ec.parse(self.eml)
        self.assertEqual(len(r["received"]), 2)
        self.assertIn("203.0.113.77", r["received"][0]["ips"])

    def test_urls_and_body_ip(self):
        r = ec.parse(self.eml)
        self.assertIn("http://203.0.113.77/login", r["urls"])
        self.assertIn("microsoft-verify.top", r["url_domains"])
        self.assertIn("203.0.113.77", r["body_ips"])

    def test_attachment_hash_and_double_extension(self):
        r = ec.parse(self.eml)
        self.assertEqual(len(r["attachments"]), 1)
        a = r["attachments"][0]
        self.assertEqual(a["filename"], "invoice.pdf.exe")
        self.assertTrue(a["double_extension"])
        self.assertEqual(a["sha256"], hashlib.sha256(b"MZ fake exe bytes").hexdigest())

    def test_signals_are_traceable(self):
        r = ec.parse(self.eml)
        joined = " | ".join(r["signals"])
        self.assertIn("SPF fail", joined)
        self.assertIn("Reply-To domain differs", joined)
        self.assertIn("suspicious TLD", joined)          # .top
        self.assertIn("double extension", joined)
        self.assertIn("raw IP in body", joined)
        self.assertIn("social-engineering", joined)

    def test_attachments_written_and_hashed(self):
        out = self.tmp / "att"
        written = ec.attachments_to(self.eml, out)
        self.assertEqual(len(written), 1)
        self.assertTrue(Path(written[0]["saved_as"]).exists())
        self.assertEqual(written[0]["sha256"], hashlib.sha256(b"MZ fake exe bytes").hexdigest())

    def test_benign_message_has_no_signals(self):
        benign = self.tmp / "ok.eml"
        benign.write_text(
            "From: boss@corp.example\nTo: me@corp.example\nSubject: lunch\n"
            "Authentication-Results: mx; spf=pass dkim=pass dmarc=pass\n"
            "Content-Type: text/plain\n\nSee you at 13:00.\n", encoding="utf-8")
        r = ec.parse(benign)
        self.assertEqual(r["authentication"]["spf"], "pass")
        self.assertEqual(r["signals"], [])

    def test_missing_file_raises(self):
        with self.assertRaises(ec.EmailError):
            ec.parse(self.tmp / "nope.eml")


if __name__ == "__main__":
    unittest.main(verbosity=2)
