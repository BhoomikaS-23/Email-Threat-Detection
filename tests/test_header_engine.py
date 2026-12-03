import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from schemas import ParsedEmail
from header_engine.header_engine import (
    analyze_headers,
    extract_email_address,
    extract_domain,
    organisation_domain,
    TWO_LABEL_PUBLIC_SUFFIXES,
)


def make_email(sender, headers=None):
    return ParsedEmail(
        subject="test",
        body="",
        sender=sender,
        recipients=["recipient@example.com"],
        headers=headers or {},
        received_lines=[],
        origin_ip=None,
        attachments=[],
    )


class TestHeaderEngineReturnPath(unittest.TestCase):
    def test_extract_domain_helper(self):
        self.assertEqual(extract_domain("user@example.com"), "example.com")
        self.assertEqual(extract_domain(""), "")
        self.assertEqual(extract_domain("no-at-sign"), "")

    def test_extract_email_address_helper(self):
        self.assertEqual(extract_email_address("Name <user@example.com>"), "user@example.com")
        self.assertEqual(extract_email_address(""), "")

    def test_matching_domains_no_trigger(self):
        email = make_email(
            "sender@example.com",
            headers={"From": "sender@example.com", "Return-Path": "<sender@example.com>"},
        )
        result = analyze_headers(email)
        self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

    def test_mismatched_domains_trigger(self):
        email = make_email(
            "victim@example.com",
            headers={"From": "victim@example.com", "Return-Path": "<bounce@evil.example>"},
        )
        result = analyze_headers(email)
        self.assertTrue(any("Return-Path domain" in e for e in result.evidence))
        self.assertIn("evil.example", " ".join(result.evidence))
        self.assertIn("example.com", " ".join(result.evidence))

    def test_missing_return_path_no_crash(self):
        email = make_email("sender@example.com", headers={"From": "sender@example.com"})
        result = analyze_headers(email)
        self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

    def test_malformed_return_path_no_crash(self):
        for rp in ["", "<>", "not-an-email", "Return-Path: garbage"]:
            email = make_email(
                "sender@example.com",
                headers={"From": "sender@example.com", "Return-Path": rp},
            )
            result = analyze_headers(email)
            self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

class TestOrganisationDomain(unittest.TestCase):
    def test_same_domain_no_trigger(self):
        email = make_email(
            "sender@example.com",
            headers={"From": "sender@example.com", "Return-Path": "<sender@example.com>"},
        )
        result = analyze_headers(email)
        self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

    def test_subdomain_no_trigger(self):
        email = make_email(
            "sender@example.com",
            headers={"From": "sender@example.com", "Return-Path": "<bounce@mail.example.com>"},
        )
        result = analyze_headers(email)
        self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

    def test_different_domain_triggers(self):
        email = make_email(
            "victim@example.com",
            headers={"From": "victim@example.com", "Return-Path": "<x@evil.example>"},
        )
        result = analyze_headers(email)
        self.assertTrue(any("Return-Path domain" in e for e in result.evidence))

    def test_missing_return_path_no_crash(self):
        email = make_email("sender@example.com", headers={"From": "sender@example.com"})
        result = analyze_headers(email)
        self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

    def test_malformed_return_path_no_crash(self):
        for rp in ["", "<>", "not-an-email", "garbage"]:
            email = make_email(
                "sender@example.com",
                headers={"From": "sender@example.com", "Return-Path": rp},
            )
            result = analyze_headers(email)
            self.assertFalse(any("Return-Path domain" in e for e in result.evidence))

    def test_co_in_suffix(self):
        # three labels needed: foo.co.in and bar.co.in are different orgs
        self.assertEqual(organisation_domain("mail.foo.co.in"), "foo.co.in")
        self.assertEqual(organisation_domain("bounce.bar.co.in"), "bar.co.in")
        self.assertNotEqual(
            organisation_domain("mail.foo.co.in"), organisation_domain("mail.bar.co.in")
        )
        # same org subdomain collapses
        self.assertEqual(
            organisation_domain("a.foo.co.in"), organisation_domain("b.foo.co.in")
        )

    def test_co_uk_suffix(self):
        self.assertEqual(organisation_domain("mail.example.co.uk"), "example.co.uk")
        self.assertEqual(organisation_domain("bounce.example.co.uk"), "example.co.uk")
        self.assertEqual(
            organisation_domain("a.example.co.uk"), organisation_domain("b.example.co.uk")
        )
        self.assertNotEqual(
            organisation_domain("a.foo.co.uk"), organisation_domain("b.bar.co.uk")
        )

    def test_organisation_domain_helper(self):
        self.assertEqual(organisation_domain("bounce.email.sans.org"), "sans.org")
        self.assertEqual(organisation_domain("email.sans.org"), "sans.org")
        self.assertEqual(organisation_domain("example.com"), "example.com")
        self.assertEqual(organisation_domain(""), "")

    def test_suffix_constant_contains_required(self):
        for s in ("co.in", "co.uk", "com.au", "co.nz"):
            self.assertIn(s, TWO_LABEL_PUBLIC_SUFFIXES)


    def test_case_insensitive_header_key(self):
        email = make_email("sender@example.com", headers={"from": "sender@example.com"})
        result = analyze_headers(email)
        self.assertIsInstance(result.score, float)


if __name__ == "__main__":
    unittest.main()
