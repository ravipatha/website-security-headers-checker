"""Offline unit tests for website_security_headers_checker.

These tests use synthetic headers only and make no network requests.
Run from the project folder with:
    python3 -m unittest discover -s tests -v
"""

import email.message
import io
import json
import subprocess
import sys
import unittest
import urllib.error
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))

import website_security_headers_checker as checker  # noqa: E402


STRONG_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Set-Cookie": "session=synthetic; Secure; HttpOnly; SameSite=Strict",
}


def finding_for(result, header):
    for finding in result["findings"]:
        if finding["header"] == header:
            return finding
    raise AssertionError(f"no finding for {header}")


class GradingTests(unittest.TestCase):
    def test_strong_headers_score_full_marks(self):
        result = checker.evaluate_headers(STRONG_HEADERS, scheme="https")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["grade"], "A")
        self.assertTrue(result["cookies_checked"])

    def test_missing_headers_score_zero(self):
        result = checker.evaluate_headers({})
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["grade"], "F")
        self.assertFalse(result["cookies_checked"])
        # No cookies were set, so cookie points are not in the total.
        self.assertEqual(result["max_points"], 90)

    def test_no_cookies_scales_score_to_100(self):
        headers = {k: v for k, v in STRONG_HEADERS.items() if k != "Set-Cookie"}
        result = checker.evaluate_headers(headers)
        self.assertEqual(result["raw_points"], 90)
        self.assertEqual(result["max_points"], 90)
        self.assertEqual(result["score"], 100)

    def test_header_names_are_case_insensitive(self):
        headers = {name.lower(): value for name, value in STRONG_HEADERS.items()}
        result = checker.evaluate_headers(headers)
        self.assertEqual(result["score"], 100)

    def test_csp_unsafe_values_warn_and_lose_points(self):
        headers = dict(STRONG_HEADERS)
        headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' "
            "'unsafe-eval'"
        )
        result = checker.evaluate_headers(headers)
        csp = finding_for(result, "Content-Security-Policy")
        self.assertEqual(csp["status"], "warn")
        self.assertEqual(csp["points"], 20)
        self.assertIn("unsafe-inline", csp["message"])
        self.assertIn("unsafe-eval", csp["message"])

    def test_csp_without_script_rule_loses_points(self):
        result = checker.evaluate_headers(
            {"Content-Security-Policy": "img-src 'self'"}
        )
        csp = finding_for(result, "Content-Security-Policy")
        self.assertEqual(csp["points"], 20)
        self.assertIn("no default-src or script-src", csp["message"])

    def test_weak_hsts_loses_points(self):
        result = checker.evaluate_headers(
            {"Strict-Transport-Security": "max-age=3600"}
        )
        hsts = finding_for(result, "Strict-Transport-Security")
        self.assertEqual(hsts["points"], 10)
        self.assertEqual(hsts["status"], "warn")

    def test_unsafe_referrer_policy_fails(self):
        result = checker.evaluate_headers({"Referrer-Policy": "unsafe-url"})
        finding = finding_for(result, "Referrer-Policy")
        self.assertEqual(finding["status"], "fail")
        self.assertEqual(finding["points"], 0)

    def test_letter_grades(self):
        self.assertEqual(checker.letter_grade(90), "A")
        self.assertEqual(checker.letter_grade(89), "B")
        self.assertEqual(checker.letter_grade(70), "C")
        self.assertEqual(checker.letter_grade(60), "D")
        self.assertEqual(checker.letter_grade(59), "F")


class FrameProtectionTests(unittest.TestCase):
    def test_frame_ancestors_alternative_passes_without_xfo(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; "
            "frame-ancestors 'self'"
        }
        result = checker.evaluate_headers(headers)
        finding = finding_for(result, "X-Frame-Options / frame-ancestors")
        self.assertEqual(finding["status"], "pass")
        self.assertEqual(finding["points"], 15)
        self.assertIn("frame-ancestors", finding["message"])

    def test_x_frame_options_alone_passes(self):
        result = checker.evaluate_headers({"X-Frame-Options": "SAMEORIGIN"})
        finding = finding_for(result, "X-Frame-Options / frame-ancestors")
        self.assertEqual(finding["status"], "pass")
        self.assertEqual(finding["points"], 15)

    def test_frame_ancestors_wildcard_is_weak(self):
        headers = {"Content-Security-Policy": "frame-ancestors *"}
        result = checker.evaluate_headers(headers)
        finding = finding_for(result, "X-Frame-Options / frame-ancestors")
        self.assertEqual(finding["status"], "warn")
        self.assertLess(finding["points"], 15)

    def test_no_frame_protection_fails(self):
        result = checker.evaluate_headers({})
        finding = finding_for(result, "X-Frame-Options / frame-ancestors")
        self.assertEqual(finding["status"], "fail")


class CookieTests(unittest.TestCase):
    def test_parse_cookie_flags(self):
        cookie = checker.parse_cookie(
            "session=synthetic; Secure; HttpOnly; SameSite=Lax; Path=/"
        )
        self.assertEqual(cookie["name"], "session")
        self.assertTrue(cookie["secure"])
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")

    def test_multiple_cookies_are_averaged(self):
        headers = {
            "Set-Cookie": [
                "session=synthetic; Secure; HttpOnly; SameSite=Lax",
                "preference=synthetic; Secure; SameSite=Strict",
            ]
        }
        result = checker.evaluate_headers(headers)
        finding = finding_for(result, "Set-Cookie flags")
        # First cookie scores 10, second scores 7 (no HttpOnly).
        self.assertEqual(finding["points"], 8.5)
        self.assertEqual(finding["status"], "warn")
        self.assertIn("preference", finding["message"])
        self.assertIn("HttpOnly", finding["message"])

    def test_cookie_without_flags_fails(self):
        result = checker.evaluate_headers({"Set-Cookie": "plain=synthetic"})
        finding = finding_for(result, "Set-Cookie flags")
        self.assertEqual(finding["status"], "fail")
        self.assertEqual(finding["points"], 0)

    def test_samesite_none_without_secure_gets_no_samesite_points(self):
        headers = {
            "Set-Cookie": "tracker=synthetic; HttpOnly; SameSite=None"
        }
        result = checker.evaluate_headers(headers)
        finding = finding_for(result, "Set-Cookie flags")
        # HttpOnly only: 3 of 10.
        self.assertEqual(finding["points"], 3)
        self.assertIn("SameSite=None without Secure", finding["message"])

    def test_cookie_values_are_not_reported(self):
        headers = {"Set-Cookie": "session=do-not-print-this; Secure"}
        result = checker.evaluate_headers(headers)
        text = json.dumps(result)
        self.assertNotIn("do-not-print-this", text)


class FakeResponse:
    """Minimal stand in for an urllib response, used offline."""

    def __init__(self, url, status, header_pairs):
        self._url = url
        self.status = status
        self.headers = email.message.Message()
        for name, value in header_pairs:
            self.headers[name] = value

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def geturl(self):
        return self._url

    def read(self, size=-1):
        return b"<html>synthetic</html>"


class FakeOpener:
    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.methods = []

    def open(self, request, timeout=None):
        self.methods.append(request.get_method())
        return self.behaviour(request.get_method())


class FetchTests(unittest.TestCase):
    def test_head_falls_back_to_get_on_405(self):
        def behaviour(method):
            if method == "HEAD":
                raise urllib.error.HTTPError(
                    "https://example.test/", 405, "Method Not Allowed",
                    hdrs=email.message.Message(), fp=io.BytesIO(b""),
                )
            return FakeResponse(
                "https://example.test/final",
                200,
                [
                    ("X-Content-Type-Options", "nosniff"),
                    ("Set-Cookie", "a=synthetic; Secure; HttpOnly; SameSite=Lax"),
                    ("Set-Cookie", "b=synthetic; Secure; SameSite=Strict"),
                ],
            )

        opener = FakeOpener(behaviour)
        fetched = checker.fetch_url(
            "https://example.test/", timeout=5, opener=opener
        )
        self.assertEqual(opener.methods, ["HEAD", "GET"])
        self.assertEqual(fetched["method_used"], "GET")
        self.assertEqual(fetched["final_url"], "https://example.test/final")
        self.assertEqual(fetched["status"], 200)
        # Both Set-Cookie headers survive extraction.
        self.assertEqual(len(fetched["headers"]["Set-Cookie"]), 2)

    def test_http_error_status_is_reported_not_raised(self):
        def behaviour(method):
            raise urllib.error.HTTPError(
                "https://example.test/missing", 404, "Not Found",
                hdrs=email.message.Message(), fp=io.BytesIO(b""),
            )

        opener = FakeOpener(behaviour)
        fetched = checker.fetch_url(
            "https://example.test/missing", timeout=5, opener=opener
        )
        self.assertEqual(fetched["status"], 404)
        self.assertEqual(opener.methods, ["HEAD"])


class SampleTests(unittest.TestCase):
    def test_sample_is_deterministic(self):
        first = checker.sample_report()
        second = checker.sample_report()
        self.assertEqual(first, second)
        self.assertEqual(
            checker.format_text(first), checker.format_text(second)
        )

    def test_sample_score_and_grade(self):
        report = checker.sample_report()
        self.assertTrue(report["sample"])
        self.assertEqual(report["score"], 84)
        self.assertEqual(report["grade"], "B")
        self.assertEqual(report["final_url"], "https://example.test/")

    def test_sample_cli_text_and_json(self):
        script = PROJECT_DIR / "website_security_headers_checker.py"
        text_run = subprocess.run(
            [sys.executable, str(script), "--sample"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Score: 84/100 (Grade B)", text_run.stdout)
        self.assertIn("offline sample", text_run.stdout)

        json_run = subprocess.run(
            [sys.executable, str(script), "--sample", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(json_run.stdout)
        self.assertEqual(data["score"], 84)
        self.assertEqual(data["grade"], "B")
        self.assertTrue(data["findings"])


if __name__ == "__main__":
    unittest.main()
