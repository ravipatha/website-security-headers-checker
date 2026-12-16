#!/usr/bin/env python3
"""Check common website security response headers.

Portfolio/lab project by Ravi Patha. This tool grades a small set of HTTP
response headers and explains each finding in plain English. It is not a
vulnerability scanner and a good grade does not prove a site is secure.

Only scan sites you own or have permission to test.

Python 3 standard library only. No third party packages are required.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from typing import Any

USER_AGENT = "website-security-headers-checker/1.0 (portfolio lab tool)"

SAMPLE_URL = "https://example.test/"
SAMPLE_STATUS = 200
# Synthetic headers only. The cookie values below are made up sample values,
# and cookie values are never printed by this tool.
SAMPLE_HEADERS: dict[str, str | list[str]] = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Set-Cookie": [
        "session=synthetic-sample-value; Secure; HttpOnly; SameSite=Lax",
        "preference=synthetic-sample-value; Secure; SameSite=Strict",
    ],
}

STRONG_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
WEAK_REFERRER_POLICIES = {
    "origin",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade",
}
PERMISSIONS_FEATURES = ("camera", "microphone", "geolocation", "payment", "usb")


def normalize_headers(
    headers: Mapping[str, str | Iterable[str]],
) -> dict[str, list[str]]:
    """Return headers as a dict of lower case names to lists of values."""
    normalized: dict[str, list[str]] = {}
    for name, value in headers.items():
        key = name.strip().lower()
        if isinstance(value, str):
            values = [value]
        else:
            values = [str(item) for item in value]
        normalized.setdefault(key, []).extend(values)
    return normalized


def _first(headers: Mapping[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    if not values:
        return None
    return values[0]


def _joined(headers: Mapping[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    if not values:
        return None
    return "; ".join(values)


def _finding(
    header: str,
    status: str,
    points: float,
    max_points: float,
    message: str,
) -> dict[str, Any]:
    return {
        "header": header,
        "status": status,
        "points": points,
        "max_points": max_points,
        "message": message,
    }


def _status_for(points: float, max_points: float) -> str:
    if points >= max_points:
        return "pass"
    if points > 0:
        return "warn"
    return "fail"


def parse_csp(value: str | None) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy value into directives."""
    directives: dict[str, list[str]] = {}
    if not value:
        return directives
    for part in value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directive = tokens[0].lower()
        directives.setdefault(directive, []).extend(
            token.lower() for token in tokens[1:]
        )
    return directives


def parse_cookie(value: str) -> dict[str, Any]:
    """Parse one Set-Cookie header value without keeping the cookie value."""
    parts = [part.strip() for part in value.split(";") if part.strip()]
    name = "unnamed"
    if parts and "=" in parts[0]:
        name = parts[0].split("=", 1)[0].strip() or "unnamed"
    elif parts:
        name = parts[0]

    attributes: dict[str, str | None] = {}
    for part in parts[1:]:
        if "=" in part:
            attr_name, attr_value = part.split("=", 1)
            attributes[attr_name.strip().lower()] = attr_value.strip()
        else:
            attributes[part.lower()] = None

    same_site = attributes.get("samesite")
    return {
        "name": name,
        "secure": "secure" in attributes,
        "httponly": "httponly" in attributes,
        "samesite": same_site.capitalize() if same_site else None,
    }


def _check_hsts(headers: Mapping[str, list[str]]) -> dict[str, Any]:
    max_points = 20
    value = _first(headers, "strict-transport-security")
    if value is None:
        return _finding(
            "Strict-Transport-Security",
            "fail",
            0,
            max_points,
            "Missing. Browsers are not told to always use HTTPS for this site, "
            "so a first visit or a typed http address could be downgraded.",
        )

    points = 10
    notes = ["Present, so browsers are told to prefer HTTPS."]
    match = re.search(r"max-age\s*=\s*(\d+)", value, flags=re.IGNORECASE)
    max_age = int(match.group(1)) if match else None
    if max_age is not None and max_age >= 31536000:
        points += 7
        notes.append("The max-age is at least one year.")
    elif max_age is not None and max_age >= 86400:
        points += 3
        notes.append(
            "The max-age is shorter than one year, so consider raising it "
            "once HTTPS is working everywhere."
        )
    else:
        notes.append(
            "The max-age is missing or very short, so the protection "
            "expires quickly."
        )

    if "includesubdomains" in value.lower().replace("-", ""):
        points += 3
        notes.append("It also covers subdomains.")
    else:
        notes.append("It does not include subdomains.")

    return _finding(
        "Strict-Transport-Security",
        _status_for(points, max_points),
        points,
        max_points,
        " ".join(notes),
    )


def _check_csp(headers: Mapping[str, list[str]]) -> dict[str, Any]:
    max_points = 25
    value = _joined(headers, "content-security-policy")
    if value is None:
        return _finding(
            "Content-Security-Policy",
            "fail",
            0,
            max_points,
            "Missing. The page has no policy limiting where scripts and "
            "other content may load from, which weakens protection against "
            "cross site scripting.",
        )

    directives = parse_csp(value)
    points = 15
    notes = ["Present, so the page limits where content may load from."]

    if "default-src" in directives or "script-src" in directives:
        points += 5
        notes.append("It sets a default or script source rule.")
    else:
        notes.append(
            "It has no default-src or script-src rule, so script loading "
            "may not be restricted."
        )

    all_values = [token for values in directives.values() for token in values]
    unsafe = [
        token
        for token in ("'unsafe-inline'", "'unsafe-eval'")
        if token in all_values
    ]
    if unsafe:
        notes.append(
            "Warning: it allows "
            + " and ".join(unsafe)
            + ", which lets inline or evaluated code run and reduces the "
            "protection this header can give."
        )
    else:
        points += 5
        notes.append("It does not allow unsafe-inline or unsafe-eval.")

    return _finding(
        "Content-Security-Policy",
        _status_for(points, max_points),
        points,
        max_points,
        " ".join(notes),
    )


def _check_content_type_options(
    headers: Mapping[str, list[str]],
) -> dict[str, Any]:
    max_points = 10
    value = _first(headers, "x-content-type-options")
    if value is None:
        return _finding(
            "X-Content-Type-Options",
            "fail",
            0,
            max_points,
            "Missing. Browsers may guess a file type instead of trusting "
            "the declared type, which can help some content attacks.",
        )
    if value.strip().lower() == "nosniff":
        return _finding(
            "X-Content-Type-Options",
            "pass",
            max_points,
            max_points,
            "Set to nosniff, so browsers should not guess file types.",
        )
    return _finding(
        "X-Content-Type-Options",
        "warn",
        3,
        max_points,
        "Present but not set to nosniff, so it gives little protection. "
        "The usual value is nosniff.",
    )


def _check_frame_protection(headers: Mapping[str, list[str]]) -> dict[str, Any]:
    max_points = 15
    xfo = _first(headers, "x-frame-options")
    csp = parse_csp(_joined(headers, "content-security-policy"))
    frame_ancestors = csp.get("frame-ancestors")

    xfo_points = 0
    xfo_note = None
    if xfo is not None:
        xfo_value = xfo.strip().upper()
        if xfo_value in {"DENY", "SAMEORIGIN"}:
            xfo_points = max_points
            xfo_note = f"X-Frame-Options is set to {xfo_value}."
        else:
            xfo_points = 7
            xfo_note = (
                "X-Frame-Options is present but its value is not DENY or "
                "SAMEORIGIN, so browsers may ignore it."
            )

    csp_points = 0
    csp_note = None
    if frame_ancestors is not None:
        if "*" in frame_ancestors:
            csp_points = 3
            csp_note = (
                "The Content-Security-Policy frame-ancestors rule allows "
                "any site to frame this page."
            )
        else:
            csp_points = max_points
            csp_note = (
                "The Content-Security-Policy frame-ancestors rule limits "
                "which sites may frame this page."
            )

    points = max(xfo_points, csp_points)
    if points == 0:
        return _finding(
            "X-Frame-Options / frame-ancestors",
            "fail",
            0,
            max_points,
            "Missing. Neither X-Frame-Options nor a Content-Security-Policy "
            "frame-ancestors rule was found, so other sites may be able to "
            "frame this page for clickjacking.",
        )

    notes = [note for note in (xfo_note, csp_note) if note]
    if points >= max_points:
        notes.append("This helps protect against clickjacking.")
    else:
        notes.append(
            "Framing protection looks weak. Use X-Frame-Options DENY or "
            "SAMEORIGIN, or a restrictive frame-ancestors rule."
        )
    return _finding(
        "X-Frame-Options / frame-ancestors",
        _status_for(points, max_points),
        points,
        max_points,
        " ".join(notes),
    )


def _check_referrer_policy(headers: Mapping[str, list[str]]) -> dict[str, Any]:
    max_points = 10
    value = _first(headers, "referrer-policy")
    if value is None:
        return _finding(
            "Referrer-Policy",
            "fail",
            0,
            max_points,
            "Missing. The browser default decides how much of this page "
            "address is shared with other sites when a visitor follows a link.",
        )

    # A header may list fallback values separated by commas. The last
    # recognised value is the one browsers use, so check that one.
    candidates = [part.strip().lower() for part in value.split(",") if part.strip()]
    policy = candidates[-1] if candidates else ""
    if policy in STRONG_REFERRER_POLICIES:
        return _finding(
            "Referrer-Policy",
            "pass",
            max_points,
            max_points,
            f"Set to {policy}, which limits how much page address "
            "information is shared with other sites.",
        )
    if policy in WEAK_REFERRER_POLICIES:
        return _finding(
            "Referrer-Policy",
            "warn",
            5,
            max_points,
            f"Set to {policy}, which shares more address information than "
            "strict-origin-when-cross-origin. Consider a stricter value.",
        )
    if policy == "unsafe-url":
        return _finding(
            "Referrer-Policy",
            "fail",
            0,
            max_points,
            "Set to unsafe-url, which shares the full page address with "
            "other sites, including any sensitive parts of the address.",
        )
    return _finding(
        "Referrer-Policy",
        "warn",
        3,
        max_points,
        "Present but the value was not recognised, so browsers may fall "
        "back to their default behaviour.",
    )


def _check_permissions_policy(headers: Mapping[str, list[str]]) -> dict[str, Any]:
    max_points = 10
    value = _first(headers, "permissions-policy")
    if value is None:
        return _finding(
            "Permissions-Policy",
            "fail",
            0,
            max_points,
            "Missing. The page does not state which browser features, such "
            "as camera or microphone, it and embedded content may use.",
        )

    lowered = value.lower()
    restricted = [name for name in PERMISSIONS_FEATURES if name in lowered]
    if restricted:
        return _finding(
            "Permissions-Policy",
            "pass",
            max_points,
            max_points,
            "Present and it mentions "
            + ", ".join(restricted)
            + ", so browser feature access is being controlled. Check the "
            "values are as restrictive as the site allows.",
        )
    return _finding(
        "Permissions-Policy",
        "warn",
        7,
        max_points,
        "Present, but it does not mention common sensitive features such "
        "as camera, microphone or geolocation. Consider restricting "
        "features the site does not need.",
    )


def _check_cookies(headers: Mapping[str, list[str]]) -> dict[str, Any] | None:
    values = headers.get("set-cookie")
    if not values:
        return None

    max_points = 10
    cookie_scores: list[float] = []
    summaries: list[str] = []

    for value in values:
        cookie = parse_cookie(value)
        points = 0
        problems: list[str] = []

        if cookie["secure"]:
            points += 4
        else:
            problems.append("no Secure flag, so it may travel over plain HTTP")

        if cookie["httponly"]:
            points += 3
        else:
            problems.append(
                "no HttpOnly flag, so page scripts can read it"
            )

        same_site = cookie["samesite"]
        if same_site in {"Lax", "Strict"}:
            points += 3
        elif same_site == "None" and cookie["secure"]:
            points += 3
            problems.append(
                "SameSite=None allows cross site sending, so confirm "
                "that is intended"
            )
        elif same_site == "None":
            problems.append(
                "SameSite=None without Secure, which browsers reject"
            )
        elif same_site:
            problems.append(f"unrecognised SameSite value {same_site}")
        else:
            problems.append(
                "no SameSite flag, so cross site sending follows the "
                "browser default"
            )

        cookie_scores.append(points)
        if problems:
            summaries.append(
                f"Cookie '{cookie['name']}' scored {points:g}/10: "
                + "; ".join(problems)
                + "."
            )
        else:
            summaries.append(
                f"Cookie '{cookie['name']}' has Secure, HttpOnly and "
                f"SameSite={same_site}."
            )

    average = sum(cookie_scores) / len(cookie_scores)
    # Keep one decimal place so the reported points stay tidy.
    average = round(average, 1)
    return _finding(
        "Set-Cookie flags",
        _status_for(average, max_points),
        average,
        max_points,
        " ".join(summaries),
    )


def letter_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_headers(
    headers: Mapping[str, str | Iterable[str]],
    scheme: str | None = None,
) -> dict[str, Any]:
    """Grade response headers and return findings, score and grade.

    Cookie flags are only graded when at least one Set-Cookie header is
    present. When no cookie is set, the remaining points are scaled to a
    score out of 100 so sites are not punished for setting no cookies.
    """
    normalized = normalize_headers(headers)
    findings: list[dict[str, Any]] = []

    if scheme is not None:
        if scheme.lower() == "https":
            findings.append(
                _finding(
                    "Transport",
                    "pass",
                    0,
                    0,
                    "The final address uses HTTPS, so traffic is encrypted "
                    "in transit.",
                )
            )
        else:
            findings.append(
                _finding(
                    "Transport",
                    "warn",
                    0,
                    0,
                    "The final address does not use HTTPS, so traffic is "
                    "not encrypted in transit and Strict-Transport-Security "
                    "has no effect until HTTPS is used.",
                )
            )

    findings.extend(
        [
            _check_hsts(normalized),
            _check_csp(normalized),
            _check_content_type_options(normalized),
            _check_frame_protection(normalized),
            _check_referrer_policy(normalized),
            _check_permissions_policy(normalized),
        ]
    )

    cookie_finding = _check_cookies(normalized)
    if cookie_finding is not None:
        findings.append(cookie_finding)

    raw_points = round(sum(item["points"] for item in findings), 1)
    max_points = sum(item["max_points"] for item in findings)
    score = round(raw_points / max_points * 100) if max_points else 0

    return {
        "findings": findings,
        "raw_points": raw_points,
        "max_points": max_points,
        "score": score,
        "grade": letter_grade(score),
        "cookies_checked": cookie_finding is not None,
    }


def _headers_from_response(response: Any) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    message = response.headers
    items = message.items() if hasattr(message, "items") else []
    seen: set[str] = set()
    for name, _value in items:
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        if hasattr(message, "get_all"):
            values = message.get_all(name) or []
        else:
            values = [message.get(name)]
        headers[name] = [str(value) for value in values if value is not None]
    return headers


def _open(opener: Any, request: urllib.request.Request, timeout: float) -> Any:
    return opener.open(request, timeout=timeout)


def fetch_url(
    url: str,
    timeout: float = 10.0,
    opener: Any | None = None,
) -> dict[str, Any]:
    """Fetch a URL with HEAD, falling back to GET when HEAD is refused.

    Redirects are followed by urllib, so the result reports the final URL
    and status. HTTP error statuses such as 404 are still reported with
    their headers, because the headers can still be graded.
    """
    if opener is None:
        opener = urllib.request.build_opener()

    def build_request(method: str) -> urllib.request.Request:
        return urllib.request.Request(
            url,
            method=method,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )

    method_used = "HEAD"
    try:
        response = _open(opener, build_request("HEAD"), timeout)
    except urllib.error.HTTPError as error:
        if error.code not in {405, 501}:
            response = error
        else:
            method_used = "GET"
            try:
                response = _open(opener, build_request("GET"), timeout)
            except urllib.error.HTTPError as get_error:
                response = get_error

    with response:
        if method_used == "GET":
            # Read a small amount only. The headers are what this tool
            # grades, and there is no need to download a whole page.
            try:
                response.read(1024)
            except Exception:
                pass
        status = getattr(response, "status", None)
        if status is None and hasattr(response, "getcode"):
            status = response.getcode()
        final_url = response.geturl() if hasattr(response, "geturl") else url
        headers = _headers_from_response(response)

    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "method_used": method_used,
        "headers": headers,
    }


def build_report(
    url: str,
    final_url: str,
    status: int | None,
    headers: Mapping[str, str | Iterable[str]],
    sample: bool = False,
    method_used: str | None = None,
) -> dict[str, Any]:
    scheme = urllib.parse.urlparse(final_url).scheme or None
    evaluation = evaluate_headers(headers, scheme=scheme)
    report: dict[str, Any] = {
        "tool": "website-security-headers-checker",
        "sample": sample,
        "url": url,
        "final_url": final_url,
        "status": status,
    }
    if method_used is not None:
        report["method_used"] = method_used
    report.update(evaluation)
    return report


def sample_report() -> dict[str, Any]:
    """Return the deterministic offline sample report."""
    return build_report(
        url=SAMPLE_URL,
        final_url=SAMPLE_URL,
        status=SAMPLE_STATUS,
        headers=SAMPLE_HEADERS,
        sample=True,
    )


def _format_points(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return f"{value:g}"


def format_text(report: Mapping[str, Any]) -> str:
    lines = ["Website Security Headers Checker"]
    if report.get("sample"):
        lines.append(
            "Mode: offline sample with synthetic headers. "
            "No network request was made."
        )
    else:
        lines.append(f"Target: {report['url']}")
        if report.get("method_used"):
            lines.append(f"Method used: {report['method_used']}")
    lines.append(f"Final URL: {report['final_url']}")
    lines.append(f"HTTP status: {report['status']}")
    lines.append(
        f"Score: {report['score']}/100 (Grade {report['grade']})"
    )
    lines.append(
        "Points: "
        f"{_format_points(report['raw_points'])} of "
        f"{_format_points(report['max_points'])} applicable points"
    )
    if not report.get("cookies_checked"):
        lines.append(
            "Cookies: no Set-Cookie header was present, so cookie flags "
            "were not graded and the score was scaled to 100."
        )
    lines.append("")
    lines.append("Findings:")
    for finding in report["findings"]:
        label = finding["status"].upper()
        if finding["max_points"]:
            points = (
                f" ({_format_points(finding['points'])}/"
                f"{_format_points(finding['max_points'])})"
            )
        else:
            points = ""
        lines.append(
            f"[{label}] {finding['header']}{points}: {finding['message']}"
        )
    lines.append("")
    lines.append(
        "Note: this checks response headers only. It is not a full "
        "security test, and a good grade does not prove a site is secure."
    )
    lines.append(
        "Only scan sites you own or have permission to test."
    )
    return "\n".join(lines)


def _positive_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "timeout must be a number of seconds"
        ) from error
    if timeout <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than 0")
    return timeout


def _normalise_url(url: str) -> str:
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            "URL must be an http or https address, for example "
            "https://example.test/"
        )
    return candidate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Grade common website security response headers in plain "
            "English. Portfolio/lab tool. Only scan sites you own or "
            "have permission to test."
        )
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="URL to check, for example https://example.test/",
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="run offline with synthetic sample headers, no network request",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the report as JSON",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_timeout,
        default=10.0,
        metavar="SECONDS",
        help="network timeout in seconds (default: 10)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.sample and args.url:
        parser.error("use either a URL or --sample, not both")
    if not args.sample and not args.url:
        parser.error("provide a URL to check, or use --sample for the "
                     "offline sample")

    if args.sample:
        report = sample_report()
    else:
        try:
            url = _normalise_url(args.url)
        except ValueError as error:
            parser.error(str(error))
        try:
            fetched = fetch_url(url, timeout=args.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            print(
                f"Error: could not fetch {url}: {error}",
                file=sys.stderr,
            )
            return 2
        report = build_report(
            url=fetched["url"],
            final_url=fetched["final_url"],
            status=fetched["status"],
            headers=fetched["headers"],
            sample=False,
            method_used=fetched["method_used"],
        )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
