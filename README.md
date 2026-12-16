# Website Security Headers Checker

A small command line tool by Ravi Patha that fetches a web page and grades
its common security response headers, with a plain English explanation for
each finding.

This is a portfolio/lab project built for learning and demonstration. It is
not a vulnerability scanner, it has not been used on client sites, and a
good grade does not prove a site is secure.

## Authorised use

Only scan sites you own or have permission to test. The tool makes a normal
web request to the address you give it, but you are responsible for having
permission before you run it against any site.

## What it checks

- `Strict-Transport-Security`: present, `max-age` length, and whether it
  covers subdomains.
- `Content-Security-Policy`: present, whether it sets a `default-src` or
  `script-src` rule, and a warning if it allows `'unsafe-inline'` or
  `'unsafe-eval'`.
- `X-Content-Type-Options`: whether it is set to `nosniff`.
- Framing protection: `X-Frame-Options` set to `DENY` or `SAMEORIGIN`, or
  a restrictive Content-Security-Policy `frame-ancestors` rule. Either one
  can earn full points.
- `Referrer-Policy`: how much page address information is shared with
  other sites.
- `Permissions-Policy`: present, and whether it mentions sensitive browser
  features such as camera, microphone or geolocation.
- Cookie flags, when the response sets cookies: each `Set-Cookie` header is
  checked for `Secure`, `HttpOnly` and `SameSite`. Multiple cookies are
  handled and averaged. Cookie values are never printed.

The tool sends a `HEAD` request first and falls back to `GET` if the server
refuses `HEAD` with a status such as 405 or 501. Redirects are followed and
the final URL and HTTP status are reported.

## Requirements

- Python 3
- Standard library only, so there is nothing to install

## Usage

Run the offline sample, which uses synthetic headers and makes no network
request:

```bash
python3 website_security_headers_checker.py --sample
```

Check a site you own or have permission to test:

```bash
python3 website_security_headers_checker.py https://example.test/
```

Get the report as JSON, for example to feed into another script:

```bash
python3 website_security_headers_checker.py https://example.test/ --json
```

Set a network timeout in seconds (the default is 10):

```bash
python3 website_security_headers_checker.py https://example.test/ --timeout 5
```

If you leave off the scheme, `https://` is assumed:

```bash
python3 website_security_headers_checker.py example.test
```

## Sample output

The output below is a sample from the offline `--sample` mode. It uses
synthetic headers for a made up address, so it is the same every time and
no real site was contacted.

```text
Website Security Headers Checker
Mode: offline sample with synthetic headers. No network request was made.
Final URL: https://example.test/
HTTP status: 200
Score: 84/100 (Grade B)
Points: 83.5 of 100 applicable points

Findings:
[PASS] Transport: The final address uses HTTPS, so traffic is encrypted in transit.
[PASS] Strict-Transport-Security (20/20): Present, so browsers are told to prefer HTTPS. The max-age is at least one year. It also covers subdomains.
[WARN] Content-Security-Policy (20/25): Present, so the page limits where content may load from. It sets a default or script source rule. Warning: it allows 'unsafe-inline', which lets inline or evaluated code run and reduces the protection this header can give.
[PASS] X-Content-Type-Options (10/10): Set to nosniff, so browsers should not guess file types.
[PASS] X-Frame-Options / frame-ancestors (15/15): The Content-Security-Policy frame-ancestors rule limits which sites may frame this page. This helps protect against clickjacking.
[PASS] Referrer-Policy (10/10): Set to strict-origin-when-cross-origin, which limits how much page address information is shared with other sites.
[FAIL] Permissions-Policy (0/10): Missing. The page does not state which browser features, such as camera or microphone, it and embedded content may use.
[WARN] Set-Cookie flags (8.5/10): Cookie 'session' has Secure, HttpOnly and SameSite=Lax. Cookie 'preference' scored 7/10: no HttpOnly flag, so page scripts can read it.

Note: this checks response headers only. It is not a full security test, and a good grade does not prove a site is secure.
Only scan sites you own or have permission to test.
```

## How grading works

Each area earns points, and the total is reported as a score out of 100
with a letter grade: A for 90 or more, B for 80 or more, C for 70 or more,
D for 60 or more, and F below 60.

| Area | Points | How points are earned |
| --- | ---: | --- |
| Strict-Transport-Security | 20 | 10 for being present, 7 for a `max-age` of at least one year (3 for at least one day), 3 for `includeSubDomains` |
| Content-Security-Policy | 25 | 15 for being present, 5 for a `default-src` or `script-src` rule, 5 for avoiding `'unsafe-inline'` and `'unsafe-eval'` |
| X-Content-Type-Options | 10 | 10 for `nosniff`, 3 for any other value |
| X-Frame-Options / frame-ancestors | 15 | 15 for `DENY`, `SAMEORIGIN`, or a restrictive `frame-ancestors` rule; partial points for weak values |
| Referrer-Policy | 10 | 10 for a strict value such as `strict-origin-when-cross-origin`, 5 for a weaker value, 0 for `unsafe-url` |
| Permissions-Policy | 10 | 7 for being present, 3 more if it mentions camera, microphone, geolocation, payment or usb |
| Set-Cookie flags | 10 | Per cookie: 4 for `Secure`, 3 for `HttpOnly`, 3 for a valid `SameSite`. Cookies are averaged |

Cookie flags are only graded when the response actually sets a cookie. If
no `Set-Cookie` header is present, the other 90 points are scaled to a
score out of 100, so a site is not punished for setting no cookies.

The transport line in the findings carries no points. It simply reports
whether the final address uses HTTPS.

The points are a rough guide for learning, not an industry standard. A
header that suits one site may not suit another, so read the findings
rather than chasing the score alone.

## Limitations

- Headers only. The tool does not test the page content, forms, logins,
  server software, TLS settings, or anything else a full security test
  would cover.
- One response. Only the final response after redirects is graded, so
  headers or cookies set by earlier redirect responses are not checked,
  and other pages on the same site may behave differently.
- `HEAD` and `GET` can return different headers on some servers. The tool
  prefers `HEAD` and only falls back to `GET` when `HEAD` is refused.
- Content-Security-Policy quality is checked at a basic level. The tool
  looks for a script rule and unsafe values, but it does not judge whether
  every allowed source is trustworthy.
- Cookie advice is general. Some cookies are meant to be read by page
  scripts or sent cross site, so a missing flag is a prompt to check, not
  proof of a problem.
- Sites behind a login, bot protection, or a firewall may return a
  different response to this tool than to a real browser.
- Network and TLS errors are reported as errors with no grade, rather
  than guessed at.

## Running the tests

The tests are offline, use synthetic headers, and make no network
requests:

```bash
python3 -m unittest discover -s tests -v
```

They cover header parsing and grading, cookie flags across multiple
`Set-Cookie` headers, the `frame-ancestors` alternative to
`X-Frame-Options`, the `HEAD` to `GET` fallback, and that the sample
output is deterministic.

## Project structure

```text
website-security-headers-checker/
  website_security_headers_checker.py
  README.md
  .gitignore
  tests/
    test_website_security_headers_checker.py
```
