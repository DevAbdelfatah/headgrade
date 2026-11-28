#!/usr/bin/env python3
"""headgrade: grade the HTTP security headers of a site you own or may test.

Standard library only. One GET request, no crawling, no payloads.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

__version__ = "1.0.0"

# (header, points, how to judge it)
CHECKS = [
    ("strict-transport-security", 25),
    ("content-security-policy", 25),
    ("x-content-type-options", 15),
    ("x-frame-options", 15),
    ("referrer-policy", 10),
    ("permissions-policy", 10),
]


def _hsts_ok(value):
    parts = {p.strip().lower() for p in value.split(";")}
    max_age = 0
    for p in parts:
        if p.startswith("max-age="):
            try:
                max_age = int(p.split("=", 1)[1])
            except ValueError:
                max_age = 0
    return max_age >= 15552000  # 180 days


def judge(name, value, headers):
    """Return (passed, note) for one header."""
    if name == "strict-transport-security":
        if value is None:
            return False, "missing"
        return (True, "ok") if _hsts_ok(value) else (False, "max-age below 180 days")
    if name == "content-security-policy":
        if value is None:
            return False, "missing"
        v = value.lower()
        if "unsafe-inline" in v and "script-src" in v and "nonce-" not in v and "sha256-" not in v:
            return False, "allows unsafe-inline scripts"
        return True, "ok"
    if name == "x-content-type-options":
        if value is None:
            return False, "missing"
        return (True, "ok") if value.strip().lower() == "nosniff" else (False, "should be nosniff")
    if name == "x-frame-options":
        csp = (headers.get("content-security-policy") or "").lower()
        if "frame-ancestors" in csp:
            return True, "covered by CSP frame-ancestors"
        if value is None:
            return False, "missing (and no CSP frame-ancestors)"
        return (True, "ok") if value.strip().upper() in ("DENY", "SAMEORIGIN") else (False, "unexpected value")
    if name in ("referrer-policy", "permissions-policy"):
        return (True, "ok") if value else (False, "missing")
    return False, "unknown"


def grade(headers):
    """headers: dict with lowercase keys. Returns a result dict."""
    results = []
    score = 0
    for name, points in CHECKS:
        passed, note = judge(name, headers.get(name), headers)
        if passed:
            score += points
        results.append({"header": name, "points": points, "passed": passed, "note": note})
    letter = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"score": score, "grade": letter, "checks": results}


def fetch_headers(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "headgrade/" + __version__})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
    return {k.lower(): v for k, v in resp.headers.items()}


def main(argv=None):
    p = argparse.ArgumentParser(description="Grade HTTP security headers (one GET request).")
    p.add_argument("url", help="e.g. https://example.com")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--timeout", type=int, default=10)
    a = p.parse_args(argv)
    url = a.url if "://" in a.url else "https://" + a.url
    try:
        headers = fetch_headers(url, a.timeout)
    except Exception as e:  # network errors are the user's to see
        print("error: %s" % e, file=sys.stderr)
        return 2
    result = grade(headers)
    result["url"] = url
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print("%s  grade %s  (%d/100)" % (url, result["grade"], result["score"]))
        for c in result["checks"]:
            print("  [%s] %-28s %s" % ("PASS" if c["passed"] else "FAIL", c["header"], c["note"]))
    return 0 if result["score"] >= 60 else 1


if __name__ == "__main__":
    sys.exit(main())
