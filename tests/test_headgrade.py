import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import headgrade as hg  # noqa: E402

GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
}


class GradeTests(unittest.TestCase):
    def test_all_good_is_a(self):
        r = hg.grade(GOOD)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["grade"], "A")

    def test_empty_is_f(self):
        r = hg.grade({})
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["grade"], "F")

    def test_short_hsts_fails(self):
        h = dict(GOOD, **{"strict-transport-security": "max-age=300"})
        r = hg.grade(h)
        self.assertEqual(r["score"], 75)

    def test_unsafe_inline_csp_fails(self):
        h = dict(GOOD, **{"content-security-policy": "script-src 'unsafe-inline'"})
        names = {c["header"]: c["passed"] for c in hg.grade(h)["checks"]}
        self.assertFalse(names["content-security-policy"])

    def test_xfo_covered_by_frame_ancestors(self):
        names = {c["header"]: c["passed"] for c in hg.grade(GOOD)["checks"]}
        self.assertTrue(names["x-frame-options"])

    def test_xfo_value_checked(self):
        h = {"x-frame-options": "ALLOW-FROM x"}
        names = {c["header"]: c["passed"] for c in hg.grade(h)["checks"]}
        self.assertFalse(names["x-frame-options"])

    def test_nosniff_exact(self):
        h = dict(GOOD, **{"x-content-type-options": "sniff"})
        names = {c["header"]: c["passed"] for c in hg.grade(h)["checks"]}
        self.assertFalse(names["x-content-type-options"])


if __name__ == "__main__":
    unittest.main()
